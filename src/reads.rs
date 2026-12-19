//! The files read while the live monitor watches, when "Files read" is on: the reads of the
//! programs chosen with the program filter, and the reads of sensitive files by any program
//! (passwords and cookies saved by browsers, password vaults, the registry hives that hold
//! password hashes, Windows' protected secrets, SSH keys, certificates and keys, mailboxes).
//!
//! As administrator only: the event trace tells of every read (etw.rs, Kernel-File event 15),
//! with the file's name from when it was opened; DeltaScope never reads these files itself. A
//! file already open when watching started is not named, so its reads are not seen.
//!
//! Reads are added up per program and file: bytes, number of reads, first and last time, at most
//! MAX_PAIRS pairs. A sensitive file read by a program other than the ones it belongs to (the
//! browser for its own files, Windows for its hives...) is a point of interest, once per program
//! and file.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::program_filter::ProgramFilter;

/// Pairs of program and file kept; the reads of new pairs are counted as lost beyond.
pub const MAX_PAIRS: usize = 100_000;

/// The browsers whose saved passwords and cookies are watched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Browser {
    Chrome,
    Edge,
    Brave,
    Opera,
    Firefox,
}

impl Browser {
    /// The folder of its profiles (upper case, as part of a path).
    fn folder(self) -> &'static str {
        match self {
            Browser::Chrome => r"\GOOGLE\CHROME",
            Browser::Edge => r"\MICROSOFT\EDGE",
            Browser::Brave => r"\BRAVESOFTWARE\BRAVE-BROWSER",
            Browser::Opera => r"\OPERA SOFTWARE\OPERA",
            Browser::Firefox => r"\MOZILLA\FIREFOX\PROFILES\",
        }
    }

    /// Its programs (lower case), and the folder of its installer and updater (upper case).
    fn programs(self) -> (&'static [&'static str], &'static str) {
        match self {
            Browser::Chrome => (&["chrome.exe"], r"\GOOGLE\"),
            Browser::Edge => (&["msedge.exe"], r"\MICROSOFT\EDGE"),
            Browser::Brave => (&["brave.exe"], r"\BRAVESOFTWARE\"),
            Browser::Opera => (&["opera.exe", "launcher.exe"], r"\OPERA"),
            Browser::Firefox => (&["firefox.exe"], r"\MOZILLA"),
        }
    }
}

/// What a sensitive file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Passwords(Browser),
    Cookies(Browser),
    /// The key that encrypts a browser's passwords and cookies ("Local State")
    BrowserKey(Browser),
    /// A password vault (KeePass)
    Vault,
    /// SAM, SECURITY or SYSTEM
    Hive,
    /// The Active Directory database
    Ntds,
    /// DPAPI master keys, saved credentials, the credential vault
    Dpapi,
    SshKey,
    /// A certificate or private key file
    CertKey,
    /// An Outlook mailbox
    Mailbox,
}

/// Programs that read every file for a good reason: Microsoft Defender scans them, Windows
/// Search indexes them (file names, lower case, in the Windows or Program Files folders).
const READ_EVERYTHING: &[&str] = &[
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "nissrv.exe",
    "mpcopyaccelerator.exe",
    "mssense.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
];

/// Programs that open the user's own files for a good reason: Explorer (copies, previews) and the
/// cloud storage clients (lower case).
const USER_FILES: &[&str] = &["explorer.exe", "onedrive.exe", "dropbox.exe", "googledrivefs.exe"];

impl Kind {
    /// What the file holds.
    pub fn what(self) -> &'static str {
        match self {
            Kind::Passwords(_) => "Passwords saved by a browser",
            Kind::Cookies(_) => "Cookies of a browser (they keep its sessions signed in)",
            Kind::BrowserKey(_) => "The key that protects a browser's saved passwords and cookies",
            Kind::Vault => "Password vault",
            Kind::Hive => "Registry hive that holds the password hashes of the accounts or the PC's secrets",
            Kind::Ntds => "Active Directory database (password hashes of the domain)",
            Kind::Dpapi => "Windows' protected secrets (DPAPI keys, saved credentials)",
            Kind::SshKey => "SSH private key",
            Kind::CertKey => "Certificate or private key",
            Kind::Mailbox => "Outlook mailbox",
        }
    }

    /// Why its read by another program deserves a look.
    pub fn reason(self) -> &'static str {
        match self {
            Kind::Passwords(_) => "Read the passwords saved by the browser",
            Kind::Cookies(_) => "Read the cookies of the browser (they keep its sessions signed in)",
            Kind::BrowserKey(_) => "Read the key that protects the browser's saved passwords and cookies",
            Kind::Vault => "Read a password vault",
            Kind::Hive => "Read a registry hive that holds password hashes or the PC's secrets",
            Kind::Ntds => "Read the Active Directory database (password hashes of the domain)",
            Kind::Dpapi => "Read Windows' protected secrets (DPAPI keys or saved credentials)",
            Kind::SshKey => "Read an SSH private key",
            Kind::CertKey => "Read a certificate or private key file",
            Kind::Mailbox => "Read an Outlook mailbox",
        }
    }

    /// The programs it belongs to (file names, lower case).
    fn owners(self) -> &'static [&'static str] {
        match self {
            Kind::Passwords(b) | Kind::Cookies(b) | Kind::BrowserKey(b) => b.programs().0,
            Kind::Vault => &["keepass.exe", "keepassxc.exe", "keeweb.exe"],
            Kind::Hive => &["registry", "vssvc.exe", "wbengine.exe", "srtasks.exe"],
            Kind::Ntds => &["lsass.exe", "dsamain.exe"],
            Kind::Dpapi => &["lsass.exe", "svchost.exe"],
            Kind::SshKey => &[
                "ssh.exe", "ssh-agent.exe", "ssh-add.exe", "ssh-keygen.exe", "sshd.exe", "sshd-session.exe", "scp.exe", "sftp.exe", "plink.exe",
                "pageant.exe", "putty.exe", "puttygen.exe", "pscp.exe", "psftp.exe", "winscp.exe",
            ],
            Kind::CertKey => &["mmc.exe", "certmgr.exe"],
            Kind::Mailbox => &["outlook.exe", "olk.exe", "scanpst.exe"],
        }
    }
}

/// What a file holds, when it is sensitive. `upper`: its full path in upper case.
pub fn sensitive(upper: &str) -> Option<Kind> {
    let name = crate::etw::file_name(upper);
    let parent = &upper[..upper.len() - name.len()];
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    for b in [Browser::Chrome, Browser::Edge, Browser::Brave, Browser::Opera] {
        if parent.contains(b.folder()) {
            match name {
                "LOGIN DATA" | "LOGIN DATA FOR ACCOUNT" => return Some(Kind::Passwords(b)),
                "COOKIES" => return Some(Kind::Cookies(b)),
                "LOCAL STATE" => return Some(Kind::BrowserKey(b)),
                _ => {}
            }
        }
    }
    if parent.contains(Browser::Firefox.folder()) {
        match name {
            "LOGINS.JSON" => return Some(Kind::Passwords(Browser::Firefox)),
            "KEY4.DB" | "KEY3.DB" => return Some(Kind::BrowserKey(Browser::Firefox)),
            "COOKIES.SQLITE" => return Some(Kind::Cookies(Browser::Firefox)),
            _ => {}
        }
    }
    if matches!(name, "SAM" | "SECURITY" | "SYSTEM")
        && [r"\SYSTEM32\CONFIG\", r"\SYSTEM32\CONFIG\REGBACK\", r"\WINDOWS\REPAIR\"].iter().any(|p| parent.ends_with(p))
    {
        return Some(Kind::Hive);
    }
    if name == "NTDS.DIT" {
        return Some(Kind::Ntds);
    }
    if [r"\MICROSOFT\PROTECT\", r"\MICROSOFT\CREDENTIALS\", r"\MICROSOFT\VAULT\"].iter().any(|p| upper.contains(p)) {
        return Some(Kind::Dpapi);
    }
    if upper.contains(r"\.SSH\") && !matches!(name, "KNOWN_HOSTS" | "KNOWN_HOSTS.OLD" | "CONFIG" | "AUTHORIZED_KEYS") && ext != "PUB" {
        return Some(Kind::SshKey);
    }
    match ext {
        "KDBX" => Some(Kind::Vault),
        "PFX" | "P12" | "PEM" | "KEY" => Some(Kind::CertKey),
        "PST" | "OST" => Some(Kind::Mailbox),
        _ => None,
    }
}

/// True when `program` (a full path) may read a file of this kind without it being a point of
/// interest. `upper`: the file's full path in upper case.
pub fn is_owner(kind: Kind, program: &str, upper: &str) -> bool {
    let name = crate::etw::file_name(program).to_lowercase();
    let windows = crate::rules::is_under_windows(program);
    let fixed = !crate::rules::in_user_writable(program);
    if name == "registry" || program == "System" {
        return true;
    }
    if READ_EVERYTHING.contains(&name.as_str()) && fixed {
        return true;
    }
    if kind.owners().contains(&name.as_str()) {
        // Windows' own programs only from the Windows folder
        let of_windows = matches!(kind, Kind::Hive | Kind::Ntds | Kind::Dpapi);
        return !of_windows || windows;
    }
    match kind {
        // The browser's installer and updater
        Kind::Passwords(b) | Kind::Cookies(b) | Kind::BrowserKey(b) => fixed && program.to_uppercase().contains(b.programs().1),
        Kind::Vault | Kind::CertKey | Kind::Mailbox => {
            USER_FILES.contains(&name.as_str()) || (kind == Kind::CertKey && same_program_folder(program, upper))
        }
        _ => false,
    }
}

/// A file in the folder of the program that reads it: below the same folder of Program Files
/// (or of the user's own programs), as the certificates programs bring along.
fn same_program_folder(program: &str, upper: &str) -> bool {
    let p = program.to_uppercase();
    for root in [r"\PROGRAM FILES\", r"\PROGRAM FILES (X86)\", r"\APPDATA\LOCAL\PROGRAMS\"] {
        let (Some(a), Some(b)) = (p.find(root), upper.find(root)) else { continue };
        let (pa, pb) = (&p[..a + root.len()], &upper[..b + root.len()]);
        if pa != pb {
            continue;
        }
        let vendor = |s: &str| s.split('\\').next().map(str::to_string);
        if vendor(&p[a + root.len()..]).is_some_and(|v| !v.is_empty() && Some(v) == vendor(&upper[b + root.len()..])) {
            return true;
        }
    }
    false
}

/// What a program read of a file.
#[derive(Clone, Debug)]
pub struct Read {
    pub program: Arc<str>,
    /// The process that read it last.
    pub pid: u32,
    pub path: Arc<str>,
    pub bytes: u64,
    pub count: u64,
    /// FILETIME (UTC) of the first and the last read.
    pub first: u64,
    pub last: u64,
    /// What the file holds, when it is sensitive.
    pub kind: Option<Kind>,
    /// A sensitive file read by a program it does not belong to.
    pub flagged: bool,
}

#[derive(Default)]
struct Inner {
    list: Vec<Read>,
    /// (program, upper-case path) → its index in `list`
    index: HashMap<(Arc<str>, Arc<str>), usize>,
    version: u64,
    /// Reads of pairs beyond MAX_PAIRS
    lost: u64,
}

pub struct ReadLog {
    inner: Mutex<Inner>,
    /// The programs whose reads are kept (the program filter's programs to show)
    filter: Mutex<ProgramFilter>,
    /// Raised when `filter` changes
    filter_version: AtomicU64,
}

impl ReadLog {
    pub fn new() -> Arc<ReadLog> {
        Arc::new(ReadLog { inner: Mutex::new(Inner::default()), filter: Mutex::new(ProgramFilter::default()), filter_version: AtomicU64::new(0) })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keeps the reads of the programs this filter shows (none when it names no program to show).
    pub fn set_programs(&self, f: &ProgramFilter) {
        *self.filter.lock().unwrap_or_else(|e| e.into_inner()) = f.clone();
        self.filter_version.fetch_add(1, Relaxed);
    }

    /// Changes whenever the programs to keep change.
    pub fn programs_version(&self) -> u64 {
        self.filter_version.load(Relaxed)
    }

    /// Whether the reads of this process are kept.
    pub fn keeps(&self, image: &str, pid: u32) -> bool {
        let f = self.filter.lock().unwrap_or_else(|e| e.into_inner());
        f.shows_only() && f.keeps_program(image, Some(pid))
    }

    pub fn version(&self) -> u64 {
        self.lock().version
    }

    pub fn len(&self) -> usize {
        self.lock().list.len()
    }

    /// Reads not kept because there were too many pairs of program and file.
    pub fn lost(&self) -> u64 {
        self.lock().lost
    }

    /// Every pair of program and file, in the order they were first read.
    pub fn list(&self) -> Vec<Read> {
        self.lock().list.clone()
    }

    /// A read. `upper`: the file's path in upper case, `path` as Windows gave it. True the first
    /// time this program reads this file, when it is a point of interest.
    #[allow(clippy::too_many_arguments)]
    pub fn add(&self, pid: u32, program: &Arc<str>, path: &Arc<str>, upper: &Arc<str>, bytes: u64, time: u64, kind: Option<Kind>) -> bool {
        let mut i = self.lock();
        let key = (program.clone(), upper.clone());
        if let Some(&at) = i.index.get(&key) {
            let r = &mut i.list[at];
            r.bytes += bytes;
            r.count += 1;
            r.pid = pid;
            r.first = r.first.min(time);
            r.last = r.last.max(time);
            i.version += 1;
            return false;
        }
        if i.list.len() >= MAX_PAIRS {
            i.lost += 1;
            return false;
        }
        let flagged = kind.is_some_and(|k| !is_owner(k, program, upper));
        let at = i.list.len();
        i.list.push(Read { program: program.clone(), pid, path: path.clone(), bytes, count: 1, first: time, last: time, kind, flagged });
        i.index.insert(key, at);
        i.version += 1;
        flagged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sensitive files are known by their place and name, whatever the case.
    #[test]
    fn sensitive_paths() {
        let s = |p: &str| sensitive(&p.to_uppercase());
        let local = r"C:\Users\Bob\AppData\Local";
        assert_eq!(s(&format!(r"{}\Google\Chrome\User Data\Default\Login Data", local)), Some(Kind::Passwords(Browser::Chrome)));
        assert_eq!(s(&format!(r"{}\Google\Chrome\User Data\Default\Network\Cookies", local)), Some(Kind::Cookies(Browser::Chrome)));
        assert_eq!(s(&format!(r"{}\Microsoft\Edge\User Data\Local State", local)), Some(Kind::BrowserKey(Browser::Edge)));
        assert_eq!(s(&format!(r"{}\BraveSoftware\Brave-Browser\User Data\Default\Login Data For Account", local)), Some(Kind::Passwords(Browser::Brave)));
        assert_eq!(s(r"C:\Users\Bob\AppData\Roaming\Opera Software\Opera Stable\Default\Login Data"), Some(Kind::Passwords(Browser::Opera)));
        let ff = r"C:\Users\Bob\AppData\Roaming\Mozilla\Firefox\Profiles\x1y2.default-release";
        assert_eq!(s(&format!(r"{}\logins.json", ff)), Some(Kind::Passwords(Browser::Firefox)));
        assert_eq!(s(&format!(r"{}\key4.db", ff)), Some(Kind::BrowserKey(Browser::Firefox)));
        assert_eq!(s(&format!(r"{}\cookies.sqlite", ff)), Some(Kind::Cookies(Browser::Firefox)));
        // The same names elsewhere are not a browser's
        assert_eq!(s(r"C:\Users\Bob\Documents\Login Data"), None);
        assert_eq!(s(&format!(r"{}\Google\Chrome\User Data\Default\History", local)), None);
        // Hives and their backups; not other files called SYSTEM
        assert_eq!(s(r"C:\Windows\System32\config\SAM"), Some(Kind::Hive));
        assert_eq!(s(r"C:\Windows\System32\config\RegBack\SECURITY"), Some(Kind::Hive));
        assert_eq!(s(r"\Device\HarddiskVolumeShadowCopy3\Windows\System32\config\SYSTEM"), Some(Kind::Hive));
        assert_eq!(s(r"C:\Windows\System32\config\SOFTWARE"), None);
        assert_eq!(s(r"C:\Windows\System32\config\SYSTEM.LOG1"), None);
        assert_eq!(s(r"C:\Data\SYSTEM"), None);
        assert_eq!(s(r"C:\Windows\NTDS\ntds.dit"), Some(Kind::Ntds));
        assert_eq!(s(r"C:\Users\Bob\AppData\Roaming\Microsoft\Protect\S-1-5-21-1\0d1f-guid"), Some(Kind::Dpapi));
        assert_eq!(s(r"C:\Users\Bob\AppData\Local\Microsoft\Credentials\ABCD"), Some(Kind::Dpapi));
        assert_eq!(s(r"C:\Users\Bob\AppData\Local\Microsoft\Vault\4BF4\Policy.vpol"), Some(Kind::Dpapi));
        assert_eq!(s(r"C:\Users\Bob\.ssh\id_ed25519"), Some(Kind::SshKey));
        assert_eq!(s(r"C:\Users\Bob\.ssh\id_ed25519.pub"), None);
        assert_eq!(s(r"C:\Users\Bob\.ssh\known_hosts"), None);
        assert_eq!(s(r"C:\Users\Bob\.ssh\config"), None);
        assert_eq!(s(r"D:\Safe\Passwords.KDBX"), Some(Kind::Vault));
        assert_eq!(s(r"C:\Certs\server.pfx"), Some(Kind::CertKey));
        assert_eq!(s(r"C:\Certs\server.key"), Some(Kind::CertKey));
        assert_eq!(s(r"C:\Users\Bob\Documents\Outlook Files\bob.pst"), Some(Kind::Mailbox));
        assert_eq!(s(r"C:\Users\Bob\Documents\notes.txt"), None);
        assert_eq!(s(r"C:\Users\Bob\Documents\keys"), None);
    }

    /// The programs a sensitive file belongs to read it freely; the others do not.
    #[test]
    fn owners_of_sensitive_files() {
        let win = crate::win::windows_dir();
        let o = |path: &str, program: &str| {
            let upper = path.to_uppercase();
            is_owner(sensitive(&upper).expect(path), program, &upper)
        };
        let login = r"C:\Users\Bob\AppData\Local\Google\Chrome\User Data\Default\Login Data";
        assert!(o(login, r"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        // Chrome installed for one account only
        assert!(o(login, r"C:\Users\Bob\AppData\Local\Google\Chrome\Application\chrome.exe"));
        assert!(o(login, r"C:\Program Files (x86)\Google\GoogleUpdater\131.0\updater.exe"));
        assert!(!o(login, r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"), "another browser");
        assert!(!o(login, r"C:\Users\Bob\AppData\Local\Temp\stealer.exe"));
        assert!(!o(login, r"C:\Users\Bob\AppData\Local\Google\updater.exe"), "a writable folder that looks like the vendor's");
        assert!(!o(login, &format!(r"{}\System32\cmd.exe", win)));
        // Microsoft Defender scans everything; a copy of its name elsewhere does not
        assert!(o(login, r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1\MsMpEng.exe"));
        assert!(!o(login, r"C:\Users\Bob\Downloads\MsMpEng.exe"));
        let sam = &format!(r"{}\System32\config\SAM", win);
        assert!(o(sam, "Registry"));
        assert!(o(sam, "System"));
        assert!(!o(sam, &format!(r"{}\System32\reg.exe", win)));
        assert!(!o(sam, r"C:\Users\Bob\vssvc.exe"));
        let key = r"C:\Users\Bob\AppData\Roaming\Microsoft\Protect\S-1-5-21-1\guid";
        assert!(o(key, &format!(r"{}\System32\lsass.exe", win)));
        assert!(!o(key, r"C:\Tools\lsass.exe"));
        assert!(!o(key, r"C:\Tools\mimikatz.exe"));
        assert!(o(r"C:\Users\Bob\.ssh\id_rsa", r"C:\Windows\System32\OpenSSH\ssh.exe"));
        assert!(!o(r"C:\Users\Bob\.ssh\id_rsa", r"C:\Users\Bob\AppData\Local\Temp\x.exe"));
        assert!(o(r"D:\Vault\db.kdbx", r"C:\Program Files\KeePassXC\KeePassXC.exe"));
        assert!(o(r"D:\Vault\db.kdbx", &format!(r"{}\explorer.exe", win)));
        assert!(!o(r"D:\Vault\db.kdbx", r"C:\Tools\copy.exe"));
        // A certificate a program brings along in its own folder
        assert!(o(r"C:\Program Files\Git\mingw64\etc\ssl\cert.pem", r"C:\Program Files\Git\mingw64\bin\git.exe"));
        assert!(!o(r"C:\Program Files\Git\mingw64\etc\ssl\cert.pem", r"C:\Program Files\Other\x.exe"));
        assert!(!o(r"C:\Users\Bob\Documents\server.key", r"C:\Program Files\Other\x.exe"));
    }

    /// Reads add up per program and file; a non-owner is flagged once; the number of pairs is capped.
    #[test]
    fn reads_add_up() {
        let log = ReadLog::new();
        let tool: Arc<str> = Arc::from(r"C:\Tools\tool.exe");
        let path: Arc<str> = Arc::from(r"C:\Users\Bob\.ssh\id_rsa");
        let upper: Arc<str> = Arc::from(path.to_uppercase());
        let kind = sensitive(&upper);
        assert!(log.add(10, &tool, &path, &upper, 400, 5, kind));
        assert!(!log.add(11, &tool, &path, &upper, 100, 3, kind), "reported once");
        let other: Arc<str> = Arc::from(r"C:\Tools\other.exe");
        let doc: Arc<str> = Arc::from(r"C:\Data\a.txt");
        let doc_upper: Arc<str> = Arc::from(doc.to_uppercase());
        assert!(!log.add(12, &other, &doc, &doc_upper, 50, 9, None));
        let list = log.list();
        assert_eq!(list.len(), 2);
        let r = &list[0];
        assert_eq!((r.bytes, r.count, r.first, r.last, r.pid, r.flagged), (500, 2, 3, 5, 11, true));
        assert!(!list[1].flagged);
        for i in 0..MAX_PAIRS {
            let p: Arc<str> = Arc::from(format!(r"C:\D\{}", i));
            log.add(1, &other, &p, &p, 1, 1, None);
        }
        assert_eq!(log.len(), MAX_PAIRS);
        assert!(log.lost() > 0);
    }

    /// Only the programs the filter shows: none when it shows all of them.
    #[test]
    fn programs_whose_reads_are_kept() {
        let log = ReadLog::new();
        assert!(!log.keeps(r"C:\App\app.exe", 1));
        log.set_programs(&ProgramFilter::parse("-svchost.exe"));
        assert!(!log.keeps(r"C:\App\app.exe", 1));
        let v = log.programs_version();
        log.set_programs(&ProgramFilter::parse("app.exe, -svchost.exe"));
        assert!(log.programs_version() > v);
        assert!(log.keeps(r"C:\App\app.exe", 1));
        assert!(!log.keeps(r"C:\Windows\System32\svchost.exe", 2));
    }
}
