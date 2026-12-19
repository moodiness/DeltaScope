//! WSL distributions: the Linux systems installed with the Windows Subsystem for Linux. Their
//! files and programs are out of sight of Windows' antivirus and of the other categories, and
//! malware uses them to hide (MITRE ATT&CK T1202).
//!
//! The distributions are read from the registry of each account,
//! `Software\Microsoft\Windows\CurrentVersion\Lxss\{GUID}`: name, WSL version, folder, state,
//! default user, package and flags, and for WSL 2 the size and date of its virtual disk
//! (ext4.vhdx). The current account's always; as administrator, those of the other accounts
//! whose registry is loaded (signed in), and without administrator rights an item says the other
//! accounts were not read.
//!
//! Optionally ("Read the files of WSL distributions", off by default, since reading them starts
//! the distributions), the places Linux uses to start programs are read through
//! `\\wsl.localhost\<name>\` (or `\\wsl$\<name>\`), for the current account's distributions:
//! cron jobs, systemd units, init scripts, the scripts run at sign-in, ld.so.preload, accounts,
//! sudo rules and the SSH keys allowed to sign in. One item per file with its size, modification
//! time and SHA-256 (links by their target). Files the distribution does not let Windows read
//! keep "(could not be read)".

use std::cell::Cell;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_USERS};

use crate::model::{Change, ChangeKind, SysItem, SEP, UNREADABLE};
use crate::win::{self, RegKey};

/// Where each account's distributions are registered.
const LXSS: &str = r"Software\Microsoft\Windows\CurrentVersion\Lxss";
/// Files of one distribution recorded at most.
const MAX_FILES: usize = 2_000;
/// Files larger than this are listed without their SHA-256.
const MAX_HASHED: u64 = 4 << 20;
/// Folder levels below /etc/systemd/system.
const MAX_DEPTH: usize = 4;
/// Longest wait for one distribution's files (it may have to start first).
const DISTRIBUTION_TIMEOUT: Duration = Duration::from_secs(90);

pub const DISTRIBUTION: &str = "Distribution";
pub const ACCOUNT: &str = super::recent::ACCOUNT;
/// The Linux path of a file item ("/etc/crontab").
pub const FILE: &str = "File";
pub const SIZE: &str = "Size";
pub const MODIFIED: &str = "Modified";
pub const SHA256: &str = "SHA-256";
pub const LINK: &str = "Link to";
pub const KIND: &str = "Kind";
pub const DEFAULT_UID: &str = "Default user ID";

/// Single files read in each distribution.
const FILES: &[&str] = &[
    "/etc/crontab",
    "/etc/rc.local",
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/ld.so.preload",
    "/etc/passwd",
    "/etc/sudoers",
    "/root/.bashrc",
    "/root/.profile",
    "/root/.ssh/authorized_keys",
];
/// Folders whose files are read (one level), besides every /etc/cron.* folder.
const FOLDERS: &[&str] = &["/etc/init.d", "/etc/profile.d", "/etc/sudoers.d", "/var/spool/cron/crontabs"];
/// Folder read with its subfolders.
const SYSTEMD: &str = "/etc/systemd/system";
/// Files read in each home folder (/home/<user>/...).
const HOME_FILES: &[&str] = &[".bashrc", ".profile", ".ssh/authorized_keys"];

thread_local! {
    static READ_FILES: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` (a scan of system items, on this thread) with the files of the distributions read or
/// not: an option of snapshots only, never of the live monitor nor of the security check.
pub fn with_files<R>(read: bool, f: impl FnOnce() -> R) -> R {
    let before = READ_FILES.with(|c| c.replace(read));
    let r = f();
    READ_FILES.with(|c| c.set(before));
    r
}

/// A distribution as the registry describes it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Distribution {
    pub name: String,
    pub version: u32,
    pub folder: String,
    pub state: Option<u32>,
    pub default_uid: Option<u32>,
    pub package: String,
    pub flags: Option<u32>,
    pub vhd: String,
}

/// Every distribution, and with the option, their files.
pub fn items() -> Vec<SysItem> {
    let current = super::recent::current_account();
    let mut out = Vec::new();
    let mut mine = Vec::new();
    if let Some(k) = RegKey::open(HKEY_CURRENT_USER, LXSS) {
        for d in read_key(&k) {
            out.push(distribution_item(&d, &current, None));
            mine.push(d);
        }
    }
    if win::is_admin() {
        let own = super::exec_traces::current_user_sid().unwrap_or_default();
        if let Some(users) = RegKey::open(HKEY_USERS, "") {
            for sid in users.subkeys() {
                let user = sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-");
                if !user || sid.to_ascii_lowercase().ends_with("_classes") || sid.eq_ignore_ascii_case(&own) {
                    continue;
                }
                let Some(k) = users.open_sub(&format!(r"{}\{}", sid, LXSS)) else { continue };
                let account = super::policies::account_name(&sid).unwrap_or(sid);
                for d in read_key(&k) {
                    out.push(distribution_item(&d, &account, Some(&account)));
                }
            }
        }
    } else {
        out.push(super::recent::other_accounts_not_read("wsl", "WSL distributions"));
    }
    if READ_FILES.with(|c| c.get()) {
        for d in mine.iter().filter(|d| d.state.is_none_or(|s| s == 1)) {
            out.extend(distribution_files(&d.name, &current));
        }
    }
    out
}

/// The distributions registered under an Lxss key.
fn read_key(k: &RegKey) -> Vec<Distribution> {
    let mut v = Vec::new();
    for guid in k.subkeys() {
        let Some(d) = k.open_sub(&guid) else { continue };
        let Some(name) = d.string("DistributionName").filter(|n| !n.trim().is_empty()) else { continue };
        v.push(Distribution {
            name: name.trim().to_string(),
            version: d.dword("Version").unwrap_or(1),
            folder: d.string("BasePath").unwrap_or_default(),
            state: d.dword("State"),
            default_uid: d.dword("DefaultUid"),
            package: d.string("PackageFamilyName").unwrap_or_default(),
            flags: d.dword("Flags"),
            vhd: d.string("VhdFileName").unwrap_or_default(),
        });
    }
    v
}

/// "\\?\C:\Users\..." -> "C:\Users\...".
fn plain_path(p: &str) -> String {
    let p = win::expand_env(p.trim());
    match p.strip_prefix(r"\\?\") {
        Some(r) => match r.strip_prefix(r"UNC\") {
            Some(u) => format!(r"\\{}", u),
            None => r.to_string(),
        },
        None => p,
    }
}

fn state_text(s: u32) -> String {
    match s {
        1 => "installed".into(),
        2 => "being installed".into(),
        3 => "being removed".into(),
        4 => "being converted".into(),
        n => format!("state {}", n),
    }
}

/// The flags of a distribution in words: "7 (runs Windows programs, adds the Windows PATH, mounts
/// the Windows drives)".
fn flags_text(f: u32) -> String {
    let mut v = Vec::new();
    if f & 1 != 0 {
        v.push("runs Windows programs");
    }
    if f & 2 != 0 {
        v.push("adds the Windows PATH");
    }
    if f & 4 != 0 {
        v.push("mounts the Windows drives");
    }
    if f & 8 != 0 {
        v.push("WSL 2");
    }
    if v.is_empty() {
        f.to_string()
    } else {
        format!("{} ({})", f, v.join(", "))
    }
}

/// The item of a distribution: keyed by its name, or "<account> > <name>" for another account's.
pub fn distribution_item(d: &Distribution, account: &str, other: Option<&str>) -> SysItem {
    let key = match other {
        Some(a) => format!("{}{}{}", a, SEP, d.name),
        None => d.name.clone(),
    };
    let mut it = SysItem::new("wsl", key);
    it.set(DISTRIBUTION, d.name.as_str());
    it.set("Version", format!("WSL {}", d.version));
    let folder = plain_path(&d.folder);
    it.set("Folder", folder.as_str());
    if let Some(s) = d.state {
        it.set("State", state_text(s));
    }
    if let Some(u) = d.default_uid {
        it.set(DEFAULT_UID, if u == 0 { "0 (root)".to_string() } else { u.to_string() });
    }
    it.set("Package", d.package.as_str());
    if let Some(f) = d.flags {
        it.set("Flags", flags_text(f));
    }
    if d.version >= 2 && !folder.is_empty() {
        let vhd = Path::new(&folder).join(if d.vhd.is_empty() { "ext4.vhdx" } else { d.vhd.as_str() });
        it.set("Disk", vhd.to_string_lossy());
        if let Ok(m) = std::fs::metadata(&vhd) {
            it.set("Disk size", crate::text::size(m.len()));
            if let Some(t) = m.modified().ok().and_then(filetime) {
                it.set("Disk modified", win::format_filetime(t));
            }
        }
    }
    it.set(ACCOUNT, account);
    it
}

fn filetime(t: std::time::SystemTime) -> Option<u64> {
    let d = t.duration_since(UNIX_EPOCH).ok()?;
    Some((d.as_secs() + 11_644_473_600) * 10_000_000 + d.subsec_nanos() as u64 / 100)
}

/// One file of a distribution, as read through the network share WSL gives.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LinuxFile {
    /// "/etc/crontab"
    pub path: String,
    pub size: Option<u64>,
    /// FILETIME (UTC)
    pub modified: Option<u64>,
    pub sha256: Option<String>,
    /// Target of a symbolic link ("/lib/systemd/system/ssh.service")
    pub link: Option<String>,
    /// Could not be read (permissions of the default user)
    pub unreadable: bool,
}

/// The files of one distribution, read on another thread: a distribution that does not answer
/// gives one item saying so.
fn distribution_files(name: &str, account: &str) -> Vec<SysItem> {
    let (tx, rx) = std::sync::mpsc::channel();
    let owned = name.to_string();
    let spawned = std::thread::Builder::new().name("WSL files".into()).spawn(move || {
        let roots = [format!(r"\\wsl.localhost\{}\", owned), format!(r"\\wsl$\{}\", owned)];
        let found = roots.iter().map(PathBuf::from).find(|r| r.join("etc").is_dir());
        let _ = tx.send(found.map(|r| collect(&r)));
    });
    let started = Instant::now();
    let result = match spawned {
        Ok(_) => rx.recv_timeout(DISTRIBUTION_TIMEOUT).map_err(|_| format!("no answer within {} s", DISTRIBUTION_TIMEOUT.as_secs())),
        Err(e) => Err(e.to_string()),
    };
    let marker = |why: String| {
        let mut it = SysItem::new("wsl", format!("{}{}Files {}", name, SEP, UNREADABLE));
        it.set(DISTRIBUTION, name);
        it.set("Reason", why);
        it.set(ACCOUNT, account);
        vec![it]
    };
    match result {
        Ok(Some(files)) => files.iter().map(|f| file_item(name, f, account)).collect(),
        Ok(None) => marker(format!("\\\\wsl.localhost\\{} could not be opened (after {:.0?})", name, started.elapsed())),
        Err(e) => marker(e),
    }
}

/// The persistence files of a distribution whose root is `root` (`\\wsl.localhost\Ubuntu\`, or
/// any folder laid out the same way).
pub fn collect(root: &Path) -> Vec<LinuxFile> {
    let mut out = Vec::new();
    let at = |linux: &str| root.join(linux.trim_start_matches('/').replace('/', "\\"));
    for f in FILES {
        if let Some(lf) = read_file(&at(f), f, true) {
            out.push(lf);
        }
    }
    let mut folders: Vec<String> = FOLDERS.iter().map(|s| s.to_string()).collect();
    if let Ok(rd) = std::fs::read_dir(at("/etc")) {
        let mut cron: Vec<String> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("cron."))
            .map(|n| format!("/etc/{}", n))
            .collect();
        cron.sort();
        folders.extend(cron);
    }
    for dir in &folders {
        walk(&at(dir), dir, 0, &mut out);
    }
    walk(&at(SYSTEMD), SYSTEMD, MAX_DEPTH, &mut out);
    if let Ok(rd) = std::fs::read_dir(at("/home")) {
        let mut homes: Vec<String> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        homes.sort();
        for h in homes {
            for f in HOME_FILES {
                let linux = format!("/home/{}/{}", h, f);
                if let Some(lf) = read_file(&at(&linux), &linux, false) {
                    out.push(lf);
                }
            }
        }
    }
    out.truncate(MAX_FILES);
    out
}

/// The files of a folder, and those of its subfolders down to `depth` levels. A folder that
/// cannot be listed is one entry, marked unreadable.
fn walk(dir: &Path, linux: &str, depth: usize, out: &mut Vec<LinuxFile>) {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            out.push(LinuxFile { path: format!("{}/", linux), unreadable: true, ..Default::default() });
            return;
        }
    };
    let mut entries: Vec<(String, PathBuf, bool)> = rd
        .flatten()
        .map(|e| {
            let dir = e.file_type().is_ok_and(|t| t.is_dir());
            (e.file_name().to_string_lossy().to_string(), e.path(), dir)
        })
        .collect();
    entries.sort();
    for (name, path, is_dir) in entries {
        if out.len() >= MAX_FILES {
            return;
        }
        let child = format!("{}/{}", linux, name);
        if is_dir {
            if depth > 0 {
                walk(&path, &child, depth - 1, out);
            }
        } else if let Some(f) = read_file(&path, &child, false) {
            out.push(f);
        }
    }
}

/// Size, time and SHA-256 of one file, or the target of a link. None when it does not exist (or
/// is a folder). `report_denied`: a file that cannot even be looked at is still listed.
fn read_file(path: &Path, linux: &str, report_denied: bool) -> Option<LinuxFile> {
    let mut f = LinuxFile { path: linux.to_string(), ..Default::default() };
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || !report_denied => return None,
        Err(_) => {
            f.unreadable = true;
            return Some(f);
        }
    };
    if meta.file_type().is_symlink() {
        f.link = Some(std::fs::read_link(path).map(|t| t.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| UNREADABLE.into()));
        return Some(f);
    }
    if meta.is_dir() {
        return None;
    }
    f.size = Some(meta.len());
    f.modified = meta.modified().ok().and_then(filetime);
    if meta.len() <= MAX_HASHED {
        f.sha256 = hash(path);
        f.unreadable = f.sha256.is_none();
    }
    Some(f)
}

fn hash(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 || total > MAX_HASHED {
            break;
        }
        total += n as u64;
        h.update(&buf[..n]);
    }
    Some(h.finalize().iter().map(|b| format!("{:02x}", b)).collect())
}

/// What a file is for, from its Linux path.
pub fn file_kind(path: &str) -> &'static str {
    if path.starts_with("/etc/cron") || path.starts_with("/var/spool/cron/") {
        "cron job"
    } else if path.starts_with("/etc/systemd/") {
        "systemd unit"
    } else if path.starts_with("/etc/init.d/") || path == "/etc/rc.local" {
        "startup script"
    } else if path == "/etc/ld.so.preload" {
        "library loaded into every program"
    } else if path.ends_with("/.ssh/authorized_keys") {
        "SSH keys allowed to sign in"
    } else if path.starts_with("/etc/sudoers") {
        "administrator rights (sudo)"
    } else if path == "/etc/passwd" {
        "accounts"
    } else {
        "script run at sign-in"
    }
}

pub fn file_item(distribution: &str, f: &LinuxFile, account: &str) -> SysItem {
    let mut it = SysItem::new("wsl", format!("{}{}{}", distribution, SEP, f.path));
    it.set(DISTRIBUTION, distribution);
    it.set(FILE, f.path.as_str());
    it.set(KIND, file_kind(&f.path));
    if let Some(l) = &f.link {
        it.set(LINK, l.as_str());
    } else if f.unreadable && f.size.is_none() {
        it.set(SIZE, UNREADABLE);
    } else {
        if let Some(s) = f.size {
            it.set(SIZE, format!("{} bytes", s));
        }
        if let Some(t) = f.modified {
            it.set(MODIFIED, win::format_filetime(t));
        }
        match (&f.sha256, f.size) {
            (Some(h), _) => it.set(SHA256, h.as_str()),
            (None, Some(s)) if s > MAX_HASHED => it.set(SHA256, format!("(not read: larger than {})", crate::text::size(MAX_HASHED))),
            _ => it.set(SHA256, UNREADABLE),
        }
    }
    it.set(ACCOUNT, account);
    it
}

fn is_file_item(it: &SysItem) -> bool {
    it.get(FILE).is_some() || (it.key.contains(SEP) && it.key.ends_with(UNREADABLE) && it.key.contains("Files "))
}

fn is_distribution_item(it: &SysItem) -> bool {
    it.category == "wsl" && it.get("Version").is_some()
}

/// The distributions added in a comparison (their name, lower case): the files of a new
/// distribution are not points of interest one by one, the distribution is.
pub fn added_distributions(changes: &[Change]) -> Vec<String> {
    changes
        .iter()
        .filter(|c| c.category == "wsl" && c.kind == ChangeKind::Added)
        .filter_map(|c| c.new_item.as_ref())
        .filter(|it| is_distribution_item(it))
        .filter_map(|it| it.get(DISTRIBUTION).map(str::to_lowercase))
        .collect()
}

/// Why a change deserves a look: a new distribution, one that now starts as root, a new or
/// changed persistence file (except in a distribution new in the same comparison).
pub fn change_reason(c: &Change, new_distributions: &[String]) -> Option<&'static str> {
    let it = c.new_item.as_ref()?;
    if c.kind == ChangeKind::Deleted || it.key.ends_with(UNREADABLE) {
        return None;
    }
    if is_distribution_item(it) {
        return match c.kind {
            ChangeKind::Added => Some("New WSL distribution: a Linux system inside Windows, whose files and programs Windows' antivirus does not see"),
            _ if c.props.iter().any(|p| p.name == DEFAULT_UID && p.after.starts_with("0 ")) => {
                Some("A WSL distribution now starts as root (its administrator)")
            }
            _ => None,
        };
    }
    let path = it.get(FILE)?;
    if it.get(DISTRIBUTION).is_some_and(|d| new_distributions.contains(&d.to_lowercase())) {
        return None;
    }
    Some(match file_kind(path) {
        "cron job" => "New or changed scheduled job (cron) in a WSL distribution",
        "systemd unit" => "New or changed service (systemd unit) in a WSL distribution",
        "startup script" => "New or changed startup script in a WSL distribution",
        "library loaded into every program" => "New or changed library loaded into every program of a WSL distribution (ld.so.preload)",
        "SSH keys allowed to sign in" => "New or changed SSH key allowed to sign in to a WSL distribution",
        "administrator rights (sudo)" => "Administrator rights (sudo) changed in a WSL distribution",
        "accounts" => "Accounts of a WSL distribution changed",
        _ => "New or changed script run at each sign-in to a WSL distribution",
    })
}

/// Why an item that is simply present deserves a look (security check): a library loaded into
/// every program of a distribution, which Linux systems rarely use.
pub fn audit_reason(it: &SysItem) -> Option<&'static str> {
    let loaded = it.get(FILE) == Some("/etc/ld.so.preload") && it.get(SIZE).is_some_and(|s| s != "0 bytes" && s != UNREADABLE);
    loaded.then_some("A library is loaded into every program of a WSL distribution (ld.so.preload, rarely used and a known way to hide malware)")
}

/// When only one of two snapshots read the files of a distribution that both have (the option
/// was off, or the distribution did not answer), its files are left out of both. Returns the
/// names of those distributions.
pub fn drop_unread_files(sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> Vec<String> {
    let names = |v: &[SysItem]| -> Vec<String> {
        v.iter().filter(|i| is_distribution_item(i) && !i.key.contains(SEP)).filter_map(|i| i.get(DISTRIBUTION).map(str::to_lowercase)).collect()
    };
    let read = |v: &[SysItem], d: &str| {
        v.iter().any(|i| i.category == "wsl" && i.get(FILE).is_some() && i.get(DISTRIBUTION).is_some_and(|x| x.eq_ignore_ascii_case(d)))
    };
    let both: Vec<String> = names(sa).into_iter().filter(|n| names(sb).contains(n)).collect();
    let mut dropped = Vec::new();
    for d in both {
        if read(sa, &d) == read(sb, &d) {
            continue;
        }
        let shown = sa.iter().find(|i| is_distribution_item(i) && i.get(DISTRIBUTION).is_some_and(|x| x.eq_ignore_ascii_case(&d))).and_then(|i| i.get(DISTRIBUTION)).unwrap_or(&d).to_string();
        for v in [&mut *sa, &mut *sb] {
            v.retain(|i| i.category != "wsl" || !is_file_item(i) || !i.get(DISTRIBUTION).is_some_and(|x| x.eq_ignore_ascii_case(&d)));
        }
        dropped.push(shown);
    }
    dropped
}

/// What to do by hand to undo a new distribution.
pub fn undo_note(c: &Change) -> Option<String> {
    let it = c.new_item.as_ref()?;
    (c.kind == ChangeKind::Added && is_distribution_item(it) && !it.key.contains(SEP)).then(|| {
        format!("WSL distributions: {} was added: remove it with wsl --unregister \"{}\" (this deletes its files)", c.path, it.get(DISTRIBUTION).unwrap_or(&c.path))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::PropDiff;

    fn ubuntu() -> Distribution {
        Distribution {
            name: "Ubuntu".into(),
            version: 2,
            folder: r"\\?\C:\Users\Bob\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc\LocalState".into(),
            state: Some(1),
            default_uid: Some(1000),
            package: "CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc".into(),
            flags: Some(15),
            vhd: "ext4.vhdx".into(),
        }
    }

    #[test]
    fn distributions_become_items() {
        let it = distribution_item(&ubuntu(), "Bob", None);
        assert_eq!(it.key, "Ubuntu");
        assert_eq!(it.get("Version"), Some("WSL 2"));
        assert_eq!(it.get("Folder"), Some(r"C:\Users\Bob\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc\LocalState"));
        assert_eq!(it.get("Flags"), Some("15 (runs Windows programs, adds the Windows PATH, mounts the Windows drives, WSL 2)"));
        assert_eq!(it.get(DEFAULT_UID), Some("1000"));
        assert_eq!(it.get("State"), Some("installed"));
        assert!(it.get("Disk").is_some_and(|d| d.ends_with(r"LocalState\ext4.vhdx")));
        assert_eq!(it.get(ACCOUNT), Some("Bob"));
        let other = distribution_item(&ubuntu(), "Alice", Some("Alice"));
        assert_eq!(other.key, "Alice > Ubuntu");
        assert_eq!(plain_path(r"\\?\UNC\server\share\wsl"), r"\\server\share\wsl");
        assert!(crate::rules::is_volatile("wsl", "Disk size") && crate::rules::is_volatile("wsl", "Disk modified"));
    }

    #[test]
    fn registry_is_decoded() {
        // A distribution registered in a key of this account, read back
        let sub = format!(r"Software\DeltaScope-test-{}\Lxss", std::process::id());
        let w = win::wide(&sub);
        unsafe {
            use windows_sys::Win32::System::Registry::{RegCreateKeyW, RegDeleteTreeW, RegSetValueExW, HKEY, REG_DWORD, REG_SZ};
            let mut k: HKEY = std::ptr::null_mut();
            assert_eq!(RegCreateKeyW(HKEY_CURRENT_USER, win::wide(&format!(r"{}\{{01234567-89AB-CDEF-0123-456789ABCDEF}}", sub)).as_ptr(), &mut k), 0);
            let set_sz = |name: &str, v: &str| {
                let d = win::wide(v);
                RegSetValueExW(k, win::wide(name).as_ptr(), 0, REG_SZ, d.as_ptr() as *const u8, (d.len() * 2) as u32)
            };
            let set_dw = |name: &str, v: u32| RegSetValueExW(k, win::wide(name).as_ptr(), 0, REG_DWORD, &v as *const u32 as *const u8, 4);
            set_sz("DistributionName", "Ubuntu");
            set_sz("BasePath", r"\\?\C:\Users\Bob\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc\LocalState");
            set_sz("PackageFamilyName", "CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc");
            set_sz("VhdFileName", "ext4.vhdx");
            set_dw("Version", 2);
            set_dw("State", 1);
            set_dw("DefaultUid", 1000);
            set_dw("Flags", 15);
            windows_sys::Win32::System::Registry::RegCloseKey(k);
            let read = RegKey::open(HKEY_CURRENT_USER, &sub).map(|k| read_key(&k)).unwrap_or_default();
            RegDeleteTreeW(HKEY_CURRENT_USER, win::wide(&sub.replace(r"\Lxss", "")).as_ptr());
            let _ = w;
            assert_eq!(read, vec![ubuntu()]);
        }
    }

    /// A folder laid out as a Linux system: the persistence files are found, the rest is not.
    #[test]
    fn persistence_files_are_found() {
        let root = std::env::temp_dir().join(format!("DeltaScope-wsl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let write = |linux: &str, text: &str| {
            let p = root.join(linux.trim_start_matches('/').replace('/', "\\"));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        write("/etc/crontab", "* * * * * root /tmp/x\n");
        write("/etc/cron.d/backdoor", "@reboot root /tmp/x\n");
        write("/etc/cron.daily/logrotate", "#!/bin/sh\n");
        write("/etc/systemd/system/evil.service", "[Service]\nExecStart=/tmp/x\n");
        write("/etc/systemd/system/multi-user.target.wants/evil.service", "[Service]\n");
        write("/etc/ld.so.preload", "/lib/libhide.so\n");
        write("/etc/profile.d/x.sh", "export A=1\n");
        write("/home/bob/.bashrc", "alias ls=ls\n");
        write("/home/bob/.ssh/authorized_keys", "ssh-ed25519 AAAA\n");
        write("/home/bob/notes.txt", "not read\n");
        write("/etc/hostname", "not read\n");
        let files = collect(&root);
        let paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            paths,
            vec![
                "/etc/crontab",
                "/etc/ld.so.preload",
                "/etc/profile.d/x.sh",
                "/etc/cron.d/backdoor",
                "/etc/cron.daily/logrotate",
                "/etc/systemd/system/evil.service",
                "/etc/systemd/system/multi-user.target.wants/evil.service",
                "/home/bob/.bashrc",
                "/home/bob/.ssh/authorized_keys",
            ]
        );
        let crontab = &files[0];
        assert_eq!(crontab.size, Some(22));
        assert_eq!(crontab.sha256.as_deref().map(str::len), Some(64));
        assert!(crontab.modified.is_some());
        let it = file_item("Ubuntu", crontab, "Bob");
        assert_eq!(it.key, "Ubuntu > /etc/crontab");
        assert_eq!(it.get(KIND), Some("cron job"));
        assert_eq!(it.get(SIZE), Some("22 bytes"));
        // Present: only ld.so.preload is flagged
        let present = |f: &LinuxFile| crate::compare::sys_change(&file_item("Ubuntu", f, "Bob"), ChangeKind::Added);
        let flagged: Vec<&str> = files.iter().filter(|f| crate::rules::audit_reason(&present(f)).is_some()).map(|f| f.path.as_str()).collect();
        assert_eq!(flagged, vec!["/etc/ld.so.preload"]);
    }

    #[test]
    fn points_of_interest() {
        let d = distribution_item(&ubuntu(), "Bob", None);
        let f = LinuxFile { path: "/etc/cron.d/backdoor".into(), size: Some(20), modified: Some(133_000_000_000_000_000), sha256: Some("ab".repeat(32)), ..Default::default() };
        let file = file_item("Ubuntu", &f, "Bob");
        let added = |it: &SysItem| crate::compare::sys_change(it, ChangeKind::Added);
        // A new distribution is flagged, not each of its files
        let mut v = vec![added(&d), added(&file)];
        crate::compare::classify(&mut v);
        assert!(v[0].sensitive && !v[1].sensitive);
        // A new file in a known distribution is flagged, and a changed one
        let mut v = vec![added(&file)];
        crate::compare::classify(&mut v);
        assert!(v[0].reason.contains("cron"));
        let mut changed = Change::new("wsl", ChangeKind::Modified, file.key.clone());
        changed.props.push(PropDiff { name: SHA256.into(), before: "00".repeat(32), after: "ab".repeat(32) });
        changed.new_item = Some(file.clone());
        assert!(change_reason(&changed, &[]).is_some());
        // Starting as root
        let mut root = Change::new("wsl", ChangeKind::Modified, "Ubuntu");
        root.props.push(PropDiff { name: DEFAULT_UID.into(), before: "1000".into(), after: "0 (root)".into() });
        root.new_item = Some(d.clone());
        assert!(change_reason(&root, &[]).is_some());
        let mut disk = Change::new("wsl", ChangeKind::Modified, "Ubuntu");
        disk.props.push(PropDiff { name: "Disk size".into(), before: "1 GB".into(), after: "2 GB".into() });
        disk.new_item = Some(d.clone());
        assert!(change_reason(&disk, &[]).is_none());
        // Present: a distribution alone is not flagged
        assert!(crate::rules::audit_reason(&added(&d)).is_none());
        assert!(undo_note(&added(&d)).is_some_and(|n| n.contains("wsl --unregister \"Ubuntu\"")));
    }

    #[test]
    fn files_read_on_one_side_only_are_left_out() {
        let d = distribution_item(&ubuntu(), "Bob", None);
        let f = LinuxFile { path: "/etc/crontab".into(), size: Some(1), sha256: Some("00".repeat(32)), ..Default::default() };
        let file = file_item("Ubuntu", &f, "Bob");
        let mut a = vec![d.clone()];
        let mut b = vec![d.clone(), file.clone()];
        assert_eq!(drop_unread_files(&mut a, &mut b), vec!["Ubuntu".to_string()]);
        assert_eq!(b.len(), 1);
        // Read on both sides: compared
        let mut a = vec![d.clone(), file.clone()];
        let mut b = vec![d.clone(), file.clone()];
        assert!(drop_unread_files(&mut a, &mut b).is_empty());
        // A new distribution keeps its files
        let mut a = vec![];
        let mut b = vec![d.clone(), file];
        assert!(drop_unread_files(&mut a, &mut b).is_empty() && b.len() == 2);
    }

    /// The distributions of this PC (counts only). GitHub's machines have none.
    #[test]
    fn distributions_of_this_pc() {
        let t = Instant::now();
        let items = items();
        let distributions = items.iter().filter(|i| is_distribution_item(i)).count();
        println!("{} WSL distributions, {} items, in {:.2?}", distributions, items.len(), t.elapsed());
        assert!(items.iter().all(|i| i.get(FILE).is_none()), "files are read only when asked");
    }

    /// With a distribution installed: its files are read through \\wsl.localhost (counts only).
    #[test]
    #[ignore = "needs a WSL distribution, and starts it"]
    fn distribution_files_of_this_pc() {
        let t = Instant::now();
        let items = with_files(true, items);
        let distributions = items.iter().filter(|i| is_distribution_item(i)).count();
        let files: Vec<&SysItem> = items.iter().filter(|i| i.get(FILE).is_some()).collect();
        let unread = files.iter().filter(|i| i.get(SHA256) == Some(UNREADABLE) || i.get(SIZE) == Some(UNREADABLE)).count();
        let links = files.iter().filter(|i| i.get(LINK).is_some()).count();
        let markers: Vec<Option<&str>> = items.iter().filter(|i| i.key.ends_with(&format!("Files {}", UNREADABLE))).map(|i| i.get("Reason")).collect();
        println!("{} distributions, {} files ({} links, {} could not be read), not answered: {:?}, in {:.2?}", distributions, files.len(), links, unread, markers, t.elapsed());
        for kind in ["cron job", "systemd unit", "startup script", "script run at sign-in", "accounts", "administrator rights (sudo)", "SSH keys allowed to sign in"] {
            println!("  {}: {}", kind, files.iter().filter(|i| i.get(KIND) == Some(kind)).count());
        }
        assert!(distributions > 0 && !files.is_empty());
        assert!(files.iter().any(|i| i.get(FILE) == Some("/etc/passwd") && i.get(SHA256).is_some_and(|h| h.len() == 64)));
    }
}
