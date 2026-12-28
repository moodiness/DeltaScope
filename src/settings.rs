//! Portable storage: next to the executable when that folder is writable, otherwise in
//! Documents\DeltaScope, unless the command line gives the folder (`--data <folder>`). Holds the
//! snapshots, the user's noise rules and the settings.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::model::SnapshotHeader;
use crate::snapshot::SnapshotReader;

pub const APP_NAME: &str = "DeltaScope";
/// The command-line option that gives the folder of the data, followed by the folder: the copy of
/// DeltaScope that starts with Windows with administrator rights keeps the data of the copy the
/// user runs.
pub const DATA_ARG: &str = "--data";

/// A folder Windows knows (Documents, Program Files...).
fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
    unsafe {
        let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
        if SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p) != 0 || p.is_null() {
            return None;
        }
        let s = crate::win::from_wide_ptr(p);
        CoTaskMemFree(p as *const std::ffi::c_void);
        Some(PathBuf::from(s))
    }
}

pub(crate) fn documents_dir() -> PathBuf {
    known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Documents)
        .unwrap_or_else(|| PathBuf::from(std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Public".into())).join("Documents"))
}

/// "C:\Program Files": only administrators can change what is in it.
pub(crate) fn program_files_dir() -> PathBuf {
    known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
}

/// Takes the data folder option out of the command line, and returns the folder.
pub fn take_data_arg(args: &mut Vec<String>) -> Option<String> {
    let i = args.iter().position(|a| a == DATA_ARG)?;
    let dir = args.get(i + 1).cloned();
    args.drain(i..(i + 2).min(args.len()));
    dir
}

pub fn data_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        if let Some(d) = take_data_arg(&mut args).filter(|d| !d.is_empty()) {
            let d = PathBuf::from(d);
            let _ = fs::create_dir_all(&d);
            return d;
        }
        if let Some(exe_dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf())) {
            let probe = exe_dir.join(format!(".write-test-{}", std::process::id()));
            if fs::write(&probe, b"").is_ok() {
                let _ = fs::remove_file(&probe);
                return exe_dir;
            }
        }
        let d = documents_dir().join(APP_NAME);
        let _ = fs::create_dir_all(&d);
        d
    })
}

pub fn snapshot_dir() -> String {
    data_dir().join("Snapshots").to_string_lossy().to_string()
}

pub fn noise_file() -> PathBuf {
    data_dir().join("custom-noise-rules.txt")
}

/// The user's alert rules: the changes they match are points of interest.
pub fn alert_file() -> PathBuf {
    data_dir().join("alert-rules.txt")
}

const ALERT_FILE_HEADER: &str = "# Your own alert rules: one path pattern per line. A change that matches one is a point of interest:\r\n\
# the window shows it in color with the rule it matches, and the background watch notifies it at once.\r\n\
#   *   any name on one level        e.g.  C:\\Users\\*\\Documents\\Contracts\r\n\
#   **  any number of levels         e.g.  D:\\**\\*.kdbx\r\n\
#   ?   one character                e.g.  HKLM\\SYSTEM\\ControlSet00?\\Services\\MyService\r\n\
# A pattern also covers everything below it. End it with $ to match that exact path only.\r\n\
# Registry patterns start with HKLM, HKCU or HKU (HKCU also covers the other accounts' keys).\r\n\
# The rules apply a few seconds after you save this file.\r\n";

/// The lines of the alert rules file (made, with its explanations, when missing).
pub fn load_alert_patterns() -> Vec<String> {
    let f = alert_file();
    if !f.exists() {
        let _ = fs::write(&f, ALERT_FILE_HEADER);
    }
    fs::read_to_string(&f).map(|t| t.lines().map(|l| l.to_string()).collect()).unwrap_or_default()
}

fn ini_file() -> PathBuf {
    data_dir().join("settings.ini")
}

/// Appends a line to error.log next to the data.
pub fn log(text: &str) {
    let line = format!("{} {}\r\n", crate::win::format_filetime(crate::win::filetime_now()), text);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(data_dir().join("error.log")) {
        let _ = f.write_all(line.as_bytes());
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    /// Snapshots read the files of every fixed drive (the ones there at the time), not `roots`.
    pub all_drives: bool,
    pub roots: Vec<String>,
    pub registry: bool,
    pub system: bool,
    pub signatures: bool,
    pub prefer_mft: bool,
    /// Snapshots taken as administrator also read the EFI system partition, which has no drive letter.
    pub efi: bool,
    pub hide_noise: bool,
    /// Live monitor: also watch these categories
    pub live_files: bool,
    pub live_registry: bool,
    pub live_system: bool,
    /// Live monitor: follow the network activity of each program
    pub live_network: bool,
    /// Live monitor: follow the files read (the program filter's programs, sensitive files)
    pub live_reads: bool,
    pub id_alerts: crate::id_access::Alerts,
    /// Make a shadow copy of the drives with each snapshot (administrators only).
    pub shadow_copies: bool,
    /// Snapshots read the persistence files of the WSL distributions (which starts them).
    pub wsl_files: bool,
    /// Live monitor: keep copies of new files.
    pub vault_added: bool,
    /// Live monitor: files kept each time they appear or change (patterns).
    pub vault_patterns: Vec<String>,
    /// Watching in the background: notify points of interest.
    pub bg_notify: bool,
    /// Watching in the background: a snapshot each day.
    pub bg_snapshots: bool,
    /// Check for a new version of DeltaScope at start, once a day: None until the user answered.
    pub update_check: Option<bool>,
    /// When it was last checked (FILETIME), and the latest version found then ("1.3.0").
    pub update_checked: u64,
    pub update_latest: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            all_drives: true,
            roots: vec![crate::scan::system_drive()],
            registry: true,
            system: true,
            signatures: true,
            prefer_mft: true,
            efi: true,
            hide_noise: true,
            live_files: true,
            live_registry: true,
            live_system: true,
            live_network: true,
            live_reads: false,
            id_alerts: Default::default(),
            shadow_copies: false,
            wsl_files: false,
            vault_added: true,
            vault_patterns: Vec::new(),
            bg_notify: true,
            bg_snapshots: true,
            update_check: None,
            update_checked: 0,
            update_latest: String::new(),
        }
    }
}

impl Settings {
    /// What the live monitor keeps copies of.
    pub fn vault(&self) -> crate::vault::VaultOptions {
        crate::vault::VaultOptions { added: self.vault_added, patterns: self.vault_patterns.clone(), ..Default::default() }
    }

    pub fn load() -> Settings {
        let mut s = Settings::default();
        let Ok(text) = fs::read_to_string(ini_file()) else {
            return s;
        };
        let mut roots = Vec::new();
        let mut all_drives = None;
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let (k, v) = (k.trim(), v.trim());
            let b = v == "1";
            match k {
                "root" => roots.push(v.to_string()),
                "all_drives" => all_drives = Some(b),
                "registry" => s.registry = b,
                "system" => s.system = b,
                "signatures" => s.signatures = b,
                "mft" => s.prefer_mft = b,
                "efi" => s.efi = b,
                "hide_noise" => s.hide_noise = b,
                "live_files" => s.live_files = b,
                "live_registry" => s.live_registry = b,
                "live_system" => s.live_system = b,
                "live_network" => s.live_network = b,
                "live_reads" => s.live_reads = b,
                "id_alerts" => s.id_alerts = crate::id_access::Alerts::parse(v).unwrap_or_default(),
                "shadow_copies" => s.shadow_copies = b,
                "wsl_files" => s.wsl_files = b,
                "vault_added" => s.vault_added = b,
                "vault_pattern" => s.vault_patterns.push(v.to_string()),
                "bg_notify" => s.bg_notify = b,
                "bg_snapshots" => s.bg_snapshots = b,
                "update_check" => s.update_check = Some(b),
                "update_checked" => s.update_checked = v.parse().unwrap_or(0),
                "update_latest" => s.update_latest = v.to_string(),
                _ => {}
            }
        }
        // Versions before 2.4 had no such choice and saved the system drive, their default
        s.all_drives = all_drives.unwrap_or(roots.is_empty() || roots == s.roots);
        if !roots.is_empty() {
            s.roots = roots;
        }
        s
    }

    /// The folders and drives a snapshot reads, and the EFI system partition when it reads some
    /// and runs as administrator (see `efi`).
    pub fn file_roots(&self) -> Vec<String> {
        let mut roots = if self.all_drives { crate::scan::fixed_drives() } else { self.roots.clone() };
        if self.efi && !roots.is_empty() && crate::win::is_admin() {
            roots.extend(crate::win::efi_partition());
        }
        roots
    }

    pub fn save(&self) {
        let mut t = String::new();
        let b = |v: bool| if v { "1" } else { "0" };
        t.push_str(&format!("all_drives={}\r\n", b(self.all_drives)));
        for r in &self.roots {
            t.push_str(&format!("root={}\r\n", r));
        }
        t.push_str(&format!("registry={}\r\nsystem={}\r\nsignatures={}\r\nmft={}\r\n", b(self.registry), b(self.system), b(self.signatures), b(self.prefer_mft)));
        t.push_str(&format!("efi={}\r\n", b(self.efi)));
        t.push_str(&format!(
            "hide_noise={}\r\nlive_files={}\r\nlive_registry={}\r\nlive_system={}\r\nlive_network={}\r\n",
            b(self.hide_noise),
            b(self.live_files),
            b(self.live_registry),
            b(self.live_system),
            b(self.live_network)
        ));
        t.push_str(&format!("live_reads={}\r\n", b(self.live_reads)));
        t.push_str(&format!("id_alerts={}\r\n", self.id_alerts.option()));
        t.push_str(&format!(
            "shadow_copies={}\r\nvault_added={}\r\n",
            b(self.shadow_copies),
            b(self.vault_added)
        ));
        t.push_str(&format!("wsl_files={}\r\n", b(self.wsl_files)));
        t.push_str(&format!("bg_notify={}\r\nbg_snapshots={}\r\n", b(self.bg_notify), b(self.bg_snapshots)));
        if let Some(check) = self.update_check {
            t.push_str(&format!("update_check={}\r\nupdate_checked={}\r\nupdate_latest={}\r\n", b(check), self.update_checked, self.update_latest));
        }
        for p in self.vault_patterns.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
            t.push_str(&format!("vault_pattern={}\r\n", p));
        }
        if let Err(e) = fs::write(ini_file(), t) {
            log(&format!("Cannot save the settings: {}", e));
        }
    }
}

const NOISE_FILE_HEADER: &str = "# Your own noise rules: one path pattern per line. Matching changes are hidden when \"Hide noise\" is on.\r\n\
#   *   any name on one level        e.g.  C:\\Users\\*\\AppData\\Local\\MyApp\\Cache\r\n\
#   **  any number of levels         e.g.  C:\\**\\logs\r\n\
#   ?   one character                e.g.  HKLM\\SYSTEM\\ControlSet00?\\Services\\MyService\\State\r\n\
# A pattern also covers everything below it. End it with $ to match that exact path only.\r\n\
# Registry patterns start with HKLM, HKCU or HKU.\r\n";

pub fn load_noise_patterns() -> Vec<String> {
    let f = noise_file();
    if !f.exists() {
        let _ = fs::write(&f, NOISE_FILE_HEADER);
    }
    fs::read_to_string(&f).map(|t| t.lines().map(|l| l.to_string()).collect()).unwrap_or_default()
}

/// Adds a rule to the user's noise file and reloads the rules.
pub fn add_noise_pattern(pattern: &str) -> std::io::Result<()> {
    let _ = load_noise_patterns();
    let mut f = fs::OpenOptions::new().create(true).append(true).open(noise_file())?;
    f.write_all(format!("{}\r\n", pattern.trim()).as_bytes())?;
    crate::rules::init(&load_noise_patterns());
    Ok(())
}

/// Snapshots in a folder, newest first.
pub fn list_snapshots(dir: &str) -> Vec<SnapshotHeader> {
    let mut list = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return list;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("dsnap")) {
            match SnapshotReader::read_header(&p.to_string_lossy()) {
                Ok(h) => list.push(h),
                Err(err) => log(&format!("Unreadable snapshot {}: {}", p.display(), err)),
            }
        }
    }
    list.sort_by_key(|s| std::cmp::Reverse(s.created));
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_data_option_is_taken_out() {
        let mut args: Vec<String> = ["--background", "--data", r"C:\Users\me\DeltaScope"].map(String::from).to_vec();
        assert_eq!(take_data_arg(&mut args).as_deref(), Some(r"C:\Users\me\DeltaScope"));
        assert_eq!(args, ["--background"]);
        let mut args: Vec<String> = ["--background", "--data"].map(String::from).to_vec();
        assert_eq!(take_data_arg(&mut args), None);
        assert_eq!(args, ["--background"]);
        let mut args: Vec<String> = vec!["check".into()];
        assert_eq!(take_data_arg(&mut args), None);
        assert_eq!(args, ["check"]);
    }
}
