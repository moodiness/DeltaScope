//! Deleting from this PC what a snapshot taken on it shows. Files and folders go to the Recycle
//! Bin; registry keys and values are first written to a .reg file that puts them back. What
//! Windows, the programs or a user profile need is refused, and so is DeltaScope's own folder.

use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_ENUMERATE_SUB_KEYS,
    KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY,
};
use windows_sys::Win32::UI::Shell::{
    SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FOF_WANTNUKEWARNING, FO_DELETE, SHFILEOPSTRUCTW,
};

use crate::model::{is_under, RegValue};
use crate::{settings, win};

/// The DELETE access right (on a registry key: deleting it).
const DELETE_ACCESS: u32 = 0x0001_0000;

/// Folders of the Windows folder that Windows needs whole.
const KEPT_IN_WINDOWS: &[&str] = &[
    r"System32\drivers",
    r"System32\config",
    r"System32\DriverStore",
    r"System32\Tasks",
    r"System32\wbem",
    r"System32\WindowsPowerShell",
    "SysWOW64",
    "WinSxS",
    "Fonts",
    "Boot",
    "servicing",
    "assembly",
    "Microsoft.NET",
];

/// What sits at the root of a drive for Windows to start, or to restore the PC.
const KEPT_AT_ROOT: &[&str] = &[
    "$Recycle.Bin",
    "System Volume Information",
    "Recovery",
    "Boot",
    "EFI",
    "$WinREAgent",
    "bootmgr",
    "BOOTNXT",
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
];

/// Keys Windows needs: neither these nor the keys holding them are deleted ("*" stands for any one
/// name: a control set, an account). What lies below them can be.
const KEPT_KEYS: &[&str] = &[
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    r"HKLM\SOFTWARE\Microsoft\Cryptography",
    r"HKLM\SOFTWARE\Classes\CLSID",
    r"HKLM\SOFTWARE\Classes\Interface",
    r"HKLM\SOFTWARE\Classes\TypeLib",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\SOFTWARE\WOW6432Node\Classes\CLSID",
    r"HKLM\SYSTEM\*\Services",
    r"HKLM\SYSTEM\*\Control\Session Manager\Environment",
    r"HKLM\SYSTEM\*\Control\Class",
    r"HKLM\SYSTEM\*\Control\Lsa",
    r"HKLM\SYSTEM\*\Control\SafeBoot",
    r"HKLM\SYSTEM\*\Enum\USB",
    r"HKLM\SYSTEM\*\Hardware Profiles",
    r"HKLM\SYSTEM\MountedDevices",
    r"HKLM\SYSTEM\Setup",
    r"HKLM\SYSTEM\Select",
    r"HKLM\SYSTEM\DriverDatabase",
    r"HKLM\HARDWARE\DESCRIPTION\System",
    r"HKLM\BCD00000000\Objects",
    r"HKLM\DRIVERS\DriverDatabase",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
    r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
    r"HKCU\Software\Classes\CLSID",
    r"HKCU\Software\Classes\Local Settings\Software",
    r"HKCU\Environment",
    r"HKCU\Control Panel\Desktop",
    r"HKCU\Control Panel\International",
    r"HKCU\Keyboard Layout\Preload",
    r"HKU\*\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKU\*\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
    r"HKU\*\Software\Classes\CLSID",
    r"HKU\*\Environment",
    r"HKU\*\Control Panel\Desktop",
    r"HKU\*\Keyboard Layout\Preload",
    r"HKU\*\CLSID",
];

/// Values Windows needs ("*": every value of the key). Malware changes some of them: the cure is
/// to put back their data, not to delete them.
const KEPT_VALUES: &[(&str, &[&str])] = &[
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", &["Userinit", "Shell"]),
    (r"HKLM\SYSTEM\*\Control\Session Manager", &["BootExecute"]),
    (
        r"HKLM\SYSTEM\*\Control\Session Manager\Environment",
        &["Path", "PATHEXT", "ComSpec", "windir", "TEMP", "TMP", "OS", "PSModulePath", "DriverData", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE"],
    ),
    (r"HKLM\SYSTEM\*\Control\Lsa", &["*"]),
    (r"HKLM\SYSTEM\Select", &["*"]),
    (r"HKCU\Environment", &["Path", "TEMP", "TMP"]),
    (r"HKU\*\Environment", &["Path", "TEMP", "TMP"]),
    (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders", &["*"]),
    (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", &["*"]),
];

/// A .reg file of one key larger than this is not written: the key is not deleted.
const MAX_BACKUP: usize = 100 << 20;

/// Something to delete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A file or a folder
    File(String),
    Key(String),
    /// A value: its key and its name ("" for the default value)
    Value(String, String),
}

impl Target {
    /// As the window shows it.
    pub fn text(&self) -> String {
        match self {
            Target::File(p) | Target::Key(p) => p.clone(),
            Target::Value(k, n) => format!("{}{}{}", k, crate::model::SEP, crate::text::value_name(n)),
        }
    }

    fn registry(&self) -> bool {
        !matches!(self, Target::File(_))
    }
}

/// Why a target must not be deleted from DeltaScope, if it must not.
pub fn refused(t: &Target) -> Option<&'static str> {
    match t {
        Target::File(p) => file_refused(p),
        Target::Key(k) => key_refused(k),
        Target::Value(k, n) => value_refused(k, n),
    }
}

fn file_refused(path: &str) -> Option<&'static str> {
    let p = path.trim_end_matches('\\');
    let b = p.as_bytes();
    if b.len() < 3 || b[1] != b':' || b[2] != b'\\' {
        return Some(if b.len() == 2 && b[1] == b':' { "A whole drive" } else { "Only files on the drives of this PC can be deleted from here" });
    }
    let root = &p[..3];
    if KEPT_AT_ROOT.iter().any(|n| is_under(p, &format!("{}{}", root, n))) {
        return Some("Windows needs it to start, or to restore the PC");
    }
    let windows = win::windows_dir();
    if KEPT_IN_WINDOWS.iter().any(|f| is_under(&format!(r"{}\{}", windows, f), p)) {
        return Some("Windows needs this folder");
    }
    if crate::undo::is_protected(p) {
        return Some("Windows, the programs or a user profile need this folder");
    }
    let data = settings::data_dir().to_string_lossy().to_string();
    if is_under(&data, p) {
        return Some("DeltaScope's own folder: delete its snapshots in the Snapshots tab");
    }
    if std::env::current_exe().is_ok_and(|e| is_under(&e.to_string_lossy(), p)) {
        return Some("DeltaScope itself");
    }
    None
}

/// "HKEY_LOCAL_MACHINE\X" -> ["HKLM", "X"]; None for what is not a key of this PC.
fn key_parts(key: &str) -> Option<Vec<&str>> {
    let mut parts: Vec<&str> = key.split('\\').filter(|s| !s.is_empty()).collect();
    let root = match parts.first()?.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => "HKLM",
        "HKCU" | "HKEY_CURRENT_USER" => "HKCU",
        "HKU" | "HKEY_USERS" => "HKU",
        "HKCR" | "HKEY_CLASSES_ROOT" => "HKCR",
        "HKCC" | "HKEY_CURRENT_CONFIG" => "HKCC",
        _ => return None,
    };
    parts[0] = root;
    Some(parts)
}

/// True when the anchor's names match the first names of `parts` ("*" matches any one name).
fn matches_start(parts: &[&str], anchor: &[&str]) -> bool {
    parts.iter().zip(anchor).all(|(p, a)| *a == "*" || p.eq_ignore_ascii_case(a))
}

fn key_refused(key: &str) -> Option<&'static str> {
    let Some(parts) = key_parts(key) else { return Some("Not a registry key of this PC") };
    if !reg_safe(key) {
        return Some("Its name cannot be written to a .reg file, to be saved first");
    }
    // A hive, a profile, or one of their main keys (HKLM\SOFTWARE, HKU\<account>\Software…)
    let main = if parts[0] == "HKU" { 3 } else { 2 };
    if parts.len() <= main {
        return Some("A whole hive, or one of its main keys");
    }
    let holds = |anchor: &&str| {
        let a: Vec<&str> = anchor.split('\\').collect();
        parts.len() <= a.len() && matches_start(&parts, &a)
    };
    if KEPT_KEYS.iter().any(holds) {
        return Some("Windows needs this key, or a key below it");
    }
    None
}

fn value_refused(key: &str, name: &str) -> Option<&'static str> {
    let Some(parts) = key_parts(key) else { return Some("Not a registry key of this PC") };
    if !reg_safe(key) || !reg_safe(name) {
        return Some("Its name cannot be written to a .reg file, to be saved first");
    }
    let kept = KEPT_VALUES.iter().any(|(k, names)| {
        let a: Vec<&str> = k.split('\\').collect();
        parts.len() == a.len() && matches_start(&parts, &a) && names.iter().any(|n| *n == "*" || n.eq_ignore_ascii_case(name))
    });
    kept.then_some("Windows needs this value: change its data in Registry Editor rather than delete it")
}

/// True when the text can go into a .reg file (see undo).
fn reg_safe(s: &str) -> bool {
    !s.contains(['\r', '\n', '\0'])
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

/// Opens a key ("HKLM\SOFTWARE\X") of the 64-bit view, or gives Windows' error code.
fn open_key(path: &str, access: u32) -> Result<Key, u32> {
    let (root, sub) = win::split_reg_path(path).ok_or(ERROR_FILE_NOT_FOUND)?;
    let w = win::wide(sub);
    let mut h: HKEY = std::ptr::null_mut();
    // SAFETY: plain call with a NUL-terminated name; the handle is closed by Key.
    let rc = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, access | KEY_WOW64_64KEY, &mut h) };
    if rc == ERROR_SUCCESS {
        Ok(Key(h))
    } else {
        Err(rc)
    }
}

fn key_exists(path: &str) -> bool {
    match open_key(path, KEY_QUERY_VALUE) {
        Ok(_) => true,
        Err(e) => e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND,
    }
}

/// A value as it is now on this PC: (type, data).
pub fn value_now(key: &str, name: &str) -> Option<(u32, Vec<u8>)> {
    let k = open_key(key, KEY_QUERY_VALUE).ok()?;
    let w = win::wide(name);
    let (mut t, mut len) = (0u32, 0u32);
    // SAFETY: the first call asks for the size only; the second fills a buffer of that size (grown
    // and retried should the value grow in between).
    unsafe {
        if RegQueryValueExW(k.0, w.as_ptr(), std::ptr::null(), &mut t, std::ptr::null_mut(), &mut len) != ERROR_SUCCESS {
            return None;
        }
        for _ in 0..4 {
            let mut data = vec![0u8; len as usize + 2];
            let mut got = data.len() as u32;
            match RegQueryValueExW(k.0, w.as_ptr(), std::ptr::null(), &mut t, data.as_mut_ptr(), &mut got) {
                ERROR_SUCCESS => {
                    data.truncate(got as usize);
                    return Some((t, data));
                }
                234 => len = got.max(len * 2), // ERROR_MORE_DATA
                _ => return None,
            }
        }
    }
    None
}

/// Whether the target is on this PC now.
pub fn exists(t: &Target) -> bool {
    match t {
        Target::File(p) => std::fs::symlink_metadata(p).is_ok(),
        Target::Key(k) => key_exists(k),
        Target::Value(k, n) => value_now(k, n).is_some(),
    }
}

/// What deleting did.
pub struct Report {
    /// For each target, in order: None when it is no longer on the PC, or why it still is
    pub results: Vec<Option<String>>,
    /// The .reg file the keys and values were saved to before being deleted
    pub backup: Option<PathBuf>,
}

impl Report {
    pub fn deleted(&self) -> usize {
        self.results.iter().filter(|r| r.is_none()).count()
    }
}

/// Deletes the targets that may be. Files and folders go to the Recycle Bin (`to_bin`; the tests
/// delete their own files for good); keys and values are saved first to a .reg file in
/// `backup_dir`, and one that cannot be saved is not deleted.
pub fn delete(targets: &[Target], to_bin: bool, backup_dir: &Path) -> Report {
    let mut results: Vec<Option<String>> = targets.iter().map(|t| refused(t).map(String::from)).collect();
    let admin = win::is_admin();
    let refusal = |rc: u32| -> String {
        if rc == ERROR_ACCESS_DENIED && !admin {
            "Access denied: run DeltaScope as administrator to delete it".into()
        } else if rc == ERROR_ACCESS_DENIED {
            "Access denied: Windows protects it".into()
        } else {
            format!("Windows refused (error {})", rc)
        }
    };

    // Files and folders, in one go
    let files: Vec<usize> = (0..targets.len()).filter(|&i| results[i].is_none() && matches!(targets[i], Target::File(_))).collect();
    if !files.is_empty() {
        let paths: Vec<&str> = files.iter().map(|&i| if let Target::File(p) = &targets[i] { p.as_str() } else { "" }).collect();
        shell_delete(&paths, to_bin);
        for &i in &files {
            if exists(&targets[i]) {
                results[i] = Some(
                    if admin { "Windows refused: it is in use, or protected" } else { "Windows refused: it is in use, or needs administrator rights" }.into(),
                );
            }
        }
    }

    // Keys and values: saved first, each on its own, then deleted (values before keys)
    let regs: Vec<usize> = (0..targets.len()).filter(|&i| results[i].is_none() && targets[i].registry() && exists(&targets[i])).collect();
    let mut saved = Vec::new();
    let mut text = String::new();
    for &i in &regs {
        let mut part = String::new();
        match export(&targets[i], &mut part) {
            Ok(()) => {
                text.push_str(&part);
                saved.push(i);
            }
            Err(e) => results[i] = Some(format!("Not deleted: it could not be saved first ({})", e)),
        }
    }
    let mut backup = None;
    if !saved.is_empty() {
        match write_reg(&text, backup_dir) {
            Ok(p) => backup = Some(p),
            Err(e) => {
                for &i in &saved {
                    results[i] = Some(format!("Not deleted: the .reg file could not be written ({})", e));
                }
                saved.clear();
            }
        }
    }
    saved.sort_by_key(|&i| matches!(targets[i], Target::Key(_)));
    for i in saved {
        let r = match &targets[i] {
            Target::Value(k, n) => delete_value(k, n),
            Target::Key(k) => delete_key(k),
            Target::File(_) => Ok(()),
        };
        if let Err(rc) = r {
            if exists(&targets[i]) {
                results[i] = Some(refusal(rc));
            }
        }
    }
    Report { results, backup }
}

/// Sends files and folders to the Recycle Bin (or deletes them for good): Windows asks before
/// deleting for good one it cannot keep there (too large, or on a drive without a Recycle Bin).
fn shell_delete(paths: &[&str], to_bin: bool) {
    let mut from: Vec<u16> = Vec::new();
    for p in paths {
        from.extend(p.encode_utf16());
        from.push(0);
    }
    from.push(0);
    let mut flags = FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
    if to_bin {
        flags |= FOF_ALLOWUNDO | FOF_WANTNUKEWARNING;
    }
    let mut op = SHFILEOPSTRUCTW {
        hwnd: std::ptr::null_mut(),
        wFunc: FO_DELETE,
        pFrom: from.as_ptr(),
        pTo: std::ptr::null(),
        fFlags: flags as u16,
        fAnyOperationsAborted: 0,
        hNameMappings: std::ptr::null_mut(),
        lpszProgressTitle: std::ptr::null(),
    };
    // SAFETY: `from` is a double-NUL-terminated list that outlives the call; the shell wants an
    // apartment-threaded thread, set up here and undone after.
    unsafe {
        let com = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
        SHFileOperationW(&mut op);
        if com >= 0 {
            CoUninitialize();
        }
    }
}

fn delete_value(key: &str, name: &str) -> Result<(), u32> {
    let k = open_key(key, KEY_SET_VALUE)?;
    let w = win::wide(name);
    // SAFETY: plain call on an open key with a NUL-terminated name ("" is the default value).
    match unsafe { RegDeleteValueW(k.0, w.as_ptr()) } {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        rc => Err(rc),
    }
}

/// Deletes a key, its values and every key below it.
fn delete_key(path: &str) -> Result<(), u32> {
    let (parent, name) = path.rsplit_once('\\').ok_or(ERROR_ACCESS_DENIED)?;
    let p = open_key(parent, DELETE_ACCESS | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | KEY_SET_VALUE)?;
    let w = win::wide(name);
    // SAFETY: plain calls on an open key with a NUL-terminated name.
    let rc = unsafe { RegDeleteTreeW(p.0, w.as_ptr()) };
    if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
        return Err(rc);
    }
    // Should the emptied key itself be left
    if key_exists(path) {
        match unsafe { RegDeleteKeyExW(p.0, w.as_ptr(), KEY_WOW64_64KEY, 0) } {
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => {}
            rc => return Err(rc),
        }
    }
    Ok(())
}

/// The .reg text of a key (with everything below it) or of a value.
fn export(t: &Target, out: &mut String) -> Result<(), String> {
    match t {
        Target::Key(k) => export_key(k, out, 0),
        Target::Value(k, n) => {
            let (vtype, data) = value_now(k, n).ok_or("it could not be read")?;
            let full = crate::undo::reg_full(k).ok_or("its key cannot be written to a .reg file")?;
            out.push_str(&format!("[{}]\r\n{}\r\n\r\n", full, value_line(n, vtype, data)));
            Ok(())
        }
        Target::File(_) => Ok(()),
    }
}

fn value_line(name: &str, vtype: u32, data: Vec<u8>) -> String {
    let v = RegValue { name: name.to_string(), vtype, len: data.len() as u32, hash: 0, data: Some(data) };
    crate::undo::reg_value_line(name, &v)
}

fn export_key(path: &str, out: &mut String, depth: u32) -> Result<(), String> {
    if depth > 256 {
        return Err("too many levels of keys".into());
    }
    if out.len() > MAX_BACKUP {
        return Err("too large".into());
    }
    let (root, sub) = win::split_reg_path(path).ok_or_else(|| format!("{} is not a key", path))?;
    let k = win::RegKey::open_with(root, sub, KEY_READ | KEY_WOW64_64KEY).ok_or_else(|| format!("{} could not be read", path))?;
    let full = crate::undo::reg_full(path).ok_or_else(|| format!("{} cannot be written to a .reg file", path))?;
    out.push_str(&format!("[{}]\r\n", full));
    for (name, vtype, data) in k.values() {
        if !reg_safe(&name) {
            return Err(format!("a value of {} has a name that cannot be written to a .reg file", path));
        }
        out.push_str(&value_line(&name, vtype, data));
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    for sub in k.subkeys() {
        export_key(&format!(r"{}\{}", path, sub), out, depth + 1)?;
    }
    Ok(())
}

/// Writes the .reg file (UTF-16, as Registry Editor writes them) in `dir`.
fn write_reg(body: &str, dir: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let now = win::filetime_now();
    let text = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n; Saved by DeltaScope on {}, before deleting them from this PC.\r\n; Double-click this file to put them back.\r\n\r\n{}",
        win::format_filetime(now),
        body
    );
    let mut path = dir.join(format!("Deleted {}.reg", win::format_filetime_compact(now)));
    let mut n = 1;
    while path.exists() {
        n += 1;
        path = dir.join(format!("Deleted {} ({}).reg", win::format_filetime_compact(now), n));
    }
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(text.encode_utf16().flat_map(|u| u.to_le_bytes()));
    std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
    Ok(path)
}

/// Where the .reg files of deleted keys and values go.
pub fn backup_dir() -> PathBuf {
    settings::data_dir().join("Registry backups")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::path_parent;

    #[test]
    fn what_windows_needs_is_refused() {
        let file = |p: &str| refused(&Target::File(p.into()));
        let windows = win::windows_dir();
        assert!(file(r"C:\").is_some());
        assert!(file("C:").is_some());
        assert!(file(r"\\server\share\x.txt").is_some());
        assert!(file(windows).is_some());
        assert!(file(&format!(r"{}\System32", windows)).is_some());
        assert!(file(&format!(r"{}\System32\drivers", windows)).is_some());
        assert!(file(&format!(r"{}\WinSxS\x", windows)).is_none(), "only WinSxS and what holds it are kept");
        assert!(file(&format!(r"{}\System32\drivers\evil.sys", windows)).is_none());
        assert!(file(r"C:\System Volume Information\x").is_some());
        assert!(file(r"C:\$Recycle.Bin").is_some());
        let profile = std::env::var("USERPROFILE").unwrap();
        assert!(file(&profile).is_some());
        assert!(file(path_parent(&profile)).is_some());
        assert!(file(&format!(r"{}\Desktop", profile)).is_some());
        assert!(file(&format!(r"{}\Desktop\notes.txt", profile)).is_none());
        assert!(file(&format!(r"{}\AppData\Local\Temp\evil.exe", profile)).is_none());
        assert!(file(&settings::data_dir().to_string_lossy()).is_some());

        let key = |k: &str| refused(&Target::Key(k.into()));
        assert!(key("HKLM").is_some());
        assert!(key(r"HKLM\SOFTWARE").is_some());
        assert!(key(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft").is_some());
        assert!(key(r"HKLM\SOFTWARE\EvilCorp").is_none());
        assert!(key(r"HKLM\SYSTEM\ControlSet001").is_some());
        assert!(key(r"HKLM\SYSTEM\ControlSet001\Services").is_some());
        assert!(key(r"HKLM\SYSTEM\ControlSet001\Services\EvilDriver").is_none());
        assert!(key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run").is_some());
        assert!(key(r"HKCU\Software").is_some());
        assert!(key(r"HKCU\Software\Microsoft\Windows\CurrentVersion").is_some());
        assert!(key(r"HKCU\Software\EvilCorp\Settings").is_none());
        assert!(key(r"HKU\S-1-5-21-1-2-3-1001\Software").is_some());
        assert!(key(r"HKU\S-1-5-21-1-2-3-1001\Environment").is_some());
        assert!(key(r"HKU\S-1-5-21-1-2-3-1001_Classes\CLSID").is_some());
        assert!(key(r"HKU\S-1-5-21-1-2-3-1001_Classes\CLSID\{0}").is_none());
        assert!(key(r"XYZ\Software\X").is_some());

        let value = |k: &str, n: &str| refused(&Target::Value(k.into(), n.into()));
        assert!(value(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit").is_some());
        assert!(value(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "EvilValue").is_none());
        assert!(value(r"HKLM\SYSTEM\ControlSet001\Control\Lsa", "Notification Packages").is_some());
        assert!(value(r"HKCU\Environment", "PATH").is_some());
        assert!(value(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Evil").is_none());
        assert!(value(r"HKCU\Software\X", "line\nbreak").is_some());
    }

    /// Deletes files, a folder, a key and a value it makes itself, then puts the registry back from
    /// the .reg file and checks it. Touches HKCU\Software\DeltaScope-delete-test-<pid> only, and
    /// removes it.
    #[test]
    #[ignore]
    fn deletes_what_it_made_and_saves_the_registry_first() {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("deltascope-delete-test-{}", pid));
        std::fs::create_dir_all(dir.join("folder").join("inner")).unwrap();
        std::fs::write(dir.join("one.txt"), b"one").unwrap();
        std::fs::write(dir.join("folder").join("inner").join("two.txt"), b"two").unwrap();
        std::fs::write(dir.join("kept.txt"), b"kept").unwrap();

        let key = format!(r"HKCU\Software\DeltaScope-delete-test-{}", pid);
        let make = |sub: &str, values: &[(&str, u32, Vec<u8>)]| {
            use windows_sys::Win32::System::Registry::{RegCreateKeyExW, RegSetValueExW, HKEY_CURRENT_USER, KEY_WRITE};
            let path = win::wide(&format!(r"Software\DeltaScope-delete-test-{}{}", pid, sub));
            let mut h: HKEY = std::ptr::null_mut();
            unsafe {
                assert_eq!(
                    RegCreateKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, std::ptr::null(), 0, KEY_WRITE, std::ptr::null(), &mut h, std::ptr::null_mut()),
                    0
                );
                for (n, t, d) in values {
                    assert_eq!(RegSetValueExW(h, win::wide(n).as_ptr(), 0, *t, d.as_ptr(), d.len() as u32), 0);
                }
                RegCloseKey(h);
            }
        };
        let sz = |s: &str| s.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>();
        make("", &[("Kept", 1, sz("stays")), ("Gone", 4, 7u32.to_le_bytes().to_vec())]);
        make(r"\Sub", &[("", 1, sz("default \"quoted\" C:\\path")), ("Bytes", 3, (0..200u8).collect())]);
        make(r"\Sub\Deeper", &[("Multi", 7, [sz("a"), sz("b"), vec![0, 0]].concat())]);

        let targets = vec![
            Target::File(dir.join("one.txt").to_string_lossy().to_string()),
            Target::File(dir.join("folder").to_string_lossy().to_string()),
            Target::Value(key.clone(), "Gone".into()),
            Target::Key(format!(r"{}\Sub", key)),
            Target::Key(r"HKLM\SOFTWARE".into()),
        ];
        let backups = dir.join("backups");
        let r = delete(&targets, false, &backups);
        assert_eq!(r.results[..4], [None, None, None, None], "{:?}", r.results);
        assert!(r.results[4].is_some(), "a main key is refused");
        assert!(dir.join("kept.txt").exists() && !dir.join("one.txt").exists() && !dir.join("folder").exists());
        assert!(value_now(&key, "Kept").is_some() && value_now(&key, "Gone").is_none());
        assert!(!key_exists(&format!(r"{}\Sub", key)));

        // The .reg file puts them back
        let reg = r.backup.expect("saved first");
        let bytes = std::fs::read(&reg).unwrap();
        let units: Vec<u16> = bytes[2..].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let text = String::from_utf16(&units).unwrap();
        assert!(text.starts_with("Windows Registry Editor Version 5.00"));
        assert!(text.contains(r#"@="default \"quoted\" C:\\path""#), "{}", text);
        assert!(text.contains("\"Gone\"=dword:00000007"));
        assert!(text.contains(r"\Sub\Deeper]"));
        let ok = std::process::Command::new(win::windows_dir().to_string() + r"\System32\reg.exe")
            .args(["import", &reg.to_string_lossy()])
            .output()
            .unwrap();
        assert!(ok.status.success(), "reg import: {}", String::from_utf8_lossy(&ok.stderr));
        assert_eq!(value_now(&key, "Gone"), Some((4, 7u32.to_le_bytes().to_vec())));
        assert_eq!(value_now(&format!(r"{}\Sub", key), "Bytes").map(|v| v.1), Some((0..200u8).collect()));
        assert_eq!(value_now(&format!(r"{}\Sub\Deeper", key), "Multi").map(|v| v.0), Some(7));

        // Clean up: the test key (deleted with what this module offers) and the folder
        assert!(key_refused(&key).is_none());
        delete_key(&key).unwrap();
        assert!(!key_exists(&key));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
