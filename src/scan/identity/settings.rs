//! Look for explicitly named ID fields in local application settings. We never
//! follow links, open arbitrary JSON files or persist the settings themselves.

use super::{apps, extended, failed, item, ScanProgress, SysItem, APP};
use crate::{json::Json, win};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_REPARSE_POINT};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

const PROVIDER: &str = "Application configuration";
const MAX_FILE: u64 = 2 << 20;
const MAX_BYTES: u64 = 48 << 20;
const MAX_ENTRIES: usize = 500_000;
const MAX_DIRECTORIES: usize = 24_000;
const MAX_GAPS: usize = 200;
const MAX_FIELDS: usize = 256;
const MAX_TOTAL: usize = 5000;
const MAX_LEVEL: usize = 4;

fn selected(name: &str) -> bool {
    matches!(
        name,
        "settings.json"
            | "config.json"
            | "preferences.json"
            | "state.json"
            | "localstate.json"
            | "local_state.json"
            | "storage.json"
            | "device.json"
            | "telemetry.json"
            | "metrics.json"
            | "installation.json"
            | "install.json"
            | "machineid"
            | "deviceid"
            | "installid"
            | "machine-id"
    )
}

fn private(name: &str) -> bool {
    [
        "password",
        "passwd",
        "credential",
        "secret",
        "token",
        "cookie",
        "vault",
        "privatekey",
        "private_key",
        "auth",
        "session",
        "login",
        "wallet",
        "keychain",
        "keystore",
        "certificate",
        "identitycrl",
        "protect",
        "dpapi",
        "bearer",
        "apikey",
        "api_key",
        "api-key",
        "encryption",
        "security",
    ]
    .iter()
    .any(|s| name.contains(s))
}

fn skip_directory(name: &str) -> bool {
    let lowercase = name.to_ascii_lowercase();
    let name = lowercase.as_str();
    name.starts_with('.')
        || private(name)
        || name.contains("cache")
        || matches!(
            name,
            "temp"
                | "tmp"
                | "crashpad"
                | "logs"
                | "log"
                | "history"
                | "node_modules"
                | "leveldb"
                | "databases"
                | "indexeddb"
                | "local storage"
                | "session storage"
                | "extensions"
                | "service worker"
                | "webstorage"
                | "downloads"
                | "windows"
                | "windows defender"
                | "programs"
                | "packagescache"
                | "application data"
                | "microsoftedgebackups"
                | "system data"
                | "crypto"
                | "keys"
                | "errorreports"
        )
}

/// Limit recursion and only keep fixed identifier labels and a path to the
/// field. The path is private, just like a registry value's full name.
fn fields(j: &mut Json<'_>, path: &str, level: usize, out: &mut Vec<(String, &'static str, String)>) -> Result<(), String> {
    if level >= 12 || path.len() > 384 {
        return j.skip();
    }
    match j.peek() {
        Some(b'{') => {
            j.object(|j, key| {
                if key.len() > 80 || key.chars().any(|c| c.is_control()) || private(&key.to_ascii_lowercase()) {
                    return j.skip();
                }
                let slot = if path.is_empty() { key.to_string() } else { format!("{path}.{key}") };
                if matches!(j.peek(), Some(b'{') | Some(b'[')) {
                    return fields(j, &slot, level + 1, out);
                }
                let tag = apps::label(key).or_else(|| {
                    if !key.eq_ignore_ascii_case("id") {
                        return None;
                    }
                    let parent = path.rsplit('.').next()?;
                    apps::label(&format!("{parent}Id"))
                });
                if let Some(label) = tag {
                    if let Some(value) = j.opt_string()?.filter(|v| apps::looks_like_id(v)) {
                        if out.len() >= MAX_FIELDS {
                            return Err("Field limit".into());
                        }
                        out.push((slot, label, value));
                    }
                    Ok(())
                } else {
                    j.skip()
                }
            })?;
        }
        Some(b'[') => {
            let mut index = 0;
            j.array(|j| {
                let sub = format!("{path}[{index}]");
                index += 1;
                fields(j, &sub, level + 1, out)
            })?;
        }
        _ => j.skip()?,
    }
    Ok(())
}

fn read_fields(name: &str, text: &str) -> Result<Vec<(String, &'static str, String)>, String> {
    let text = text.trim_start_matches('\u{feff}').trim();
    let mut found = Vec::new();
    if name.ends_with(".json") {
        let mut j = Json::new(text, "application settings");
        fields(&mut j, "", 0, &mut found)?;
        if j.peek().is_some() {
            return Err("Trailing data".into());
        }
    } else if let Some(label) = apps::label(name) {
        if apps::looks_like_id(text) {
            found.push(("".to_string(), label, text.to_string()));
        }
    }
    Ok(found)
}

struct Search<'a> {
    out: &'a mut Vec<SysItem>,
    existing: HashSet<String>,
    deadline: Instant,
    directories: usize,
    entries: usize,
    bytes: u64,
    hits: usize,
    gaps: usize,
}

impl Search<'_> {
    fn gap(&mut self, path: &Path, why: &'static str) {
        if self.gaps < MAX_GAPS {
            self.out.push(extended(apps::gap(PROVIDER, &path.to_string_lossy(), why)));
        }
        self.gaps += 1;
    }
    fn stop_reason(&self) -> Option<&'static str> {
        if self.entries >= MAX_ENTRIES {
            Some("Entry limit")
        } else if self.directories >= MAX_DIRECTORIES {
            Some("Folder limit")
        } else if self.bytes >= MAX_BYTES {
            Some("Size limit")
        } else if self.hits >= MAX_TOTAL {
            Some("ID limit")
        } else if Instant::now() >= self.deadline {
            Some("Time limit")
        } else {
            None
        }
    }
    fn file(&mut self, path: &Path, relative: &str, name: &str, size: u64) {
        if size == 0 {
            return;
        }
        if size > MAX_FILE || size.saturating_add(self.bytes) > MAX_BYTES {
            self.gap(path, "Size limit");
            return;
        }
        let mut text = String::new();
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        let data = fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .and_then(|f| f.take(MAX_FILE + 1).read_to_string(&mut text));
        self.bytes += size.max(text.len() as u64);
        if data.is_err() || text.len() as u64 > MAX_FILE {
            self.gap(path, "Unreadable file");
            return;
        }
        let Ok(found) = read_fields(name, &text) else {
            self.gap(path, "Invalid or complex JSON");
            return;
        };
        for (key, label, value) in found {
            let suffix = if key.is_empty() { String::new() } else { format!(" / {key}") };
            let source = format!("{}{suffix}", path.display());
            if !self.existing.insert(source.to_lowercase()) {
                continue;
            }
            let mut it = item(
                "Applications",
                label,
                &format!("{relative}{suffix}"),
                &value,
                &source,
                APP,
                "Candidate in application settings. A matching name and format alone cannot establish what an application uses it for.",
            );
            it.set("Evidence", "Candidate");
            it.set("Provider", PROVIDER);
            self.out.push(extended(it));
            self.hits += 1;
            if self.hits >= MAX_TOTAL {
                break;
            }
        }
    }

    fn scan(&mut self, roots: Vec<(&str, PathBuf)>, p: &ScanProgress) {
        let mut queue = VecDeque::new();
        for (name, path) in roots {
            let s = path.to_string_lossy();
            if s.as_bytes().get(1) != Some(&b':')
                || !path.is_absolute()
                || unsafe { GetDriveTypeW(win::wide(&s[..3]).as_ptr()) } != DRIVE_FIXED
            {
                continue;
            }
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() && meta.file_attributes() & SKIP == 0 => queue.push_back((path, name.to_string(), 0usize)),
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => self.gap(&path, "Restricted folder"),
                _ => {}
            }
        }
        'walk: while let Some((dir, prefix, depth)) = queue.pop_front() {
            if p.cancelled() || self.stop_reason().is_some() {
                break;
            }
            self.directories += 1;
            let Ok(entries) = fs::read_dir(&dir) else {
                self.gap(&dir, "Restricted folder");
                continue;
            };
            for entry in entries {
                if p.cancelled() || self.stop_reason().is_some() {
                    break 'walk;
                }
                self.entries += 1;
                let Ok(entry) = entry else {
                    self.gap(&dir, "Partial folder");
                    break;
                };
                let raw = entry.file_name();
                let display = raw.to_string_lossy();
                if display.len() > 160 {
                    continue;
                }
                let Ok(metadata) = entry.metadata() else {
                    if selected(&display.to_ascii_lowercase()) {
                        self.gap(&entry.path(), "Unreadable file");
                    }
                    continue;
                };
                if metadata.file_attributes() & SKIP != 0 {
                    continue;
                }
                if metadata.is_dir() && depth < MAX_LEVEL && !skip_directory(&display) {
                    if self.directories + queue.len() >= MAX_DIRECTORIES {
                        self.directories = MAX_DIRECTORIES;
                        break 'walk;
                    }
                    queue.push_back((entry.path(), format!(r"{prefix}\{display}"), depth + 1));
                } else if metadata.is_file() {
                    let name = display.to_ascii_lowercase();
                    if !selected(&name) {
                        continue;
                    }
                    self.file(&entry.path(), &format!(r"{prefix}\{display}"), &name, metadata.len());
                }
            }
        }
        if let Some(why) = self.stop_reason().or_else(|| (self.gaps > MAX_GAPS).then_some("Partial scan")) {
            let mut gap = extended(failed("Applications", PROVIDER));
            gap.set("Evidence", why);
            gap.set("Purpose", "Application settings scan incomplete. Some locations could not be checked.");
            self.out.push(gap);
        }
    }
}

// Offline files and cloud placeholders must not trigger a download.
const SKIP: u32 = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE | 0x0004_0000 | 0x0040_0000;

// Only the documented local installation slot. No session data, cookies,
// encrypted state or alternate profiles. Reject general Base64 payloads.
fn installation_uuid(value: &str) -> Option<String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Security::Cryptography::{CryptStringToBinaryW, CRYPT_STRING_BASE64};
    let value = value.trim();
    if value.len() != 48 || !value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')) {
        return None;
    }
    let mut bytes = [0; 36];
    let mut n = bytes.len() as u32;
    if unsafe {
        CryptStringToBinaryW(
            win::wide(value).as_ptr(),
            48,
            CRYPT_STRING_BASE64,
            bytes.as_mut_ptr(),
            &mut n,
            null_mut(),
            null_mut(),
        )
    } == 0
        || n != 36
        || bytes[14] != b'4'
        || !matches!(bytes[19].to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b')
    {
        return None;
    }
    let id = String::from_utf8(bytes.to_vec()).ok()?;
    super::guid_shape(&id).then_some(id)
}

fn local_user_id(text: &str) -> Option<String> {
    // Unknown JSON fields are skipped during deserialization.
    #[derive(serde::Deserialize)]
    struct Installation {
        #[serde(rename = "userID")]
        id: Option<String>,
    }
    let parsed: Installation = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    parsed
        .id
        .filter(|s| apps::looks_like_id(s) && (super::guid_shape(s) || matches!(s.len(), 32 | 64)))
}

fn local_ids(out: &mut Vec<SysItem>) {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    for (root, relative, label, limit) in [
        ("APPDATA", r"Claude\ant-did", super::signals::DESKTOP_ID, 128),
        ("USERPROFILE", ".claude.json", super::signals::CLI_ID, MAX_FILE),
    ] {
        let Some(base) = std::env::var_os(root).map(PathBuf::from) else {
            continue;
        };
        let path = base.join(relative);
        let Some(drive) = path
            .to_str()
            .and_then(|s| s.get(..3))
            .filter(|s| s.ends_with(":\\") && s.is_ascii())
        else {
            continue;
        };
        if unsafe { GetDriveTypeW(win::wide(drive).as_ptr()) } != DRIVE_FIXED {
            continue;
        }
        let read = || -> std::io::Result<String> {
            for dir in path.ancestors().skip(1).take_while(|d| d.parent().is_some()) {
                if fs::symlink_metadata(dir)?.file_attributes() & SKIP != 0 {
                    return Err(std::io::ErrorKind::PermissionDenied.into());
                }
            }
            let m = fs::symlink_metadata(&path)?;
            if !m.is_file() || m.file_attributes() & SKIP != 0 || m.len() > limit {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            let mut s = String::new();
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&path)?
                .take(limit + 1)
                .read_to_string(&mut s)?;
            if s.len() as u64 > limit {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            Ok(s)
        };
        let value = match read() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => None,
            Ok(s) if label == super::signals::DESKTOP_ID => installation_uuid(&s),
            Ok(s) => local_user_id(&s),
        };
        let mut row = item(
            "Applications",
            label,
            "",
            value.as_deref().unwrap_or(super::UNREADABLE),
            &path.to_string_lossy(),
            APP,
            "Local installation candidate only. Does not identify an account, an attestation, a session or what the service received.",
        );
        row.set("Evidence", "Candidate");
        out.push(row);
    }
}

pub(super) fn collect(out: &mut Vec<SysItem>, p: &ScanProgress) {
    if !p.cancelled() {
        local_ids(out);
    }
    let mut roots = Vec::new();
    for var in ["APPDATA", "LOCALAPPDATA", "ProgramData"] {
        if let Some(path) = std::env::var_os(var) {
            roots.push((var, PathBuf::from(path)));
        }
    }
    if let Some(base) = std::env::var_os("USERPROFILE") {
        roots.push(("LocalLow", PathBuf::from(base).join(r"AppData\LocalLow")));
    }
    let existing = out.iter().filter_map(|i| i.get("Source")).map(str::to_lowercase).collect();
    Search { out, existing, deadline: Instant::now() + Duration::from_secs(8), directories: 0, entries: 0, bytes: 0, hits: 0, gaps: 0 }
        .scan(roots, p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installation_slots_reject_unrelated_data() {
        assert!(installation_uuid("access_token").is_none());
        assert_eq!(
            installation_uuid("MTIzNDU2NzgtMTIzNC00NTY3LTgxMjMtMTIzNDU2Nzg5MDEy").as_deref(),
            Some("12345678-1234-4567-8123-123456789012")
        );
        assert!(local_user_id(r#"{"login":{"userID":"1234567890abcdef1234567890abcdef"}}"#).is_none());
        assert!(local_user_id(r#"{"userID":"somebody@example.test"}"#).is_none());
        assert_eq!(
            local_user_id(r#"{"userID":"1234567890abcdef1234567890abcdef","other":"ignored"}"#)
                .unwrap()
                .len(),
            32
        );
    }
    #[test]
    fn settings_walk_filters_and_deduplicates() {
        let dir = std::env::temp_dir().join(format!("DeltaScope-settings-{}-{}", std::process::id(), win::filetime_now()));
        let folder = dir.join("Example");
        fs::create_dir_all(folder.join("SeCreTs")).unwrap();
        let data = r#"{"deviceId":"80112233-0000-0000-0000-000000000066"}"#;
        fs::write(folder.join("SeCreTs").join("config.json"), data).unwrap();
        fs::write(folder.join("ignored.json"), data).unwrap();
        fs::write(folder.join("CONFIG.json"), data).unwrap();
        fs::write(folder.join("settings.json"), data).unwrap();
        fs::write(folder.join("storage.json"), "{broken").unwrap();
        let existing = HashSet::from([format!(r"{}\settings.json / deviceId", folder.display()).to_lowercase()]);
        let mut out = Vec::new();
        Search {
            out: &mut out,
            existing,
            deadline: Instant::now() + Duration::from_secs(8),
            directories: 0,
            entries: 0,
            bytes: 0,
            hits: 0,
            gaps: 0,
        }
        .scan(vec![("APPDATA", dir.clone())], &ScanProgress::new());
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(out.len(), 2);
        let hit = out.iter().find(|r| r.get("Identifier") == Some("Device ID")).unwrap();
        assert_eq!(hit.get("Context"), Some(r"APPDATA\Example\CONFIG.json / deviceId"));
        assert_eq!(hit.get("Introduced"), Some("2"));
        assert!(out.iter().any(|r| r.get("Incomplete") == Some(PROVIDER)));
    }

    #[test]
    fn only_structured_local_identifiers() {
        let text = r#"{"device":{"id":"aacc8811-0123-4afd-9090-22002cc93010"},"analytics":[{"visitor_id":"ABCDEF1234567890"}],
            "oauth":{"clientId":"1122334455667788"},"apiKey":"1234567890ABCDEF","login":{"machineId":"1234567890ABCDEF"},
            "secretDeviceId":"1234567890ABCDEF","private_key":{"uuid":"1234567890ABCDEF"},"nested":{"password":{"DeviceId":"1234567890ABCDEF"}},
            "uid":"1234567890ABCDEF","token":"1234567890ABCDEF","installId":"not-an-id"}"#;
        let found = read_fields("settings.json", text).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].0, "device.id");
        assert_eq!(found[1].0, "analytics[0].visitor_id");
        assert!(read_fields("settings.json", &text[..text.len() - 1]).is_err());
        assert_eq!(read_fields("machineid", " \u{20}aabbccdd11223344\n").unwrap().len(), 1);
        assert!(!selected("passwords.json") && !selected("random.json") && skip_directory("Credentials"));
        assert!(skip_directory("Vault") && skip_directory("Application Data") && skip_directory("cache"));
    }
}
