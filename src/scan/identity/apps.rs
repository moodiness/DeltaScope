//! Look for explicitly named application identifiers, including leftovers from
//! uninstalled applications. A GUID alone is not evidence of tracking. Never
//! collect arbitrary GUIDs, product keys, auth tokens, or the contents of a file.

use super::{below, failed, guid_shape, item, matching_field, RegKey, RegKeyRecord, ScanProgress, SysItem, APP};
use crate::{json::Json, win};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::RegEnumValueW;

const ROOTS: &[&str] = &[r"HKCU\Software", r"HKLM\SOFTWARE"];
const MAX_KEYS: usize = 150_000;
const MAX_IDS: usize = 20_000;
const MAX_JSON: u64 = 8 << 20;
const MAX_DEPTH: usize = 32;
const REG: &str = "Application registry";
const FILES: &str = "Application settings";
const CANDIDATE: &str = "Candidate based on the value name and format. It can identify a product or client shared by many people.";

pub(super) fn label(name: &str) -> Option<&'static str> {
    original_label(name).or_else(|| {
        if !(3..=48).contains(&name.len()) {
            return None;
        }
        let key = name.to_ascii_lowercase().replace([' ', '-', '_', '.'], "");
        Some(match key.as_str() {
            "sqmuserid" => super::APP_SQM_USER,
            "machineuniqueid" | "macmachineid" | "machineidentifier" | "servicemachineid" | "systemuuid" => "Machine ID",
            "deviceidentifier" | "devicehash" | "uniquedeviceidentifier" | "localdeviceid" | "deviceinstallationid" => "Device ID",
            "installationidentifier" | "installidentifier" | "installationkeyid" | "localinstallid" | "applicationinstanceid" => {
                "Installation ID"
            }
            "clientidentifier" | "persistentclientid" | "anonymousclientid" | "clientmachineid" => "Client ID",
            "metricsid"
            | "metricsuserid"
            | "metricsdeviceid"
            | "crashreporterid"
            | "crashreportingid"
            | "diagnosticclientid"
            | "analyticsdeviceid"
            | "analyticsuserid"
            | "telemetryuserid"
            | "telemetrymachineid"
            | "telemetrysqmid"
            | "telemetrydevdeviceid" => "Telemetry ID",
            "advertiserid" | "advertisingidentifier" | "adid" => "Advertising ID",
            "anonymousguid" | "anonymousuuid" | "anonymousdeviceid" | "distinctuserid" | "anonymousidentifier" | "pseudonymousid" => {
                "Anonymous ID"
            }
            "profilegroupid" | "profileidentifier" => "Profile ID",
            _ => return None,
        })
    })
}

fn original_label(name: &str) -> Option<&'static str> {
    if !(3..=48).contains(&name.len()) {
        return None;
    }
    let normalized = name.to_ascii_lowercase().replace([' ', '-', '_', '.'], "");
    Some(match normalized.as_str() {
        "machineid" | "machineguid" | "machineuuid" | "machinenameid" | "machinedeviceid" | "mid" => "Machine ID",
        "deviceid" | "deviceguid" | "deviceuuid" | "devdeviceid" | "deviceuniqueid" | "uniquedeviceid" | "udid" => "Device ID",
        "clientid" | "clientguid" | "clientuuid" | "metricsclientid" | "clientuniqueid" => "Client ID",
        "installid" | "installguid" | "installuuid" | "installationid" | "installationguid" | "installationuuid" | "firstinstallid"
        | "appinstallid" => "Installation ID",
        "telemetryid" | "telemetryguid" | "telemetryclientid" | "telemetrydeviceid" | "diagnosticid" | "diagnosticsid" | "analyticsid"
        | "sqmid" | "analyticsclientid" | "trackingid" => "Telemetry ID",
        "userguid" | "useruuid" | "userid" | "anonymousid" | "anonymoususerid" | "anonid" | "anonuserid" | "visitorid" | "visitoruuid"
        | "distinctid" => "User ID",
        "profileid" | "profileguid" | "profileuuid" => "Profile ID",
        "instanceid" | "instanceguid" | "instanceuuid" | "appinstanceid" | "appinstanceguid" => "Instance ID",
        "computerid" | "computerguid" | "hardwareid" | "hwid" | "systemid" | "hostid" | "hostguid" | "pcid" | "pcguid" => "Computer ID",
        "advertisingid" | "advertisementid" => "Advertising ID",
        "uniqueid" | "uniqueguid" | "uuid" | "persistentid" | "persistentguid" => "Persistent ID",
        _ => return None,
    })
}

fn excluded(path: &str) -> bool {
    // Registration catalogs contain huge numbers of class and package GUIDs.
    let path = path.to_ascii_lowercase();
    path.split('\\').any(|p| {
        matches!(
            p,
            "classes"
                | "clsid"
                | "typelib"
                | "interface"
                | "installer"
                | "uninstall"
                | "winsxs"
                | "component based servicing"
                | "appmodel"
                | "componentservicing"
                | "capabilityaccessmanager"
                | "propertysystem"
                | "eventlog"
                | "winevt"
                | "credentials"
                | "tokens"
                | "passwords"
                | "secrets"
                | "identitycrl"
                | "vault"
                | "protect"
                | "userassist"
                | "muicache"
                | "cryptography"
                | "windows defender"
                | "policies"
                | "fileexts"
                | "shell"
                | "bags"
                | "bagmru"
        )
    }) || path.contains(r"\microsoft\windows\currentversion\explorer")
        || path.contains(r"\microsoft\windows nt\currentversion\fonts")
        || path.contains(r"\microsoft\windows\currentversion\component")
        || path.contains(r"\microsoft\enrollments")
        || path.contains(r"\microsoft\windows\currentversion\diagnostics")
        || path.contains(r"\microsoft\sqmclient")
}

pub(super) fn registry_label(path: &str, name: &str) -> Option<&'static str> {
    let label = label(name)?;
    (ROOTS.iter().any(|r| below(path, r)) && !excluded(path) && matching_field(path, name).is_none()).then_some(label)
}

pub(super) fn looks_like_id(s: &str) -> bool {
    let v = s.trim();
    let hex = v.trim_matches(['{', '}']).replace('-', "");
    (guid_shape(v) || (8..=128).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_hexdigit()))
        && !hex.bytes().all(|b| b == b'0')
        && !hex.bytes().all(|b| b.eq_ignore_ascii_case(&b'f'))
}

fn candidate(out: &mut Vec<SysItem>, path: &str, name: &str, t: u32, d: &[u8]) {
    let Some(label) = registry_label(path, name) else { return };
    let value = match t {
        win::REG_SZ if d.len() <= 512 => win::utf16_bytes(d),
        win::REG_BINARY if d.len() == 16 => super::super::devices::guid(d),
        _ => return,
    };
    if !looks_like_id(&value) {
        return;
    }
    let source = format!(r"{path}\{name}");
    let mut it = item("Applications", label, &source, &value, &source, APP, CANDIDATE);
    it.set("Evidence", "Candidate");
    it.set("Provider", REG);
    out.push(if original_label(name).is_some() { it } else { super::extended(it) });
}

pub(super) fn saved(out: &mut Vec<SysItem>, k: &RegKeyRecord) {
    if out.len() >= MAX_IDS || !ROOTS.iter().any(|r| below(&k.path, r)) {
        return;
    }
    for v in &k.values {
        if let Some(data) = v.data.as_deref() {
            candidate(out, &k.path, &v.name, v.vtype, data);
        }
    }
}

struct Search<'a> {
    p: &'a ScanProgress,
    deadline: Instant,
    keys: usize,
    partial: bool,
    rows: Vec<SysItem>,
}

impl Search<'_> {
    fn stop(&self) -> bool {
        self.keys >= MAX_KEYS || self.rows.len() >= MAX_IDS || self.p.cancelled() || Instant::now() >= self.deadline
    }

    fn walk(&mut self, k: &RegKey, path: &str, depth: usize) {
        self.keys += 1;
        let Some(info) = k.info() else {
            self.partial = true;
            return;
        };
        // Ask for names first, then fetch only matching values. Never allocate
        // a buffer sized by a registry value or collect unrelated data.
        let mut name = [0u16; 64];
        let mut data = [0u8; 512];
        for i in 0..info.values {
            if self.stop() {
                self.partial = true;
                return;
            }
            let (mut n, mut len, mut t) = (name.len() as u32, data.len() as u32, 0);
            let rc = unsafe { RegEnumValueW(k.0, i, name.as_mut_ptr(), &mut n, std::ptr::null(), &mut t, std::ptr::null_mut(), &mut len) };
            match rc {
                ERROR_SUCCESS => {
                    if n > 48 || len > data.len() as u32 || !matches!(t, win::REG_SZ | win::REG_BINARY) {
                        continue;
                    }
                    let value_name = String::from_utf16_lossy(&name[..n as usize]);
                    if label(&value_name).is_none() {
                        continue;
                    }
                    name[n as usize] = 0;
                    let rc = unsafe {
                        windows_sys::Win32::System::Registry::RegQueryValueExW(
                            k.0,
                            name.as_ptr(),
                            std::ptr::null(),
                            &mut t,
                            data.as_mut_ptr(),
                            &mut len,
                        )
                    };
                    if rc == ERROR_SUCCESS {
                        candidate(&mut self.rows, path, &value_name, t, &data[..len as usize]);
                    } else {
                        self.partial = true;
                    }
                }
                ERROR_NO_MORE_ITEMS => break,
                ERROR_MORE_DATA => continue,
                _ => {
                    self.partial = true;
                    break;
                }
            }
        }
        if info.subkeys == 0 {
            return;
        }
        if depth >= MAX_DEPTH {
            self.rows.push(gap(REG, path, "Depth limit"));
            return;
        }
        let children = k.subkeys();
        if children.len() < info.subkeys as usize {
            self.rows.push(gap(REG, path, "Partial key"));
        }
        for name in children {
            if self.stop() {
                self.partial = true;
                return;
            }
            let sub = format!(r"{path}\{name}");
            if excluded(&sub) {
                continue;
            }
            match k.open_sub_checked(&name) {
                Ok(Some(child)) => self.walk(&child, &sub, depth + 1),
                Ok(None) => {}
                Err(_) => {
                    // KEY_READ includes READ_CONTROL and notifications. Only ask
                    // for the two operations the inventory actually needs.
                    use windows_sys::Win32::System::Registry::{KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE};
                    if let Some(child) = RegKey::open_with(k.0, &name, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS) {
                        self.walk(&child, &sub, depth + 1);
                    } else if let Some(child) = RegKey::open_with(k.0, &name, KEY_QUERY_VALUE) {
                        self.walk(&child, &sub, depth + 1);
                    } else {
                        self.rows.push(gap(REG, &sub, "Restricted key"));
                    }
                }
            }
        }
    }
}

pub(super) fn gap(provider: &str, path: &str, why: &'static str) -> SysItem {
    let mut gap = failed("Applications", provider);
    gap.set("Unreadable path", path);
    gap.set("Context", path);
    gap.set("Evidence", why);
    gap.key.push_str(&format!(" [{}]", super::short_key(path)));
    gap
}

/// Read only selected JSON fields. Never include a path from inside the JSON,
/// or traverse an arbitrary profile path supplied by a settings file.
fn extract(json: &mut Json<'_>, path: &[&str]) -> Result<Option<String>, String> {
    let Some((first, rest)) = path.split_first() else { return json.opt_string() };
    let mut value = None;
    json.object(|j, k| {
        if k == *first {
            value = extract(j, rest)?;
            Ok(())
        } else {
            j.skip()
        }
    })?;
    Ok(value)
}

fn settings(out: &mut Vec<SysItem>, app: &str, file: &Path, fields: &[(&[&str], &str, &str)]) {
    let f = match std::fs::File::open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            out.push(gap(FILES, &file.to_string_lossy(), "Cannot open"));
            return;
        }
    };
    let mut text = String::new();
    if f.take(MAX_JSON + 1).read_to_string(&mut text).is_err() || text.len() as u64 > MAX_JSON {
        out.push(gap(FILES, &file.to_string_lossy(), "Read or size limit"));
        return;
    }
    for &(path, label, why) in fields {
        let v = extract(&mut Json::new(&text, "settings"), path);
        let Ok(value) = v else {
            out.push(gap(FILES, &file.to_string_lossy(), "Invalid JSON"));
            return;
        };
        if let Some(value) = value.filter(|v| looks_like_id(v)) {
            let source = format!("{} / {}", file.display(), path.join("."));
            let mut it = item("Applications", label, app, &value, &source, APP, why);
            it.set("Evidence", "Named setting");
            it.set("Provider", FILES);
            out.push(if label == "Telemetry MAC machine ID" { super::extended(it) } else { it });
        }
    }
}

fn app_files(out: &mut Vec<SysItem>, p: &ScanProgress) {
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let roaming = std::env::var_os("APPDATA").map(PathBuf::from);
    for (browser, root) in super::super::traces::chromium_roots(local.as_deref(), roaming.as_deref()) {
        if p.cancelled() {
            return;
        }
        settings(
            out,
            &browser,
            &root.join("Local State"),
            &[
                (&["user_experience_metrics", "client_id"], "Metrics client ID", "Local browser metrics client identifier."),
                (
                    &["user_experience_metrics", "provisional_client_id"],
                    "Provisional metrics client ID",
                    "Local provisional browser metrics identifier.",
                ),
            ],
        );
    }
    if let Some(base) = roaming {
        for product in ["Mozilla\\Firefox", "Thunderbird", "LibreWolf", "Waterfox"] {
            if let Ok(files) = std::fs::read_dir(base.join(product).join("Profiles")) {
                for f in files.flatten().filter(|f| f.file_type().is_ok_and(|t| t.is_dir())).take(512) {
                    if p.cancelled() {
                        return;
                    }
                    let app = format!("{} / {}", product, f.file_name().to_string_lossy());
                    settings(
                        out,
                        &app,
                        &f.path().join(r"datareporting\state.json"),
                        &[
                            (&["clientID"], "Telemetry client ID", "Telemetry client identifier for this profile."),
                            (&["profileGroupID"], "Profile group ID", "Group identifier recorded alongside the profile's client ID."),
                        ],
                    );
                }
            }
        }
        for app in ["Code", "Code - Insiders", "VSCodium", "Cursor", "Windsurf"] {
            settings(
                out,
                app,
                &base.join(app).join(r"User\globalStorage\storage.json"),
                &[
                    (&["telemetry.machineId"], "Telemetry machine ID", "Machine identifier in editor telemetry settings."),
                    (&["telemetry.sqmId"], "Telemetry SQM ID", "SQM identifier stored by the editor."),
                    (&["telemetry.devDeviceId"], "Developer device ID", "Developer device identifier stored by the editor."),
                    (&["telemetry.macMachineId"], "Telemetry MAC machine ID", "Identifier stored in the editor's telemetry settings."),
                ],
            );
        }
    }
}

pub fn application_ids(p: &ScanProgress) -> Vec<SysItem> {
    let mut search = Search { p, deadline: Instant::now() + Duration::from_secs(8), keys: 0, partial: false, rows: Vec::new() };
    for &path in ROOTS {
        if let Some(k) = RegKey::open_path(path) {
            search.walk(&k, path, 0);
        } else {
            search.partial = true;
        }
    }
    if search.partial {
        let mut marker = failed("Applications", REG);
        marker.set(
            "Evidence",
            if search.keys >= MAX_KEYS {
                "Key limit"
            } else if search.rows.len() >= MAX_IDS {
                "ID limit"
            } else if Instant::now() >= search.deadline {
                "Time limit"
            } else {
                "Incomplete scan"
            },
        );
        search.rows.push(marker);
    }
    if !p.cancelled() {
        app_files(&mut search.rows, p);
        super::extra::containers(&mut search.rows);
        super::settings::collect(&mut search.rows, p);
    }
    search.rows
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sqm_ids_respect_the_application_exclusions_and_catalog() {
        let mut out = vec![];
        let d: Vec<u8> = win::wide("12345678-9abc-4def-8123-456789012345").into_iter().flat_map(u16::to_le_bytes).collect();
        candidate(&mut out, r"HKCU\Software\Microsoft\IdentityCRL", "SQMUserId", win::REG_SZ, &d);
        candidate(&mut out, r"HKCU\Software\Example", "SQMUserId", win::REG_SZ, &d);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].get("Evidence"), Some("Candidate"));
        assert_eq!(out[0].get("Introduced"), Some("3"));
    }

    #[test]
    fn only_named_identifiers_and_no_secrets() {
        let mut out = vec![];
        let d: Vec<u8> = win::wide("{12345678-9abc-4def-8123-456789012345}").into_iter().flat_map(u16::to_le_bytes).collect();
        for name in ["Password", "ProductKey", "AccessToken", "Cookies", "ClientSecret", "CLSID", "TokenId", "AccountKey", "Unrelated"] {
            candidate(&mut out, r"HKCU\Software\Example", name, win::REG_SZ, &d);
        }
        candidate(&mut out, r"HKLM\Software\Classes\Example", "DeviceGuid", win::REG_SZ, &d);
        candidate(&mut out, r"HKCU\Software\Example", "MachineId", win::REG_SZ, b"not a guid");
        assert!(out.is_empty());
        candidate(&mut out, r"HKCU\Software\Example", "install_id", win::REG_SZ, &d);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].get("Evidence"), Some("Candidate"));
        let mut j = Json::new(r#"{"token":"never","abc":{"client_id":"yes","secret":"no"}}"#, "test");
        assert_eq!(extract(&mut j, &["abc", "client_id"]).unwrap().as_deref(), Some("yes"));
    }
}
