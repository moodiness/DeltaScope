//! Traces of an attack, and a place to hide one: the event logs (on or off, size, retention, when
//! each one was last cleared), the volume shadow copies that System Restore and Previous Versions
//! bring files back from (and the space they may use), and the browser extensions of the current
//! user (Chromium browsers and Firefox).
//!
//! The Security log and the shadow copies can only be read as administrator. Without administrator
//! rights, what could not be read is UNREADABLE, and the shadow copies are one item keyed
//! UNREADABLE, so that "could not be read" is never taken for "none".

use std::collections::HashMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use windows::core::{BSTR, PCWSTR};
use windows::Win32::System::Com::{CoSetProxyBlanket, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE};
use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemContext, IWbemServices, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
};
use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetVolumePathNamesForVolumeNameW};

use super::system::{wmi_connect, wmi_str, ComGuard};
use crate::model::{Change, ChangeKind, PropDiff, SysItem, SEP, UNREADABLE};
use crate::{text, win};

fn yes_no(b: bool) -> String {
    if b { "yes" } else { "no" }.to_string()
}

// ---------------------------------------------------------------------------------------------
// Event logs (Windows Event Log API)
// ---------------------------------------------------------------------------------------------

/// The logs watched: (name, on in a default installation of Windows). A log that does not exist
/// on this PC (Sysmon not installed...) has no item.
const EVENT_LOGS: &[(&str, bool)] = &[
    ("Application", true),
    ("Security", true),
    ("Setup", true),
    ("System", true),
    ("Windows PowerShell", true),
    ("Microsoft-Windows-PowerShell/Operational", true),
    ("Microsoft-Windows-Sysmon/Operational", true),
    ("Microsoft-Windows-TaskScheduler/Operational", false),
    ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", true),
    ("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", true),
    ("Microsoft-Windows-Windows Defender/Operational", true),
    ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", true),
    ("Microsoft-Windows-WMI-Activity/Operational", true),
    ("Microsoft-Windows-WinRM/Operational", true),
    ("Microsoft-Windows-Bits-Client/Operational", true),
    ("Microsoft-Windows-CodeIntegrity/Operational", true),
];

/// "Last cleared" of a log that no clear event names: never cleared, or so long ago that the event
/// saying so is no longer in the log.
const NO_CLEAR_RECORDED: &str = "none recorded";

/// A log cleared less than this many days before a security check is a point of interest.
const RECENT_CLEAR_DAYS: f64 = 7.0;

/// Longest wait for the next events of a query, and for a whole search of clear events.
const EVT_TIMEOUT_MS: u32 = 5_000;
const CLEAR_SEARCH_CAP: Duration = Duration::from_secs(10);

windows_targets::link!("wevtapi.dll" "system" fn EvtOpenChannelConfig(session: isize, channel: *const u16, flags: u32) -> isize);
windows_targets::link!("wevtapi.dll" "system" fn EvtGetChannelConfigProperty(config: isize, id: i32, flags: u32, size: u32, buffer: *mut EvtVariant, used: *mut u32) -> i32);
windows_targets::link!("wevtapi.dll" "system" fn EvtQuery(session: isize, path: *const u16, query: *const u16, flags: u32) -> isize);
windows_targets::link!("wevtapi.dll" "system" fn EvtNext(results: isize, size: u32, events: *mut isize, timeout: u32, flags: u32, returned: *mut u32) -> i32);
windows_targets::link!("wevtapi.dll" "system" fn EvtCreateRenderContext(count: u32, paths: *const *const u16, flags: u32) -> isize);
windows_targets::link!("wevtapi.dll" "system" fn EvtRender(context: isize, fragment: isize, flags: u32, size: u32, buffer: *mut c_void, used: *mut u32, count: *mut u32) -> i32);
windows_targets::link!("wevtapi.dll" "system" fn EvtClose(object: isize) -> i32);

const ERROR_INVALID_DATA: u32 = 13;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_TIMEOUT: u32 = 1460;
const ERROR_EVT_CHANNEL_NOT_FOUND: u32 = 15007;
// EVT_CHANNEL_CONFIG_PROPERTY_ID
const CHANNEL_ENABLED: i32 = 0;
const CHANNEL_RETENTION: i32 = 6;
const CHANNEL_AUTO_BACKUP: i32 = 7;
const CHANNEL_MAX_SIZE: i32 = 8;
const CHANNEL_LOG_FILE: i32 = 9;
// EVT_QUERY_FLAGS
const QUERY_CHANNEL_PATH: u32 = 0x1;
const QUERY_REVERSE_DIRECTION: u32 = 0x200;
// EVT_VARIANT_TYPE
const VAR_STRING: u32 = 1;
const VAR_UINT16: u32 = 6;
const VAR_UINT32: u32 = 8;
const VAR_UINT64: u32 = 10;
const VAR_BOOLEAN: u32 = 13;
const VAR_FILETIME: u32 = 17;
const VAR_TYPE_MASK: u32 = 0x7f;

/// EVT_VARIANT: a value, or a pointer into the buffer that holds it.
#[repr(C)]
struct EvtVariant {
    value: u64,
    _count: u32,
    kind: u32,
}

/// A handle of the Event Log API, closed on drop.
struct EvtHandle(isize);

impl Drop for EvtHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { EvtClose(self.0) };
        }
    }
}

enum EvtValue {
    Text(String),
    Number(u64),
    Flag(bool),
    Time(u64),
    Other,
}

impl EvtValue {
    /// # Safety
    /// A string value must point to a NUL-terminated string (in the buffer `v` was read from).
    unsafe fn read(v: &EvtVariant) -> EvtValue {
        match v.kind & VAR_TYPE_MASK {
            VAR_STRING if v.value != 0 => EvtValue::Text(win::from_wide_ptr(v.value as *const u16)),
            VAR_BOOLEAN => EvtValue::Flag(v.value as u32 != 0),
            VAR_UINT16 => EvtValue::Number(v.value & 0xFFFF),
            VAR_UINT32 => EvtValue::Number(v.value & 0xFFFF_FFFF),
            VAR_UINT64 => EvtValue::Number(v.value),
            VAR_FILETIME => EvtValue::Time(v.value),
            _ => EvtValue::Other,
        }
    }

    fn flag(self) -> Option<bool> {
        if let EvtValue::Flag(b) = self { Some(b) } else { None }
    }

    fn number(self) -> Option<u64> {
        if let EvtValue::Number(n) = self { Some(n) } else { None }
    }

    fn text(self) -> Option<String> {
        if let EvtValue::Text(s) = self { Some(s) } else { None }
    }

    fn time(self) -> Option<u64> {
        if let EvtValue::Time(t) = self { Some(t) } else { None }
    }
}

#[derive(Default)]
struct ChannelConfig {
    enabled: Option<bool>,
    retention: Option<bool>,
    auto_backup: Option<bool>,
    max_size: Option<u64>,
    file: Option<String>,
}

/// The configuration of a log; Err(Windows error code) when it cannot be read
/// (ERROR_EVT_CHANNEL_NOT_FOUND: no such log on this PC).
fn channel_config(name: &str) -> Result<ChannelConfig, u32> {
    let w = win::wide(name);
    let h = EvtHandle(unsafe { EvtOpenChannelConfig(0, w.as_ptr(), 0) });
    if h.0 == 0 {
        return Err(win::last_error());
    }
    let prop = |id: i32| channel_property(&h, id);
    Ok(ChannelConfig {
        enabled: prop(CHANNEL_ENABLED).and_then(EvtValue::flag),
        retention: prop(CHANNEL_RETENTION).and_then(EvtValue::flag),
        auto_backup: prop(CHANNEL_AUTO_BACKUP).and_then(EvtValue::flag),
        max_size: prop(CHANNEL_MAX_SIZE).and_then(EvtValue::number),
        file: prop(CHANNEL_LOG_FILE).and_then(EvtValue::text),
    })
}

/// The file a log is kept in, environment variables expanded ("C:\Windows\System32\winevt\Logs\
/// Security.evtx"); None when its configuration cannot be read.
pub fn log_file(channel: &str) -> Option<String> {
    channel_config(channel).ok()?.file.filter(|f| !f.trim().is_empty()).map(|f| win::expand_env(f.trim()))
}

fn channel_property(h: &EvtHandle, id: i32) -> Option<EvtValue> {
    // u64 elements: the buffer is aligned for EVT_VARIANT
    let mut buf: Vec<u64> = vec![0; 64];
    loop {
        let mut used = 0u32;
        let size = std::mem::size_of_val(buf.as_slice()) as u32;
        if unsafe { EvtGetChannelConfigProperty(h.0, id, 0, size, buf.as_mut_ptr() as *mut EvtVariant, &mut used) } != 0 {
            return Some(unsafe { EvtValue::read(&*(buf.as_ptr() as *const EvtVariant)) });
        }
        if win::last_error() != ERROR_INSUFFICIENT_BUFFER || used <= size || used > 1 << 20 {
            return None;
        }
        buf.resize((used as usize).div_ceil(8), 0);
    }
}

/// A log-clear event: its record number, which log, when (FILETIME), by whom ("DOMAIN\user").
#[derive(Clone)]
struct Cleared {
    record: u64,
    log: String,
    time: u64,
    by: String,
}

impl Cleared {
    /// "2026-12-17 19:43:05 by DOMAIN\user"
    fn text(&self) -> String {
        let when = win::format_filetime(self.time);
        if self.by.is_empty() {
            when
        } else {
            format!("{} by {}", when, self.by)
        }
    }
}

/// What a log-clear event says (the Security log's own event 1102 names no log).
const CLEAR_FIELDS: [&str; 5] = [
    "Event/System/EventRecordID",
    "Event/System/TimeCreated/@SystemTime",
    "Event/UserData/LogFileCleared/Channel",
    "Event/UserData/LogFileCleared/SubjectDomainName",
    "Event/UserData/LogFileCleared/SubjectUserName",
];

/// The clear events found in a log by the last search, and the newest record it covered: the next
/// searches only read the events written since (the live monitor scans every few seconds, and
/// reading a large log takes seconds).
struct ClearSearch {
    oldest: u64,
    covered: u64,
    found: Vec<Cleared>,
}

static CLEAR_SEARCHES: OnceLock<Mutex<HashMap<(String, u32), ClearSearch>>> = OnceLock::new();

/// The log-clear events (`event_id` written by the Event Log service) in `log`, newest first;
/// only the newest one with `newest_only`. Err(Windows error code) when the log cannot be read
/// (the Security log without administrator rights) or the search takes too long.
fn clear_events(log: &str, event_id: u32, newest_only: bool) -> Result<Vec<Cleared>, u32> {
    let paths: Vec<Vec<u16>> = CLEAR_FIELDS.iter().map(|p| win::wide(p)).collect();
    let ptrs: Vec<*const u16> = paths.iter().map(|p| p.as_ptr()).collect();
    // EvtRenderContextValues
    let context = EvtHandle(unsafe { EvtCreateRenderContext(ptrs.len() as u32, ptrs.as_ptr(), 0) });
    if context.0 == 0 {
        return Err(win::last_error());
    }
    let searches = CLEAR_SEARCHES.get_or_init(Default::default);
    let key = (log.to_string(), event_id);
    let previous = searches.lock().ok().and_then(|mut s| s.remove(&key));
    let Some(newest) = edge_record(&context, log, true)? else { return Ok(Vec::new()) };
    let oldest = edge_record(&context, log, false)?.unwrap_or(newest);
    // A log only grows, and overwrites its oldest events when full: otherwise, search it again
    let (mut found, mut covered) = match previous.filter(|p| p.oldest <= oldest && p.covered <= newest) {
        Some(p) => (p.found, p.covered),
        None => (Vec::new(), 0),
    };
    if covered < newest {
        let new = search_clear_events(&context, log, event_id, covered, newest_only)?;
        covered = new.iter().map(|c| c.record).fold(newest, u64::max);
        found.retain(|c| !new.iter().any(|n| n.record == c.record));
        found.splice(0..0, new);
    }
    found.retain(|c| c.record >= oldest);
    if newest_only {
        found.truncate(1);
    }
    if let Ok(mut s) = searches.lock() {
        s.insert(key, ClearSearch { oldest, covered, found: found.clone() });
    }
    Ok(found)
}

/// The record number of the newest (or oldest) event of a log; None when the log is empty.
fn edge_record(context: &EvtHandle, log: &str, newest: bool) -> Result<Option<u64>, u32> {
    let (channel, all) = (win::wide(log), win::wide("*"));
    let flags = QUERY_CHANNEL_PATH | if newest { QUERY_REVERSE_DIRECTION } else { 0 };
    let results = EvtHandle(unsafe { EvtQuery(0, channel.as_ptr(), all.as_ptr(), flags) });
    if results.0 == 0 {
        return Err(win::last_error());
    }
    let (mut raw, mut n) = (0isize, 0u32);
    if unsafe { EvtNext(results.0, 1, &mut raw, EVT_TIMEOUT_MS, 0, &mut n) } == 0 {
        return match win::last_error() {
            ERROR_NO_MORE_ITEMS => Ok(None),
            e => Err(e),
        };
    }
    let event = EvtHandle(raw);
    let mut buf: Vec<u64> = vec![0; 128];
    let record = render_values(context, &event, &mut buf).and_then(|v| v.into_iter().next()).and_then(EvtValue::number);
    record.map(Some).ok_or(ERROR_INVALID_DATA)
}

/// The log-clear events of `log` newer than record `after`, newest first.
fn search_clear_events(context: &EvtHandle, log: &str, event_id: u32, after: u64, newest_only: bool) -> Result<Vec<Cleared>, u32> {
    let query = win::wide(&format!(
        "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID={}) and (EventRecordID>{})]]",
        event_id, after
    ));
    let channel = win::wide(log);
    let started = Instant::now();
    let results = EvtHandle(unsafe { EvtQuery(0, channel.as_ptr(), query.as_ptr(), QUERY_CHANNEL_PATH | QUERY_REVERSE_DIRECTION) });
    if results.0 == 0 {
        return Err(win::last_error());
    }
    let mut out = Vec::new();
    let mut buf: Vec<u64> = vec![0; 128];
    loop {
        let mut raw = [0isize; 16];
        let mut n = 0u32;
        if unsafe { EvtNext(results.0, raw.len() as u32, raw.as_mut_ptr(), EVT_TIMEOUT_MS, 0, &mut n) } == 0 {
            match win::last_error() {
                ERROR_NO_MORE_ITEMS => break,
                e => return Err(e),
            }
        }
        let events: Vec<EvtHandle> = raw[..(n as usize).min(raw.len())].iter().map(|&h| EvtHandle(h)).collect();
        for ev in &events {
            let Some(mut v) = render_values(context, ev, &mut buf) else { continue };
            v.resize_with(CLEAR_FIELDS.len(), || EvtValue::Other);
            let mut v = v.into_iter();
            let (record, time, channel, domain, user) = (v.next(), v.next(), v.next(), v.next(), v.next());
            let (Some(record), Some(time)) = (record.and_then(EvtValue::number), time.and_then(EvtValue::time)) else { continue };
            let (domain, user) = (domain.and_then(EvtValue::text).unwrap_or_default(), user.and_then(EvtValue::text).unwrap_or_default());
            let by = match (domain.trim(), user.trim()) {
                (_, "") => String::new(),
                ("", u) => u.to_string(),
                (d, u) => format!("{}\\{}", d, u),
            };
            out.push(Cleared { record, log: channel.and_then(EvtValue::text).unwrap_or_else(|| log.to_string()), time, by });
        }
        if newest_only && !out.is_empty() {
            break;
        }
        if started.elapsed() > CLEAR_SEARCH_CAP {
            return Err(ERROR_TIMEOUT);
        }
    }
    Ok(out)
}

/// The values a render context selects in an event.
fn render_values(context: &EvtHandle, event: &EvtHandle, buf: &mut Vec<u64>) -> Option<Vec<EvtValue>> {
    loop {
        let (mut used, mut count) = (0u32, 0u32);
        let size = std::mem::size_of_val(buf.as_slice()) as u32;
        // EvtRenderEventValues
        if unsafe { EvtRender(context.0, event.0, 0, size, buf.as_mut_ptr() as *mut c_void, &mut used, &mut count) } != 0 {
            let n = (count as usize).min(used as usize / std::mem::size_of::<EvtVariant>());
            let vars = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const EvtVariant, n) };
            return Some(vars.iter().map(|v| unsafe { EvtValue::read(v) }).collect());
        }
        if win::last_error() != ERROR_INSUFFICIENT_BUFFER || used <= size || used > 1 << 20 {
            return None;
        }
        buf.resize((used as usize).div_ceil(8), 0);
    }
}

fn retention_text(retention: bool, auto_backup: bool) -> &'static str {
    match (retention, auto_backup) {
        (false, _) => "overwrite the oldest events when full",
        (true, true) => "archive the log when full",
        (true, false) => "keep every event, stop logging when full",
    }
}

/// One item per watched log: on or off, maximum size, what happens when it is full, its file, and
/// when it was last cleared.
pub fn event_logs() -> Vec<SysItem> {
    // Clearing a log writes event 104 in the System log, naming the log; clearing the Security
    // log writes event 1102 in the Security log itself
    let system = clear_events("System", 104, false);
    let security = clear_events("Security", 1102, true);
    let mut out = Vec::new();
    for &(name, _) in EVENT_LOGS {
        let config = match channel_config(name) {
            Err(ERROR_EVT_CHANNEL_NOT_FOUND) => continue,
            r => r.unwrap_or_default(),
        };
        let or_unreadable = |v: Option<String>| v.unwrap_or_else(|| UNREADABLE.to_string());
        let mut it = SysItem::new("eventlogs", name);
        it.set("Enabled", or_unreadable(config.enabled.map(yes_no)));
        it.set("Maximum size", or_unreadable(config.max_size.map(text::size)));
        let auto_backup = config.auto_backup.unwrap_or(false);
        it.set("Retention", or_unreadable(config.retention.map(|r| retention_text(r, auto_backup).to_string())));
        it.set("Log file", or_unreadable(config.file));
        let last = if name == "Security" {
            security.as_ref().map(|v| v.first())
        } else {
            system.as_ref().map(|v| v.iter().find(|c| c.log.eq_ignore_ascii_case(name)))
        };
        it.set(
            "Last cleared",
            match last {
                Ok(Some(c)) => c.text(),
                Ok(None) => NO_CLEAR_RECORDED.to_string(),
                Err(_) => UNREADABLE.to_string(),
            },
        );
        out.push(it);
    }
    out
}

/// The time at the start of a "Last cleared" value ("2026-12-17 19:43:05 by ..."), when it has one.
fn clear_time(value: &str) -> Option<&str> {
    let t = value.get(..19)?;
    let b = t.as_bytes();
    (b[4] == b'-' && b[7] == b'-' && b[10] == b' ' && b[13] == b':' && b[16] == b':').then_some(t)
}

/// Seconds since 1970-01-01 of a "2026-12-17 19:43:05" date and time.
fn epoch_seconds(t: &str) -> Option<i64> {
    let n = |r: std::ops::Range<usize>| t.get(r).and_then(|s| s.parse::<i64>().ok());
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hh, mm, ss) = (n(11..13)?, n(14..16)?, n(17..19)?);
    // Days from the civil date (H. Hinnant's algorithm)
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// The local time now, as "2026-12-17 19:43:05".
fn local_now() -> String {
    win::format_filetime(win::filetime_now())
}

/// A "Last cleared" value less than RECENT_CLEAR_DAYS before `now` (both local times).
fn cleared_recently(value: &str, now: &str) -> bool {
    let (Some(t), Some(now)) = (clear_time(value).and_then(epoch_seconds), epoch_seconds(now)) else { return false };
    ((now - t) as f64) < RECENT_CLEAR_DAYS * 86_400.0
}

// ---------------------------------------------------------------------------------------------
// Volume shadow copies (WMI, administrators only)
// ---------------------------------------------------------------------------------------------

/// Keys of the shadow copy storage items start with this, followed by the drive: "Storage > C:".
const STORAGE: &str = "Storage";
/// Longest wait for one WMI object (starting the Volume Shadow Copy service takes a few seconds).
const WMI_TIMEOUT_MS: i32 = 15_000;
/// IEnumWbemClassObject::Next: no object came in time.
const WBEM_S_TIMEDOUT: i32 = 0x40004;
/// Shadow copies are read again at least this often, even when no device came or went (the space
/// they may use can change without that).
const SHADOW_REREAD: Duration = Duration::from_secs(60);

/// The last shadow copies read through WMI, and the shadow copy devices there were then.
struct ShadowRead {
    devices: Vec<String>,
    at: Instant,
    items: Vec<SysItem>,
}

static LAST_SHADOW_READ: Mutex<Option<ShadowRead>> = Mutex::new(None);

/// One item per shadow copy, keyed by its ID (with its drive, creation time and device), and one
/// per shadow copy storage (with the most space shadow copies may use). Without administrator
/// rights, or when Windows does not answer, one item keyed UNREADABLE says so.
pub fn shadow_copies() -> Vec<SysItem> {
    if !win::is_admin() {
        return vec![not_read("Windows lists shadow copies only to administrators")];
    }
    // Reading them through WMI takes long and starts the Volume Shadow Copy service: the live
    // monitor reads them again only when a shadow copy device comes or goes, or after a while
    let devices = shadow_devices();
    if let (Some(d), Ok(last)) = (&devices, LAST_SHADOW_READ.lock()) {
        if let Some(last) = last.as_ref().filter(|l| l.devices == *d && l.at.elapsed() < SHADOW_REREAD) {
            return last.items.clone();
        }
    }
    let _com = ComGuard::new();
    match unsafe { read_shadow_copies() } {
        Ok(items) => {
            if let (Some(devices), Ok(mut last)) = (devices, LAST_SHADOW_READ.lock()) {
                *last = Some(ShadowRead { devices, at: Instant::now(), items: items.clone() });
            }
            items
        }
        Err(why) => {
            // WMI did not answer this time: while no shadow copy came or went, the last read holds
            // (the live monitor would otherwise show them all deleted)
            if let (Some(d), Ok(last)) = (&devices, LAST_SHADOW_READ.lock()) {
                if let Some(last) = last.as_ref().filter(|l| l.devices == *d) {
                    return last.items.clone();
                }
            }
            vec![not_read(why)]
        }
    }
}

windows_targets::link!("ntdll.dll" "system" fn NtOpenDirectoryObject(handle: *mut isize, access: u32, attributes: *const ObjectAttributes) -> i32);
windows_targets::link!("ntdll.dll" "system" fn NtQueryDirectoryObject(handle: isize, buffer: *mut c_void, length: u32, single: u8, restart: u8, context: *mut u32, returned: *mut u32) -> i32);
windows_targets::link!("ntdll.dll" "system" fn NtClose(handle: isize) -> i32);

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root: isize,
    name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *const c_void,
    security_qos: *const c_void,
}

/// OBJECT_DIRECTORY_INFORMATION
#[repr(C)]
struct DirectoryEntry {
    name: UnicodeString,
    type_name: UnicodeString,
}

/// The names of the shadow copy devices ("HarddiskVolumeShadowCopy3"), sorted: one per shadow
/// copy. None when the object directory of the devices cannot be listed.
fn shadow_devices() -> Option<Vec<String>> {
    let mut names = devices("HarddiskVolumeShadowCopy")?;
    names.retain(|name| numbered_shadow_device(name));
    Some(names)
}

fn numbered_shadow_device(name: &str) -> bool {
    // Some Windows builds also expose HarddiskVolumeShadowCopy{GUID}
    // alongside the numbered DeviceObject returned by Win32_ShadowCopy.
    name.strip_prefix("HarddiskVolumeShadowCopy")
        .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
}

/// The names of the devices that start with `prefix`, sorted.
fn devices(prefix: &str) -> Option<Vec<String>> {
    const DIRECTORY_QUERY: u32 = 1;
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    const STATUS_MORE_ENTRIES: i32 = 0x105;
    const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001A_u32 as i32;
    let path = win::wide(r"\Device");
    let name = UnicodeString { length: ((path.len() - 1) * 2) as u16, maximum_length: (path.len() * 2) as u16, buffer: path.as_ptr() };
    let attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: 0,
        name: &name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null(),
        security_qos: std::ptr::null(),
    };
    let mut handle = 0isize;
    if unsafe { NtOpenDirectoryObject(&mut handle, DIRECTORY_QUERY, &attributes) } < 0 {
        return None;
    }
    let mut out = Vec::new();
    // u64 elements: the buffer is aligned for the entries
    let mut buf: Vec<u64> = vec![0; 8192];
    let (mut context, mut first, mut ok) = (0u32, true, true);
    loop {
        let mut returned = 0u32;
        let size = std::mem::size_of_val(buf.as_slice()) as u32;
        let status = unsafe { NtQueryDirectoryObject(handle, buf.as_mut_ptr() as *mut c_void, size, 0, first as u8, &mut context, &mut returned) };
        first = false;
        if status == STATUS_NO_MORE_ENTRIES {
            break;
        }
        if status < 0 {
            ok = false;
            break;
        }
        // An array of entries that ends with an empty one
        let entries = buf.as_ptr() as *const DirectoryEntry;
        let max = std::mem::size_of_val(buf.as_slice()) / std::mem::size_of::<DirectoryEntry>();
        for i in 0..max {
            let e = unsafe { &*entries.add(i) };
            if e.name.buffer.is_null() {
                break;
            }
            let n = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(e.name.buffer, e.name.length as usize / 2) });
            if n.starts_with(prefix) {
                out.push(n);
            }
        }
        if status != STATUS_MORE_ENTRIES {
            break;
        }
    }
    unsafe { NtClose(handle) };
    out.sort();
    ok.then_some(out)
}

fn not_read(why: &str) -> SysItem {
    let mut it = SysItem::new("shadows", UNREADABLE);
    it.set("Reason", why);
    it
}

unsafe fn read_shadow_copies() -> Result<Vec<SysItem>, &'static str> {
    let svc = wmi_connect(r"ROOT\CIMV2").map_err(|_| "WMI did not answer")?;
    let copies = wmi_objects(&svc, "SELECT ID, VolumeName, InstallDate, DeviceObject FROM Win32_ShadowCopy")?;
    let storages = wmi_objects(&svc, "SELECT Volume, DiffVolume, MaxSpace FROM Win32_ShadowStorage")?;
    let mut out = Vec::new();
    for o in &copies {
        let Some(id) = wmi_str(o, "ID").filter(|s| !s.trim().is_empty()) else { continue };
        let mut it = SysItem::new("shadows", id.trim());
        if let Some(v) = wmi_str(o, "VolumeName") {
            it.set("Volume", volume_label(&v));
        }
        if let Some(t) = wmi_str(o, "InstallDate") {
            it.set("Created", cim_time(&t).unwrap_or(t));
        }
        if let Some(d) = wmi_str(o, "DeviceObject") {
            it.set("Device object", d);
        }
        out.push(it);
    }
    for o in &storages {
        let Some(volume) = wmi_str(o, "Volume").and_then(|r| ref_device_id(&r)) else { continue };
        let diff = wmi_str(o, "DiffVolume").and_then(|r| ref_device_id(&r)).unwrap_or_else(|| volume.clone());
        let (label, on) = (volume_label(&volume), volume_label(&diff));
        let key = if on.eq_ignore_ascii_case(&label) {
            format!("{}{}{}", STORAGE, SEP, label)
        } else {
            format!("{}{}{} on {}", STORAGE, SEP, label, on)
        };
        let mut it = SysItem::new("shadows", key);
        let max = wmi_str(o, "MaxSpace").and_then(|s| s.trim().parse::<u64>().ok());
        it.set("Maximum size", max.map_or_else(|| UNREADABLE.to_string(), |m| max_size_text(m, volume_capacity(&diff), &on)));
        out.push(it);
    }
    Ok(out)
}

/// The objects a WMI query returns; Err when the query fails or an object takes too long to come
/// (an incomplete list would show shadow copies as deleted).
pub(super) unsafe fn wmi_objects(svc: &IWbemServices, query: &str) -> Result<Vec<IWbemClassObject>, &'static str> {
    const FAILED: &str = "The Volume Shadow Copy service did not answer";
    let en = svc
        .ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(query),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None::<&IWbemContext>,
        )
        .map_err(|_| FAILED)?;
    let _ = CoSetProxyBlanket(
        &en,
        RPC_C_AUTHN_WINNT,
        RPC_C_AUTHZ_NONE,
        PCWSTR::null(),
        RPC_C_AUTHN_LEVEL_CALL,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        None,
        EOAC_NONE,
    );
    let mut out = Vec::new();
    while out.len() < 10_000 {
        let mut objs: [Option<IWbemClassObject>; 1] = [None];
        let mut n = 0u32;
        let hr = en.Next(WMI_TIMEOUT_MS, &mut objs, &mut n);
        if hr.is_err() || hr.0 == WBEM_S_TIMEDOUT {
            return Err(FAILED);
        }
        match objs[0].take() {
            Some(o) if n > 0 => out.push(o),
            _ => break,
        }
    }
    Ok(out)
}

/// The DeviceID of a WMI reference to a volume: `Win32_Volume.DeviceID="\\\\?\\Volume{…}\\"` gives
/// `\\?\Volume{…}\`.
fn ref_device_id(r: &str) -> Option<String> {
    let start = r.find("DeviceID=\"")? + "DeviceID=\"".len();
    let rest = &r[start..];
    let end = rest.rfind('"')?;
    Some(rest[..end].replace(r"\\", r"\"))
}

/// "C:" for a volume ("\\?\Volume{…}\"), or the folder it is mounted on; the volume itself when it
/// has neither.
fn volume_label(volume: &str) -> String {
    let w = win::wide(volume);
    let mut buf = vec![0u16; 1024];
    let mut len = 0u32;
    if unsafe { GetVolumePathNamesForVolumeNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, &mut len) } != 0 {
        let first = win::from_wide(&buf);
        if !first.is_empty() {
            return first.trim_end_matches('\\').to_string();
        }
    }
    volume.to_string()
}

/// Size of a volume in bytes.
fn volume_capacity(volume: &str) -> Option<u64> {
    let w = win::wide(volume);
    let mut total = 0u64;
    let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), std::ptr::null_mut(), &mut total, std::ptr::null_mut()) };
    (ok != 0 && total > 0).then_some(total)
}

/// "20261217194305.123456+060" -> "2026-12-17 19:43:05" (the local time it holds).
fn cim_time(s: &str) -> Option<String> {
    let d = s.get(..14).filter(|d| d.bytes().all(|b| b.is_ascii_digit()))?;
    Some(format!("{}-{}-{} {}:{}:{}", &d[..4], &d[4..6], &d[6..8], &d[8..10], &d[10..12], &d[12..14]))
}

/// "10 GB (8.0 % of C:)", "unbounded".
fn max_size_text(max: u64, capacity: Option<u64>, on: &str) -> String {
    if max == u64::MAX {
        return "unbounded".into();
    }
    match capacity {
        Some(c) => {
            let p = max as f64 * 100.0 / c as f64;
            format!("{} ({} % of {})", text::size(max), if p < 10.0 { format!("{:.1}", p) } else { format!("{:.0}", p) }, on)
        }
        None => text::size(max),
    }
}

/// Bytes of a "Maximum size" value (u64::MAX: unbounded).
fn size_bytes(s: &str) -> Option<u64> {
    if s.starts_with("unbounded") {
        return Some(u64::MAX);
    }
    let mut parts = s.split_whitespace();
    let n: f64 = parts.next()?.parse().ok()?;
    let unit: u64 = match parts.next()? {
        "B" => 1,
        "KB" => 1 << 10,
        "MB" => 1 << 20,
        "GB" => 1 << 30,
        "TB" => 1 << 40,
        _ => return None,
    };
    Some((n * unit as f64) as u64)
}

/// The share of its drive a "Maximum size" value gives, in percent.
fn size_percent(s: &str) -> Option<f64> {
    s.split_once('(')?.1.split_whitespace().next()?.parse().ok()
}

/// Shadow copies may use under 1 GB, and under 5 % of the drive: Windows can keep few or none.
fn storage_almost_none(max: &str) -> bool {
    size_bytes(max).is_some_and(|b| b < 1 << 30) && size_percent(max).is_none_or(|p| p < 5.0)
}

/// Without administrator rights the shadow copies cannot be read: when only one of two snapshots
/// read them, both leave them out, so that none shows as added or deleted. True when something was
/// left out.
pub fn drop_unread_shadows(sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> bool {
    let unread = |v: &[SysItem]| v.iter().any(|i| i.category == "shadows" && i.key == UNREADABLE);
    if unread(sa) == unread(sb) {
        return false;
    }
    let n = sa.len() + sb.len();
    sa.retain(|i| i.category != "shadows");
    sb.retain(|i| i.category != "shadows");
    sa.len() + sb.len() < n
}

// ---------------------------------------------------------------------------------------------
// Browser extensions
// ---------------------------------------------------------------------------------------------

/// Chromium browsers: (name, under the roaming AppData folder rather than the local one, user data
/// folder). Opera keeps its profile directly in its folder.
const CHROMIUM_BROWSERS: &[(&str, bool, &str)] = &[
    ("Chrome", false, r"Google\Chrome\User Data"),
    ("Chrome Beta", false, r"Google\Chrome Beta\User Data"),
    ("Chrome Dev", false, r"Google\Chrome Dev\User Data"),
    ("Chrome Canary", false, r"Google\Chrome SxS\User Data"),
    ("Chromium", false, r"Chromium\User Data"),
    ("Edge", false, r"Microsoft\Edge\User Data"),
    ("Edge Beta", false, r"Microsoft\Edge Beta\User Data"),
    ("Edge Dev", false, r"Microsoft\Edge Dev\User Data"),
    ("Edge Canary", false, r"Microsoft\Edge SxS\User Data"),
    ("Brave", false, r"BraveSoftware\Brave-Browser\User Data"),
    ("Vivaldi", false, r"Vivaldi\User Data"),
    ("Opera", true, r"Opera Software\Opera Stable"),
    ("Opera GX", true, r"Opera Software\Opera GX Stable"),
];

/// Time budget for reading the browser files (they are cached: the live monitor rereads only the
/// files that changed).
const EXTENSIONS_TIME_CAP: Duration = Duration::from_secs(5);
/// JSON files larger than this are not read (browser preferences are well under 1 MB).
const MAX_JSON_FILE: u64 = 32 << 20;
/// Permissions listed per extension, at most.
const MAX_PERMISSIONS: usize = 200;

// "Source" of an extension, other than a store name
const SOURCE_POLICY: &str = "enterprise policy (forced install)";
const SOURCE_UNPACKED: &str = "unpacked folder (developer mode)";
const SOURCE_COMMAND_LINE: &str = "command line (--load-extension)";
const SOURCE_PROGRAM: &str = "another program on this PC";
const SOURCE_FILE: &str = "a file, not a store";
const SOURCE_DEFAULT: &str = "installed with the browser";
const SOURCE_OEM: &str = "installed by the PC maker";

/// The extensions of the current user in every profile of the Chromium browsers and of Firefox,
/// keyed "browser > profile > extension ID". The browsers' own component extensions are left out.
pub fn browser_extensions() -> Vec<SysItem> {
    let deadline = Instant::now() + EXTENSIONS_TIME_CAP;
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let roaming = std::env::var_os("APPDATA").map(PathBuf::from);
    let mut out = Vec::new();
    for (browser, root) in chromium_roots(local.as_deref(), roaming.as_deref()) {
        chromium_extensions(&browser, &root, deadline, &mut out);
    }
    if let Some(base) = &roaming {
        let root = base.join(r"Mozilla\Firefox");
        if root.is_dir() {
            for profile in firefox_profiles(&root) {
                let Some(addons) = read_json(&profile.join("extensions.json"), &["addons"], deadline) else { continue };
                out.extend(firefox_items(&file_name(&profile), &addons));
            }
        }
    }
    out
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.to_string_lossy().into_owned())
}

/// The user data folders of the Chromium browsers of the current user: the ones of
/// CHROMIUM_BROWSERS, and any other "User Data" folder holding a "Local State" file one or two
/// levels below the AppData folders (other editions and other browsers built on Chromium, such as
/// "BraveSoftware\Brave-Origin\User Data"), named after their folders. Apps built on Electron keep
/// a "Local State" file too, but not in a "User Data" folder: they are not browsers.
pub(super) fn chromium_roots(local: Option<&Path>, roaming: Option<&Path>) -> Vec<(String, PathBuf)> {
    let mut roots: Vec<(String, PathBuf)> = Vec::new();
    for &(browser, in_roaming, dir) in CHROMIUM_BROWSERS {
        if let Some(base) = if in_roaming { roaming } else { local } {
            let root = base.join(dir);
            if root.is_dir() {
                roots.push((browser.to_string(), root));
            }
        }
    }
    let known = |roots: &[(String, PathBuf)], p: &Path| {
        let p = p.to_string_lossy().to_lowercase();
        roots.iter().any(|(_, r)| r.to_string_lossy().to_lowercase() == p)
    };
    let subfolders = |dir: &Path| -> Vec<PathBuf> {
        let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
        // Not the junctions ("Application Data"): file_type() does not follow them
        let mut v: Vec<PathBuf> = rd.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect();
        v.sort();
        v
    };
    for base in [local, roaming].into_iter().flatten() {
        for vendor in subfolders(base) {
            let products = subfolders(&vendor);
            let found = std::iter::once((file_name(&vendor), vendor.join("User Data")))
                .chain(products.iter().map(|p| (file_name(p), p.join("User Data"))));
            for (name, root) in found {
                if root.join("Local State").is_file() && !known(&roots, &root) {
                    roots.push((browser_name(&name), root));
                }
            }
        }
    }
    roots
}

/// A browser's name from its folder: "Brave-Browser-Beta" is "Brave Beta".
fn browser_name(folder: &str) -> String {
    folder.replace("-Browser", "").replace(['-', '_'], " ").trim().to_string()
}

fn has_preferences(dir: &Path) -> bool {
    dir.join("Secure Preferences").is_file() || dir.join("Preferences").is_file()
}

/// The profile folders of a Chromium browser: "Default", "Profile 1"..., those its Local State
/// lists, and the user data folder itself (Opera).
fn chromium_profiles(root: &Path, deadline: Instant) -> Vec<PathBuf> {
    let mut names: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(root) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name == "Default" || name.starts_with("Profile ") {
                names.push(name);
            }
        }
    }
    if let Some(cache) = read_json(&root.join("Local State"), &["profile", "info_cache"], deadline) {
        // Folder names only: never a path
        let valid = |k: &str| !k.is_empty() && k != "." && k != ".." && !k.contains(['\\', '/', ':']);
        names.extend(cache.members().iter().map(|(k, _)| k.clone()).filter(|k| valid(k)));
    }
    names.sort_by_key(|n| n.to_lowercase());
    names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    let mut profiles: Vec<PathBuf> = std::iter::once(root.to_path_buf()).chain(names.iter().map(|n| root.join(n))).collect();
    profiles.retain(|p| has_preferences(p));
    profiles
}

/// The extensions of every profile of a Chromium browser, from "extensions.settings" of its
/// Secure Preferences and Preferences files.
fn chromium_extensions(browser: &str, root: &Path, deadline: Instant, out: &mut Vec<SysItem>) {
    for dir in chromium_profiles(root, deadline) {
        let mut settings: Vec<(String, Json)> = Vec::new();
        for file in ["Secure Preferences", "Preferences"] {
            let Some(s) = read_json(&dir.join(file), &["extensions", "settings"], deadline) else { continue };
            for (id, entry) in s.members() {
                match settings.iter_mut().find(|(k, _)| k == id) {
                    Some((_, e)) => e.fill_from(entry),
                    None => settings.push((id.clone(), entry.clone())),
                }
            }
        }
        let profile = file_name(&dir);
        for (id, entry) in &settings {
            if let Some(it) = chromium_item(browser, &profile, &dir, id, entry, deadline) {
                out.push(it);
            }
        }
    }
}

/// One extension of a Chromium profile; None for the browser's own component extensions and for
/// entries of extensions that are not installed.
fn chromium_item(browser: &str, profile: &str, dir: &Path, id: &str, e: &Json, deadline: Instant) -> Option<SysItem> {
    // Manifest location: 1 store or .crx file, 2 and 6 external file, 3 registry, 4 unpacked,
    // 5 component, 7 and 9 policy, 8 command line, 10 external component
    let location = e.int("location").unwrap_or(0);
    if matches!(location, 0 | 5 | 10) {
        return None;
    }
    let unpacked = matches!(location, 4 | 8);
    let path = e.str("path").unwrap_or("").trim();
    let folder = if path.is_empty() {
        None
    } else if unpacked || Path::new(path).is_absolute() {
        Some(PathBuf::from(path))
    } else {
        Some(dir.join("Extensions").join(path))
    };
    // The manifest saved in the preferences (translated in the browser's language), or the one in
    // the extension's folder (unpacked extensions)
    let on_disk;
    let manifest: &Json = match e.get("manifest") {
        Some(m @ Json::Obj(_)) => m,
        _ => {
            on_disk = folder.as_ref().and_then(|f| read_json(&f.join("manifest.json"), &[], deadline));
            on_disk.as_deref().unwrap_or(&Json::Null)
        }
    };
    let mut it = SysItem::new("extensions", format!("{}{}{}{}{}", browser, SEP, profile, SEP, id));
    let read_locale = |locale: &str| folder.as_ref().and_then(|f| read_json(&f.join("_locales").join(locale).join("messages.json"), &[], deadline));
    it.set("Name", manifest_name(manifest, read_locale).unwrap_or_else(|| UNREADABLE.to_string()));
    it.set("Version", manifest.str("version").unwrap_or(UNREADABLE));
    it.set("Enabled", yes_no(chromium_enabled(e)));
    it.set("Source", chromium_source(location, e, manifest));
    // Installed extensions get a subfolder per version: the folder of the extension itself
    let shown = if unpacked || Path::new(path).is_absolute() { folder } else { Some(dir.join("Extensions").join(id)) };
    if let Some(f) = shown {
        it.set("Folder", f.to_string_lossy());
    }
    it.set("Permissions", permissions_text(chromium_permissions(e, manifest)));
    Some(it)
}

/// Disabled: a disable reason (a number, or a list of them in recent versions), or state 0
/// (older versions).
fn chromium_enabled(e: &Json) -> bool {
    let reason = match e.get("disable_reasons") {
        Some(Json::Num(n)) => *n as i64 != 0,
        Some(Json::Arr(v)) => v.iter().any(|r| !matches!(r, Json::Num(n) if *n as i64 == 0)),
        _ => false,
    };
    !reason && e.int("state") != Some(0)
}

/// Where a Chromium extension came from.
fn chromium_source(location: i64, e: &Json, manifest: &Json) -> String {
    let flag = |name: &str| e.bool(name) == Some(true);
    match location {
        7 | 9 => SOURCE_POLICY,
        4 => SOURCE_UNPACKED,
        8 => SOURCE_COMMAND_LINE,
        _ if flag("was_installed_by_default") => SOURCE_DEFAULT,
        _ if flag("was_installed_by_oem") => SOURCE_OEM,
        2 | 3 | 6 => SOURCE_PROGRAM,
        _ => store_name(manifest.str("update_url"), flag("from_webstore")).unwrap_or(SOURCE_FILE),
    }
    .into()
}

/// The store an extension updates from.
fn store_name(update_url: Option<&str>, from_webstore: bool) -> Option<&'static str> {
    let url = update_url.unwrap_or("").to_ascii_lowercase();
    if url.contains("://clients2.google.com/") || url.contains("://chrome.google.com/") {
        Some("Chrome Web Store")
    } else if url.contains("://edge.microsoft.com/") {
        Some("Microsoft Edge Add-ons")
    } else if url.contains(".opera.com/") {
        Some("Opera add-ons")
    } else {
        from_webstore.then_some("Chrome Web Store")
    }
}

/// The permissions the browser granted (API permissions and sites), or those the manifest asks for.
fn chromium_permissions(e: &Json, manifest: &Json) -> Vec<String> {
    let mut v = Vec::new();
    match e.get("active_permissions") {
        Some(p @ Json::Obj(_)) => {
            for k in ["api", "manifest_permissions", "explicit_host", "scriptable_host"] {
                permission_names(p.get(k), &mut v);
            }
        }
        _ => {
            for k in ["permissions", "host_permissions"] {
                permission_names(manifest.get(k), &mut v);
            }
            for script in manifest.get("content_scripts").map(Json::items).unwrap_or_default() {
                permission_names(script.get("matches"), &mut v);
            }
        }
    }
    v
}

/// Names of a list of permissions: strings, or objects for permissions with parameters
/// ({"socket": [...]}).
fn permission_names(list: Option<&Json>, out: &mut Vec<String>) {
    for x in list.map(Json::items).unwrap_or_default() {
        match x {
            Json::Str(s) => out.push(s.trim().to_string()),
            Json::Obj(m) => out.extend(m.iter().map(|(k, _)| k.clone())),
            _ => {}
        }
    }
}

/// "storage, tabs, https://*/*" (sorted), "none".
fn permissions_text(mut v: Vec<String>) -> String {
    v.retain(|p| !p.is_empty());
    v.sort();
    v.dedup();
    if v.is_empty() {
        return "none".into();
    }
    let more = v.len().saturating_sub(MAX_PERMISSIONS);
    v.truncate(MAX_PERMISSIONS);
    let mut s = v.join(", ");
    if more > 0 {
        s.push_str(&format!(", … ({} more)", more));
    }
    s
}

/// The permissions in a "Permissions" value.
fn permission_list(s: &str) -> Vec<&str> {
    s.split(", ").map(str::trim).filter(|p| !p.is_empty() && *p != "none" && !p.starts_with('…')).collect()
}

/// The name a manifest gives; "__MSG_name__" is looked up in the extension's _locales folder (the
/// locale the browser used, then the default one, then English). `read_locale` reads the
/// messages.json of a locale.
fn manifest_name(manifest: &Json, read_locale: impl Fn(&str) -> Option<Arc<Json>>) -> Option<String> {
    let raw = manifest.str("name")?.trim();
    let Some(key) = raw.strip_prefix("__MSG_").and_then(|r| r.strip_suffix("__")) else {
        return Some(raw.to_string());
    };
    let mut locales: Vec<&str> = Vec::new();
    for l in [manifest.str("current_locale"), manifest.str("default_locale"), Some("en"), Some("en_US")].into_iter().flatten() {
        // Locale names only: never a path
        let valid = !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if valid && !locales.iter().any(|x| x.eq_ignore_ascii_case(l)) {
            locales.push(l);
        }
    }
    for l in locales {
        let Some(messages) = read_locale(l) else { continue };
        // Message names are not case-sensitive
        let found = messages.members().iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).and_then(|(_, m)| m.str("message"));
        if let Some(m) = found.map(str::trim).filter(|m| !m.is_empty()) {
            return Some(m.to_string());
        }
    }
    None
}

/// The profile folders of Firefox listed in profiles.ini (or found in its Profiles folder) that
/// have an extensions.json.
fn firefox_profiles(root: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    if let Ok(ini) = std::fs::read_to_string(root.join("profiles.ini")) {
        let (mut path, mut relative) = (None::<String>, true);
        for line in ini.lines().chain(std::iter::once("[")) {
            let l = line.trim();
            if l.starts_with('[') {
                if let Some(p) = path.take() {
                    v.push(if relative { root.join(p.replace('/', "\\")) } else { PathBuf::from(p) });
                }
                relative = true;
            } else if let Some(p) = l.strip_prefix("Path=") {
                path = Some(p.trim().to_string());
            } else if let Some(r) = l.strip_prefix("IsRelative=") {
                relative = r.trim() != "0";
            }
        }
    }
    if v.is_empty() {
        if let Ok(rd) = std::fs::read_dir(root.join("Profiles")) {
            v.extend(rd.flatten().map(|e| e.path()));
        }
    }
    v.sort();
    v.dedup();
    v.retain(|p| p.join("extensions.json").is_file());
    v
}

/// The extensions of a Firefox profile, from the "addons" of its extensions.json. Themes,
/// dictionaries, language packs and the add-ons built into Firefox are left out.
fn firefox_items(profile: &str, addons: &Json) -> Vec<SysItem> {
    let mut out = Vec::new();
    for a in addons.items() {
        let location = a.str("location").unwrap_or("");
        if a.str("type") != Some("extension")
            || matches!(location, "app-builtin" | "app-system-addons" | "app-system-defaults" | "app-system-profile")
        {
            continue;
        }
        let Some(id) = a.str("id").map(str::trim).filter(|s| !s.is_empty()) else { continue };
        let mut it = SysItem::new("extensions", format!("Firefox{}{}{}{}", SEP, profile, SEP, id));
        it.set("Name", a.get("defaultLocale").and_then(|l| l.str("name")).unwrap_or(id));
        it.set("Version", a.str("version").unwrap_or(UNREADABLE));
        it.set("Enabled", yes_no(a.bool("active") == Some(true)));
        it.set("Source", firefox_source(a, location));
        if let Some(p) = a.str("path") {
            it.set("Folder", p);
        }
        let mut perms = Vec::new();
        if let Some(p) = a.get("userPermissions") {
            permission_names(p.get("permissions"), &mut perms);
            permission_names(p.get("origins"), &mut perms);
        }
        it.set("Permissions", permissions_text(perms));
        out.push(it);
    }
    out
}

/// Where a Firefox extension came from.
fn firefox_source(a: &Json, location: &str) -> &'static str {
    let source = a.get("installTelemetryInfo").and_then(|t| t.str("source")).unwrap_or("");
    let uri = a.str("sourceURI").unwrap_or("").to_ascii_lowercase();
    if source == "enterprise-policy" {
        SOURCE_POLICY
    } else if location == "app-temporary" {
        SOURCE_UNPACKED
    } else if location.starts_with("winreg-") || matches!(location, "app-global" | "app-system-local" | "app-system-share" | "app-system-user") {
        SOURCE_PROGRAM
    } else if matches!(source, "amo" | "disco" | "about:addons" | "sync" | "rtamo")
        || uri.starts_with("https://addons.mozilla.org/")
        || uri.starts_with("https://addons.cdn.mozilla.net/")
    {
        "Firefox Add-ons (addons.mozilla.org)"
    } else {
        SOURCE_FILE
    }
}

// ----- Files -----

/// A JSON file read (the whole document, or only the value at `subtree`, None when it has none),
/// with its size and date.
struct CachedJson {
    len: u64,
    modified: Option<SystemTime>,
    value: Option<Arc<Json>>,
}

/// Browser files already parsed: the live monitor reads the same files every few seconds.
static JSON_CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedJson>>> = OnceLock::new();

/// A JSON file (or the value at `subtree` in it), read shared so that the browser can keep writing
/// it. While the file keeps its size and date, the value read before is used. When it cannot be
/// read or parsed even after a short wait (being rewritten), so is the last good value, until the
/// file changes again. None when the file does not exist, or after the deadline.
fn read_json(path: &Path, subtree: &[&str], deadline: Instant) -> Option<Arc<Json>> {
    let cache = JSON_CACHE.get_or_init(Default::default);
    let previous = cache.lock().ok().and_then(|c| c.get(path).map(|e| (e.len, e.modified, e.value.clone())));
    let mut failed = None;
    for attempt in 0..2 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(25));
        }
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(_) => continue,
        };
        let (len, modified) = (meta.len(), meta.modified().ok());
        if let Some((l, m, v)) = &previous {
            if *l == len && *m == modified {
                return v.clone();
            }
        }
        if Instant::now() > deadline || len > MAX_JSON_FILE {
            break;
        }
        failed = Some((len, modified));
        let Some(data) = read_shared(path) else { continue };
        let Some(value) = (if subtree.is_empty() { json_parse(&data).map(Some) } else { json_at(&data, subtree) }) else { continue };
        let value = value.map(Arc::new);
        if let Ok(mut c) = cache.lock() {
            c.insert(path.to_path_buf(), CachedJson { len, modified, value: value.clone() });
        }
        return value;
    }
    let last_good = previous.and_then(|p| p.2);
    if let (Some((len, modified)), Ok(mut c)) = (failed, cache.lock()) {
        c.insert(path.to_path_buf(), CachedJson { len, modified, value: last_good.clone() });
    }
    last_good
}

fn read_shared(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    let f = std::fs::OpenOptions::new().read(true).share_mode(7).open(path).ok()?;
    let mut buf = Vec::new();
    f.take(MAX_JSON_FILE).read_to_end(&mut buf).ok()?;
    Some(buf)
}

// ----- A small tolerant JSON reader -----

/// A JSON value. Objects keep their members in file order.
#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    /// A member of an object (the first one with that name).
    fn get(&self, key: &str) -> Option<&Json> {
        self.members().iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn str(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    fn bool(&self, key: &str) -> Option<bool> {
        match self.get(key)? {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// A whole number, also when written as a string ("13350000000000000").
    fn int(&self, key: &str) -> Option<i64> {
        match self.get(key)? {
            Json::Num(n) if n.fract() == 0.0 => Some(*n as i64),
            Json::Str(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    fn items(&self) -> &[Json] {
        match self {
            Json::Arr(v) => v,
            _ => &[],
        }
    }

    fn members(&self) -> &[(String, Json)] {
        match self {
            Json::Obj(m) => m,
            _ => &[],
        }
    }

    /// Adds the members of `other` that this object lacks.
    fn fill_from(&mut self, other: &Json) {
        if let Json::Obj(m) = self {
            for (k, v) in other.members() {
                if !m.iter().any(|(x, _)| x == k) {
                    m.push((k.clone(), v.clone()));
                }
            }
        }
    }
}

fn json_parse(data: &[u8]) -> Option<Json> {
    JsonReader::new(data).value()
}

/// Only the value at `path` (member names from the top of the document), Some(None) when the
/// document has none; the rest is skipped. None when the document is not valid.
fn json_at(data: &[u8], path: &[&str]) -> Option<Option<Json>> {
    JsonReader::new(data).at(path)
}

/// Nesting deeper than this is refused: a hostile file must not exhaust the stack.
const JSON_MAX_DEPTH: u32 = 128;

/// Reads JSON as browsers write it, and tolerates what some extension manifests contain:
/// comments, trailing commas, a byte order mark.
struct JsonReader<'a> {
    s: &'a [u8],
    i: usize,
    depth: u32,
}

impl<'a> JsonReader<'a> {
    fn new(s: &'a [u8]) -> JsonReader<'a> {
        JsonReader { s: s.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(s), i: 0, depth: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    /// Skips white space and comments.
    fn space(&mut self) {
        while let Some(c) = self.peek() {
            match c {
                b' ' | b'\t' | b'\n' | b'\r' => self.i += 1,
                b'/' if self.s.get(self.i + 1) == Some(&b'/') => {
                    while self.peek().is_some_and(|c| c != b'\n') {
                        self.i += 1;
                    }
                }
                b'/' if self.s.get(self.i + 1) == Some(&b'*') => {
                    self.i += 2;
                    while self.i < self.s.len() && !self.s[self.i..].starts_with(b"*/") {
                        self.i += 1;
                    }
                    self.i = (self.i + 2).min(self.s.len());
                }
                _ => break,
            }
        }
    }

    fn value(&mut self) -> Option<Json> {
        self.space();
        match self.peek()? {
            b'{' => {
                self.enter()?;
                let mut m = Vec::new();
                loop {
                    self.space();
                    match self.peek()? {
                        b'}' => break,
                        b',' => self.i += 1,
                        b'"' => {
                            let k = self.member_name()?;
                            m.push((k, self.value()?));
                        }
                        _ => return None,
                    }
                }
                self.leave();
                Some(Json::Obj(m))
            }
            b'[' => {
                self.enter()?;
                let mut v = Vec::new();
                loop {
                    self.space();
                    match self.peek()? {
                        b']' => break,
                        b',' => self.i += 1,
                        _ => v.push(self.value()?),
                    }
                }
                self.leave();
                Some(Json::Arr(v))
            }
            b'"' => self.string().map(Json::Str),
            b't' => self.word("true", Json::Bool(true)),
            b'f' => self.word("false", Json::Bool(false)),
            b'n' => self.word("null", Json::Null),
            _ => self.number().map(Json::Num),
        }
    }

    /// The value at `path` (Some(None): there is none), the members before it skipped.
    fn at(&mut self, path: &[&str]) -> Option<Option<Json>> {
        let Some((first, rest)) = path.split_first() else { return self.value().map(Some) };
        self.space();
        if self.peek()? != b'{' {
            return Some(None);
        }
        self.i += 1;
        loop {
            self.space();
            match self.peek()? {
                b'}' => return Some(None),
                b',' => self.i += 1,
                b'"' => {
                    if self.member_name()? == *first {
                        return self.at(rest);
                    }
                    self.skip()?;
                }
                _ => return None,
            }
        }
    }

    /// `"name":`
    fn member_name(&mut self) -> Option<String> {
        let k = self.string()?;
        self.space();
        if self.peek()? != b':' {
            return None;
        }
        self.i += 1;
        Some(k)
    }

    fn enter(&mut self) -> Option<()> {
        self.i += 1;
        self.depth += 1;
        (self.depth <= JSON_MAX_DEPTH).then_some(())
    }

    /// Past the closing bracket.
    fn leave(&mut self) {
        self.i += 1;
        self.depth -= 1;
    }

    fn word(&mut self, w: &str, v: Json) -> Option<Json> {
        self.s[self.i..].starts_with(w.as_bytes()).then(|| {
            self.i += w.len();
            v
        })
    }

    fn number(&mut self) -> Option<f64> {
        let start = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.' | b'e' | b'E')) {
            self.i += 1;
        }
        std::str::from_utf8(&self.s[start..self.i]).ok()?.parse().ok()
    }

    fn hex4(&mut self) -> Option<u32> {
        let h = std::str::from_utf8(self.s.get(self.i..self.i + 4)?).ok()?;
        let v = u32::from_str_radix(h, 16).ok()?;
        self.i += 4;
        Some(v)
    }

    fn string(&mut self) -> Option<String> {
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let start = self.i;
            while self.peek().is_some_and(|c| c != b'"' && c != b'\\') {
                self.i += 1;
            }
            out.extend_from_slice(&self.s[start..self.i]);
            if self.peek()? == b'"' {
                self.i += 1;
                break;
            }
            let e = *self.s.get(self.i + 1)?;
            self.i += 2;
            match e {
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0C),
                b'u' => {
                    let mut c = self.hex4()?;
                    if (0xD800..0xDC00).contains(&c) && self.s.get(self.i..self.i + 2) == Some(b"\\u") {
                        let at = self.i;
                        self.i += 2;
                        match self.hex4() {
                            Some(low) if (0xDC00..0xE000).contains(&low) => c = 0x10000 + ((c - 0xD800) << 10) + (low - 0xDC00),
                            _ => self.i = at,
                        }
                    }
                    let mut b = [0u8; 4];
                    out.extend_from_slice(char::from_u32(c).unwrap_or('\u{FFFD}').encode_utf8(&mut b).as_bytes());
                }
                // \" \\ \/, and the character itself for an unknown escape
                other => out.push(other),
            }
        }
        Some(String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    /// Skips a value without keeping it.
    fn skip(&mut self) -> Option<()> {
        self.space();
        match self.peek()? {
            b'"' => self.skip_string(),
            b'{' | b'[' => {
                let mut depth = 0usize;
                loop {
                    self.space();
                    match self.peek()? {
                        b'"' => self.skip_string()?,
                        b'{' | b'[' => {
                            depth += 1;
                            self.i += 1;
                        }
                        b'}' | b']' => {
                            depth -= 1;
                            self.i += 1;
                            if depth == 0 {
                                return Some(());
                            }
                        }
                        _ => self.i += 1,
                    }
                }
            }
            _ => self.value().map(|_| ()),
        }
    }

    fn skip_string(&mut self) -> Option<()> {
        self.i += 1;
        loop {
            match *self.s.get(self.i)? {
                b'"' => {
                    self.i += 1;
                    return Some(());
                }
                b'\\' => self.i += 2,
                _ => self.i += 1,
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Points of interest and undo
// ---------------------------------------------------------------------------------------------

/// Why a change of these categories deserves a look, in a comparison or the live monitor: a log
/// cleared, turned off or removed; a shadow copy deleted or less space for them; a new browser
/// extension, or one with more permissions.
pub fn change_reason(c: &Change) -> Option<&'static str> {
    let prop = |name: &str| c.props.iter().find(|p| p.name == name);
    match (c.category.as_str(), c.kind) {
        ("eventlogs", ChangeKind::Deleted) => {
            Some("An event log was removed: the program that wrote it was uninstalled (security monitoring such as Sysmon?)")
        }
        ("eventlogs", ChangeKind::Modified) => {
            if prop("Last cleared").is_some_and(|p| cleared_since(&p.before, &p.after)) {
                Some("An event log was cleared (often done to hide what happened)")
            } else if prop("Enabled").is_some_and(|p| p.before == "yes" && p.after == "no") {
                Some("An event log was turned off: Windows no longer records these events")
            } else {
                None
            }
        }
        ("shadows", ChangeKind::Deleted) if c.path == UNREADABLE => None,
        ("shadows", ChangeKind::Deleted) if c.path.starts_with(STORAGE) => {
            Some("The shadow copy storage of a drive was removed, and with it its shadow copies")
        }
        ("shadows", ChangeKind::Deleted) => {
            Some("A shadow copy was deleted (Windows deletes the oldest ones when space runs out; ransomware deletes them all)")
        }
        ("shadows", ChangeKind::Modified) => prop("Maximum size")
            .filter(|p| matches!((size_bytes(&p.before), size_bytes(&p.after)), (Some(b), Some(a)) if a < b))
            .map(|_| "Less space for shadow copies: Windows deletes those that no longer fit (ransomware does this)"),
        ("extensions", ChangeKind::Added) => Some("New browser extension"),
        ("extensions", ChangeKind::Modified) => {
            prop("Permissions").filter(|p| gained_permissions(p)).map(|_| "The browser extension got new permissions")
        }
        _ => None,
    }
}

/// A "Last cleared" value that names a later clear than before.
fn cleared_since(before: &str, after: &str) -> bool {
    match (clear_time(before), clear_time(after)) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(b), Some(a)) => a > b,
    }
}

fn gained_permissions(p: &PropDiff) -> bool {
    let before = permission_list(&p.before);
    permission_list(&p.after).iter().any(|x| !before.contains(x))
}

/// Why an item of these categories deserves a look in the security check of the current state.
pub fn audit_reason(c: &Change) -> Option<&'static str> {
    let it = c.new_item.as_ref()?;
    let prop = |name: &str| it.get(name).unwrap_or("");
    match c.category.as_str() {
        "eventlogs" => {
            let on_by_default = EVENT_LOGS.iter().any(|(n, on)| *on && n.eq_ignore_ascii_case(&c.path));
            if on_by_default && prop("Enabled") == "no" {
                Some("An important event log is turned off: Windows does not record these events")
            } else if cleared_recently(prop("Last cleared"), &local_now()) {
                Some("This event log was cleared in the last 7 days (often done to hide what happened)")
            } else {
                None
            }
        }
        "shadows" => storage_almost_none(prop("Maximum size"))
            .then_some("Shadow copies may use almost no space: System Restore and Previous Versions keep few or none (ransomware does this)"),
        "extensions" => match prop("Source") {
            SOURCE_POLICY => Some("Browser extension forced by a policy (companies do this, and so does adware)"),
            SOURCE_UNPACKED | SOURCE_COMMAND_LINE => {
                Some("Browser extension loaded from a folder in developer mode, not from a store")
            }
            SOURCE_PROGRAM => Some("Browser extension installed by another program on this PC (sideloaded)"),
            SOURCE_FILE => Some("Browser extension that was not installed from a store"),
            _ => None,
        },
        _ => None,
    }
}

/// What an undo script asks to do by hand for a change of these categories. Nothing is undone
/// automatically: a cleared log or a deleted shadow copy cannot come back, and a shadow copy that
/// was added is never deleted.
pub fn undo_note(c: &Change) -> Option<String> {
    let item = c.new_item.as_ref().or(c.old_item.as_ref())?;
    let prop = |name: &str| c.props.iter().find(|p| p.name == name);
    match (c.category.as_str(), c.kind) {
        ("eventlogs", ChangeKind::Deleted) => {
            Some(format!("Event log {} was removed: reinstall the program that provided it", c.path))
        }
        ("eventlogs", ChangeKind::Modified) => {
            let mut notes = Vec::new();
            if prop("Last cleared").is_some_and(|p| cleared_since(&p.before, &p.after)) {
                notes.push("it was cleared, and its events cannot be brought back".to_string());
            }
            if prop("Enabled").is_some_and(|p| p.after == "no") {
                notes.push(format!("it was turned off: as administrator, wevtutil sl \"{}\" /e:true", c.path));
            }
            for p in c.props.iter().filter(|p| p.name == "Maximum size" || p.name == "Retention") {
                notes.push(format!("{} was {} (now {}): set it back in Event Viewer, Properties of the log", p.name.to_lowercase(), p.before, p.after));
            }
            (!notes.is_empty()).then(|| format!("Event log {}: {}", c.path, notes.join("; ")))
        }
        ("shadows", ChangeKind::Deleted) if c.path != UNREADABLE => Some(format!(
            "Shadow copy {} ({}, created {}) was deleted: it cannot be brought back",
            c.path,
            item.get("Volume").unwrap_or("?"),
            item.get("Created").unwrap_or("?")
        )),
        ("shadows", ChangeKind::Modified) => prop("Maximum size").map(|p| {
            format!(
                "{}: the most space shadow copies may use was {} (now {}): set it back in System Protection, or as administrator with vssadmin resize shadowstorage",
                c.path, p.before, p.after
            )
        }),
        ("extensions", ChangeKind::Added) => Some(format!(
            "Browser extension {} ({}) was added: remove it from the browser's extensions page{}",
            item.get("Name").unwrap_or("?"),
            c.path,
            if item.get("Source") == Some(SOURCE_POLICY) { " (it is forced by a policy: remove the policy first)" } else { "" }
        )),
        ("extensions", ChangeKind::Modified) if prop("Permissions").is_some_and(gained_permissions) => Some(format!(
            "Browser extension {} ({}) got new permissions: remove it if you do not trust it",
            item.get("Name").unwrap_or("?"),
            c.path
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(category: &str, kind: ChangeKind, path: &str, props: &[(&str, &str, &str)]) -> Change {
        let mut c = Change::new(category, kind, path);
        for (name, before, after) in props {
            c.props.push(PropDiff { name: name.to_string(), before: before.to_string(), after: after.to_string() });
        }
        c
    }

    fn present(it: &SysItem) -> Change {
        crate::compare::sys_change(it, ChangeKind::Added)
    }

    #[test]
    fn json_reader() {
        let doc = br#"{"a": [1, -2.5e1, true, false, null, "x\"\u00e9\ud83d\ude00\n"], "b": {"c": {}}, "d": "\/"}"#;
        let j = json_parse(doc).unwrap();
        assert_eq!(j.get("a").unwrap().items().len(), 6);
        assert_eq!(j.get("a").unwrap().items()[1], Json::Num(-25.0));
        assert_eq!(j.get("a").unwrap().items()[5], Json::Str("x\"é😀\n".into()));
        assert_eq!(j.str("d"), Some("/"));
        assert_eq!(json_at(doc, &["b", "c"]), Some(Some(Json::Obj(vec![]))));
        assert_eq!(json_at(doc, &["b", "x"]), Some(None));
        assert_eq!(json_at(doc, &["d", "x"]), Some(None));
        assert_eq!(json_at(doc, &["a"]).flatten().unwrap().items().len(), 6);
        // Comments, trailing commas, a byte order mark, a lone surrogate, numbers as strings
        let loose = b"\xEF\xBB\xBF{ // comment\n \"n\": \"13\", /* more */ \"v\": [1, 2,], \"s\": \"\\ud800x\", }";
        let j = json_parse(loose).unwrap();
        assert_eq!(j.int("n"), Some(13));
        assert_eq!(j.get("v").unwrap().items().len(), 2);
        assert_eq!(j.str("s"), Some("\u{FFFD}x"));
        // Broken or hostile input: no panic, no value
        assert_eq!(json_parse(b"{\"a\": [1, 2"), None);
        assert_eq!(json_parse(b"{\"a\" 1}"), None);
        assert_eq!(json_parse(&[b'['; 100_000]), None);
        assert_eq!(json_at(b"{\"x\": \"unterminated", &["y"]), None);
        assert_eq!(json_parse(b"\"\\u12\""), None);
        let nested = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(json_parse(nested(JSON_MAX_DEPTH as usize).as_bytes()).is_some());
        assert!(json_parse(nested(JSON_MAX_DEPTH as usize + 1).as_bytes()).is_none());
        // Skipped values may hold brackets inside strings
        let tricky = br#"{"skip": {"t": "}]\"{", "u": [[], {}]}, "keep": 7}"#;
        assert_eq!(json_at(tricky, &["keep"]), Some(Some(Json::Num(7.0))));
    }

    #[test]
    fn json_files_are_cached() {
        let dir = std::env::temp_dir().join(format!("deltascope-traces-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("Preferences");
        let deadline = Instant::now() + Duration::from_secs(5);
        let settings = |f: &Path| read_json(f, &["extensions", "settings"], deadline).map(|v| v.members().len());
        std::fs::write(&f, br#"{"extensions": {"settings": {"a": {}}}}"#).unwrap();
        assert_eq!(settings(&f), Some(1));
        // Being rewritten: the last good value
        std::fs::write(&f, br#"{"extensions": {"settings": {"a": {}, "b"#).unwrap();
        assert_eq!(settings(&f), Some(1));
        assert_eq!(settings(&f), Some(1));
        std::fs::write(&f, br#"{"extensions": {"settings": {"a": {}, "b": {}}}}"#).unwrap();
        assert_eq!(settings(&f), Some(2));
        // No such member, no such file
        std::fs::write(&f, br#"{"other": 1}"#).unwrap();
        assert_eq!(settings(&f), None);
        std::fs::remove_file(&f).unwrap();
        assert_eq!(settings(&f), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn chromium_entries() {
        let prefs = br#"{"extensions": {"settings": {
            "aaaa": {"location": 1, "from_webstore": true, "path": "aaaa\\1.2_0", "disable_reasons": [],
                     "manifest": {"name": "Shop helper", "version": "1.2", "update_url": "https://clients2.google.com/service/update2/crx"},
                     "active_permissions": {"api": ["tabs", "storage", {"socket": ["udp"]}], "explicit_host": ["<all_urls>"], "scriptable_host": []}},
            "bbbb": {"location": 5, "path": "C:\\Program Files\\Browser\\resources\\pdf", "manifest": {"name": "PDF viewer"}},
            "cccc": {"disable_reasons": [8192], "needs_sync": true},
            "dddd": {"location": 4, "path": "C:\\Users\\Public\\ext", "disable_reasons": 0, "state": 1},
            "eeee": {"location": 7, "path": "eeee\\3_0", "manifest": {"name": "Corp", "version": "3"}, "disable_reasons": [1]},
            "ffff": {"location": 6, "was_installed_by_default": true, "path": "ffff\\1_0", "manifest": {"name": "Docs"}},
            "gggg": {"location": 1, "from_webstore": false, "path": "gggg\\1_0", "manifest": {"name": "Crx", "permissions": ["cookies"], "content_scripts": [{"matches": ["https://*/*"]}]}}
        }}}"#;
        let settings = json_at(prefs, &["extensions", "settings"]).flatten().unwrap();
        let dir = Path::new(r"C:\Profiles\Default");
        let deadline = Instant::now() + Duration::from_secs(1);
        let items: Vec<SysItem> =
            settings.members().iter().filter_map(|(id, e)| chromium_item("Chrome", "Default", dir, id, e, deadline)).collect();
        let keys: Vec<&str> = items.iter().map(|i| i.key.as_str()).collect();
        // The component extension and the leftover entry are not extensions of the user
        assert_eq!(keys, ["Chrome > Default > aaaa", "Chrome > Default > dddd", "Chrome > Default > eeee", "Chrome > Default > ffff", "Chrome > Default > gggg"]);
        let a = &items[0];
        assert_eq!(a.get("Name"), Some("Shop helper"));
        assert_eq!(a.get("Version"), Some("1.2"));
        assert_eq!(a.get("Enabled"), Some("yes"));
        assert_eq!(a.get("Source"), Some("Chrome Web Store"));
        assert_eq!(a.get("Folder"), Some(r"C:\Profiles\Default\Extensions\aaaa"));
        assert_eq!(a.get("Permissions"), Some("<all_urls>, socket, storage, tabs"));
        // Unpacked, its manifest not readable here
        let d = &items[1];
        assert_eq!((d.get("Source"), d.get("Name"), d.get("Folder")), (Some(SOURCE_UNPACKED), Some(UNREADABLE), Some(r"C:\Users\Public\ext")));
        assert_eq!(d.get("Enabled"), Some("yes"));
        assert_eq!((items[2].get("Source"), items[2].get("Enabled")), (Some(SOURCE_POLICY), Some("no")));
        assert_eq!(items[3].get("Source"), Some(SOURCE_DEFAULT));
        let g = &items[4];
        assert_eq!(g.get("Source"), Some(SOURCE_FILE));
        assert_eq!(g.get("Permissions"), Some("cookies, https://*/*"));
        // The security check flags how they were installed, not the store or the browser's own
        let reasons: Vec<bool> = items.iter().map(|i| audit_reason(&present(i)).is_some()).collect();
        assert_eq!(reasons, [false, true, true, false, true]);
        assert!(!chromium_enabled(&json_parse(br#"{"state": 0}"#).unwrap()));
        assert!(!chromium_enabled(&json_parse(br#"{"disable_reasons": 2}"#).unwrap()));
        assert_eq!(store_name(Some("https://edge.microsoft.com/extensionwebstorebase/v1/crx"), true), Some("Microsoft Edge Add-ons"));
        assert_eq!(store_name(Some("https://evil.example/update"), false), None);
    }

    #[test]
    fn localized_names() {
        let messages = json_parse(br#"{"AppName": {"message": "Translated name"}, "other": {"message": "x"}}"#).map(Arc::new);
        let read = |locale: &str| (locale == "fr").then(|| messages.clone()).flatten();
        let manifest = json_parse(br#"{"name": "__MSG_appName__", "default_locale": "fr"}"#).unwrap();
        assert_eq!(manifest_name(&manifest, read).as_deref(), Some("Translated name"));
        let plain = json_parse(br#"{"name": " Plain "}"#).unwrap();
        assert_eq!(manifest_name(&plain, |_| None).as_deref(), Some("Plain"));
        // A locale that is a path is never read
        let hostile = json_parse(br#"{"name": "__MSG_x__", "default_locale": "..\\..\\x"}"#).unwrap();
        let asked = Mutex::new(Vec::new());
        assert_eq!(manifest_name(&hostile, |l| { asked.lock().unwrap().push(l.to_string()); None }), None);
        assert_eq!(*asked.lock().unwrap(), ["en", "en_US"]);
    }

    #[test]
    fn firefox_entries() {
        let doc = br#"{"schemaVersion": 36, "addons": [
            {"id": "ublock@example", "type": "extension", "location": "app-profile", "active": true, "version": "1.60",
             "defaultLocale": {"name": "Blocker"}, "sourceURI": "https://addons.mozilla.org/firefox/downloads/file/1/x.xpi",
             "installTelemetryInfo": {"source": "amo"}, "userPermissions": {"permissions": ["storage", "tabs"], "origins": ["<all_urls>"]},
             "path": "C:\\Profiles\\x\\extensions\\ublock@example.xpi"},
            {"id": "builtin@mozilla.org", "type": "extension", "location": "app-builtin", "active": true},
            {"id": "theme@example", "type": "theme", "location": "app-profile", "active": true},
            {"id": "corp@example", "type": "extension", "location": "app-profile", "active": false, "installTelemetryInfo": {"source": "enterprise-policy"}},
            {"id": "side@example", "type": "extension", "location": "winreg-app-user", "active": true},
            {"id": "file@example", "type": "extension", "location": "app-profile", "active": true, "installTelemetryInfo": {"source": "file-url"}}
        ]}"#;
        let addons = json_at(doc, &["addons"]).flatten().unwrap();
        let items = firefox_items("abc.default-release", &addons);
        let keys: Vec<&str> = items.iter().map(|i| i.key.as_str()).collect();
        assert_eq!(
            keys,
            ["Firefox > abc.default-release > ublock@example", "Firefox > abc.default-release > corp@example", "Firefox > abc.default-release > side@example", "Firefox > abc.default-release > file@example"]
        );
        let u = &items[0];
        assert_eq!((u.get("Name"), u.get("Version"), u.get("Enabled")), (Some("Blocker"), Some("1.60"), Some("yes")));
        assert_eq!(u.get("Source"), Some("Firefox Add-ons (addons.mozilla.org)"));
        assert_eq!(u.get("Permissions"), Some("<all_urls>, storage, tabs"));
        let sources: Vec<&str> = items.iter().map(|i| i.get("Source").unwrap()).collect();
        assert_eq!(sources[1..], [SOURCE_POLICY, SOURCE_PROGRAM, SOURCE_FILE]);
        assert_eq!(items[1].get("Enabled"), Some("no"));
    }

    #[test]
    fn points_of_interest() {
        // Event logs
        let cleared = |before: &str, after: &str| change_reason(&change("eventlogs", ChangeKind::Modified, "System", &[("Last cleared", before, after)]));
        assert!(cleared(NO_CLEAR_RECORDED, "2026-12-17 19:43:05 by PC\\bob").is_some());
        assert!(cleared("2026-11-01 10:00:00", "2026-12-17 19:43:05").is_some());
        // The record of an old clear left the log: not a clear
        assert!(cleared("2026-11-01 10:00:00", NO_CLEAR_RECORDED).is_none());
        let off = |before: &str, after: &str| change_reason(&change("eventlogs", ChangeKind::Modified, "System", &[("Enabled", before, after)]));
        assert!(off("yes", "no").is_some() && off("no", "yes").is_none());
        assert!(change_reason(&change("eventlogs", ChangeKind::Deleted, "Microsoft-Windows-Sysmon/Operational", &[])).is_some());
        assert!(change_reason(&change("eventlogs", ChangeKind::Added, "Microsoft-Windows-Sysmon/Operational", &[])).is_none());
        // Shadow copies
        assert!(change_reason(&change("shadows", ChangeKind::Deleted, "{3808876B-C176-4E48-B7AE-04046E6CC752}", &[])).is_some());
        assert!(change_reason(&change("shadows", ChangeKind::Added, "{3808876B-C176-4E48-B7AE-04046E6CC752}", &[])).is_none());
        assert!(change_reason(&change("shadows", ChangeKind::Deleted, UNREADABLE, &[])).is_none());
        let resized = |before: &str, after: &str| change_reason(&change("shadows", ChangeKind::Modified, "Storage > C:", &[("Maximum size", before, after)]));
        assert!(resized("unbounded", "401 MB (0.2 % of C:)").is_some());
        assert!(resized("20 GB (8.0 % of C:)", "10 GB (4.0 % of C:)").is_some());
        assert!(resized("10 GB (4.0 % of C:)", "20 GB (8.0 % of C:)").is_none());
        assert!(change_reason(&change("shadows", ChangeKind::Deleted, "Storage > C:", &[])).is_some());
        // Extensions
        assert!(change_reason(&change("extensions", ChangeKind::Added, "Edge > Default > x", &[])).is_some());
        let perms = |before: &str, after: &str| change_reason(&change("extensions", ChangeKind::Modified, "Edge > Default > x", &[("Permissions", before, after)]));
        assert!(perms("storage", "<all_urls>, storage").is_some());
        assert!(perms("none", "tabs").is_some());
        assert!(perms("<all_urls>, storage", "storage").is_none());
        assert!(change_reason(&change("extensions", ChangeKind::Modified, "Edge > Default > x", &[("Version", "1", "2")])).is_none());
        assert!(change_reason(&change("extensions", ChangeKind::Deleted, "Edge > Default > x", &[])).is_none());

        // The security check
        let log = |name: &str, enabled: &str, last: &str| {
            let mut it = SysItem::new("eventlogs", name);
            it.set("Enabled", enabled);
            it.set("Last cleared", last);
            audit_reason(&present(&it))
        };
        let now = local_now();
        assert!(log("Security", "no", NO_CLEAR_RECORDED).is_some());
        // Off by default: not a point of interest when off
        assert!(log("Microsoft-Windows-TaskScheduler/Operational", "no", NO_CLEAR_RECORDED).is_none());
        assert!(log("System", "yes", &format!("{} by PC\\bob", now)).is_some());
        assert!(log("System", "yes", "2000-01-01 00:00:00").is_none());
        assert!(log("Security", "yes", UNREADABLE).is_none());
        let storage = |max: &str| {
            let mut it = SysItem::new("shadows", "Storage > C:");
            it.set("Maximum size", max);
            audit_reason(&present(&it))
        };
        assert!(storage("401 MB (0.2 % of C:)").is_some());
        assert!(storage("320 MB").is_some());
        assert!(storage("900 MB (12 % of E:)").is_none());
        assert!(storage("unbounded").is_none() && storage("10 GB (5.0 % of C:)").is_none());
        assert!(storage(UNREADABLE).is_none());
    }

    #[test]
    fn dates_and_sizes() {
        assert_eq!(epoch_seconds("1970-01-01 00:00:00"), Some(0));
        assert_eq!(epoch_seconds("2000-03-01 00:00:01"), Some(951_868_801));
        assert_eq!(epoch_seconds("2026-12-17 19:43:05").unwrap() - epoch_seconds("2026-12-10 19:43:05").unwrap(), 7 * 86_400);
        assert!(cleared_recently("2026-12-17 10:00:00 by x", "2026-12-20 10:00:00"));
        assert!(!cleared_recently("2026-12-01 10:00:00", "2026-12-20 10:00:00"));
        assert!(!cleared_recently(NO_CLEAR_RECORDED, "2026-12-20 10:00:00"));
        assert_eq!(cim_time("20261217194305.123456+060").as_deref(), Some("2026-12-17 19:43:05"));
        assert_eq!(cim_time("2026"), None);
        assert_eq!(ref_device_id(r#"Win32_Volume.DeviceID="\\\\?\\Volume{d2a1}\\""#).as_deref(), Some(r"\\?\Volume{d2a1}\"));
        assert_eq!(max_size_text(u64::MAX, Some(1 << 40), "C:"), "unbounded");
        assert_eq!(max_size_text(401 << 20, Some(256 << 30), "C:"), "401 MB (0.2 % of C:)");
        assert_eq!(max_size_text(40 << 30, Some(256 << 30), "D:"), "40 GB (16 % of D:)");
        assert_eq!(size_bytes("401 MB (0.2 % of C:)"), Some(401 << 20));
        assert_eq!(size_bytes("1.5 GB"), Some(3 << 29));
        assert_eq!(size_percent("401 MB (0.2 % of C:)"), Some(0.2));
        assert_eq!(retention_text(false, true), "overwrite the oldest events when full");
        assert_eq!(permissions_text(vec!["b".into(), "a".into(), "a".into(), String::new()]), "a, b");
        assert_eq!(permissions_text(Vec::new()), "none");
        let many: Vec<String> = (0..MAX_PERMISSIONS + 3).map(|i| format!("p{:03}", i)).collect();
        assert!(permissions_text(many).ends_with(", … (3 more)"));
    }

    #[test]
    fn unread_shadow_copies_are_not_compared() {
        let copy = |id: &str| SysItem::new("shadows", id);
        let other = SysItem::new("hosts", "127.0.0.1 x");
        // Taken without administrator rights, then as administrator
        let (mut a, mut b) = (vec![not_read("x"), other.clone()], vec![copy("{1}"), copy("Storage > C:"), other.clone()]);
        assert!(drop_unread_shadows(&mut a, &mut b));
        assert_eq!((a.len(), b.len()), (1, 1));
        // "None" read as administrator is not "could not be read"
        let (mut a, mut b) = (vec![not_read("x")], Vec::new());
        assert!(drop_unread_shadows(&mut a, &mut b));
        let (mut a, mut b) = (vec![copy("{1}")], vec![copy("{2}")]);
        assert!(!drop_unread_shadows(&mut a, &mut b));
        let (mut a, mut b) = (vec![not_read("x")], vec![not_read("x")]);
        assert!(!drop_unread_shadows(&mut a, &mut b));
        assert_eq!(crate::compare::diff_system(&a, &b).len(), 0);
    }

    #[test]
    fn undo_notes() {
        let mut ext = SysItem::new("extensions", "Edge > Default > x");
        ext.set("Name", "Helper");
        ext.set("Source", SOURCE_POLICY);
        let note = undo_note(&present(&ext)).unwrap();
        assert!(note.contains("Helper") && note.contains("policy"));
        let mut c = change("eventlogs", ChangeKind::Modified, "System", &[("Enabled", "yes", "no"), ("Last cleared", NO_CLEAR_RECORDED, "2026-12-17 19:43:05")]);
        c.new_item = Some(SysItem::new("eventlogs", "System"));
        let note = undo_note(&c).unwrap();
        assert!(note.contains("cannot be brought back") && note.contains("wevtutil sl \"System\" /e:true"));
        // A shadow copy that was added (DeltaScope's own, for one) is never deleted
        assert!(undo_note(&present(&SysItem::new("shadows", "{1}"))).is_none());
    }

    /// The event logs of this PC: their settings match the registry where Windows keeps them, and
    /// the clear events found by the query are those a full read of the System log finds.
    #[test]
    fn event_logs_of_this_pc() {
        let t = Instant::now();
        let items = event_logs();
        println!("{} event logs in {:.2?}", items.len(), t.elapsed());
        for it in &items {
            // Not who cleared a log: the names of this PC and its users stay out of the output
            let cleared = it.get("Last cleared").map(|v| clear_time(v).unwrap_or(v));
            println!("{}: on {:?}, {:?}, {:?}, last cleared {:?}", it.key, it.get("Enabled"), it.get("Maximum size"), it.get("Retention"), cleared);
        }
        for name in ["Application", "Security", "System"] {
            assert!(items.iter().any(|i| i.key == name), "{} is missing", name);
        }
        let system = items.iter().find(|i| i.key == "System").unwrap();
        assert_eq!(system.get("Enabled"), Some("yes"));
        assert!(system.get("Last cleared").is_some_and(|v| v == NO_CLEAR_RECORDED || clear_time(v).is_some()));
        let security = items.iter().find(|i| i.key == "Security").unwrap();
        if !win::is_admin() {
            assert_eq!(security.get("Last cleared"), Some(UNREADABLE));
        }
        // The registry keeps the settings of the logs that are not classic ones
        let mut checked = 0;
        for it in items.iter().filter(|i| i.key.contains('/')) {
            let Some(k) = win::RegKey::open_path(&format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\{}", it.key)) else { continue };
            if let Some(e) = k.dword("Enabled") {
                assert_eq!(it.get("Enabled"), Some(if e != 0 { "yes" } else { "no" }), "{}", it.key);
                checked += 1;
            }
            if let Some(m) = k.dword("MaxSize") {
                let upper = k.dword("MaxSizeUpper").unwrap_or(0) as u64;
                assert_eq!(it.get("Maximum size"), Some(text::size(upper << 32 | m as u64).as_str()), "{}", it.key);
            }
        }
        println!("{} settings checked against the registry", checked);
        assert!(checked > 3);

        // Every event of the System log, read one by one: the same clear events
        let t = Instant::now();
        let found = clear_events("System", 104, false).unwrap();
        println!("{} clear events found by the query in {:.2?}", found.len(), t.elapsed());
        let all = all_clear_events("System", 104);
        assert_eq!(found.iter().map(|c| (c.log.clone(), c.time)).collect::<Vec<_>>(), all);
        // A missing log is told apart from one that cannot be read
        assert_eq!(channel_config("DeltaScope-Missing/Operational").err(), Some(ERROR_EVT_CHANNEL_NOT_FOUND));
    }

    /// The log-clear events of a log, found without an XPath filter (slow: a test only).
    fn all_clear_events(log: &str, id: u64) -> Vec<(String, u64)> {
        const SYSTEM_FIELDS: [&str; 4] = [
            "Event/System/Provider/@Name",
            "Event/System/EventID",
            "Event/System/TimeCreated/@SystemTime",
            "Event/UserData/LogFileCleared/Channel",
        ];
        let paths: Vec<Vec<u16>> = SYSTEM_FIELDS.iter().map(|p| win::wide(p)).collect();
        let ptrs: Vec<*const u16> = paths.iter().map(|p| p.as_ptr()).collect();
        let mut out = Vec::new();
        unsafe {
            let context = EvtHandle(EvtCreateRenderContext(ptrs.len() as u32, ptrs.as_ptr(), 0));
            let star = win::wide("*");
            let results = EvtHandle(EvtQuery(0, win::wide(log).as_ptr(), star.as_ptr(), QUERY_CHANNEL_PATH | QUERY_REVERSE_DIRECTION));
            assert_ne!(results.0, 0);
            let mut buf = vec![0u64; 128];
            loop {
                let mut raw = [0isize; 64];
                let mut n = 0u32;
                if EvtNext(results.0, raw.len() as u32, raw.as_mut_ptr(), EVT_TIMEOUT_MS, 0, &mut n) == 0 {
                    break;
                }
                for h in &raw[..n as usize] {
                    let ev = EvtHandle(*h);
                    let mut v = render_values(&context, &ev, &mut buf).unwrap().into_iter();
                    let (provider, event_id, time, channel) = (v.next(), v.next(), v.next(), v.next());
                    if provider.and_then(EvtValue::text).as_deref() == Some("Microsoft-Windows-Eventlog")
                        && event_id.and_then(EvtValue::number) == Some(id)
                    {
                        out.push((channel.and_then(EvtValue::text).unwrap_or_else(|| log.to_string()), time.and_then(EvtValue::time).unwrap()));
                    }
                }
            }
        }
        out
    }

    #[test]
    fn shadow_device_aliases_do_not_count_as_extra_snapshots() {
        assert!(super::numbered_shadow_device("HarddiskVolumeShadowCopy217"));
        assert!(!super::numbered_shadow_device(
            "HarddiskVolumeShadowCopy{00000000-0000-0000-0000-000000000001}"
        ));
        assert!(!super::numbered_shadow_device("HarddiskVolumeShadowCopy"));
        assert!(!super::numbered_shadow_device("HarddiskVolumeShadowCopy7extra"));
    }

    #[test]
    fn shadow_copies_of_this_pc() {
        let t = Instant::now();
        let items = shadow_copies();
        println!("{} shadow copy items in {:.2?}", items.len(), t.elapsed());
        if let Some(why) = items.iter().find(|i| i.key == UNREADABLE).and_then(|i| i.get("Reason")) {
            println!("not read: {}", why);
        }
        // The devices tell when shadow copies come or go, also without administrator rights
        let t = Instant::now();
        let devices = shadow_devices().expect("the devices cannot be listed");
        println!("{} shadow copy devices in {:.2?}", devices.len(), t.elapsed());
        assert!(!super::devices("HarddiskVolume").unwrap().is_empty());
        let copies: Vec<&SysItem> = items.iter().filter(|i| i.key.starts_with('{')).collect();
        if win::is_admin() {
            assert_eq!(copies.len(), devices.len());
            for d in &devices {
                assert!(copies.iter().any(|c| c.get("Device object").is_some_and(|o| o.ends_with(d.as_str()))), "{}", d);
            }
        }
        if win::is_admin() {
            for it in items.iter().filter(|i| i.key != UNREADABLE && !i.key.starts_with(STORAGE)) {
                assert!(it.key.starts_with('{') && it.get("Volume").is_some() && it.get("Created").is_some(), "{:?}", it);
            }
        } else {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].key, UNREADABLE);
        }
    }

    /// The extensions of this PC's browsers, and the time a second scan takes (cached).
    #[test]
    fn extensions_of_this_pc() {
        let t = Instant::now();
        let items = browser_extensions();
        println!("{} extensions in {:.2?}", items.len(), t.elapsed());
        let t = Instant::now();
        let again = browser_extensions();
        println!("again in {:.2?}", t.elapsed());
        assert_eq!(items, again);
        for it in &items {
            assert_eq!(it.key.matches(SEP).count(), 2, "{}", it.key);
            for p in ["Name", "Version", "Enabled", "Source", "Permissions"] {
                assert!(it.get(p).is_some(), "{} has no {}", it.key, p);
            }
        }
        let sources: std::collections::BTreeSet<&str> = items.iter().filter_map(|i| i.get("Source")).collect();
        println!("sources: {:?}", sources);
    }

    #[test]
    fn chromium_browsers_are_found_by_their_folders() {
        let base = std::env::temp_dir().join(format!("deltascope-browsers-{}", std::process::id()));
        let (local, roaming) = (base.join("Local"), base.join("Roaming"));
        let make = |dir: PathBuf, file: &str| {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(file), "{}").unwrap();
        };
        make(local.join(r"Google\Chrome\User Data"), "Local State");
        make(local.join(r"BraveSoftware\Brave-Origin\User Data"), "Local State");
        make(local.join(r"BraveSoftware\Brave-Browser-Nightly\User Data"), "Local State");
        make(local.join(r"Thorium\User Data"), "Local State");
        // An app built on Electron, and a "User Data" folder of something else
        make(roaming.join("discord"), "Local State");
        make(local.join(r"Vendor\Tool\User Data"), "settings.json");
        make(roaming.join(r"Opera Software\Opera Stable"), "Local State");

        let roots = chromium_roots(Some(&local), Some(&roaming));
        let names: Vec<&str> = roots.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["Chrome", "Opera", "Brave Nightly", "Brave Origin", "Thorium"]);
        assert!(roots[3].1.ends_with(r"BraveSoftware\Brave-Origin\User Data"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_times() {
        for cat in ["eventlogs", "shadows", "extensions"] {
            // The first scan reads everything, the next ones what changed
            for round in 0..3 {
                let t = Instant::now();
                let n = crate::scan::system::scan_categories(&[cat], &crate::model::ScanProgress::new()).len();
                println!("{} (scan {}): {} items in {:.2?}", cat, round + 1, n, t.elapsed());
            }
        }
    }
}
