//! System items: services, drivers, loaded kernel modules, autostart entries, scheduled tasks,
//! local accounts, installed programs, Store apps, processes, loaded DLLs, open network ports,
//! firewall rules, environment variables, hosts file, trusted certificates, WMI subscriptions and
//! Microsoft Defender exclusions.
//!
//! Built on native APIs (Service Control Manager, NtQuerySystemInformation, Toolhelp, IP Helper,
//! Crypt32, Task Scheduler COM, network management): fast enough for the live monitor and usable
//! without administrator rights.
//! WMI is only used where there is no other source (root\subscription, Defender fallback).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::fs::FileTypeExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows::core::{Interface, BSTR, PCWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
    EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows::Win32::System::TaskScheduler::{
    IComHandlerAction, IExecAction, IRegisteredTask, ITaskFolder, ITaskService, TaskScheduler, TASK_ACTION_TYPE,
    TASK_ENUM_HIDDEN, TASK_TRIGGER_TYPE2,
};
use windows::Win32::System::Variant::{VariantGetElementCount, VariantGetStringElem, VARIANT};
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemContext, IWbemLocator, IWbemServices, WbemLocator, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY,
};
use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_BAD_LENGTH, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA,
    ERROR_SERVICE_DOES_NOT_EXIST, HANDLE, UNICODE_STRING,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertEnumCertificatesInStore, CertGetCertificateContextProperty, CertGetNameStringW, CertOpenStore,
    CERT_CONTEXT, CERT_NAME_ISSUER_FLAG, CERT_NAME_RDN_TYPE, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_STR_REVERSE_FLAG,
    CERT_SHA1_HASH_PROP_ID, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG,
    CERT_X500_NAME_STR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW, MODULEENTRY32W,
    PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QueryServiceConfig2W,
    QueryServiceConfigW, QueryServiceObjectSecurity, QueryServiceStatus, ENUM_SERVICE_STATUS_PROCESSW,
    QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONFIG_LAUNCH_PROTECTED, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, SERVICE_CONFIG_SERVICE_SID_INFO,
    SERVICE_CONFIG_TRIGGER_INFO, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_DESCRIPTIONW, SERVICE_DRIVER,
    SERVICE_FAILURE_ACTIONSW, SERVICE_LAUNCH_PROTECTED_INFO, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_RUNNING, SERVICE_SID_INFO, SERVICE_STATE_ALL, SERVICE_STATUS,
    SC_ACTION, SERVICE_TRIGGER, SERVICE_TRIGGER_INFO, SERVICE_WIN32,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_CommonStartup, FOLDERID_Startup, SHGetKnownFolderPath, SHLoadIndirectString};

use crate::model::{path_cmp, path_parent, ScanProgress, SysItem, HIDDEN_FROM_ADMINS, SEP, UNREADABLE, VISIBLE_UNELEVATED};
use crate::rules;
use crate::win::{
    expand_env, from_wide, from_wide_ptr, ft_to_u64, local_time, utf16_bytes, utf16_multi, wide,
    windows_dir, Handle, RegKey, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};

windows_targets::link!("kernel32.dll" "system" fn MultiByteToWideChar(codepage: u32, flags: u32, src: *const u8, src_len: i32, dst: *mut u16, dst_len: i32) -> i32);

const CP_ACP: u32 = 0;
const REG_NONE: u32 = 0;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
/// NtQuerySystemInformation classes
const SYSTEM_MODULE_INFORMATION: i32 = 11;
const SYSTEM_PROCESS_ID_INFORMATION: i32 = 88;
const CERT_SYSTEM_STORE_CURRENT_USER: u32 = 1 << 16;
const CERT_SYSTEM_STORE_LOCAL_MACHINE: u32 = 2 << 16;
const VT_NULL: u16 = 1;
const VT_ARRAY: u16 = 0x2000;
/// Longest wait for one WMI object (a stuck WMI provider must not block the scan).
const WMI_TIMEOUT_MS: i32 = 15_000;
/// Standard access right: read the security descriptor of an object.
const READ_CONTROL: u32 = 0x0002_0000;
/// Time budget for reading the DLLs of all processes.
const MODULES_TIME_CAP: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------------------------

/// Every system category (all of rules::CATEGORIES except "files" and "registry"), in that order.
pub fn scan_system(progress: &ScanProgress) -> Vec<SysItem> {
    let all: Vec<&str> =
        rules::CATEGORIES.iter().map(|c| c.0).filter(|c| *c != "files" && *c != "registry").collect();
    scan_categories(&all, progress)
}

/// Only the listed categories (ids such as "services", "ports"); used by a live monitor that polls
/// every few seconds. Unknown ids are ignored. Items are sorted by category (display order), then key.
pub fn scan_categories(categories: &[&str], progress: &ScanProgress) -> Vec<SysItem> {
    let mut col = Collector::new(progress);
    for &(id, label) in rules::CATEGORIES {
        if !categories.iter().any(|c| c.eq_ignore_ascii_case(id)) {
            continue;
        }
        let scan: fn(&mut Collector) = match id {
            "programs" => programs,
            "appx" => appx,
            "updates" => |col| super::protection::updates().into_iter().for_each(|it| col.push(it)),
            "protection" => |col| super::protection::protections().into_iter().for_each(|it| col.push(it)),
            "network" => |col| super::protection::network().into_iter().for_each(|it| col.push(it)),
            "services" => services,
            "drivers" => drivers,
            "kernel" => kernel_modules,
            "identity" => |col| super::identity::system_ids(col.progress).into_iter().for_each(|it| col.push(it)),
            "appids" => |col| super::identity::application_ids(col.progress).into_iter().for_each(|it| col.push(it)),
            "devices" => |col| super::devices::devices().into_iter().for_each(|it| col.push(it)),
            "hidden" => |col| super::hidden::hidden_files().into_iter().for_each(|it| col.push(it)),
            "startup" => startup,
            "tasks" => tasks,
            "bits" => |col| super::bits::jobs().into_iter().for_each(|it| col.push(it)),
            "commands" => |col| super::recent::commands().into_iter().for_each(|it| col.push(it)),
            "opened" => |col| super::recent::opened().into_iter().for_each(|it| col.push(it)),
            "shellbags" => |col| super::shellbags::folders_opened().into_iter().for_each(|it| col.push(it)),
            "crashes" => |col| super::crashes::items().into_iter().for_each(|it| col.push(it)),
            "processes" => processes,
            "modules" => modules,
            "ports" => ports,
            "firewall" => firewall,
            "env" => environment,
            "hosts" => hosts,
            "certs" => certificates,
            "wmi" => wmi_subscriptions,
            "defender" => defender_exclusions,
            "accounts" => accounts,
            "policies" => group_policy,
            "secpolicy" => security_policy,
            "eventlogs" => |col| super::traces::event_logs().into_iter().for_each(|it| col.push(it)),
            "shadows" => |col| super::traces::shadow_copies().into_iter().for_each(|it| col.push(it)),
            "extensions" => |col| super::traces::browser_extensions().into_iter().for_each(|it| col.push(it)),
            "executed" => |col| super::executed::programs_run().into_iter().for_each(|it| col.push(it)),
            "srum" => |col| super::srum::items().into_iter().for_each(|it| col.push(it)),
            "events" => |col| super::events::important_events().into_iter().for_each(|it| col.push(it)),
            "wsl" => |col| super::wsl::items().into_iter().for_each(|it| col.push(it)),
            "filters" => |col| super::filters::items().into_iter().for_each(|it| col.push(it)),
            "credentials" => |col| super::credentials::items().into_iter().for_each(|it| col.push(it)),
            "memory" => |col| super::memory::items().into_iter().for_each(|it| col.push(it)),
            "trust" => |col| super::trust::items().into_iter().for_each(|it| col.push(it)),
            _ => continue,
        };
        if progress.cancelled() {
            break;
        }
        progress.set_phase(&format!("{}…", label));
        // A failing category keeps what it collected so far.
        if catch_unwind(AssertUnwindSafe(|| scan(&mut col))).is_err() && crate::identity::category(id) {
            col.push(super::identity::scan_failure(id));
        }
    }
    col.finish()
}

// ---------------------------------------------------------------------------------------------
// Collection
// ---------------------------------------------------------------------------------------------

struct Collector<'a> {
    progress: &'a ScanProgress,
    items: Vec<SysItem>,
    seen: HashSet<String>,
}

impl<'a> Collector<'a> {
    fn new(progress: &'a ScanProgress) -> Collector<'a> {
        Collector { progress, items: Vec::new(), seen: HashSet::new() }
    }

    fn cancelled(&self) -> bool {
        self.progress.cancelled()
    }

    /// Adds an item. A later item with the same category and key (case-insensitive) is ignored.
    fn push(&mut self, it: SysItem) {
        let id = format!("{}|{}", it.category, it.key).to_uppercase();
        if self.seen.insert(id) {
            self.items.push(it);
            ScanProgress::add(&self.progress.sys_items, 1);
        }
    }

    fn add(&mut self, category: &str, key: impl Into<String>) {
        self.push(SysItem::new(category, key));
    }

    /// The items sorted by category (display order), then key.
    fn finish(self) -> Vec<SysItem> {
        let mut v: Vec<(usize, SysItem)> =
            self.items.into_iter().map(|it| (rules::index_of(&it.category), it)).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| path_cmp(&a.1.key, &b.1.key)).then_with(|| a.1.key.cmp(&b.1.key)));
        v.into_iter().map(|(_, it)| it).collect()
    }
}

/// Runs `f` on every element with a few threads; results in input order. `init` runs once at the
/// start of each thread and what it returns lives until the thread is done (a COM guard for example).
fn parallel_map<T: Sync, R: Send, G>(items: &[T], init: impl Fn() -> G + Sync, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(2, 8).min(items.len());
    if threads <= 1 {
        let _guard = init();
        return items.iter().map(&f).collect();
    }
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let _guard = init();
                loop {
                    let i = next.fetch_add(1, AtomicOrdering::Relaxed);
                    if i >= items.len() {
                        break;
                    }
                    let r = f(&items[i]);
                    if let Ok(mut g) = done.lock() {
                        g.push((i, r));
                    }
                }
            });
        }
    });
    let mut v = done.into_inner().unwrap_or_else(|e| e.into_inner());
    v.sort_by_key(|x| x.0);
    v.into_iter().map(|x| x.1).collect()
}

// ---------------------------------------------------------------------------------------------
// Text helpers
// ---------------------------------------------------------------------------------------------

/// Registry data as text: strings unexpanded (as stored), multi-strings joined with " | ",
/// numbers in decimal, binary data as
/// "AB-CD-…" (first 64 bytes).
fn reg_text(vtype: u32, data: &[u8]) -> String {
    match vtype {
        1 | 2 => utf16_bytes(data),
        7 => utf16_multi(data).join(" | "),
        4 if data.len() >= 4 => i32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string(),
        11 if data.len() >= 8 => {
            i64::from_le_bytes([data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]]).to_string()
        }
        _ => {
            let mut s = data.iter().take(64).map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join("-");
            if data.len() > 64 {
                s.push('…');
            }
            s
        }
    }
}

/// A registry value as text (see reg_text), or None when it does not exist.
fn reg_raw(k: &RegKey, name: &str) -> Option<String> {
    k.raw(name).map(|(t, d)| reg_text(t, &d))
}

fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// UTF-16LE bytes up to the first NUL.
fn utf16z(b: &[u8]) -> String {
    let u: Vec<u16> = b.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).take_while(|&c| c != 0).collect();
    String::from_utf16_lossy(&u)
}

/// Text in the ANSI code page.
fn ansi_to_string(b: &[u8]) -> String {
    if b.is_ascii() {
        return String::from_utf8_lossy(b).into_owned();
    }
    unsafe {
        let n = MultiByteToWideChar(CP_ACP, 0, b.as_ptr(), b.len() as i32, null_mut(), 0);
        if n <= 0 {
            return String::from_utf8_lossy(b).into_owned();
        }
        let mut w = vec![0u16; n as usize];
        let n = MultiByteToWideChar(CP_ACP, 0, b.as_ptr(), b.len() as i32, w.as_mut_ptr(), n);
        String::from_utf16_lossy(&w[..n.max(0) as usize])
    }
}

/// ANSI text up to the first NUL.
fn ansiz(b: &[u8]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    ansi_to_string(&b[..n])
}

/// Text file contents: UTF-8 or UTF-16 with a byte order mark, otherwise UTF-8.
fn decode_text(d: &[u8]) -> String {
    let utf16 = |b: &[u8], be: bool| {
        let u: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| if be { u16::from_be_bytes(c) } else { u16::from_le_bytes(c) })
            .collect();
        String::from_utf16_lossy(&u)
    };
    if let Some(r) = d.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(r).into_owned()
    } else if let Some(r) = d.strip_prefix(&[0xFF, 0xFE]) {
        utf16(r, false)
    } else if let Some(r) = d.strip_prefix(&[0xFE, 0xFF]) {
        utf16(r, true)
    } else {
        String::from_utf8_lossy(d).into_owned()
    }
}

fn strip_prefix_ci<'s>(s: &'s str, prefix: &str) -> Option<&'s str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn ends_with_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len() && s.get(s.len() - suffix.len()..).is_some_and(|t| t.eq_ignore_ascii_case(suffix))
}

fn truncate_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

/// "\\?\C:\x" -> "C:\x", "\\?\UNC\server\share" -> "\\server\share" (modules loaded through long paths).
fn strip_verbatim(p: String) -> String {
    match strip_prefix_ci(&p, r"\\?\") {
        Some(r) => match strip_prefix_ci(r, r"UNC\") {
            Some(u) => format!(r"\\{}", u),
            None => r.to_string(),
        },
        None => p,
    }
}

/// "C:"
fn system_drive() -> &'static str {
    let w = windows_dir();
    if w.len() >= 2 && w.as_bytes()[1] == b':' {
        &w[..2]
    } else {
        "C:"
    }
}

/// Converts native paths ("\Device\HarddiskVolume3\...", "\SystemRoot\...", "\??\C:\...") to Win32 paths.
pub(super) struct DeviceMap {
    /// ("\Device\HarddiskVolume3", "C:"), longest device name first.
    devices: Vec<(String, String)>,
}

impl DeviceMap {
    pub(super) fn new() -> DeviceMap {
        let mut devices = Vec::new();
        let mask = unsafe { GetLogicalDrives() };
        let mut buf = vec![0u16; 1024];
        for i in 0..26u8 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let drive = format!("{}:", (b'A' + i) as char);
            let w = wide(&drive);
            if unsafe { QueryDosDeviceW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } == 0 {
                continue;
            }
            let target = from_wide(&buf);
            if target.starts_with(r"\Device\") {
                devices.push((target, drive));
            }
        }
        devices.sort_by_key(|d| std::cmp::Reverse(d.0.len()));
        DeviceMap { devices }
    }

    pub(super) fn to_win32(&self, path: &str) -> String {
        let p = path.trim();
        if let Some(r) = strip_prefix_ci(p, r"\SystemRoot\") {
            return format!(r"{}\{}", windows_dir(), r);
        }
        if let Some(r) = strip_prefix_ci(p, r"\??\").or_else(|| strip_prefix_ci(p, r"\\?\")) {
            return match strip_prefix_ci(r, r"UNC\") {
                Some(u) => format!(r"\\{}", u),
                None => r.to_string(),
            };
        }
        if let Some(r) = strip_prefix_ci(p, r"\Device\Mup\") {
            return format!(r"\\{}", r);
        }
        for (dev, drive) in &self.devices {
            if let Some(r) = strip_prefix_ci(p, dev) {
                if r.is_empty() || r.starts_with('\\') {
                    return format!("{}{}", drive, r);
                }
            }
        }
        if p.starts_with('\\') && !p.starts_with(r"\\") && strip_prefix_ci(p, r"\Device\").is_none() {
            // Drivers loaded by the boot loader are named from the root of the system drive ("\Windows\...")
            return format!("{}{}", system_drive(), p);
        }
        // Relative service paths, completed the way WMI completes them
        if let Some(r) = strip_prefix_ci(p, r"System32\") {
            return format!(r"{}\{}", system_dir(), r);
        }
        if strip_prefix_ci(p, r"SysWOW64\").is_some() {
            return format!(r"{}\{}", windows_dir(), p);
        }
        p.to_string()
    }
}

/// "C:\WINDOWS\system32", as GetSystemDirectory spells it.
fn system_dir() -> &'static str {
    static DIR: OnceLock<String> = OnceLock::new();
    DIR.get_or_init(|| {
        let mut buf = [0u16; 260];
        let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() {
            format!(r"{}\System32", windows_dir())
        } else {
            String::from_utf16_lossy(&buf[..n]).trim_end_matches('\\').to_string()
        }
    })
}

/// COM for the current thread (multithreaded apartment unless the thread already chose one).
pub(crate) struct ComGuard(bool);

impl ComGuard {
    pub(crate) fn new() -> ComGuard {
        // S_OK and S_FALSE must be balanced by CoUninitialize; RPC_E_CHANGED_MODE (the thread is
        // a single-threaded apartment) is fine as it is.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        ComGuard(hr.is_ok())
    }

    /// The thread is in the multithreaded apartment.
    fn is_mta(&self) -> bool {
        self.0
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Services and drivers (Service Control Manager)
// ---------------------------------------------------------------------------------------------

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseServiceHandle(self.0) };
        }
    }
}

/// Some(true) when the service is running, Some(false) when it is not (or not installed), None
/// when its state cannot be read.
fn service_running(name: &str) -> Option<bool> {
    unsafe {
        let scm = ScHandle(OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT));
        if scm.0.is_null() {
            return None;
        }
        let w = wide(name);
        let h = ScHandle(OpenServiceW(scm.0, w.as_ptr(), SERVICE_QUERY_STATUS));
        if h.0.is_null() {
            return if GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST { Some(false) } else { None };
        }
        let mut st: SERVICE_STATUS = zeroed();
        if QueryServiceStatus(h.0, &mut st) == 0 {
            return None;
        }
        Some(st.dwCurrentState == SERVICE_RUNNING)
    }
}

struct ServiceInfo {
    name: String,
    display: String,
    /// None: Windows does not let this account read it.
    state: Option<u32>,
    /// Left out of the list that the Service Control Manager gave this account: found in the registry.
    unlisted: bool,
    config: ServiceConfig,
}

/// The configuration of a service or driver, from the Service Control Manager or, when it refuses
/// SERVICE_QUERY_CONFIG, from its registry key. None: could not be read.
#[derive(Default)]
struct ServiceConfig {
    image: Option<String>,
    start: Option<u32>,
    account: Option<String>,
    kind: Option<u32>,
    error_control: Option<u32>,
    group: Option<String>,
    depends_on: Option<Vec<String>>,
    /// Services only: (property, text) for each of SERVICE_DETAILS, then the service DLL.
    details: Vec<(&'static str, String)>,
    /// Its permissions (DACL) in SDDL, when read: for the details, and as administrator.
    permissions: Option<String>,
}

/// The details of a service that QueryServiceConfig2 and its permissions give, in this order.
const SERVICE_DETAILS: &[&str] = &[
    "Description",
    "Delayed start",
    "Triggers",
    "Failure actions",
    "Failure program",
    "Required privileges",
    "SID type",
    "Protection",
    "Permissions",
];

/// The services (SERVICE_WIN32) or drivers (SERVICE_DRIVER) known to the Service Control Manager,
/// with their configuration; `detailed` adds the details of services.
fn list_services(types: u32, detailed: bool) -> Vec<ServiceInfo> {
    let mut out = Vec::new();
    unsafe {
        let scm = ScHandle(OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE));
        if scm.0.is_null() {
            return out;
        }
        // u64 elements: the entries contain pointers
        let mut buf = vec![0u64; 64 * 1024 / 8];
        let mut resume = 0u32;
        loop {
            let (mut needed, mut count) = (0u32, 0u32);
            let ok = EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                types,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr() as *mut u8,
                (buf.len() * 8) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                null(),
            );
            let more = ok == 0 && GetLastError() == ERROR_MORE_DATA;
            if ok == 0 && !more {
                break;
            }
            let entries = buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
            for i in 0..count as usize {
                let e = &*entries.add(i);
                out.push(ServiceInfo {
                    name: from_wide_ptr(e.lpServiceName),
                    display: from_wide_ptr(e.lpDisplayName),
                    state: Some(e.ServiceStatusProcess.dwCurrentState),
                    unlisted: false,
                    config: ServiceConfig::default(),
                });
            }
            if !more {
                break;
            }
            if needed as usize > buf.len() * 8 {
                if needed > 64 << 20 {
                    break;
                }
                buf = vec![0u64; needed as usize / 8 + 512];
            } else if count == 0 {
                break;
            }
        }
        let listed: HashSet<String> = out.iter().map(|s| s.name.to_lowercase()).collect();
        out.extend(unlisted_services(scm.0, types, &listed));
        // As an integer for the threads: the handle stays open until they are done
        let scm_handle = scm.0 as usize;
        let configs = parallel_map(&out, || (), |s| service_config(scm_handle as SC_HANDLE, &s.name, detailed));
        for (s, c) in out.iter_mut().zip(configs) {
            s.config = c;
        }
    }
    out
}

/// The services of the given types that the Service Control Manager hid from this account. It
/// lists only the services whose state the account may query: Windows hides a few of its own from
/// standard users, and a service can be hidden from administrators too (a way to hide malware).
/// Their registry keys can still be read. Left out: the keys of services the account may query
/// but that the list leaves out (the templates of per-user services; a service installed since the
/// list was made shows next time) and those that Windows does not know as services (left over, or
/// written since the last restart).
unsafe fn unlisted_services(scm: SC_HANDLE, types: u32, listed: &HashSet<String>) -> Vec<ServiceInfo> {
    // Per-user instances (CDPUserSvc_1a2b3c) come and go with logons: Windows lists them to their user
    const USER_SERVICE_INSTANCE: u32 = 0x80;
    let mut out = Vec::new();
    let Some(root) = RegKey::open(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") else { return out };
    for name in root.subkeys() {
        if listed.contains(&name.to_lowercase()) {
            continue;
        }
        let Some(k) = root.open_sub(&name) else { continue };
        match k.dword("Type") {
            Some(t) if t & types != 0 && t & USER_SERVICE_INSTANCE == 0 => {}
            _ => continue,
        }
        let w = wide(&name);
        let h = ScHandle(OpenServiceW(scm, w.as_ptr(), SERVICE_QUERY_STATUS));
        if !h.0.is_null() || GetLastError() != ERROR_ACCESS_DENIED {
            continue;
        }
        out.push(ServiceInfo {
            display: registry_display_name(&k, &name),
            name,
            state: None,
            unlisted: true,
            config: ServiceConfig::default(),
        });
    }
    out
}

/// The display name of a service read from its registry key, as the Service Control Manager gives
/// it (checked against it for every service it lists on a PC): see `display_name_text`.
fn registry_display_name(k: &RegKey, name: &str) -> String {
    let raw = k.string("DisplayName").unwrap_or_default();
    let loaded = if raw.starts_with('@') { indirect_string(&raw) } else { None };
    display_name_text(&raw, loaded, name)
}

/// The display name the Service Control Manager shows for the DisplayName value `raw`, `loaded`
/// being the text that "@file,-id" gave (None: it could not be loaded). When it cannot be loaded,
/// "@file.inf,%key%;text" gives the text, "@file,-id" the service name, and anything else stays
/// as it is. A name that only differs from the service name in case is the service name.
fn display_name_text(raw: &str, loaded: Option<String>, name: &str) -> String {
    let raw = raw.trim();
    let text = if raw.is_empty() {
        name.to_string()
    } else if !raw.starts_with('@') {
        raw.to_string()
    } else if let Some(s) = loaded {
        s
    } else {
        let (target, comment) = match raw[1..].split_once(';') {
            Some((t, c)) => (t, Some(c)),
            None => (&raw[1..], None),
        };
        let id = target.rsplit_once(',').map(|(_, id)| id.trim());
        let inf = target.split_once(',').is_some_and(|(file, _)| file.trim().to_lowercase().ends_with(".inf"));
        match (inf, comment) {
            (true, Some(c)) => c.to_string(),
            _ if comment.is_none() && id.is_some_and(|id| id.len() > 1 && id.starts_with('-') && id[1..].bytes().all(|b| b.is_ascii_digit())) => {
                name.to_string()
            }
            _ => raw.to_string(),
        }
    };
    let text = text.trim();
    if text.eq_ignore_ascii_case(name) {
        name.to_string()
    } else {
        text.to_string()
    }
}

/// The text of an indirect string ("@%SystemRoot%\system32\x.dll,-100"), loaded from the resources
/// of its file in the language of the user. None when it cannot be loaded.
fn indirect_string(s: &str) -> Option<String> {
    let src = wide(s);
    let mut buf = vec![0u16; 1024];
    let hr = unsafe { SHLoadIndirectString(src.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, null()) };
    if hr != 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

/// The configuration of a service read from its registry key, as the Service Control Manager
/// gives it (checked against it for every service it lists on a PC): for the services it does
/// not let this account query.
fn registry_config(k: &RegKey) -> ServiceConfig {
    let list = |v: &str| k.raw(v).map(|(_, d)| utf16_multi(&d)).unwrap_or_default();
    let mut deps = list("DependOnService");
    deps.extend(list("DependOnGroup").into_iter().map(|g| format!("+{}", g)));
    let kind = k.dword("Type");
    let mut image = k
        .raw("ImagePath")
        .map(|(t, d)| {
            let s = utf16_bytes(&d);
            if t == REG_EXPAND_SZ {
                expand_env(&s)
            } else {
                s
            }
        })
        .unwrap_or_default();
    // The relative path of a boot driver is given from the Windows folder
    let boot = kind.is_some_and(|t| t & SERVICE_DRIVER != 0) && k.dword("Start") == Some(0);
    if boot && !image.is_empty() && !image.starts_with('\\') && !image.contains(':') {
        image = format!(r"\SystemRoot\{}", image);
    }
    // Windows starts some boot drivers on demand only, and says so in StartOverride
    let start_override = k.open_sub("StartOverride").and_then(|o| {
        let first = || o.values().into_iter().find(|(_, t, d)| *t == REG_DWORD && d.len() == 4);
        o.dword("0").or_else(|| first().map(|(_, _, d)| u32::from_le_bytes([d[0], d[1], d[2], d[3]])))
    });
    let start = start_override.or_else(|| k.dword("Start"));
    ServiceConfig {
        image: Some(image),
        start,
        account: Some(k.string("ObjectName").unwrap_or_default()),
        kind,
        error_control: k.dword("ErrorControl"),
        group: Some(k.string("Group").unwrap_or_default()),
        depends_on: Some(deps),
        details: Vec::new(),
        permissions: None,
    }
}

/// Calls a Windows function that fills a buffer, `f(buffer, size, needed)`, and grows the buffer
/// until the result fits. u64 elements keep the structures and pointers in it aligned.
fn query_buf(f: impl Fn(*mut u8, u32, *mut u32) -> i32) -> Option<Vec<u64>> {
    let mut buf = vec![0u64; 1024];
    for _ in 0..4 {
        let mut needed = 0u32;
        if f(buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut needed) != 0 {
            return Some(buf);
        }
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || needed as usize <= buf.len() * 8 || needed > 1 << 20 {
            return None;
        }
        buf = vec![0u64; needed as usize / 8 + 1];
    }
    None
}

/// The structure of type T at the start of a buffer that `query_buf` filled.
fn first<T>(b: &[u64]) -> &T {
    debug_assert!(std::mem::size_of::<T>() <= b.len() * 8);
    unsafe { &*(b.as_ptr() as *const T) }
}

/// The configuration of one service; `detailed` adds the details of SERVICE_DETAILS and the
/// service DLL.
fn service_config(scm: SC_HANDLE, name: &str, detailed: bool) -> ServiceConfig {
    let mut cfg = ServiceConfig::default();
    let w = wide(name);
    // READ_CONTROL lets the permissions be read, for the details and, as administrator, to tell
    // whether standard users see the service: a few services refuse it to non-administrators
    let want_permissions = detailed || crate::win::unelevated_token().is_some();
    let (h, read_control) = unsafe {
        let h = if want_permissions { OpenServiceW(scm, w.as_ptr(), SERVICE_QUERY_CONFIG | READ_CONTROL) } else { std::ptr::null_mut() };
        if !h.is_null() {
            (ScHandle(h), true)
        } else {
            (ScHandle(OpenServiceW(scm, w.as_ptr(), SERVICE_QUERY_CONFIG)), false)
        }
    };
    if !h.0.is_null() {
        if let Some(buf) = query_buf(|p, n, needed| unsafe { QueryServiceConfigW(h.0, p.cast(), n, needed) }) {
            let c: &QUERY_SERVICE_CONFIGW = first(&buf);
            unsafe {
                cfg.image = Some(from_wide_ptr(c.lpBinaryPathName));
                cfg.account = Some(from_wide_ptr(c.lpServiceStartName));
                cfg.group = Some(from_wide_ptr(c.lpLoadOrderGroup));
                cfg.depends_on = Some(multi_sz_ptr(c.lpDependencies));
            }
            cfg.start = Some(c.dwStartType);
            cfg.kind = Some(c.dwServiceType);
            cfg.error_control = Some(c.dwErrorControl);
        }
    }
    let key = RegKey::open(HKEY_LOCAL_MACHINE, &format!(r"SYSTEM\CurrentControlSet\Services\{}", name));
    if cfg.image.is_none() {
        if let Some(k) = &key {
            cfg = registry_config(k);
        }
    }
    if read_control {
        cfg.permissions = service_permissions(h.0);
    }
    if detailed {
        cfg.details = if !h.0.is_null() {
            service_details(h.0, cfg.permissions.clone())
        } else {
            SERVICE_DETAILS.iter().map(|p| (*p, UNREADABLE.to_string())).collect()
        };
        cfg.details.push(("Service DLL", key.as_ref().map_or_else(|| UNREADABLE.to_string(), service_dll)));
    }
    cfg
}

/// The details of an open service, as (property, text): one entry for each of SERVICE_DETAILS.
fn service_details(h: SC_HANDLE, permissions: Option<String>) -> Vec<(&'static str, String)> {
    let q2 = |level: u32| query_buf(|p, n, needed| unsafe { QueryServiceConfig2W(h, level, p, n, needed) });
    let unreadable = || UNREADABLE.to_string();
    let mut out: Vec<(&'static str, String)> = Vec::with_capacity(SERVICE_DETAILS.len() + 1);
    out.push((
        "Description",
        q2(SERVICE_CONFIG_DESCRIPTION).map_or_else(unreadable, |b| {
            let d: &SERVICE_DESCRIPTIONW = first(&b);
            truncate_chars(unsafe { from_wide_ptr(d.lpDescription) }.trim(), 300)
        }),
    ));
    out.push((
        "Delayed start",
        q2(SERVICE_CONFIG_DELAYED_AUTO_START_INFO).map_or_else(unreadable, |b| {
            let on = first::<SERVICE_DELAYED_AUTO_START_INFO>(&b).fDelayedAutostart != 0;
            if on { "yes" } else { "no" }.to_string()
        }),
    ));
    out.push(("Triggers", q2(SERVICE_CONFIG_TRIGGER_INFO).map_or_else(unreadable, |b| triggers_text(first(&b)))));
    let failure = q2(SERVICE_CONFIG_FAILURE_ACTIONS);
    out.push(("Failure actions", failure.as_ref().map_or_else(unreadable, |b| failure_actions_text(first(b)))));
    out.push((
        "Failure program",
        failure.as_ref().map_or_else(unreadable, |b| {
            // A command line can be set without any failure action that runs it
            let f: &SERVICE_FAILURE_ACTIONSW = first(b);
            let cmd = unsafe { from_wide_ptr(f.lpCommand) };
            let runs = failure_action_list(f).iter().any(|a| a.Type == 3);
            match (cmd.trim().is_empty(), runs) {
                (true, _) => "none".to_string(),
                (false, true) => cmd,
                (false, false) => format!("{}{}", cmd.trim(), rules::FAILURE_PROGRAM_UNUSED),
            }
        }),
    ));
    out.push((
        "Required privileges",
        q2(SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO).map_or_else(unreadable, |b| {
            let p: &SERVICE_REQUIRED_PRIVILEGES_INFOW = first(&b);
            let mut list = unsafe { multi_sz_ptr(p.pmszRequiredPrivileges) };
            list.sort_by_key(|s| s.to_lowercase());
            if list.is_empty() {
                "all those of its account".to_string()
            } else {
                list.join(", ")
            }
        }),
    ));
    out.push((
        "SID type",
        q2(SERVICE_CONFIG_SERVICE_SID_INFO).map_or_else(unreadable, |b| {
            match first::<SERVICE_SID_INFO>(&b).dwServiceSidType {
                0 => "none".to_string(),
                1 => "unrestricted".to_string(),
                3 => "restricted".to_string(),
                n => format!("type {}", n),
            }
        }),
    ));
    out.push((
        "Protection",
        q2(SERVICE_CONFIG_LAUNCH_PROTECTED).map_or_else(unreadable, |b| {
            match first::<SERVICE_LAUNCH_PROTECTED_INFO>(&b).dwLaunchProtected {
                0 => "none".to_string(),
                1 => "Windows".to_string(),
                2 => "Windows light".to_string(),
                3 => "antimalware light".to_string(),
                n => format!("level {}", n),
            }
        }),
    ));
    out.push(("Permissions", permissions.unwrap_or_else(unreadable)));
    out
}

/// The permissions (DACL) of an open service in SDDL, such as "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)".
fn service_permissions(h: SC_HANDLE) -> Option<String> {
    let sd = query_buf(|p, n, needed| unsafe { QueryServiceObjectSecurity(h, DACL_SECURITY_INFORMATION, p.cast(), n, needed) })?;
    unsafe {
        let mut s: *mut u16 = null_mut();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd.as_ptr() as *mut c_void,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut s,
            null_mut(),
        );
        if ok == 0 || s.is_null() {
            return None;
        }
        let text = from_wide_ptr(s);
        LocalFree(s.cast());
        Some(text)
    }
}

/// The DLL that svchost.exe loads for a service: Parameters\ServiceDll, else ServiceDll in the
/// service's own key; "none" for a service that has none.
fn service_dll(k: &RegKey) -> String {
    let read = |k: &RegKey| {
        k.raw("ServiceDll")
            .map(|(t, d)| {
                let s = utf16_bytes(&d);
                if t == REG_EXPAND_SZ {
                    expand_env(&s)
                } else {
                    s
                }
            })
            .filter(|s| !s.trim().is_empty())
    };
    match k.open_sub_checked("Parameters") {
        Ok(Some(p)) => read(&p).or_else(|| read(k)).unwrap_or_else(|| "none".to_string()),
        Ok(None) => read(k).unwrap_or_else(|| "none".to_string()),
        Err(_) => UNREADABLE.to_string(),
    }
}

/// The strings of a double-NUL-terminated list.
unsafe fn multi_sz_ptr(mut p: *const u16) -> Vec<String> {
    let mut out = Vec::new();
    if p.is_null() {
        return out;
    }
    for _ in 0..4096 {
        let mut n = 0usize;
        while *p.add(n) != 0 {
            n += 1;
        }
        if n == 0 {
            break;
        }
        out.push(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)));
        p = p.add(n + 1);
    }
    out
}

pub(super) fn guid_text(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, g.data4[0], g.data4[1], g.data4[2], g.data4[3], g.data4[4], g.data4[5], g.data4[6], g.data4[7]
    )
}

/// "30 s", "5 min", "2 h", "1 day".
fn duration_text(secs: u64) -> String {
    match secs {
        0 => "0 s".to_string(),
        86_400 => "1 day".to_string(),
        s if s % 86_400 == 0 => format!("{} days", s / 86_400),
        s if s % 3600 == 0 => format!("{} h", s / 3600),
        s if s % 60 == 0 => format!("{} min", s / 60),
        s => format!("{} s", s),
    }
}

/// What the Service Control Manager does when the service fails: "restart after 1 min, nothing;
/// failure count reset after 1 day", or "none".
fn failure_actions_text(f: &SERVICE_FAILURE_ACTIONSW) -> String {
    let actions = failure_action_list(f);
    if actions.iter().all(|a| a.Type == 0) {
        return "none".to_string();
    }
    let list: Vec<String> = actions
        .iter()
        .map(|a| {
            let after = if a.Delay % 1000 == 0 { duration_text(a.Delay as u64 / 1000) } else { format!("{} ms", a.Delay) };
            match a.Type {
                0 => "nothing".to_string(),
                1 => format!("restart after {}", after),
                2 => format!("restart the PC after {}", after),
                3 => format!("run the program after {}", after),
                // SC_ACTION_OWN_RESTART: the service restarts itself
                4 => format!("restart by itself after {}", after),
                n => format!("action {} after {}", n, after),
            }
        })
        .collect();
    let reset = if f.dwResetPeriod == u32::MAX { "never".to_string() } else { duration_text(f.dwResetPeriod as u64) };
    format!("{}; failure count reset after {}", list.join(", "), reset)
}

fn failure_action_list(f: &SERVICE_FAILURE_ACTIONSW) -> &[SC_ACTION] {
    if f.lpsaActions.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(f.lpsaActions, f.cActions.min(64) as usize) }
    }
}

/// What starts or stops a service on demand: "start on first IP address; stop on ...", or "none".
fn triggers_text(ti: &SERVICE_TRIGGER_INFO) -> String {
    if ti.cTriggers == 0 || ti.pTriggers.is_null() {
        return "none".to_string();
    }
    let triggers = unsafe { std::slice::from_raw_parts(ti.pTriggers, ti.cTriggers.min(256) as usize) };
    truncate_chars(&triggers.iter().map(trigger_text).collect::<Vec<_>>().join("; "), 800)
}

fn trigger_text(t: &SERVICE_TRIGGER) -> String {
    let action = match t.dwAction {
        1 => "start",
        2 => "stop",
        _ => "act",
    };
    let sub = unsafe { t.pTriggerSubtype.as_ref() }.map(guid_text).unwrap_or_default();
    let what = match (t.dwTriggerType, sub.as_str()) {
        (2, "{4F27F2DE-14E2-430B-A549-7CD48CBC8245}") => "first IP address".to_string(),
        (2, "{CC4BA62A-162E-4648-847A-B6BDF993E335}") => "last IP address removed".to_string(),
        (3, "{1CE20ABA-9851-4421-9430-1DDEB766E809}") => "domain join".to_string(),
        (3, "{DDAF516E-58C2-4866-9574-C3B615D42EA1}") => "domain leave".to_string(),
        (4, "{B7569E07-8421-4EE0-AD10-86915AFDAD09}") => "firewall port opened".to_string(),
        (4, "{A144ED38-8E12-4DE4-9D96-E64740B1A524}") => "firewall port closed".to_string(),
        (5, "{659FCAE6-5BDB-4DA9-B1FF-CA2A178D46E0}") => "computer policy".to_string(),
        (5, "{54FB46C8-F089-464C-B1FD-59D1B62C3B50}") => "user policy".to_string(),
        (6, "{BC90D167-9470-4139-A9BA-BE0BBBF5B74D}") => "RPC interface".to_string(),
        (6, "{1F81D131-3FAC-4537-9E0C-7E7B0C2F4B55}") => "named pipe".to_string(),
        (1, g) => format!("device interface {}", g),
        (7, g) => format!("system state {}", g),
        (20, g) => format!("event of provider {}", g),
        (30, g) => format!("aggregate {}", g),
        (n, g) => format!("trigger type {} {}", n, g),
    };
    let items = if t.pDataItems.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(t.pDataItems, t.cDataItems.min(64) as usize) }
    };
    let data: Vec<String> = items
        .iter()
        .map(|d| {
            let bytes = if d.pData.is_null() { &[][..] } else { unsafe { std::slice::from_raw_parts(d.pData, d.cbData as usize) } };
            match d.dwDataType {
                2 => utf16_multi(bytes).join(" | "),
                3 => format!("level {}", bytes.first().copied().unwrap_or(0)),
                4 | 5 if bytes.len() >= 8 => {
                    format!("keywords {:#x}", u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8])))
                }
                _ => bytes.iter().take(32).map(|b| format!("{:02x}", b)).collect::<String>(),
            }
        })
        .collect();
    if data.is_empty() {
        format!("{} on {}", action, what)
    } else {
        format!("{} on {} ({})", action, what, data.join(", "))
    }
}

/// "own process", "shared process, per-user service", "kernel driver"...
fn service_type_text(t: u32) -> String {
    const BITS: &[(u32, &str)] = &[
        (0x1, "kernel driver"),
        (0x2, "file system driver"),
        (0x4, "adapter"),
        (0x8, "file system recognizer"),
        (0x10, "own process"),
        (0x20, "shared process"),
        (0x40, "per-user service"),
        (0x80, "per-user instance"),
        (0x100, "interactive"),
        (0x200, "packaged app"),
    ];
    let parts: Vec<&str> = BITS.iter().filter(|(b, _)| t & b != 0).map(|(_, n)| *n).collect();
    if parts.is_empty() {
        format!("type {}", t)
    } else {
        parts.join(", ")
    }
}

fn error_control_text(e: u32) -> String {
    match e {
        0 => "ignore".to_string(),
        1 => "normal".to_string(),
        2 => "severe".to_string(),
        3 => "critical".to_string(),
        n => format!("level {}", n),
    }
}

/// Services and groups ("+name") a service needs, sorted: "group NDIS, RpcSs", or "none".
fn dependencies_text(list: &[String]) -> String {
    let mut v: Vec<String> = list
        .iter()
        .map(|d| match d.strip_prefix('+') {
            Some(g) => format!("group {}", g),
            None => d.clone(),
        })
        .collect();
    v.sort_by_key(|s| s.to_lowercase());
    if v.is_empty() {
        "none".to_string()
    } else {
        v.join(", ")
    }
}

/// The configuration that services and drivers share: type, error control, load order group and
/// dependencies.
fn set_config(it: &mut SysItem, c: &ServiceConfig) {
    let or_unreadable = |v: Option<String>| v.unwrap_or_else(|| UNREADABLE.to_string());
    it.set("Type", or_unreadable(c.kind.map(service_type_text)));
    it.set("Error control", or_unreadable(c.error_control.map(error_control_text)));
    let group = c.group.as_ref().map(|g| if g.trim().is_empty() { "none".to_string() } else { g.clone() });
    it.set("Group", or_unreadable(group));
    it.set("Depends on", or_unreadable(c.depends_on.as_deref().map(dependencies_text)));
}

/// Win32_Service.StartMode values.
fn start_mode(t: u32) -> &'static str {
    match t {
        0 => "Boot",
        1 => "System",
        2 => "Auto",
        3 => "Manual",
        4 => "Disabled",
        _ => "Unknown",
    }
}

/// Win32_Service.State values.
fn state_name(s: u32) -> &'static str {
    match s {
        1 => "Stopped",
        2 => "Start Pending",
        3 => "Stop Pending",
        4 => "Running",
        5 => "Continue Pending",
        6 => "Pause Pending",
        7 => "Paused",
        _ => "Unknown",
    }
}

/// Per-user services get a random suffix per logon session (CDPUserSvc_1a2b3c): position of the
/// "_1a2b3c" suffix: "_" then 4 to 8 hexadecimal digits at the end.
fn per_user_suffix(name: &str) -> Option<usize> {
    let i = name.rfind('_')?;
    let tail = &name[i + 1..];
    if (4..=8).contains(&tail.len()) && tail.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(i)
    } else {
        None
    }
}

fn services(col: &mut Collector) {
    for s in list_services(SERVICE_WIN32, true) {
        let (key, display) = match per_user_suffix(&s.name) {
            Some(i) => {
                let suffix = &s.name[i..];
                // The display name carries the same suffix ("..._1a2b3c"): normalize it too
                let display = match s.display.strip_suffix(suffix) {
                    Some(d) => format!("{}_*", d),
                    None => s.display.clone(),
                };
                (format!("{}_*", &s.name[..i]), display)
            }
            None => (s.name.clone(), s.display.clone()),
        };
        let mut it = SysItem::new("services", key);
        it.set("Display name", display);
        let c = &s.config;
        if let Some(v) = &c.image {
            it.set("Executable", v.as_str());
        }
        if let Some(v) = c.start {
            it.set("Start mode", start_mode(v));
        }
        it.set("State", s.state.map_or(UNREADABLE, state_name));
        if let Some(v) = &c.account {
            it.set("Account", v.as_str());
        }
        set_config(&mut it, c);
        for (name, value) in &c.details {
            it.set(name, value.as_str());
        }
        visibility_marks(&mut it, &s);
        col.push(it);
    }
}

fn drivers(col: &mut Collector) {
    let dev = DeviceMap::new();
    for s in list_services(SERVICE_DRIVER, false) {
        let mut it = SysItem::new("drivers", s.name.clone());
        it.set("Display name", s.display.as_str());
        // Full Win32 path, as WMI gave it ("\SystemRoot\System32\drivers\x.sys", "System32\drivers\x.sys"...)
        let file = match s.config.image.as_deref().map(str::trim) {
            Some(p) if !p.is_empty() => dev.to_win32(&expand_env(p)),
            Some(_) => format!(r"{}\System32\drivers\{}.sys", windows_dir(), s.name),
            None => String::new(),
        };
        it.set("File", file);
        if let Some(v) = s.config.start {
            it.set("Start mode", start_mode(v));
        }
        it.set("State", s.state.map_or(UNREADABLE, state_name));
        set_config(&mut it, &s.config);
        visibility_marks(&mut it, &s);
        col.push(it);
    }
}

/// As administrator: marks the services and drivers that Windows does not list to standard users
/// (VISIBLE_UNELEVATED: the Service Control Manager lists only those the account may query the
/// state of) and those it does not list even to administrators (HIDDEN_FROM_ADMINS).
fn visibility_marks(it: &mut SysItem, s: &ServiceInfo) {
    if !crate::win::is_admin() {
        return;
    }
    if s.unlisted {
        it.set(HIDDEN_FROM_ADMINS, "yes");
    }
    if let (Some(token), Some(sddl)) = (crate::win::unelevated_token(), s.config.permissions.as_deref()) {
        let mapping = &crate::win::SERVICE_GENERIC_MAPPING;
        if crate::win::token_has_access(token, sddl, SERVICE_QUERY_STATUS, mapping) == Some(false) {
            it.set(VISIBLE_UNELEVATED, "no");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Modules loaded in the kernel
// ---------------------------------------------------------------------------------------------

/// Size of RTL_PROCESS_MODULE_INFORMATION on 64-bit Windows.
const RTL_MODULE_SIZE: usize = 296;

/// (native path, file name) of every module loaded in the kernel (SystemModuleInformation).
/// The names are returned without administrator rights (only the addresses are hidden).
fn loaded_kernel_modules() -> Vec<(String, String)> {
    let mut size = 128 * 1024usize;
    for _ in 0..6 {
        let mut buf = vec![0u64; size / 8];
        let mut ret = 0u32;
        let st = unsafe {
            NtQuerySystemInformation(SYSTEM_MODULE_INFORMATION, buf.as_mut_ptr() as *mut c_void, (buf.len() * 8) as u32, &mut ret)
        };
        if st == STATUS_INFO_LENGTH_MISMATCH {
            size = (ret as usize).max(size * 2) + 4096;
            continue;
        }
        if st < 0 {
            return Vec::new();
        }
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8) };
        let n = le_u32(bytes, 0).unwrap_or(0) as usize;
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            // RTL_PROCESS_MODULES: ULONG NumberOfModules, then the modules at offset 8
            let off = 8 + i * RTL_MODULE_SIZE;
            let Some(m) = bytes.get(off..off + RTL_MODULE_SIZE) else { break };
            let name_off = le_u16(m, 38).unwrap_or(0) as usize; // OffsetToFileName
            let full = &m[40..]; // FullPathName[256]
            let len = full.iter().position(|&c| c == 0).unwrap_or(full.len());
            if len == 0 {
                continue;
            }
            let path = ansi_to_string(&full[..len]);
            let name = if name_off < len {
                ansi_to_string(&full[name_off..len])
            } else {
                path.rsplit('\\').next().unwrap_or("").to_string()
            };
            out.push((path, name));
        }
        return out;
    }
    Vec::new()
}

fn kernel_modules(col: &mut Collector) {
    let dev = DeviceMap::new();
    for (path, name) in loaded_kernel_modules() {
        let mut it = SysItem::new("kernel", dev.to_win32(&path));
        it.set("Name", name);
        col.push(it);
    }
}

// ---------------------------------------------------------------------------------------------
// Local accounts and groups
// ---------------------------------------------------------------------------------------------

fn accounts(col: &mut Collector) {
    for it in super::accounts::items() {
        col.push(it);
    }
}

fn group_policy(col: &mut Collector) {
    for it in super::policies::items() {
        col.push(it);
    }
}

fn security_policy(col: &mut Collector) {
    for it in super::secpolicy::items() {
        col.push(it);
    }
}

// ---------------------------------------------------------------------------------------------
// Autostart entries
// ---------------------------------------------------------------------------------------------

const RUN_KEYS: &[&str] = &[
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    // Legacy keys still honored by Windows
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
];

/// Key, then the value names to watch in it.
const SPECIAL_VALUES: &[(&str, &[&str])] = &[
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", &["Shell", "Userinit", "Taskman"]),
    (r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", &["Shell"]),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", &["AppInit_DLLs", "LoadAppInit_DLLs"]),
    (r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows", &["Load", "Run"]),
    (r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager", &["BootExecute"]),
    (r"HKLM\SOFTWARE\Microsoft\Command Processor", &["AutoRun"]),
    (r"HKCU\Software\Microsoft\Command Processor", &["AutoRun"]),
    // DLLs loaded into every 32-bit process, by LSASS, or at each logon
    (r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows", &["AppInit_DLLs", "LoadAppInit_DLLs"]),
    (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", &["Authentication Packages", "Notification Packages", "Security Packages"]),
    (r"HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order", &["ProviderOrder"]),
];

/// Every value of these keys is an autostart entry.
const ALL_VALUES: &[&str] = &[r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls"];

const IFEO_KEYS: &[&str] = &[
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
];

/// Values of an Image File Execution Options subkey that start code.
const IFEO_VALUES: &[&str] = &["Debugger", "VerifierDlls"];

/// Program started when another one exits.
const SILENT_PROCESS_EXIT: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";

/// Entries switched off in Task Manager (odd first byte = disabled).
const STARTUP_APPROVED: &[&str] = &[
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
];

fn startup(col: &mut Collector) {
    let mut disabled: HashSet<String> = HashSet::new();
    for ap in STARTUP_APPROVED {
        if let Some(k) = RegKey::open_path(ap) {
            for (n, t, d) in k.values() {
                if (t == REG_BINARY || t == REG_NONE) && d.first().is_some_and(|b| b & 1 == 1) {
                    disabled.insert(n.to_uppercase());
                }
            }
        }
    }

    for rk in RUN_KEYS {
        let Some(k) = RegKey::open_path(rk) else { continue };
        for (n, t, d) in k.values() {
            let mut it = SysItem::new("startup", format!("{}{}{}", rk, SEP, if n.is_empty() { "(default)" } else { &n }));
            it.set("Command", reg_text(t, &d));
            if disabled.contains(&n.to_uppercase()) {
                it.set("Disabled in Task Manager", "yes");
            }
            col.push(it);
        }
    }

    for (key, names) in SPECIAL_VALUES {
        let Some(k) = RegKey::open_path(key) else { continue };
        for name in names.iter() {
            if let Some(v) = reg_raw(&k, name) {
                let mut it = SysItem::new("startup", format!("{}{}{}", key, SEP, name));
                it.set("Value", v);
                col.push(it);
            }
        }
    }

    for key in ALL_VALUES {
        let Some(k) = RegKey::open_path(key) else { continue };
        for (n, t, d) in k.values() {
            let mut it = SysItem::new("startup", format!("{}{}{}", key, SEP, if n.is_empty() { "(default)" } else { &n }));
            it.set("Value", reg_text(t, &d));
            col.push(it);
        }
    }

    for ifeo in IFEO_KEYS {
        let Some(k) = RegKey::open_path(ifeo) else { continue };
        for sub in k.subkeys() {
            let Some(sk) = k.open_sub(&sub) else { continue };
            for name in IFEO_VALUES {
                if let Some(v) = reg_raw(&sk, name) {
                    let mut it = SysItem::new("startup", format!(r"{}\{}{}{}", ifeo, sub, SEP, name));
                    it.set("Value", v);
                    col.push(it);
                }
            }
        }
    }

    if let Some(k) = RegKey::open_path(SILENT_PROCESS_EXIT) {
        for sub in k.subkeys() {
            let Some(sk) = k.open_sub(&sub) else { continue };
            if let Some(v) = reg_raw(&sk, "MonitorProcess") {
                let mut it = SysItem::new("startup", format!(r"{}\{}{}MonitorProcess", SILENT_PROCESS_EXIT, sub, SEP));
                it.set("Value", v);
                col.push(it);
            }
        }
    }

    for folder in [known_folder(&FOLDERID_Startup), known_folder(&FOLDERID_CommonStartup)].into_iter().flatten() {
        let Ok(rd) = std::fs::read_dir(&folder) else { continue };
        let mut names: Vec<String> = rd
            .flatten()
            .filter(|e| e.file_type().map(|t| !t.is_dir() && !t.is_symlink_dir()).unwrap_or(false))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let file = format!(r"{}\{}", folder.trim_end_matches('\\'), name);
            let mut it = SysItem::new("startup", file.as_str());
            if ends_with_ci(&name, ".lnk") {
                if let Some(t) = shortcut_target(&file) {
                    it.set("Target", t);
                }
            }
            if disabled.contains(&name.to_uppercase()) {
                it.set("Disabled in Task Manager", "yes");
            }
            col.push(it);
        }
    }

    // Locations read since 2.3.0 (shell extensions, Winsock, LSA, Office...)
    for it in super::autoruns::scan() {
        col.push(it);
    }
}

fn known_folder(id: &windows_sys::core::GUID) -> Option<String> {
    unsafe {
        let mut p: *mut u16 = null_mut();
        let hr = SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p);
        let s = if hr >= 0 && !p.is_null() { Some(from_wide_ptr(p)) } else { None };
        if !p.is_null() {
            CoTaskMemFree(p as *const c_void);
        }
        s.filter(|s| !s.is_empty())
    }
}

// ---------- Shell links (MS-SHLLINK), instead of WScript.Shell ----------

/// What a .lnk file points to, read from the Shell Link binary format.
#[derive(Default)]
struct ShellLink {
    /// EnvironmentVariableDataBlock target ("%ProgramFiles%\..."), unexpanded.
    env_target: Option<String>,
    /// LinkInfo: local base path + common path suffix, or network share + suffix.
    link_info: Option<String>,
    /// Path rebuilt from the item ID list (My Computer > drive > folders > file).
    id_list: Option<String>,
    relative_path: Option<String>,
    arguments: Option<String>,
}

/// "target arguments", like WScript.Shell's TargetPath and Arguments.
fn shortcut_target(file: &str) -> Option<String> {
    if std::fs::metadata(file).ok()?.len() > 4 << 20 {
        return None;
    }
    let data = std::fs::read(file).ok()?;
    let lnk = parse_shell_link(&data)?;
    let mut target = if let Some(e) = &lnk.env_target {
        expand_env(e)
    } else if let Some(p) = lnk.link_info.as_ref().or(lnk.id_list.as_ref()) {
        p.clone()
    } else if let Some(r) = &lnk.relative_path {
        normalize_path(&format!(r"{}\{}", path_parent(file), r))
    } else {
        String::new()
    };
    // The item ID list has the names as they are on disk, which is what the shell shows
    if let Some(id) = &lnk.id_list {
        if *id != target && id.to_uppercase() == target.to_uppercase() {
            target = id.clone();
        }
    }
    match lnk.arguments.as_deref() {
        Some(a) if !a.is_empty() => Some(format!("{} {}", target, a)),
        _ => Some(target),
    }
}

/// Removes "." and ".." components.
fn normalize_path(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('\\') {
        match c {
            "." => {}
            ".." => {
                if parts.len() > 1 {
                    parts.pop();
                }
            }
            _ => parts.push(c),
        }
    }
    parts.join("\\")
}

fn parse_shell_link(d: &[u8]) -> Option<ShellLink> {
    const LINK_CLSID: [u8; 16] = [0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
    if le_u32(d, 0)? != 0x4C || d.get(4..20)? != LINK_CLSID {
        return None;
    }
    let flags = le_u32(d, 0x14)?;
    let mut lnk = ShellLink::default();
    let mut off = 0x4Cusize;
    if flags & 0x01 != 0 {
        // HasLinkTargetIDList
        let n = le_u16(d, off)? as usize;
        lnk.id_list = d.get(off + 2..off + 2 + n).and_then(parse_id_list);
        off += 2 + n;
    }
    if flags & 0x02 != 0 {
        // HasLinkInfo (ignored when ForceNoLinkInfo is set)
        let n = le_u32(d, off)? as usize;
        if flags & 0x100 == 0 {
            lnk.link_info = d.get(off..off + n).and_then(parse_link_info);
        }
        off += n;
    }
    // StringData: name, relative path, working directory, arguments, icon location
    let unicode = flags & 0x80 != 0;
    let mut strings: [Option<String>; 5] = Default::default();
    for (i, bit) in [0x04u32, 0x08, 0x10, 0x20, 0x40].into_iter().enumerate() {
        if flags & bit == 0 {
            continue;
        }
        let count = le_u16(d, off)? as usize;
        off += 2;
        let len = if unicode { count * 2 } else { count };
        let b = d.get(off..off + len)?;
        strings[i] = Some(if unicode { utf16z(b) } else { ansiz(b) });
        off += len;
    }
    lnk.relative_path = strings[1].take();
    lnk.arguments = strings[3].take();
    // ExtraData blocks
    while let Some(size) = le_u32(d, off) {
        let size = size as usize;
        if size < 8 {
            break;
        }
        let Some(block) = d.get(off..off + size) else { break };
        if le_u32(block, 4) == Some(0xA000_0001) && size >= 0x314 {
            // EnvironmentVariableDataBlock: TargetAnsi[260], TargetUnicode[520]
            let u = utf16z(&block[268..788]);
            let a = ansiz(&block[8..268]);
            lnk.env_target = if !u.is_empty() {
                Some(u)
            } else if !a.is_empty() {
                Some(a)
            } else {
                None
            };
        }
        off += size;
    }
    Some(lnk)
}

fn join_suffix(base: String, suffix: &str) -> String {
    if suffix.is_empty() {
        base
    } else if base.ends_with('\\') {
        base + suffix
    } else {
        format!(r"{}\{}", base, suffix)
    }
}

fn parse_link_info(li: &[u8]) -> Option<String> {
    let header = le_u32(li, 4)? as usize;
    let flags = le_u32(li, 8)?;
    let local_off = le_u32(li, 16)? as usize;
    let net_off = le_u32(li, 20)? as usize;
    let suffix_off = le_u32(li, 24)? as usize;
    let (local_u, suffix_u) =
        if header >= 0x24 { (le_u32(li, 28)? as usize, le_u32(li, 32)? as usize) } else { (0, 0) };
    let suffix = if suffix_u != 0 {
        utf16z(li.get(suffix_u..)?)
    } else if suffix_off != 0 {
        ansiz(li.get(suffix_off..)?)
    } else {
        String::new()
    };
    if flags & 1 != 0 {
        // VolumeIDAndLocalBasePath
        let base = if local_u != 0 { utf16z(li.get(local_u..)?) } else { ansiz(li.get(local_off..)?) };
        return if base.is_empty() { None } else { Some(join_suffix(base, &suffix)) };
    }
    if flags & 2 != 0 && net_off != 0 {
        // CommonNetworkRelativeLink: size, flags, NetNameOffset, DeviceNameOffset, provider[, NetNameOffsetUnicode]
        let cnrl = li.get(net_off..)?;
        let name_off = le_u32(cnrl, 8)? as usize;
        let net = if name_off > 0x14 {
            utf16z(cnrl.get(le_u32(cnrl, 20)? as usize..)?)
        } else {
            ansiz(cnrl.get(name_off..)?)
        };
        return if net.is_empty() { None } else { Some(join_suffix(net, &suffix)) };
    }
    None
}

/// Rebuilds a file system path from a shell item ID list (My Computer > drive > folders > file).
/// Other kinds of targets (Control Panel items, Store apps, URLs...) give None.
fn parse_id_list(idl: &[u8]) -> Option<String> {
    const MY_COMPUTER: [u8; 16] =
        [0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D];
    let mut path = String::new();
    let mut off = 0usize;
    let mut first = true;
    loop {
        let size = le_u16(idl, off)? as usize;
        if size == 0 {
            break;
        }
        let item = idl.get(off..off + size)?;
        let kind = *item.get(2)?;
        match kind & 0x70 {
            0x10 if first => {
                // Root folder: only My Computer leads to drives
                if item.get(4..20)? != MY_COMPUTER {
                    return None;
                }
            }
            0x20 => {
                // Volume: "C:\"
                let s = ansiz(item.get(3..)?);
                if s.len() < 2 || s.as_bytes()[1] != b':' {
                    return None;
                }
                path = if s.ends_with('\\') { s } else { s + "\\" };
            }
            0x30 if !path.is_empty() => {
                let name = file_entry_name(item)?;
                if !path.ends_with('\\') {
                    path.push('\\');
                }
                path.push_str(&name);
            }
            _ => return None,
        }
        first = false;
        off += size;
    }
    if path.len() >= 3 {
        Some(path)
    } else {
        None
    }
}

/// Long name of a file entry shell item (from its 0xBEEF0004 extension block), or its primary name.
fn file_entry_name(item: &[u8]) -> Option<String> {
    let kind = *item.get(2)?;
    // Primary name at offset 14: UTF-16 when bit 0x04 of the type is set, otherwise ANSI (8.3 or long name)
    let primary = if kind & 0x04 != 0 { utf16z(item.get(14..)?) } else { ansiz(item.get(14..)?) };
    // The last two bytes of the item give the offset of the first extension block
    let candidates = item
        .len()
        .checked_sub(2)
        .and_then(|i| le_u16(item, i))
        .map(|o| o as usize)
        .into_iter()
        .chain((14..item.len().saturating_sub(8)).filter(|&i| le_u32(item, i + 4) == Some(0xBEEF_0004)));
    for start in candidates {
        let Some(block) = item.get(start..) else { continue };
        if le_u32(block, 4) != Some(0xBEEF_0004) {
            continue;
        }
        let version = le_u16(block, 2)?;
        let name_off = match version {
            0..=2 => break,
            3..=6 => 20,
            7 => 38,
            8 => 42,
            _ => 46,
        };
        let name = utf16z(block.get(name_off..)?);
        if !name.is_empty() {
            return Some(name);
        }
        break;
    }
    if primary.is_empty() {
        None
    } else {
        Some(primary)
    }
}

// ---------------------------------------------------------------------------------------------
// Scheduled tasks (Task Scheduler COM API)
// ---------------------------------------------------------------------------------------------

const TRIGGER_NAMES: [&str; 12] = [
    "Event",
    "Time",
    "Daily",
    "Weekly",
    "Monthly",
    "Monthly (day of week)",
    "Idle",
    "Registration",
    "Boot",
    "Logon",
    "",
    "Session state change",
];

/// A COM object shared by the threads of the multithreaded apartment. Only used for the Task
/// Scheduler objects, whose class is registered with ThreadingModel=Both (free-threaded in the MTA).
struct MtaObject<T>(T);

unsafe impl<T> Send for MtaObject<T> {}
unsafe impl<T> Sync for MtaObject<T> {}

fn tasks(col: &mut Collector) {
    let com = ComGuard::new();
    let mut found: Vec<(String, MtaObject<IRegisteredTask>)> = Vec::new();
    unsafe {
        let Ok(svc) = CoCreateInstance::<_, ITaskService>(&TaskScheduler, None, CLSCTX_INPROC_SERVER) else { return };
        let none = VARIANT::default();
        if svc.Connect(&none, &none, &none, &none).is_err() {
            return;
        }
        if let Ok(root) = svc.GetFolder(&BSTR::from("\\")) {
            walk_tasks(&root, 0, col.progress, &mut found);
        }
    }
    // Reading a definition takes about a millisecond (the service parses the task XML): spread
    // them over a few threads, unless the caller is a single-threaded apartment (objects bound to it).
    let progress = col.progress;
    // As an integer for the threads (the token stays open for the life of the process)
    let token = crate::win::unelevated_token().map(|t| t as usize);
    let read = |(path, t): &(String, MtaObject<IRegisteredTask>)| {
        let mut it = SysItem::new("tasks", path.as_str());
        if !progress.cancelled() {
            // Some task definitions cannot be read without administrator rights: keep what was read
            let _ = unsafe { task_details(&t.0, &mut it) };
            if token.is_some_and(|token| unsafe { task_hidden_from(&t.0, token as HANDLE) }) {
                it.set(VISIBLE_UNELEVATED, "no");
            }
        }
        it
    };
    let items: Vec<SysItem> =
        if com.is_mta() { parallel_map(&found, ComGuard::new, read) } else { found.iter().map(read).collect() };
    for it in items {
        col.push(it);
    }
}

unsafe fn walk_tasks(
    folder: &ITaskFolder,
    depth: u32,
    progress: &ScanProgress,
    out: &mut Vec<(String, MtaObject<IRegisteredTask>)>,
) {
    if depth > 32 || progress.cancelled() {
        return;
    }
    // Folders the user may not read are skipped one by one, the others are still read
    if let Ok(list) = folder.GetTasks(TASK_ENUM_HIDDEN.0) {
        for i in 1..=list.Count().unwrap_or(0) {
            let Ok(t) = list.get_Item(&VARIANT::from(i)) else { continue };
            let Ok(path) = t.Path() else { continue };
            out.push((path.display().to_string(), MtaObject(t)));
        }
    }
    if let Ok(subs) = folder.GetFolders(0) {
        for i in 1..=subs.Count().unwrap_or(0) {
            if let Ok(f) = subs.get_Item(&VARIANT::from(i)) {
                walk_tasks(&f, depth + 1, progress, out);
            }
        }
    }
}

/// Whether a token cannot see a task: the Task Scheduler lists to an account only the tasks whose
/// permissions let it read them.
unsafe fn task_hidden_from(t: &IRegisteredTask, token: HANDLE) -> bool {
    const FILE_READ_DATA: u32 = 0x1;
    // Owner, group and permissions (OWNER_, GROUP_ and DACL_SECURITY_INFORMATION)
    let Ok(sddl) = t.GetSecurityDescriptor(7) else { return false };
    let sddl = sddl.display().to_string();
    crate::win::token_has_access(token, &sddl, FILE_READ_DATA, &crate::win::FILE_GENERIC_MAPPING) == Some(false)
}

unsafe fn task_details(t: &IRegisteredTask, it: &mut SysItem) -> windows::core::Result<()> {
    it.set("Enabled", if t.Enabled()?.0 != 0 { "yes" } else { "no" });
    let def = t.Definition()?;

    let actions = def.Actions()?;
    let mut n = 0i32;
    actions.Count(&mut n)?;
    let mut list = Vec::new();
    for i in 1..=n {
        let a = actions.get_Item(i)?;
        let mut kind = TASK_ACTION_TYPE(0);
        a.Type(&mut kind)?;
        list.push(match kind.0 {
            0 => {
                let e: IExecAction = a.cast()?;
                let (mut path, mut args) = (BSTR::new(), BSTR::new());
                let _ = e.Path(&mut path);
                let _ = e.Arguments(&mut args);
                format!("{} {}", path.display(), args.display()).trim().to_string()
            }
            5 => {
                let c: IComHandlerAction = a.cast()?;
                let mut id = BSTR::new();
                let _ = c.ClassId(&mut id);
                format!("COM handler {}", id.display())
            }
            k => format!("action type {}", k),
        });
    }
    it.set("Actions", list.join(" ; "));

    let triggers = def.Triggers()?;
    let mut n = 0i32;
    triggers.Count(&mut n)?;
    let mut list = Vec::new();
    for i in 1..=n {
        let tr = triggers.get_Item(i)?;
        let mut kind = TASK_TRIGGER_TYPE2(0);
        tr.Type(&mut kind)?;
        list.push(match TRIGGER_NAMES.get(kind.0 as usize) {
            Some(name) if kind.0 >= 0 => name.to_string(),
            _ => format!("type {}", kind.0),
        });
    }
    it.set("Triggers", list.join(", "));

    let principal = def.Principal()?;
    let mut user = BSTR::new();
    let _ = principal.UserId(&mut user);
    if user.is_empty() {
        // Tasks that run for a group ("Users") have no user: the group is shown instead
        let _ = principal.GroupId(&mut user);
    }
    it.set("Account", user.display().to_string());

    let reg = def.RegistrationInfo()?;
    let mut author = BSTR::new();
    let _ = reg.Author(&mut author);
    it.set("Author", author.display().to_string());
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Installed programs and Store apps
// ---------------------------------------------------------------------------------------------

fn programs(col: &mut Collector) {
    for root in [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
    ] {
        let Some(k) = RegKey::open_path(root) else { continue };
        let scope = format!("{}{}", &root[..4], if root.contains("WOW6432") { " 32-bit" } else { "" });
        for sub in k.subkeys() {
            let Some(sk) = k.open_sub(&sub) else { continue };
            let name = reg_raw(&sk, "DisplayName").unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let mut it = SysItem::new("programs", format!(r"{}  [{}\{}]", name, scope, sub));
            for (prop, value) in [
                ("Version", "DisplayVersion"),
                ("Publisher", "Publisher"),
                ("Install folder", "InstallLocation"),
                ("Uninstall command", "UninstallString"),
                ("Install date", "InstallDate"),
            ] {
                if let Some(v) = reg_raw(&sk, value) {
                    it.set(prop, v);
                }
            }
            col.push(it);
        }
    }
}

fn appx(col: &mut Collector) {
    let Some(k) = RegKey::open_path(
        r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages",
    ) else {
        return;
    };
    for full in k.subkeys() {
        // Package full name: Name_Version_Architecture_ResourceId_PublisherId
        let parts: Vec<&str> = full.split('_').collect();
        if parts.len() < 5 {
            col.add("appx", full.as_str());
            continue;
        }
        let resource = if parts[3].is_empty() { String::new() } else { format!(", {}", parts[3]) };
        let mut it = SysItem::new("appx", format!("{} ({}{})", parts[0], parts[2], resource));
        it.set("Version", parts[1]);
        it.set("Publisher ID", parts[parts.len() - 1]);
        col.push(it);
    }
}

// ---------------------------------------------------------------------------------------------
// Processes and loaded DLLs
// ---------------------------------------------------------------------------------------------

struct ProcEntry {
    pid: u32,
    parent: u32,
    /// Image file name ("svchost.exe")
    exe: String,
}

/// The processes running now: (process ID, parent process ID, file name of the program).
pub(crate) fn process_list() -> Vec<(u32, u32, String)> {
    process_snapshot().into_iter().map(|p| (p.pid, p.parent, p.exe)).collect()
}

/// (Win32 path of the program, command line) of a process, when it can be read.
pub(crate) fn process_path_and_command_line(pid: u32) -> (Option<String>, Option<String>) {
    process_details(pid, &DeviceMap::new())
}

fn process_snapshot() -> Vec<ProcEntry> {
    let mut out = Vec::new();
    unsafe {
        let snap = Handle(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
        if !snap.is_valid() {
            return out;
        }
        let mut pe: PROCESSENTRY32W = zeroed();
        pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap.0, &mut pe) != 0 {
            loop {
                out.push(ProcEntry { pid: pe.th32ProcessID, parent: pe.th32ParentProcessID, exe: from_wide(&pe.szExeFile) });
                if Process32NextW(snap.0, &mut pe) == 0 {
                    break;
                }
            }
        }
    }
    out
}

/// Process name as .NET's Process.ProcessName gave it: the file name without ".exe", "Idle" for PID 0.
fn short_name(pid: u32, exe: &str) -> String {
    if pid == 0 {
        return "Idle".into();
    }
    if ends_with_ci(exe, ".exe") {
        exe[..exe.len() - 4].to_string()
    } else {
        exe.to_string()
    }
}

#[repr(C)]
struct SystemProcessIdInformation {
    process_id: HANDLE,
    image_name: UNICODE_STRING,
}

/// Native path of a process's image without opening the process (works for protected processes
/// and for the processes of other users).
fn image_name_from_pid(pid: u32) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    for _ in 0..3 {
        let mut info = SystemProcessIdInformation {
            process_id: pid as HANDLE,
            image_name: UNICODE_STRING { Length: 0, MaximumLength: (buf.len() * 2).min(0xFFFE) as u16, Buffer: buf.as_mut_ptr() },
        };
        let st = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_ID_INFORMATION,
                &mut info as *mut SystemProcessIdInformation as *mut c_void,
                size_of::<SystemProcessIdInformation>() as u32,
                null_mut(),
            )
        };
        if st == STATUS_INFO_LENGTH_MISMATCH {
            let need = info.image_name.MaximumLength as usize / 2 + 1;
            if need <= buf.len() {
                return None;
            }
            buf = vec![0u16; need];
            continue;
        }
        if st < 0 {
            return None;
        }
        let n = (info.image_name.Length as usize / 2).min(buf.len());
        return if n == 0 { None } else { Some(String::from_utf16_lossy(&buf[..n])) };
    }
    None
}

unsafe fn query_image_name(h: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) == 0 {
        if GetLastError() != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        buf = vec![0u16; 32768];
        len = buf.len() as u32;
        if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) == 0 {
            return None;
        }
    }
    Some(strip_verbatim(String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())])))
}

/// Command line of a process opened with PROCESS_QUERY_LIMITED_INFORMATION.
unsafe fn query_command_line(h: HANDLE) -> Option<String> {
    let mut buf = vec![0u64; 1024];
    for _ in 0..3 {
        let mut ret = 0u32;
        let st = NtQueryInformationProcess(
            h,
            ProcessCommandLineInformation,
            buf.as_mut_ptr() as *mut c_void,
            (buf.len() * 8) as u32,
            &mut ret,
        );
        if st == STATUS_INFO_LENGTH_MISMATCH || st == STATUS_BUFFER_TOO_SMALL || st == STATUS_BUFFER_OVERFLOW {
            let need = ret as usize;
            if need <= buf.len() * 8 || need > 4 << 20 {
                return None;
            }
            buf = vec![0u64; need / 8 + 1];
            continue;
        }
        if st < 0 {
            return None;
        }
        // UNICODE_STRING followed by the text, in the same buffer
        let us = &*(buf.as_ptr() as *const UNICODE_STRING);
        let len = us.Length as usize / 2;
        let (start, end) = (buf.as_ptr() as usize, buf.as_ptr() as usize + buf.len() * 8);
        let p = us.Buffer as usize;
        if len == 0 || p < start || p + len * 2 > end {
            return None;
        }
        return Some(String::from_utf16_lossy(std::slice::from_raw_parts(us.Buffer, len)));
    }
    None
}

/// (Win32 image path, command line) of a process.
fn process_details(pid: u32, dev: &DeviceMap) -> (Option<String>, Option<String>) {
    if pid == 0 {
        return (None, None);
    }
    let (mut path, mut cmd) = (None, None);
    unsafe {
        let h = Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
        if h.is_valid() {
            path = query_image_name(h.0);
            cmd = query_command_line(h.0);
        }
    }
    if path.is_none() {
        path = image_name_from_pid(pid).map(|p| dev.to_win32(&p));
    }
    (path, cmd)
}

fn processes(col: &mut Collector) {
    let dev = DeviceMap::new();
    // Grouped by executable path (or name when there is no path), case-insensitively
    let mut groups: HashMap<String, (String, usize, Option<String>)> = HashMap::new();
    for p in process_snapshot() {
        let name = if p.pid == 0 { "System Idle Process".to_string() } else { p.exe };
        let (path, cmd) = process_details(p.pid, &dev);
        let key = match path {
            Some(x) if x.contains('\\') => x,
            _ => name,
        };
        let g = groups.entry(key.to_uppercase()).or_insert_with(|| (key.clone(), 0, None));
        if key < g.0 {
            g.0 = key; // same spelling whatever the enumeration order
        }
        g.1 += 1;
        if g.2.is_none() {
            g.2 = cmd.filter(|c| !c.trim().is_empty());
        }
    }
    for (_, (key, count, cmd)) in groups {
        let mut it = SysItem::new("processes", key);
        it.set("Instances", count.to_string());
        if let Some(c) = cmd {
            it.set("Command line", c);
        }
        col.push(it);
    }
}

/// Paths of the modules loaded in a process (needs PROCESS_QUERY_INFORMATION | PROCESS_VM_READ).
fn module_paths(pid: u32) -> Vec<String> {
    let mut out = Vec::new();
    unsafe {
        let mut snap = Handle(std::ptr::null_mut());
        for _ in 0..3 {
            snap = Handle(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
            // ERROR_BAD_LENGTH: the module list changed during the snapshot
            if snap.is_valid() || GetLastError() != ERROR_BAD_LENGTH {
                break;
            }
        }
        if !snap.is_valid() {
            return out;
        }
        let mut me: MODULEENTRY32W = zeroed();
        me.dwSize = size_of::<MODULEENTRY32W>() as u32;
        if Module32FirstW(snap.0, &mut me) != 0 {
            loop {
                out.push(strip_verbatim(from_wide(&me.szExePath)));
                if Module32NextW(snap.0, &mut me) == 0 {
                    break;
                }
            }
        }
    }
    out
}

/// The permissions of a process in SDDL: owner, group, DACL and integrity label, read with
/// READ_CONTROL. None when they cannot be read.
fn process_permissions(pid: u32) -> Option<String> {
    const READ_CONTROL: u32 = 0x2_0000;
    let info =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
    unsafe {
        let h = Handle(OpenProcess(READ_CONTROL, 0, pid));
        if !h.is_valid() {
            return None;
        }
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let err = GetSecurityInfo(h.0, SE_KERNEL_OBJECT, info, null_mut(), null_mut(), null_mut(), null_mut(), &mut sd);
        if err != 0 || sd.is_null() {
            return None;
        }
        let mut s: *mut u16 = null_mut();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, info, &mut s, null_mut());
        LocalFree(sd);
        if ok == 0 || s.is_null() {
            return None;
        }
        let text = from_wide_ptr(s);
        LocalFree(s.cast());
        Some(text)
    }
}

/// Whether the same user without administrator rights (`token`: see win::unelevated_token) could
/// list the DLLs of a process as module_paths does, its permissions and integrity label checked
/// as Windows checks them: not those of a program run as administrator, of a service or of
/// another account. False when the permissions cannot be read.
fn modules_readable_by(pid: u32, token: HANDLE) -> bool {
    let access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
    process_permissions(pid).is_some_and(|sddl| {
        crate::win::token_has_access(token, &sddl, access, &crate::win::PROCESS_GENERIC_MAPPING) == Some(true)
    })
}

fn modules(col: &mut Collector) {
    let me = unsafe { GetCurrentProcessId() };
    let procs: Vec<ProcEntry> = process_snapshot().into_iter().filter(|p| p.pid > 4 && p.pid != me).collect();
    let deadline = Instant::now() + MODULES_TIME_CAP;
    let progress = col.progress;
    // As administrator through User Account Control: whether the same user without administrator
    // rights could list the DLLs of each process. A comparison with a snapshot taken without them
    // then leaves out the DLLs that it could not see (VISIBLE_UNELEVATED).
    // As an integer for the threads (the token stays open for the life of the process)
    let unelevated = crate::win::unelevated_token().map(|t| t as usize);
    let lists = parallel_map(&procs, || (), |p| {
        if Instant::now() > deadline || progress.cancelled() {
            (Vec::new(), false)
        } else {
            let paths = module_paths(p.pid);
            let seen = !paths.is_empty() && unelevated.is_some_and(|t| modules_readable_by(p.pid, t as HANDLE));
            (paths, seen)
        }
    });
    // DLL path (upper case) -> (spelling, process names sorted case-insensitively, loaded by a
    // process that the user could read without administrator rights)
    let mut map: HashMap<String, (String, BTreeMap<String, String>, bool)> = HashMap::new();
    for (p, (paths, seen)) in procs.iter().zip(lists) {
        let pname = short_name(p.pid, &p.exe);
        for path in paths {
            // Every module but executables: .dll, and also .drv, .ocx, .cpl, .ax, .node, .pyd...
            if path.is_empty() || ends_with_ci(&path, ".exe") {
                continue;
            }
            let e = map.entry(path.to_uppercase()).or_insert_with(|| (path.clone(), BTreeMap::new(), false));
            if path < e.0 {
                e.0 = path;
            }
            e.1.entry(pname.to_uppercase()).or_insert_with(|| pname.clone());
            e.2 |= seen;
        }
    }
    for (_, (path, names, seen)) in map {
        let names: Vec<&str> = names.values().map(|s| s.as_str()).collect();
        let mut s = names.iter().take(6).copied().collect::<Vec<_>>().join(", ");
        if names.len() > 6 {
            s.push_str(&format!(" (+{})", names.len() - 6));
        }
        let mut it = SysItem::new("modules", path);
        it.set("Processes", s);
        if unelevated.is_some() && !seen {
            it.set(VISIBLE_UNELEVATED, "no");
        }
        col.push(it);
    }
}

// ---------------------------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------------------------

/// (address, port, owning process ID) of the TCP listeners or the UDP endpoints.
pub(crate) fn socket_table(tcp: bool, af: u32) -> Vec<(String, u16, u32)> {
    let mut out = Vec::new();
    let get = |buf: *mut c_void, size: &mut u32| unsafe {
        if tcp {
            GetExtendedTcpTable(buf, size, 1, af, TCP_TABLE_OWNER_PID_LISTENER, 0)
        } else {
            GetExtendedUdpTable(buf, size, 1, af, UDP_TABLE_OWNER_PID, 0)
        }
    };
    let mut size = 0u32;
    get(null_mut(), &mut size);
    let mut buf: Vec<u32> = Vec::new();
    let mut ok = false;
    for _ in 0..4 {
        buf = vec![0u32; (size as usize + 4096) / 4];
        let mut len = (buf.len() * 4) as u32;
        let rc = get(buf.as_mut_ptr() as *mut c_void, &mut len);
        if rc == 0 {
            ok = true;
            break;
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            break;
        }
        size = len;
    }
    if !ok {
        return out;
    }
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 4) };
    let n = le_u32(bytes, 0).unwrap_or(0) as usize;
    // MIB_TCPROW_OWNER_PID 24, MIB_TCP6ROW_OWNER_PID 56, MIB_UDPROW_OWNER_PID 12, MIB_UDP6ROW_OWNER_PID 28
    let v4 = af == 2;
    let row = match (tcp, v4) {
        (true, true) => 24,
        (true, false) => 56,
        (false, true) => 12,
        (false, false) => 28,
    };
    for i in 0..n {
        let Some(r) = bytes.get(4 + i * row..4 + (i + 1) * row) else { break };
        let (addr, port_off, pid_off) = if v4 {
            let o = if tcp { 4 } else { 0 };
            (Ipv4Addr::new(r[o], r[o + 1], r[o + 2], r[o + 3]).to_string(), if tcp { 8 } else { 4 }, if tcp { 20 } else { 8 })
        } else {
            let mut a = [0u8; 16];
            a.copy_from_slice(&r[..16]);
            (format!("[{}]", Ipv6Addr::from(a)), 20, if tcp { 52 } else { 24 })
        };
        let port = ((r[port_off] as u16) << 8) | r[port_off + 1] as u16; // network byte order
        out.push((addr, port, le_u32(r, pid_off).unwrap_or(0)));
    }
    out
}

fn ports(col: &mut Collector) {
    let names: HashMap<u32, String> = process_snapshot().into_iter().map(|p| (p.pid, short_name(p.pid, &p.exe))).collect();
    // Key -> (ephemeral UDP port, owning processes). A port shared by several processes lists them all.
    let mut found: BTreeMap<String, (bool, BTreeSet<String>)> = BTreeMap::new();
    for af in [2u32, 23] {
        // AF_INET, AF_INET6
        for tcp in [true, false] {
            for (addr, port, pid) in socket_table(tcp, af) {
                let key = if tcp { format!("TCP {}:{} (listening)", addr, port) } else { format!("UDP {}:{}", addr, port) };
                let name = names.get(&pid).cloned().unwrap_or_else(|| format!("PID {}", pid));
                let e = found.entry(key).or_insert_with(|| (!tcp && port >= 49152, BTreeSet::new()));
                e.1.insert(name);
            }
        }
    }
    for (key, (noise, procs)) in found {
        let mut it = SysItem::new("ports", key);
        it.set("Process", procs.into_iter().collect::<Vec<_>>().join(", "));
        it.noise = noise;
        col.push(it);
    }
}

fn firewall(col: &mut Collector) {
    let Some(k) =
        RegKey::open_path(r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules")
    else {
        return;
    };
    for (id, t, d) in k.values() {
        if t != REG_SZ && t != REG_EXPAND_SZ {
            continue;
        }
        let mut raw = utf16_bytes(&d);
        if t == REG_EXPAND_SZ {
            raw = expand_env(&raw);
        }
        // Rule format: v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=80|App=...|Name=...|
        let mut f: HashMap<String, String> = HashMap::new();
        for part in raw.split('|') {
            let Some(eq) = part.find('=') else { continue };
            if eq == 0 {
                continue;
            }
            let (name, value) = (&part[..eq], &part[eq + 1..]);
            f.entry(name.to_uppercase())
                .and_modify(|prev| {
                    prev.push_str(", ");
                    prev.push_str(value);
                })
                .or_insert_with(|| value.to_string());
        }
        let mut it = SysItem::new("firewall", id);
        if let Some(v) = f.get("NAME") {
            it.set("Name", v.as_str());
        }
        if let Some(v) = f.get("ACTION") {
            it.set("Action", v.as_str());
        }
        if let Some(v) = f.get("DIR") {
            it.set("Direction", match v.as_str() {
                "In" => "Inbound",
                "Out" => "Outbound",
                other => other,
            });
        }
        if let Some(v) = f.get("ACTIVE") {
            it.set("Active", if v == "TRUE" { "yes" } else { "no" });
        }
        if let Some(v) = f.get("PROTOCOL") {
            it.set("Protocol", match v.as_str() {
                "6" => "TCP",
                "17" => "UDP",
                other => other,
            });
        }
        for (field, prop) in [("LPORT", "Local port"), ("APP", "Program"), ("SVC", "Service"), ("PROFILE", "Profiles")] {
            if let Some(v) = f.get(field) {
                it.set(prop, v.as_str());
            }
        }
        col.push(it);
    }
}

// ---------------------------------------------------------------------------------------------
// Environment variables and hosts file
// ---------------------------------------------------------------------------------------------

fn environment(col: &mut Collector) {
    for (scope, path) in [
        ("System", r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
        ("User", r"HKCU\Environment"),
    ] {
        let Some(k) = RegKey::open_path(path) else { continue };
        for (n, t, d) in k.values() {
            let v = reg_text(t, &d);
            // List variables get one item per entry so an added folder shows up on its own.
            if n.eq_ignore_ascii_case("Path") || n.eq_ignore_ascii_case("PSModulePath") {
                for e in v.split(';').map(str::trim).filter(|e| !e.is_empty()) {
                    col.add("env", format!("{}{}{}{}{}", scope, SEP, n, SEP, e));
                }
            } else {
                let mut it = SysItem::new("env", format!("{}{}{}", scope, SEP, n));
                it.set("Value", v);
                col.push(it);
            }
        }
    }
}

fn hosts(col: &mut Collector) {
    // The folder can be moved with Tcpip\Parameters\DataBasePath: read the file Windows really uses
    let dir = RegKey::open_path(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters")
        .and_then(|k| k.string("DataBasePath"))
        .map(|p| expand_env(p.trim()))
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| format!(r"{}\System32\drivers\etc", windows_dir()));
    let Ok(data) = std::fs::read(format!(r"{}\hosts", dir.trim_end_matches('\\'))) else { return };
    for line in decode_text(&data).split(['\n', '\r']) {
        let mut l = line.trim();
        if let Some(i) = l.find('#') {
            l = l[..i].trim();
        }
        if !l.is_empty() {
            col.add("hosts", l.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Certificates (Crypt32)
// ---------------------------------------------------------------------------------------------

/// SHA-1 thumbprint in upper-case hex, as X509Certificate2.Thumbprint.
unsafe fn cert_thumbprint(ctx: *const CERT_CONTEXT) -> String {
    let mut hash = [0u8; 64];
    let mut len = hash.len() as u32;
    if CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, hash.as_mut_ptr() as *mut c_void, &mut len) == 0 {
        return String::new();
    }
    hash[..(len as usize).min(hash.len())].iter().map(|b| format!("{:02X}", b)).collect()
}

unsafe fn cert_name(ctx: *const CERT_CONTEXT, kind: u32, flags: u32, para: *const c_void) -> String {
    let n = CertGetNameStringW(ctx, kind, flags, para, null_mut(), 0);
    if n <= 1 {
        return String::new();
    }
    let mut buf = vec![0u16; n as usize];
    let n = CertGetNameStringW(ctx, kind, flags, para, buf.as_mut_ptr(), buf.len() as u32);
    from_wide(&buf[..(n as usize).min(buf.len())])
}

fn certificates(col: &mut Collector) {
    let specs = [
        ("Root", CERT_SYSTEM_STORE_LOCAL_MACHINE, r"Machine\Trusted Root CAs", r"Cert:\LocalMachine\Root"),
        ("TrustedPublisher", CERT_SYSTEM_STORE_LOCAL_MACHINE, r"Machine\Trusted Publishers", r"Cert:\LocalMachine\TrustedPublisher"),
        ("Root", CERT_SYSTEM_STORE_CURRENT_USER, r"User\Trusted Root CAs", r"Cert:\CurrentUser\Root"),
        ("TrustedPublisher", CERT_SYSTEM_STORE_CURRENT_USER, r"User\Trusted Publishers", r"Cert:\CurrentUser\TrustedPublisher"),
    ];
    // X509Certificate.Subject / Issuer format: "CN=..., O=..., C=..."
    let rdn: u32 = CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG;
    let rdn_para = &rdn as *const u32 as *const c_void;
    let mut machine: HashSet<String> = HashSet::new();
    for (store, location, label, ps_path) in specs {
        let w = wide(store);
        unsafe {
            let h = CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                location | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG,
                w.as_ptr() as *const c_void,
            );
            if h.is_null() {
                continue;
            }
            let mut ctx: *const CERT_CONTEXT = null();
            loop {
                ctx = CertEnumCertificatesInStore(h, ctx);
                if ctx.is_null() {
                    break;
                }
                let thumb = cert_thumbprint(ctx);
                // The user view of a store also lists the machine certificates: keep only the user-specific ones.
                let id = format!("{}|{}", store, thumb);
                if location == CERT_SYSTEM_STORE_LOCAL_MACHINE {
                    machine.insert(id);
                } else if machine.contains(&id) {
                    continue;
                }
                let name = cert_name(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, null());
                let mut it = SysItem::new("certs", format!("{}{}{} [{}]", label, SEP, name, thumb));
                it.set("Subject", cert_name(ctx, CERT_NAME_RDN_TYPE, 0, rdn_para));
                it.set("Issuer", cert_name(ctx, CERT_NAME_RDN_TYPE, CERT_NAME_ISSUER_FLAG, rdn_para));
                let info = (*ctx).pCertInfo;
                if !info.is_null() {
                    if let Some(t) = local_time(ft_to_u64(&(*info).NotAfter)) {
                        it.set("Expires", format!("{:04}-{:02}-{:02}", t.wYear, t.wMonth, t.wDay));
                    }
                }
                it.set("Certificate path", format!(r"{}\{}", ps_path, thumb));
                col.push(it);
            }
            CertCloseStore(h, 0);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// WMI event subscriptions and Microsoft Defender exclusions
// ---------------------------------------------------------------------------------------------

pub(crate) unsafe fn wmi_connect(namespace: &str) -> windows::core::Result<IWbemServices> {
    let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)?;
    let empty = BSTR::new();
    let svc = locator.ConnectServer(&BSTR::from(namespace), &empty, &empty, &empty, 0, &empty, None::<&IWbemContext>)?;
    let _ = CoSetProxyBlanket(
        &svc,
        RPC_C_AUTHN_WINNT,
        RPC_C_AUTHZ_NONE,
        PCWSTR::null(),
        RPC_C_AUTHN_LEVEL_CALL,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        None,
        EOAC_NONE,
    );
    Ok(svc)
}

pub(crate) unsafe fn wmi_query(svc: &IWbemServices, query: &str) -> Vec<IWbemClassObject> {
    let mut out = Vec::new();
    let Ok(en) = svc.ExecQuery(
        &BSTR::from("WQL"),
        &BSTR::from(query),
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
        None::<&IWbemContext>,
    ) else {
        return out;
    };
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
    while out.len() < 100_000 {
        let mut objs: [Option<IWbemClassObject>; 1] = [None];
        let mut n = 0u32;
        if en.Next(WMI_TIMEOUT_MS, &mut objs, &mut n).is_err() || n == 0 {
            break;
        }
        match objs[0].take() {
            Some(o) => out.push(o),
            None => break,
        }
    }
    out
}

unsafe fn wmi_get(o: &IWbemClassObject, name: &str) -> Option<VARIANT> {
    let w = wide(name);
    let mut v = VARIANT::default();
    o.Get(PCWSTR(w.as_ptr()), 0, &mut v, None, None).ok()?;
    Some(v)
}

fn variant_type(v: &VARIANT) -> u16 {
    v.vt().0
}

/// A WMI property as text, or None when it does not exist or is null.
pub(crate) unsafe fn wmi_str(o: &IWbemClassObject, name: &str) -> Option<String> {
    let v = wmi_get(o, name)?;
    if variant_type(&v) <= VT_NULL {
        return None;
    }
    if variant_type(&v) & VT_ARRAY != 0 {
        return Some(variant_strings(&v).join(" | "));
    }
    BSTR::try_from(&v).ok().map(|b| b.display().to_string())
}

/// The strings of an array VARIANT.
unsafe fn variant_strings(v: &VARIANT) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..VariantGetElementCount(v) {
        if let Ok(p) = VariantGetStringElem(v, i) {
            out.push(p.to_string().unwrap_or_default());
            CoTaskMemFree(p.0 as *const c_void);
        }
    }
    out
}

/// Runs `f` with COM initialized on this thread (see ComGuard), for the other scanners.
pub(super) fn with_com<R>(f: impl FnOnce() -> R) -> R {
    let _com = ComGuard::new();
    f()
}

/// For the other scanners: WMI queries run on one connection to `namespace`, each giving its
/// objects as their listed properties in text (see wmi_str; null ones are left out). None when
/// the namespace cannot be opened.
pub(super) fn wmi_rows(namespace: &str, queries: &[&str], props: &[&str]) -> Option<Vec<Vec<HashMap<String, String>>>> {
    with_com(|| unsafe {
        let svc = wmi_connect(namespace).ok()?;
        let row = |o: &IWbemClassObject| props.iter().filter_map(|p| Some((p.to_string(), wmi_text(o, p)?))).collect();
        Some(queries.iter().map(|q| wmi_query(&svc, q).iter().map(row).collect()).collect())
    })
}

/// Like wmi_str, arrays of numbers included ("1 | 2").
pub(super) unsafe fn wmi_text(o: &IWbemClassObject, name: &str) -> Option<String> {
    let v = wmi_get(o, name)?;
    // Not an array of strings (VT_BSTR)
    if variant_type(&v) & VT_ARRAY != 0 && variant_type(&v) & 0xFFF != 8 {
        let n = VariantGetElementCount(&v);
        let numbers: Vec<String> = (0..n)
            .filter_map(|i| windows::Win32::System::Variant::VariantGetInt32Elem(&v, i).ok())
            .map(|x| x.to_string())
            .collect();
        if numbers.len() == n as usize {
            return Some(numbers.join(" | "));
        }
    }
    wmi_str(o, name)
}

/// See service_running, for the other scanners.
pub(super) fn service_is_running(name: &str) -> Option<bool> {
    service_running(name)
}

fn wmi_subscriptions(col: &mut Collector) {
    let _com = ComGuard::new();
    unsafe {
        let Ok(svc) = wmi_connect(r"ROOT\subscription") else { return };
        for class in ["__EventFilter", "__EventConsumer", "__FilterToConsumerBinding"] {
            for o in wmi_query(&svc, &format!("SELECT * FROM {}", class)) {
                let cls = wmi_str(&o, "__CLASS").unwrap_or_default();
                let key = if class == "__FilterToConsumerBinding" {
                    format!(
                        "{}: {} -> {}",
                        cls,
                        wmi_str(&o, "Filter").unwrap_or_default(),
                        wmi_str(&o, "Consumer").unwrap_or_default()
                    )
                } else {
                    format!("{}: {}", cls, wmi_str(&o, "Name").unwrap_or_default())
                };
                let mut it = SysItem::new("wmi", key);
                for prop in ["Query", "CommandLineTemplate", "ExecutablePath", "ScriptFileName", "ScriptText"] {
                    if let Some(v) = wmi_str(&o, prop) {
                        it.set(prop, truncate_chars(&v, 400));
                    }
                }
                col.push(it);
            }
        }
    }
}

fn defender_exclusions(col: &mut Collector) {
    let mut any = false;
    for kind in ["Paths", "Extensions", "Processes", "IpAddresses"] {
        // The policy key holds the Group Policy / Intune exclusions, readable without administrator rights
        for base in [
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions",
        ] {
            let Some(k) = RegKey::open_path(&format!(r"{}\{}", base, kind)) else { continue };
            for (n, _, _) in k.values() {
                col.add("defender", format!("{}{}{}", kind, SEP, n));
                any = true;
            }
        }
    }
    if any || col.cancelled() || DEFENDER_WMI_DENIED.load(AtomicOrdering::Relaxed) {
        return;
    }
    // With Defender's service stopped (disabled, or another antivirus) the provider cannot answer
    // and takes ~100 ms to fail
    if service_running("WinDefend") == Some(false) {
        return;
    }
    // Fallback: Defender's WMI provider (recent versions answer "N/A: Must be an administrator…"
    // to a process without administrator rights)
    let mut denied = false;
    let _com = ComGuard::new();
    unsafe {
        let Ok(svc) = wmi_connect(r"ROOT\Microsoft\Windows\Defender") else { return };
        for o in wmi_query(&svc, "SELECT ExclusionPath, ExclusionExtension, ExclusionProcess FROM MSFT_MpPreference") {
            for (prop, kind) in [("ExclusionPath", "Paths"), ("ExclusionExtension", "Extensions"), ("ExclusionProcess", "Processes")] {
                let Some(v) = wmi_get(&o, prop) else { continue };
                if variant_type(&v) & VT_ARRAY == 0 {
                    continue;
                }
                for s in variant_strings(&v) {
                    if strip_prefix_ci(&s, "N/A").is_some() {
                        denied = true;
                    } else {
                        col.add("defender", format!("{}{}{}", kind, SEP, s));
                    }
                }
            }
        }
    }
    if denied {
        // The rights of a process do not change: do not pay for the query again
        DEFENDER_WMI_DENIED.store(true, AtomicOrdering::Relaxed);
    }
}

/// Set once Defender's WMI provider has refused to give the exclusions to this process.
static DEFENDER_WMI_DENIED: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_user_services() {
        assert_eq!(per_user_suffix("CDPUserSvc_1a2b3c"), Some(10));
        assert_eq!(per_user_suffix("CDPUserSvc_1A2B"), Some(10));
        assert_eq!(per_user_suffix("CDPUserSvc_1a2"), None);
        assert_eq!(per_user_suffix("Foo_bar1"), None);
        assert_eq!(per_user_suffix("Spooler"), None);
    }

    #[test]
    fn registry_text() {
        assert_eq!(reg_text(4, &[0xFF, 0xFF, 0xFF, 0xFF]), "-1");
        assert_eq!(reg_text(3, &[0xAB, 0x01]), "AB-01");
        assert_eq!(reg_text(3, &[0u8; 65]).chars().last(), Some('…'));
        let multi: Vec<u8> = "a\0b\0\0".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        assert_eq!(reg_text(7, &multi), "a | b");
    }

    #[test]
    fn native_paths() {
        let dev = DeviceMap { devices: vec![(r"\Device\HarddiskVolume3".into(), "C:".into())] };
        let win = windows_dir();
        assert_eq!(dev.to_win32(r"\SystemRoot\system32\ntoskrnl.exe"), format!(r"{}\system32\ntoskrnl.exe", win));
        assert_eq!(dev.to_win32(r"\??\C:\x\y.sys"), r"C:\x\y.sys");
        assert_eq!(dev.to_win32(r"\Device\HarddiskVolume3\a\b.exe"), r"C:\a\b.exe");
        assert_eq!(dev.to_win32(r"\Device\HarddiskVolume33\a"), r"\Device\HarddiskVolume33\a");
        assert_eq!(dev.to_win32(r"System32\drivers\x.sys"), format!(r"{}\drivers\x.sys", system_dir()));
        assert_eq!(dev.to_win32(r"\Device\Mup\srv\share\a.exe"), r"\\srv\share\a.exe");
    }

    #[test]
    fn paths_and_names() {
        assert_eq!(normalize_path(r"C:\a\b\..\c\.\d.exe"), r"C:\a\c\d.exe");
        assert_eq!(short_name(0, "[System Process]"), "Idle");
        assert_eq!(short_name(10, "svchost.EXE"), "svchost");
        assert_eq!(short_name(10, "Registry"), "Registry");
        assert_eq!(truncate_chars("abcdef", 3), "abc…");
        assert_eq!(truncate_chars("abc", 3), "abc");
        assert_eq!(strip_verbatim(r"\\?\C:\a\b.node".into()), r"C:\a\b.node");
        assert_eq!(strip_verbatim(r"\\?\UNC\srv\share\x.dll".into()), r"\\srv\share\x.dll");
        assert_eq!(strip_verbatim(r"C:\a.dll".into()), r"C:\a.dll");
    }

    #[test]
    fn service_texts() {
        assert_eq!(duration_text(0), "0 s");
        assert_eq!(duration_text(45), "45 s");
        assert_eq!(duration_text(60), "1 min");
        assert_eq!(duration_text(7200), "2 h");
        assert_eq!(duration_text(86_400), "1 day");
        assert_eq!(duration_text(3 * 86_400), "3 days");
        assert_eq!(service_type_text(0x20), "shared process");
        assert_eq!(service_type_text(0x60), "shared process, per-user service");
        assert_eq!(service_type_text(0x1), "kernel driver");
        assert_eq!(service_type_text(0), "type 0");
        assert_eq!(dependencies_text(&["RpcSs".into(), "+NDIS".into(), "afd".into()]), "afd, group NDIS, RpcSs");
        assert_eq!(dependencies_text(&[]), "none");
        let w: Vec<u16> = "ab\0c\0\0".encode_utf16().collect();
        assert_eq!(unsafe { multi_sz_ptr(w.as_ptr()) }, vec!["ab", "c"]);
        assert!(unsafe { multi_sz_ptr(null()) }.is_empty());
        use windows_sys::Win32::System::Services::SC_ACTION;
        let failure = |actions: &mut [SC_ACTION]| {
            failure_actions_text(&SERVICE_FAILURE_ACTIONSW {
                dwResetPeriod: 86_400,
                lpRebootMsg: null_mut(),
                lpCommand: null_mut(),
                cActions: actions.len() as u32,
                lpsaActions: actions.as_mut_ptr(),
            })
        };
        let mut actions = [
            SC_ACTION { Type: 1, Delay: 60_000 },
            SC_ACTION { Type: 3, Delay: 500 },
            SC_ACTION { Type: 4, Delay: 0 },
            SC_ACTION { Type: 0, Delay: 0 },
        ];
        assert_eq!(
            failure(&mut actions),
            "restart after 1 min, run the program after 500 ms, restart by itself after 0 s, nothing; failure count reset after 1 day"
        );
        assert_eq!(failure(&mut [SC_ACTION { Type: 0, Delay: 0 }]), "none");
        assert_eq!(failure(&mut []), "none");
    }

    /// The details of a few services of this PC, and the time the services and drivers take.
    #[test]
    fn service_details_of_this_pc() {
        let t = Instant::now();
        let items = scan_categories(&["services"], &ScanProgress::new());
        println!("{} services in {:.2?}", items.len(), t.elapsed());
        let t = Instant::now();
        let drivers = scan_categories(&["drivers"], &ScanProgress::new());
        println!("{} drivers in {:.2?}", drivers.len(), t.elapsed());
        for name in ["Dnscache", "Schedule", "WinDefend", "EventLog"] {
            if let Some(it) = items.iter().find(|i| i.key.eq_ignore_ascii_case(name)) {
                println!("{}:", it.key);
                for (k, v) in &it.props {
                    println!("    {} = {}", k, v);
                }
            }
        }
        let all: Vec<&str> = SERVICE_DETAILS.iter().chain(&["Service DLL", "Type", "Error control", "Group", "Depends on"]).copied().collect();
        for p in &all {
            let n = items.iter().filter(|i| i.get(p) == Some(UNREADABLE)).count();
            println!("unreadable {}: {}", p, n);
        }
        assert!(items.len() > 50);
        // An empty value is not stored: a service without a description has none
        for it in &items {
            for p in all.iter().filter(|p| **p != "Description") {
                assert!(it.get(p).is_some(), "{} has no {}", it.key, p);
            }
        }
        assert!(items.iter().any(|i| i.get("Service DLL").is_some_and(|d| d.to_lowercase().ends_with(".dll"))));
        assert!(drivers.iter().all(|i| i.get("Type").is_some() && i.get("Description").is_none()));
    }

    #[test]
    fn registry_matches_the_service_manager() {
        // The registry stands in for the Service Control Manager for the services and drivers it
        // does not list: for every one it lists, both must give the same configuration and name
        let mut diffs = Vec::new();
        let mut n = 0;
        for types in [SERVICE_WIN32, SERVICE_DRIVER] {
            for s in list_services(types, false).iter().filter(|s| !s.unlisted) {
                let path = format!(r"SYSTEM\CurrentControlSet\Services\{}", s.name);
                let Some(k) = RegKey::open(HKEY_LOCAL_MACHINE, &path) else {
                    diffs.push(format!("{}: no registry key", s.name));
                    continue;
                };
                n += 1;
                let (r, c) = (registry_config(&k), &s.config);
                let mut check = |what: &str, a: String, b: String| {
                    if a != b {
                        diffs.push(format!("{} {}: registry {} / manager {}", s.name, what, a, b));
                    }
                };
                check("image", format!("{:?}", r.image), format!("{:?}", c.image));
                check("start", format!("{:?}", r.start), format!("{:?}", c.start));
                if types == SERVICE_WIN32 {
                    check("account", format!("{:?}", r.account), format!("{:?}", c.account));
                }
                check("type", format!("{:?}", r.kind), format!("{:?}", c.kind));
                check("error control", format!("{:?}", r.error_control), format!("{:?}", c.error_control));
                check("group", format!("{:?}", r.group), format!("{:?}", c.group));
                check("depends on", format!("{:?}", r.depends_on), format!("{:?}", c.depends_on));
                // Items keep their properties trimmed. For a name in the resources of a file that is
                // gone (left behind by a removed component), the registry gives the service name
                // while the manager remembers the name
                let raw = k.string("DisplayName").unwrap_or_default();
                let gone = raw.strip_prefix('@').filter(|r| !r.contains(';')).and_then(|r| r.rsplit_once(',')).is_some_and(|(file, id)| {
                    id.trim().starts_with('-') && indirect_string(&raw).is_none() && !std::path::Path::new(&crate::win::expand_env(file.trim())).exists()
                });
                if !gone {
                    check("display name", format!("{:?}", registry_display_name(&k, &s.name)), format!("{:?}", s.display.trim()));
                }
            }
        }
        println!("{} services and drivers compared", n);
        assert!(n > 300);
        assert!(diffs.is_empty(), "{} differences:\n{}", diffs.len(), diffs.join("\n"));
    }

    #[test]
    fn display_names() {
        let t = |raw: &str, loaded: Option<&str>| display_name_text(raw, loaded.map(String::from), "Svc");
        assert_eq!(t("", None), "Svc");
        assert_eq!(t("My Service ", None), "My Service");
        assert_eq!(t("@x.dll,-1", Some("Loaded")), "Loaded");
        assert_eq!(t("@x.dll,-1", Some("SVC")), "Svc");
        assert_eq!(t("@acpi.inf,%ACPI.SvcDesc%;Microsoft ACPI Driver", None), "Microsoft ACPI Driver");
        assert_eq!(t("@oem47.inf,%Name%;svc", None), "Svc");
        assert_eq!(t(r"@%SystemRoot%\system32\missing.dll,-100", None), "Svc");
        assert_eq!(t("@todo.dll,-100;Microsoft IPv6 Protocol Driver", None), "@todo.dll,-100;Microsoft IPv6 Protocol Driver");
        assert_eq!(t(r"@%SystemRoot%\x.sys,-10110,", None), r"@%SystemRoot%\x.sys,-10110,");
    }

    #[test]
    fn unlisted_services_of_this_pc() {
        let t = Instant::now();
        for types in [SERVICE_WIN32, SERVICE_DRIVER] {
            let list = list_services(types, false);
            let mut names: Vec<String> = list.iter().map(|s| s.name.to_lowercase()).collect();
            names.sort();
            let n = names.len();
            names.dedup();
            assert_eq!(n, names.len(), "a service is listed twice");
            for s in list.iter().filter(|s| s.unlisted) {
                println!("not listed: {} ({}), state {:?}, {:?}", s.name, s.display, s.state, s.config.image);
                assert!(s.config.kind.is_some_and(|k| k & types != 0 && k & 0x40 == 0) && s.state.is_none());
            }
        }
        println!("listed in {:.2?}", t.elapsed());
    }

    #[test]
    fn listed_services_grant_their_state() {
        // The Service Control Manager lists the services whose state the account may query: with
        // this process's own token, every listed one whose permissions can be read passes the
        // check that marks, as administrator, those that standard users do not see
        let token = crate::win::identification_token();
        let mut checked = 0;
        for types in [SERVICE_WIN32, SERVICE_DRIVER] {
            for s in list_services(types, true).iter().filter(|s| !s.unlisted) {
                let Some(sddl) = s.config.permissions.as_deref() else { continue };
                checked += 1;
                let ok = crate::win::token_has_access(token.0, sddl, SERVICE_QUERY_STATUS, &crate::win::SERVICE_GENERIC_MAPPING);
                assert_eq!(ok, Some(true), "{}: {}", s.name, sddl);
            }
        }
        println!("{} permissions checked", checked);
        assert!(checked > 300);
    }

    #[test]
    fn processes_whose_dlls_can_be_listed() {
        // The check that marks, as administrator, the DLLs that standard users cannot see agrees
        // with Windows. Counts only: the names stay private.
        let me = unsafe { GetCurrentProcessId() };
        let pids: Vec<u32> = process_snapshot().into_iter().map(|p| p.pid).filter(|&pid| pid > 4 && pid != me).collect();
        // Whether Windows lets this process open another one to read its DLL list
        let opens = |pid: u32| unsafe { Handle(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid)).is_valid() };
        if let Some(user) = crate::win::unelevated_token() {
            // As administrator this process may open processes whatever their permissions (the
            // "Debug programs" privilege, which an elevated PowerShell turns on and hands down to
            // the programs it starts), so what it opens tells little about the check. But what a
            // standard user may open, an administrator may open too, and a standard user may not
            // look into a program run as administrator.
            let (mut passed, mut not_opened, mut elevated, mut elevated_passed) = (0, 0, 0, 0);
            for &pid in &pids {
                let ok = modules_readable_by(pid, user);
                if ok {
                    passed += 1;
                    if !opens(pid) {
                        not_opened += 1;
                    }
                }
                if crate::proclog::details(pid).3 == Some(true) {
                    elevated += 1;
                    if ok {
                        elevated_passed += 1;
                    }
                }
            }
            println!(
                "as administrator: {} processes whose DLLs a standard user may list, {} of them not opened here; \
                 {} processes run as administrator, {} of them passed",
                passed, not_opened, elevated, elevated_passed
            );
            // A process may start or end between the two readings
            assert!(passed > 0 && not_opened <= 3 && elevated > 0 && elevated_passed == 0);
            return;
        }
        if crate::win::is_admin() {
            println!("administrator without User Account Control: no standard user to check for");
            return;
        }
        let token = crate::win::identification_token();
        let (mut listed, mut unreadable, mut refused, mut differ) = (0, 0, 0, 0);
        for &pid in &pids {
            let open = opens(pid);
            let read = !module_paths(pid).is_empty();
            // Windows can let a process in and still fail to list its DLLs while it starts
            // (ERROR_PARTIAL_COPY): that is not a matter of rights
            match (read, open) {
                (true, _) => listed += 1,
                (false, true) => unreadable += 1,
                (false, false) => refused += 1,
            }
            // The DLLs can only be listed where Windows lets this process in
            if modules_readable_by(pid, token.0) != open || (read && !open) {
                differ += 1;
            }
        }
        println!(
            "{} processes whose DLLs can be listed, {} let in but not listed at that moment, {} refused, \
             {} where the check differs",
            listed, unreadable, refused, differ
        );
        // A process may start or end between the readings
        assert!(listed > 0 && differ <= 3, "{} differ", differ);
    }

    #[test]
    fn listed_tasks_can_be_read() {
        // The Task Scheduler lists the tasks the account may read: with this process's own token,
        // every listed one whose permissions can be read passes the check that marks, as
        // administrator, those that standard users do not see
        let _com = ComGuard::new();
        let mut found = Vec::new();
        unsafe {
            let svc = CoCreateInstance::<_, ITaskService>(&TaskScheduler, None, CLSCTX_INPROC_SERVER).unwrap();
            let none = VARIANT::default();
            svc.Connect(&none, &none, &none, &none).unwrap();
            walk_tasks(&svc.GetFolder(&BSTR::from("\\")).unwrap(), 0, &ScanProgress::new(), &mut found);
        }
        let token = crate::win::identification_token();
        let mut checked = 0;
        for (path, t) in &found {
            if let Ok(sddl) = unsafe { t.0.GetSecurityDescriptor(7) } {
                checked += 1;
                assert!(!unsafe { task_hidden_from(&t.0, token.0) }, "{}: {}", path, sddl.display());
            }
        }
        println!("{} tasks, {} permissions checked", found.len(), checked);
        assert!(checked > found.len() / 2);
    }
}
