//! Security protections, network settings and installed Windows updates: the "protection",
//! "network" and "updates" categories.
//!
//! Protections (Secure Boot, virtualization-based security, LSA protection, BitLocker, the
//! products registered with Windows Security Center, Windows Defender Firewall, Microsoft
//! Defender, SmartScreen...) each have a "State": "on", "off", or a passing state such as
//! "encrypting". User Account Control and the other security options are the "secpolicy"
//! category. Everything is read the same way with or without administrator rights, except whether
//! LSA protection really runs, which only an administrator can see (UNREADABLE otherwise).
//!
//! Network settings: proxies (WinINet for the current user, WinHTTP for system services), the
//! DNS servers of each network adapter (those set by hand apart from those DHCP gives, which
//! follow the network and are volatile), DNS policy rules (NRPT), DNS over HTTPS and shared
//! folders.
//!
//! Windows updates: the update packages of Component Based Servicing, read from the registry in
//! milliseconds (Win32_QuickFixEngineering, behind Get-HotFix, gives the same list in seconds).
//! Superseded packages are kept, so that a monthly update replacing the previous one is not taken
//! for an uninstallation.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{c_void, CStr};
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};

use windows::core::PCWSTR;
use windows::Win32::System::Com::IBindCtx;
use windows::Win32::UI::Shell::PropertiesSystem::{
    IPropertyStore, PSGetPropertyKeyFromName, SHGetPropertyStoreFromParsingName, GPS_DEFAULT,
};
use windows::Win32::Foundation::PROPERTYKEY;
use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetIfEntry2, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GAA_FLAG_SKIP_UNICAST, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDriveTypeW, GetLogicalDrives, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY,
};
use windows_sys::Win32::System::SystemInformation::{FirmwareTypeBios, FirmwareTypeUefi, GetFirmwareType};
use windows_sys::Win32::System::Threading::{
    GetProcessInformation, OpenProcess, ProcessProtectionLevelInfo, PROCESS_PROTECTION_LEVEL_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROTECTION_LEVEL_NONE,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use super::system::{service_is_running, with_com, wmi_rows};
use crate::model::{Change, ChangeKind, SysItem, SEP, UNREADABLE};
use crate::win::{self, Handle, RegKey};

const ON: &str = "on";
const OFF: &str = "off";

const PROTECTION_OFF: &str = "A security protection was turned off";
const PROTECTION_SET_OFF: &str = "A security protection was switched off in its settings";
const FIREWALL_OPEN: &str = "The firewall now lets incoming connections in by default";
const PRODUCT_GONE: &str = "A security product that was on is no longer registered with Windows Security";
const PROXY_ON: &str = "Web traffic now goes through a proxy server (where it can be read or altered)";
const PROXY_SCRIPT: &str = "A proxy setup script now decides where web traffic goes";
const DNS_SET: &str = "DNS servers set by hand (they decide where web site names lead)";
const NRPT: &str = "DNS policy rule (NRPT): some names are resolved by other DNS servers";
const SHARE_ADDED: &str = "New shared folder, reachable from the network";
const SHARE_MOVED: &str = "A shared folder now shares another folder";
const UPDATE_REMOVED: &str = "A Windows update was uninstalled";
const FIREWALL_OFF: &str = "The firewall is off for this type of network, and no other firewall is active";
const NO_ANTIVIRUS: &str =
    "No antivirus is active: Microsoft Defender real-time protection is off and no other antivirus is registered";
const TAMPER_OFF: &str = "Tamper protection is off: programs can turn Microsoft Defender off";
const PROXY_LOCAL: &str = "Web traffic goes through a program on this PC acting as a proxy (a way to read or alter it)";
const PROXY_PUBLIC_IP: &str = "Web traffic goes through a proxy server at a public IP address";
const PROXY_FILE_SCRIPT: &str = "The proxy setup script is a local file";

fn on_off(on: bool) -> &'static str {
    if on {
        ON
    } else {
        OFF
    }
}

/// "on", or "on" with details such as "on (locked)" or "on without UEFI lock".
fn is_on(v: &str) -> bool {
    v == ON || v.starts_with("on ")
}

fn item(category: &str, parts: &[&str]) -> SysItem {
    SysItem::new(category, parts.join(SEP))
}

fn dword(path: &str, name: &str) -> Option<u32> {
    RegKey::open_path(path)?.dword(name)
}

fn string(path: &str, name: &str) -> Option<String> {
    RegKey::open_path(path)?.string(name).filter(|s| !s.trim().is_empty())
}

/// A property that was read (UNREADABLE counts as unknown).
fn value<'a>(it: Option<&'a SysItem>, name: &str) -> Option<&'a str> {
    it.and_then(|it| it.get(name)).filter(|v| *v != UNREADABLE)
}

// ---------------------------------------------------------------------------------------------
// Security protections
// ---------------------------------------------------------------------------------------------

/// The "protection" category.
pub fn protections() -> Vec<SysItem> {
    // The slow sources (WMI providers, the shell) are read at the same time
    let (guard, center, defender, mut volumes) = std::thread::scope(|s| {
        let guard = s.spawn(device_guard);
        let center = s.spawn(security_center);
        let defender = s.spawn(defender_status);
        let volumes = s.spawn(bitlocker_volumes);
        (
            guard.join().ok().flatten(),
            center.join().ok().flatten(),
            defender.join().ok(),
            volumes.join().unwrap_or_default(),
        )
    });
    let mut out = Vec::new();
    secure_boot(&mut out);
    virtualization(&mut out, guard.as_ref());
    lsa_protection(&mut out);
    driver_blocklist(&mut out);
    smart_app_control(&mut out);
    out.append(&mut volumes);
    security_products(&mut out, center.as_deref());
    firewall_profiles(&mut out, center.as_deref());
    defender_items(&mut out, defender, center.as_deref());
    smartscreen(&mut out);
    out
}

fn secure_boot(out: &mut Vec<SysItem>) {
    let mut fw = 0;
    let firmware = if unsafe { GetFirmwareType(&mut fw) } == 0 {
        None
    } else if fw == FirmwareTypeUefi {
        Some("UEFI")
    } else if fw == FirmwareTypeBios {
        Some("BIOS (legacy)")
    } else {
        None
    };
    let enabled = dword(r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled");
    let mut it = item("protection", &["Secure Boot"]);
    it.set("State", on_off(firmware != Some("BIOS (legacy)") && enabled == Some(1)));
    it.set("Firmware", firmware.unwrap_or_default());
    out.push(it);
}

/// What Win32_DeviceGuard tells (readable without administrator rights).
struct DeviceGuard {
    /// 0 off, 1 enabled but not running, 2 running.
    vbs: u32,
    /// 1 Credential Guard, 2 memory integrity, 3 System Guard Secure Launch, 5 kernel-mode
    /// hardware-enforced stack protection (6: in audit mode)...
    running: Vec<u32>,
}

fn device_guard() -> Option<DeviceGuard> {
    const PROPS: [&str; 2] = ["VirtualizationBasedSecurityStatus", "SecurityServicesRunning"];
    let query = format!("SELECT {} FROM Win32_DeviceGuard", PROPS.join(", "));
    let r = wmi_rows(r"ROOT\Microsoft\Windows\DeviceGuard", &[&query], &PROPS)?.pop()?.into_iter().next()?;
    let vbs = r.get(PROPS[0]).and_then(|s| s.trim().parse().ok())?;
    Some(DeviceGuard { vbs, running: r.get(PROPS[1]).map(|s| numbers(s)).unwrap_or_default() })
}

/// "1 | 2" (a WMI array as text) -> [1, 2]
fn numbers(s: &str) -> Vec<u32> {
    s.split('|').filter_map(|x| x.trim().parse().ok()).collect()
}

/// A setting from Group Policy, or else the local one ("" when neither is set).
fn setting(policy: Option<String>, local: Option<String>) -> String {
    match (policy, local) {
        (Some(p), _) => format!("{} (Group Policy)", p),
        (None, Some(l)) => l,
        (None, None) => String::new(),
    }
}

/// 0 off, 1 on with UEFI lock, 2 on without UEFI lock.
fn lock_setting(v: u32) -> String {
    match v {
        0 => OFF.into(),
        1 => "on with UEFI lock".into(),
        2 => "on without UEFI lock".into(),
        n => format!("unknown ({})", n),
    }
}

fn enabled_setting(v: u32) -> String {
    on_off(v != 0).into()
}

fn virtualization(out: &mut Vec<SysItem>, dg: Option<&DeviceGuard>) {
    const POLICY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard";
    const LOCAL: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard";
    const SCENARIOS: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios";
    let running = |service: u32| dg.map_or(UNREADABLE, |d| on_off(d.running.contains(&service)));

    let mut it = item("protection", &["Virtualization-based security"]);
    it.set("State", dg.map_or(UNREADABLE, |d| on_off(d.vbs == 2)));
    it.set(
        "Setting",
        setting(
            dword(POLICY, "EnableVirtualizationBasedSecurity").map(enabled_setting),
            dword(LOCAL, "EnableVirtualizationBasedSecurity").map(enabled_setting),
        ),
    );
    out.push(it);

    let mut it = item("protection", &["Memory integrity"]);
    it.set("State", running(2));
    it.set(
        "Setting",
        setting(
            // 3: not configured
            dword(POLICY, "HypervisorEnforcedCodeIntegrity").filter(|v| *v != 3).map(lock_setting),
            dword(&format!(r"{}\HypervisorEnforcedCodeIntegrity", SCENARIOS), "Enabled").map(enabled_setting),
        ),
    );
    out.push(it);

    let mut it = item("protection", &["Credential Guard"]);
    it.set("State", running(1));
    it.set(
        "Setting",
        setting(
            dword(POLICY, "LsaCfgFlags").map(lock_setting),
            dword(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "LsaCfgFlags")
                .map(lock_setting)
                .or_else(|| dword(&format!(r"{}\CredentialGuard", SCENARIOS), "Enabled").map(enabled_setting)),
        ),
    );
    out.push(it);

    let mut it = item("protection", &["Kernel-mode stack protection"]);
    it.set(
        "State",
        dg.map_or(UNREADABLE, |d| {
            if d.running.contains(&5) {
                ON
            } else if d.running.contains(&6) {
                "audit"
            } else {
                OFF
            }
        }),
    );
    out.push(it);

    let mut it = item("protection", &["System Guard Secure Launch"]);
    it.set("State", running(3));
    out.push(it);
}

fn lsa_protection(out: &mut Vec<SysItem>) {
    let policy = dword(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System", "RunAsPPL");
    let local = dword(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL");
    let mut it = item("protection", &["LSA protection"]);
    it.set("State", on_off(matches!(policy.or(local), Some(1 | 2))));
    it.set("Setting", setting(policy.map(lock_setting), local.map(lock_setting)));
    it.set("Running", lsass_protected());
    out.push(it);
}

/// Whether lsass.exe runs as a protected process: "yes", "no", or UNREADABLE without
/// administrator rights (its process cannot be opened).
fn lsass_protected() -> &'static str {
    let Some(pid) = dword(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "LsaPid") else { return UNREADABLE };
    unsafe {
        let h = Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
        if !h.is_valid() {
            return UNREADABLE;
        }
        let mut info: PROCESS_PROTECTION_LEVEL_INFORMATION = zeroed();
        let size = size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>() as u32;
        if GetProcessInformation(h.0, ProcessProtectionLevelInfo, &mut info as *mut _ as *mut c_void, size) == 0 {
            return UNREADABLE;
        }
        if info.ProtectionLevel == PROTECTION_LEVEL_NONE {
            "no"
        } else {
            "yes"
        }
    }
}

fn driver_blocklist(out: &mut Vec<SysItem>) {
    let v = dword(r"HKLM\SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable");
    // On by default since Windows 11 22H2 (build 22621)
    let build = string(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let mut it = item("protection", &["Vulnerable driver blocklist"]);
    it.set("State", on_off(v.map_or(build >= 22621, |v| v != 0)));
    it.set("Setting", v.map_or("default".into(), enabled_setting));
    out.push(it);
}

fn smart_app_control(out: &mut Vec<SysItem>) {
    let Some(v) = dword(r"HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy", "VerifiedAndReputablePolicyState") else {
        return;
    };
    let mut it = item("protection", &["Smart App Control"]);
    it.set(
        "State",
        match v {
            0 => OFF.into(),
            1 => ON.into(),
            2 => "evaluation".into(),
            n => format!("unknown ({})", n),
        },
    );
    out.push(it);
}

/// BitLocker on the fixed volumes that have a drive letter, as Explorer shows it (the
/// Win32_EncryptableVolume WMI class needs administrator rights).
fn bitlocker_volumes() -> Vec<SysItem> {
    let letters = internal_volumes();
    if letters.is_empty() {
        return Vec::new();
    }
    with_com(|| unsafe {
        let mut key = PROPERTYKEY::default();
        let name = win::wide("System.Volume.BitLockerProtection");
        if PSGetPropertyKeyFromName(PCWSTR(name.as_ptr()), &mut key).is_err() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for l in letters {
            let root = win::wide(&format!("{}:\\", l));
            let store: windows::core::Result<IPropertyStore> =
                SHGetPropertyStoreFromParsingName(PCWSTR(root.as_ptr()), None::<&IBindCtx>, GPS_DEFAULT);
            let Ok(v) = store.and_then(|s| s.GetValue(&key)) else { continue };
            let Ok(n) = i32::try_from(&v) else { continue };
            if v.is_empty() {
                continue;
            }
            let mut it = item("protection", &["BitLocker", &format!("{}:", l)]);
            it.set("State", bitlocker_state(n));
            out.push(it);
        }
        out
    })
}

/// Values of System.Volume.BitLockerProtection.
fn bitlocker_state(n: i32) -> String {
    match n {
        1 => ON.into(),
        2 => OFF.into(),
        3 => "encrypting".into(),
        4 => "decrypting".into(),
        5 => "suspended".into(),
        6 => "on (locked)".into(),
        8 => "waiting for activation".into(),
        n => format!("unknown ({})", n),
    }
}

/// Drive letters of fixed volumes, except those on external buses (USB, SD card...) and on
/// virtual disk files, which come and go.
fn internal_volumes() -> Vec<char> {
    const DRIVE_FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| (b'A' + i) as char)
        .filter(|l| unsafe { GetDriveTypeW(win::wide(&format!("{}:\\", l)).as_ptr()) } == DRIVE_FIXED)
        .filter(|l| !matches!(bus_type(*l), Some(4 | 7 | 12 | 13 | 15)))
        .collect()
}

/// STORAGE_BUS_TYPE of a volume's disk (7 USB, 12 SD, 13 MMC, 15 virtual disk file...).
fn bus_type(letter: char) -> Option<u32> {
    let dev = win::wide(&format!(r"\\.\{}:", letter));
    unsafe {
        // No access right is needed to ask a device for its properties
        let h = Handle(CreateFileW(dev.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, null(), OPEN_EXISTING, 0, null_mut()));
        if !h.is_valid() {
            return None;
        }
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut buf = [0u8; 512];
        let mut n = 0u32;
        let ok = DeviceIoControl(
            h.0,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const _ as *const c_void,
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut n,
            null_mut(),
        );
        // STORAGE_DEVICE_DESCRIPTOR.BusType
        (ok != 0 && n >= 32).then(|| u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]))
    }
}

/// A product registered with Windows Security Center.
struct Product {
    /// "Antivirus", "Antispyware" or "Firewall".
    kind: &'static str,
    name: String,
    state: u32,
    program: String,
    id: String,
}

impl Product {
    fn is_on(&self) -> bool {
        (self.state >> 12) & 0xF == 1
    }

    /// Windows' own antivirus registers itself as "Windows Defender".
    fn is_defender(&self) -> bool {
        let n = self.name.to_lowercase();
        self.program.to_lowercase().starts_with("windowsdefender:")
            || n == "windows defender"
            || n.starts_with("microsoft defender")
    }
}

/// The products registered with Windows Security Center; None when it does not answer (Windows
/// Server has none).
fn security_center() -> Option<Vec<Product>> {
    const KINDS: [(&str, &str); 3] =
        [("Antivirus", "AntiVirusProduct"), ("Antispyware", "AntiSpywareProduct"), ("Firewall", "FirewallProduct")];
    const PROPS: [&str; 4] = ["displayName", "instanceGuid", "productState", "pathToSignedProductExe"];
    let queries: Vec<String> = KINDS.iter().map(|(_, c)| format!("SELECT {} FROM {}", PROPS.join(", "), c)).collect();
    let queries: Vec<&str> = queries.iter().map(|q| q.as_str()).collect();
    let results = wmi_rows(r"ROOT\SecurityCenter2", &queries, &PROPS)?;
    let mut out = Vec::new();
    for ((kind, _), rows) in KINDS.iter().zip(results) {
        for r in rows {
            let get = |n: &str| r.get(n).map(|s| s.trim().to_string()).unwrap_or_default();
            out.push(Product {
                kind,
                name: get("displayName"),
                state: get("productState").parse().unwrap_or(0),
                program: get("pathToSignedProductExe"),
                id: get("instanceGuid"),
            });
        }
    }
    out.sort_by(|a, b| (a.kind, &a.name, &a.id).cmp(&(b.kind, &b.name, &b.id)));
    // Windows registers its own antivirus: no antivirus at all means Security Center did not answer
    out.iter().any(|p| p.kind == "Antivirus").then_some(out)
}

/// productState bits 12-15: 0 off, 1 on, 2 snoozed, 3 expired.
fn product_state(state: u32) -> String {
    match (state >> 12) & 0xF {
        0 => OFF.into(),
        1 => ON.into(),
        2 => "snoozed".into(),
        3 => "expired".into(),
        n => format!("unknown ({})", n),
    }
}

/// productState bits 4-7: 0 up to date, 1 out of date.
fn definitions(state: u32) -> &'static str {
    if (state >> 4) & 0xF == 0 {
        "up to date"
    } else {
        "out of date"
    }
}

fn security_products(out: &mut Vec<SysItem>, center: Option<&[Product]>) {
    let mut seen: HashMap<String, u32> = HashMap::new();
    for p in center.unwrap_or_default() {
        let name = if p.name.is_empty() { p.id.clone() } else { p.name.clone() };
        let n = seen.entry(format!("{}|{}", p.kind, name.to_lowercase())).or_default();
        *n += 1;
        let name = if *n > 1 { format!("{} ({})", name, p.id) } else { name };
        let mut it = item("protection", &[p.kind, &name]);
        it.set("State", product_state(p.state));
        if p.kind != "Firewall" {
            it.set("Definitions", definitions(p.state));
        }
        it.set("Program", p.program.as_str());
        out.push(it);
    }
}

/// The other active products of a kind ("Antivirus", "Firewall") than Windows' own: their names,
/// "none", or UNREADABLE when Security Center does not answer.
fn others(center: Option<&[Product]>, kind: &str) -> String {
    let Some(products) = center else { return UNREADABLE.into() };
    let names: Vec<&str> =
        products.iter().filter(|p| p.kind == kind && p.is_on() && !p.is_defender()).map(|p| p.name.as_str()).collect();
    if names.is_empty() {
        "none".into()
    } else {
        names.join(", ")
    }
}

fn firewall_profiles(out: &mut Vec<SysItem>, center: Option<&[Product]>) {
    const LOCAL: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    const MDM: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\Mdm";
    const POLICY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall";
    // Group Policy wins over MDM (Intune), which wins over the local setting
    const SOURCES: [(&str, &str); 3] = [(POLICY, "Group Policy"), (MDM, "MDM"), (LOCAL, "local setting")];
    let other = others(center, "Firewall");
    for (label, names) in [
        ("Domain network", &["DomainProfile"][..]),
        ("Private network", &["PrivateProfile", "StandardProfile"][..]),
        ("Public network", &["PublicProfile"][..]),
    ] {
        let keys: Vec<(RegKey, &str)> = SOURCES
            .iter()
            .flat_map(|(base, by)| {
                names.iter().filter_map(move |n| Some((RegKey::open_path(&format!(r"{}\{}", base, n))?, *by)))
            })
            .collect();
        let read = |name: &str| keys.iter().find_map(|(k, by)| Some((k.dword(name)?, *by)));
        let (enabled, by) = read("EnableFirewall").map_or((true, "default"), |(v, by)| (v != 0, by));
        let inbound = if read("DoNotAllowExceptions").is_some_and(|(v, _)| v == 1) {
            "all blocked"
        } else if read("DefaultInboundAction").is_some_and(|(v, _)| v == 0) {
            "allowed"
        } else {
            "blocked unless a rule allows them"
        };
        let mut it = item("protection", &["Windows Defender Firewall", label]);
        it.set("State", on_off(enabled));
        it.set("Set by", by);
        it.set("Inbound connections", inbound);
        it.set("Other firewall", other.as_str());
        out.push(it);
    }
}

/// The state of Microsoft Defender Antivirus.
struct DefenderStatus {
    /// Its service runs.
    service: Option<bool>,
    /// MSFT_MpComputerStatus, when the service runs and the provider answers.
    wmi: Option<HashMap<String, String>>,
}

fn defender_status() -> DefenderStatus {
    const PROPS: [&str; 3] = ["AMRunningMode", "RealTimeProtectionEnabled", "IsTamperProtected"];
    let service = service_is_running("WinDefend");
    // With its service stopped the provider cannot answer, and takes time to fail
    let wmi = (service == Some(true))
        .then(|| {
            let query = format!("SELECT {} FROM MSFT_MpComputerStatus", PROPS.join(", "));
            wmi_rows(r"ROOT\Microsoft\Windows\Defender", &[&query], &PROPS)?.pop()?.into_iter().next()
        })
        .flatten()
        .filter(|r| r.contains_key("RealTimeProtectionEnabled"));
    DefenderStatus { service, wmi }
}

/// A WMI boolean as text.
fn wmi_bool(s: &str) -> Option<bool> {
    match s.trim().to_lowercase().as_str() {
        "true" | "-1" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn defender_items(out: &mut Vec<SysItem>, status: Option<DefenderStatus>, center: Option<&[Product]>) {
    const POLICY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender";
    const LOCAL: &str = r"HKLM\SOFTWARE\Microsoft\Windows Defender";
    let status = status.unwrap_or(DefenderStatus { service: None, wmi: None });
    let wmi = |name: &str| status.wmi.as_ref().and_then(|r| r.get(name));
    let other = others(center, "Antivirus");
    let policy_off = dword(POLICY, "DisableAntiSpyware") == Some(1) || dword(POLICY, "DisableAntiVirus") == Some(1);
    let rtp_policy_off = dword(&format!(r"{}\Real-Time Protection", POLICY), "DisableRealtimeMonitoring") == Some(1);
    let rtp_local_off = dword(&format!(r"{}\Real-Time Protection", LOCAL), "DisableRealtimeMonitoring") == Some(1);

    let mut it = item("protection", &["Microsoft Defender", "Real-time protection"]);
    let (state, mode) = match (status.service, wmi("RealTimeProtectionEnabled").and_then(|v| wmi_bool(v))) {
        (Some(false), _) => (OFF, "not running".to_string()),
        (_, Some(on)) => (on_off(on), wmi("AMRunningMode").map_or(UNREADABLE.into(), |m| m.to_lowercase())),
        // The provider did not answer: the settings tell
        (_, None) => (on_off(!(policy_off || rtp_policy_off || rtp_local_off)), UNREADABLE.into()),
    };
    it.set("State", state);
    it.set("Mode", mode);
    it.set(
        "Group Policy",
        if policy_off {
            "turns Microsoft Defender Antivirus off"
        } else if rtp_policy_off {
            "turns real-time protection off"
        } else {
            ""
        },
    );
    it.set("Other antivirus", other.as_str());
    out.push(it);

    let mut it = item("protection", &["Microsoft Defender", "Tamper protection"]);
    let on = match wmi("IsTamperProtected").and_then(|v| wmi_bool(v)) {
        Some(on) => on,
        // 5 on, 4 off
        None => dword(&format!(r"{}\Features", LOCAL), "TamperProtection").is_some_and(|v| v & 1 == 1),
    };
    it.set("State", on_off(on));
    it.set("Other antivirus", other.as_str());
    out.push(it);
}

fn smartscreen(out: &mut Vec<SysItem>) {
    // Apps and files (Explorer)
    let (state, by) = match dword(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen") {
        Some(v) => (v != 0, "Group Policy"),
        None => match string(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled") {
            Some(v) => (!v.trim().eq_ignore_ascii_case(OFF), "local setting"),
            None => (true, "default"),
        },
    };
    let mut it = item("protection", &["SmartScreen", "Apps and files"]);
    it.set("State", on_off(state));
    it.set("Set by", by);
    out.push(it);

    // Microsoft Edge (its own setting mirrored for Windows Security)
    let policy = dword(r"HKLM\SOFTWARE\Policies\Microsoft\Edge", "SmartScreenEnabled")
        .or_else(|| dword(r"HKCU\Software\Policies\Microsoft\Edge", "SmartScreenEnabled"));
    let edge = match policy {
        Some(v) => Some((v != 0, "Group Policy")),
        None => dword(r"HKCU\Software\Microsoft\Edge\SmartScreenEnabled", "").map(|v| (v != 0, "user setting")),
    };
    if let Some((state, by)) = edge {
        let mut it = item("protection", &["SmartScreen", "Microsoft Edge"]);
        it.set("State", on_off(state));
        it.set("Set by", by);
        out.push(it);
    }

    // Microsoft Store apps (web content they show)
    let v = dword(r"HKCU\Software\Microsoft\Windows\CurrentVersion\AppHost", "EnableWebContentEvaluation");
    let mut it = item("protection", &["SmartScreen", "Microsoft Store apps"]);
    it.set("State", on_off(v != Some(0)));
    it.set("Set by", if v.is_some() { "user setting" } else { "default" });
    out.push(it);
}

// ---------------------------------------------------------------------------------------------
// Network settings
// ---------------------------------------------------------------------------------------------

/// The "network" category.
pub fn network() -> Vec<SysItem> {
    let mut out = Vec::new();
    proxies(&mut out);
    adapters(&mut out);
    dns_policy_rules(&mut out);
    dns_over_https(&mut out);
    shares(&mut out);
    out
}

const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

/// The start of DefaultConnectionSettings (WinINet) and WinHttpSettings: version, change
/// counter, flags (1 direct, 2 proxy, 4 setup script, 8 detect automatically), then
/// length-prefixed texts: proxy server, bypass list, setup script (WinINet only).
#[derive(Debug, Default, PartialEq)]
struct Connection {
    flags: u32,
    proxy: String,
    bypass: String,
    script: String,
}

fn parse_connection(d: &[u8]) -> Option<Connection> {
    let u32_at = |o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let flags = u32_at(8)?;
    let mut pos = 12;
    let mut text = || -> String {
        let Some(n) = u32_at(pos).map(|n| n as usize) else { return String::new() };
        let Some(s) = d.get(pos + 4..pos + 4 + n) else { return String::new() };
        pos += 4 + n;
        String::from_utf8_lossy(s).trim_matches(char::from(0)).trim().to_string()
    };
    let (proxy, bypass, script) = (text(), text(), text());
    Some(Connection { flags, proxy, bypass, script })
}

fn proxies(out: &mut Vec<SysItem>) {
    if let Some(k) = RegKey::open_path(&format!(r"HKCU\{}", INTERNET_SETTINGS)) {
        out.push(wininet_proxy("Current user", &k));
    }
    // Group Policy can apply the machine's settings to every user
    if dword(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings", "ProxySettingsPerUser")
        == Some(0)
    {
        if let Some(k) = RegKey::open_path(&format!(r"HKLM\{}", INTERNET_SETTINGS)) {
            out.push(wininet_proxy("All users", &k));
        }
    }
    // WinHTTP, used by Windows services (netsh winhttp)
    let c = RegKey::open_path(&format!(r"HKLM\{}\Connections", INTERNET_SETTINGS))
        .and_then(|k| k.raw("WinHttpSettings"))
        .and_then(|(_, d)| parse_connection(&d))
        .unwrap_or_default();
    let mut it = item("network", &["Proxy", "WinHTTP (system services)"]);
    it.set("Use a proxy server", on_off(c.flags & 2 != 0));
    it.set("Proxy server", c.proxy);
    it.set("Bypass", c.bypass);
    out.push(it);
}

/// The proxy settings of Internet Settings: the values programs write, and the connection
/// settings that the Settings app shows (WinINet takes up the values when they change).
fn wininet_proxy(who: &str, k: &RegKey) -> SysItem {
    let c = k
        .open_sub("Connections")
        .and_then(|c| c.raw("DefaultConnectionSettings"))
        .and_then(|(_, d)| parse_connection(&d));
    let val = |name: &str| k.string(name).filter(|s| !s.trim().is_empty());
    let from_blob = |f: fn(&Connection) -> &str| c.as_ref().map(|c| f(c).to_string()).unwrap_or_default();
    let mut it = item("network", &["Proxy", who]);
    let on = k.dword("ProxyEnable") == Some(1) || c.as_ref().is_some_and(|c| c.flags & 2 != 0);
    it.set("Use a proxy server", on_off(on));
    it.set("Proxy server", val("ProxyServer").unwrap_or_else(|| from_blob(|c| &c.proxy)));
    it.set("Bypass", val("ProxyOverride").unwrap_or_else(|| from_blob(|c| &c.bypass)));
    let script = c.as_ref().filter(|c| c.flags & 4 != 0).map(|c| c.script.clone()).unwrap_or_default();
    it.set("Setup script", val("AutoConfigURL").unwrap_or(script));
    if let Some(c) = &c {
        it.set("Detect settings automatically", on_off(c.flags & 8 != 0));
    }
    it
}

/// A network adapter present now.
struct Adapter {
    /// "{GUID}"
    guid: String,
    name: String,
    description: String,
    if_type: u32,
    /// A physical network card (not a VPN, tunnel or virtual machine adapter).
    hardware: bool,
}

/// Keep the linked list inside its aligned backing allocation. The identity
/// reader also needs unicast addresses, while network protection does not.
pub(super) fn visit_adapters(flags: u32, mut visit: impl FnMut(&IP_ADAPTER_ADDRESSES_LH)) -> bool {
    let mut buf: Vec<u64> = vec![0; 4096];
    let mut rc = ERROR_BUFFER_OVERFLOW;
    for _ in 0..4 {
        let mut size = (buf.len() * 8) as u32;
        rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if rc != ERROR_BUFFER_OVERFLOW {
            break;
        }
        if size > 16 * 1024 * 1024 {
            return false;
        }
        buf = vec![0; size as usize / 8 + 1024];
    }
    if rc != 0 {
        return rc == windows_sys::Win32::Foundation::ERROR_NO_DATA;
    }
    let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !p.is_null() {
        unsafe {
            let a = &*p;
            p = a.Next;
            if a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            visit(a);
        }
    }
    true
}

fn adapter_list() -> Vec<Adapter> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut out = Vec::new();
    visit_adapters(flags, |a| unsafe {
        let mut row: MIB_IF_ROW2 = zeroed();
        row.InterfaceLuid = a.Luid;
        // InterfaceAndOperStatusFlags.HardwareInterface
        let hardware = GetIfEntry2(&mut row) == 0 && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
        out.push(Adapter {
            guid: if a.AdapterName.is_null() {
                String::new()
            } else {
                CStr::from_ptr(a.AdapterName as *const _).to_string_lossy().into()
            },
            name: wide_ptr(a.FriendlyName),
            description: wide_ptr(a.Description),
            if_type: a.IfType,
            hardware,
        });
    });
    out
}

unsafe fn wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// "1.1.1.1,8.8.8.8" or "1.1.1.1 8.8.8.8" -> ["1.1.1.1", "8.8.8.8"]
fn address_list(s: &str) -> Vec<String> {
    s.split([',', ' ', ';']).map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()
}

/// IPv6 addresses packed 16 bytes each (Dhcpv6DNSServers).
fn ipv6_list(d: &[u8]) -> Vec<String> {
    d.as_chunks::<16>().0.iter().map(|c| Ipv6Addr::from(*c).to_string()).collect()
}

fn adapter_type(if_type: u32, hardware: bool) -> String {
    match if_type {
        _ if !hardware => "Virtual (VPN, tunnel or virtual machine)".into(),
        6 => "Ethernet".into(),
        71 => "Wi-Fi".into(),
        243 | 244 => "Mobile broadband".into(),
        n => format!("Other (type {})", n),
    }
}

fn adapters(out: &mut Vec<SysItem>) {
    const V4: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
    const V6: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";
    for a in adapter_list() {
        let v4 = RegKey::open_path(&format!(r"{}\{}", V4, a.guid));
        let v6 = RegKey::open_path(&format!(r"{}\{}", V6, a.guid));
        let list = |k: &Option<RegKey>, name: &str| {
            k.as_ref().and_then(|k| k.string(name)).map(|s| address_list(&s)).unwrap_or_default()
        };
        let mut fixed = list(&v4, "NameServer");
        fixed.extend(list(&v6, "NameServer"));
        let mut dhcp = if v4.as_ref().and_then(|k| k.dword("EnableDHCP")) != Some(0) {
            list(&v4, "DhcpNameServer")
        } else {
            Vec::new()
        };
        dhcp.extend(
            v6.as_ref().and_then(|k| k.raw("Dhcpv6DNSServers")).map(|(_, d)| ipv6_list(&d)).unwrap_or_default(),
        );
        let doh = adapter_doh(&a.guid);
        // Virtual adapters only for the DNS servers set on them
        if !a.hardware && fixed.is_empty() && doh.is_empty() {
            continue;
        }
        let mut it = item("network", &["Adapter", &a.name]);
        // A VPN or virtual machine adapter comes and goes with its connection
        it.noise = !a.hardware;
        it.set("Type", adapter_type(a.if_type, a.hardware));
        it.set("Adapter", a.description.as_str());
        it.set("Static DNS servers", if fixed.is_empty() { "none".into() } else { fixed.join(", ") });
        it.set("DHCP DNS servers", dhcp.join(", "));
        it.set("DNS over HTTPS", doh);
        out.push(it);
    }
}

/// DNS over HTTPS set for the DNS servers of an adapter: "1.1.1.1: automatic template; ...".
fn adapter_doh(guid: &str) -> String {
    let path = format!(
        r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{}\DohInterfaceSettings",
        guid
    );
    let Some(k) = RegKey::open_path(&path) else { return String::new() };
    let mut out = Vec::new();
    for family in ["Doh", "Doh6"] {
        let Some(f) = k.open_sub(family) else { continue };
        for server in f.subkeys() {
            let Some(s) = f.open_sub(&server) else { continue };
            // DNS_DOH_SERVER_SETTINGS flags: 1 template of the known servers, 2 own template,
            // 4 plain text allowed when DoH fails
            let flags = s
                .raw("DohFlags")
                .map(|(_, d)| d.iter().take(8).rev().fold(0u64, |a, b| (a << 8) | *b as u64))
                .unwrap_or(0);
            let mode = if flags & 2 != 0 {
                s.string("DohTemplate").unwrap_or_default()
            } else if flags & 1 != 0 {
                "automatic template".into()
            } else {
                OFF.into()
            };
            let fallback = if flags & 4 != 0 { ", falls back to plain text" } else { "" };
            out.push(format!("{}: {}{}", server, mode, fallback));
        }
    }
    out.join("; ")
}

/// Name Resolution Policy Table: names sent to other DNS servers (DirectAccess, VPNs).
fn dns_policy_rules(out: &mut Vec<SysItem>) {
    for (base, label) in [
        (r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig", "DNS policy rule (Group Policy)"),
        (r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig", "DNS policy rule"),
    ] {
        let Some(k) = RegKey::open_path(base) else { continue };
        for sub in k.subkeys() {
            let Some(r) = k.open_sub(&sub) else { continue };
            let names = match r.raw("Name") {
                Some((win::REG_MULTI_SZ, d)) => win::utf16_multi(&d),
                Some((t, d)) => vec![win::reg_data_to_string(t, &d)],
                None => Vec::new(),
            };
            let names: Vec<&str> = names.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
            let namespace = if names.is_empty() { sub.clone() } else { names.join(", ") };
            let mut it = item("network", &[label, &namespace]);
            for (prop, value) in [
                ("DNS servers", "GenericDNSServers"),
                ("DirectAccess DNS servers", "DirectAccessDNSServers"),
                ("Display name", "DisplayName"),
                ("Comment", "Comment"),
            ] {
                it.set(prop, r.string(value).unwrap_or_default());
            }
            out.push(it);
        }
    }
}

fn dns_over_https(out: &mut Vec<SysItem>) {
    let policy = dword(r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "DoHPolicy");
    let auto = dword(r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", "EnableAutoDoh");
    if policy.is_none() && auto.is_none() {
        return;
    }
    let mut it = item("network", &["DNS over HTTPS"]);
    let policy = policy.map(|v| match v {
        1 => "prohibited".into(),
        2 => "allowed".into(),
        3 => "required".into(),
        n => format!("unknown ({})", n),
    });
    it.set("Group Policy", policy.unwrap_or_default());
    it.set("Automatic upgrade", auto.map(enabled_setting).unwrap_or_default());
    out.push(it);
}

/// Folders shared by the Server service (the administrative shares C$, ADMIN$... are not stored).
fn shares(out: &mut Vec<SysItem>) {
    let Some(k) = RegKey::open_path(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares") else { return };
    for (name, t, data) in k.values() {
        let lines = if t == win::REG_MULTI_SZ { win::utf16_multi(&data) } else { Vec::new() };
        let field = |f: &str| {
            lines
                .iter()
                .find_map(|l| {
                    l.split_once('=').filter(|(k, _)| k.eq_ignore_ascii_case(f)).map(|(_, v)| v.trim().to_string())
                })
                .unwrap_or_default()
        };
        let mut it = item("network", &["Shared folder", &name]);
        it.set("Folder", field("Path"));
        it.set("Remark", field("Remark"));
        let max = field("MaxUses");
        if max != "4294967295" {
            it.set("Max users", max);
        }
        let kind = match field("Type").as_str() {
            "" | "0" => String::new(),
            "1" => "printer".into(),
            "3" => "IPC".into(),
            t => format!("type {}", t),
        };
        it.set("Type", kind);
        out.push(it);
    }
}

// ---------------------------------------------------------------------------------------------
// Windows updates
// ---------------------------------------------------------------------------------------------

/// The "updates" category: one item per update (KB number), the way Get-HotFix lists them, plus
/// the superseded ones and those waiting for a restart.
pub fn updates() -> Vec<SysItem> {
    const PACKAGES: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
    let Some(base) = RegKey::open_path(PACKAGES) else { return Vec::new() };
    let manifests = format!(r"{}\servicing\Packages", win::windows_dir());
    // KB -> (rank of the state, install time, item)
    let mut best: BTreeMap<String, (u32, u64, SysItem)> = BTreeMap::new();
    // Thousands of packages: only the updates ("Package_for_KB...", "Package_for_RollupFix...")
    for name in
        base.subkeys().into_iter().filter(|n| n.get(..12).is_some_and(|p| p.eq_ignore_ascii_case("Package_for_")))
    {
        let Some(k) = base.open_sub(&name) else { continue };
        if k.dword("Visibility") != Some(1) {
            continue;
        }
        let Some((state, rank)) = package_state(k.dword("CurrentState").unwrap_or(0)) else { continue };
        // The <package> element of its manifest has the KB number and the kind of update
        let head = k.string("InstallName").map(|f| manifest_head(&format!(r"{}\{}", manifests, f))).unwrap_or_default();
        let family = name.split('~').next().unwrap_or(&name).to_string();
        let kb = kb_number(&name)
            .or_else(|| xml_attr(&head, "identifier").and_then(|s| kb_number(&s)))
            .or_else(|| k.string("InstallLocation").and_then(|s| kb_number(&s)));
        let time = match (k.dword("InstallTimeHigh"), k.dword("InstallTimeLow")) {
            (Some(h), Some(l)) => ((h as u64) << 32) | l as u64,
            _ => 0,
        };
        let key = kb.unwrap_or_else(|| family.clone());
        let mut it = SysItem::new("updates", key.as_str());
        // The manifests of cumulative updates are not always on disk: what the family tells first
        let description = family_label(&family).map(String::from).or_else(|| xml_attr(&head, "releaseType"));
        it.set("Description", description.unwrap_or_else(|| "Update".into()));
        it.set("Installed on", install_date(time));
        it.set("State", state);
        it.set("Package", name.as_str());
        // Several versions of a package: the one installed
        let id = key.to_uppercase();
        if best.get(&id).is_none_or(|(r, t, _)| (rank, time) > (*r, *t)) {
            best.insert(id, (rank, time, it));
        }
    }
    best.into_values().map(|(_, _, it)| it).collect()
}

/// Component Based Servicing CurrentState: (text, rank among versions of a package), None for
/// packages that are not installed (absent, staged...).
fn package_state(v: u32) -> Option<(&'static str, u32)> {
    Some(match v {
        0x70 | 0x80 => ("installed", 4),
        0x60 => ("install pending", 3),
        0x65 => ("partially installed", 3),
        0x05 => ("uninstall pending", 2),
        0x50 => ("superseded", 1),
        _ => return None,
    })
}

/// The kind of update of the package families Windows Update installs every month.
fn family_label(family: &str) -> Option<&'static str> {
    let f = family.to_lowercase();
    if f.contains("rollupfix") {
        Some("Cumulative update")
    } else if f.contains("servicingstack") {
        Some("Servicing stack update")
    } else if f.contains("dotnetrollup") {
        Some(".NET Framework cumulative update")
    } else {
        None
    }
}

/// "2026-12-16" (local time), "" when unknown.
fn install_date(ft: u64) -> String {
    match (ft != 0).then(|| win::local_time(ft)).flatten() {
        Some(t) => format!("{:04}-{:02}-{:02}", t.wYear, t.wMonth, t.wDay),
        None => String::new(),
    }
}

/// The <package ...> element at the start of a package manifest (.mum), "" when unreadable.
fn manifest_head(path: &str) -> String {
    let mut buf = Vec::new();
    if std::fs::File::open(path).and_then(|f| f.take(8192).read_to_end(&mut buf)).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let Some(i) = text.find("<package ") else { return String::new() };
    let rest = &text[i..];
    rest[..rest.find('>').unwrap_or(rest.len())].to_string()
}

fn xml_attr(element: &str, name: &str) -> Option<String> {
    let pat = format!(" {}=\"", name);
    let i = element.find(&pat)? + pat.len();
    let end = element[i..].find('"')?;
    Some(element[i..i + end].trim().to_string()).filter(|s| !s.is_empty())
}

/// The first "KB" followed by at least 6 digits that does not continue a word: "KB5034441".
fn kb_number(s: &str) -> Option<String> {
    let b = s.as_bytes();
    (0..b.len().saturating_sub(2)).find_map(|i| {
        let starts = b[i].eq_ignore_ascii_case(&b'K')
            && b[i + 1].eq_ignore_ascii_case(&b'B')
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric());
        let digits: String =
            if starts { s[i + 2..].chars().take_while(|c| c.is_ascii_digit()).collect() } else { String::new() };
        (digits.len() >= 6).then(|| format!("KB{}", digits))
    })
}

// ---------------------------------------------------------------------------------------------
// Points of interest and undo
// ---------------------------------------------------------------------------------------------

/// The first part of an item key ("Proxy" in "Proxy > Current user").
fn head(key: &str) -> &str {
    key.split(SEP).next().unwrap_or(key)
}

/// Point of interest in a comparison or the live monitor (see compare::classify).
pub fn change_reason(c: &Change) -> Option<&'static str> {
    if c.noise {
        return None;
    }
    let (old, new) = (c.old_item.as_ref(), c.new_item.as_ref());
    let was = |name: &str| value(old, name);
    let now = |name: &str| value(new, name);
    let changed = |name: &str| was(name) != now(name);
    let kind = head(&c.path);
    match (c.category.as_str(), c.kind) {
        ("protection", ChangeKind::Modified) => {
            if was("State").is_some_and(is_on) && now("State").is_some_and(|s| !is_on(s)) {
                Some(PROTECTION_OFF)
            } else if was("Setting").is_some_and(is_on) && now("Setting").is_some_and(|s| s.starts_with(OFF)) {
                Some(PROTECTION_SET_OFF)
            } else if now("Inbound connections") == Some("allowed") && changed("Inbound connections") {
                Some(FIREWALL_OPEN)
            } else {
                None
            }
        }
        ("protection", ChangeKind::Deleted) => (matches!(kind, "Antivirus" | "Antispyware" | "Firewall")
            && was("State").is_some_and(is_on))
        .then_some(PRODUCT_GONE),
        ("network", ChangeKind::Added | ChangeKind::Modified) => match kind {
            "Proxy"
                if now("Use a proxy server") == Some(ON)
                    && (was("Use a proxy server") != Some(ON) || changed("Proxy server")) =>
            {
                Some(PROXY_ON)
            }
            "Proxy" => (now("Setup script").is_some() && changed("Setup script")).then_some(PROXY_SCRIPT),
            "Adapter" => (now("Static DNS servers").is_some_and(|v| v != "none") && changed("Static DNS servers"))
                .then_some(DNS_SET),
            _ if kind.starts_with("DNS policy rule") => Some(NRPT),
            "Shared folder" if c.kind == ChangeKind::Added => Some(SHARE_ADDED),
            "Shared folder" => changed("Folder").then_some(SHARE_MOVED),
            _ => None,
        },
        ("updates", ChangeKind::Deleted) => (was("State") == Some("installed")).then_some(UPDATE_REMOVED),
        ("updates", ChangeKind::Modified) => {
            let gone = now("State").is_some_and(|s| s != "installed" && s != "superseded");
            (was("State") == Some("installed") && gone).then_some(UPDATE_REMOVED)
        }
        _ => None,
    }
}

/// Point of interest in a security check (see rules::audit_reason): only clear-cut cases.
pub fn audit_reason(c: &Change) -> Option<&'static str> {
    let it = c.new_item.as_ref()?;
    let get = |name: &str| value(Some(it), name);
    let off = get("State") == Some(OFF);
    match (c.category.as_str(), head(&c.path)) {
        ("protection", "Windows Defender Firewall") => {
            (off && get("Other firewall") == Some("none")).then_some(FIREWALL_OFF)
        }
        ("protection", "Microsoft Defender") if off && get("Other antivirus") == Some("none") => {
            if c.path.ends_with("Real-time protection") {
                Some(NO_ANTIVIRUS)
            } else if c.path.ends_with("Tamper protection") {
                Some(TAMPER_OFF)
            } else {
                None
            }
        }
        ("network", "Proxy") => proxy_suspicion(it),
        _ => None,
    }
}

/// A proxy on this PC, at a public IP address, or a setup script in a local file.
fn proxy_suspicion(it: &SysItem) -> Option<&'static str> {
    if it.get("Use a proxy server") == Some(ON) {
        let hosts = proxy_hosts(it.get("Proxy server").unwrap_or(""));
        if hosts.iter().any(|h| is_loopback_host(h)) {
            return Some(PROXY_LOCAL);
        }
        if hosts.iter().any(|h| is_public_ip(h)) {
            return Some(PROXY_PUBLIC_IP);
        }
    }
    let script = it.get("Setup script").unwrap_or("").trim().to_lowercase();
    script.starts_with("file:").then_some(PROXY_FILE_SCRIPT)
}

/// The hosts of a proxy server setting: "host:port", "http=host:port;https=host:port",
/// "socks=[::1]:1080"...
fn proxy_hosts(spec: &str) -> Vec<String> {
    spec.split(|c: char| c == ';' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(|entry| {
            let e = entry.split_once('=').map_or(entry, |(_, v)| v);
            let e = e.split_once("://").map_or(e, |(_, v)| v).trim_end_matches('/');
            if let Some(rest) = e.strip_prefix('[') {
                rest.split(']').next().unwrap_or("").to_string()
            } else if e.matches(':').count() == 1 {
                e.split(':').next().unwrap_or("").to_string()
            } else {
                e.to_string()
            }
        })
        .filter(|h| !h.is_empty())
        .collect()
}

fn is_loopback_host(h: &str) -> bool {
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<Ipv4Addr>().is_ok_and(|a| a.is_loopback())
        || h.parse::<Ipv6Addr>().is_ok_and(|a| a.is_loopback())
}

fn is_public_ip(h: &str) -> bool {
    if let Ok(a) = h.parse::<Ipv4Addr>() {
        let o = a.octets();
        let shared = o[0] == 100 && (o[1] & 0xC0) == 64; // 100.64.0.0/10, carrier-grade NAT
        return !(a.is_private()
            || a.is_loopback()
            || a.is_link_local()
            || a.is_unspecified()
            || a.is_broadcast()
            || a.is_multicast()
            || shared);
    }
    // Global unicast: 2000::/3
    h.parse::<Ipv6Addr>().is_ok_and(|a| a.segments()[0] & 0xE000 == 0x2000)
}

/// What to do by hand to undo a change (these settings are not put back by the undo script).
pub fn undo_note(c: &Change) -> Option<String> {
    let what = match c.kind {
        ChangeKind::Added => "added",
        ChangeKind::Deleted => "deleted",
        ChangeKind::Modified => "changed",
    };
    let todo = match (c.category.as_str(), head(&c.path)) {
        ("protection", _) if c.kind == ChangeKind::Added => return None,
        ("protection", "Windows Defender Firewall") => "set it back in Windows Security > Firewall & network protection",
        ("protection", "BitLocker") => "set it back in Control Panel > BitLocker Drive Encryption",
        ("protection", _) => "set it back in Windows Security (or in the policy that sets it)",
        ("network", "Proxy") if c.path.contains("WinHTTP") => "set it back with netsh winhttp (an administrator command prompt)",
        ("network", "Proxy") => "set it back in Settings > Network & internet > Proxy",
        ("network", "Adapter") => "set its DNS servers back in Settings > Network & internet",
        ("network", "Shared folder") if c.kind == ChangeKind::Added => "stop sharing it in its properties (Sharing tab), or with net share NAME /delete",
        ("network", "Shared folder") => "share it again in the folder's properties (Sharing tab)",
        ("network", h) if h.starts_with("DNS policy rule") => {
            "see Get-DnsClientNrptRule, Add-DnsClientNrptRule and Remove-DnsClientNrptRule (or the Group Policy that sets it)"
        }
        ("network", _) => "set it back in Settings > Network & internet",
        ("updates", _) if c.kind == ChangeKind::Deleted => "install it again through Windows Update",
        _ => return None,
    };
    Some(format!("{}: {} was {}: {}", crate::rules::label(&c.category), c.path, what, todo))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compare::{diff_system, sys_change};
    use std::collections::BTreeSet;
    use std::time::Instant;

    fn it(category: &str, key: &str, props: &[(&str, &str)]) -> SysItem {
        let mut it = SysItem::new(category, key);
        for (k, v) in props {
            it.set(k, *v);
        }
        it
    }

    /// The one change between two lists, and its point of interest.
    fn reason(a: &[SysItem], b: &[SysItem]) -> Option<&'static str> {
        let mut changes = diff_system(a, b);
        assert_eq!(changes.len(), 1, "{:?}", changes.iter().map(|c| &c.path).collect::<Vec<_>>());
        let r = change_reason(&changes[0]);
        // The same through the comparison
        crate::compare::classify(&mut changes);
        assert_eq!((changes[0].sensitive, changes[0].reason.as_str()), (r.is_some(), r.unwrap_or("")));
        r
    }

    fn audit(item: SysItem) -> Option<&'static str> {
        let c = sys_change(&item, ChangeKind::Added);
        let r = audit_reason(&c);
        assert_eq!(crate::rules::audit_reason(&c), r);
        r
    }

    #[test]
    fn security_center_product_states() {
        // Windows Defender on and up to date, snoozed, a third-party product off and out of date
        assert_eq!((product_state(0x061100).as_str(), definitions(0x061100)), ("on", "up to date"));
        assert_eq!(product_state(0x062100), "snoozed");
        assert_eq!((product_state(0x040010).as_str(), definitions(0x040010)), ("off", "out of date"));
        assert_eq!(product_state(0x043000), "expired");
        let p = |name: &str, program: &str, state: u32| Product {
            kind: "Antivirus",
            name: name.into(),
            state,
            program: program.into(),
            id: String::new(),
        };
        let list = [
            p("Windows Defender", "windowsdefender://", 0x061100),
            p("Other AV", r"C:\av.exe", 0x041000),
            p("Old AV", "", 0x040000),
        ];
        assert_eq!(others(Some(&list), "Antivirus"), "Other AV");
        assert_eq!(others(Some(&list[..1]), "Antivirus"), "none");
        assert_eq!(others(None, "Antivirus"), UNREADABLE);
        assert_eq!(others(Some(&list), "Firewall"), "none");
    }

    #[test]
    fn connection_settings() {
        let mut d = vec![0x46, 0, 0, 0, 7, 0, 0, 0, 0x0B, 0, 0, 0];
        for s in ["127.0.0.1:8080", "<local>", ""] {
            d.extend((s.len() as u32).to_le_bytes());
            d.extend(s.as_bytes());
        }
        let c = parse_connection(&d).unwrap();
        assert_eq!(
            (c.flags, c.proxy.as_str(), c.bypass.as_str(), c.script.as_str()),
            (0x0B, "127.0.0.1:8080", "<local>", "")
        );
        // WinHTTP set to direct access
        let w = [0x18, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(parse_connection(&w), Some(Connection { flags: 1, ..Default::default() }));
        // Truncated data
        assert_eq!(parse_connection(&w[..6]), None);
        assert_eq!(parse_connection(&[0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 200, 0, 0, 0, b'x']).unwrap().proxy, "");
    }

    #[test]
    fn small_parsers() {
        assert_eq!(address_list("1.1.1.1,8.8.8.8"), ["1.1.1.1", "8.8.8.8"]);
        assert_eq!(address_list(" 10.0.0.1 10.0.0.2 "), ["10.0.0.1", "10.0.0.2"]);
        assert!(address_list("").is_empty());
        let mut v6 = vec![0u8; 16];
        v6[0] = 0x26;
        v6[1] = 0x06;
        v6[15] = 1;
        assert_eq!(ipv6_list(&v6), ["2606::1"]);
        assert_eq!(numbers("2 | 7"), [2, 7]);
        assert_eq!(kb_number("Package_for_KB5135000~31bf3856ad364e35~amd64~~26100.1.1"), Some("KB5135000".into()));
        assert_eq!(kb_number(r"C:\x\Windows10.0-EKB-KB5121794-V1.000-amd64fre.cab"), Some("KB5121794".into()));
        assert_eq!(kb_number("Package_for_RollupFix"), None);
        assert_eq!(kb_number("KB12"), None);
        let head = r#"<package identifier="KB5127694" applicabilityEvaluation="deep" releaseType="Security Update" restart="possible""#;
        assert_eq!(xml_attr(head, "identifier"), Some("KB5127694".into()));
        assert_eq!(xml_attr(head, "releaseType"), Some("Security Update".into()));
        assert_eq!(xml_attr(head, "permanence"), None);
        assert_eq!(package_state(0x70), Some(("installed", 4)));
        assert_eq!(package_state(0x40), None);
        assert_eq!(family_label("Package_for_ServicingStack_10248"), Some("Servicing stack update"));
        assert_eq!(family_label("Package_for_KB5135000"), None);
        assert_eq!(bitlocker_state(6), "on (locked)");
        assert_eq!(wmi_bool("True"), Some(true));
        assert_eq!(wmi_bool("0"), Some(false));
    }

    #[test]
    fn proxies_that_deserve_a_look() {
        let proxy = |server: &str, script: &str| {
            it(
                "network",
                "Proxy > Current user",
                &[("Use a proxy server", "on"), ("Proxy server", server), ("Setup script", script)],
            )
        };
        assert_eq!(audit(proxy("127.0.0.1:8888", "")), Some(PROXY_LOCAL));
        assert_eq!(audit(proxy("http=localhost:80;https=localhost:443", "")), Some(PROXY_LOCAL));
        assert_eq!(audit(proxy("socks=[::1]:1080", "")), Some(PROXY_LOCAL));
        assert_eq!(audit(proxy("203.0.113.9:3128", "")), Some(PROXY_PUBLIC_IP));
        assert_eq!(audit(proxy("proxy.corp.example:8080", "")), None);
        assert_eq!(audit(proxy("10.1.2.3:3128", "")), None);
        assert_eq!(audit(proxy("100.64.1.1:3128", "")), None);
        assert_eq!(audit(proxy("", "file://C:/x/proxy.pac")), Some(PROXY_FILE_SCRIPT));
        assert_eq!(audit(proxy("", "http://wpad.corp.example/wpad.dat")), None);
        // Not in use
        let off =
            it("network", "Proxy > Current user", &[("Use a proxy server", "off"), ("Proxy server", "127.0.0.1:8888")]);
        assert_eq!(audit(off), None);
    }

    #[test]
    fn check_points_of_interest() {
        let fw = |state: &str, other: &str| {
            it(
                "protection",
                "Windows Defender Firewall > Public network",
                &[("State", state), ("Other firewall", other)],
            )
        };
        assert_eq!(audit(fw("off", "none")), Some(FIREWALL_OFF));
        assert_eq!(audit(fw("off", "Other Firewall")), None);
        assert_eq!(audit(fw("off", UNREADABLE)), None);
        assert_eq!(audit(fw("on", "none")), None);
        let rtp = |state: &str, other: &str| {
            it(
                "protection",
                "Microsoft Defender > Real-time protection",
                &[("State", state), ("Other antivirus", other)],
            )
        };
        assert_eq!(audit(rtp("off", "none")), Some(NO_ANTIVIRUS));
        assert_eq!(audit(rtp("off", "Other AV")), None);
        assert_eq!(audit(rtp("on", "none")), None);
        let tamper = it(
            "protection",
            "Microsoft Defender > Tamper protection",
            &[("State", "off"), ("Other antivirus", "none")],
        );
        assert_eq!(audit(tamper), Some(TAMPER_OFF));
        // Off by default or in virtual machines: not flagged
        assert_eq!(audit(it("protection", "Secure Boot", &[("State", "off")])), None);
        assert_eq!(audit(it("protection", "Memory integrity", &[("State", "off")])), None);
        assert_eq!(audit(it("protection", "LSA protection", &[("State", "off")])), None);
    }

    #[test]
    fn comparison_points_of_interest() {
        let p = |key: &str, props: &[(&str, &str)]| vec![it("protection", key, props)];
        // A protection turned off, or set to turn off
        assert_eq!(
            reason(&p("Memory integrity", &[("State", "on")]), &p("Memory integrity", &[("State", "off")])),
            Some(PROTECTION_OFF)
        );
        assert_eq!(
            reason(&p("BitLocker > C:", &[("State", "on")]), &p("BitLocker > C:", &[("State", "suspended")])),
            Some(PROTECTION_OFF)
        );
        assert_eq!(
            reason(&p("BitLocker > D:", &[("State", "on")]), &p("BitLocker > D:", &[("State", "on (locked)")])),
            None
        );
        assert_eq!(
            reason(&p("Memory integrity", &[("State", "off")]), &p("Memory integrity", &[("State", "on")])),
            None
        );
        let lsa = |setting: &str| p("LSA protection", &[("State", "on"), ("Setting", setting)]);
        assert_eq!(reason(&lsa("on without UEFI lock"), &lsa("off (Group Policy)")), Some(PROTECTION_SET_OFF));
        // Read only by an administrator: no change
        let running = |v: &str| p("LSA protection", &[("State", "on"), ("Running", v)]);
        assert!(diff_system(&running("yes"), &running(UNREADABLE)).is_empty());
        let fw = |inbound: &str| {
            p("Windows Defender Firewall > Public network", &[("State", "on"), ("Inbound connections", inbound)])
        };
        assert_eq!(reason(&fw("blocked unless a rule allows them"), &fw("allowed")), Some(FIREWALL_OPEN));
        // A security product that was on is gone; one that was off is not worth a look
        let av = |state: &str| p("Antivirus > Other AV", &[("State", state)]);
        assert_eq!(reason(&av("on"), &[]), Some(PRODUCT_GONE));
        assert_eq!(reason(&av("off"), &[]), None);
        // The age of the definitions or another product alone: noise
        let defs = |d: &str| p("Antivirus > Other AV", &[("State", "on"), ("Definitions", d)]);
        let c = diff_system(&defs("up to date"), &defs("out of date"));
        assert!(c[0].noise && change_reason(&c[0]).is_none());

        let n = |key: &str, props: &[(&str, &str)]| vec![it("network", key, props)];
        let proxy =
            |on: &str, server: &str| n("Proxy > Current user", &[("Use a proxy server", on), ("Proxy server", server)]);
        assert_eq!(reason(&proxy("off", ""), &proxy("on", "proxy:8080")), Some(PROXY_ON));
        assert_eq!(reason(&proxy("on", "proxy:8080"), &proxy("on", "other:8080")), Some(PROXY_ON));
        assert_eq!(reason(&proxy("on", "proxy:8080"), &proxy("off", "proxy:8080")), None);
        assert_eq!(reason(&proxy("off", "a:1"), &proxy("off", "b:1")), None);
        let script = |s: &str| n("Proxy > Current user", &[("Use a proxy server", "off"), ("Setup script", s)]);
        assert_eq!(reason(&script(""), &script("http://x/proxy.pac")), Some(PROXY_SCRIPT));
        let dns = |fixed: &str, dhcp: &str| {
            n("Adapter > Ethernet", &[("Static DNS servers", fixed), ("DHCP DNS servers", dhcp)])
        };
        assert_eq!(reason(&dns("none", "192.0.2.1"), &dns("192.0.2.53", "192.0.2.1")), Some(DNS_SET));
        assert_eq!(reason(&dns("192.0.2.53", "192.0.2.1"), &dns("none", "192.0.2.1")), None);
        // Another network: DHCP gives other DNS servers
        let c = diff_system(&dns("none", "192.0.2.1"), &dns("none", "198.51.100.1"));
        assert!(c[0].noise && change_reason(&c[0]).is_none());
        // A VPN adapter comes and goes
        let mut vpn = it("network", "Adapter > VPN", &[("Static DNS servers", "10.0.0.53")]);
        vpn.noise = true;
        let c = diff_system(&[], &[vpn]);
        assert!(c[0].noise && change_reason(&c[0]).is_none());
        assert_eq!(reason(&[], &n("DNS policy rule > .corp.example", &[("DNS servers", "10.0.0.53")])), Some(NRPT));
        assert_eq!(reason(&[], &n("Shared folder > Data", &[("Folder", r"C:\Data")])), Some(SHARE_ADDED));
        assert_eq!(reason(&n("Shared folder > Data", &[("Folder", r"C:\Data")]), &[]), None);

        let u = |state: &str| vec![it("updates", "KB5000001", &[("State", state)])];
        assert_eq!(reason(&u("installed"), &[]), Some(UPDATE_REMOVED));
        assert_eq!(reason(&u("installed"), &u("uninstall pending")), Some(UPDATE_REMOVED));
        // Replaced by the next monthly update, then cleaned up
        assert_eq!(reason(&u("installed"), &u("superseded")), None);
        assert_eq!(reason(&u("superseded"), &[]), None);
        assert_eq!(reason(&[], &u("installed")), None);
    }

    #[test]
    fn undo_notes() {
        let c = sys_change(&it("network", "Shared folder > Data", &[("Folder", r"C:\Data")]), ChangeKind::Added);
        assert!(undo_note(&c)
            .unwrap()
            .starts_with("Network settings: Shared folder > Data was added: stop sharing it"));
        let c = sys_change(&it("updates", "KB5000001", &[("State", "installed")]), ChangeKind::Added);
        assert_eq!(undo_note(&c), None);
    }

    /// Get-HotFix (Win32_QuickFixEngineering) lists the updates installed on this PC: the same
    /// ones, read from the registry in a fraction of the time.
    #[test]
    fn updates_match_get_hotfix() {
        let t = Instant::now();
        let items = updates();
        let fast = t.elapsed();
        let t = Instant::now();
        let rows = wmi_rows(r"ROOT\CIMV2", &["SELECT HotFixID FROM Win32_QuickFixEngineering"], &["HotFixID"]).unwrap();
        let slow = t.elapsed();
        let hotfixes: BTreeSet<String> = rows[0]
            .iter()
            .filter_map(|r| r.get("HotFixID"))
            .map(|s| s.trim().to_uppercase())
            .filter(|s| s.starts_with("KB"))
            .collect();
        let installed: BTreeSet<String> =
            items.iter().filter(|i| i.get("State") == Some("installed")).map(|i| i.key.to_uppercase()).collect();
        println!(
            "{} updates from the registry in {:.1?}, {} from WMI in {:.1?}",
            items.len(),
            fast,
            hotfixes.len(),
            slow
        );
        for i in &items {
            println!("    {}: {:?}", i.key, i.props);
        }
        assert!(!hotfixes.is_empty());
        assert_eq!(installed, hotfixes);
    }

    /// The scans of this PC: fast, stable from one scan to the next, and the same through the
    /// system scanner.
    #[test]
    fn scans_of_this_pc() {
        for (category, scan) in
            [("protection", protections as fn() -> Vec<SysItem>), ("network", network), ("updates", updates)]
        {
            let t = Instant::now();
            let a = scan();
            let first = t.elapsed();
            let t = Instant::now();
            let b = scan();
            let second = t.elapsed();
            println!("{}: {} items in {:.1?}, then {:.1?}", category, a.len(), first, second);
            for i in a.iter().filter(|i| i.category != "network") {
                println!("    {}: {:?}", i.key, i.props);
            }
            assert!(a.iter().all(|i| i.category == category));
            let changes: Vec<String> =
                diff_system(&a, &b).iter().filter(|c| !c.noise).map(|c| format!("{} {}", c.path, c.summary)).collect();
            assert!(changes.is_empty(), "{:?}", changes);
            assert!(second.as_secs() < 3, "{} takes {:.1?}", category, second);
        }
        // The slow sources of the protections, read at the same time by a scan
        let time = |f: &dyn Fn()| {
            let t = Instant::now();
            f();
            t.elapsed()
        };
        println!(
            "Win32_DeviceGuard {:.1?}, Security Center {:.1?}, Microsoft Defender {:.1?}, BitLocker {:.1?}",
            time(&|| drop(device_guard())),
            time(&|| drop(security_center())),
            time(&|| drop(defender_status())),
            time(&|| drop(bitlocker_volumes()))
        );
        let prot = protections();
        let keys: BTreeSet<&str> = prot.iter().map(|i| i.key.as_str()).collect();
        for k in [
            "Secure Boot",
            "Memory integrity",
            "LSA protection",
            "Windows Defender Firewall > Public network",
            "Microsoft Defender > Real-time protection",
            "SmartScreen > Apps and files",
        ] {
            assert!(keys.contains(k), "no {}", k);
        }
        assert!(prot.iter().all(|i| i.get("State").is_some()), "a protection without a state");
        let net = network();
        assert!(net.iter().any(|i| i.key == "Proxy > Current user"));
        println!("network: {:?}", net.iter().map(|i| head(&i.key)).collect::<BTreeSet<_>>());
        // Through the system scanner, in display order
        let all = super::super::system::scan_categories(
            &["network", "updates", "protection"],
            &crate::model::ScanProgress::new(),
        );
        let cats: Vec<&str> = all.iter().map(|i| i.category.as_str()).collect();
        let mut sorted = cats.clone();
        sorted.dedup();
        assert_eq!(sorted, ["updates", "protection", "network"]);
    }
}
