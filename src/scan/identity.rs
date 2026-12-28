//! Identifiers, read locally. One system item per value, so history follows the
//! named slot (e.g. Windows > Machine GUID) when its contents change.
//! No product keys, credentials, cookies, account tokens or private key material.

mod apps;
mod extra;
mod firmware;
mod hardware;
mod nvidia;
mod settings;
mod signals;
mod tpm;

use crate::model::{RegKeyRecord, ScanProgress, SnapshotHeader, SysItem, SEP, UNREADABLE};
use crate::win::{self, RegKey};
use windows_sys::Win32::NetworkManagement::NetManagement::{NetFreeAadJoinInformation, NetGetAadJoinInformation};

pub use apps::application_ids;
pub(crate) use signals::session_context;

const INSTALL: &str = "Windows installation. A clean install can replace it. Restoring an image can preserve it.";
const USER: &str = "User profile. A new profile can replace it. Signing in or restoring settings can bring it back.";
const SERVICE: &str = "Service or organization. Rejoining or signing in again may restore the same ID.";
const PART: &str = "Hardware or firmware. Reinstalling Windows usually leaves it intact. Vendors may reuse values.";
const APP: &str = "Application data. It can survive uninstalling the app, backups or profile sync.";
const DEVICE: &str = "Device or driver. Windows can rebuild this from the hardware and its connection.";
const VOLUME: &str = "Storage layout. Formatting or repartitioning can replace it. Disk images can preserve it.";
const NAME: &str = "Configurable name. The same name can be used again after a reset.";
const ACCOUNT: &str = "Account. A recreated local account usually gets a new SID. Directory accounts can retain theirs.";
pub const MISSING: &str = "(not present)";
pub const GDID: &str = "Global Device ID (GDID)";
const STORE_ACCOUNT: &str = "Store primary web account ID";
const PRODUCT_CONTENT: &str = "OS product content ID";
const AUTOPILOT_TENANT: &str = "Autopilot tenant ID";
const AUTOPILOT_DOMAIN: &str = "Autopilot tenant domain";
const DISK_ADAPTER: &str = "Storage adapter serial number";
const PARTITION_TYPE: &str = "GPT partition type GUID";
const MONITOR_VENDOR: &str = "Monitor manufacturer ID";
const INTERFACE_LUID: &str = "Interface LUID";
const INTERFACE_INDEX: &str = "Interface index";
const APP_SQM_USER: &str = "Application SQM user ID";
const BOARD_SKU: &str = "Motherboard SKU";
const NVIDIA_UUID: &str = "NVIDIA GPU UUID";
const GATEWAY: &str = "Default gateway";
const ARP_ENTRY: &str = "ARP cache entry";
const EK_HASH: &str = "TPM EK public key hash";
const EK_SOURCE: &str = "TPM EK certificate source";
const EK_ISSUER: &str = "TPM EK certificate issuer";
const EK_SERIAL: &str = "TPM EK certificate serial number";
const EK_THUMBPRINT: &str = "TPM EK certificate thumbprint";
const REVISION: u32 = 5;
const V4_FIELDS: &[&str] = &[
    BOARD_SKU,
    NVIDIA_UUID,
    GATEWAY,
    ARP_ENTRY,
    EK_HASH,
    EK_SOURCE,
    EK_ISSUER,
    EK_SERIAL,
    EK_THUMBPRINT,
];

// History can be asked about a slot by name alone, before it has seen a row.
pub(crate) fn introduced(label: &str) -> Option<u32> {
    if signals::introduced(label) {
        return Some(5);
    }
    if V4_FIELDS.iter().any(|field| label.eq_ignore_ascii_case(field)) {
        return Some(4);
    }
    [
        GDID,
        STORE_ACCOUNT,
        PRODUCT_CONTENT,
        AUTOPILOT_TENANT,
        AUTOPILOT_DOMAIN,
        DISK_ADAPTER,
        PARTITION_TYPE,
        MONITOR_VENDOR,
        INTERFACE_LUID,
        INTERFACE_INDEX,
        APP_SQM_USER,
    ]
    .iter()
    .any(|field| label.eq_ignore_ascii_case(field))
    .then_some(3)
}

/// Source and context can contain a user name, device serial, etc. They stay
/// local along with the value. Only use fixed labels for Scope and Identifier.
fn item(scope: &str, label: &str, context: &str, value: &str, source: &str, persistence: &str, purpose: &str) -> SysItem {
    let category = if scope == "Applications" { "appids" } else { "identity" };
    let mut key = format!("{scope}{SEP}{label}");
    if !context.is_empty() {
        key.push_str(SEP);
        key.push_str(context);
    }
    let mut it = SysItem::new(category, key);
    it.set("Scope", scope);
    it.set("Identifier", label);
    it.set("Context", context);
    it.set("Value", if value.trim().is_empty() { UNREADABLE } else { value });
    it.set("Source", source);
    it.set("Persistence", persistence);
    it.set("Purpose", purpose);
    if let Some(revision) = introduced(label) {
        it.set("Introduced", revision.to_string());
    }
    it
}

/// Changes to the catalog are independent of the snapshot and portable file
/// formats. Mark new sources so an earlier baseline cannot report false additions.
pub(super) fn extended(mut it: SysItem) -> SysItem {
    if it.get("Introduced").is_none() {
        it.set("Introduced", "2");
    }
    it
}

/// Mark incomplete enumerations so that a comparison won't announce that
/// every device of a failed provider disappeared.
fn failed(scope: &str, provider: &str) -> SysItem {
    let mut it = item(scope, "Source unavailable", provider, UNREADABLE, provider, "", "The source could not be read completely.");
    it.set("Incomplete", provider);
    it
}

pub(super) fn scan_failure(category: &str) -> SysItem {
    failed(if category == "appids" { "Applications" } else { "Windows" }, category)
}

struct Field {
    scope: &'static str,
    label: &'static str,
    key: &'static str,
    name: &'static str,
    persistence: &'static str,
    purpose: &'static str,
}

const fn field(
    scope: &'static str,
    label: &'static str,
    key: &'static str,
    name: &'static str,
    persistence: &'static str,
    purpose: &'static str,
) -> Field {
    Field { scope, label, key, name, persistence, purpose }
}

const SQM: &str = r"HKLM\SOFTWARE\Microsoft\SQMClient";
const UPDATE: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate";
const CURRENT: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const AD: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo";
const DIAG: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack";
const TCP: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
const PROFILE: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles";
const ENROLLMENTS: &str = r"HKLM\SOFTWARE\Microsoft\Enrollments";
const TENANTS: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\TenantInfo";
const DEVICE_LID: &str = r"HKCU\Software\Microsoft\IdentityCRL\ExtendedProperties";
const AUTOPILOT: &str = r"HKLM\SOFTWARE\Microsoft\Provisioning\Diagnostics\Autopilot";
const FIELDS: &[Field] = &[
    field("Windows", "Device ID", SQM, "MachineId", INSTALL, "Device ID shown in Windows Settings on supported builds (SQM MachineId)."),
    field(
        "Windows",
        "Machine GUID",
        r"HKLM\SOFTWARE\Microsoft\Cryptography",
        "MachineGuid",
        INSTALL,
        "Identifies this Windows installation to software.",
    ),
    field("Windows", "Product ID", CURRENT, "ProductId", INSTALL, "Windows product identifier. This is separate from the activation key."),
    field(
        "Windows",
        PRODUCT_CONTENT,
        r"HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions",
        "OSProductContentId",
        "Windows product metadata. Multiple installations can share it.",
        "Product content GUID recorded by Windows under ProductOptions.",
    ),
    field("Windows", "Build GUID", CURRENT, "BuildGUID", INSTALL, "Windows build, shared by many installations."),
    field("Windows", "Registered owner", CURRENT, "RegisteredOwner", NAME, "Owner name recorded during setup."),
    field("Windows", "Registered organization", CURRENT, "RegisteredOrganization", NAME, "Organization recorded during setup."),
    field("Windows", "Windows Update trace ID", UPDATE, "TraceId", INSTALL, "Identifier recorded by the local Windows Update client."),
    field("Windows", "Windows Update client ID", UPDATE, "SusClientId", INSTALL, "Client identity used by Windows Update and WSUS."),
    field("Windows", "Windows Update account domain SID", UPDATE, "AccountDomainSid", INSTALL, "Account domain recorded by Windows Update."),
    field("Windows", "Windows Update ping ID", UPDATE, "PingID", INSTALL, "Windows Update client registration."),
    field("Windows", "Windows Update client GUID", UPDATE, "ComputerID", INSTALL, "Computer ID recorded by Windows Update."),
    field(
        "Windows",
        "System hardware ID",
        r"HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation",
        "ComputerHardwareId",
        PART,
        "Hardware configuration identifier. Computers of the same model can share it.",
    ),
    field(
        "Windows",
        "Computer hardware IDs",
        r"HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation",
        "ComputerHardwareIds",
        PART,
        "Model identifiers Windows uses for hardware targeting.",
    ),
    field(
        "Windows",
        "Hardware configuration ID",
        r"HKLM\SYSTEM\HardwareConfig",
        "LastConfig",
        INSTALL,
        "Last hardware configuration selected by Windows.",
    ),
    field(
        "Windows",
        "System product name",
        r"HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation",
        "SystemProductName",
        PART,
        "System product or model. Usually shared.",
    ),
    field(
        "Windows",
        "Windows Media Player client ID",
        r"HKCU\Software\Microsoft\MediaPlayer\Player\Settings",
        "Client ID",
        USER,
        "Client identifier saved by Windows Media Player.",
    ),
    field(
        "Privacy",
        "Advertising ID",
        AD,
        "Id",
        USER,
        "Per-user advertising identifier when stored. Its presence does not establish that an app can use it.",
    ),
    field("Privacy", "Advertising ID enabled", AD, "Enabled", USER, "Local advertising preference (0 off, 1 on). Policies can override it."),
    field(
        "Privacy",
        "SQM user ID",
        r"HKCU\Software\Microsoft\SQMClient",
        "UserId",
        USER,
        "User identifier recorded by Software Quality Metrics.",
    ),
    field("Privacy", "Diagnostics device ID", DIAG, "DeviceId", INSTALL, "Device ID recorded by the diagnostic service."),
    field("Privacy", "Diagnostics client ID", DIAG, "DeviceClientId", INSTALL, "Client ID recorded by the diagnostic service."),
    field("Privacy", "Diagnostics service ID", DIAG, "DiagTrackId", INSTALL, "Identifier recorded in the local diagnostic service settings."),
    field(
        "Privacy",
        "Windows Error Reporting machine ID",
        r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting",
        "MachineID",
        INSTALL,
        "Machine ID stored in Windows Error Reporting settings.",
    ),
    field(
        "Microsoft",
        GDID,
        DEVICE_LID,
        "LID",
        "Installation and account context. A Windows reinstall or a change of profile can give a different value.",
        "Candidate for Microsoft's GlobalDeviceId, derived from the current user's device LID. DeltaScope cannot confirm the ID used by a Microsoft service.",
    ),
    field(
        "Microsoft",
        STORE_ACCOUNT,
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Store",
        "PrimaryWebAccountId",
        SERVICE,
        "Account reference in the current user's Microsoft Store settings. It can differ from the Store device ID.",
    ),
    field(
        "Microsoft",
        AUTOPILOT_TENANT,
        AUTOPILOT,
        "CloudAssignedTenantId",
        SERVICE,
        "Organization identifier in the local Windows Autopilot diagnostics, when assigned.",
    ),
    field(
        "Microsoft",
        AUTOPILOT_DOMAIN,
        AUTOPILOT,
        "CloudAssignedTenantDomain",
        SERVICE,
        "Tenant domain recorded by Windows Autopilot. A blank entry is normal on a personal PC.",
    ),
    field(
        "Microsoft",
        "Microsoft account CID",
        r"HKCU\Software\Microsoft\IdentityCRL\XboxLive",
        "CID",
        SERVICE,
        "Account identifier saved by Windows for Xbox services.",
    ),
    field("Microsoft", "OneDrive CID", r"HKCU\Software\Microsoft\OneDrive", "CID", SERVICE, "Account identifier recorded by OneDrive."),
    field(
        "Microsoft",
        "Store device ID",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Store",
        "DeviceId",
        SERVICE,
        "Device identifier in Store settings.",
    ),
    field(
        "Microsoft",
        "Office client ID",
        r"HKCU\Software\Microsoft\Office\16.0\Common",
        "ClientId",
        USER,
        "Client identifier stored in the Office profile.",
    ),
    field("Network", "DNS host name", TCP, "Hostname", NAME, "Name used by the local TCP/IP stack."),
    field("Network", "DNS domain", TCP, "Domain", NAME, "Primary domain suffix used by the local TCP/IP stack."),
    field(
        "Network",
        "DHCPv6 DUID",
        r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters",
        "Dhcpv6DUID",
        INSTALL,
        "DHCPv6 unique identifier presented to DHCP servers.",
    ),
    field(
        "Network",
        "DHCPv6 DUID timestamp",
        r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters",
        "Dhcpv6DUIDTime",
        INSTALL,
        "Timestamp associated with generation of the DHCPv6 identifier.",
    ),
];

/// CurrentControlSet is a link. Snapshots and ETW name the underlying ControlSetNNN.
fn control_set(path: &str) -> std::borrow::Cow<'_, str> {
    let prefix = r"HKLM\SYSTEM\ControlSet";
    if path.get(..prefix.len()).is_some_and(|s| s.eq_ignore_ascii_case(prefix))
        && path.get(prefix.len()..prefix.len() + 3).is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        && path.as_bytes().get(prefix.len() + 3) == Some(&b'\\')
    {
        return format!(r"HKLM\SYSTEM\CurrentControlSet{}", &path[prefix.len() + 3..]).into();
    }
    path.into()
}

fn fields() -> impl Iterator<Item = &'static Field> {
    FIELDS.iter().chain(signals::REGISTRY)
}

/// Search only the fixed catalog names when the inventory is masked.
pub(crate) fn matches_alias(label: &str, search: &str) -> bool {
    match (label, search) {
        (signals::DESKTOP_ID, "ant-did")
        | (signals::CLI_ID, "userid")
        | ("TPM EK public key", "ekpub" | "pcp_ekpub")
        | ("TPM SRK public key", "srkpub" | "pcp_srkpub") => true,
        _ => fields().any(|f| f.label == label && f.name.eq_ignore_ascii_case(search)),
    }
}

fn matching_field(key: &str, name: &str) -> Option<&'static Field> {
    fields().find(|f| f.name.eq_ignore_ascii_case(name) && f.key.eq_ignore_ascii_case(key))
}

// A general registry comparison can also contain loaded hives under HKU.
// Recognize their per-user field names for redaction only. Never substitute
// another profile's value into the current user's inventory.
fn label_key(path: &str) -> std::borrow::Cow<'_, str> {
    if let Some((root, subkey)) = path.split_once('\\') {
        if root.eq_ignore_ascii_case("HKEY_CURRENT_USER") {
            return format!(r"HKCU\{subkey}").into();
        }
        if root.eq_ignore_ascii_case("HKU") || root.eq_ignore_ascii_case("HKEY_USERS") {
            if let Some((_, rest)) = subkey.split_once('\\') {
                return format!(r"HKCU\{rest}").into();
            }
        }
    }
    control_set(path)
}

/// Label only. A successful ETW query does not prove that the ID was sent anywhere.
pub fn registry_label(path: &str, name: &str) -> Option<&'static str> {
    let key = label_key(path);
    if let Some(f) = matching_field(&key, name) {
        return Some(f.label);
    }
    if name.eq_ignore_ascii_case("HwProfileGuid") && below(&key, PROFILE) {
        return Some("Hardware profile GUID");
    }
    if name.eq_ignore_ascii_case("ComputerName")
        && [
            r"HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName",
            r"HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName",
        ]
        .iter()
        .any(|k| key.eq_ignore_ascii_case(k))
    {
        return Some("Device name");
    }
    if below(&key, ENROLLMENTS) && ["EntDMID", "AADTenantID", "AADDeviceID"].iter().any(|s| s.eq_ignore_ascii_case(name)) {
        return Some("MDM identifier");
    }
    apps::registry_label(&key, name).map(|_| "Possible application ID")
}

/// ETW sometimes gives a value name with no resolvable key. Never treat a
/// name alone as an exact match, or use these hints for writer attribution.
pub(crate) fn registry_hint(name: &str) -> Option<&'static str> {
    [
        "MachineGuid",
        "MachineId",
        "HwProfileGuid",
        "ProductId",
        "InstallDate",
        "InstallTime",
        "BootId",
        "SusClientId",
        "ComputerHardwareId",
        "ComputerHardwareIds",
        "PrimaryWebAccountId",
        "Dhcpv6DUID",
    ]
    .into_iter()
    .find(|v| v.eq_ignore_ascii_case(name))
}

/// A denied open says nothing about which of the key's values was sought.
pub(crate) fn key_label(path: &str) -> Option<&'static str> {
    let path = label_key(path);
    if path.eq_ignore_ascii_case(CURRENT) {
        return Some("Windows installation key");
    }
    if below(&path, PROFILE) {
        return Some("Hardware profile key");
    }
    if path.eq_ignore_ascii_case(SQM) {
        return Some("SQM key");
    }
    if path.eq_ignore_ascii_case(DEVICE_LID) {
        return Some("IdentityCRL key");
    }
    fields()
        .any(|f| f.key.eq_ignore_ascii_case(&path))
        .then_some("Key containing identifier settings")
}

fn below(key: &str, root: &str) -> bool {
    key.get(..root.len()).is_some_and(|p| p.eq_ignore_ascii_case(root)) && key.as_bytes().get(root.len()) == Some(&b'\\')
}

/// Keep access denied distinct from a missing optional setting, and bound
/// memory even for values in writable user keys.
fn read_field(f: &Field) -> SysItem {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{RegGetValueW, RRF_NOEXPAND, RRF_RT_ANY, RRF_SUBKEY_WOW6464KEY};
    let (root, sub) = win::split_reg_path(f.key).expect("known registry hive");
    let mut data = [0u8; 8192];
    let (mut t, mut n) = (0u32, data.len() as u32);
    let rc = unsafe {
        RegGetValueW(
            root,
            win::wide(sub).as_ptr(),
            win::wide(f.name).as_ptr(),
            RRF_RT_ANY | RRF_NOEXPAND | RRF_SUBKEY_WOW6464KEY,
            &mut t,
            data.as_mut_ptr().cast(),
            &mut n,
        )
    };
    match rc {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => registry_item(f, None),
        ERROR_SUCCESS => registry_item(f, Some((t, &data[..n as usize]))),
        _ => registry_item(f, Some((0, &[]))),
    }
}

// Microsoft documents g:<decimal> in Windows Update reports. The mapping from
// the per-user LID is inferred. Accept only the observed device PUID class.
// In particular, never turn a user/account PUID or an arbitrary GUID into a GDID.
fn gdid_candidate(lid: &str) -> Option<String> {
    if lid.len() != 16 || !lid.starts_with("0018") || !lid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let number = u64::from_str_radix(lid, 16).ok()?;
    Some(format!("g:{number}"))
}

fn checked_identifier(label: &str, ty: u32, data: &[u8]) -> Option<String> {
    if ty != win::REG_SZ || !data.len().is_multiple_of(2) || data.len() > 80 {
        return None;
    }
    let text = win::utf16_bytes(data);
    if text.is_empty() {
        return Some(MISSING.into());
    }
    if label == GDID {
        return gdid_candidate(&text);
    }
    let account_id = label == STORE_ACCOUNT && text.len() == 16 && text.bytes().all(|b| b.is_ascii_hexdigit());
    ((account_id || guid_shape(&text)) && hardware::clean(&text).is_some()).then_some(text)
}

fn registry_item(f: &Field, data: Option<(u32, &[u8])>) -> SysItem {
    let value = match data {
        Some((t, d)) if matches!(f.name, "InstallDate" | "InstallTime" | "BootId") => {
            signals::number(f.name, t, d).unwrap_or_else(|| UNREADABLE.into())
        }
        Some((t, d)) if matches!(f.label, GDID | STORE_ACCOUNT | PRODUCT_CONTENT | AUTOPILOT_TENANT) && !d.is_empty() => {
            checked_identifier(f.label, t, d).unwrap_or_else(|| UNREADABLE.into())
        }
        Some((t, d)) if !d.is_empty() && d.len() <= 8192 => win::reg_data_to_string(t, d),
        Some(_) => UNREADABLE.to_string(),
        None => MISSING.to_string(),
    };
    let value = if value.trim().is_empty() { MISSING } else { &value };
    let mut it = item(f.scope, f.label, "", value, &format!(r"{}\{}", f.key, f.name), f.persistence, f.purpose);
    if f.label == GDID && !matches!(value, MISSING | UNREADABLE) {
        it.set("Evidence", "Candidate");
    }
    it
}

fn basic(out: &mut Vec<SysItem>, pc: &str, user: &str) {
    out.push(item("Windows", "Device name", "", pc, "Computer name", NAME, "The name of this PC when it was scanned."));
    out.push(item("User", "Account name", "", user, "Process account", NAME, "Account that ran DeltaScope."));
}

fn accounts(out: &mut Vec<SysItem>, accounts: &[SysItem]) {
    for a in accounts.iter().filter(|a| a.category == "accounts") {
        let Some(sid) = a.get("SID") else { continue };
        let group = a.key.starts_with("Group: ");
        let label = if group { "Local group SID" } else { "Local user SID" };
        let context = a.key.split_once(": ").map_or(a.key.as_str(), |(_, s)| s);
        out.push(item(
            "User",
            label,
            context,
            sid,
            "Local accounts and groups",
            ACCOUNT,
            "Security identifier used in Windows access lists. Built-in groups can share a SID across PCs.",
        ));
    }
}

fn registrations(out: &mut Vec<SysItem>) {
    let mut join = std::ptr::null_mut();
    // NetGetAadJoinInformation returns a null pointer on success when there is no join.
    unsafe {
        let hr = NetGetAadJoinInformation(std::ptr::null(), &mut join);
        let empty = if hr < 0 { UNREADABLE } else { MISSING };
        let info = join.as_ref();
        for (label, field, value) in [
            ("Entra device ID", "pszDeviceId", info.map(|i| i.pszDeviceId)),
            ("Entra tenant ID", "pszTenantId", info.map(|i| i.pszTenantId)),
            ("Entra identity provider domain", "pszIdpDomain", info.map(|i| i.pszIdpDomain)),
        ] {
            let v = value.map(|s| win::from_wide_ptr(s)).filter(|s| !s.is_empty());
            out.push(item(
                "Microsoft",
                label,
                "",
                v.as_deref().unwrap_or(empty),
                &format!("NetGetAadJoinInformation / {field}"),
                SERVICE,
                "Default Microsoft Entra join or workplace registration visible to this account.",
            ));
        }
        if !join.is_null() {
            NetFreeAadJoinInformation(join);
        }
    }
    for (root, label) in [(TENANTS, "Registered tenant ID"), (ENROLLMENTS, "Windows enrollment record ID")] {
        let Some(k) = RegKey::open_path(root) else { continue };
        for sub in k.subkeys().into_iter().filter(|s| guid_shape(s)) {
            let Some(entry) = k.open_sub(&sub) else { continue };
            if root == ENROLLMENTS && entry.string("ProviderID").is_none() && entry.dword("EnrollmentType").is_none() {
                continue;
            }
            let source = format!(r"{root}\{sub}");
            let context = format!("Registration {}", short_key(&sub));
            out.push(item(
                "Microsoft",
                label,
                &context,
                &sub,
                &source,
                SERVICE,
                "Local registration record. Windows creates some for built-in providers. An entry alone does not mean the PC is managed.",
            ));
            for (name, what) in [
                ("AADTenantID", "Enrollment tenant ID"),
                ("AADDeviceID", "Enrollment device ID"),
                ("EntDMID", "Enterprise device management ID"),
                ("ProviderID", "Enrollment provider"),
            ] {
                if let Some(s) = entry.string(name) {
                    out.push(item(
                        "Microsoft",
                        what,
                        &context,
                        &s,
                        &format!(r"{source}\{name}"),
                        SERVICE,
                        "Organization or management provider recorded for this registration.",
                    ));
                }
            }
        }
    }
    let mdm = r"HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\DMClient\Provider";
    if let Some(providers) = RegKey::open_path(mdm) {
        for sub in providers.subkeys() {
            if let Some(v) = providers.open_sub(&sub).and_then(|k| k.string("EntDMID")) {
                out.push(item(
                    "Microsoft",
                    "MDM enterprise device ID",
                    &sub,
                    &v,
                    &format!(r"{mdm}\{sub}\EntDMID"),
                    SERVICE,
                    "Organization's device management ID for this provider.",
                ));
            }
        }
    }
    let root = r"HKCU\Software\Microsoft\OneDrive\Accounts";
    if let Some(k) = RegKey::open_path(root) {
        for sub in k.subkeys() {
            let Some(acct) = k.open_sub(&sub) else { continue };
            for (field, label) in [
                ("cid", "OneDrive account CID"),
                ("UserFolderId", "OneDrive folder ID"),
                ("ConfiguredTenantId", "OneDrive tenant ID"),
                ("ScopeId", "OneDrive scope ID"),
            ] {
                if let Some(s) = acct.string(field) {
                    out.push(item(
                        "Microsoft",
                        label,
                        &sub,
                        &s,
                        &format!(r"{root}\{sub}\{field}"),
                        SERVICE,
                        "Identifier recorded in this OneDrive profile.",
                    ));
                }
            }
        }
    }
}

/// IDs that Windows returns to this application. The system ID is scoped to
/// the publisher context, and its backing source determines persistence.
fn runtime_ids(out: &mut Vec<SysItem>) {
    use windows::Security::Cryptography::CryptographicBuffer;
    use windows::System::Profile::{SystemIdentification, SystemIdentificationSource};
    use windows::System::UserProfile::AdvertisingManager;
    windows_targets::link!("combase.dll" "system" fn RoInitialize(kind: u32) -> i32);
    windows_targets::link!("combase.dll" "system" fn RoUninitialize());
    struct Runtime;
    impl Drop for Runtime {
        fn drop(&mut self) {
            unsafe { RoUninitialize() };
        }
    }
    let _runtime = (unsafe { RoInitialize(1) } >= 0).then(|| Runtime);
    let id = SystemIdentification::GetSystemIdForPublisher().and_then(|info| {
        let source = info.Source()?;
        let bytes = info.Id()?;
        Ok((source, String::from_utf16_lossy(&CryptographicBuffer::EncodeToHexString(&bytes)?)))
    });
    let (source, retention, value) = match id {
        Ok((SystemIdentificationSource::Tpm, v)) => ("TPM", PART, v),
        Ok((SystemIdentificationSource::Uefi, v)) => ("UEFI", PART, v),
        Ok((SystemIdentificationSource::Registry, v)) => ("Registry", INSTALL, v),
        _ => ("Unavailable", "", UNREADABLE.to_string()),
    };
    out.push(item(
        "Windows",
        "Publisher system ID",
        "",
        &value,
        &format!("SystemIdentification.GetSystemIdForPublisher / {source}"),
        retention,
        "System ID in DeltaScope's publisher context. Packaged apps from other publishers can receive different IDs.",
    ));
    let local_user = match windows::System::User::GetDefault().and_then(|u| u.NonRoamableId()) {
        Ok(s) if s.is_empty() => MISSING.to_string(),
        Ok(s) => String::from_utf16_lossy(&s),
        Err(_) => UNREADABLE.to_string(),
    };
    out.push(extended(item(
        "User",
        "Non-roaming user ID",
        "",
        &local_user,
        "User.GetDefault / NonRoamableId",
        USER,
        "ID Windows returns for the default user in this app on this PC. Availability depends on Windows and the app context.",
    )));
    let advertising = match AdvertisingManager::AdvertisingId() {
        Ok(id) if id.is_empty() => MISSING.into(),
        Ok(id) => String::from_utf16_lossy(&id),
        Err(_) => UNREADABLE.into(),
    };
    out.push(item(
        "Privacy",
        "Advertising ID visible to apps",
        "",
        &advertising,
        "AdvertisingManager.AdvertisingId",
        USER,
        "Value Windows returns to this app. An empty result can mean that advertising IDs are disabled.",
    ));
}

fn profiles(out: &mut Vec<SysItem>) {
    let path = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let Some(list) = RegKey::open_path(path) else { return };
    for sid in list.subkeys().into_iter().filter(|s| s.starts_with("S-1-") && s[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-')) {
        let Some(k) = list.open_sub(&sid) else { continue };
        let folder = k.string("ProfileImagePath").unwrap_or_else(|| short_key(&sid));
        out.push(item(
            "User",
            "Profile SID",
            &folder,
            &sid,
            path,
            ACCOUNT,
            "Account SID for a local profile. A profile can remain after its account is gone.",
        ));
        if let Some(id) = k.string("Guid").filter(|s| guid_shape(s)) {
            out.push(item("User", "Profile GUID", &folder, &id, &format!(r"{path}\{sid}\Guid"), USER, "Windows profile identifier."));
        }
    }
}

fn guid_shape(s: &str) -> bool {
    let s = s.strip_prefix('{').and_then(|s| s.strip_suffix('}')).unwrap_or(s);
    s.len() == 36 && s.bytes().enumerate().all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() })
}

/// A stable suffix for disambiguating identical peripheral names internally.
/// Never used to hide values in a shared report.
pub(crate) fn short_key(s: &str) -> String {
    use sha2::{Digest, Sha256};
    crate::programs::hex(&Sha256::digest(s.to_uppercase().as_bytes())[..6])
}

pub fn system_ids(p: &ScanProgress) -> Vec<SysItem> {
    let mut out = Vec::new();
    let pc = extra::computer_name().unwrap_or_else(win::computer_name);
    basic(&mut out, &pc, &win::user_name());
    out[0].set("Inventory revision", REVISION.to_string());
    for f in fields() {
        out.push(read_field(f));
    }
    signals::collect(&mut out);
    if let Some(k) = RegKey::open_path(PROFILE) {
        for sub in k.subkeys() {
            if let Some(v) = k.open_sub(&sub).and_then(|s| s.string("HwProfileGuid")) {
                out.push(item(
                    "Windows",
                    "Hardware profile GUID",
                    &sub,
                    &v,
                    &format!(r"{PROFILE}\{sub}\HwProfileGuid"),
                    INSTALL,
                    "Windows hardware profile. This is separate from the SMBIOS UUID.",
                ));
            }
        }
    }
    out.push(item(
        "User",
        "User SID",
        "",
        super::exec_traces::current_user_sid().as_deref().unwrap_or(UNREADABLE),
        "Process token / TokenUser",
        ACCOUNT,
        "Security identifier of the account running DeltaScope.",
    ));
    out.push(item(
        "Windows",
        "Machine SID",
        "",
        super::secpolicy::machine_sid().as_deref().unwrap_or(UNREADABLE),
        "LSA / PolicyAccountDomainInformation",
        INSTALL,
        "Local account domain shared by this PC's local user SIDs.",
    ));
    for (var, label) in [("USERDOMAIN", "Account domain"), ("USERDNSDOMAIN", "DNS account domain"), ("USERPROFILE", "Profile directory")] {
        if let Ok(v) = std::env::var(var) {
            out.push(item("User", label, "", &v, var, USER, "Profile or domain of the account running DeltaScope."));
        }
    }
    if p.cancelled() {
        return out;
    }
    accounts(&mut out, &super::accounts::items());
    registrations(&mut out);
    runtime_ids(&mut out);
    profiles(&mut out);
    hardware::collect(&mut out, p);
    if !p.cancelled() {
        extra::collect(&mut out, p);
    }
    out
}

/// Older snapshots can still show the identifiers they actually captured.
/// Never fill gaps from the PC on which a snapshot is being viewed.
pub fn legacy(h: &SnapshotHeader, system: &[SysItem]) -> Vec<SysItem> {
    let mut out = Vec::new();
    basic(&mut out, &h.machine, &h.user);
    accounts(&mut out, system);
    out
}

/// The registry walk normally encounters Select after the numbered control sets.
/// Only use the active set from that snapshot, even if several contain the field.
pub fn legacy_registry(out: &mut Vec<SysItem>, keys: impl Iterator<Item = RegKeyRecord>, p: &ScanProgress) -> Result<(), String> {
    let mut current = None;
    let mut pending = Vec::new();
    for k in keys {
        if p.cancelled() {
            return Err(crate::scan::CANCELLED.into());
        }
        if k.denied || k.values.is_empty() {
            continue;
        }
        if k.path.eq_ignore_ascii_case(r"HKLM\SYSTEM\Select") {
            current = k
                .values
                .iter()
                .find(|v| v.name.eq_ignore_ascii_case("Current") && v.vtype == win::REG_DWORD)
                .and_then(|v| v.data.as_deref()?.try_into().ok())
                .map(u32::from_le_bytes);
            continue;
        }
        let path = control_set(&k.path);
        for f in fields().filter(|f| f.key.eq_ignore_ascii_case(&path)) {
            if let Some(v) = k.values.iter().find(|v| v.name.eq_ignore_ascii_case(f.name)) {
                let it = registry_item(f, Some((v.vtype, v.data.as_deref().unwrap_or_default())));
                if matches!(path, std::borrow::Cow::Owned(_)) {
                    pending.push((k.path.clone(), it));
                } else {
                    out.push(it);
                }
            }
        }
        apps::saved(out, &k);
    }
    if let Some(set) = current {
        let root = format!(r"HKLM\SYSTEM\ControlSet{set:03}");
        out.extend(pending.into_iter().filter(|(path, _)| below(path, &root)).map(|(_, it)| it));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn utf16(text: &str) -> Vec<u8> {
        win::wide(text).into_iter().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn hardware_and_network_additions_respect_earlier_inventories() {
        use crate::identity::{rows, Gaps, Inventory, State};
        let inventory = |revision: &str| {
            let mut items = Vec::new();
            basic(&mut items, "demo", "account");
            items[0].set("Inventory revision", revision);
            Inventory { items, time: 0, machine: "demo".into(), path: String::new(), partial: false }
        };
        let mut current = inventory("4");
        for &label in V4_FIELDS {
            let scope = if matches!(label, GATEWAY | ARP_ENTRY) { "Network" } else { "Hardware" };
            let it = item(scope, label, "private-slot", "private-value", "private-source", PART, "Example");
            assert_eq!(it.get("Introduced"), Some("4"));
            current.items.push(it);
        }
        for version in ["2", "3"] {
            let other = inventory(version);
            let gaps = Gaps::new(&other.items);
            for it in &current.items[2..] {
                assert!(gaps.missing_key("identity", &it.key.to_lowercase()));
                assert!(!Gaps::new(&current.items).missing_key("identity", &it.key));
            }
            assert_eq!(gaps.missing_key("identity", &format!("Microsoft > {GDID}")), version == "2");
            for (a, b) in [(&current, &other), (&other, &current)] {
                assert!(crate::compare::diff_system(&a.items, &b.items).is_empty());
                assert_eq!(rows(Some(a), b).iter().filter(|r| r.state == State::Unrecorded).count(), V4_FIELDS.len());
            }
        }
    }

    #[test]
    fn registry_catalog_has_distinct_slots_and_live_labels() {
        let mut sources = HashSet::new();
        let mut slots = HashSet::new();
        for field in fields() {
            assert!(win::split_reg_path(field.key).is_some());
            assert!(sources.insert((field.key.to_lowercase(), field.name.to_lowercase())), "{}", field.label);
            assert!(slots.insert((field.scope, field.label)), "{}", field.label);
            assert_eq!(registry_label(&field.key.to_lowercase(), &field.name.to_uppercase()), Some(field.label));
            assert_eq!(apps::registry_label(field.key, field.name), None);
        }
    }

    #[test]
    fn gdid_is_derived_only_from_the_explicit_device_lid() {
        let f = matching_field(DEVICE_LID, "lid").unwrap();
        for s in ["00180000000000ff", "00180000000000FF"] {
            let it = registry_item(f, Some((win::REG_SZ, &utf16(s))));
            assert_eq!(it.get("Value"), Some("g:6755399441055999"));
            assert_eq!(it.get("Evidence"), Some("Candidate"));
            assert_eq!(it.get("Introduced"), Some("3"));
            assert_eq!(it.get("Scope"), Some("Microsoft"));
            assert!(!it.props.values().any(|v| v.contains(s)));
        }
        assert_eq!(registry_label(r"HKCU\Software\Other", "LID"), None);
        assert_eq!(registry_label(DEVICE_LID, "Other"), None);
        assert_eq!(registry_label(r"HKCU\Software\Microsoft\IdentityCRL\Other", "LID"), None);
    }

    #[test]
    fn absent_unknown_and_malformed_device_ids_stay_distinct() {
        let f = matching_field(DEVICE_LID, "LID").unwrap();
        assert_eq!(registry_item(f, None).get("Value"), Some(MISSING));
        assert_eq!(registry_item(f, Some((win::REG_SZ, &utf16("")))).get("Value"), Some(MISSING));
        for s in [
            "0000000000000000",
            "00030000000000FF",
            "00180000000000F",
            "00180000000000FG",
            "00180000000000FF0",
            "00180000000000FF\0extra",
            "g:6755399441055999",
            "FFFFFFFFFFFFFFFF",
            "01234567-1234-1234-1234-0123456789ab",
        ] {
            let it = registry_item(f, Some((win::REG_SZ, &utf16(s))));
            assert_eq!(it.get("Value"), Some(UNREADABLE), "{s}");
            assert_eq!(it.get("Evidence"), None);
        }
        let bytes = utf16("00180000000000FF");
        for bad in [(0, &[][..]), (win::REG_BINARY, &bytes[..]), (win::REG_SZ, &bytes[..33])] {
            assert_eq!(registry_item(f, Some(bad)).get("Value"), Some(UNREADABLE));
        }
    }

    #[test]
    fn store_account_references_are_not_converted_to_device_ids() {
        let id = "00030000000000ab";
        assert_eq!(checked_identifier(STORE_ACCOUNT, win::REG_SZ, &utf16(id)).as_deref(), Some(id));
        assert!(checked_identifier(STORE_ACCOUNT, win::REG_SZ, &utf16("person@example.org")).is_none());
        assert!(checked_identifier(PRODUCT_CONTENT, win::REG_SZ, &utf16(id)).is_none());
        assert!(checked_identifier(AUTOPILOT_TENANT, win::REG_SZ, &utf16("00000000-0000-0000-0000-000000000000")).is_none());
    }
}
