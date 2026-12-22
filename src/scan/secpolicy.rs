//! The local security policy: what the Local Group Policy Editor shows under Computer
//! Configuration > Windows Settings > Security Settings (also secpol.msc): the password and
//! account lockout policies, the user rights, the audit policy and the security options.
//!
//! The security options are registry values: Windows lists them, with the names the editor shows,
//! under SeCEdit\Reg Values, and they are read from there in the same way.
//!
//! Windows keeps them in the SAM and SECURITY hives, which DeltaScope never reads (passwords are
//! kept there): they are read through the Windows functions made for them, which return the
//! settings only. The password and lockout policies are readable by any user; the user rights and
//! the audit policy need administrator rights, and are left out without them.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_ALL_ASSIGNED, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetLengthSid, LookupAccountSidW, LookupPrivilegeValueW, SidTypeUser, LUID_AND_ATTRIBUTES,
    SE_PRIVILEGE_ENABLED, SID_NAME_USE, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::SHLoadIndirectString;

use crate::model::{SysItem, UNREADABLE};
use crate::win::{from_wide_ptr, reg_data_to_string, utf16_multi, wide, Handle, RegKey};

/// NetUserModalsGet: password and lockout policies.
#[repr(C)]
struct UserModalsInfo0 {
    min_passwd_len: u32,
    max_passwd_age: u32,
    min_passwd_age: u32,
    force_logoff: u32,
    password_hist_len: u32,
}

#[repr(C)]
struct UserModalsInfo3 {
    lockout_duration: u32,
    lockout_observation_window: u32,
    lockout_threshold: u32,
}

/// LSA_UNICODE_STRING.
#[repr(C)]
struct LsaString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

/// OBJECT_ATTRIBUTES (LSA_OBJECT_ATTRIBUTES): unused, but must be zeroed with its length set.
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *const c_void,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

impl ObjectAttributes {
    fn empty() -> ObjectAttributes {
        let mut oa: ObjectAttributes = unsafe { zeroed() };
        oa.length = size_of::<ObjectAttributes>() as u32;
        oa
    }
}

/// POLICY_ACCOUNT_DOMAIN_INFO.
#[repr(C)]
struct PolicyAccountDomainInfo {
    domain_name: LsaString,
    domain_sid: *mut c_void,
}

/// AUDIT_POLICY_INFORMATION.
#[repr(C)]
struct AuditPolicyInformation {
    subcategory: GUID,
    auditing: u32,
    category: GUID,
}

/// DOMAIN_PASSWORD_INFORMATION (samlib).
#[repr(C)]
struct DomainPasswordInformation {
    min_password_length: u16,
    password_history_length: u16,
    password_properties: u32,
    max_password_age: i64,
    min_password_age: i64,
}

windows_targets::link!("netapi32.dll" "system" fn NetUserModalsGet(servername : *const u16, level : u32, bufptr : *mut *mut u8) -> u32);
windows_targets::link!("netapi32.dll" "system" fn NetApiBufferFree(buffer : *const c_void) -> u32);
windows_targets::link!("advapi32.dll" "system" fn LsaOpenPolicy(systemname : *const LsaString, objectattributes : *const ObjectAttributes, desiredaccess : u32, policyhandle : *mut isize) -> i32);
windows_targets::link!("advapi32.dll" "system" fn LsaEnumerateAccountsWithUserRight(policyhandle : isize, userright : *const LsaString, buffer : *mut *mut c_void, countreturned : *mut u32) -> i32);
windows_targets::link!("advapi32.dll" "system" fn LsaQueryInformationPolicy(policyhandle : isize, informationclass : i32, buffer : *mut *mut c_void) -> i32);
windows_targets::link!("advapi32.dll" "system" fn LsaFreeMemory(buffer : *const c_void) -> i32);
windows_targets::link!("advapi32.dll" "system" fn LsaClose(objecthandle : isize) -> i32);
windows_targets::link!("advapi32.dll" "system" fn AuditEnumerateCategories(categories : *mut *mut GUID, count : *mut u32) -> u8);
windows_targets::link!("advapi32.dll" "system" fn AuditEnumerateSubCategories(category : *const GUID, all : u8, subcategories : *mut *mut GUID, count : *mut u32) -> u8);
windows_targets::link!("advapi32.dll" "system" fn AuditQuerySystemPolicy(subcategories : *const GUID, count : u32, policy : *mut *mut AuditPolicyInformation) -> u8);
windows_targets::link!("advapi32.dll" "system" fn AuditLookupCategoryNameW(category : *const GUID, name : *mut *mut u16) -> u8);
windows_targets::link!("advapi32.dll" "system" fn AuditLookupSubCategoryNameW(subcategory : *const GUID, name : *mut *mut u16) -> u8);
windows_targets::link!("advapi32.dll" "system" fn AuditFree(buffer : *const c_void));

/// NetUserModalsGet: "never" (password age, lockout duration, forced logoff).
const TIMEQ_FOREVER: u32 = u32::MAX;
const POLICY_VIEW_LOCAL_INFORMATION: u32 = 0x1;
const POLICY_LOOKUP_NAMES: u32 = 0x800;
const POLICY_ACCOUNT_DOMAIN_INFORMATION: i32 = 5;
const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001A_u32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
const SAM_SERVER_CONNECT: u32 = 0x1;
const SAM_SERVER_LOOKUP_DOMAIN: u32 = 0x20;
const DOMAIN_READ_PASSWORD_PARAMETERS: u32 = 0x1;
const DOMAIN_PASSWORD_INFORMATION: i32 = 1;
const DOMAIN_PASSWORD_COMPLEX: u32 = 0x1;
const DOMAIN_LOCKOUT_ADMINS: u32 = 0x8;
const DOMAIN_PASSWORD_STORE_CLEARTEXT: u32 = 0x10;

/// The user rights of Local Policies > User Rights Assignment: (constant, name the editor shows).
pub const USER_RIGHTS: &[(&str, &str)] = &[
    ("SeTrustedCredManAccessPrivilege", "Access Credential Manager as a trusted caller"),
    ("SeNetworkLogonRight", "Access this computer from the network"),
    ("SeTcbPrivilege", "Act as part of the operating system"),
    ("SeMachineAccountPrivilege", "Add workstations to domain"),
    ("SeIncreaseQuotaPrivilege", "Adjust memory quotas for a process"),
    ("SeInteractiveLogonRight", "Allow log on locally"),
    ("SeRemoteInteractiveLogonRight", "Allow log on through Remote Desktop Services"),
    ("SeBackupPrivilege", "Back up files and directories"),
    ("SeChangeNotifyPrivilege", "Bypass traverse checking"),
    ("SeSystemtimePrivilege", "Change the system time"),
    ("SeTimeZonePrivilege", "Change the time zone"),
    ("SeCreatePagefilePrivilege", "Create a pagefile"),
    ("SeCreateTokenPrivilege", "Create a token object"),
    ("SeCreateGlobalPrivilege", "Create global objects"),
    ("SeCreatePermanentPrivilege", "Create permanent shared objects"),
    ("SeCreateSymbolicLinkPrivilege", "Create symbolic links"),
    ("SeDebugPrivilege", "Debug programs"),
    ("SeDenyNetworkLogonRight", "Deny access to this computer from the network"),
    ("SeDenyBatchLogonRight", "Deny log on as a batch job"),
    ("SeDenyServiceLogonRight", "Deny log on as a service"),
    ("SeDenyInteractiveLogonRight", "Deny log on locally"),
    ("SeDenyRemoteInteractiveLogonRight", "Deny log on through Remote Desktop Services"),
    ("SeEnableDelegationPrivilege", "Enable computer and user accounts to be trusted for delegation"),
    ("SeRemoteShutdownPrivilege", "Force shutdown from a remote system"),
    ("SeAuditPrivilege", "Generate security audits"),
    ("SeImpersonatePrivilege", "Impersonate a client after authentication"),
    ("SeIncreaseWorkingSetPrivilege", "Increase a process working set"),
    ("SeIncreaseBasePriorityPrivilege", "Increase scheduling priority"),
    ("SeLoadDriverPrivilege", "Load and unload device drivers"),
    ("SeLockMemoryPrivilege", "Lock pages in memory"),
    ("SeBatchLogonRight", "Log on as a batch job"),
    ("SeServiceLogonRight", "Log on as a service"),
    ("SeSecurityPrivilege", "Manage auditing and security log"),
    ("SeRelabelPrivilege", "Modify an object label"),
    ("SeSystemEnvironmentPrivilege", "Modify firmware environment values"),
    ("SeDelegateSessionUserImpersonatePrivilege", "Obtain an impersonation token for another user in the same session"),
    ("SeManageVolumePrivilege", "Perform volume maintenance tasks"),
    ("SeProfileSingleProcessPrivilege", "Profile single process"),
    ("SeSystemProfilePrivilege", "Profile system performance"),
    ("SeUndockPrivilege", "Remove computer from docking station"),
    ("SeAssignPrimaryTokenPrivilege", "Replace a process level token"),
    ("SeRestorePrivilege", "Restore files and directories"),
    ("SeShutdownPrivilege", "Shut down the system"),
    ("SeSyncAgentPrivilege", "Synchronize directory service data"),
    ("SeTakeOwnershipPrivilege", "Take ownership of files or other objects"),
];

/// Rights that let their holder take control of the PC (debug or replace system processes, load a
/// driver, read or overwrite any file, act as the system...).
pub const POWERFUL_RIGHTS: &[&str] = &[
    "SeTcbPrivilege",
    "SeDebugPrivilege",
    "SeLoadDriverPrivilege",
    "SeBackupPrivilege",
    "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege",
    "SeImpersonatePrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeCreateTokenPrivilege",
    "SeSecurityPrivilege",
    "SeSystemEnvironmentPrivilege",
    "SeManageVolumePrivilege",
    "SeRelabelPrivilege",
    "SeTrustedCredManAccessPrivilege",
    "SeEnableDelegationPrivilege",
];

/// Every item of the category: password policy, account lockout policy, the security options,
/// then the user rights and the audit policy when they can be read.
pub fn items() -> Vec<SysItem> {
    let mut out = account_policies();
    out.extend(security_options());
    out.extend(user_rights());
    out.extend(audit_policy());
    out
}

// ---- Password and account lockout policies ---------------------------------------------------

/// NetUserModalsGet at `level`, copied out of the buffer it allocates.
fn modals<T>(level: u32) -> Option<T> {
    unsafe {
        let mut buf: *mut u8 = null_mut();
        if NetUserModalsGet(null(), level, &mut buf) != 0 || buf.is_null() {
            return None;
        }
        let v = std::ptr::read_unaligned(buf as *const T);
        NetApiBufferFree(buf.cast());
        Some(v)
    }
}

/// "never", or a number of days.
fn days(secs: u32) -> String {
    match secs {
        TIMEQ_FOREVER => "never".to_string(),
        1 => "1 day".to_string(),
        s if s % 86_400 == 0 => format!("{} days", s / 86_400),
        s => format!("{:.1} days", s as f64 / 86_400.0),
    }
}

fn minutes(secs: u32) -> String {
    match secs {
        60 => "1 minute".to_string(),
        s if s % 60 == 0 => format!("{} minutes", s / 60),
        s => format!("{} seconds", s),
    }
}

fn enabled(on: bool) -> &'static str {
    if on {
        "Enabled"
    } else {
        "Disabled"
    }
}

/// The two items of Account Policies, with the names the editor gives each setting.
fn account_policies() -> Vec<SysItem> {
    let mut out = Vec::new();
    let flags = password_properties();
    let flag = |bit: u32| flags.map_or_else(|| UNREADABLE.to_string(), |f| enabled(f & bit != 0).to_string());
    let mut it = SysItem::new("secpolicy", "Password policy");
    match modals::<UserModalsInfo0>(0) {
        Some(m) => {
            it.set("Enforce password history", format!("{} passwords remembered", m.password_hist_len));
            let max_age = if m.max_passwd_age == TIMEQ_FOREVER { "never expires".to_string() } else { days(m.max_passwd_age) };
            it.set("Maximum password age", max_age);
            it.set("Minimum password age", days(m.min_passwd_age));
            it.set("Minimum password length", format!("{} characters", m.min_passwd_len));
            it.set("Force logoff when logon hours expire", enabled(m.force_logoff != TIMEQ_FOREVER));
        }
        None => {
            for p in ["Enforce password history", "Maximum password age", "Minimum password age", "Minimum password length"] {
                it.set(p, UNREADABLE);
            }
        }
    }
    it.set("Password must meet complexity requirements", flag(DOMAIN_PASSWORD_COMPLEX));
    it.set("Store passwords using reversible encryption", flag(DOMAIN_PASSWORD_STORE_CLEARTEXT));
    out.push(it);

    let mut it = SysItem::new("secpolicy", "Account lockout policy");
    match modals::<UserModalsInfo3>(3) {
        Some(m) => {
            let duration = if m.lockout_duration == TIMEQ_FOREVER {
                "until an administrator unlocks the account".to_string()
            } else {
                minutes(m.lockout_duration)
            };
            it.set("Account lockout duration", duration);
            let threshold = match m.lockout_threshold {
                0 => "0 invalid logon attempts (accounts are never locked out)".to_string(),
                n => format!("{} invalid logon attempts", n),
            };
            it.set("Account lockout threshold", threshold);
            it.set("Reset account lockout counter after", minutes(m.lockout_observation_window));
        }
        None => {
            for p in ["Account lockout duration", "Account lockout threshold", "Reset account lockout counter after"] {
                it.set(p, UNREADABLE);
            }
        }
    }
    it.set("Allow Administrator account lockout", flag(DOMAIN_LOCKOUT_ADMINS));
    out.push(it);
    out
}

/// An open LSA policy, closed on drop.
struct Policy(isize);

impl Policy {
    fn open(access: u32) -> Option<Policy> {
        let oa = ObjectAttributes::empty();
        let mut h = 0isize;
        let st = unsafe { LsaOpenPolicy(null(), &oa, access, &mut h) };
        (st >= 0 && h != 0).then_some(Policy(h))
    }
}

impl Drop for Policy {
    fn drop(&mut self) {
        unsafe { LsaClose(self.0) };
    }
}

/// The bytes of a SID.
unsafe fn sid_bytes(sid: *mut c_void) -> Option<Vec<u8>> {
    if sid.is_null() {
        return None;
    }
    let n = GetLengthSid(sid) as usize;
    (n > 0).then(|| std::slice::from_raw_parts(sid as *const u8, n).to_vec())
}

/// The SID of the local account domain (the PC's own accounts).
fn account_domain_sid() -> Option<Vec<u8>> {
    let policy = Policy::open(POLICY_VIEW_LOCAL_INFORMATION)?;
    unsafe {
        let mut buf: *mut c_void = null_mut();
        if LsaQueryInformationPolicy(policy.0, POLICY_ACCOUNT_DOMAIN_INFORMATION, &mut buf) < 0 || buf.is_null() {
            return None;
        }
        let sid = sid_bytes((*(buf as *const PolicyAccountDomainInfo)).domain_sid);
        LsaFreeMemory(buf);
        sid
    }
}

/// The local account domain, even when the process token belongs to a domain user.
pub(super) fn machine_sid() -> Option<String> {
    let mut sid = account_domain_sid()?;
    super::accounts::sid_string(sid.as_mut_ptr().cast())
}

type SamConnectFn = unsafe extern "system" fn(*const c_void, *mut *mut c_void, u32, *const ObjectAttributes) -> i32;
type SamOpenDomainFn = unsafe extern "system" fn(*mut c_void, u32, *const c_void, *mut *mut c_void) -> i32;
type SamQueryInformationDomainFn = unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32;
type SamPointerFn = unsafe extern "system" fn(*mut c_void) -> i32;

/// The password properties of the local account domain (complexity, reversible encryption,
/// administrator lockout), which NetUserModalsGet does not give. From samlib.dll, which has no
/// import library: its functions are looked up at run time.
fn password_properties() -> Option<u32> {
    let sid = account_domain_sid()?;
    unsafe {
        let lib = LoadLibraryExW(wide("samlib.dll").as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if lib.is_null() {
            return None;
        }
        let get = |name: &[u8]| GetProcAddress(lib, name.as_ptr());
        let connect: SamConnectFn = std::mem::transmute(get(b"SamConnect\0")?);
        let open_domain: SamOpenDomainFn = std::mem::transmute(get(b"SamOpenDomain\0")?);
        let query: SamQueryInformationDomainFn = std::mem::transmute(get(b"SamQueryInformationDomain\0")?);
        let free: SamPointerFn = std::mem::transmute(get(b"SamFreeMemory\0")?);
        let close: SamPointerFn = std::mem::transmute(get(b"SamCloseHandle\0")?);
        let oa = ObjectAttributes::empty();
        let mut server: *mut c_void = null_mut();
        if connect(null(), &mut server, SAM_SERVER_CONNECT | SAM_SERVER_LOOKUP_DOMAIN, &oa) < 0 || server.is_null() {
            return None;
        }
        let mut result = None;
        let mut domain: *mut c_void = null_mut();
        if open_domain(server, DOMAIN_READ_PASSWORD_PARAMETERS, sid.as_ptr().cast(), &mut domain) >= 0 && !domain.is_null() {
            let mut buf: *mut c_void = null_mut();
            if query(domain, DOMAIN_PASSWORD_INFORMATION, &mut buf) >= 0 && !buf.is_null() {
                result = Some((*(buf as *const DomainPasswordInformation)).password_properties);
                free(buf);
            }
            close(domain);
        }
        close(server);
        result
    }
}

// ---- User rights ---------------------------------------------------------------------------

/// "Administrators", "LOCAL SERVICE", "NT SERVICE\WdiServiceHost", "Bob": the account name as
/// the editor shows it, or the SID when it does not resolve; and whether it is a user account
/// (rather than a group, a service or a well-known identity such as Everyone).
unsafe fn account_name(sid: *mut c_void) -> (String, bool) {
    let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
    let (mut n, mut d) = (name.len() as u32, domain.len() as u32);
    let mut use_: SID_NAME_USE = 0;
    if LookupAccountSidW(null(), sid, name.as_mut_ptr(), &mut n, domain.as_mut_ptr(), &mut d, &mut use_) != 0 {
        let name = String::from_utf16_lossy(&name[..n as usize]);
        let domain = String::from_utf16_lossy(&domain[..d as usize]);
        let pc = std::env::var("COMPUTERNAME").unwrap_or_default();
        let plain = domain.is_empty()
            || domain.eq_ignore_ascii_case("BUILTIN")
            || domain.eq_ignore_ascii_case("NT AUTHORITY")
            || domain.eq_ignore_ascii_case(&pc);
        return (if plain { name } else { format!("{}\\{}", domain, name) }, use_ == SidTypeUser);
    }
    let mut s: *mut u16 = null_mut();
    if ConvertSidToStringSidW(sid, &mut s) != 0 && !s.is_null() {
        let text = from_wide_ptr(s);
        windows_sys::Win32::Foundation::LocalFree(s.cast());
        // An account that no longer exists: only accounts and groups of this PC or a domain get
        // such a SID
        return (text, false);
    }
    ("(unknown account)".to_string(), false)
}

/// One item per user right, with the accounts and groups that hold it. Empty without
/// administrator rights.
fn user_rights() -> Vec<SysItem> {
    let Some(policy) = Policy::open(POLICY_LOOKUP_NAMES | POLICY_VIEW_LOCAL_INFORMATION) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (constant, name) in USER_RIGHTS {
        let mut w: Vec<u16> = constant.encode_utf16().collect();
        let right = LsaString { length: (w.len() * 2) as u16, maximum_length: (w.len() * 2) as u16, buffer: w.as_mut_ptr() };
        let mut buf: *mut c_void = null_mut();
        let mut count = 0u32;
        let st = unsafe { LsaEnumerateAccountsWithUserRight(policy.0, &right, &mut buf, &mut count) };
        let mut holders: Vec<(String, bool)> = match st {
            0 => unsafe {
                let sids = std::slice::from_raw_parts(buf as *const *mut c_void, count as usize);
                let names = sids.iter().map(|s| account_name(*s)).collect();
                LsaFreeMemory(buf);
                names
            },
            // Nobody holds the right
            STATUS_NO_MORE_ENTRIES => Vec::new(),
            STATUS_ACCESS_DENIED => return Vec::new(),
            // A right this version of Windows does not know
            _ => continue,
        };
        holders.sort_by_key(|h| h.0.to_lowercase());
        let names: Vec<&str> = holders.iter().map(|h| h.0.as_str()).collect();
        let users: Vec<&str> = holders.iter().filter(|h| h.1).map(|h| h.0.as_str()).collect();
        let mut it = SysItem::new("secpolicy", format!("User right: {}", name));
        it.set("Granted to", if names.is_empty() { "none".to_string() } else { names.join(", ") });
        // Rights are normally granted to groups and services, not to a user account directly
        it.set("User accounts", users.join(", "));
        it.set("Constant", *constant);
        out.push(it);
    }
    out
}

// ---- Audit policy --------------------------------------------------------------------------

/// Enables a privilege of the process token while it lives, then puts it back as it was.
/// Administrators hold SeSecurityPrivilege, which reading the audit policy needs, and
/// SeBackupPrivilege, which opens any file, disabled.
pub(crate) struct EnabledPrivilege {
    token: Handle,
    previous: TOKEN_PRIVILEGES,
}

impl EnabledPrivilege {
    pub(crate) fn new(name: &str) -> Option<EnabledPrivilege> {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) == 0 {
                return None;
            }
            let token = Handle(token);
            let mut luid = zeroed();
            if LookupPrivilegeValueW(null(), wide(name).as_ptr(), &mut luid) == 0 {
                return None;
            }
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
            };
            let mut previous: TOKEN_PRIVILEGES = zeroed();
            let mut len = 0u32;
            let ok = AdjustTokenPrivileges(token.0, 0, &tp, size_of::<TOKEN_PRIVILEGES>() as u32, &mut previous, &mut len);
            if ok == 0 || GetLastError() == ERROR_NOT_ALL_ASSIGNED {
                return None;
            }
            Some(EnabledPrivilege { token, previous })
        }
    }
}

impl Drop for EnabledPrivilege {
    fn drop(&mut self) {
        unsafe { AdjustTokenPrivileges(self.token.0, 0, &self.previous, 0, null_mut(), null_mut()) };
    }
}

/// "Success and Failure", "Success", "Failure" or "No Auditing", as the editor shows them.
fn audit_setting(v: u32) -> &'static str {
    match (v & 1 != 0, v & 2 != 0) {
        (true, true) => "Success and Failure",
        (true, false) => "Success",
        (false, true) => "Failure",
        (false, false) => "No Auditing",
    }
}

unsafe fn audit_name(lookup: unsafe extern "system" fn(*const GUID, *mut *mut u16) -> u8, g: &GUID) -> Option<String> {
    let mut p: *mut u16 = null_mut();
    if lookup(g, &mut p) == 0 || p.is_null() {
        return None;
    }
    let s = from_wide_ptr(p);
    AuditFree(p.cast());
    Some(s)
}

fn guid_text(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, g.data4[0], g.data4[1], g.data4[2], g.data4[3], g.data4[4], g.data4[5], g.data4[6], g.data4[7]
    )
}

/// One item per audit subcategory (Advanced Audit Policy Configuration, which the categories of
/// Local Policies > Audit Policy sum up). Empty without administrator rights.
fn audit_policy() -> Vec<SysItem> {
    let Some(_privilege) = EnabledPrivilege::new("SeSecurityPrivilege") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    unsafe {
        let mut cats: *mut GUID = null_mut();
        let mut ncat = 0u32;
        if AuditEnumerateCategories(&mut cats, &mut ncat) == 0 || cats.is_null() {
            return out;
        }
        // (subcategory, category name)
        let mut subs: Vec<(GUID, String)> = Vec::new();
        for c in std::slice::from_raw_parts(cats, ncat as usize) {
            let cat_name = audit_name(AuditLookupCategoryNameW, c).unwrap_or_else(|| guid_text(c));
            let mut s: *mut GUID = null_mut();
            let mut n = 0u32;
            if AuditEnumerateSubCategories(c, 0, &mut s, &mut n) != 0 && !s.is_null() {
                subs.extend(std::slice::from_raw_parts(s, n as usize).iter().map(|g| (*g, cat_name.clone())));
                AuditFree(s.cast());
            }
        }
        AuditFree(cats.cast());
        let guids: Vec<GUID> = subs.iter().map(|s| s.0).collect();
        let mut info: *mut AuditPolicyInformation = null_mut();
        if guids.is_empty() || AuditQuerySystemPolicy(guids.as_ptr(), guids.len() as u32, &mut info) == 0 || info.is_null() {
            return out;
        }
        for (p, (_, cat)) in std::slice::from_raw_parts(info, guids.len()).iter().zip(&subs) {
            let name = audit_name(AuditLookupSubCategoryNameW, &p.subcategory).unwrap_or_else(|| guid_text(&p.subcategory));
            let mut it = SysItem::new("secpolicy", format!("Audit: {}", name));
            it.set("Setting", audit_setting(p.auditing));
            it.set("Category", cat.as_str());
            it.set("GUID", guid_text(&p.subcategory));
            out.push(it);
        }
        AuditFree(info.cast());
    }
    out
}

// ---- Security options ------------------------------------------------------------------------

/// Where Windows describes the security options that are registry values: one subkey per value,
/// named after its path ("MACHINE/System/CurrentControlSet/Control/Lsa/LimitBlankPasswordUse").
const SECURITY_OPTIONS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SeCEdit\Reg Values";

/// A security option, as Windows describes it.
struct SecurityOption {
    /// What the editor calls it ("Accounts: Limit local account use of blank passwords to...").
    name: String,
    /// The key under HKLM ("SYSTEM\CurrentControlSet\Control\Lsa") and the value.
    key: String,
    value: String,
    /// 0 enabled or disabled, 1 a number of `unit`, 2 a text, 3 one of `choices`, 4 several
    /// lines, 5 flags (the `choices` whose bits are set).
    display: u32,
    unit: String,
    choices: Vec<(u32, String)>,
}

impl SecurityOption {
    /// The setting as the editor shows it.
    fn text(&self, vtype: u32, data: &[u8]) -> String {
        let raw = reg_data_to_string(vtype, data);
        let raw = raw.trim();
        let number = raw.parse::<u32>().ok();
        match (self.display, number) {
            (0, Some(1)) => "Enabled".to_string(),
            (0, Some(0)) => "Disabled".to_string(),
            (1, Some(n)) if !self.unit.is_empty() => format!("{} {}", n, self.unit),
            (3, Some(n)) => self.choices.iter().find(|c| c.0 == n).map_or_else(|| n.to_string(), |c| c.1.clone()),
            (5, Some(n)) => {
                let set: Vec<&str> = self.choices.iter().filter(|c| n & c.0 != 0).map(|c| c.1.as_str()).collect();
                if set.is_empty() {
                    "none".to_string()
                } else {
                    set.join(", ")
                }
            }
            _ if raw.is_empty() => "(empty)".to_string(),
            _ => raw.to_string(),
        }
    }
}

/// "@wsecedit.dll,-59001" as the text it names, in the language of Windows ("" if it cannot be
/// loaded). Other texts are returned as they are.
fn indirect_string(s: &str) -> String {
    if !s.starts_with('@') {
        return s.to_string();
    }
    let source = wide(s);
    let mut buf = vec![0u16; 1024];
    let hr = unsafe { SHLoadIndirectString(source.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, null()) };
    if hr < 0 {
        return String::new();
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n]).trim().to_string()
}

/// The security options Windows describes, read once: they change only with Windows itself.
fn security_option_list() -> &'static [SecurityOption] {
    static LIST: std::sync::OnceLock<Vec<SecurityOption>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let Some(root) = RegKey::open(HKEY_LOCAL_MACHINE, SECURITY_OPTIONS) else {
            return Vec::new();
        };
        let mut out: Vec<SecurityOption> = Vec::new();
        for sub in root.subkeys() {
            let Some((key, value)) = sub.strip_prefix("MACHINE/").and_then(|p| p.rsplit_once('/')) else {
                continue;
            };
            let Some(k) = root.open_sub(&sub) else {
                continue;
            };
            let key = key.replace('/', "\\");
            let labels = |name: &str| -> Vec<(u32, String)> {
                let Some((7, data)) = k.raw(name) else {
                    return Vec::new();
                };
                utf16_multi(&data)
                    .iter()
                    .filter_map(|c| c.split_once('|'))
                    .filter_map(|(n, label)| Some((n.trim().parse::<u32>().ok()?, indirect_string(label))))
                    .collect()
            };
            let mut name = k.string("DisplayName").map(|s| indirect_string(&s)).unwrap_or_default();
            if name.is_empty() {
                name = format!(r"HKLM\{}\{}", key, value);
            }
            // Two options with the same name are told apart by their value
            if out.iter().any(|o| o.name == name) {
                name = format!("{} ({})", name, value);
            }
            let display = k.dword("DisplayType").unwrap_or(2);
            let choices = labels(if display == 5 { "DisplayFlags" } else { "DisplayChoices" });
            out.push(SecurityOption {
                name,
                unit: k.string("DisplayUnit").map(|s| indirect_string(&s)).unwrap_or_default(),
                key,
                value: value.to_string(),
                display,
                choices,
            });
        }
        out
    })
}

/// One item per security option that is a registry value (Local Policies > Security Options):
/// "Setting" as the editor shows it ("Not defined" when the value is not set) and "Registry value"
/// (with its number, which the rules check).
fn security_options() -> Vec<SysItem> {
    let software = RegKey::open(HKEY_LOCAL_MACHINE, "SOFTWARE");
    let system = RegKey::open(HKEY_LOCAL_MACHINE, "SYSTEM");
    let mut out = Vec::new();
    for o in security_option_list() {
        let (top, rest) = o.key.split_once('\\').unwrap_or((o.key.as_str(), ""));
        let parent = if top.eq_ignore_ascii_case("SOFTWARE") {
            software.as_ref()
        } else if top.eq_ignore_ascii_case("SYSTEM") {
            system.as_ref()
        } else {
            None
        };
        let location = format!(r"HKLM\{}\{}", o.key, o.value);
        let (setting, registry) = match parent.map(|p| p.open_sub_checked(rest)) {
            Some(Ok(Some(k))) => match k.raw(&o.value) {
                Some((vtype, data)) => {
                    let number = (vtype == 4 && data.len() >= 4).then(|| u32::from_le_bytes([data[0], data[1], data[2], data[3]]));
                    let registry = number.map_or_else(|| location.clone(), |n| format!("{} = {}", location, n));
                    (o.text(vtype, &data), registry)
                }
                None => ("Not defined".to_string(), format!("{} (not set)", location)),
            },
            Some(Ok(None)) => ("Not defined".to_string(), format!("{} (not set)", location)),
            _ => (UNREADABLE.to_string(), UNREADABLE.to_string()),
        };
        let mut it = SysItem::new("secpolicy", format!("Security option: {}", o.name));
        it.set("Setting", setting);
        it.set("Registry value", registry);
        out.push(it);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_option_texts() {
        let option = |display: u32, unit: &str, choices: &[(u32, &str)]| SecurityOption {
            name: "x".into(),
            key: "SOFTWARE".into(),
            value: "v".into(),
            display,
            unit: unit.into(),
            choices: choices.iter().map(|(n, s)| (*n, s.to_string())).collect(),
        };
        let dword = |n: u32| n.to_le_bytes().to_vec();
        let sz = |s: &str| s.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>();
        assert_eq!(option(0, "", &[]).text(4, &dword(1)), "Enabled");
        assert_eq!(option(0, "", &[]).text(1, &sz("0")), "Disabled");
        assert_eq!(option(1, "logons", &[]).text(1, &sz("10")), "10 logons");
        let uac = option(3, "", &[(0, "Elevate without prompting"), (5, "Prompt for consent for non-Windows binaries")]);
        assert_eq!(uac.text(4, &dword(5)), "Prompt for consent for non-Windows binaries");
        assert_eq!(uac.text(4, &dword(9)), "9");
        let kerberos = option(5, "", &[(8, "AES128"), (16, "AES256"), (0x7FFF_FFE0, "Future encryption types")]);
        assert_eq!(kerberos.text(4, &dword(24)), "AES128, AES256");
        assert_eq!(kerberos.text(4, &dword(0)), "none");
        assert_eq!(option(2, "", &[]).text(1, &sz("")), "(empty)");
        assert_eq!(indirect_string("plain"), "plain");
    }

    /// User accounts are told from groups and well-known identities (no administrator rights needed).
    #[test]
    fn account_kinds() {
        let kind = |sid: &str| unsafe {
            let w = wide(sid);
            let mut p: *mut c_void = null_mut();
            assert!(windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW(w.as_ptr(), &mut p) != 0);
            let r = account_name(p);
            windows_sys::Win32::Foundation::LocalFree(p.cast());
            r
        };
        // Administrators, Everyone, LOCAL SERVICE, a service
        for sid in ["S-1-5-32-544", "S-1-1-0", "S-1-5-19", "S-1-5-80-0"] {
            let (name, user) = kind(sid);
            assert!(!user && !name.is_empty(), "{} {}", sid, name);
        }
        // The built-in Administrator account of this PC (relative ID 500), enabled or not
        let mut sid = account_domain_sid().expect("account domain");
        sid[1] += 1;
        sid.extend_from_slice(&500u32.to_le_bytes());
        let (name, user) = unsafe { account_name(sid.as_mut_ptr().cast()) };
        assert!(user && !name.starts_with("S-1-"), "{}", name);
    }

    /// The security options of this PC, read without administrator rights.
    #[test]
    fn security_options_of_this_pc() {
        let t = std::time::Instant::now();
        let first = security_options();
        let t1 = t.elapsed();
        let again = security_options();
        println!("{} security options in {:.2?} (then {:.2?})", first.len(), t1, t.elapsed() - t1);
        for it in first.iter().take(6) {
            println!("{} = {}  [{}]", it.key, it.get("Setting").unwrap_or(""), it.get("Registry value").unwrap_or(""));
        }
        let unreadable: Vec<&str> = first.iter().filter(|i| i.get("Setting") == Some(UNREADABLE)).map(|i| i.key.as_str()).collect();
        println!("unreadable: {:?}", unreadable);
        assert!(first.len() > 50, "{}", first.len());
        assert_eq!(first.len(), again.len());
        assert!(first.iter().all(|i| !i.key.contains('@') && i.get("Setting").is_some() && i.get("Registry value").is_some()));
        let blank = first.iter().find(|i| i.get("Registry value").is_some_and(|v| v.contains(r"\Lsa\LimitBlankPasswordUse"))).expect("blank passwords");
        assert!(["Enabled", "Disabled", "Not defined"].contains(&blank.get("Setting").unwrap()));
        let mut keys: Vec<&str> = first.iter().map(|i| i.key.as_str()).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), first.len(), "two options with the same name");
    }

    #[test]
    fn texts() {
        assert_eq!(days(TIMEQ_FOREVER), "never");
        assert_eq!(days(0), "0 days");
        assert_eq!(days(42 * 86_400), "42 days");
        assert_eq!(minutes(600), "10 minutes");
        assert_eq!(minutes(60), "1 minute");
        assert_eq!(audit_setting(3), "Success and Failure");
        assert_eq!(audit_setting(4), "No Auditing");
        assert_eq!(audit_setting(2), "Failure");
        assert_eq!(size_of::<ObjectAttributes>(), 48);
        assert_eq!(size_of::<AuditPolicyInformation>(), 36);
        assert_eq!(size_of::<DomainPasswordInformation>(), 24);
        assert!(POWERFUL_RIGHTS.iter().all(|r| USER_RIGHTS.iter().any(|(c, _)| c == r)));
    }

    /// The policy of this PC. User rights and the audit policy only show as administrator.
    #[test]
    fn reads_this_pc() {
        let t = std::time::Instant::now();
        let items = items();
        println!("{} items in {:.2?} (administrator: {})", items.len(), t.elapsed(), crate::win::is_admin());
        for it in items.iter().take(4) {
            println!("{}", it.key);
            for (k, v) in &it.props {
                println!("    {} = {}", k, v);
            }
        }
        let policy = items.iter().find(|i| i.key == "Password policy").expect("password policy");
        assert!(policy.get("Minimum password length").is_some_and(|v| v.ends_with("characters")));
        assert!(items.iter().any(|i| i.key == "Account lockout policy"));
        if crate::win::is_admin() {
            assert!(items.iter().filter(|i| i.key.starts_with("User right: ")).count() > 30);
            assert!(items.iter().filter(|i| i.key.starts_with("Audit: ")).count() > 40);
        }
    }
}
