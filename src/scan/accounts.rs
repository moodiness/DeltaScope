//! Local user accounts and groups (category "accounts"): who can sign in to this PC and who is an
//! administrator. Read with the network management API, which works without administrator rights.
//! Passwords are never read: the API does not return them, only when they were last set.

use std::ffi::c_void;
use std::ptr::null;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{LookupAccountNameW, PSID, SID_NAME_USE};

use crate::model::SysItem;
use crate::win::{self, from_wide_ptr, wide};

windows_targets::link!("netapi32.dll" "system" fn NetUserEnum(servername: *const u16, level: u32, filter: u32, bufptr: *mut *mut u8, prefmaxlen: u32, entriesread: *mut u32, totalentries: *mut u32, resume_handle: *mut u32) -> u32);
windows_targets::link!("netapi32.dll" "system" fn NetLocalGroupEnum(servername: *const u16, level: u32, bufptr: *mut *mut u8, prefmaxlen: u32, entriesread: *mut u32, totalentries: *mut u32, resumehandle: *mut usize) -> u32);
windows_targets::link!("netapi32.dll" "system" fn NetLocalGroupGetMembers(servername: *const u16, localgroupname: *const u16, level: u32, bufptr: *mut *mut u8, prefmaxlen: u32, entriesread: *mut u32, totalentries: *mut u32, resumehandle: *mut usize) -> u32);
windows_targets::link!("netapi32.dll" "system" fn NetApiBufferFree(buffer: *const c_void) -> u32);

const MAX_PREFERRED_LENGTH: u32 = u32::MAX;
const FILTER_NORMAL_ACCOUNT: u32 = 2;
const ERROR_MORE_DATA: u32 = 234;

const UF_ACCOUNTDISABLE: u32 = 0x2;
const UF_PASSWD_NOTREQD: u32 = 0x20;
const UF_PASSWD_CANT_CHANGE: u32 = 0x40;
const UF_DONT_EXPIRE_PASSWD: u32 = 0x10000;
const TIMEQ_FOREVER: u32 = u32::MAX;
/// Seconds from 1601 (FILETIME) to 1970 (the API's times).
const UNIX_EPOCH_SECS: u64 = 11_644_473_600;

/// Groups whose members can take control of the PC, or of part of it (well-known SIDs, the same
/// in every language): Administrators, Power Users, Backup Operators, Remote Desktop Users,
/// Network Configuration Operators, Distributed COM Users, Cryptographic Operators,
/// Hyper-V Administrators, Remote Management Users, Device Owners.
pub const PRIVILEGED_GROUPS: &[&str] = &[
    "S-1-5-32-544", "S-1-5-32-547", "S-1-5-32-551", "S-1-5-32-555", "S-1-5-32-556", "S-1-5-32-562", "S-1-5-32-569",
    "S-1-5-32-578", "S-1-5-32-580", "S-1-5-32-583",
];

/// USER_INFO_3
#[repr(C)]
struct UserInfo3 {
    name: *const u16,
    password: *const u16,
    password_age: u32,
    privilege: u32,
    home_dir: *const u16,
    comment: *const u16,
    flags: u32,
    script_path: *const u16,
    auth_flags: u32,
    full_name: *const u16,
    usr_comment: *const u16,
    parms: *const u16,
    workstations: *const u16,
    last_logon: u32,
    last_logoff: u32,
    acct_expires: u32,
    max_storage: u32,
    units_per_week: u32,
    logon_hours: *const u8,
    bad_pw_count: u32,
    num_logons: u32,
    logon_server: *const u16,
    country_code: u32,
    code_page: u32,
    user_id: u32,
    primary_group_id: u32,
    profile: *const u16,
    home_dir_drive: *const u16,
    password_expired: u32,
}

/// LOCALGROUP_INFO_1
#[repr(C)]
struct GroupInfo1 {
    name: *const u16,
    comment: *const u16,
}

/// LOCALGROUP_MEMBERS_INFO_2
#[repr(C)]
struct MemberInfo2 {
    sid: PSID,
    sid_usage: SID_NAME_USE,
    domain_and_name: *const u16,
}

/// A buffer allocated by the network management API.
struct NetBuffer(*mut u8);

impl Drop for NetBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { NetApiBufferFree(self.0 as *const c_void) };
        }
    }
}

/// Calls an enumeration function until it has returned everything; `each` gets every entry.
fn enumerate<T>(mut call: impl FnMut(&mut *mut u8, &mut u32, &mut u32) -> u32, mut each: impl FnMut(&T)) -> bool {
    loop {
        let (mut buf, mut read, mut total) = (std::ptr::null_mut(), 0u32, 0u32);
        let rc = call(&mut buf, &mut read, &mut total);
        let buf = NetBuffer(buf);
        if rc != 0 && rc != ERROR_MORE_DATA {
            return false;
        }
        if !buf.0.is_null() {
            let entries = unsafe { std::slice::from_raw_parts(buf.0 as *const T, read as usize) };
            entries.iter().for_each(&mut each);
        }
        if rc != ERROR_MORE_DATA || read == 0 {
            return true;
        }
    }
}

pub(super) fn sid_string(sid: PSID) -> Option<String> {
    if sid.is_null() {
        return None;
    }
    let mut s: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 {
        return None;
    }
    let text = unsafe { from_wide_ptr(s) };
    unsafe { LocalFree(s as _) };
    Some(text)
}

/// The SID of a local account or group, as text.
fn account_sid(name: &str) -> Option<String> {
    let w = wide(name);
    let mut sid = [0u8; 68];
    let (mut sid_len, mut dom_len) = (sid.len() as u32, 256u32);
    let mut domain = [0u16; 256];
    let mut usage: SID_NAME_USE = 0;
    let ok = unsafe {
        LookupAccountNameW(
            null(),
            w.as_ptr(),
            sid.as_mut_ptr() as PSID,
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut dom_len,
            &mut usage,
        )
    };
    if ok == 0 {
        return None;
    }
    sid_string(sid.as_mut_ptr() as PSID)
}

/// Seconds since 1970 to "2026-12-17 13:28" (local time).
fn unix_minutes(secs: u64) -> String {
    let t = win::format_filetime((secs + UNIX_EPOCH_SECS) * 10_000_000);
    t.get(..16).map(str::to_string).unwrap_or(t)
}

/// "2026-12-17" (local date) for seconds since 1970.
fn unix_date(secs: u64) -> String {
    let t = win::format_filetime((secs + UNIX_EPOCH_SECS) * 10_000_000);
    t.get(..10).map(str::to_string).unwrap_or(t)
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

/// Accounts that come with Windows, by the last part of their SID.
fn built_in(rid: u32) -> Option<&'static str> {
    match rid {
        500 => Some("Administrator account"),
        501 => Some("Guest account"),
        503 => Some("Account managed by Windows (DefaultAccount)"),
        504 => Some("Account of Microsoft Defender Application Guard"),
        _ => None,
    }
}

/// "PC\name" becomes "name" for accounts of this PC; other names ("NT AUTHORITY\INTERACTIVE",
/// "AzureAD\...") are kept whole.
fn member_name(full: &str, computer: &str) -> String {
    match full.split_once('\\') {
        Some((domain, name)) if domain.eq_ignore_ascii_case(computer) => name.to_string(),
        _ => full.to_string(),
    }
}

fn users(out: &mut Vec<SysItem>) {
    let computer = win::computer_name();
    let now = win::filetime_now() / 10_000_000;
    let mut resume = 0u32;
    enumerate::<UserInfo3>(
        |buf, read, total| unsafe {
            NetUserEnum(null(), 3, FILTER_NORMAL_ACCOUNT, buf, MAX_PREFERRED_LENGTH, read, total, &mut resume)
        },
        |u| {
            let name = unsafe { from_wide_ptr(u.name) };
            if name.is_empty() {
                return;
            }
            let mut it = SysItem::new("accounts", format!("User: {}", name));
            if let Some(sid) = account_sid(&format!(r"{}\{}", computer, name)) {
                it.set("SID", sid);
            }
            if let Some(what) = built_in(u.user_id) {
                it.set("Built-in", what);
            }
            for (label, p) in [("Full name", u.full_name), ("Description", u.comment)] {
                let v = unsafe { from_wide_ptr(p) };
                if !v.trim().is_empty() {
                    it.set(label, v.trim());
                }
            }
            it.set("Enabled", yes_no(u.flags & UF_ACCOUNTDISABLE == 0));
            it.set(
                "Privilege",
                match u.privilege {
                    2 => "administrator",
                    1 => "standard user",
                    _ => "guest",
                },
            );
            it.set(
                "Password required",
                if u.flags & UF_PASSWD_NOTREQD == 0 { "yes" } else { "no (an empty password is allowed)" },
            );
            it.set("Password expires", yes_no(u.flags & UF_DONT_EXPIRE_PASSWD == 0));
            it.set("User can change the password", yes_no(u.flags & UF_PASSWD_CANT_CHANGE == 0));
            // A day is enough: the time is worked out from an age in seconds, which would make it
            // move by a second from one reading to the next.
            it.set(
                "Password last set",
                if u.password_age == 0 { "never".to_string() } else { unix_date(now.saturating_sub(u.password_age as u64)) },
            );
            it.set(
                "Account expires",
                if u.acct_expires == TIMEQ_FOREVER { "never".to_string() } else { unix_date(u.acct_expires as u64) },
            );
            it.set(
                "Last logon",
                if u.last_logon == 0 { "never".to_string() } else { unix_minutes(u.last_logon as u64) },
            );
            out.push(it);
        },
    );
}

fn groups(out: &mut Vec<SysItem>) {
    let computer = win::computer_name();
    let mut list: Vec<(String, String)> = Vec::new();
    let mut resume = 0usize;
    enumerate::<GroupInfo1>(
        |buf, read, total| unsafe { NetLocalGroupEnum(null(), 1, buf, MAX_PREFERRED_LENGTH, read, total, &mut resume) },
        |g| list.push(unsafe { (from_wide_ptr(g.name), from_wide_ptr(g.comment)) }),
    );
    for (name, comment) in list {
        if name.is_empty() {
            continue;
        }
        let w = wide(&name);
        let mut members: Vec<String> = Vec::new();
        let mut resume = 0usize;
        let ok = enumerate::<MemberInfo2>(
            |buf, read, total| unsafe {
                NetLocalGroupGetMembers(null(), w.as_ptr(), 2, buf, MAX_PREFERRED_LENGTH, read, total, &mut resume)
            },
            |m| {
                let full = unsafe { from_wide_ptr(m.domain_and_name) };
                let shown = if full.is_empty() || full.ends_with('\\') {
                    sid_string(m.sid).unwrap_or_else(|| "?".into())
                } else {
                    member_name(&full, &computer)
                };
                members.push(shown);
            },
        );
        members.sort_by_key(|m| m.to_lowercase());
        let mut it = SysItem::new("accounts", format!("Group: {}", name));
        if let Some(sid) = account_sid(&name) {
            it.set("SID", sid);
        }
        if !comment.trim().is_empty() {
            it.set("Description", comment.trim());
        }
        it.set(
            "Members",
            match (ok, members.is_empty()) {
                (false, _) => crate::model::UNREADABLE.to_string(),
                (true, true) => "none".to_string(),
                (true, false) => members.join(", "),
            },
        );
        out.push(it);
    }
}

/// The local accounts and groups. Names of accounts and groups cannot hold commas: "Members" is
/// a list separated by ", ".
pub fn items() -> Vec<SysItem> {
    let mut out = Vec::new();
    users(&mut out);
    groups(&mut out);
    out
}

/// The names in a "Members" list.
pub fn members_of(list: &str) -> Vec<&str> {
    if list == "none" || list.starts_with('(') {
        return Vec::new();
    }
    list.split(", ").filter(|m| !m.is_empty()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_lists() {
        assert_eq!(member_name(r"PC1\alice", "pc1"), "alice");
        assert_eq!(member_name(r"NT AUTHORITY\INTERACTIVE", "PC1"), r"NT AUTHORITY\INTERACTIVE");
        assert_eq!(members_of("alice, NT AUTHORITY\\INTERACTIVE"), vec!["alice", r"NT AUTHORITY\INTERACTIVE"]);
        assert!(members_of("none").is_empty());
        assert!(members_of("(could not be read)").is_empty());
    }

    #[test]
    fn reads_this_pc() {
        let items = items();
        // Every Windows PC has the built-in Administrator account and the Administrators group.
        assert!(items.iter().any(|i| i.get("SID").is_some_and(|s| s.starts_with("S-1-5-21-") && s.ends_with("-500"))));
        assert!(items.iter().any(|i| i.get("SID") == Some("S-1-5-32-544")));
        assert!(items.iter().all(|i| i.key.starts_with("User: ") || i.key.starts_with("Group: ")));
    }
}
