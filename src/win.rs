//! Small helpers around the Win32 API: strings, handles, time, registry, elevation.

#![allow(dead_code)]

use std::ffi::c_void;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_MORE_DATA, ERROR_SUCCESS, FILETIME, HANDLE, INVALID_HANDLE_VALUE, SYSTEMTIME,
};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{
    AccessCheck, GetTokenInformation, TokenElevation, TokenElevationType, TokenElevationTypeFull, TokenLinkedToken,
    GENERIC_MAPPING, PSECURITY_DESCRIPTOR, TOKEN_ELEVATION, TOKEN_ELEVATION_TYPE, TOKEN_LINKED_TOKEN, TOKEN_QUERY,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    FormatMessageW, FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW, HKEY,
    HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ,
    KEY_WOW64_32KEY, KEY_WOW64_64KEY,
};
use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

// ---------------------------------------------------------------------------------------------
// Strings
// ---------------------------------------------------------------------------------------------

/// UTF-16, NUL-terminated.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// True when users without administrator rights could create the missing file `path`: the access
/// list of its folder, or of the first existing folder above it (where the missing folders would be
/// made), lets Everyone, Users, Authenticated Users or Interactive add entries. Deny entries are
/// not weighed, so a folder protected by one can still be reported as open.
pub fn users_can_create(path: &str) -> bool {
    const FILE_ADD_FILE: u32 = 0x2;
    const FILE_ADD_SUBDIRECTORY: u32 = 0x4;
    let mut need = FILE_ADD_FILE;
    let mut dir = crate::model::path_parent(path);
    while !dir.is_empty() {
        if std::path::Path::new(dir).is_dir() {
            return users_may(dir, need);
        }
        need = FILE_ADD_SUBDIRECTORY;
        let up = crate::model::path_parent(dir);
        if up.len() >= dir.len() {
            break;
        }
        dir = up;
    }
    false
}

/// Whether an allow entry of the folder's access list gives a group every user belongs to the
/// `need` right, or a right that leads to it.
fn users_may(dir: &str, need: u32) -> bool {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetAce, WinAuthenticatedUserSid, WinBuiltinUsersSid, WinInteractiveSid,
        WinWorldSid, ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    // GENERIC_ALL, GENERIC_WRITE, WRITE_DAC, WRITE_OWNER
    const ANY_WRITE: u32 = 0x1000_0000 | 0x4000_0000 | 0x0004_0000 | 0x0008_0000;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const INHERIT_ONLY_ACE: u8 = 0x08;
    const MAX_SID: usize = 68;

    let mut groups = [[0u8; MAX_SID]; 4];
    for (buf, kind) in groups.iter_mut().zip([WinWorldSid, WinBuiltinUsersSid, WinAuthenticatedUserSid, WinInteractiveSid]) {
        let mut len = MAX_SID as u32;
        unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut len) };
    }
    let name = wide(dir);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return false;
    }
    // No access list at all lets everyone in
    let mut open = dacl.is_null();
    if !open {
        let count = unsafe { (*dacl).AceCount } as u32;
        for i in 0..count {
            let mut ace: *mut c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
                continue;
            }
            let ace = ace as *const ACCESS_ALLOWED_ACE;
            let (header, mask) = unsafe { ((*ace).Header, (*ace).Mask) };
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE
                || header.AceFlags & INHERIT_ONLY_ACE != 0
                || mask & (need | ANY_WRITE) == 0
            {
                continue;
            }
            let sid = unsafe { std::ptr::addr_of!((*ace).SidStart) } as PSID;
            if groups.iter().any(|g| unsafe { EqualSid(sid, g.as_ptr() as PSID) } != 0) {
                open = true;
                break;
            }
        }
    }
    unsafe { LocalFree(sd) };
    open
}

/// Text up to the first NUL.
pub fn from_wide(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

/// # Safety
/// `p` must be null or point to a NUL-terminated UTF-16 string.
pub unsafe fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0usize;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// UTF-16LE bytes (as stored in the registry) to text, without trailing NULs.
pub fn utf16_bytes(data: &[u8]) -> String {
    let u: Vec<u16> = data.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
    let end = u.iter().rposition(|&c| c != 0).map(|i| i + 1).unwrap_or(0);
    String::from_utf16_lossy(&u[..end])
}

/// Path usable by the Win32 file functions beyond 260 characters ("\\?\" prefix).
pub fn long_path(p: &str) -> Vec<u16> {
    if p.starts_with(r"\\?\") || p.starts_with(r"\\.\") {
        return wide(p);
    }
    if let Some(rest) = p.strip_prefix(r"\\") {
        return wide(&format!(r"\\?\UNC\{}", rest));
    }
    wide(&format!(r"\\?\{}", p))
}

// ---------------------------------------------------------------------------------------------
// Errors and handles
// ---------------------------------------------------------------------------------------------

pub fn last_error() -> u32 {
    unsafe { GetLastError() }
}

pub fn error_message(code: u32) -> String {
    unsafe {
        let mut buf = [0u16; 512];
        let n = FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            std::ptr::null(),
            code,
            0,
            buf.as_mut_ptr(),
            buf.len() as u32,
            std::ptr::null(),
        );
        if n == 0 {
            return format!("error {}", code);
        }
        from_wide(&buf[..n as usize]).trim().to_string()
    }
}

/// Owned kernel handle, closed on drop.
pub struct Handle(pub HANDLE);

// SAFETY: a kernel handle belongs to the process and can be used and closed from any thread.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    pub fn is_valid(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.is_valid() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Process and machine
// ---------------------------------------------------------------------------------------------

/// Asks Windows not to slow this process down to save power. On processors with performance and
/// efficient cores (Intel since the 12th generation), Windows otherwise runs a program without a
/// window of its own in the foreground on the efficient cores when it sees fit, where reading
/// the registry takes twice as long (8 s instead of 4 on an i9-13900KS). For the window and the
/// command line, whose results the user waits for; not for the background watch.
pub fn prefer_speed() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, ProcessPowerThrottling, SetProcessInformation, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    };
    // Throttling of the execution speed controlled, and off
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: 0,
    };
    unsafe {
        SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            &state as *const PROCESS_POWER_THROTTLING_STATE as *const c_void,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
    }
}

/// True when the process runs elevated (as administrator).
pub fn is_admin() -> bool {
    static ADMIN: OnceLock<bool> = OnceLock::new();
    *ADMIN.get_or_init(|| unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    })
}

/// What the generic rights of a service's permissions stand for, for `token_has_access`.
pub const SERVICE_GENERIC_MAPPING: GENERIC_MAPPING =
    GENERIC_MAPPING { GenericRead: 0x2_008D, GenericWrite: 0x2_0002, GenericExecute: 0x2_0170, GenericAll: 0xF_01FF };

/// What the generic rights of a file's permissions stand for (scheduled tasks use file rights).
pub const FILE_GENERIC_MAPPING: GENERIC_MAPPING =
    GENERIC_MAPPING { GenericRead: 0x12_0089, GenericWrite: 0x12_0116, GenericExecute: 0x12_00A0, GenericAll: 0x1F_01FF };

/// What the generic rights of a process's permissions stand for. Reading (GenericRead) is what an
/// integrity label with "no read up" forbids: memory, information and permissions.
pub const PROCESS_GENERIC_MAPPING: GENERIC_MAPPING =
    GENERIC_MAPPING { GenericRead: 0x2_0410, GenericWrite: 0x2_0BEA, GenericExecute: 0x12_1000, GenericAll: 0x1F_FFFF };

/// When the process runs elevated through User Account Control: the token the same user has
/// without administrator rights (an identification token, enough to check access with). None
/// otherwise: not elevated, or an account that User Account Control does not split.
pub fn unelevated_token() -> Option<HANDLE> {
    // Kept as an integer: a raw handle cannot sit in a static
    static TOKEN: OnceLock<Option<usize>> = OnceLock::new();
    TOKEN.get_or_init(|| unsafe {
        let mut process: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut process) == 0 {
            return None;
        }
        let process = Handle(process);
        let mut kind: TOKEN_ELEVATION_TYPE = 0;
        let mut len = 0u32;
        let size = std::mem::size_of::<TOKEN_ELEVATION_TYPE>() as u32;
        if GetTokenInformation(process.0, TokenElevationType, &mut kind as *mut _ as *mut c_void, size, &mut len) == 0
            || kind != TokenElevationTypeFull
        {
            return None;
        }
        let mut linked = TOKEN_LINKED_TOKEN { LinkedToken: std::ptr::null_mut() };
        let size = std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32;
        if GetTokenInformation(process.0, TokenLinkedToken, &mut linked as *mut _ as *mut c_void, size, &mut len) == 0 {
            return None;
        }
        // Kept open for the life of the process
        (!linked.LinkedToken.is_null()).then_some(linked.LinkedToken as usize)
    })
    .map(|t| t as HANDLE)
}

/// Whether `token` (an impersonation or identification token) is granted `access` by the
/// permissions `sddl`, such as "D:(A;;FR;;;AU)", generic rights standing for what `mapping` says.
/// None when that cannot be told.
pub fn token_has_access(token: HANDLE, sddl: &str, access: u32, mapping: &GENERIC_MAPPING) -> Option<bool> {
    // AccessCheck needs an owner and a group: they do not change what the permissions grant
    let text = match (sddl.starts_with("O:"), sddl.contains("G:")) {
        (true, true) => sddl.to_string(),
        (false, false) => format!("O:SYG:SY{}", sddl),
        (false, true) => format!("O:SY{}", sddl),
        (true, false) => match sddl.find("D:") {
            Some(i) => format!("{}G:SY{}", &sddl[..i], &sddl[i..]),
            None => format!("{}G:SY", sddl),
        },
    };
    unsafe {
        let w = wide(&text);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
            == 0
        {
            return None;
        }
        // AccessCheck does not map the generic rights of the entries ("GA", "GR"...): map them
        {
            use windows_sys::Win32::Security::{GetAce, GetSecurityDescriptorDacl, MapGenericMask, ACL};
            let (mut present, mut defaulted) = (0i32, 0i32);
            let mut acl: *mut ACL = std::ptr::null_mut();
            if GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) != 0 && present != 0 && !acl.is_null() {
                for i in 0..(*acl).AceCount as u32 {
                    let mut ace: *mut c_void = std::ptr::null_mut();
                    // Every kind of entry has its access mask right after its 4-byte header
                    if GetAce(acl, i, &mut ace) != 0 && !ace.is_null() {
                        MapGenericMask((ace as *mut u8).add(4) as *mut u32, mapping);
                    }
                }
            }
        }
        // Room for the privileges AccessCheck reports using
        let mut privileges = [0u32; 64];
        let mut privileges_len = std::mem::size_of_val(&privileges) as u32;
        let (mut granted, mut status) = (0u32, 0i32);
        let ok = AccessCheck(
            sd,
            token,
            access,
            mapping,
            privileges.as_mut_ptr().cast(),
            &mut privileges_len,
            &mut granted,
            &mut status,
        );
        LocalFree(sd);
        (ok != 0).then_some(status != 0)
    }
}

/// The token of this process as an identification token, for the tests of access checks.
#[cfg(test)]
pub fn identification_token() -> Handle {
    use windows_sys::Win32::Security::{DuplicateToken, SecurityIdentification, TOKEN_DUPLICATE};
    unsafe {
        let mut process: HANDLE = std::ptr::null_mut();
        assert!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut process) != 0);
        let process = Handle(process);
        let mut token: HANDLE = std::ptr::null_mut();
        assert!(DuplicateToken(process.0, SecurityIdentification, &mut token) != 0);
        Handle(token)
    }
}

/// Root folders of the fixed drives ("C:\\").
pub fn fixed_drives() -> Vec<String> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| format!("{}:\\", (b'A' + i) as char))
        .filter(|root| unsafe { GetDriveTypeW(wide(root).as_ptr()) } == windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED)
        .collect()
}

/// The root of the EFI system partition ("\\?\Volume{…}\"), where the firmware finds the boot
/// programs (\EFI\Microsoft\Boot\bootmgfw.efi): a FAT volume that usually has no drive letter.
/// Found once, by its partition type (GPT type C12A7328-F81F-11D2-BA4B-00A0C93EC93B, or 0xEF on
/// an MBR disk); when no volume tells its type, a FAT volume without a mount point that holds an
/// \EFI folder. Reading its files needs administrator rights.
pub fn efi_partition() -> Option<String> {
    static ESP: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(find_efi_partition);
    ESP.clone()
}

fn find_efi_partition() -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{FindFirstVolumeW, FindNextVolumeW, FindVolumeClose};
    let mut name = [0u16; 64];
    let h = unsafe { FindFirstVolumeW(name.as_mut_ptr(), name.len() as u32) };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let (mut found, mut fallback) = (None, None);
    loop {
        // "\\?\Volume{…}\"
        let volume = from_wide(&name);
        match partition_is_efi(&volume) {
            Some(true) => {
                found = Some(volume);
                break;
            }
            Some(false) => {}
            None if fallback.is_none() && fat_efi_without_mount_point(&volume) => fallback = Some(volume),
            None => {}
        }
        if unsafe { FindNextVolumeW(h, name.as_mut_ptr(), name.len() as u32) } == 0 {
            break;
        }
    }
    unsafe { FindVolumeClose(h) };
    found.or(fallback)
}

/// Whether a volume ("\\?\Volume{…}\") is the EFI system partition, by its partition type; None
/// when the volume does not tell (not a partition of a disk, or it cannot be opened).
fn partition_is_efi(volume: &str) -> Option<bool> {
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::Ioctl::IOCTL_DISK_GET_PARTITION_INFO_EX;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    // The volume itself: its path without the last backslash. Asking its partition needs no access right.
    let device = wide(volume.trim_end_matches('\\'));
    let h = unsafe {
        CreateFileW(device.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut())
    };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let h = Handle(h);
    // PARTITION_INFORMATION_EX (144 bytes), aligned
    let mut info = [0u64; 18];
    let mut got = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h.0,
            IOCTL_DISK_GET_PARTITION_INFO_EX,
            std::ptr::null(),
            0,
            info.as_mut_ptr().cast(),
            std::mem::size_of_val(&info) as u32,
            &mut got,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || (got as usize) < 48 {
        return None;
    }
    let b: Vec<u8> = info.iter().flat_map(|w| w.to_le_bytes()).collect();
    partition_type_is_efi(&b)
}

/// C12A7328-F81F-11D2-BA4B-00A0C93EC93B, the GPT type of the EFI system partition, as stored (the
/// first three parts little-endian).
const EFI_TYPE: [u8; 16] = [0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B];

/// Whether a PARTITION_INFORMATION_EX is of the EFI system partition: the style (0 MBR, 1 GPT) at
/// 0; the MBR type byte, or the GPT type GUID, at 32. None for other styles (RAW).
fn partition_type_is_efi(b: &[u8]) -> Option<bool> {
    match u32::from_le_bytes(b.get(..4)?.try_into().ok()?) {
        0 => Some(*b.get(32)? == 0xEF),
        1 => Some(b.get(32..48)? == EFI_TYPE),
        _ => None,
    }
}

/// A FAT volume without a drive letter or mount point that holds an \EFI folder.
fn fat_efi_without_mount_point(volume: &str) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNamesForVolumeNameW};
    let w = wide(volume);
    let mut paths = [0u16; 512];
    let mut n = 0u32;
    if unsafe { GetVolumePathNamesForVolumeNameW(w.as_ptr(), paths.as_mut_ptr(), paths.len() as u32, &mut n) } == 0 || paths[0] != 0 {
        return false;
    }
    let mut fs = [0u16; 32];
    let ok = unsafe {
        GetVolumeInformationW(w.as_ptr(), std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), fs.as_mut_ptr(), fs.len() as u32)
    };
    ok != 0 && from_wide(&fs).to_ascii_uppercase().starts_with("FAT") && std::path::Path::new(&format!("{}EFI", volume)).is_dir()
}

pub fn computer_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "?".into())
}

pub fn user_name() -> String {
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "?".into());
    match std::env::var("USERDOMAIN") {
        Ok(d) if !d.is_empty() && !d.eq_ignore_ascii_case(&computer_name()) => format!("{}\\{}", d, user),
        _ => user,
    }
}

/// "C:\Windows"
pub fn windows_dir() -> &'static str {
    static DIR: OnceLock<String> = OnceLock::new();
    DIR.get_or_init(|| {
        std::env::var("SystemRoot")
            .or_else(|_| std::env::var("windir"))
            .unwrap_or_else(|_| r"C:\Windows".into())
            .trim_end_matches('\\')
            .to_string()
    })
}

/// Expands %VARIABLES% with the current environment.
pub fn expand_env(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    unsafe {
        let src = wide(s);
        let n = ExpandEnvironmentStringsW(src.as_ptr(), std::ptr::null_mut(), 0);
        if n == 0 {
            return s.to_string();
        }
        let mut buf = vec![0u16; n as usize + 1];
        if ExpandEnvironmentStringsW(src.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) == 0 {
            return s.to_string();
        }
        from_wide(&buf)
    }
}

/// "Windows 11 Pro 24H2 (build 26100.2605)"
pub fn os_description() -> String {
    let k = match RegKey::open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") {
        Some(k) => k,
        None => return "Windows".into(),
    };
    let mut name = k.string("ProductName").unwrap_or_else(|| "Windows".into());
    let build: u32 = k.string("CurrentBuild").and_then(|b| b.parse().ok()).unwrap_or(0);
    if build >= 22000 && name.contains("Windows 10") {
        name = name.replace("Windows 10", "Windows 11");
    }
    let disp = k.string("DisplayVersion").unwrap_or_default();
    let ubr = k.dword("UBR").unwrap_or(0);
    let mut s = name;
    if !disp.is_empty() {
        s.push(' ');
        s.push_str(&disp);
    }
    s.push_str(&format!(" (build {}.{})", build, ubr));
    s
}

// ---------------------------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------------------------

pub fn filetime_now() -> u64 {
    unsafe {
        let mut ft: FILETIME = std::mem::zeroed();
        GetSystemTimeAsFileTime(&mut ft);
        ft_to_u64(&ft)
    }
}

pub fn ft_to_u64(ft: &FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

pub fn u64_to_ft(v: u64) -> FILETIME {
    FILETIME { dwLowDateTime: v as u32, dwHighDateTime: (v >> 32) as u32 }
}

pub fn local_time(ft: u64) -> Option<SYSTEMTIME> {
    unsafe {
        let f = u64_to_ft(ft);
        let mut utc: SYSTEMTIME = std::mem::zeroed();
        if FileTimeToSystemTime(&f, &mut utc) == 0 {
            return None;
        }
        let mut local: SYSTEMTIME = std::mem::zeroed();
        if SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) == 0 {
            return None;
        }
        Some(local)
    }
}

/// "2026-12-17 13:28:02" (local time)
pub fn format_filetime(ft: u64) -> String {
    if ft == 0 {
        return "?".into();
    }
    match local_time(ft) {
        Some(t) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
        ),
        None => "?".into(),
    }
}

/// "13:28:02" (local time).
pub fn format_time(ft: u64) -> String {
    match local_time(ft) {
        Some(t) => format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond),
        None => "?".into(),
    }
}

/// "13:28:02.123" (local time), for live events.
pub fn format_time_ms(ft: u64) -> String {
    match local_time(ft) {
        Some(t) => format!("{:02}:{:02}:{:02}.{:03}", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds),
        None => "?".into(),
    }
}

/// "20261217-132802" (local time), used in file names.
pub fn format_filetime_compact(ft: u64) -> String {
    match local_time(ft) {
        Some(t) => format!("{:04}{:02}{:02}-{:02}{:02}{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond),
        None => "00000000-000000".into(),
    }
}

// ---------------------------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------------------------

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;
pub const REG_QWORD: u32 = 11;

pub fn root_from_name(name: &str) -> Option<HKEY> {
    match name.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => Some(HKEY_LOCAL_MACHINE),
        "HKCU" | "HKEY_CURRENT_USER" => Some(HKEY_CURRENT_USER),
        "HKU" | "HKEY_USERS" => Some(HKEY_USERS),
        "HKCR" | "HKEY_CLASSES_ROOT" => Some(HKEY_CLASSES_ROOT),
        "HKCC" | "HKEY_CURRENT_CONFIG" => Some(HKEY_CURRENT_CONFIG),
        _ => None,
    }
}

/// "HKLM\SOFTWARE\X" -> (HKEY_LOCAL_MACHINE, "SOFTWARE\X")
pub fn split_reg_path(path: &str) -> Option<(HKEY, &str)> {
    let (root, rest) = match path.find('\\') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (path, ""),
    };
    root_from_name(root).map(|h| (h, rest))
}

/// Registry data as display text: strings as-is, multi-strings joined with "; ", numbers in decimal, binary in hex.
pub fn reg_data_to_string(vtype: u32, data: &[u8]) -> String {
    match vtype {
        1 | 2 | 6 => utf16_bytes(data),
        7 => utf16_multi(data).join("; "),
        4 if data.len() >= 4 => u32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string(),
        11 if data.len() >= 8 => u64::from_le_bytes(data[..8].try_into().unwrap()).to_string(),
        _ => data.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" "),
    }
}

/// REG_MULTI_SZ entries.
pub fn utf16_multi(data: &[u8]) -> Vec<String> {
    let u: Vec<u16> = data.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
    u.split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
}

/// Open registry key, closed on drop. Opened read-only, 64-bit view unless asked otherwise.
pub struct RegKey(pub HKEY);

// SAFETY: an open registry key belongs to the process and can be used and closed from any thread.
unsafe impl Send for RegKey {}
unsafe impl Sync for RegKey {}

impl Drop for RegKey {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

pub struct RegKeyInfo {
    pub subkeys: u32,
    pub max_subkey_len: u32,
    pub values: u32,
    pub max_value_name_len: u32,
    pub max_value_len: u32,
    pub last_write: u64,
}

impl RegKey {
    pub fn open(root: HKEY, sub: &str) -> Option<RegKey> {
        Self::open_with(root, sub, KEY_READ | KEY_WOW64_64KEY)
    }

    /// Opens the 32-bit view (WOW6432Node) of a key.
    pub fn open_32(root: HKEY, sub: &str) -> Option<RegKey> {
        Self::open_with(root, sub, KEY_READ | KEY_WOW64_32KEY)
    }

    /// Opens "HKLM\SOFTWARE\..." style paths.
    pub fn open_path(path: &str) -> Option<RegKey> {
        let (r, s) = split_reg_path(path)?;
        Self::open(r, s)
    }

    pub fn open_with(root: HKEY, sub: &str, sam: u32) -> Option<RegKey> {
        unsafe {
            let w = wide(sub);
            let mut h: HKEY = std::ptr::null_mut();
            if RegOpenKeyExW(root, w.as_ptr(), 0, sam, &mut h) == ERROR_SUCCESS {
                Some(RegKey(h))
            } else {
                None
            }
        }
    }

    pub fn open_sub(&self, sub: &str) -> Option<RegKey> {
        Self::open_with(self.0, sub, KEY_READ)
    }

    /// Like `open_sub`, but tells a missing subkey (Ok(None)) from one that could not be opened
    /// (Err with the Windows error code, such as access denied).
    pub fn open_sub_checked(&self, sub: &str) -> Result<Option<RegKey>, u32> {
        const ERROR_FILE_NOT_FOUND: u32 = 2;
        unsafe {
            let w = wide(sub);
            let mut h: HKEY = std::ptr::null_mut();
            match RegOpenKeyExW(self.0, w.as_ptr(), 0, KEY_READ, &mut h) {
                ERROR_SUCCESS => Ok(Some(RegKey(h))),
                ERROR_FILE_NOT_FOUND => Ok(None),
                e => Err(e),
            }
        }
    }

    pub fn info(&self) -> Option<RegKeyInfo> {
        unsafe {
            let (mut sk, mut msk, mut nv, mut mvn, mut mvl) = (0u32, 0u32, 0u32, 0u32, 0u32);
            let mut ft: FILETIME = std::mem::zeroed();
            let rc = RegQueryInfoKeyW(
                self.0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                &mut sk,
                &mut msk,
                std::ptr::null_mut(),
                &mut nv,
                &mut mvn,
                &mut mvl,
                std::ptr::null_mut(),
                &mut ft,
            );
            if rc != ERROR_SUCCESS {
                return None;
            }
            Some(RegKeyInfo {
                subkeys: sk,
                max_subkey_len: msk,
                values: nv,
                max_value_name_len: mvn,
                max_value_len: mvl,
                last_write: ft_to_u64(&ft),
            })
        }
    }

    pub fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        let max = self.info().map(|i| i.max_subkey_len).unwrap_or(255);
        let mut buf = vec![0u16; max as usize + 2];
        let mut i = 0u32;
        loop {
            let mut len = buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    self.0,
                    i,
                    buf.as_mut_ptr(),
                    &mut len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if rc == ERROR_MORE_DATA {
                let n = buf.len() * 2;
                buf.resize(n, 0);
                continue;
            }
            if rc != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
            i += 1;
        }
        out
    }

    /// All values: (name, type, data).
    pub fn values(&self) -> Vec<(String, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let (mn, md) = self.info().map(|i| (i.max_value_name_len, i.max_value_len)).unwrap_or((16383, 4096));
        let mut name = vec![0u16; mn as usize + 2];
        let mut data = vec![0u8; md as usize + 8];
        let mut i = 0u32;
        loop {
            let mut nlen = name.len() as u32;
            let mut dlen = data.len() as u32;
            let mut vtype = 0u32;
            let rc = unsafe {
                RegEnumValueW(
                    self.0,
                    i,
                    name.as_mut_ptr(),
                    &mut nlen,
                    std::ptr::null(),
                    &mut vtype,
                    data.as_mut_ptr(),
                    &mut dlen,
                )
            };
            if rc == ERROR_MORE_DATA {
                // A value grew since RegQueryInfoKey: enlarge both buffers and retry the same index
                let n = name.len().max(16384);
                name.resize(n, 0);
                let d = (data.len() * 2).max(dlen as usize + 8);
                data.resize(d, 0);
                continue;
            }
            if rc != ERROR_SUCCESS {
                break;
            }
            out.push((String::from_utf16_lossy(&name[..nlen as usize]), vtype, data[..dlen as usize].to_vec()));
            i += 1;
        }
        out
    }

    pub fn raw(&self, name: &str) -> Option<(u32, Vec<u8>)> {
        unsafe {
            let w = wide(name);
            let mut vtype = 0u32;
            let mut len = 0u32;
            if RegQueryValueExW(self.0, w.as_ptr(), std::ptr::null(), &mut vtype, std::ptr::null_mut(), &mut len)
                != ERROR_SUCCESS
            {
                return None;
            }
            let mut buf = vec![0u8; len as usize + 8];
            loop {
                let mut l = buf.len() as u32;
                let rc = RegQueryValueExW(self.0, w.as_ptr(), std::ptr::null(), &mut vtype, buf.as_mut_ptr(), &mut l);
                if rc == ERROR_MORE_DATA {
                    let n = buf.len() * 2;
                    buf.resize(n, 0);
                    continue;
                }
                if rc != ERROR_SUCCESS {
                    return None;
                }
                buf.truncate(l as usize);
                return Some((vtype, buf));
            }
        }
    }

    /// Value as text (see reg_data_to_string). REG_EXPAND_SZ is not expanded.
    pub fn string(&self, name: &str) -> Option<String> {
        self.raw(name).map(|(t, d)| reg_data_to_string(t, &d))
    }

    pub fn dword(&self, name: &str) -> Option<u32> {
        match self.raw(name) {
            Some((_, d)) if d.len() >= 4 => Some(u32::from_le_bytes([d[0], d[1], d[2], d[3]])),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_checks() {
        let token = identification_token();
        const FILE_READ_DATA: u32 = 0x1;
        const SERVICE_QUERY_STATUS: u32 = 0x4;
        let read = |sddl: &str| token_has_access(token.0, sddl, FILE_READ_DATA, &FILE_GENERIC_MAPPING);
        assert_eq!(read("D:(A;;FR;;;WD)"), Some(true));
        assert_eq!(read("D:(A;;FRFX;;;AU)"), Some(true));
        assert_eq!(read("O:BAG:SYD:(A;;FA;;;SY)"), Some(false));
        assert_eq!(read("O:BAD:(A;;FR;;;WD)"), Some(true));
        assert_eq!(read("G:SYD:(A;;FR;;;WD)"), Some(true));
        // Administrators are granted it only when elevated: the group is deny-only otherwise
        assert_eq!(read("D:(A;;FA;;;BA)(A;;FA;;;SY)"), Some(is_admin()));
        // A deny entry wins; generic rights are mapped; execute does not read
        assert_eq!(read("D:(D;;FR;;;WD)(A;;FA;;;WD)"), Some(false));
        assert_eq!(read("D:(A;;GR;;;WD)"), Some(true));
        assert_eq!(read("D:(A;;FX;;;WD)"), Some(false));
        assert_eq!(read("not a security descriptor"), None);
        let state = |sddl: &str| token_has_access(token.0, sddl, SERVICE_QUERY_STATUS, &SERVICE_GENERIC_MAPPING);
        assert_eq!(state("D:(A;;CCLCSWLOCRRC;;;WD)"), Some(true));
        assert_eq!(state("D:(A;;CCSWLOCRRC;;;WD)"), Some(false));
        assert_eq!(state("D:(A;;GR;;;WD)"), Some(true));
        // Integrity labels count as they do for Windows: a process of a higher level that may not
        // be read from below (a service, a program run as administrator) cannot be read even when
        // its permissions let everyone do everything
        const PROCESS_VM_READ: u32 = 0x10;
        let memory = |sddl: &str| token_has_access(token.0, sddl, PROCESS_VM_READ, &PROCESS_GENERIC_MAPPING);
        assert_eq!(memory("D:(A;;GA;;;WD)"), Some(true));
        assert_eq!(memory("D:(A;;GA;;;WD)S:(ML;;NWNR;;;SI)"), Some(false));
        assert_eq!(memory("D:(A;;GA;;;WD)S:(ML;;NW;;;SI)"), Some(true));
        assert_eq!(memory("D:(A;;GA;;;WD)S:(ML;;NWNR;;;LW)"), Some(true));
        if !is_admin() {
            assert!(unelevated_token().is_none());
        } else if let Some(user) = unelevated_token() {
            // As administrator through UAC: the same user without elevation
            assert_eq!(token_has_access(user, "D:(A;;FA;;;BA)(A;;FA;;;SY)", FILE_READ_DATA, &FILE_GENERIC_MAPPING), Some(false));
            assert_eq!(token_has_access(user, "D:(A;;FRFX;;;AU)", FILE_READ_DATA, &FILE_GENERIC_MAPPING), Some(true));
            println!("token without elevation: checked");
        }
    }

    #[test]
    fn who_can_create_missing_files() {
        // Default Windows access lists: users may make folders at the root of the system drive,
        // never add files to System32
        let drive = &windows_dir()[..3];
        assert!(users_can_create(&format!("{drive}DeltaScope-missing-folder\\sub\\x.exe")));
        assert!(!users_can_create(&format!("{}\\System32\\DeltaScope-missing.exe", windows_dir())));
        assert!(!users_can_create(&format!("{}\\System32\\no-such-folder\\x.exe", windows_dir())));
    }
}
