//! Version 5. Stable configuration fields belong in comparisons. Ephemeral
//! session information (idle time, power, etc.) is kept out of snapshots.
use super::{field, item, Field, SysItem, CURRENT, INSTALL, NAME, PART, UNREADABLE, USER};
use crate::win;
use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW};
use windows_sys::Win32::System::SystemInformation::{EnumSystemFirmwareTables, ACPI};
use windows_sys::Win32::System::Time::FileTimeToSystemTime;
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

const INTERNATIONAL: &str = r"HKCU\Control Panel\International";
const WINDOWS_TIME: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters";
const TIME_ZONE: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation";
const BOOT: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";
const LANGUAGE: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Nls\Language";
const BUILD: &str = "Shared by installations of the same version. Can change with updates.";
const POLICY: &str = "Local setting. Policy or runtime state can differ.";

pub(super) const REGISTRY: &[Field] = &[
    field(
        "Windows",
        "Windows installation date",
        CURRENT,
        "InstallDate",
        INSTALL,
        "InstallDate in UTC and Unix seconds. A feature update can reset this date.",
    ),
    field(
        "Windows",
        "Windows installation time",
        CURRENT,
        "InstallTime",
        INSTALL,
        "InstallTime in UTC and Windows FILETIME units.",
    ),
    field(
        "Windows",
        "Boot ID",
        BOOT,
        "BootId",
        "Can change on startup.",
        "Windows prefetch BootId counter, not a globally unique boot GUID.",
    ),
    field(
        "Windows",
        "Windows build number",
        CURRENT,
        "CurrentBuild",
        BUILD,
        "Windows build recorded by setup.",
    ),
    field(
        "Windows",
        "Windows update revision",
        CURRENT,
        "UBR",
        BUILD,
        "Update build revision.",
    ),
    field(
        "Windows",
        "Windows edition",
        CURRENT,
        "EditionID",
        BUILD,
        "Windows edition identifier.",
    ),
    field(
        "Windows",
        "Windows display version",
        CURRENT,
        "DisplayVersion",
        BUILD,
        "Feature release.",
    ),
    field(
        "Windows",
        "Build lab",
        CURRENT,
        "BuildLabEx",
        BUILD,
        "Windows build, architecture and build branch.",
    ),
    field(
        "Windows",
        "Installation language",
        LANGUAGE,
        "InstallLanguage",
        INSTALL,
        "Windows installation language ID.",
    ),
    field(
        "Windows",
        "System language",
        LANGUAGE,
        "Default",
        NAME,
        "System locale ID for non-Unicode programs.",
    ),
    field("User", "Locale", INTERNATIONAL, "LocaleName", USER, "Regional format of this user."),
    field(
        "User",
        "Home region",
        r"HKCU\Control Panel\International\Geo",
        "Name",
        USER,
        "Configured region. Does not determine physical location.",
    ),
    field(
        "Windows",
        "Time zone",
        TIME_ZONE,
        "TimeZoneKeyName",
        NAME,
        "Configured Windows time zone.",
    ),
    field(
        "Network",
        "Time synchronization mode",
        WINDOWS_TIME,
        "Type",
        POLICY,
        "Windows Time synchronization setting.",
    ),
    field(
        "Network",
        "NTP peers",
        WINDOWS_TIME,
        "NtpServer",
        POLICY,
        "Configured peers. No time server was contacted.",
    ),
    field(
        "Privacy",
        "Developer mode setting",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock",
        "AllowDevelopmentWithoutDevLicense",
        POLICY,
        "Local developer mode setting.",
    ),
    field(
        "Privacy",
        "Insider branch setting",
        r"HKLM\SOFTWARE\Microsoft\WindowsSelfHost\Applicability",
        "BranchName",
        POLICY,
        "Saved branch, not proof of active membership.",
    ),
    field(
        "Privacy",
        "Secure Boot setting",
        r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
        POLICY,
        "See Security protections for firmware context.",
    ),
    field(
        "Privacy",
        "Remote Desktop denial setting",
        r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
        POLICY,
        "Local denial setting, not proof of reachability.",
    ),
    field(
        "Network",
        "User proxy enabled",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "ProxyEnable",
        POLICY,
        "User proxy switch only. Proxies can also be chosen per application.",
    ),
];

pub(super) const DESKTOP_ID: &str = "Claude Desktop installation ID";
pub(super) const CLI_ID: &str = "Claude Code local user ID";
const CAPACITY: &str = "Profile volume capacity (bytes)";
const ACPI_IDS: &str = "ACPI table signatures";
const DISPLAY_LANGUAGES: &str = "Display languages";
const CPU_NATIVE: &str = "Native processor level and revision";
pub(super) fn introduced(label: &str) -> bool {
    REGISTRY.iter().any(|f| f.label.eq_ignore_ascii_case(label))
        || [ACPI_IDS, CAPACITY, DESKTOP_ID, CLI_ID, DISPLAY_LANGUAGES, CPU_NATIVE]
            .iter()
            .chain(super::tpm::PUBLIC_LABELS)
            .any(|l| l.eq_ignore_ascii_case(label))
        || super::hardware::new_field(label)
}

pub(super) fn number(name: &str, ty: u32, bytes: &[u8]) -> Option<String> {
    let (ticks, raw) = match (name, ty) {
        ("BootId", win::REG_DWORD) => return Some(u32::from_le_bytes(bytes.try_into().ok()?).to_string()),
        ("InstallDate", win::REG_DWORD) => {
            let secs = u32::from_le_bytes(bytes.try_into().ok()?) as u64;
            ((secs + 11_644_473_600) * 10_000_000, secs)
        }
        ("InstallTime", win::REG_QWORD) => {
            let value = u64::from_le_bytes(bytes.try_into().ok()?);
            (value, value)
        }
        _ => return None,
    };
    let ft = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut time = SYSTEMTIME::default();
    if raw == 0 || unsafe { FileTimeToSystemTime(&ft, &mut time) } == 0 {
        return None;
    }
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC ({raw})",
        time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond
    ))
}

// Only the list of four-character table signatures. Do not fetch ACPI
// tables: some table contents include Windows activation material.
fn signatures() -> Option<String> {
    let mut data = [0u8; 4096];
    let len = unsafe { EnumSystemFirmwareTables(ACPI, data.as_mut_ptr(), data.len() as u32) } as usize;
    if len == 0 || !len.is_multiple_of(4) {
        return None;
    }
    let mut ids = data
        .get(..len)?
        .as_chunks::<4>()
        .0
        .iter()
        .map(|s| {
            if s.iter().all(|c| c.is_ascii_graphic() || *c == b' ') {
                String::from_utf8_lossy(s).into_owned()
            } else {
                crate::programs::hex(s)
            }
        })
        .collect::<Vec<_>>();
    ids.sort_unstable();
    Some(ids.join(", "))
}

fn capacity() -> Option<String> {
    let profile = std::env::var("USERPROFILE").ok()?;
    let root = profile.get(..3)?;
    if !root.as_bytes()[0].is_ascii_alphabetic() || &root[1..] != ":\\" || unsafe { GetDriveTypeW(win::wide(root).as_ptr()) } != DRIVE_FIXED
    {
        return None;
    }
    let mut bytes = 0;
    (unsafe { GetDiskFreeSpaceExW(win::wide(root).as_ptr(), std::ptr::null_mut(), &mut bytes, std::ptr::null_mut()) } != 0)
        .then(|| bytes.to_string())
}

/// Only requested by the current user, displayed immediately and never
/// appended to an inventory, an activity log or a saved session.
pub(crate) fn session_context() -> Vec<String> {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    use windows_sys::Win32::System::SystemInformation::GetTickCount64;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CMONITORS, SM_REMOTESESSION};
    let mut power = SYSTEM_POWER_STATUS::default();
    let mut input = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    let mut rows = vec![];
    let remote = unsafe { GetSystemMetrics(SM_REMOTESESSION) } != 0;
    rows.push(format!("Remote session flag • {}", if remote { "set" } else { "clear" }));
    rows.push(format!("Connected displays • {}", unsafe { GetSystemMetrics(SM_CMONITORS) }));
    if unsafe { GetSystemPowerStatus(&mut power) } != 0 {
        let source = match power.ACLineStatus {
            0 => "offline",
            1 => "online",
            _ => "unknown",
        };
        let battery = match (power.BatteryFlag, power.BatteryLifePercent) {
            (128, _) => "absent".into(),
            (_, n @ 0..=100) => format!("{n}%"),
            _ => "unknown".into(),
        };
        rows.push(format!("AC power • {source}   Battery • {battery}"));
    } else {
        rows.push("Power status unavailable".into());
    }
    if unsafe { GetLastInputInfo(&mut input) } != 0 {
        let age = (unsafe { GetTickCount64() } as u32).wrapping_sub(input.dwTime);
        if age <= i32::MAX as u32 {
            rows.push(format!("Time since input in this session • about {} s", age / 1000));
            return rows;
        }
    }
    rows.push("Time since input unavailable".into());
    rows
}

pub(super) fn collect(out: &mut Vec<SysItem>) {
    use windows_sys::Win32::System::SystemInformation::{GetNativeSystemInfo, SYSTEM_INFO};
    let mut cpu = SYSTEM_INFO::default();
    unsafe { GetNativeSystemInfo(&mut cpu) };
    let native = format!("Level {} / 0x{:04X}", cpu.wProcessorLevel, cpu.wProcessorRevision);
    out.push(item(
        "Hardware",
        CPU_NATIVE,
        "",
        &native,
        "GetNativeSystemInfo",
        PART,
        "Native system processor level and revision. Separate from WMI revision for individual processors.",
    ));
    let langs = crate::scan::policies::ui_languages().join(", ");
    out.push(item(
        "User",
        DISPLAY_LANGUAGES,
        "",
        &langs,
        "GetUserPreferredUILanguages",
        USER,
        "Preferred display languages in order.",
    ));
    for (scope, label, source, value, why) in [
        (
            "Hardware",
            ACPI_IDS,
            "EnumSystemFirmwareTables (ACPI)",
            signatures(),
            "Supported ACPI table names only. Shared by similar firmware.",
        ),
        (
            "Storage",
            CAPACITY,
            "GetDiskFreeSpaceExW",
            capacity(),
            "Total capacity available to this user on the local profile drive, subject to quotas.",
        ),
    ] {
        out.push(item(scope, label, "", value.as_deref().unwrap_or(UNREADABLE), source, PART, why));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn install_dates_and_boot_counters_are_typed() {
        assert_eq!(number("BootId", win::REG_DWORD, &0u32.to_le_bytes()).unwrap(), "0");
        assert!(number("InstallDate", win::REG_DWORD, &1704067200u32.to_le_bytes())
            .unwrap()
            .starts_with("2024-01-01 00:00:00 UTC"));
        assert!(number("InstallTime", win::REG_QWORD, &133485408000000000u64.to_le_bytes())
            .unwrap()
            .starts_with("2024-01-01 00:00:00 UTC"));
        assert!(number("InstallDate", win::REG_DWORD, &[1; 3]).is_none());
        assert!(number("BootId", win::REG_SZ, &[0; 4]).is_none());
    }
}
