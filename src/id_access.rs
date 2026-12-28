//! Fixed, non-sensitive labels shared by live events and process history.
//! Never persist WQL, arguments, value data, user names or queried paths.
use crate::scan::identity;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum Alerts {
    #[default]
    Off,
    Denied,
    All,
}

impl Alerts {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Self::Off),
            "denied" => Some(Self::Denied),
            "all" => Some(Self::All),
            _ => None,
        }
    }
    pub fn option(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Denied => "denied",
            Self::All => "all",
        }
    }
    pub fn matches(self, result: Outcome) -> bool {
        match self {
            Self::Off => false,
            Self::Denied => result == Outcome::Denied,
            Self::All => true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum Source {
    Registry,
    ValueName,
    KeyOpen,
    Enumeration,
    Multiple,
    Wmi,
    FileOpen,
    File,
}

impl Source {
    pub fn text(self) -> &'static str {
        match self {
            Self::Registry => "Registry value",
            Self::ValueName => "Value name only (key unresolved)",
            Self::KeyOpen => "Registry key open (value unknown)",
            Self::Enumeration => "Listing registry values (which fields are used is unknown)",
            Self::Multiple => "Multiple registry values (names unknown)",
            Self::Wmi => "WMI client",
            Self::FileOpen => "Settings file open (intent unknown)",
            Self::File => "Settings file read (field unknown)",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum Outcome {
    Success,
    Denied,
    Missing,
    Failed,
    Requested,
}

impl Outcome {
    pub fn text(self) -> &'static str {
        match self {
            Self::Success => "Query succeeded",
            Self::Denied => "Access denied",
            Self::Missing => "Not found",
            Self::Failed => "Query failed",
            Self::Requested => "Request observed (result unknown)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    pub label: String,
    pub source: Source,
    pub outcome: Outcome,
    pub status: Option<u32>,
}

impl Access {
    pub fn confidence(&self) -> &'static str {
        match self.source {
            Source::Registry => "High",
            Source::Wmi => "Medium",
            Source::KeyOpen | Source::FileOpen | Source::File | Source::ValueName | Source::Enumeration | Source::Multiple => "Low",
        }
    }
    pub fn description(&self) -> String {
        let code = self.status.filter(|s| *s != 0).map(|s| format!(" (0x{s:08X})")).unwrap_or_default();
        format!("{} · {}{code}", self.source.text(), self.outcome.text())
    }
    fn registry_outcome(status: u32) -> Option<Outcome> {
        Some(match status {
            0 => Outcome::Success,
            0xc0000022 | 5 => Outcome::Denied,
            0xc0000034 | 0xc000003a | 2 | 3 => Outcome::Missing,
            // Sizing calls are not independently completed reads.
            0x80000005 | 0xc0000023 | 0xc0000004 | 234 | 122 => return None,
            _ => Outcome::Failed,
        })
    }
    pub fn registry_list(path: &str, status: u32, multiple: bool) -> Option<Self> {
        let label = identity::key_label(path)?;
        let outcome = Self::registry_outcome(status)?;
        let source = if multiple { Source::Multiple } else { Source::Enumeration };
        Some(Self {
            label: label.into(),
            source,
            outcome,
            status: Some(status),
        })
    }
    pub fn registry(path: Option<&str>, name: &str, status: u32) -> Option<Self> {
        let outcome = Self::registry_outcome(status)?;
        let (source, label) = match path {
            Some(path) => (
                Source::Registry,
                identity::registry_label(path, name).or_else(|| metadata_label(path, name))?,
            ),
            None => (Source::ValueName, identity::registry_hint(name)?),
        };
        Some(Self {
            label: label.into(),
            source,
            outcome,
            status: Some(status),
        })
    }
    pub fn denied_key(path: &str, status: u32) -> Option<Self> {
        if !matches!(status, 0xc0000022 | 5) {
            return None;
        }
        Some(Self {
            label: identity::key_label(path)?.into(),
            source: Source::KeyOpen,
            outcome: Outcome::Denied,
            status: Some(status),
        })
    }
    pub fn file(path: &str) -> Option<Self> {
        let suffix = |s: &str| {
            path.get(path.len().saturating_sub(s.len())..)
                .is_some_and(|p| p.eq_ignore_ascii_case(s))
        };
        let label = if suffix(r"\Claude\ant-did") {
            "Claude Desktop installation file"
        } else if suffix(r"\.claude.json") {
            "Claude Code configuration file"
        } else if suffix(r"\datareporting\state.json") {
            "Profile telemetry settings file"
        } else if suffix(r"\User\globalStorage\storage.json") {
            "Editor telemetry settings file"
        } else if suffix(r"\User Data\Local State") {
            "Browser local state file"
        } else {
            let name = path.rsplit('\\').next()?;
            if ![
                "machineid",
                "machine-id",
                "deviceid",
                "installid",
                "telemetry.json",
                "installation.json",
            ]
            .iter()
            .any(|v| name.eq_ignore_ascii_case(v))
            {
                return None;
            }
            "Possible application identifier file"
        };
        Some(Self {
            label: label.into(),
            source: Source::File,
            outcome: Outcome::Requested,
            status: None,
        })
    }
    pub fn wmi(operation: &str, error: Option<u32>) -> Option<Self> {
        let label = wmi_label(operation)?;
        let outcome = match error {
            None => Outcome::Requested,
            Some(0x80070005 | 0x80041003 | 5) => Outcome::Denied,
            Some(0x80041002) => Outcome::Missing,
            Some(0) => return None,
            Some(_) => Outcome::Failed,
        };
        Some(Self {
            label: label.into(),
            source: Source::Wmi,
            outcome,
            status: error,
        })
    }
}

// These are observations only, not additional registry values to copy.
fn metadata_label(path: &str, name: &str) -> Option<&'static str> {
    if path.eq_ignore_ascii_case(r"HKLM\HARDWARE\DESCRIPTION\System\BIOS") {
        return [
            "BIOSVendor",
            "BIOSVersion",
            "BIOSReleaseDate",
            "SystemManufacturer",
            "SystemProductName",
            "BaseBoardManufacturer",
            "BaseBoardProduct",
        ]
        .into_iter()
        .find(|f| f.eq_ignore_ascii_case(name));
    }
    if name.eq_ignore_ascii_case("ProcessorNameString")
        && path
            .to_ascii_lowercase()
            .starts_with(r"hklm\hardware\description\system\centralprocessor\")
    {
        return Some("CPU model");
    }
    if name.eq_ignore_ascii_case("NetworkAddress")
        && path
            .to_ascii_lowercase()
            .contains(r"\control\class\{4d36e972-e325-11ce-bfc1-08002be10318}\")
    {
        return Some("Configured adapter address");
    }
    if name.eq_ignore_ascii_case("Guid")
        && path
            .to_ascii_lowercase()
            .starts_with(r"hklm\software\microsoft\windows nt\currentversion\profilelist\s-1-")
    {
        return Some("Profile GUID");
    }
    None
}

// Restrict matching to the class token of a WMI query or object path. In
// particular never match a class name mentioned in a WHERE string literal.
fn wmi_label(operation: &str) -> Option<&'static str> {
    if operation.len() > 16384 {
        return None;
    }
    let lower = operation.to_ascii_lowercase();
    let mut parts = lower.split_ascii_whitespace();
    let mut projection = Vec::new();
    let class = if parts.by_ref().any(|t| t == "select") {
        let mut fields = parts.by_ref().take_while(|t| *t != "from");
        for field in &mut fields {
            projection.extend(field.split(',').filter(|s| !s.is_empty()));
            if projection.len() > 128 {
                return None;
            }
        }
        parts.next()?
    } else {
        if !lower.contains("::getobject") && !lower.contains("::createinstanceenum") {
            return None;
        }
        lower.split_once(" - ")?.1.split_once(':')?.1.trim().split(['.', ' ', '=']).next()?
    };
    let only = if projection.len() == 1 { projection[0] } else { "" };
    Some(match (class, only) {
        ("win32_computersystemproduct", "uuid") => "SMBIOS UUID",
        ("win32_baseboard", "serialnumber") => "Motherboard serial number",
        ("win32_bios", "serialnumber") => "BIOS serial number",
        ("win32_processor", "processorid") => "Processor ID",
        ("win32_diskdrive" | "msft_physicaldisk" | "msft_disk", "serialnumber") => "Disk serial number",
        ("win32_physicalmemory", "serialnumber") => "RAM serial number",
        ("win32_operatingsystem", "installdate") => "Windows installation date",
        ("win32_operatingsystem", "serialnumber") => "Product ID",
        ("win32_networkadapter" | "win32_networkadapterconfiguration" | "msft_netadapter", "macaddress") => "MAC address",
        ("win32_computersystemproduct", _) => "Computer product information",
        ("win32_computersystem", _) => "Computer configuration",
        ("win32_systemenclosure", _) => "Chassis information",
        ("win32_processor", _) => "CPU information",
        ("win32_bios", _) => "BIOS information",
        ("win32_baseboard", _) => "Motherboard information",
        ("win32_physicalmemory" | "win32_physicalmemoryarray", _) => "RAM information",
        ("win32_videocontroller", _) => "GPU information",
        ("wmimonitorid" | "win32_desktopmonitor", _) => "Monitor information",
        ("win32_sounddevice", _) => "Audio device information",
        ("win32_pnpentity" | "win32_pnpsigneddriver", _) => "Device information",
        ("win32_diskdrive" | "msft_physicaldisk" | "msft_disk" | "win32_physicalmedia", _) => "Disk information",
        ("win32_volume" | "win32_logicaldisk" | "msft_partition" | "msft_volume", _) => "Volume information",
        ("win32_networkadapter" | "win32_networkadapterconfiguration" | "msft_netadapter" | "msft_netipaddress", _) => {
            "Network adapter information"
        }
        ("win32_operatingsystem", _) => "Windows information",
        ("win32_tpm", _) => "TPM information",
        ("softwarelicensingproduct" | "softwarelicensingservice", _) => "Windows licensing information",
        ("win32_useraccount" | "win32_userprofile" | "win32_group", _) => "Account information",
        ("msft_mpcomputerstatus" | "win32_encryptablevolume" | "win32_deviceguard" | "antivirusproduct", _) => "Security configuration",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wmi_keeps_only_metadata() {
        let a = Access::wmi(
            r"Start IWbemServices::ExecQuery - root\cimv2 : SELECT UUID FROM Win32_ComputerSystemProduct WHERE Name='private'",
            None,
        )
        .unwrap();
        assert_eq!(a.label, "SMBIOS UUID");
        assert_eq!(a.outcome, Outcome::Requested);
        assert!(!serde_json::to_string(&a).unwrap().contains("private"));
        assert!(Access::wmi("select * from Win32_Service where name='Win32_BIOS'", None).is_none());
        assert_eq!(
            Access::wmi("SELECT * FROM Win32_BIOS", Some(0x80041003)).unwrap().outcome,
            Outcome::Denied
        );
        assert_eq!(
            Access::wmi("select serialnumber,product from Win32_BaseBoard", None).unwrap().label,
            "Motherboard information"
        );
    }
    #[test]
    fn access_results_and_scope_are_not_interchangeable() {
        let key = r"HKLM\SOFTWARE\Microsoft\Cryptography";
        let path = Some(key);
        assert_eq!(Access::registry(path, "MachineGuid", 0xc0000022).unwrap().outcome, Outcome::Denied);
        assert_eq!(Access::registry(path, "MachineGuid", 0xc0000034).unwrap().outcome, Outcome::Missing);
        assert!(Access::registry(path, "MachineGuid", 0xc0000023).is_none());
        assert_eq!(Access::registry(None, "MachineGuid", 0).unwrap().source, Source::ValueName);
        assert!(Access::registry(None, "Name", 0).is_none());
        assert!(Access::registry(Some(r"HKLM\SYSTEM\Example"), "MachineGuid", 0).is_none());
        let a = Access::registry_list(key, 0, true).unwrap();
        assert_eq!(a.source, Source::Multiple);
        assert!(Access::registry_list(r"HKLM\SYSTEM\Example", 0, false).is_none());
        assert_eq!(Access::file(r"X:\USER DATA\LOCAL STATE").unwrap().confidence(), "Low");
        assert!(Access::file(r"C:\USERS\PERSON\SECRETS.JSON").is_none());
        assert_eq!(Access::file(r"C:\USERS\PERSON\.CLAUDE.JSON").unwrap().outcome, Outcome::Requested);
        assert!(Alerts::Denied.matches(Outcome::Denied));
        assert!(!Alerts::Denied.matches(Outcome::Requested));
    }
}
