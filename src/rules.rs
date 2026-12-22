//! Categories, noise rules and "points of interest" rules.

use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use regex::{Regex, RegexBuilder};

use crate::model::{is_under, path_extension, path_parent, Change, ChangeKind, HIDDEN_FROM_ADMINS};
use crate::win;

// ---------------------------------------------------------------------------------------------
// Categories
// ---------------------------------------------------------------------------------------------

/// (id, label), in display order.
pub const CATEGORIES: &[(&str, &str)] = &[
    ("files", "Files and folders"),
    ("registry", "Registry"),
    ("programs", "Installed programs"),
    ("appx", "Store apps"),
    ("wsl", "WSL distributions"),
    ("extensions", "Browser extensions"),
    ("updates", "Windows updates"),
    ("services", "Services"),
    ("drivers", "Drivers"),
    ("kernel", "Loaded kernel drivers"),
    ("filters", "File system filters"),
    ("hidden", "Files hidden from Windows"),
    ("identity", "System Identity"),
    ("appids", "Application Identifiers"),
    ("devices", "Devices"),
    ("startup", "Autostart entries"),
    ("tasks", "Scheduled tasks"),
    ("bits", "BITS jobs"),
    ("accounts", "Local accounts"),
    ("credentials", "Saved credentials"),
    ("policies", "Group Policy"),
    ("secpolicy", "Security policy"),
    ("protection", "Security protections"),
    ("processes", "Running processes"),
    ("modules", "Loaded DLLs"),
    ("memory", "Code in memory"),
    ("ports", "Open network ports"),
    ("firewall", "Firewall rules"),
    ("network", "Network settings"),
    ("env", "Environment variables"),
    ("hosts", "Hosts file"),
    ("certs", "Trusted certificates"),
    ("trust", "Trust providers"),
    ("wmi", "WMI subscriptions"),
    ("defender", "Microsoft Defender exclusions"),
    ("eventlogs", "Event logs"),
    ("shadows", "Shadow copies"),
    ("executed", "Programs run"),
    ("srum", "Network use by program"),
    ("commands", "Commands typed"),
    ("opened", "Files opened recently"),
    ("shellbags", "Folders opened"),
    ("crashes", "Program crashes"),
    ("events", "Important events"),
    // Seen only by the live monitor, as administrator (its event trace)
    ("threads", "Threads started in another program"),
    ("reads", "Sensitive files read"),
    ("idaccess", "Identifier access"),
    ("scripts", "Scripts run"),
];

/// Properties whose change alone is treated as noise.
const VOLATILE: &[(&str, &[&str])] = &[
    ("services", &["State"]),
    ("drivers", &["State"]),
    ("processes", &["Instances", "Command line"]),
    ("modules", &["Processes"]),
    ("ports", &["Process"]),
    // Antivirus definitions age; what Security Center says of other products, repeated on
    // Windows' own protections; the DNS servers a network gives
    ("protection", &["Definitions", "Other antivirus", "Other firewall"]),
    ("network", &["DHCP DNS servers"]),
    ("accounts", &["Last logon"]),
    // The name the Administrative Templates give a policy: display only
    ("policies", &["Policy"]),
    ("extensions", &["Version"]),
    // Jobs move on by themselves: what they transfer and run is what counts
    ("bits", &["State", "Modified", "Completed", "Progress"]),
    // Plugging a known device in again changes nothing on the PC (the timeline shows it)
    ("devices", &["Connected now", "Last connected", "Last removed"]),
    // Typed or opened again: the timeline shows it
    ("commands", &["Times", "Last typed"]),
    ("opened", &["Last opened", "Times opened", "Still there", "Seen by", "Pinned"]),
    // A distribution's virtual disk changes whenever it runs
    ("wsl", &["Disk size", "Disk modified"]),
    // Volumes come and go (USB drives)
    ("filters", &["Instances"]),
    // Programs rewrite their saved tokens all the time
    ("credentials", &["Last written"]),
    // A new process, a few more pages: the program and the finding are what counts
    ("memory", &["Process IDs", "Regions", "Size", "Addresses"]),
    // Windows moves a report from its queue to its archive once it is sent
    ("crashes", &["Report folder"]),
];

/// Added to the failure program of a service when no failure action runs it.
pub const FAILURE_PROGRAM_UNUSED: &str = " (not used: no failure action runs it)";

/// Security options left in a state that weakens the PC: (end of the registry value, numbers
/// that are risky, reason).
const RISKY_SECURITY_OPTIONS: &[(&str, &[u32], &str)] = &[
    (r"\Policies\System\EnableLUA", &[0], "User Account Control is off: every program of an administrator runs with full rights"),
    (r"\Policies\System\ConsentPromptBehaviorAdmin", &[0], "Programs of administrators get full rights without any prompt"),
    (r"\Control\Lsa\LimitBlankPasswordUse", &[0], "Accounts without a password can be used from the network"),
    (r"\Control\Lsa\LmCompatibilityLevel", &[0, 1, 2], "Windows still sends LM or NTLMv1 responses, which are easy to crack"),
    (r"\Control\Lsa\NoLMHash", &[0], "Windows keeps the weak LAN Manager hash of new passwords"),
    (r"\Control\Lsa\EveryoneIncludesAnonymous", &[1], "Anonymous users get the permissions of Everyone"),
    (r"\Control\Lsa\RestrictAnonymousSAM", &[0], "Anyone on the network can list the accounts of this PC"),
    (r"\Parameters\RestrictNullSessAccess", &[0], "Anonymous users can open shares and named pipes"),
];

/// A security option in a state that weakens the PC (see `RISKY_SECURITY_OPTIONS`).
pub fn security_option_risk(it: &crate::model::SysItem) -> Option<&'static str> {
    let (path, number) = it.get("Registry value")?.rsplit_once(" = ")?;
    let number: u32 = number.trim().parse().ok()?;
    let path = path.to_ascii_lowercase();
    RISKY_SECURITY_OPTIONS
        .iter()
        .find(|(end, risky, _)| path.ends_with(&end.to_ascii_lowercase()) && risky.contains(&number))
        .map(|x| x.2)
}

/// Services that protect the PC: disabling one is flagged.
const SECURITY_SERVICES: &[&str] = &[
    "WinDefend",
    "WdNisSvc",
    "Sense",
    "SecurityHealthService",
    "wscsvc",
    "mpssvc",
    "BFE",
    "EventLog",
    "wuauserv",
];

/// Drivers of Microsoft Defender: disabling one is flagged.
const SECURITY_DRIVERS: &[&str] = &["WdFilter", "WdBoot", "WdNisDrv"];

pub fn label(id: &str) -> &str {
    match id {
        // Messages of the live monitor itself (not a category that is scanned)
        "monitor" => "Monitor messages",
        _ => CATEGORIES.iter().find(|c| c.0 == id).map(|c| c.1).unwrap_or(id),
    }
}

/// The id of a category from its label, as the exports write it ("Files and folders" -> "files"),
/// or the label itself when no category has it.
pub fn id_of_label(text: &str) -> String {
    let l = text.trim();
    if l.eq_ignore_ascii_case(label("monitor")) {
        return "monitor".into();
    }
    CATEGORIES.iter().find(|c| c.1.eq_ignore_ascii_case(l) || c.0 == l).map_or(l, |c| c.0).to_string()
}

/// The categories among `ids`, once each, in display order (then any other by name).
pub fn in_display_order<'a>(ids: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut v: Vec<&str> = ids.into_iter().collect::<std::collections::BTreeSet<&str>>().into_iter().collect();
    v.sort_by_cached_key(|id| (index_of(id), *id));
    v
}

/// A category's label inside a sentence: "scheduled tasks", "loaded DLLs", "files hidden from
/// Windows". Names and acronyms keep their capitals: "BITS jobs", "Windows updates".
pub fn in_sentence(label: &str) -> String {
    let first = label.split(' ').next().unwrap_or("");
    let letters = || first.chars().filter(|c| c.is_alphabetic());
    let acronym = letters().count() > 1 && letters().all(char::is_uppercase);
    if acronym || ["Windows", "Microsoft", "Group"].contains(&first) {
        return label.to_string();
    }
    let mut chars = label.chars();
    chars.next().map(|c| c.to_lowercase().chain(chars).collect()).unwrap_or_default()
}

pub fn index_of(id: &str) -> usize {
    CATEGORIES.iter().position(|c| c.0 == id).unwrap_or(CATEGORIES.len())
}

pub fn is_volatile(cat: &str, prop: &str) -> bool {
    VOLATILE.iter().any(|(c, props)| *c == cat && props.contains(&prop))
}

// ---------------------------------------------------------------------------------------------
// Path patterns
// ---------------------------------------------------------------------------------------------

/// Path patterns: "*" = one level, "**" = any number of levels, "?" = one character.
/// A pattern matches the path and everything below it, unless it ends with "$" (exact match only).
pub struct PathRules {
    re: Option<Regex>,
}

impl PathRules {
    pub fn new<S: AsRef<str>>(patterns: &[S]) -> PathRules {
        let mut parts = Vec::new();
        for p0 in patterns {
            let mut p = p0.as_ref().trim().to_string();
            if p.is_empty() || p.starts_with('#') {
                continue;
            }
            let exact = p.ends_with('$') && !p.ends_with("\\$");
            if exact {
                p.pop();
            }
            let r = regex::escape(&p)
                .replace(r"\*\*", "\u{1}")
                .replace(r"\*", r"[^\\]*")
                .replace(r"\?", r"[^\\]")
                .replace('\u{1}', ".*");
            parts.push(if exact { format!("(?:{})$", r) } else { format!(r"(?:{})(?:\\.*)?$", r) });
        }
        let re = if parts.is_empty() {
            None
        } else {
            RegexBuilder::new(&format!("^(?:{})", parts.join("|")))
                .case_insensitive(true)
                .size_limit(256 << 20)
                .dfa_size_limit(64 << 20)
                .build()
                .ok()
        };
        PathRules { re }
    }

    pub fn is_match(&self, path: &str) -> bool {
        self.re.as_ref().is_some_and(|r| r.is_match(path))
    }
}

// ---------------------------------------------------------------------------------------------
// Rule lists
// ---------------------------------------------------------------------------------------------

/// Places Windows and common apps change all the time: hidden by default ("Hide noise").
pub const FILE_NOISE: &[&str] = &[
    r"?:\pagefile.sys", r"?:\swapfile.sys", r"?:\hiberfil.sys", r"?:\DumpStack.log*", r"?:\$Recycle.Bin", r"?:\System Volume Information",
    r"?:\$WinREAgent", r"?:\$Extend", r"?:\Windows\Temp", r"?:\Windows\SystemTemp", r"?:\Windows\Prefetch", r"?:\Windows\Logs",
    r"?:\Windows\SoftwareDistribution", r"?:\Windows\System32\winevt", r"?:\Windows\System32\LogFiles", r"?:\Windows\System32\sru",
    r"?:\Windows\System32\config", r"?:\Windows\System32\wdi", r"?:\Windows\System32\catroot2", r"?:\Windows\System32\Tasks_Migrated",
    r"?:\Windows\ServiceProfiles", r"?:\Windows\ServiceState", r"?:\Windows\appcompat", r"?:\Windows\bootstat.dat", r"?:\Windows\debug",
    r"?:\Windows\INF\setupapi.*.log", r"?:\Windows\WinSxS\Temp", r"?:\Windows\WinSxS\ManifestCache", r"?:\Windows\Panther",
    r"?:\Windows\Performance\WinSAT", r"?:\Windows\System32\spool\PRINTERS", r"?:\Windows\System32\DriverStore\Temp",
    r"?:\ProgramData\Microsoft\Windows Defender", r"?:\ProgramData\Microsoft\Search", r"?:\ProgramData\Microsoft\Windows\WER",
    r"?:\ProgramData\Microsoft\Diagnosis", r"?:\ProgramData\Microsoft\Network\Downloader", r"?:\ProgramData\USOPrivate", r"?:\ProgramData\USOShared",
    r"?:\ProgramData\Microsoft\Windows\DeviceMetadataCache", r"?:\ProgramData\Microsoft\Windows\AppRepository", r"?:\ProgramData\Microsoft\Windows\wfp",
    r"?:\ProgramData\Microsoft\Windows\Caches", r"?:\ProgramData\Microsoft\EdgeUpdate\Log", r"?:\ProgramData\Microsoft\Windows\Start Menu\Programs\*.lnk$",
    r"?:\Users\*\NTUSER.DAT*", r"?:\Users\*\ntuser.ini", r"?:\Users\*\AppData\Local\Temp",
    r"?:\Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat*", r"?:\Users\*\AppData\Local\Microsoft\Windows\Explorer",
    r"?:\Users\*\AppData\Local\Microsoft\Windows\INetCache", r"?:\Users\*\AppData\Local\Microsoft\Windows\INetCookies",
    r"?:\Users\*\AppData\Local\Microsoft\Windows\WebCache*", r"?:\Users\*\AppData\Local\Microsoft\Windows\Notifications",
    r"?:\Users\*\AppData\Local\Microsoft\Windows\History", r"?:\Users\*\AppData\Local\Microsoft\Windows\Caches",
    r"?:\Users\*\AppData\Local\Microsoft\Windows\ActionCenterCache", r"?:\Users\*\AppData\Local\Microsoft\Windows\SettingSync",
    r"?:\Users\*\AppData\Local\Microsoft\Windows\PowerShell", r"?:\Users\*\AppData\Local\Microsoft\CLR_v4.0*",
    r"?:\Users\*\AppData\Local\ConnectedDevicesPlatform", r"?:\Users\*\AppData\Local\D3DSCache", r"?:\Users\*\AppData\Local\CrashDumps",
    r"?:\Users\*\AppData\Local\IconCache.db", r"?:\Users\*\AppData\Local\Packages\*\AC", r"?:\Users\*\AppData\Local\Packages\*\TempState",
    r"?:\Users\*\AppData\Local\Packages\*\LocalCache", r"?:\Users\*\AppData\Local\Packages\*\LocalState", r"?:\Users\*\AppData\Local\Packages\*\Settings",
    r"?:\Users\*\AppData\Local\Packages\*\SystemAppData", r"?:\Users\*\AppData\Local\Packages\*\RoamingState",
    r"?:\Users\*\AppData\Local\Microsoft\Edge\User Data", r"?:\Users\*\AppData\Local\Google\Chrome\User Data",
    r"?:\Users\*\AppData\Local\BraveSoftware\Brave-Browser\User Data", r"?:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles",
    r"?:\Users\*\AppData\Local\Mozilla\Firefox\Profiles", r"?:\Users\*\AppData\Roaming\Microsoft\Windows\Recent",
    r"?:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine", r"?:\Users\*\AppData\Local\Microsoft\OneDrive\logs",
    r"?:\Users\*\AppData\Local\Microsoft\OneDrive\setup\logs", r"?:\Users\*\AppData\LocalLow\Microsoft\CryptnetUrlCache",
    r"?:\Users\*\AppData\Local\Microsoft\Windows\Shell\*.dat",
    // Caches that Chromium-based browsers and Electron apps (Discord, Spotify, Teams, VS Code...) rewrite all the time
    r"**\GPUCache", r"**\Code Cache", r"**\GrShaderCache", r"**\ShaderCache", r"**\DawnCache", r"**\DawnGraphiteCache",
    r"**\DawnWebGPUCache", r"**\Cache\Cache_Data", r"**\Service Worker\CacheStorage", r"**\Service Worker\ScriptCache", r"**\Crashpad",
    r"?:\Users\*\AppData\Local\Spotify\Data", r"?:\Users\*\AppData\Local\Spotify\Browser",
    // Log and trace files
    r"**\*.log", r"**\*.etl",
];

/// Exceptions to the noise rules: always shown (browser extensions can be installed silently).
pub const FILE_KEEP: &[&str] = &[r"**\Extensions"];

pub const REGISTRY_NOISE: &[&str] = &[
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\SessionInfo", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StreamMRU", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Streams",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\CIDSizeMRU", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\CloudStore", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Search",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications", r"HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\5.0\Cache",
    r"HKCU\Software\Microsoft\Windows\Shell\BagMRU", r"HKCU\Software\Microsoft\Windows\Shell\Bags",
    r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU", r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags",
    r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", r"HKCU\Software\Classes\Local Settings\MuiCache",
    r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartPage2", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Taskband",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\UFH", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Privacy",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentApps", r"HKCU\Software\Microsoft\Input",
    r"HKCU\Software\Microsoft\InputPersonalization", r"HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR",
    r"HKLM\SOFTWARE\Microsoft\Cryptography\RNG", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Prefetcher",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics", r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting",
    r"HKLM\SOFTWARE\Microsoft\Windows Defender", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate", r"HKLM\SOFTWARE\Microsoft\WindowsUpdate",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Reliability", r"HKLM\SOFTWARE\Microsoft\SQMClient", r"HKLM\SOFTWARE\Microsoft\Tracing",
    r"HKLM\SOFTWARE\Microsoft\Windows Search", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\*\DynamicInfo",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\UpdateHealthTools",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform", r"HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Update",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE\Stats", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telemetry",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Perflib", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Perflib",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress", r"HKLM\SOFTWARE\**\Group Policy\ServiceInstances",
    r"HKLM\SYSTEM\ControlSet00?\Control\hivelist", r"HKLM\SOFTWARE\Microsoft\Wbem\Tracing", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\VFUProvider",
    r"HKLM\SYSTEM\ControlSet00?\Services\bam", r"HKLM\SYSTEM\ControlSet00?\Services\Tcpip\Parameters\Interfaces",
    r"HKLM\SYSTEM\ControlSet00?\Services\Tcpip6\Parameters\Interfaces", r"HKLM\SYSTEM\ControlSet00?\Services\SharedAccess\Epoch",
    r"HKLM\SYSTEM\ControlSet00?\Control\Session Manager\AppCompatCache", r"HKLM\SYSTEM\ControlSet00?\Services\W32Time\SecureTimeLimits",
    r"HKLM\SYSTEM\ControlSet00?\Control\Session Manager\Memory Management\PrefetchParameters", r"HKLM\SYSTEM\ControlSet00?\Services\NlaSvc\Parameters\Internet",
    r"HKLM\SYSTEM\ControlSet00?\Control\Network\NetCfgLockHolder", r"HKLM\SYSTEM\ControlSet00?\Services\iphlpsvc\Parameters\Isatap",
    r"HKLM\SYSTEM\ControlSet00?\Control\Diagnostics", r"HKLM\SYSTEM\ControlSet00?\Control\WMI\Autologger\*\*\LastRunTime",
    r"HKLM\SYSTEM\ControlSet00?\Services\Dnscache\Parameters\Probe*", r"HKLM\SYSTEM\ControlSet00?\Control\StorPort",
    r"HKLM\SYSTEM\ControlSet00?\Services\DeviceAssociationService\State", r"HKLM\SYSTEM\ControlSet00?\Services\VSS\Diag",
    r"HKLM\SYSTEM\ControlSet00?\Control\Session Manager\Power",
    // Rebuilt by Windows at each start and when devices come and go
    r"HKLM\HARDWARE",
];

/// Registry places used to start programs or weaken security.
pub const REGISTRY_SENSITIVE: &[&str] = &[
    r"HK??\SOFTWARE\Microsoft\Windows\CurrentVersion\Run*", r"HK??\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run*",
    r"HK??\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", r"HK??\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
    r"HK??\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", r"HKLM\SOFTWARE\**\Image File Execution Options",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", r"HKLM\SYSTEM\ControlSet00?\Services\*$",
    r"HKLM\SYSTEM\ControlSet00?\Services\*\ImagePath", r"HKLM\SYSTEM\ControlSet00?\Services\*\Parameters\ServiceDll",
    r"HKLM\SYSTEM\ControlSet00?\Control\Session Manager\BootExecute", r"HKLM\SYSTEM\ControlSet00?\Control\Session Manager\KnownDLLs",
    r"HKLM\SYSTEM\ControlSet00?\Control\Session Manager\AppCertDlls", r"HKLM\SYSTEM\ControlSet00?\Control\Lsa",
    r"HKLM\SYSTEM\ControlSet00?\Control\SecurityProviders", r"HKLM\SYSTEM\ControlSet00?\Control\Print\Monitors",
    r"HKLM\SYSTEM\ControlSet00?\Control\NetworkProvider", r"HKLM\SYSTEM\ControlSet00?\Control\SafeBoot",
    r"HKLM\SYSTEM\ControlSet00?\Services\WinSock2\Parameters", r"HK??\SOFTWARE\Microsoft\Command Processor",
    r"HK??\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
    r"HK??\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjectDelayLoad",
    r"HK??\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks",
    r"HK??\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders", r"HK??\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
    r"HK??\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost", r"HKLM\SOFTWARE\Microsoft\Netsh",
    r"HK??\SOFTWARE\Microsoft\Active Setup\Installed Components", r"HKCU\SOFTWARE\Classes\CLSID\*\InprocServer32",
    r"HKCU\SOFTWARE\Classes\CLSID\*\LocalServer32", r"HK??\SOFTWARE\Classes\*\shell\*\command", r"HK??\SOFTWARE\Classes\**\ShellEx",
    r"HK??\SOFTWARE\Microsoft\Office\**\Addins", r"HK??\SOFTWARE\Microsoft\Internet Explorer\Extensions",
    r"HK??\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist", r"HK??\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist",
    r"HK??\SOFTWARE\Policies\BraveSoftware", r"HK??\SOFTWARE\Policies\Mozilla",
    r"HK??\SOFTWARE\Policies\Microsoft\Windows Defender", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions",
    r"HKLM\SYSTEM\ControlSet00?\Services\SharedAccess\Parameters\FirewallPolicy", r"HKCU\Environment",
    r"HKLM\SYSTEM\ControlSet00?\Control\Session Manager\Environment", r"HK??\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved",
    r"HK??\SOFTWARE\Policies\Microsoft\Windows\System\Scripts", r"HK??\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts",
    r"HK??\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree",
    // A boot entry added or removed (the options themselves: BOOT_OPTIONS)
    r"HKLM\BCD00000000\Objects\*$",
];

/// Boot options (BCD element types) that weaken security, or that ransomware changes. A change of
/// one of them is a point of interest whichever way it goes: the details show before and after.
pub const BOOT_OPTIONS: &[(&str, &str)] = &[
    ("16000009", "Boot option: automatic repair (ransomware turns it off)"),
    ("16000010", "Boot option: boot debugger"),
    ("16000048", "Boot option: integrity checks (off: drivers load without a valid signature)"),
    ("16000049", "Boot option: test signing (on: drivers signed with test certificates load)"),
    ("25000020", "Boot option: data execution prevention (NX) policy"),
    ("25000080", "Boot option: safe mode (ransomware restarts in it to get around security software)"),
    ("250000E0", "Boot option: boot status policy (ransomware sets it to ignore failures)"),
    ("250000F0", "Boot option: hypervisor launch (off: memory integrity and Credential Guard stop working)"),
    ("260000A0", "Boot option: kernel debugger"),
    ("260000E1", "Boot option: early-launch anti-malware drivers (on: they are skipped)"),
    ("260000F2", "Boot option: hypervisor debugger"),
];

pub const AUTOSTART_PATHS: &[&str] = &[
    r"?:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup", r"?:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
    r"?:\Windows\System32\drivers\etc\hosts", r"?:\Windows\System32\Tasks", r"?:\Windows\System32\GroupPolicy",
    r"?:\Windows\System32\WindowsPowerShell\v1.0\profile.ps1", r"?:\Users\*\Documents\WindowsPowerShell\*profile.ps1",
    r"?:\Users\*\Documents\PowerShell\*profile.ps1",
];

pub const SYSTEM_FOLDERS: &[&str] = &[r"?:\Windows\System32", r"?:\Windows\SysWOW64", r"?:\Windows$"];

/// Folders a program can write to without administrator rights.
pub const USER_WRITABLE: &[&str] = &[
    r"?:\Users\*\AppData", r"?:\Users\Public", r"?:\Users\*\Downloads", r"?:\Users\*\Desktop", r"?:\Windows\Temp", r"?:\ProgramData$",
    r"?:\ProgramData\*$", r"?:\PerfLogs", r"?:\Users\*\Music", r"?:\Users\*\Pictures", r"?:\Users\*\Videos", r"?:\Users\*\Documents",
];

const EXEC_EXT: &[&str] = &[
    ".exe", ".dll", ".sys", ".scr", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".com",
    ".cpl", ".ocx", ".lnk", ".jar", ".drv", ".efi", ".msc", ".appx", ".msix", ".reg",
];

const SIGNABLE_EXT: &[&str] = &[".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".msi", ".com", ".drv", ".efi", ".ps1", ".psm1", ".appx", ".msix"];

pub fn is_executable(path: &str) -> bool {
    let e = path_extension(path);
    EXEC_EXT.iter().any(|x| x.eq_ignore_ascii_case(e))
}

pub fn is_signable(path: &str) -> bool {
    let e = path_extension(path);
    SIGNABLE_EXT.iter().any(|x| x.eq_ignore_ascii_case(e))
}

// ---------------------------------------------------------------------------------------------
// Rule sets
// ---------------------------------------------------------------------------------------------

pub struct RuleSet {
    file_noise: PathRules,
    file_keep: PathRules,
    reg_noise: PathRules,
    reg_sens: PathRules,
    auto_start: PathRules,
    sys_folders: PathRules,
    user_writable: PathRules,
}

static RULES: RwLock<Option<Arc<RuleSet>>> = RwLock::new(None);

/// Builds the rule sets. Extra noise patterns come from the user's custom rules file
/// (lines starting with "HK" are registry patterns, the others file patterns).
pub fn init(extra_noise: &[String]) {
    let mut fnoise: Vec<String> = FILE_NOISE.iter().map(|s| s.to_string()).collect();
    let mut rnoise: Vec<String> = REGISTRY_NOISE.iter().map(|s| s.to_string()).collect();
    for e in extra_noise {
        let t = e.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.len() >= 2 && t[..2].eq_ignore_ascii_case("HK") {
            rnoise.push(t.to_string());
        } else {
            fnoise.push(t.to_string());
        }
    }
    let set = RuleSet {
        file_noise: PathRules::new(&fnoise),
        file_keep: PathRules::new(FILE_KEEP),
        reg_noise: PathRules::new(&rnoise),
        reg_sens: PathRules::new(REGISTRY_SENSITIVE),
        auto_start: PathRules::new(AUTOSTART_PATHS),
        sys_folders: PathRules::new(SYSTEM_FOLDERS),
        user_writable: PathRules::new(USER_WRITABLE),
    };
    *RULES.write().unwrap() = Some(Arc::new(set));
}

fn get() -> Arc<RuleSet> {
    if let Some(r) = RULES.read().unwrap().as_ref() {
        return r.clone();
    }
    init(&[]);
    RULES.read().unwrap().as_ref().unwrap().clone()
}

/// An alert rule: its text, the pattern, and whether it is about the registry.
type AlertRule = (String, PathRules, bool);

/// The user's alert rules, read again when their file changes (looked at every few seconds).
struct Alerts {
    checked: Instant,
    modified: Option<SystemTime>,
    rules: Arc<Vec<AlertRule>>,
}

static ALERTS: Mutex<Option<Alerts>> = Mutex::new(None);

fn alert_rules() -> Arc<Vec<AlertRule>> {
    let mut g = ALERTS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(a) = g.as_ref().filter(|a| a.checked.elapsed() < Duration::from_secs(3)) {
        return a.rules.clone();
    }
    let modified = std::fs::metadata(crate::settings::alert_file()).and_then(|m| m.modified()).ok();
    if let Some(a) = g.as_mut().filter(|a| a.modified == modified) {
        a.checked = Instant::now();
        return a.rules.clone();
    }
    let rules: Vec<AlertRule> = if modified.is_some() { alert_rules_of(&crate::settings::load_alert_patterns()) } else { Vec::new() };
    let rules = Arc::new(rules);
    *g = Some(Alerts { checked: Instant::now(), modified, rules: rules.clone() });
    rules
}

fn alert_rules_of(lines: &[String]) -> Vec<AlertRule> {
    lines
        .iter()
        .map(|l| l.trim())
        .filter(|t| !t.is_empty() && !t.starts_with('#'))
        .map(|t| (t.to_string(), PathRules::new(&[t]), t.len() >= 2 && t[..2].eq_ignore_ascii_case("HK")))
        .collect()
}

/// The alert rule a change matches, if any: files and folders by their path, registry keys and
/// values by their key (and "key\value").
fn matching_rule<'a>(rules: &'a [AlertRule], c: &Change) -> Option<&'a AlertRule> {
    match c.category.as_str() {
        "files" => rules.iter().find(|r| !r.2 && r.1.is_match(&c.path)),
        "registry" => {
            let key = if c.key_path.is_empty() { c.path.as_str() } else { c.key_path.as_str() };
            let mine = as_current_user(key);
            let value = c.path.split_once(crate::model::SEP).map(|(_, v)| v);
            rules.iter().find(|r| {
                r.2 && [key, mine.as_ref()].iter().any(|k| r.1.is_match(k) || value.is_some_and(|v| r.1.is_match(&format!("{}\\{}", k, v))))
            })
        }
        _ => None,
    }
}

/// The reason of a change that matches one of the user's alert rules starts with this.
pub const ALERT_REASON: &str = "Matches your alert rule";

/// The change matches one of the user's alert rules.
pub fn is_alert(c: &Change) -> bool {
    c.sensitive && c.reason.starts_with(ALERT_REASON)
}

/// Makes the changes that match one of the user's alert rules points of interest.
pub fn apply_alerts(changes: &mut [Change]) {
    let rules = alert_rules();
    if rules.is_empty() {
        return;
    }
    for c in changes {
        if let Some(r) = matching_rule(&rules, c) {
            c.sensitive = true;
            c.noise = false;
            c.reason = format!("{} {}", ALERT_REASON, r.0);
        }
    }
}

pub fn is_file_noise(path: &str) -> bool {
    let r = get();
    r.file_noise.is_match(path) && !r.file_keep.is_match(path)
}

/// A key of another profile, "HKU\<SID>\..." or "HKU\<SID>_Classes\...", follows the rules of
/// the same key of the current user ("HKCU\...", "HKCU\Software\Classes\...").
fn as_current_user(key: &str) -> std::borrow::Cow<'_, str> {
    let Some(rest) = key.get(..4).filter(|p| p.eq_ignore_ascii_case("HKU\\")).map(|_| &key[4..]) else {
        return std::borrow::Cow::Borrowed(key);
    };
    let (profile, tail) = match rest.find('\\') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let classes = profile.to_ascii_lowercase().ends_with("_classes");
    std::borrow::Cow::Owned(format!("{}{}", if classes { r"HKCU\Software\Classes" } else { "HKCU" }, tail))
}

/// The boot option a BCD key holds, when it is one of BOOT_OPTIONS.
fn boot_option(key: &str) -> Option<&'static str> {
    let upper = key.to_ascii_uppercase();
    let rest = upper.strip_prefix(r"HKLM\BCD00000000\OBJECTS\")?;
    let (_, element) = rest.split_once(r"\ELEMENTS\")?;
    let id = element.split('\\').next()?;
    BOOT_OPTIONS.iter().find(|(k, _)| *k == id).map(|(_, r)| *r)
}

pub fn is_registry_noise(key: &str, value: Option<&str>) -> bool {
    let r = get();
    let key = as_current_user(key);
    r.reg_noise.is_match(&key) || value.is_some_and(|v| r.reg_noise.is_match(&format!("{}\\{}", key, v)))
}

pub fn registry_sensitivity(key: &str, value: Option<&str>) -> Option<&'static str> {
    if let Some(reason) = boot_option(key) {
        return Some(reason);
    }
    let r = get();
    let key = as_current_user(key);
    if r.reg_sens.is_match(&key) || value.is_some_and(|v| r.reg_sens.is_match(&format!("{}\\{}", key, v))) {
        Some("Registry location used to start programs or change security settings")
    } else {
        None
    }
}

pub fn in_user_writable(path: &str) -> bool {
    get().user_writable.is_match(path_parent(path))
}

pub fn file_sensitivity(path: &str, is_dir: bool) -> Option<&'static str> {
    let r = get();
    if r.auto_start.is_match(path) {
        return Some("Autostart or system configuration location");
    }
    if is_dir || !is_executable(path) {
        return None;
    }
    let parent = path_parent(path);
    if r.sys_folders.is_match(parent) {
        return Some("Executable added or changed in a Windows system folder");
    }
    if r.user_writable.is_match(parent) {
        return Some("Executable in a folder that is writable without administrator rights");
    }
    None
}

/// Why a service or driver that Windows hides even from administrators deserves a look.
const HIDDEN_REASON: &str =
    "Windows hides it even from administrators: only its registry key shows it (a way to hide a service or driver)";

pub fn system_sensitivity(c: &Change) -> Option<&'static str> {
    if matches!(c.category.as_str(), "eventlogs" | "shadows" | "extensions") {
        return crate::scan::traces::change_reason(c);
    }
    if c.kind == ChangeKind::Deleted && c.category != "defender" && c.category != "firewall" {
        return None;
    }
    let has = |name: &str, value: &str| c.props.iter().any(|p| p.name == name && p.after == value);
    if (c.category == "services" || c.category == "drivers") && has(HIDDEN_FROM_ADMINS, "yes") {
        return Some(HIDDEN_REASON);
    }
    match c.category.as_str() {
        "startup" => Some("Program started automatically"),
        "tasks" => Some("Scheduled task (often used to relaunch a program)"),
        "bits" => c.new_item.as_ref().and_then(crate::scan::bits::reason),
        "devices" => c.new_item.as_ref().and_then(crate::scan::devices::reason),
        "hidden" => c.new_item.as_ref().and_then(crate::scan::hidden::reason),
        "services" => service_sensitivity(c),
        "drivers" => {
            if c.kind == ChangeKind::Added {
                Some("New driver (code running in the kernel)")
            } else if has("Start mode", "Disabled") && SECURITY_DRIVERS.iter().any(|d| d.eq_ignore_ascii_case(&c.path)) {
                Some("A driver of Microsoft Defender was disabled")
            } else {
                None
            }
        }
        "policies" => policy_sensitivity(c),
        "secpolicy" => security_policy_sensitivity(c),
        "kernel" => (c.kind == ChangeKind::Added).then_some("Driver loaded into the kernel"),
        "wmi" => Some("WMI subscription (a stealthy persistence mechanism)"),
        "certs" => (c.kind == ChangeKind::Added).then_some("New trusted certificate (can allow HTTPS interception)"),
        "defender" => (c.kind == ChangeKind::Added).then_some("New antivirus exclusion"),
        "hosts" => Some("Domain name redirection"),
        "firewall" => (c.kind == ChangeKind::Added && has("Action", "Allow") && has("Direction", "Inbound"))
            .then_some("New rule allowing inbound connections"),
        "processes" if c.kind == ChangeKind::Added && in_user_writable(&c.path) => {
            Some("Program running from a folder that is writable without administrator rights")
        }
        "modules" if c.kind == ChangeKind::Added && in_user_writable(&c.path) => {
            Some("DLL loaded from a folder that is writable without administrator rights")
        }
        "accounts" => account_sensitivity(c),
        _ => None,
    }
}

/// Services: a new one, or a change in what it runs, as whom, or who may change it.
fn service_sensitivity(c: &Change) -> Option<&'static str> {
    if c.kind == ChangeKind::Added {
        return Some("New Windows service");
    }
    let prop = |name: &str| c.props.iter().find(|p| p.name == name);
    if prop("Executable").is_some() || prop("Account").is_some() {
        return Some("Service executable or account changed");
    }
    if prop("Service DLL").is_some() {
        return Some("The service now loads another DLL (a way to hide a program inside a Windows service)");
    }
    if prop("Failure program").is_some_and(|p| p.after != "none" && !p.after.ends_with(FAILURE_PROGRAM_UNUSED)) {
        return Some("A program now runs when this service fails (a way to start a program with the service's rights)");
    }
    if let Some(p) = prop("Permissions") {
        let before = weak_service_permissions(&p.before);
        if weak_service_permissions(&p.after).iter().any(|t| !before.contains(t)) {
            return Some("Accounts that are not administrators can now reconfigure this service, and make it run their own program");
        }
    }
    if prop("Protection").is_some_and(|p| p.before != "none" && p.after == "none") {
        return Some("The service lost its protection against tampering");
    }
    if prop("Start mode").is_some_and(|p| p.after == "Disabled") && SECURITY_SERVICES.iter().any(|s| s.eq_ignore_ascii_case(&c.path)) {
        return Some("A security service was disabled");
    }
    None
}

/// The program a service runs when it fails, when it deserves a look: a suspicious command, or a
/// program or script kept in a folder anyone can write to. Many vendors set a harmless one.
fn service_failure_reason(cmd: &str) -> Option<&'static str> {
    if cmd.is_empty() || cmd == "none" || cmd == crate::model::UNREADABLE || cmd.ends_with(FAILURE_PROGRAM_UNUSED) {
        return None;
    }
    if script_reason(&cmd.to_lowercase()).is_some() {
        return Some("When it fails, this service runs a suspicious command (encoded or downloading PowerShell, a script)");
    }
    command_files(cmd)
        .iter()
        .any(|f| in_user_writable(f))
        .then_some("When it fails, this service runs a program from a folder writable without administrator rights")
}

/// The programs and scripts that a command line names by their full path:
/// `cmd /c "%windir%\a.bat" C:\x\log.txt` gives `C:\Windows\a.bat`.
pub fn command_files(cmd: &str) -> Vec<String> {
    let cmd = crate::win::expand_env(cmd);
    let mut out = Vec::new();
    let mut rest = cmd.trim_start();
    while !rest.is_empty() {
        let (token, next) = match rest.strip_prefix('"') {
            Some(r) => r.find('"').map_or((r, ""), |e| (&r[..e], &r[e + 1..])),
            None => rest.find(char::is_whitespace).map_or((rest, ""), |e| (&rest[..e], &rest[e..])),
        };
        let b = token.as_bytes();
        let absolute = (b.len() > 2 && b[1] == b':' && b[2] == b'\\') || token.starts_with(r"\\");
        if absolute && is_executable(token) {
            out.push(token.to_string());
        }
        rest = next.trim_start();
    }
    out
}

/// Access rights in SDDL ("CCLCSWRPWPDTLOCRRC" or "0x2"), as a mask.
fn sddl_rights(s: &str) -> u32 {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).unwrap_or(0);
    }
    s.as_bytes()
        .chunks(2)
        .map(|code| match code {
            b"GA" => 0x1000_0000,
            b"GW" => 0x4000_0000,
            b"GR" => 0x8000_0000,
            b"GX" => 0x2000_0000,
            b"WD" => 0x0004_0000,
            b"WO" => 0x0008_0000,
            b"SD" => 0x0001_0000,
            b"RC" => 0x0002_0000,
            b"CC" => 0x1,
            b"DC" => 0x2,
            b"LC" => 0x4,
            b"SW" => 0x8,
            b"RP" => 0x10,
            b"WP" => 0x20,
            b"DT" => 0x40,
            b"LO" => 0x80,
            b"CR" => 0x100,
            b"FA" => 0x001F_01FF,
            b"FW" => 0x0012_0116,
            b"KA" => 0x000F_003F,
            b"KW" => 0x0002_0006,
            _ => 0,
        })
        .fold(0, |m, r| m | r)
}

/// The accounts that are not administrators, among the trustees of an SDDL ACE: well-known
/// groups such as Everyone or Users, and local or domain accounts other than the built-in
/// Administrator. Service accounts (NT SERVICE\..., SYSTEM...) are not counted.
fn unprivileged_trustee(t: &str) -> Option<String> {
    let name = match t.to_ascii_uppercase().as_str() {
        "WD" | "S-1-1-0" => "Everyone",
        "AU" | "S-1-5-11" => "Authenticated Users",
        "BU" | "S-1-5-32-545" => "Users",
        "IU" | "S-1-5-4" => "Interactive users",
        "BG" | "S-1-5-32-546" => "Guests",
        "AN" | "S-1-5-7" => "Anonymous",
        "NU" | "S-1-5-2" => "Network users",
        "AC" | "S-1-15-2-1" => "All app packages",
        _ => {
            let admin = ["-500", "-512", "-518", "-519"].iter().any(|r| t.ends_with(r));
            return (t.starts_with("S-1-5-21-") && !admin).then(|| format!("account {}", t));
        }
    };
    Some(name.to_string())
}

/// Who, among the accounts that are not administrators, may change a service's configuration,
/// permissions or owner according to its permissions (SDDL): they could make it run their own
/// program with the service's rights.
pub fn weak_service_permissions(sddl: &str) -> Vec<String> {
    // SERVICE_CHANGE_CONFIG, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE
    const CHANGE: u32 = 0x2 | 0x0004_0000 | 0x0008_0000 | 0x1000_0000 | 0x4000_0000;
    let dacl = sddl.split_once("D:").map_or(sddl, |x| x.1);
    let dacl = dacl.split_once("S:").map_or(dacl, |x| x.0);
    let mut out: Vec<String> = Vec::new();
    for ace in dacl.split('(').skip(1) {
        let f: Vec<&str> = ace.split(')').next().unwrap_or("").split(';').collect();
        if f.len() < 6 || !f[0].eq_ignore_ascii_case("A") || sddl_rights(f[2]) & CHANGE == 0 {
            continue;
        }
        if let Some(name) = unprivileged_trustee(f[5]) {
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out
}

/// Group Policy: a script run at startup or logon, or a setting of a registry location that the
/// registry rules watch (Defender, firewall, User Account Control, what starts automatically...).
fn policy_sensitivity(c: &Change) -> Option<&'static str> {
    if c.path.contains(" script: ") {
        return Some("Script run at startup, shutdown or logon by Group Policy");
    }
    if c.path.contains(": Audit: ") {
        return less_auditing(c);
    }
    policy_audit(&c.path, c.new_item.as_ref().and_then(|it| it.get("Value")).unwrap_or(""))
}

/// A Group Policy setting that deserves a look: one that turns off part of Microsoft Defender, or
/// one in a registry location that the registry rules watch (firewall, what starts
/// automatically...).
fn policy_audit(item: &str, value: &str) -> Option<&'static str> {
    let (key, name) = policy_registry_path(item)?;
    let defender = key.to_ascii_lowercase().contains(r"\policies\microsoft\windows defender");
    if defender && value.trim() == "1" && name.is_some_and(|n| n.to_ascii_lowercase().starts_with("disable")) {
        return Some("Group Policy turns off part of Microsoft Defender");
    }
    registry_sensitivity(&key, name).map(|_| "Group Policy setting that changes security or what starts automatically")
}

/// The registry key and value that a Group Policy item sets: "Computer: Software\X\Name" gives
/// ("HKLM\Software\X", Some("Name")); the user scopes give HKCU.
pub fn policy_registry_path(item: &str) -> Option<(String, Option<&str>)> {
    let (scope, rest) = item.split_once(": ")?;
    let hive = if scope == "Computer" { "HKLM" } else { "HKCU" };
    Some(match rest.rsplit_once('\\') {
        Some((k, v)) => (format!("{}\\{}", hive, k), Some(v)),
        None => (format!("{}\\{}", hive, rest), None),
    })
}

/// Security policy: a weaker password or lockout policy, a powerful right given to one more
/// account, or less auditing.
fn security_policy_sensitivity(c: &Change) -> Option<&'static str> {
    use crate::scan::accounts::members_of;
    use crate::scan::secpolicy::POWERFUL_RIGHTS;
    let prop = |name: &str| c.props.iter().find(|p| p.name == name);
    let number = |s: &str| s.split_whitespace().next().and_then(|n| n.parse::<u64>().ok());
    match c.path.as_str() {
        "Password policy" => {
            let weaker = prop("Password must meet complexity requirements").is_some_and(|p| p.after == "Disabled")
                || prop("Store passwords using reversible encryption").is_some_and(|p| p.after == "Enabled")
                || prop("Minimum password length").is_some_and(|p| number(&p.after) < number(&p.before));
            weaker.then_some("The password policy was weakened")
        }
        "Account lockout policy" => prop("Account lockout threshold")
            .is_some_and(|p| number(&p.after) == Some(0))
            .then_some("Accounts are no longer locked out after failed logons: passwords can be guessed"),
        k if k.starts_with("User right: ") => {
            let constant = c.new_item.as_ref().and_then(|i| i.get("Constant")).unwrap_or("");
            if !POWERFUL_RIGHTS.contains(&constant) {
                return None;
            }
            let p = prop("Granted to")?;
            let before = members_of(&p.before);
            let added = members_of(&p.after).into_iter().any(|m| !before.iter().any(|b| b.eq_ignore_ascii_case(m)));
            added.then_some("An account was given a right that lets it take control of the PC")
        }
        k if k.starts_with("Security option: ") => {
            let now = c.new_item.as_ref().and_then(security_option_risk);
            let before = c.old_item.as_ref().and_then(security_option_risk);
            if before.is_none() {
                now
            } else {
                None
            }
        }
        k if k.starts_with("Audit: ") => less_auditing(c),
        _ => None,
    }
}

/// An audit setting that records less than before ("Success and Failure" to "Success"...).
fn less_auditing(c: &Change) -> Option<&'static str> {
    let p = c.props.iter().find(|p| p.name == "Setting")?;
    let lost = |part: &str| p.before.contains(part) && !p.after.contains(part);
    (lost("Success") || lost("Failure")).then_some("Less security auditing (attackers turn it off to hide what they do)")
}

/// Local accounts: a new account, an account switched on or left without a password, a new
/// member of a group that controls the PC.
fn account_sensitivity(c: &Change) -> Option<&'static str> {
    use crate::scan::accounts::{members_of, PRIVILEGED_GROUPS};
    let user = c.path.starts_with("User: ");
    if c.kind == ChangeKind::Added {
        return user.then_some("New local account");
    }
    let prop = |name: &str| c.props.iter().find(|p| p.name == name);
    if user {
        return if prop("Enabled").is_some_and(|p| p.after == "yes") {
            Some("Local account enabled")
        } else if prop("Password required").is_some_and(|p| p.after.starts_with("no")) {
            Some("The local account no longer needs a password")
        } else if prop("Privilege").is_some_and(|p| p.after == "administrator") {
            Some("The local account became an administrator")
        } else {
            None
        };
    }
    let sid = c.new_item.as_ref().and_then(|it| it.get("SID")).unwrap_or("");
    let members = prop("Members")?;
    let before = members_of(&members.before);
    let added = members_of(&members.after).into_iter().any(|m| !before.iter().any(|b| b.eq_ignore_ascii_case(m)));
    (added && PRIVILEGED_GROUPS.contains(&sid)).then_some("New member of a group that controls the PC")
}

// ---------------------------------------------------------------------------------------------
// Security check of the current state
// ---------------------------------------------------------------------------------------------

/// What a security check knows of the files that items name.
pub struct Disk<'a> {
    /// Whether a file exists; None when that cannot be known
    pub exists: &'a (dyn Fn(&str) -> Option<bool> + Sync),
    /// The files are on this PC: their folders' permissions, signatures and hashes can be read
    pub here: bool,
    /// What the snapshot recorded of the programs (signatures, hashes, versions)
    pub programs: Option<&'a crate::programs::Recorded>,
}

fn exists_now(f: &str) -> Option<bool> {
    Some(std::path::Path::new(f).exists())
}

impl Disk<'static> {
    /// This PC as it is now.
    pub const NOW: Disk<'static> = Disk { exists: &exists_now, here: true, programs: None };
}

/// Why an item that is simply present deserves a look, in the security check of this PC. Unsigned
/// programs are flagged afterwards, by the signature check.
#[cfg(test)]
pub fn audit_reason(c: &Change) -> Option<&'static str> {
    audit_reason_on(c, &Disk::NOW)
}

/// `audit_reason`, for items whose files may be elsewhere (a snapshot of another PC).
pub fn audit_reason_on(c: &Change, disk: &Disk) -> Option<&'static str> {
    let it = c.new_item.as_ref()?;
    let key = c.path.to_lowercase();
    let prop = |name: &str| it.get(name).unwrap_or("").trim().to_lowercase();
    let reason = match c.category.as_str() {
        "startup" => crate::scan::autoruns::audit_reason(it)
            .unwrap_or_else(|| startup_reason(&key, &prop("Value"), &prop("Command"), &prop("Target"))),
        "eventlogs" | "shadows" | "extensions" => crate::scan::traces::audit_reason(c),
        "events" => crate::scan::events::reason(it),
        "srum" => crate::scan::srum::reason(it),
        "shellbags" => crate::scan::shellbags::reason(it),
        "crashes" => crate::scan::crashes::reason(it),
        "tasks" => script_reason(&prop("Actions")),
        "bits" => crate::scan::bits::reason(it),
        "devices" => crate::scan::devices::reason(it),
        "hidden" => crate::scan::hidden::reason(it),
        "protection" | "network" | "updates" => crate::scan::protection::audit_reason(c),
        "services" | "drivers" if prop(HIDDEN_FROM_ADMINS) == "yes" => Some(HIDDEN_REASON),
        "services" => {
            let disabled = prop("Start mode") == "disabled";
            match key.as_str() {
                "windefend" if disabled => Some("Microsoft Defender Antivirus is disabled"),
                "wscsvc" if disabled => Some("Windows Security Center is disabled"),
                "mpssvc" if disabled => Some("Windows Defender Firewall is disabled"),
                "wuauserv" if disabled => Some("Windows Update is disabled"),
                _ if !weak_service_permissions(it.get("Permissions").unwrap_or("")).is_empty() => {
                    Some("Accounts that are not administrators can reconfigure this service, and make it run their own program")
                }
                _ => service_failure_reason(it.get("Failure program").unwrap_or("")),
            }
        }
        "policies" if key.contains(" script: ") => Some("Script run at startup, shutdown or logon by Group Policy"),
        "policies" => policy_audit(&c.path, &prop("Value")),
        "secpolicy" => {
            use crate::scan::secpolicy::POWERFUL_RIGHTS;
            let everyone = ["everyone", "users", "authenticated users", "guests", "anonymous logon", "interactive", "network"];
            let powerful = POWERFUL_RIGHTS.contains(&it.get("Constant").unwrap_or(""));
            if key == "password policy" && prop("Store passwords using reversible encryption") == "enabled" {
                Some("Passwords are stored with reversible encryption")
            } else if powerful && crate::scan::accounts::members_of(&prop("Granted to")).iter().any(|m| everyone.contains(m)) {
                Some("A right that lets its holder take control of the PC is granted to every user")
            } else if powerful && !prop("User accounts").is_empty() {
                Some("A right that lets its holder take control of the PC is granted directly to a user account (Windows grants it only to groups and services)")
            } else {
                security_option_risk(it)
            }
        }
        // Windows itself registers the "SCM Event Log" filter and consumer
        "wmi" => (!key.contains("scm event log")).then_some("WMI subscription (a stealthy persistence mechanism)"),
        "defender" => Some("Antivirus exclusion"),
        "hosts" => Some("Domain name redirection (hosts file)"),
        "trust" => crate::scan::trust::audit_reason(it),
        "filters" => crate::scan::filters::audit_reason(it, disk),
        "memory" => crate::scan::memory::reason(it),
        "wsl" => crate::scan::wsl::audit_reason(it),
        "accounts" => {
            let sid = prop("SID");
            let local = sid.starts_with("s-1-5-21-") && prop("Enabled") == "yes";
            if local && sid.ends_with("-501") {
                Some("The Guest account is enabled")
            } else if local && sid.ends_with("-500") {
                Some("The built-in Administrator account is enabled (by default it gets no User Account Control prompts)")
            } else {
                None
            }
        }
        _ => None,
    };
    if reason.is_some() {
        return reason;
    }
    // Programs started by Windows that sit in a folder anyone can write to, or no longer exist
    if !matches!(c.category.as_str(), "startup" | "services" | "drivers" | "tasks") {
        return None;
    }
    if c.category == "services" && it.get("Service DLL").is_some_and(in_user_writable) {
        return Some("Service DLL in a folder writable without administrator rights");
    }
    let exe = crate::undo::extract_exe(it)?;
    if c.category == "services" && in_user_writable(&exe) {
        return Some("Service running a program from a folder writable without administrator rights");
    }
    if c.category == "drivers" && in_user_writable(&exe) {
        return Some("Driver stored in a folder writable without administrator rights");
    }
    let active = match c.category.as_str() {
        "tasks" => prop("Enabled") != "no",
        "startup" => prop("Disabled in Task Manager") != "yes",
        _ => prop("Start mode") != "disabled",
    };
    // A missing program matters when someone without administrator rights could put another one
    // in its place: a leftover in a protected folder is harmless. Local paths only: checking a
    // network path can block for a long time.
    let local = exe.len() > 3 && exe.as_bytes()[1] == b':' && exe.as_bytes()[2] == b'\\';
    if active
        && local
        && (disk.exists)(&exe) == Some(false)
        && (in_user_writable(&exe) || (disk.here && crate::win::users_can_create(&exe)))
    {
        return Some("The program it starts no longer exists, in a folder writable without administrator rights");
    }
    None
}

/// Autostart entries that are suspicious in themselves (`key` and the values are lower case).
fn startup_reason(key: &str, value: &str, command: &str, target: &str) -> Option<&'static str> {
    let ends = |s: &str| key.ends_with(s);
    let windir = win::windows_dir().to_lowercase();
    if key.contains(r"\image file execution options\") && ends(" > debugger") {
        return Some("Program hijack: Windows starts another program instead of this one (Image File Execution Options)");
    }
    if ends(" > verifierdlls") {
        return Some("DLL injected into a program (Application Verifier)");
    }
    if key.contains(r"\silentprocessexit\") {
        return Some("Program started when another one exits (SilentProcessExit)");
    }
    if ends(" > appinit_dlls") {
        return (!value.is_empty()).then_some("DLL loaded into every program that uses user32.dll (AppInit_DLLs)");
    }
    if key.contains(r"\session manager\appcertdlls > ") {
        return Some("DLL loaded into every program that starts another one (AppCertDlls)");
    }
    if ends(r"\winlogon > shell") {
        let v = value.trim_end_matches([',', ' ']);
        let default = v == "explorer.exe" || v == format!(r"{}\explorer.exe", windir);
        return (key.starts_with("hkcu") || !default).then_some("Windows shell replaced (Winlogon Shell)");
    }
    if ends(r"\winlogon > userinit") {
        let v = value.trim_end_matches([',', ' ']);
        let default = v == "userinit.exe" || v == format!(r"{}\system32\userinit.exe", windir);
        return (!default).then_some("Logon program changed (Winlogon Userinit)");
    }
    if ends(r"\winlogon > taskman") {
        return Some("Task Manager replaced (Winlogon Taskman)");
    }
    if ends(r"\session manager > bootexecute") {
        let v = value.split_whitespace().collect::<Vec<_>>().join(" ");
        return (v != "autocheck autochk *").then_some("Program run at boot, before Windows starts (BootExecute)");
    }
    if ends(r"\command processor > autorun") {
        return Some("Command run every time a command prompt opens");
    }
    if key.starts_with(r"hkcu\software\microsoft\windows nt\currentversion\windows > ") {
        return (!value.is_empty()).then_some("Program started at logon (legacy Load or Run value)");
    }
    if let Some(r) = script_reason(command).or_else(|| script_reason(target)) {
        return Some(r);
    }
    // A script placed directly in a Startup folder
    if !key.starts_with("hk") {
        let ext = crate::model::path_extension(key);
        if ["bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "ps1", "hta"].contains(&ext.trim_start_matches('.')) {
            return Some("Script started at logon (Startup folder)");
        }
    }
    None
}

/// Commands that start a script host the way malware often does (`cmd` is lower case).
pub(crate) fn script_reason(cmd: &str) -> Option<&'static str> {
    if cmd.is_empty() {
        return None;
    }
    let has = |s: &str| cmd.contains(s);
    if has("mshta") {
        return Some("Starts mshta (runs HTML applications, often used by malware)");
    }
    if (has("powershell") || has("pwsh"))
        && (has(" -enc") || has(" -e ") || has(" -ec ") || has("frombase64string"))
    {
        return Some("Starts an encoded PowerShell command (hides what it runs)");
    }
    if (has("powershell") || has("pwsh"))
        && (has("downloadstring") || has("downloadfile") || has("invoke-webrequest") || has(" iwr ") || has("net.webclient") || has("start-bitstransfer"))
    {
        return Some("Starts a PowerShell command that downloads something");
    }
    if has("wscript") || has("cscript") {
        return Some("Starts a script (Windows Script Host)");
    }
    if has("regsvr32") && (has("/i:http") || has("scrobj")) {
        return Some("Starts regsvr32 with a remote script");
    }
    None
}

pub fn is_under_windows(path: &str) -> bool {
    is_under(path, win::windows_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categories_in_display_order() {
        assert_eq!(in_display_order(["srum", "zzz", "files", "filters", "files", "events"]), ["files", "filters", "srum", "events", "zzz"]);
        assert_eq!(label("shellbags"), "Folders opened");
        assert_eq!(label("zzz"), "zzz");
        for (id, l) in CATEGORIES {
            assert_eq!(id_of_label(l), *id);
        }
        assert_eq!(id_of_label(" registry "), "registry");
        assert_eq!(id_of_label("Monitor messages"), "monitor");
        assert_eq!(id_of_label("Something new"), "Something new");
    }

    #[test]
    fn alert_rules_match_files_and_keys() {
        use crate::model::RegValue;
        let lines: Vec<String> =
            ["# a comment", "", r"C:\Users\*\Documents\Contracts", r"HKCU\Software\MyApp", r"D:\**\*.kdbx", r"C:\Exact\file.txt$"].iter().map(|s| s.to_string()).collect();
        let rules = alert_rules_of(&lines);
        assert_eq!(rules.len(), 4);
        let mut hit = [Change::new("files", ChangeKind::Added, r"D:\x\a.kdbx")];
        let r = matching_rule(&rules, &hit[0]).map(|r| format!("{} {}", ALERT_REASON, r.0)).unwrap();
        hit[0].sensitive = true;
        hit[0].reason = r;
        assert!(is_alert(&hit[0]));
        let file = |p: &str| matching_rule(&rules, &Change::new("files", ChangeKind::Modified, p)).map(|r| r.0.clone());
        assert_eq!(file(r"C:\Users\bob\Documents\Contracts\a.pdf").as_deref(), Some(r"C:\Users\*\Documents\Contracts"));
        assert!(file(r"C:\Users\bob\Documents\Other\a.pdf").is_none());
        assert!(file(r"D:\vault\x\keys.kdbx").is_some());
        assert!(file(r"C:\Exact\file.txt").is_some());
        assert!(file(r"C:\Exact\file.txt.bak").is_none());
        // A rule of HKCU also covers the same key of another account; values match by their key
        let value = |key: &str| crate::compare::value_change(key, ChangeKind::Added, None, Some(&RegValue::from_data("Token".into(), 4, &[1, 0, 0, 0])));
        assert!(matching_rule(&rules, &value(r"HKU\S-1-5-21-1-2-3-1001\Software\MyApp\Settings")).is_some());
        assert!(matching_rule(&rules, &value(r"HKCU\Software\MyApp")).is_some());
        assert!(matching_rule(&rules, &value(r"HKCU\Software\Other")).is_none());
        // A file rule never matches a key, nor a key rule a file
        assert!(matching_rule(&rules, &Change::new("registry", ChangeKind::Added, r"C:\Users\bob\Documents\Contracts")).is_none());
        assert!(matching_rule(&rules, &Change::new("services", ChangeKind::Added, r"C:\Users\bob\Documents\Contracts")).is_none());
    }

    #[test]
    fn labels_inside_sentences() {
        let s = |id: &str| in_sentence(label(id));
        assert_eq!(s("tasks"), "scheduled tasks");
        assert_eq!(s("modules"), "loaded DLLs");
        assert_eq!(s("hidden"), "files hidden from Windows");
        assert_eq!(s("bits"), "BITS jobs");
        assert_eq!(s("updates"), "Windows updates");
        assert_eq!(s("defender"), "Microsoft Defender exclusions");
        assert_eq!(s("wmi"), "WMI subscriptions");
        assert_eq!(in_sentence(""), "");
    }

    #[test]
    fn patterns() {
        let r = PathRules::new(&[r"?:\Users\*\AppData\Local\Temp", r"**\GPUCache", r"?:\Windows$", r"**\*.log"]);
        assert!(r.is_match(r"C:\Users\bob\AppData\Local\Temp\x\y.txt"));
        assert!(r.is_match(r"c:\users\BOB\appdata\local\temp"));
        assert!(!r.is_match(r"C:\Users\bob\AppData\Local\Temp2"));
        assert!(r.is_match(r"D:\Apps\Discord\GPUCache\data_1"));
        assert!(r.is_match(r"C:\Windows"));
        assert!(!r.is_match(r"C:\Windows\notepad.exe"));
        assert!(r.is_match(r"C:\x\setup.log"));
        assert!(!r.is_match(r"C:\x\catalog"));
    }

    #[test]
    fn other_profiles_follow_the_user_rules() {
        let run = r"HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run";
        assert!(registry_sensitivity(run, Some("Updater")).is_some());
        assert!(registry_sensitivity(r"HKU\S-1-5-21-1-2-3-1001_Classes\CLSID\{0}\InprocServer32", None).is_some());
        assert!(is_registry_noise(r"HKU\S-1-5-19\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\x", None));
        assert!(registry_sensitivity(r"HKU\.DEFAULT\Software\Vendor", Some("Run")).is_none());
        assert!(!is_registry_noise(r"HKU\.DEFAULT\Software\Vendor", None));
        assert_eq!(as_current_user(r"HKU\S-1-5-18"), "HKCU");
        assert_eq!(as_current_user(r"HKLM\SOFTWARE"), r"HKLM\SOFTWARE");
    }

    #[test]
    fn hidden_services() {
        let mut it = crate::model::SysItem::new("drivers", "Rootkit");
        it.set("File", r"C:\Windows\System32\drivers\x.sys");
        let added = |it: &crate::model::SysItem| crate::compare::sys_change(it, ChangeKind::Added);
        assert_eq!(system_sensitivity(&added(&it)), Some("New driver (code running in the kernel)"));
        assert_eq!(audit_reason(&added(&it)), None);
        it.set(HIDDEN_FROM_ADMINS, "yes");
        assert_eq!(system_sensitivity(&added(&it)), Some(HIDDEN_REASON));
        assert_eq!(audit_reason(&added(&it)), Some(HIDDEN_REASON));
        it.category = "services".into();
        assert_eq!(audit_reason(&added(&it)), Some(HIDDEN_REASON));
        let mut c = Change::new("services", ChangeKind::Modified, "Svc");
        c.props.push(crate::model::PropDiff { name: HIDDEN_FROM_ADMINS.into(), before: String::new(), after: "yes".into() });
        assert_eq!(system_sensitivity(&c), Some(HIDDEN_REASON));
    }

    #[test]
    fn service_permissions_and_policies() {
        let default = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
        assert!(weak_service_permissions(default).is_empty());
        let weak = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRRC;;;BU)(A;;RPWP;;;WD)(A;;0x2;;;S-1-5-21-1-2-3-1001)";
        assert_eq!(weak_service_permissions(weak), vec!["Users", "account S-1-5-21-1-2-3-1001"]);
        assert!(weak_service_permissions("D:(A;;GA;;;S-1-5-21-1-2-3-500)(A;;GA;;;S-1-5-80-1-2)").is_empty());
        assert_eq!(weak_service_permissions("D:(A;;WD;;;AU)S:(AU;FA;GA;;;WD)"), vec!["Authenticated Users"]);
        assert!(weak_service_permissions("D:(D;;GA;;;WD)").is_empty());
        assert!(weak_service_permissions("").is_empty());

        let nvidia = r"cmd.exe /C %windir%\NvContainerRecovery.bat NvContainerLocalSystem C:\ProgramData\NVIDIA\Recovery.log";
        let files = command_files(nvidia);
        assert_eq!(files.len(), 1, "{:?}", files);
        assert!(files[0].ends_with(r"\NvContainerRecovery.bat") && !files[0].contains('%'));
        assert_eq!(command_files(r#""C:\Program Files\A\b.exe" -x "C:\y z\c.ps1""#), vec![r"C:\Program Files\A\b.exe", r"C:\y z\c.ps1"]);
        assert!(command_files("  ").is_empty() && command_files(r#""unterminated"#).is_empty());
        assert!(service_failure_reason(nvidia).is_none());
        assert!(service_failure_reason(r#""C:\Users\Public\x.exe" -a"#).is_some());
        assert!(service_failure_reason(r"cmd /c C:\ProgramData\x.bat").is_some());
        assert!(service_failure_reason("powershell -enc AAAA").is_some());
        assert!(service_failure_reason(&format!(r"C:\Users\Public\x.cmd{}", FAILURE_PROGRAM_UNUSED)).is_none());
        assert!(service_failure_reason("none").is_none());

        assert_eq!(
            policy_registry_path(r"Computer: Software\Policies\Microsoft\Windows Defender\DisableAntiSpyware"),
            Some((r"HKLM\Software\Policies\Microsoft\Windows Defender".to_string(), Some("DisableAntiSpyware")))
        );
        assert_eq!(policy_registry_path(r"All users: Software\X\(default)").unwrap().0, r"HKCU\Software\X");
        let mut c = Change::new("policies", ChangeKind::Added, r"Computer: Software\Policies\Microsoft\Windows Defender\DisableAntiSpyware");
        assert!(system_sensitivity(&c).is_some());
        let mut it = crate::model::SysItem::new("policies", c.path.clone());
        it.set("Value", "1");
        c.new_item = Some(it.clone());
        assert_eq!(system_sensitivity(&c), Some("Group Policy turns off part of Microsoft Defender"));
        assert_eq!(audit_reason(&c), Some("Group Policy turns off part of Microsoft Defender"));
        it.set("Value", "0");
        c.new_item = Some(it);
        assert_ne!(audit_reason(&c), Some("Group Policy turns off part of Microsoft Defender"));
        c.new_item = None;
        c.path = r"Computer: Software\Policies\Microsoft\Edge\HomepageLocation".into();
        assert!(system_sensitivity(&c).is_none());
        c.path = r"Computer: Startup script: C:\x.cmd".into();
        assert!(system_sensitivity(&c).is_some());
        let mut audit = Change::new("policies", ChangeKind::Modified, "Computer: Audit: Audit Logon");
        audit.props.push(crate::model::PropDiff { name: "Setting".into(), before: "Success and Failure".into(), after: "Failure".into() });
        assert!(system_sensitivity(&audit).is_some());
        audit.props[0].after = "Success and Failure".into();
        audit.props[0].before = "Failure".into();
        assert!(system_sensitivity(&audit).is_none());
    }

    #[test]
    fn security_policy_changes() {
        use crate::model::{PropDiff, SysItem};
        let change = |path: &str, prop: &str, before: &str, after: &str| {
            let mut c = Change::new("secpolicy", ChangeKind::Modified, path);
            c.props.push(PropDiff { name: prop.into(), before: before.into(), after: after.into() });
            let mut it = SysItem::new("secpolicy", path);
            it.set("Constant", "SeDebugPrivilege");
            c.new_item = Some(it);
            system_sensitivity(&c)
        };
        assert!(change("Password policy", "Minimum password length", "8 characters", "0 characters").is_some());
        assert!(change("Password policy", "Minimum password length", "8 characters", "12 characters").is_none());
        assert!(change("Password policy", "Password must meet complexity requirements", "Enabled", "Disabled").is_some());
        assert!(change("Account lockout policy", "Account lockout threshold", "10 invalid logon attempts", "0 invalid logon attempts (accounts are never locked out)").is_some());
        assert!(change("User right: Debug programs", "Granted to", "Administrators", "Administrators, Bob").is_some());
        assert!(change("User right: Debug programs", "Granted to", "Administrators, Bob", "Administrators").is_none());
        assert!(change("User right: Debug programs", "Granted to", "none", "Administrators").is_some());
        assert!(change("Audit: Logon", "Setting", "Success and Failure", "Success").is_some());
        assert!(change("Audit: Logon", "Setting", "No Auditing", "Success").is_none());

        // The security check: a powerful right held directly by a user account
        let right = |constant: &str, holders: &str, users: &str| {
            let mut it = SysItem::new("secpolicy", "User right: x");
            it.set("Constant", constant);
            it.set("Granted to", holders);
            it.set("User accounts", users);
            let mut c = Change::new("secpolicy", ChangeKind::Added, "User right: x");
            c.new_item = Some(it);
            audit_reason(&c)
        };
        assert!(right("SeAssignPrimaryTokenPrivilege", "bob, LOCAL SERVICE, NETWORK SERVICE", "bob").is_some());
        assert!(right("SeAssignPrimaryTokenPrivilege", "LOCAL SERVICE, NETWORK SERVICE", "").is_none());
        assert!(right("SeInteractiveLogonRight", "Administrators, Guest, Users", "Guest").is_none());
        assert!(right("SeDebugPrivilege", "Administrators, Everyone", "").is_some());

        let option = |before: &str, after: &str| {
            let item = |reg: &str| {
                let mut it = SysItem::new("secpolicy", "Security option: User Account Control: x");
                it.set("Registry value", reg);
                it
            };
            let mut c = Change::new("secpolicy", ChangeKind::Modified, "Security option: User Account Control: x");
            c.old_item = Some(item(before));
            c.new_item = Some(item(after));
            system_sensitivity(&c)
        };
        let lua = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA";
        assert!(option(&format!("{} = 1", lua), &format!("{} = 0", lua)).is_some());
        assert!(option(&format!("{} (not set)", lua), &format!("{} = 0", lua)).is_some());
        assert!(option(&format!("{} = 0", lua), &format!("{} = 1", lua)).is_none());
        let lm = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel";
        assert!(option(&format!("{} = 5", lm), &format!("{} = 1", lm)).is_some());
        assert!(option(&format!("{} = 5", lm), &format!("{} = 3", lm)).is_none());
        assert!(option(&format!("{} = 0", lm), &format!("{} = 1", lm)).is_none());

        let service = |prop: &str, before: &str, after: &str| {
            let mut c = Change::new("services", ChangeKind::Modified, "Foo");
            c.props.push(PropDiff { name: prop.into(), before: before.into(), after: after.into() });
            system_sensitivity(&c)
        };
        assert!(service("Service DLL", r"C:\Windows\a.dll", r"C:\Users\x\a.dll").is_some());
        assert!(service("Failure program", "none", "cmd.exe").is_some());
        assert!(service("Failure program", "cmd.exe", "none").is_none());
        assert!(service("Failure program", "none", &format!("x.cmd{}", FAILURE_PROGRAM_UNUSED)).is_none());
        assert!(service("Permissions", "D:(A;;GA;;;SY)", "D:(A;;GA;;;SY)(A;;DC;;;BU)").is_some());
        assert!(service("Protection", "antimalware light", "none").is_some());
        assert!(service("Description", "a", "b").is_none());
        let mut c = Change::new("services", ChangeKind::Modified, "WinDefend");
        c.props.push(PropDiff { name: "Start mode".into(), before: "Auto".into(), after: "Disabled".into() });
        assert!(system_sensitivity(&c).is_some());
    }

    #[test]
    fn boot_options() {
        let objects = r"HKLM\BCD00000000\Objects\{a5a30fa2-3d06-4e9f-b5f4-a01df9d1fcba}";
        let reason = registry_sensitivity(&format!(r"{}\Elements\16000049", objects), Some("Element"));
        assert!(reason.is_some_and(|r| r.contains("test signing")));
        assert!(registry_sensitivity(&format!(r"{}\elements\250000e0", objects), None).is_some());
        // The boot entry's description is not a security setting; a boot entry added or removed is.
        assert!(registry_sensitivity(&format!(r"{}\Elements\12000004", objects), Some("Element")).is_none());
        assert!(registry_sensitivity(objects, None).is_some());
        assert!(is_registry_noise(r"HKLM\HARDWARE\DESCRIPTION\System", Some("SystemBiosVersion")));
        assert!(!is_registry_noise(r"HKLM\DRIVERS\DriverDatabase", None));
    }
}
