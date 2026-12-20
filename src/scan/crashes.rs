//! Program crashes, from the reports of Windows Error Reporting (WER): when a program crashes or
//! stops responding, Windows writes a report folder with a `Report.wer` file that says when, which
//! program, the module the crash happened in, the exception code and where in the module. The
//! reports stay after the event logs are cleared and when Prefetch is off, so they tell that a
//! program ran, and a crash in code that belongs to no DLL or program file is how code injected
//! into a program often shows (a cheat, a loader, malware). One system item ("crashes") per report.
//!
//! Read from the `ReportArchive` (sent or kept) and `ReportQueue` (waiting to be sent) folders of
//! `%ProgramData%\Microsoft\Windows\WER` (programs of the whole machine: services, programs run as
//! administrator) and of `AppData\Local\Microsoft\Windows\WER` in the profile of the current
//! account and, with administrator rights, of every other account. Without administrator rights,
//! an item keyed "Program crashes of other accounts (could not be read)" says so, and comparisons
//! keep only the current account's reports. The machine-wide folders are readable by users on most
//! PCs, though Windows may keep a few reports of its own services from them; a folder that cannot
//! be listed gives an item keyed "Crash reports in <folder> (could not be read)", and comparisons
//! leave out the reports of a folder that only one of the two snapshots could read. Report
//! folders and files that cannot be read, or are not reports, are skipped. The memory dumps next
//! to some reports are not read, and nothing is sent anywhere.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use super::recent::{self, ACCOUNT};
use crate::model::{is_under, Change, ChangeKind, SysItem, UNREADABLE};
use crate::win;

pub const TIME: &str = "Time";
pub const PROGRAM: &str = "Program";
pub const EVENT: &str = "Event";
pub const FAULT_MODULE: &str = "Fault module";
pub const EXCEPTION_CODE: &str = "Exception code";
pub const EXCEPTION_OFFSET: &str = "Exception offset";
pub const VERSION: &str = "Version";
/// The report folder, or for an item that says a folder could not be read, that folder.
pub const FOLDER: &str = "Report folder";

/// Reports kept at most, the newest.
const MAX_REPORTS: usize = 2_000;
/// Report folders read at most in each ReportArchive or ReportQueue folder, the most recently
/// written (Windows keeps about a thousand).
const MAX_FOLDERS: usize = 5_000;
/// Largest Report.wer read (a report is a few dozen KB, most of it the list of DLLs loaded).
const MAX_REPORT_SIZE: u64 = 4 << 20;

/// The folders of reports in a WER folder.
const REPORT_FOLDERS: &[&str] = &["ReportArchive", "ReportQueue"];

pub const NO_MODULE_REASON: &str = "The program crashed in code that belongs to no DLL or program file (often code injected into it)";
/// The same, in a program that compiles code as it runs: that code belongs to no file either.
pub const NO_MODULE_JIT_REASON: &str =
    "The program crashed in code that belongs to no DLL or program file: code injected into it, or the code it compiles as it runs (see \"Compiles code\")";
/// On a crash in code that belongs to no file: the DLL of the program that compiles code as it
/// runs (a browser engine, .NET, Java).
pub const COMPILES_CODE: &str = "Compiles code";

/// DLLs that compile code as a program runs, into memory that belongs to no file.
const JIT_MODULES: &[&str] = &[
    "libcef.dll",
    "chrome.dll",
    "msedge.dll",
    "xul.dll",
    "node.dll",
    "clr.dll",
    "coreclr.dll",
    "clrjit.dll",
    "mscorwks.dll",
    "jvm.dll",
    "mono-2.0-bdwgc.dll",
    "mono-2.0-sgen.dll",
    "mono.dll",
    "jscript9.dll",
    "chakra.dll",
];

/// Exception codes that come up often, and what they mean in plain words.
const EXCEPTION_CODES: &[(&str, &str)] = &[
    ("c0000005", "access violation"),
    ("c0000409", "security check failure or fail fast: the program stopped itself"),
    ("c0000374", "heap corruption"),
    ("c00000fd", "stack overflow"),
    ("80000003", "breakpoint"),
    ("c000001d", "illegal instruction"),
    ("e0434352", ".NET exception not handled"),
    ("e06d7363", "C++ exception not handled"),
];

// ---------------------------------------------------------------------------------------------
// Report.wer
// ---------------------------------------------------------------------------------------------

/// What is kept of a Report.wer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Report {
    /// EventTime: FILETIME (UTC), 0 when missing
    pub time: u64,
    pub id: String,
    pub event_type: String,
    pub friendly_event: String,
    pub app_name: String,
    pub app_path: String,
    /// NsAppName, or OriginalFilename
    pub file_name: String,
    /// The Sig[n] pairs, in the order of n: (name, value)
    pub sigs: Vec<(String, String)>,
    /// The first of the DLLs loaded at the time that compiles code as the program runs (JIT_MODULES)
    pub jit: Option<String>,
}

impl Report {
    /// The value of the Sig named `name` (names are compared without regard to case).
    pub fn sig(&self, name: &str) -> Option<&str> {
        self.sigs.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// The file name of the program: from its path, the report, or its first Sig.
    fn program_file(&self) -> &str {
        let from_path = self.app_path.rsplit('\\').next().unwrap_or("");
        [from_path, self.file_name.as_str(), self.sig("Application Name").unwrap_or(""), self.app_name.as_str(), self.event_type.as_str()]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or("?")
    }
}

/// The text of a Report.wer: UTF-16LE with its byte order mark (as Windows writes it), or
/// without one, or UTF-8.
fn decode(data: &[u8]) -> String {
    match data {
        [0xFF, 0xFE, rest @ ..] => win::utf16_bytes(rest),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        [_, 0, ..] => win::utf16_bytes(data),
        _ => String::from_utf8_lossy(data).into_owned(),
    }
}

/// Reads the `key=value` lines of a Report.wer. Lines that are not `key=value` and keys not used
/// are skipped. None when it holds neither an event type nor a Sig: not a report.
pub fn parse_report(data: &[u8]) -> Option<Report> {
    let text = decode(data);
    let mut r = Report::default();
    let mut sigs: BTreeMap<u32, (String, String)> = BTreeMap::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else { continue };
        let (key, value) = (key.trim(), value.trim());
        if let Some(rest) = key.strip_prefix("Sig[") {
            let Some((n, field)) = rest.split_once("].") else { continue };
            let Ok(n) = n.parse::<u32>() else { continue };
            let sig = sigs.entry(n).or_default();
            match field {
                "Name" => sig.0 = value.to_string(),
                "Value" => sig.1 = value.to_string(),
                _ => {}
            }
            continue;
        }
        if key.starts_with("LoadedModule[") {
            let name = value.rsplit('\\').next().unwrap_or(value);
            if r.jit.is_none() && JIT_MODULES.iter().any(|m| m.eq_ignore_ascii_case(name)) {
                r.jit = Some(name.to_string());
            }
            continue;
        }
        let field = match key {
            "EventTime" => {
                r.time = value.parse().unwrap_or(0);
                continue;
            }
            "EventType" => &mut r.event_type,
            "ReportIdentifier" => &mut r.id,
            "FriendlyEventName" => &mut r.friendly_event,
            "AppName" => &mut r.app_name,
            "AppPath" => &mut r.app_path,
            "NsAppName" => &mut r.file_name,
            "OriginalFilename" if r.file_name.is_empty() => &mut r.file_name,
            _ => continue,
        };
        *field = value.to_string();
    }
    r.sigs = sigs.into_values().filter(|(name, _)| !name.is_empty()).collect();
    (!r.event_type.is_empty() || !r.sigs.is_empty()).then_some(r)
}

/// "c0000409 (security check failure, ...)" for the codes that come up often; others as they are.
pub fn exception_code_text(code: &str) -> String {
    let code = code.trim();
    let bare = code.strip_prefix("0x").or_else(|| code.strip_prefix("0X")).unwrap_or(code).to_ascii_lowercase();
    match EXCEPTION_CODES.iter().find(|(c, _)| *c == bare) {
        Some((c, meaning)) => format!("{} ({})", c, meaning),
        None => code.to_string(),
    }
}

/// The system item of a report: `account` for the reports of an account's own folder.
fn item(r: &Report, folder: &str, account: Option<&str>) -> SysItem {
    let time = win::format_filetime(r.time);
    let id = if r.id.is_empty() { folder.rsplit('\\').next().unwrap_or(folder) } else { r.id.as_str() };
    let mut it = SysItem::new("crashes", format!("{} · {} ({})", time, r.program_file(), id));
    if r.time != 0 {
        it.set(TIME, time);
    }
    it.set(PROGRAM, if r.app_path.is_empty() { r.app_name.as_str() } else { r.app_path.as_str() });
    let event = match (r.friendly_event.is_empty(), r.event_type.is_empty()) {
        (false, false) => format!("{} ({})", r.friendly_event, r.event_type),
        (false, true) => r.friendly_event.clone(),
        _ => r.event_type.clone(),
    };
    it.set(EVENT, event);
    // A crash report always names the faulting module: an empty name is a module Windows could not tell
    if let Some(module) = r.sig("Fault Module Name") {
        it.set(FAULT_MODULE, if module.is_empty() { "unknown" } else { module });
    }
    if let Some(code) = r.sig("Exception Code") {
        it.set(EXCEPTION_CODE, exception_code_text(code));
    }
    it.set(EXCEPTION_OFFSET, r.sig("Exception Offset").unwrap_or(""));
    if let (Some(jit), Some(module)) = (&r.jit, it.get(FAULT_MODULE)) {
        if in_no_module(module, it.get(EXCEPTION_OFFSET).unwrap_or("")) {
            it.set(COMPILES_CODE, jit.as_str());
        }
    }
    it.set(VERSION, r.sig("Application Version").unwrap_or(""));
    it.set(FOLDER, folder);
    if let Some(a) = account {
        it.set(ACCOUNT, a);
    }
    it
}

// ---------------------------------------------------------------------------------------------
// Collection
// ---------------------------------------------------------------------------------------------

/// Reports read before, by Report.wer path, with the size and write time the file had: the live
/// monitor lists the folders again every few seconds, and a report seldom changes once written.
static READ: LazyLock<Mutex<Reports>> = LazyLock::new(Default::default);

/// Reports by Report.wer path, with the size and write time of the file (None: not a report).
type Reports = HashMap<PathBuf, (u64, u64, Option<Report>)>;

/// A report found, with its folder and the account whose folder it is in (None: machine-wide).
struct Found {
    report: Report,
    folder: String,
    account: Option<String>,
}

/// The item that says a folder of reports could not be listed.
fn not_read(dir: &Path, why: &str) -> SysItem {
    let dir = dir.to_string_lossy();
    let mut it = SysItem::new("crashes", format!("Crash reports in {} {}", dir, UNREADABLE));
    it.set("Reason", why);
    it.set(FOLDER, dir.as_ref());
    it
}

/// The report folders of a ReportArchive or ReportQueue folder, the most recently written first.
/// A folder that does not exist has none.
fn report_folders(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut v: Vec<(u64, PathBuf)> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| (e.metadata().map_or(0, |m| m.last_write_time()), e.path()))
        .collect();
    v.sort_unstable_by_key(|x| std::cmp::Reverse(x.0));
    v.truncate(MAX_FOLDERS);
    Ok(v.into_iter().map(|x| x.1).collect())
}

/// The Report.wer of a report folder, from `before` when it has not changed since. Without
/// EventTime, the report is dated by the time its file was written.
fn read_report(folder: &Path, before: &mut Reports, seen: &mut Reports) -> Option<Report> {
    let file = folder.join("Report.wer");
    let meta = std::fs::metadata(&file).ok()?;
    let (len, written) = (meta.len(), meta.last_write_time());
    let report = match before.remove(&file) {
        Some((l, w, r)) if l == len && w == written => r,
        _ if len > MAX_REPORT_SIZE => None,
        _ => std::fs::read(&file).ok().and_then(|data| parse_report(&data)).map(|mut r| {
            if r.time == 0 {
                r.time = written;
            }
            r
        }),
    };
    seen.insert(file, (len, written, report.clone()));
    report
}

/// The WER folder of the whole machine.
fn machine_folder() -> PathBuf {
    let data = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| Path::new(&super::system_drive()).join("ProgramData"));
    data.join(r"Microsoft\Windows\WER")
}

/// The WER folder of an account.
fn account_folder(profile: &Path) -> PathBuf {
    profile.join(r"AppData\Local\Microsoft\Windows\WER")
}

/// Every crash report of the machine-wide folders and of the accounts whose folders can be read,
/// the newest MAX_REPORTS.
pub fn items() -> Vec<SysItem> {
    let (accounts, all) = recent::accounts();
    let mut sources: Vec<(PathBuf, Option<String>)> = vec![(machine_folder(), None)];
    sources.extend(accounts.into_iter().map(|a| (account_folder(&a.profile), Some(a.name))));
    let mut out = Vec::new();
    let mut before = std::mem::take(&mut *READ.lock().unwrap_or_else(|e| e.into_inner()));
    let mut seen = HashMap::new();
    let mut found: Vec<Found> = Vec::new();
    for (wer, account) in &sources {
        for name in REPORT_FOLDERS {
            let dir = wer.join(name);
            let folders = match report_folders(&dir) {
                Ok(f) => f,
                Err(e) => {
                    let why = if e.kind() == std::io::ErrorKind::PermissionDenied { "access denied".to_string() } else { e.to_string() };
                    out.push(not_read(&dir, &why));
                    continue;
                }
            };
            for folder in folders {
                if let Some(report) = read_report(&folder, &mut before, &mut seen) {
                    found.push(Found { report, folder: folder.to_string_lossy().into_owned(), account: account.clone() });
                }
            }
        }
    }
    *READ.lock().unwrap_or_else(|e| e.into_inner()) = seen;
    // Newest first; a report found twice (queued, then archived) once
    found.sort_by_key(|f| std::cmp::Reverse(f.report.time));
    let mut ids = HashSet::new();
    found.retain(|f| f.report.id.is_empty() || ids.insert(f.report.id.to_ascii_lowercase()));
    found.truncate(MAX_REPORTS);
    out.extend(found.iter().map(|f| item(&f.report, &f.folder, f.account.as_deref())));
    if !all {
        out.push(recent::other_accounts_not_read("crashes", "Program crashes"));
    }
    out
}

/// Whether an item says that a folder of reports could not be listed.
fn is_folder_marker(it: &SysItem) -> bool {
    it.key.starts_with("Crash reports in ") && it.key.ends_with(UNREADABLE)
}

/// When a folder of reports could be listed in only one of two snapshots, both leave out its
/// reports (and the item that says it could not be read), so that they do not show as added or
/// deleted. True when something was left out.
pub fn drop_unread(sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> bool {
    let unread = |v: &[SysItem]| -> Vec<String> {
        v.iter().filter(|i| i.category == "crashes" && is_folder_marker(i)).filter_map(|i| i.get(FOLDER)).map(str::to_string).collect()
    };
    let (ua, ub) = (unread(sa), unread(sb));
    let only = |x: &[String], y: &[String]| x.iter().filter(|f| !y.iter().any(|g| g.eq_ignore_ascii_case(f))).cloned().collect::<Vec<_>>();
    let mut one_side = only(&ua, &ub);
    one_side.extend(only(&ub, &ua));
    if one_side.is_empty() {
        return false;
    }
    for v in [sa, sb] {
        v.retain(|i| i.category != "crashes" || !i.get(FOLDER).is_some_and(|f| one_side.iter().any(|d| is_under(f, d))));
    }
    true
}

// ---------------------------------------------------------------------------------------------
// Points of interest
// ---------------------------------------------------------------------------------------------

/// Whether a crash happened in code that belongs to no module: Windows names the fault module
/// "unknown", or names a bucket ("StackHash_...") with an offset that says the code was called
/// from no module either ("PCH_71_FROM_unknown+0x0").
pub fn in_no_module(module: &str, offset: &str) -> bool {
    let module = module.trim().to_ascii_lowercase();
    module == "unknown" || (module.starts_with("stackhash") && offset.to_ascii_lowercase().contains("from_unknown"))
}

/// Why a crash deserves a look. Other crashes are common: they are shown, not flagged.
pub fn reason(it: &SysItem) -> Option<&'static str> {
    if it.key.ends_with(UNREADABLE) {
        return None;
    }
    let module = it.get(FAULT_MODULE)?;
    if !in_no_module(module, it.get(EXCEPTION_OFFSET).unwrap_or("")) {
        return None;
    }
    Some(if it.get(COMPILES_CODE).is_some() { NO_MODULE_JIT_REASON } else { NO_MODULE_REASON })
}

/// In a comparison: a new crash in code that belongs to no module is a point of interest; other
/// crashes come and go with the programs and Windows' clean-ups of old reports, and are noise.
pub fn classify(c: &mut Change) {
    match (c.kind, c.new_item.as_ref().and_then(reason)) {
        (ChangeKind::Added, Some(r)) => {
            c.noise = false;
            c.add_reason(r);
        }
        _ => c.noise = true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Report.wer as Windows writes it: UTF-16LE with a byte order mark, CRLF line ends.
    fn wer(lines: &[&str]) -> Vec<u8> {
        let text = lines.join("\r\n") + "\r\n";
        [0xFF, 0xFE].into_iter().chain(text.encode_utf16().flat_map(u16::to_le_bytes)).collect()
    }

    fn overlay() -> Vec<u8> {
        wer(&[
            "Version=1",
            "EventType=BEX64",
            "EventTime=134421963159365351",
            "ReportType=2",
            "ReportIdentifier=fa153823-11d6-4c32-a095-cf4930f1f010",
            "NsAppName=NVIDIA Overlay.exe",
            "OriginalFilename=NVIDIA Overlay.exe",
            "IsFatal=1",
            "Sig[0].Name=Application Name",
            "Sig[0].Value=NVIDIA Overlay.exe",
            "Sig[1].Name=Application Version",
            "Sig[1].Value=128.4.13.34",
            "Sig[3].Name=Fault Module Name",
            "Sig[3].Value=StackHash_6310",
            "Sig[6].Name=Exception Offset",
            "Sig[6].Value=PCH_71_FROM_unknown+0x0000000000000000",
            "Sig[7].Name=Exception Code",
            "Sig[7].Value=c0000409",
            "LoadedModule[0]=C:\\Program Files\\NVIDIA Corporation\\NVIDIA App\\CEF\\NVIDIA Overlay.exe",
            "a line without an equals sign",
            "Sig[x].Name=not a number",
            "FriendlyEventName=Stopped working",
            "AppName=NVIDIA App",
            "AppPath=C:\\Program Files\\NVIDIA Corporation\\NVIDIA App\\CEF\\NVIDIA Overlay.exe",
        ])
    }

    #[test]
    fn reads_a_report() {
        let r = parse_report(&overlay()).unwrap();
        assert_eq!(r.time, 134_421_963_159_365_351);
        assert_eq!((r.id.as_str(), r.event_type.as_str(), r.friendly_event.as_str()), ("fa153823-11d6-4c32-a095-cf4930f1f010", "BEX64", "Stopped working"));
        assert_eq!(r.app_path, r"C:\Program Files\NVIDIA Corporation\NVIDIA App\CEF\NVIDIA Overlay.exe");
        // Sigs by name, wherever they are, and in the order of their numbers
        assert_eq!(r.sig("fault module name"), Some("StackHash_6310"));
        assert_eq!(r.sig("Exception Code"), Some("c0000409"));
        assert_eq!(r.sigs.first().map(|s| s.0.as_str()), Some("Application Name"));
        assert_eq!(r.sigs.len(), 5);
        assert_eq!(r.sig("Fault Module Version"), None);
        // Neither an event type nor a Sig: not a report
        assert_eq!(parse_report(&wer(&["Version=1", "garbage"])), None);
        assert_eq!(parse_report(b"\xFF\xFE"), None);
        // A hang: other Sigs, no fault module; and the same text in UTF-8
        let hang = parse_report(b"EventType=AppHangB1\r\nSig[0].Name=Application Name\r\nSig[0].Value=app.exe\r\nSig[5].Name=Hang Signature\r\nSig[5].Value=8f3e\r\n").unwrap();
        assert_eq!((hang.time, hang.sig("Hang Signature"), hang.sig("Fault Module Name")), (0, Some("8f3e"), None));
    }

    #[test]
    fn items_of_reports() {
        let r = parse_report(&overlay()).unwrap();
        let folder = r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_NVIDIA Overlay.e_d9a8_fa153823";
        let it = item(&r, folder, None);
        let time = win::format_filetime(134_421_963_159_365_351);
        assert_eq!(it.key, format!("{} · NVIDIA Overlay.exe (fa153823-11d6-4c32-a095-cf4930f1f010)", time));
        assert_eq!(it.get(TIME), Some(time.as_str()));
        assert_eq!(it.get(PROGRAM), Some(r.app_path.as_str()));
        assert_eq!(it.get(EVENT), Some("Stopped working (BEX64)"));
        assert_eq!(it.get(FAULT_MODULE), Some("StackHash_6310"));
        assert_eq!(it.get(EXCEPTION_CODE), Some("c0000409 (security check failure or fail fast: the program stopped itself)"));
        assert_eq!(it.get(EXCEPTION_OFFSET), Some("PCH_71_FROM_unknown+0x0000000000000000"));
        assert_eq!((it.get(VERSION), it.get(FOLDER), it.get(ACCOUNT)), (Some("128.4.13.34"), Some(folder), None));
        // Missing keys are left out; the report is then named by its folder and program name
        let bare = Report { event_type: "APPCRASH".into(), app_name: "Tool".into(), sigs: vec![("Fault Module Name".into(), String::new())], ..Default::default() };
        let it = item(&bare, r"C:\Users\bob\AppData\Local\Microsoft\Windows\WER\ReportQueue\AppCrash_x_1", Some("bob"));
        assert_eq!(it.key, "? · Tool (AppCrash_x_1)");
        assert_eq!((it.get(TIME), it.get(PROGRAM), it.get(EVENT)), (None, Some("Tool"), Some("APPCRASH")));
        assert_eq!((it.get(FAULT_MODULE), it.get(EXCEPTION_CODE), it.get(VERSION), it.get(ACCOUNT)), (Some("unknown"), None, None, Some("bob")));
    }

    #[test]
    fn exception_codes() {
        assert_eq!(exception_code_text("c0000005"), "c0000005 (access violation)");
        assert_eq!(exception_code_text("0xC0000374"), "c0000374 (heap corruption)");
        assert_eq!(exception_code_text("c00000fd"), "c00000fd (stack overflow)");
        assert_eq!(exception_code_text("80000003"), "80000003 (breakpoint)");
        assert_eq!(exception_code_text("c0000409"), "c0000409 (security check failure or fail fast: the program stopped itself)");
        assert_eq!(exception_code_text("c06d007e"), "c06d007e");
    }

    #[test]
    fn crashes_in_no_module() {
        let crash = |module: &str, offset: &str| {
            let mut it = SysItem::new("crashes", "2026-12-18 10:00:00 · game.exe (1)");
            it.set(FAULT_MODULE, module);
            it.set(EXCEPTION_OFFSET, offset);
            it
        };
        assert_eq!(reason(&crash("StackHash_6310", "PCH_71_FROM_unknown+0x0000000000000000")), Some(NO_MODULE_REASON));
        assert_eq!(reason(&crash("unknown", "00007ff6a1b20000")), Some(NO_MODULE_REASON));
        // Windows' own DLLs, and a bucket whose code was called from a module (JIT code of a browser)
        assert_eq!(reason(&crash("ntdll.dll", "00000000000a1b2c")), None);
        assert_eq!(reason(&crash("StackHash_1a2b", "PCH_2C_FROM_ntdll+0x000000000009D6F4")), None);
        // A hang has no fault module
        assert_eq!(reason(&SysItem::new("crashes", "2026-12-18 10:00:00 · app.exe (2)")), None);
        // In a program that compiles code as it runs (a browser engine here), the reason says so
        let mut cef = overlay();
        let report = String::from_utf16_lossy(&cef[2..].chunks(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect::<Vec<_>>());
        cef = wer(&report.lines().chain(["LoadedModule[1]=C:\\Program Files\\NVIDIA Corporation\\NVIDIA App\\CEF\\libcef.dll"]).collect::<Vec<_>>());
        let r = parse_report(&cef).unwrap();
        assert_eq!(r.jit.as_deref(), Some("libcef.dll"));
        let it = item(&r, "folder", None);
        assert_eq!(it.get(COMPILES_CODE), Some("libcef.dll"));
        assert_eq!(reason(&it), Some(NO_MODULE_JIT_REASON));
        // Not said of a crash in a DLL
        let mut in_dll = r.clone();
        in_dll.sigs.retain(|(n, _)| n != "Fault Module Name" && n != "Exception Offset");
        in_dll.sigs.push(("Fault Module Name".into(), "ntdll.dll".into()));
        assert!(item(&in_dll, "folder", None).get(COMPILES_CODE).is_none());
        assert!(parse_report(&overlay()).unwrap().jit.is_none());
        // In a comparison: a new crash in no module is flagged, the others are noise
        let mut c = crate::compare::sys_change(&crash("unknown", ""), ChangeKind::Added);
        classify(&mut c);
        assert!(!c.noise && c.sensitive);
        let mut c = crate::compare::sys_change(&crash("ntdll.dll", ""), ChangeKind::Added);
        classify(&mut c);
        assert!(c.noise && !c.sensitive);
        let mut c = crate::compare::sys_change(&crash("unknown", ""), ChangeKind::Deleted);
        classify(&mut c);
        assert!(c.noise && !c.sensitive);
    }

    #[test]
    fn folders_read_by_one_side_only_are_left_out() {
        let queue = r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue";
        let report = |folder: &str| {
            let mut it = SysItem::new("crashes", folder);
            it.set(FOLDER, folder);
            it
        };
        let archived = report(r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_a_1");
        let queued = report(&format!(r"{}\AppCrash_b_2", queue));
        let mut a = vec![archived.clone(), queued];
        let mut b = vec![archived.clone(), not_read(Path::new(queue), "access denied")];
        assert!(drop_unread(&mut a, &mut b));
        assert_eq!((a.len(), b.len()), (1, 1));
        assert!(a[0].key == archived.key && b[0].key == archived.key);
        // Unread on both sides: nothing to leave out
        let mut a = vec![not_read(Path::new(queue), "access denied")];
        let mut b = a.clone();
        assert!(!drop_unread(&mut a, &mut b));
    }

    #[test]
    fn crash_reports_of_this_pc() {
        let started = std::time::Instant::now();
        let mut folders = vec![machine_folder()];
        folders.extend(std::env::var_os("USERPROFILE").map(|p| account_folder(Path::new(&p))));
        if !folders.iter().any(|f| f.is_dir()) {
            println!("No folder of crash reports on this PC: skipped");
            return;
        }
        let items = items();
        let reports: Vec<&SysItem> = items.iter().filter(|i| !i.key.ends_with(UNREADABLE)).collect();
        println!(
            "Program crashes: {} reports ({} of an account, {} with a fault module, {} points of interest), {} folders not read, in {:?}",
            reports.len(),
            reports.iter().filter(|i| i.get(ACCOUNT).is_some()).count(),
            reports.iter().filter(|i| i.get(FAULT_MODULE).is_some()).count(),
            reports.iter().filter(|i| reason(i).is_some()).count(),
            items.iter().filter(|i| is_folder_marker(i)).count(),
            started.elapsed()
        );
        assert!(reports.len() <= MAX_REPORTS);
    }
}
