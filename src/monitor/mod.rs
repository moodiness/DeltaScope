//! Live monitor: reports changes to files, the registry and system items as they happen.
//!
//! Each change is a `LiveEvent` around a `model::Change`, the type the snapshot comparison also
//! produces, so the user interface and the reports handle both the same way.
//!
//! Threads, all started by `Monitor::start`, which returns at once:
//! - files (files.rs): `ReadDirectoryChangesExW` on every root, and a coalescer that merges the
//!   bursts of raw notifications into one event per file or folder;
//! - registry (registry.rs): `RegNotifyChangeKeyValue` on subtrees of at most a few thousand keys,
//!   each compared with a packed baseline when it signals a change;
//! - system (system.rs): two threads that poll the system item scanners;
//! - enrichment (this file): every event passes through one router thread, which forwards it at
//!   once or, for new executables and programs, after a digital signature check made by a helper
//!   thread, so that a slow check never delays the other events;
//! - programs (etw.rs): run as administrator, an event trace names the program behind each change.
//!   Events then wait until the trace has caught up with them (about a second). The same trace
//!   follows the DLLs and drivers loaded, the threads started in another program, the files read
//!   (an option) and the scripts run; what deserves a look there becomes an event (trace.rs).
//!
//! Producers never wait: a channel holds at most CHANNEL_CAP events, and the events that do not
//! fit are counted and reported later by one Info event.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{bounded, never, select, unbounded, Receiver, Sender};

use crate::compare;
use crate::etw;
use crate::model::{Change, ChangeKind, ScanProgress, PROGRAM, RECOVERY, RECOVERY_COPY, SEP};
use crate::rules;
use crate::text;
use crate::win;

pub(crate) mod files;
pub(crate) mod registry;
mod system;
pub(crate) mod trace;

/// Events a channel holds at most; more are counted as lost. The channels grow as needed: a
/// bounded channel would reserve all its slots up front (a LiveEvent takes several hundred bytes).
const CHANNEL_CAP: usize = 200_000;
/// A file must have been left alone this long before its signature is checked, so that a
/// download still being written is not reported as having an invalid signature.
const QUIET_BEFORE_CHECK: Duration = Duration::from_millis(1500);
/// An event is never held longer than this for a signature check.
const MAX_CHECK_WAIT: Duration = Duration::from_secs(10);
/// Events checked together.
const CHECK_BATCH: usize = 32;
/// Signature results kept for files that did not change.
const CACHE_MAX: usize = 20_000;
const TICK: Duration = Duration::from_millis(100);
const IDLE_WAIT: Duration = Duration::from_secs(3600);
/// `stop` returns after this even if a thread is still busy; such a thread ends on its own.
const STOP_TIMEOUT: Duration = Duration::from_millis(900);
/// An event waits at most this long for the trace to name the program that made it.
const ATTRIBUTION_WAIT: Duration = Duration::from_secs(3);
/// The trace delivers events by buffers, each processor its own: once it has delivered events
/// this much later than a change (FILETIME units, 1.5 s), it has delivered the change's writes.
const TRACE_LAG: u64 = 15_000_000;
/// A deleted file's event waits this long for the copy the vault may be making of it.
const COPY_WAIT: Duration = Duration::from_millis(1500);

/// What to watch.
#[derive(Clone, Debug)]
pub struct MonitorOptions {
    pub activity: Option<crate::activity::Config>,
    /// Watch files and folders.
    pub files: bool,
    /// Folders or drives to watch; empty = every fixed local drive.
    pub file_roots: Vec<String>,
    /// Folders whose changes are ignored (for example DeltaScope's own data folder).
    pub exclude: Vec<String>,
    /// Watch the registry.
    pub registry: bool,
    /// Registry keys to watch ("HKLM\SOFTWARE"...); empty = `scan::registry::default_roots()`.
    pub reg_roots: Vec<String>,
    /// Poll system items (processes, services, drivers, ports, tasks...).
    pub system: bool,
    /// Name the program behind each change (needs administrator rights).
    pub programs: bool,
    /// Follow the network activity of each program (every packet as administrator, else the
    /// connections read every 2 seconds).
    pub network: bool,
    /// Follow the files read: those of the programs chosen with `set_read_programs`, and the
    /// sensitive files read by any program (administrators; see reads.rs).
    pub reads: bool,
    pub id_alerts: crate::id_access::Alerts,
    /// Keep copies of new files (see vault.rs).
    pub vault: Option<crate::vault::VaultOptions>,
}

impl Default for MonitorOptions {
    fn default() -> Self {
        MonitorOptions {
            activity: None,
            files: true,
            file_roots: Vec::new(),
            exclude: Vec::new(),
            registry: true,
            reg_roots: Vec::new(),
            system: true,
            programs: true,
            network: true,
            reads: false,
            id_alerts: Default::default(),
            vault: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveKind {
    Added,
    Modified,
    Deleted,
    Renamed,
    /// A message from the monitor itself (overflow, error, baseline ready...).
    Info,
}

#[derive(Clone, Debug)]
pub struct LiveEvent {
    /// FILETIME (UTC) of the first raw notification.
    pub time: u64,
    pub kind: LiveKind,
    /// Full description, the same type snapshot comparisons produce. Renamed events are
    /// `ChangeKind::Modified` with a "Name" property and the previous path in `old_path`; Info
    /// events have category "monitor" and their message in `summary`.
    pub change: Change,
    /// Modified: how many separate writes were merged into this event (at least 1). Always 1 for
    /// the other kinds.
    pub count: u32,
}

impl LiveEvent {
    /// Event for a change found by comparing two states.
    pub(crate) fn from_change(change: Change, time: u64) -> LiveEvent {
        let kind = match change.kind {
            ChangeKind::Added => LiveKind::Added,
            ChangeKind::Modified => LiveKind::Modified,
            ChangeKind::Deleted => LiveKind::Deleted,
        };
        LiveEvent { time, kind, change, count: 1 }
    }

    /// Message from the monitor: category "monitor", `subject` as the path, the text in `summary`.
    pub(crate) fn info(subject: &str, message: impl Into<String>) -> LiveEvent {
        let mut change = Change::new("monitor", ChangeKind::Modified, subject);
        change.summary = message.into();
        LiveEvent { time: win::filetime_now(), kind: LiveKind::Info, change, count: 1 }
    }
}

// ---------------------------------------------------------------------------------------------
// State shared by the threads
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
pub(crate) struct Shared {
    stop: AtomicBool,
    /// Events lost because a channel was full.
    dropped: AtomicU64,
    /// When executable files were last written.
    pub(crate) activity: Activity,
    activity_files: std::sync::OnceLock<crate::activity::Tap>,
    /// Watched folders and, for each, why it is not watched ("" when it is).
    pub(crate) files: Mutex<Vec<(String, String)>>,
    /// File watcher threads still opening their folders.
    pub(crate) files_starting: AtomicUsize,
    pub(crate) reg: RegStatus,
    pub(crate) system: Mutex<String>,
    pub(crate) system_ready: AtomicBool,
    /// Why programs are not named, when they are not.
    pub(crate) programs: Mutex<String>,
    /// Keeps copies of new files.
    pub(crate) vault: std::sync::OnceLock<Arc<crate::vault::Vault>>,
    /// The DLLs and drivers the trace reported.
    pub(crate) traced: trace::Traced,
}

impl Shared {
    pub(crate) fn stopping(&self) -> bool {
        self.stop.load(Relaxed)
    }
}

/// Progress and size of the registry baselines.
#[derive(Default)]
pub(crate) struct RegStatus {
    /// 0 = starting, 1 = counting keys, 2 = reading baselines, 3 = ready.
    pub(crate) phase: AtomicU8,
    /// Keys counted (phase 1), read (phase 2) or held in the baselines (phase 3).
    pub(crate) keys: AtomicU64,
    /// Keys to read (phase 2).
    pub(crate) total: AtomicU64,
    pub(crate) watches: AtomicU64,
    /// Memory used by the packed baselines.
    pub(crate) bytes: AtomicU64,
}

/// When executable files were last written, by lowercase path. The file watcher records the
/// writes; the router waits until a file is quiet before checking its signature.
#[derive(Default)]
pub(crate) struct Activity(Mutex<HashMap<String, Instant>>);

impl Activity {
    pub(crate) fn touch(&self, paths: Vec<String>, at: Instant) {
        if paths.is_empty() {
            return;
        }
        if let Ok(mut m) = self.0.lock() {
            for p in paths {
                m.insert(p, at);
            }
        }
    }

    pub(crate) fn prune(&self, now: Instant, keep: Duration) {
        if let Ok(mut m) = self.0.lock() {
            m.retain(|_, t| now.duration_since(*t) < keep);
        }
    }

    /// True when none of these files (lowercase paths) was written during the last `quiet`.
    fn all_quiet(&self, paths: &[String], now: Instant, quiet: Duration) -> bool {
        match self.0.lock() {
            Ok(m) => paths.iter().all(|p| m.get(p).is_none_or(|t| now.duration_since(*t) >= quiet)),
            Err(_) => true,
        }
    }
}

/// Where the watchers hand their events. Never blocks: when the channel is full the event is
/// counted as lost.
#[derive(Clone)]
pub(crate) struct Sink {
    tx: Sender<LiveEvent>,
    shared: Arc<Shared>,
}

impl Sink {
    pub(crate) fn send(&self, ev: LiveEvent) {
        if !self.shared.stopping() {
            send_capped(&self.tx, ev, &self.shared);
        }
    }

    pub(crate) fn info(&self, subject: &str, message: impl Into<String>) {
        self.send(LiveEvent::info(subject, message));
    }

    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    pub(crate) fn stopping(&self) -> bool {
        self.shared.stopping()
    }
}

/// A file (not a folder) was deleted.
fn deleted_file(ev: &LiveEvent) -> bool {
    ev.kind == LiveKind::Deleted && ev.change.category == "files" && !ev.change.is_dir
}

/// Every event goes through here, on its way to the watch: the user's alert rules apply.
fn send_capped(tx: &Sender<LiveEvent>, mut ev: LiveEvent, shared: &Shared) {
    if ev.kind != LiveKind::Info {
        crate::rules::apply_alerts(std::slice::from_mut(&mut ev.change));
    }
    if tx.len() >= CHANNEL_CAP {
        shared.dropped.fetch_add(1, Relaxed);
    } else {
        // Fails only once the receiving side is gone (stopping).
        let _ = tx.send(ev);
    }
}

fn lock_text<T: Clone + Default>(m: &Mutex<T>) -> T {
    m.lock().map(|g| g.clone()).unwrap_or_default()
}

pub(crate) fn spawn(threads: &mut Vec<JoinHandle<()>>, name: &str, f: impl FnOnce() + Send + 'static) {
    // Spawning only fails when the system is out of resources; that part of the monitor is then off.
    if let Ok(t) = std::thread::Builder::new().name(format!("DeltaScope monitor: {}", name)).spawn(f) {
        threads.push(t);
    }
}

fn pool(threads: usize, name: &'static str) -> Option<Arc<rayon::ThreadPool>> {
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(move |i| format!("DeltaScope monitor: {} {}", name, i))
        .build()
        .ok()
        .map(Arc::new)
}

/// Runs `f` in `pool`, or in rayon's global pool when the monitor's own pool could not be made.
pub(crate) fn run_in<R: Send>(pool: Option<&rayon::ThreadPool>, f: impl FnOnce() -> R + Send) -> R {
    match pool {
        Some(p) => p.install(f),
        None => f(),
    }
}

// ---------------------------------------------------------------------------------------------
// Monitor
// ---------------------------------------------------------------------------------------------

pub struct Monitor {
    events: Receiver<LiveEvent>,
    shared: Arc<Shared>,
    options: MonitorOptions,
    /// Cancelled on stop, so that long reads and checks end early.
    progress: Vec<Arc<ScanProgress>>,
    files: Option<files::Stopper>,
    registry: Option<Sender<registry::Msg>>,
    /// Dropped on stop: the router and the system pollers wake up and end.
    stop_tx: Option<Sender<()>>,
    threads: Vec<JoinHandle<()>>,
    /// Names the program behind each change.
    tracer: Option<Arc<etw::Tracer>>,
    pub activity: Option<crate::activity::Worker>,
    network: Option<Arc<crate::netwatch::NetWatch>>,
    /// The processes started while watching
    procs: Arc<crate::proclog::ProcLog>,
    /// The DLLs and drivers loaded, the files read and the scripts run (traced only)
    loads: Option<Arc<crate::loads::LoadLog>>,
    reads: Option<Arc<crate::reads::ReadLog>>,
    scripts: Option<Arc<crate::scripts::ScriptLog>>,
}

impl Monitor {
    /// Starts watching. Returns at once: the registry baselines and the first system scans are
    /// taken in the background (see `is_ready` and `status`).
    pub fn start(o: MonitorOptions) -> Monitor {
        let shared = Arc::new(Shared::default());
        let (out_tx, out_rx) = unbounded();
        let (in_tx, in_rx) = unbounded();
        let (stop_tx, stop_rx) = bounded::<()>(1);
        let sink = Sink { tx: in_tx, shared: shared.clone() };
        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        let mut threads = Vec::new();
        let mut progress = Vec::new();

        // Enrichment: the router, and the helper that checks signatures for it
        let check_progress = Arc::new(ScanProgress::new());
        progress.push(check_progress.clone());
        let (check_tx, check_rx) = unbounded::<Vec<LiveEvent>>();
        let (done_tx, done_rx) = unbounded::<Vec<LiveEvent>>();
        let check_pool = pool(cores.clamp(1, 4), "signatures");
        spawn(&mut threads, "signatures", move || checker(check_rx, done_tx, check_pool, check_progress));
        // Started first, so that the programs behind the first changes are known
        let traced_procs = crate::proclog::ProcLog::new(crate::proclog::Source::Trace);
        let (loads, reads, scripts) = (crate::loads::LoadLog::new(), o.reads.then(crate::reads::ReadLog::new), crate::scripts::ScriptLog::new());
        let (notice_tx, notice_rx) = unbounded();
        let activity = o.activity.clone().map(|mut c| {
            c.files = o.files;
            c.network = o.network;
            c.identifiers = o.reads && o.registry;
            crate::activity::Feed::new(c)
        });
        if let Some(feed) = &activity {
            let _ = shared.activity_files.set(feed.tap());
        }
        let tracer = if o.programs {
            let to = etw::TraceOptions {
                // A network-only watch has no changes to attribute. Avoid queuing
                // every file and registry write ahead of its socket events.
                changes: o.files || o.registry || o.system,
                activity: activity.as_ref().map(|a| a.tap()),
                identifier_reads: o.reads && o.registry,
                id_alerts: o.id_alerts,
                network: o.network,
                procs: Some(traced_procs.clone()),
                loads: Some(loads.clone()),
                threads: true,
                reads: reads.clone(),
                scripts: Some(scripts.clone()),
                notices: Some(notice_tx),
                ..Default::default()
            };
            match etw::Tracer::start(to) {
                Ok(t) => Some(Arc::new(t)),
                Err(e) => {
                    if let Ok(mut s) = shared.programs.lock() {
                        *s = format!("Programs: not shown ({})", e);
                    }
                    None
                }
            }
        } else {
            None
        };
        if let Some(v) = o.vault.clone().filter(|v| v.is_on() && o.files) {
            let _ = shared.vault.set(Arc::new(crate::vault::Vault::start(v)));
        }
        let router = Router::new(out_tx, shared.clone(), tracer.clone());
        let router_stop = stop_rx.clone();
        spawn(&mut threads, "events", move || router.run(in_rx, router_stop, check_tx, done_rx));
        // What the trace saw that deserves a look
        let (loads, reads, scripts) = match &tracer {
            Some(_) => {
                let (s, st, l) = (sink.clone(), stop_rx.clone(), loads.clone());
                spawn(&mut threads, "trace notices", move || trace::run(notice_rx, st, s, Some(l)));
                (Some(loads), reads, Some(scripts))
            }
            None => (None, None, None),
        };

        let files = if o.files {
            let roots = if o.file_roots.is_empty() { files::fixed_drives() } else { files::normalize_roots(&o.file_roots) };
            // DeltaScope's own copies of files and logs are not changes to report
            let own = [crate::vault::dir(), crate::settings::data_dir().join("Background log")].into_iter()
                .chain(crate::capture::capture_folder())
                .map(|d| d.to_string_lossy().to_string()).collect::<Vec<_>>();
            let exclude: Vec<String> =
                o.exclude.iter().chain(own.iter()).map(|e| files::normalize_dir(e)).filter(|e| !e.is_empty()).collect();
            Some(files::start(roots, exclude, sink.clone(), &mut threads))
        } else {
            None
        };

        // Shared by the registry reads and the classification of system changes. Registry reads
        // are bound by the registry's own locks: 4 threads read the default roots as fast as 8 or
        // 16 (5.6 s on a 32-core PC), with a half or a quarter of the CPU time.
        let work_pool = if o.registry || o.system { pool(cores.clamp(1, 4), "work") } else { None };

        let registry = if o.registry {
            let roots: Vec<String> = if o.reg_roots.is_empty() {
                crate::scan::registry::default_roots()
            } else {
                o.reg_roots.clone()
            };
            let roots = crate::scan::registry::normalize_roots(&roots);
            // The default roots: hives loaded later are watched too, and the plan of the watches
            // is kept for the next start
            let follow = if o.reg_roots.is_empty() {
                registry::Follow {
                    roots_now: Some(Box::new(crate::scan::registry::default_roots)),
                    plan_file: Some(registry::plan_file()),
                }
            } else {
                registry::Follow::default()
            };
            let p = Arc::new(ScanProgress::new());
            progress.push(p.clone());
            Some(registry::start(roots, follow, sink.clone(), p, work_pool.clone(), &mut threads))
        } else {
            None
        };

        if o.system {
            let p = Arc::new(ScanProgress::new());
            progress.push(p.clone());
            system::start(sink.clone(), stop_rx.clone(), p, work_pool.clone(), &mut threads);
        }

        // The network activity per program: from the trace, else from the connection table
        let network = match (o.network, tracer.as_ref().and_then(|t| t.network())) {
            (false, _) => None,
            (true, Some(n)) => Some(n),
            (true, None) => {
                let n = crate::netwatch::NetWatch::new(crate::netwatch::Source::Polling);
                n.set_activity(activity.as_ref().map(|a| a.tap()));
                match crate::netwatch::start_polling(n.clone(), stop_rx.clone()) {
                    Ok(h) => {
                        threads.push(h);
                        Some(n)
                    }
                    Err(_) => None,
                }
            }
        };

        // The processes started: from the trace, else from the process list
        let procs = if tracer.is_some() {
            traced_procs
        } else {
            let p = crate::proclog::ProcLog::new(crate::proclog::Source::Polling);
            if let Ok(h) = crate::proclog::start_polling(p.clone(), stop_rx.clone()) {
                threads.push(h);
            }
            p
        };

        Monitor {
            activity: activity.map(|a| a.start(tracer.clone())),
            events: out_rx,
            shared,
            options: o,
            progress,
            files,
            registry,
            stop_tx: Some(stop_tx),
            threads,
            tracer,
            network,
            procs,
            loads,
            reads,
            scripts,
        }
    }

    /// The processes started while watching.
    pub fn processes(&self) -> Arc<crate::proclog::ProcLog> {
        self.procs.clone()
    }

    /// The DLLs and drivers loaded while watching (administrators only).
    pub fn loads(&self) -> Option<Arc<crate::loads::LoadLog>> {
        self.loads.clone()
    }

    /// The files read while watching, when followed (administrators only).
    pub fn reads(&self) -> Option<Arc<crate::reads::ReadLog>> {
        self.reads.clone()
    }

    /// The scripts run while watching (administrators only).
    pub fn scripts(&self) -> Option<Arc<crate::scripts::ScriptLog>> {
        self.scripts.clone()
    }

    /// Whether PowerShell's script block events, and the antimalware scans, are followed.
    pub fn script_sources(&self) -> (bool, bool) {
        self.tracer.as_ref().map_or((false, false), |t| t.script_sources())
    }

    /// The programs whose reads are kept (the program filter's programs to show), when the reads
    /// are followed.
    pub fn set_read_programs(&self, f: &crate::program_filter::ProgramFilter) {
        if let Some(r) = &self.reads {
            r.set_programs(f);
        }
    }

    /// Whether the command line of every process started is known (the kernel trace runs).
    pub fn traces_command_lines(&self) -> bool {
        self.tracer.as_ref().is_some_and(|t| t.traces_command_lines())
    }

    /// The network activity per program, when followed.
    pub fn network(&self) -> Option<Arc<crate::netwatch::NetWatch>> {
        self.network.clone()
    }

    /// The events, in the order they are ready (`time` tells when each change happened).
    pub fn events(&self) -> &Receiver<LiveEvent> {
        &self.events
    }

    /// One line, e.g. "Files: C:\ D:\ · Registry: 1,234 watched trees, 463,949 keys, 16 MB (ready) · System: 16 categories".
    pub fn status(&self) -> String {
        let s = &self.shared;
        let mut parts = Vec::new();
        if self.options.files {
            let roots = lock_text(&s.files);
            let list: Vec<String> = roots
                .iter()
                .map(|(r, problem)| if problem.is_empty() { r.clone() } else { format!("{} (not watched: {})", r, problem) })
                .collect();
            parts.push(if list.is_empty() { "Files: no folder".to_string() } else { format!("Files: {}", list.join(" ")) });
        }
        if self.options.registry {
            let r = &s.reg;
            let n = |a: &AtomicU64| text::num(a.load(Relaxed));
            parts.push(match r.phase.load(Relaxed) {
                0 => "Registry: starting…".to_string(),
                1 => format!("Registry: counting keys… {}", n(&r.keys)),
                2 => format!("Registry: reading baseline… {} of {} keys", n(&r.keys), n(&r.total)),
                _ => format!(
                    "Registry: {} watched trees, {} keys, {} (ready)",
                    n(&r.watches),
                    n(&r.keys),
                    text::size(r.bytes.load(Relaxed))
                ),
            });
        }
        if self.options.system {
            parts.push(lock_text(&s.system));
        }
        match &self.tracer {
            Some(t) => {
                if self.options.reads && self.options.registry {
                    parts.push(
                        if t.wmi_enabled {
                            "ID queries: registry, files, WMI"
                        } else {
                            "ID queries: registry, files (WMI unavailable)"
                        }
                        .into(),
                    );
                }
                let (lost, buffers) = t.lost();
                let mut p = format!("Programs: traced ({}", text::plural(t.event_count(), "kernel event"));
                if lost > 0 || buffers > 0 {
                    p.push_str(&format!(", {} lost: the PC is very busy", text::num(lost + buffers)));
                }
                p.push(')');
                parts.push(p);
            }
            None => parts.push(lock_text(&s.programs)),
        }
        if let Some(v) = s.vault.get() {
            let st = &v.stats;
            let mut t = format!("Copies kept: {}", text::num(st.kept.load(Relaxed)));
            let missed = st.missed.load(Relaxed);
            if missed > 0 {
                t.push_str(&format!(" ({} gone too soon)", text::num(missed)));
            }
            parts.push(t);
        }
        let dropped = s.dropped.load(Relaxed) + self.tracer.as_ref().map_or(0, |t| t.notices_lost());
        if dropped > 0 {
            parts.push(format!("{} lost", text::plural(dropped, "event")));
        }
        if self.stop_tx.is_none() {
            parts.push("stopped".into());
        }
        parts.retain(|p| !p.is_empty());
        parts.join(" · ")
    }

    /// True when the program behind each change is named (DeltaScope runs as administrator).
    pub fn programs_traced(&self) -> bool {
        self.tracer.is_some()
    }

    /// True once every baseline is taken: file watches started, registry baselines read and the
    /// first scan of every system category done.
    pub fn is_ready(&self) -> bool {
        let s = &self.shared;
        (!self.options.files || s.files_starting.load(Relaxed) == 0)
            && (!self.options.registry || s.reg.phase.load(Relaxed) == 3)
            && (!self.options.system || s.system_ready.load(Relaxed))
    }

    /// Stops every thread. Returns within about one second; a thread still busy (a slow system
    /// scan, a signature check of a large file) ends on its own a little later and reports nothing.
    pub fn stop(&mut self) {
        if self.stop_tx.is_none() {
            return;
        }
        if let Some(a) = &self.activity { a.freeze(); }
        self.shared.stop.store(true, Relaxed);
        for p in &self.progress {
            p.cancel.store(true, Relaxed);
        }
        if let Some(f) = &self.files {
            f.signal();
        }
        if let Some(r) = self.registry.take() {
            let _ = r.send(registry::Msg::Stop);
        }
        self.stop_tx = None;
        let deadline = Instant::now() + STOP_TIMEOUT;
        for t in self.threads.drain(..) {
            while !t.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
            if t.is_finished() {
                let _ = t.join();
            }
        }
        if let Some(v) = self.shared.vault.get() {
            v.stop();
        }
        if let Some(a) = &mut self.activity {
            if let Some(t) = &self.tracer {
                t.stop_events();
            }
            a.stop();
        }
        if let Some(t) = &self.tracer {
            t.stop();
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------------------------------------
// Enrichment
// ---------------------------------------------------------------------------------------------

/// Does this change get a signature check? New or modified executables, and the programs of new
/// processes, DLLs, kernel drivers, services, tasks and autostart entries.
fn needs_check(c: &Change) -> bool {
    if (c.noise && !crate::loldrivers::concerns_drivers(c)) || c.kind == ChangeKind::Deleted {
        return false;
    }
    match c.category.as_str() {
        "files" => {
            if c.is_dir {
                !c.executables.is_empty()
            } else {
                rules::is_signable(&c.path)
            }
        }
        "registry" | "monitor" => false,
        _ => compare::item_program(c).is_some(),
    }
}

/// Files whose signature will be checked, as lowercase paths.
fn checked_files(c: &Change) -> Vec<String> {
    match c.category.as_str() {
        "files" if c.is_dir => c.executables.iter().map(|p| p.to_lowercase()).collect(),
        "files" => vec![c.path.to_lowercase()],
        _ => compare::item_program(c).map(|p| vec![p.to_lowercase()]).unwrap_or_default(),
    }
}

struct Held {
    key: String,
    files: Vec<String>,
    since: Instant,
    ev: LiveEvent,
}

/// Every event passes through here. Events that need a signature check wait until their files
/// are quiet, then go to the checker thread in small batches; the others go out at once. Events
/// for the same path keep their order.
struct Router {
    out: Sender<LiveEvent>,
    shared: Arc<Shared>,
    /// Waiting until their files are quiet.
    held: Vec<Held>,
    /// Ready for the checker.
    ready: VecDeque<LiveEvent>,
    /// Lowercase paths of the events in `ready` or at the checker.
    in_flight: HashSet<String>,
    /// Later events for those paths.
    blocked: Vec<LiveEvent>,
    busy: bool,
    checker_alive: bool,
    reported_drops: u64,
    tracer: Option<Arc<etw::Tracer>>,
    /// Waiting for the trace to name their program, in order.
    waiting: VecDeque<(Instant, LiveEvent)>,
}

impl Router {
    fn new(out: Sender<LiveEvent>, shared: Arc<Shared>, tracer: Option<Arc<etw::Tracer>>) -> Router {
        Router {
            tracer,
            waiting: VecDeque::new(),
            out,
            shared,
            held: Vec::new(),
            ready: VecDeque::new(),
            in_flight: HashSet::new(),
            blocked: Vec::new(),
            busy: false,
            checker_alive: true,
            reported_drops: 0,
        }
    }

    fn run(mut self, input: Receiver<LiveEvent>, stop: Receiver<()>, check: Sender<Vec<LiveEvent>>, done: Receiver<Vec<LiveEvent>>) {
        let mut done = done;
        loop {
            let idle = self.held.is_empty() && self.ready.is_empty() && self.waiting.is_empty() && !self.drops_pending();
            let wait = if idle { IDLE_WAIT } else { TICK };
            select! {
                recv(input) -> m => match m {
                    Ok(ev) => {
                        self.accept(ev);
                        for ev in input.try_iter().take(10_000) {
                            self.accept(ev);
                        }
                    }
                    Err(_) => break,
                },
                recv(done) -> m => match m {
                    Ok(batch) => self.checked(batch),
                    Err(_) => {
                        // The checker is gone (it should not happen): events go out unchecked.
                        done = never();
                        self.checker_alive = false;
                        self.busy = false;
                    }
                },
                recv(stop) -> _ => break,
                default(wait) => {}
            }
            self.release(Instant::now());
            self.dispatch(&check);
            self.release_waiting(Instant::now(), false);
            self.report_drops();
        }
        // Stopping: what is still waiting goes out unchecked.
        for h in std::mem::take(&mut self.held) {
            self.emit(h.ev);
        }
        for ev in std::mem::take(&mut self.ready) {
            self.emit(ev);
        }
        for ev in std::mem::take(&mut self.blocked) {
            self.emit(ev);
        }
        self.release_waiting(Instant::now(), true);
    }

    fn accept(&mut self, ev: LiveEvent) {
        let key = ev.change.path.to_lowercase();
        if self.in_flight.contains(&key) {
            self.blocked.push(ev);
            return;
        }
        if let Some(i) = self.held.iter().position(|h| h.key == key) {
            // A newer change of the same file: the older event goes out unchecked, the newer one waits.
            let h = self.held.remove(i);
            self.emit(h.ev);
        }
        if needs_check(&ev.change) {
            let files = checked_files(&ev.change);
            self.held.push(Held { key, files, since: Instant::now(), ev });
        } else {
            self.emit(ev);
        }
    }

    fn release(&mut self, now: Instant) {
        let mut i = 0;
        while i < self.held.len() {
            let h = &self.held[i];
            if self.shared.activity.all_quiet(&h.files, now, QUIET_BEFORE_CHECK) {
                let h = self.held.remove(i);
                self.in_flight.insert(h.key);
                self.ready.push_back(h.ev);
            } else if now.duration_since(h.since) >= MAX_CHECK_WAIT {
                // Still being written: it goes out unchecked; its next change will be checked.
                let h = self.held.remove(i);
                self.emit(h.ev);
            } else {
                i += 1;
            }
        }
    }

    fn dispatch(&mut self, check: &Sender<Vec<LiveEvent>>) {
        if self.busy || self.ready.is_empty() {
            return;
        }
        let n = self.ready.len().min(CHECK_BATCH);
        let batch: Vec<LiveEvent> = self.ready.drain(..n).collect();
        if !self.checker_alive {
            batch.into_iter().for_each(|ev| self.finish(ev));
            return;
        }
        match check.send(batch) {
            Ok(()) => self.busy = true,
            Err(e) => {
                self.checker_alive = false;
                e.into_inner().into_iter().for_each(|ev| self.finish(ev));
            }
        }
    }

    fn checked(&mut self, batch: Vec<LiveEvent>) {
        self.busy = false;
        for ev in batch {
            self.finish(ev);
        }
        for ev in std::mem::take(&mut self.blocked) {
            self.accept(ev);
        }
    }

    fn finish(&mut self, ev: LiveEvent) {
        self.in_flight.remove(&ev.change.path.to_lowercase());
        self.emit(ev);
    }

    fn emit(&mut self, ev: LiveEvent) {
        let copy = self.shared.vault.get().is_some() && deleted_file(&ev);
        if (self.tracer.is_some() || copy) && ev.kind != LiveKind::Info {
            self.waiting.push_back((Instant::now(), ev));
            self.release_waiting(Instant::now(), false);
        } else {
            send_capped(&self.out, ev, &self.shared);
        }
    }

    /// Sends the events whose program is known: the trace has delivered what happened up to a
    /// little after them, or they waited ATTRIBUTION_WAIT (`all`: every waiting event). Without
    /// the trace, deleted files wait COPY_WAIT for the vault's copy.
    fn release_waiting(&mut self, now: Instant, all: bool) {
        let tracer = self.tracer.clone();
        let latest = tracer.as_ref().map(|t| t.latest());
        while let Some((since, ev)) = self.waiting.front() {
            let ready = match latest {
                Some(latest) => latest >= ev.time.saturating_add(TRACE_LAG),
                None => now.duration_since(*since) >= COPY_WAIT,
            };
            if !all && !ready && now.duration_since(*since) < ATTRIBUTION_WAIT {
                break;
            }
            let Some((_, mut ev)) = self.waiting.pop_front() else { break };
            // A load the trace reported, with its program
            if self.shared.traced.already(&ev) {
                continue;
            }
            if let Some(t) = &tracer {
                attribute(t, &mut ev);
            }
            self.note_copy(&mut ev);
            if let Some(tap) = self.shared.activity_files.get().filter(|tap| tap.files && ev.change.category == "files") {
                if let Some(line) = ev.change.program() {
                    let mut writers = etw::programs(line);
                    if let Some((_, Some(pid))) = writers.next() {
                        if writers.next().is_none() && !line.ends_with(etw::PROBABLY) {
                            let path = ev.change.path.clone();
                            let action = format!("{:?}", ev.kind);
                            tap.send(pid, ev.time, crate::activity::Kind::WatchedFile { path, action }, 0, 0);
                        }
                    }
                }
            }
            send_capped(&self.out, ev, &self.shared);
        }
    }

    /// A deleted file the vault kept a copy of: where the copy is.
    fn note_copy(&self, ev: &mut LiveEvent) {
        let Some(v) = self.shared.vault.get() else { return };
        if !deleted_file(ev) {
            return;
        }
        let version = ev.change.old_file.as_ref().map(|f| (f.size, f.mtime));
        let (k, exact) = match version.and_then(|ver| v.find(&ev.change.path, Some(ver))) {
            Some(k) => (k, true),
            None => match v.find(&ev.change.path, None) {
                Some(k) => (k, version.is_none()),
                None => return,
            },
        };
        let what = if exact { "a copy" } else { "an earlier version" };
        ev.change.info.push((RECOVERY.into(), format!("{} kept by DeltaScope (made on {})", what, text::filetime(k.time))));
        ev.change.info.push((RECOVERY_COPY.into(), k.copy_path()));
    }

    fn drops_pending(&self) -> bool {
        self.shared.dropped.load(Relaxed) > self.reported_drops
    }

    /// One Info event about lost events, once there is room for it again.
    fn report_drops(&mut self) {
        let d = self.shared.dropped.load(Relaxed);
        if d > self.reported_drops && self.out.len() < CHANNEL_CAP / 2 {
            let n = d - self.reported_drops;
            let ev = LiveEvent::info(
                "Monitor",
                format!("{} lost: changes arrived faster than they were read", text::plural(n, "event")),
            );
            if self.out.send(ev).is_ok() {
                self.reported_drops = d;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Programs
// ---------------------------------------------------------------------------------------------

/// Adds the program that made the change, when the trace knows it.
fn attribute(t: &etw::Tracer, ev: &mut LiveEvent) {
    let c = &mut ev.change;
    // Files and the registry are reported within a second or two; system items are polled
    let window: u64 = if matches!(c.category.as_str(), "files" | "registry") { 20_000_000 } else { 1_200_000_000 };
    let since = ev.time.saturating_sub(window);
    let mut actors = actors_for(t, c, since);
    let mut probably = false;
    if actors.is_empty() {
        // A key opened before the trace started, when Windows gave part of its name
        actors = unnamed_actors_for(t, c, since, true);
        probably = !actors.is_empty();
    }
    if !actors.is_empty() && c.info.iter().all(|(k, _)| k != PROGRAM) {
        let who = etw::describe(&actors);
        c.info.insert(0, (PROGRAM.to_string(), if probably { format!("{}{}", who, etw::PROBABLY) } else { who }));
    }
}

/// The programs that probably made a registry change that `actors_for` cannot tie to a program:
/// they wrote a value of this name through a key opened before the trace started, whose name the
/// trace does not know. `part_needed`: only when Windows gave part of the key's name.
pub(crate) fn unnamed_actors_for(t: &etw::Tracer, c: &Change, since: u64, part_needed: bool) -> Vec<etw::Actor> {
    match c.category.as_str() {
        "registry" => match &c.value_name {
            Some(v) => t.unnamed_actors(if c.key_path.is_empty() { &c.path } else { &c.key_path }, v, since, part_needed),
            None => Vec::new(),
        },
        "startup" if c.path.starts_with("HK") => match c.path.split_once(SEP) {
            Some((key, value)) => t.unnamed_actors(key, if value == "(default)" { "" } else { value }, since, part_needed),
            None => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// The programs behind a change, the most recent first.
pub(crate) fn actors_for(t: &etw::Tracer, c: &Change, since: u64) -> Vec<etw::Actor> {
    let key_value = |item: &str| -> Option<(String, String)> {
        let (key, value) = item.split_once(SEP)?;
        Some((key.to_string(), if value == "(default)" { String::new() } else { value.to_string() }))
    };
    match c.category.as_str() {
        "files" => {
            let v = t.file_actors(&c.path, since);
            if v.is_empty() && !c.old_path.is_empty() {
                t.file_actors(&c.old_path, since)
            } else {
                v
            }
        }
        "registry" => {
            let key = if c.key_path.is_empty() { &c.path } else { &c.key_path };
            match &c.value_name {
                Some(v) => t.key_actors(key, Some(v), since),
                None => t.key_tree_actors(key, since),
            }
        }
        "identity" | "appids" => {
            let Some(source) = c.new_item.as_ref().or(c.old_item.as_ref()).and_then(|it| it.get("Source")) else {return Vec::new()};
            if source.starts_with("HK") {
                if let Some((key,value)) = source.rsplit_once('\\') {
                    return t.key_actors(key,Some(value),since);
                }
            } else {
                let file = source.split_once(" / ").map_or(source, |(path, _)| path);
                if std::path::Path::new(file).is_absolute() {
                    return t.file_actors(file, since);
                }
            }
            Vec::new()
        }
        "startup" if c.path.starts_with("HK") => match key_value(&c.path) {
            Some((key, value)) => t.key_actors(&key, Some(&value), since),
            None => Vec::new(),
        },
        "startup" | "hosts" => t.file_actors(&c.path, since),
        "services" | "drivers" => t.key_tree_actors(&format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", c.path), since),
        "tasks" => t.file_actors(&format!(r"{}\System32\Tasks{}", win::windows_dir(), c.path), since),
        "processes" => t.launchers(&c.path, since),
        "programs" => {
            // "Name  [HKLM 32-bit\{id}]"
            let Some(inner) = c.path.rfind("  [").map(|i| &c.path[i + 3..]).and_then(|s| s.strip_suffix(']')) else {
                return Vec::new();
            };
            let Some((scope, sub)) = inner.split_once('\\') else { return Vec::new() };
            let root = match scope {
                "HKLM" => r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                "HKLM 32-bit" => r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                _ => r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
            };
            t.key_tree_actors(&format!(r"{}\{}", root, sub), since)
        }
        "env" => {
            let mut parts = c.path.split(SEP);
            let (Some(scope), Some(name)) = (parts.next(), parts.next()) else { return Vec::new() };
            let key = if scope == "System" {
                r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
            } else {
                r"HKCU\Environment"
            };
            t.key_actors(key, Some(name), since)
        }
        "certs" => {
            // "Store > Name [THUMBPRINT]": its registry key ends with "\Certificates\THUMBPRINT"
            let Some(thumb) = c.path.rfind(" [").map(|i| &c.path[i + 2..]).and_then(|s| s.strip_suffix(']')) else {
                return Vec::new();
            };
            let tail = format!(r"\CERTIFICATES\{}", thumb.to_uppercase());
            t.keys_matching(since, |k| k.ends_with(&tail) || k.split('\u{1}').next().is_some_and(|key| key.ends_with(&tail)))
        }
        _ => Vec::new(),
    }
}

/// A signature result is reused while the file keeps its size and time, for the same kind of change.
#[derive(Hash, PartialEq, Eq)]
struct CacheKey {
    path: String,
    size: u64,
    mtime: u64,
    category: String,
    added: bool,
    sensitive: bool,
}

/// What `compare::check_signatures` added to a change.
struct Checked {
    signer: String,
    info: Vec<(String, String)>,
    reasons: Vec<String>,
}

fn cache_key(c: &Change) -> Option<CacheKey> {
    let path = match c.category.as_str() {
        "files" if c.is_dir => return None,
        "files" => c.path.clone(),
        _ => compare::item_program(c)?,
    };
    let f = files::file_info(&path)?;
    Some(CacheKey {
        path: path.to_lowercase(),
        size: f.size,
        mtime: f.mtime,
        category: c.category.clone(),
        added: c.kind == ChangeKind::Added,
        sensitive: c.sensitive,
    })
}

fn added_reasons(before: &str, after: &str) -> Vec<String> {
    let rest = if before.is_empty() { after } else { after.strip_prefix(before).unwrap_or("") };
    rest.split("; ").map(str::trim).filter(|r| !r.is_empty()).map(String::from).collect()
}

/// The checker thread: runs `compare::check_signatures` on the batches the router sends.
fn checker(
    rx: Receiver<Vec<LiveEvent>>,
    tx: Sender<Vec<LiveEvent>>,
    pool: Option<Arc<rayon::ThreadPool>>,
    p: Arc<ScanProgress>,
) {
    let mut cache: HashMap<CacheKey, Checked> = HashMap::new();
    while let Ok(mut batch) = rx.recv() {
        if !p.cancelled() {
            check_batch(&mut batch, &mut cache, pool.as_deref(), &p);
        }
        if tx.send(batch).is_err() {
            break;
        }
    }
}

fn check_batch(batch: &mut [LiveEvent], cache: &mut HashMap<CacheKey, Checked>, pool: Option<&rayon::ThreadPool>, p: &ScanProgress) {
    let mut todo: Vec<(usize, Option<CacheKey>)> = Vec::new();
    for (i, ev) in batch.iter_mut().enumerate() {
        let key = cache_key(&ev.change);
        if let Some(hit) = key.as_ref().and_then(|k| cache.get(k)) {
            let c = &mut ev.change;
            c.signer = hit.signer.clone();
            c.info.extend(hit.info.iter().cloned());
            for r in &hit.reasons {
                c.add_reason(r);
            }
            continue;
        }
        todo.push((i, key));
    }
    if todo.is_empty() {
        return;
    }
    let mut changes: Vec<Change> = todo.iter().map(|(i, _)| std::mem::take(&mut batch[*i].change)).collect();
    let before: Vec<(usize, String)> = changes.iter().map(|c| (c.info.len(), c.reason.clone())).collect();
    // Cancelled on stop: the changes are then returned as they are.
    let _ = run_in(pool, || compare::check_signatures(&mut changes, p, &crate::programs::Source::DISK));
    for ((i, key), (c, (info_len, reason))) in todo.into_iter().zip(changes.into_iter().zip(before)) {
        if let Some(k) = key {
            if !c.signer.is_empty() && c.signer != "File not found" {
                if cache.len() >= CACHE_MAX {
                    cache.clear();
                }
                let info = c.info.get(info_len..).map(|s| s.to_vec()).unwrap_or_default();
                cache.insert(k, Checked { signer: c.signer.clone(), info, reasons: added_reasons(&reason, &c.reason) });
            }
        }
        batch[i].change = c;
    }
}
