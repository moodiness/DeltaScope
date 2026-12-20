//! Registry watcher.
//!
//! Each root is cut into subtrees of at most about 3000 keys. A subtree is watched with one
//! recursive `RegNotifyChangeKeyValue`; a key above them with a non-recursive one, which covers its
//! own values and the list of its subkeys. A key with very many small subkeys (such as
//! HKLM\SOFTWARE\Classes\Interface: 27,000 subkeys of two keys each) is not cut, as that would take
//! one watch per subkey. Every watch keeps a packed copy of what it covers.
//!
//! When a watch signals, its notification is renewed at once; once its changes have been quiet
//! for 150 ms, what it covers is read again and compared with the copy. New subkeys of a
//! non-recursive watch get their own watches; deleted keys are reported once, as a group, from the
//! copies of the watches below them.
//!
//! The notifications are waited for by the system thread pool: there is no thread per key.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{unbounded, Receiver, RecvTimeoutError, Sender};
use rayon::prelude::*;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegNotifyChangeKeyValue, RegOpenKeyExW, RegQueryInfoKeyW, HKEY, KEY_NOTIFY, KEY_QUERY_VALUE, KEY_READ,
    KEY_WOW64_64KEY, REG_LINK, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, REG_NOTIFY_THREAD_AGNOSTIC,
    REG_OPTION_OPEN_LINK,
};
use windows_sys::Win32::System::Threading::{
    CloseThreadpoolWait, CreateEventW, CreateThreadpoolWait, SetThreadpoolWait, WaitForThreadpoolWaitCallbacks,
    PTP_CALLBACK_INSTANCE, PTP_WAIT,
};

use super::{run_in, LiveEvent, Sink};
use crate::compare;
use crate::model::{is_under, name_eq, path_cmp, path_parent, Change, RegKeyRecord, RegValue, ScanProgress};
use crate::scan::registry::{normalize_roots, read_subtree};
use crate::snapshot::{pack_keys, unpack_keys};
use crate::text;
use crate::win::{self, wide, Handle, RegKey};

/// A subtree larger than this is cut: its top key gets a non-recursive watch, each subkey its own.
const SPLIT_KEYS: u64 = 3000;
/// ...unless its subkeys hold fewer keys than this on average.
const WIDE_AVG: u64 = 8;
/// A watched subtree that grows past this is cut again.
const RESPLIT_KEYS: u64 = 2 * SPLIT_KEYS;
/// Keys up to this depth are checked for symbolic links (HKCU\Software\Classes,
/// HKLM\SOFTWARE\WOW6432Node\Classes): notifications do not cross a link, so a link needs its
/// own watch, or none when it points to keys watched anyway.
const LINK_DEPTH: usize = 3;
/// Levels below a planned key whose subkeys are counted in parallel.
const PARALLEL_LEVELS: usize = 4;
/// A subtree is read again once its notifications have been quiet this long...
const SETTLE: Duration = Duration::from_millis(150);
/// ...or once this much time has passed since the first one.
const MAX_HOLD: Duration = Duration::from_secs(1);
/// Roots that do not exist are looked for again this often.
const ROOT_RETRY: Duration = Duration::from_secs(5);
/// Hives loaded after the start (see `Follow::roots_now`) are looked for when HKLM or HKU signal
/// (Windows signals them when it loads a hive), this long after the signal...
const HIVE_SETTLE: Duration = Duration::from_millis(100);
/// ...and this often in case they do not.
const HIVE_CHECK: Duration = Duration::from_secs(5);
/// A kept plan older than this is not used: the keys are counted again, so that the cuts follow
/// how the registry grows.
const PLAN_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
const PLAN_HEADER: &str = "DeltaScope registry watch plan 1";
const FILTER: u32 = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC;

pub(crate) enum Msg {
    /// A watch signaled (sent from the thread pool).
    Signal { id: u64, time: u64, at: Instant },
    Stop,
}

/// What the watcher does besides watching the roots it is given.
#[derive(Default)]
pub(crate) struct Follow {
    /// The roots as they are now (`scan::registry::default_roots`): a root that appears later (a
    /// hive that Windows loads, such as HKLM\DRIVERS, or the profile of a user who signs in) is
    /// watched from then on, without reporting what it already held.
    pub(crate) roots_now: Option<Box<dyn Fn() -> Vec<String> + Send>>,
    /// Where the watches of the last start are kept: the next start takes them instead of
    /// counting every key again (see `Worker::complete`).
    pub(crate) plan_file: Option<PathBuf>,
}

/// Where the plan of the default roots is kept: apart for administrators, who can read more keys.
pub(crate) fn plan_file() -> PathBuf {
    let name = if win::is_admin() { "registry-watch-plan-admin.tsv" } else { "registry-watch-plan.tsv" };
    crate::settings::data_dir().join(name)
}

pub(crate) fn start(
    roots: Vec<String>,
    follow: Follow,
    sink: Sink,
    p: Arc<ScanProgress>,
    pool: Option<Arc<rayon::ThreadPool>>,
    threads: &mut Vec<JoinHandle<()>>,
) -> Sender<Msg> {
    let (tx, rx) = unbounded();
    let roots: Vec<String> = roots.iter().map(|r| short_hive(r)).collect();
    let worker = Worker {
        roots: normalize_roots(&roots),
        sink,
        p,
        pool,
        tx: tx.clone(),
        next_id: AtomicU64::new(1),
        watches: HashMap::new(),
        pending: HashMap::new(),
        missing: Vec::new(),
        parked: HashMap::new(),
        root_check: None,
        roots_now: follow.roots_now,
        plan_file: follow.plan_file,
        hive_check: None,
        hive_watches: Vec::new(),
    };
    super::spawn(threads, "registry", move || worker.run(rx));
    tx
}

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

fn is_missing(rc: u32) -> bool {
    matches!(rc, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_KEY_DELETED)
}

/// Opens "HKLM\SOFTWARE\..." style paths. Err holds the Win32 error.
fn open_key(path: &str, sam: u32) -> Result<RegKey, u32> {
    let (hive, sub) = win::split_reg_path(path).ok_or(ERROR_FILE_NOT_FOUND)?;
    let w = wide(sub);
    let mut h: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(hive, w.as_ptr(), 0, sam | KEY_WOW64_64KEY, &mut h) };
    if rc == ERROR_SUCCESS {
        Ok(RegKey(h))
    } else {
        Err(rc)
    }
}

/// The key behind this handle was deleted (needs KEY_QUERY_VALUE access).
fn deleted(key: &RegKey) -> bool {
    let rc = unsafe {
        RegQueryInfoKeyW(
            key.0,
            null_mut(),
            null_mut(),
            null(),
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    rc == ERROR_KEY_DELETED
}

/// Where a symbolic link points ("HKLM\..." or "HKU\..."); None for an ordinary key.
fn link_target(parent: HKEY, name: &str) -> Option<String> {
    let w = wide(name);
    let mut h: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(parent, w.as_ptr(), REG_OPTION_OPEN_LINK, KEY_QUERY_VALUE, &mut h) };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let (t, data) = RegKey(h).raw("SymbolicLinkValue")?;
    if t != REG_LINK {
        return None;
    }
    let target = win::utf16_bytes(&data);
    let lower = target.to_ascii_lowercase();
    [(r"\registry\machine", "HKLM"), (r"\registry\user", "HKU")].into_iter().find_map(|(prefix, hive)| {
        let rest = lower.strip_prefix(prefix)?;
        (rest.is_empty() || rest.starts_with('\\')).then(|| format!("{}{}", hive, &target[prefix.len()..]))
    })
}

/// "HKEY_LOCAL_MACHINE\SOFTWARE" -> "HKLM\SOFTWARE", the form the rules and reports use.
pub(crate) fn short_hive(path: &str) -> String {
    let path = path.trim().trim_end_matches('\\');
    let (hive, rest) = match path.split_once('\\') {
        Some((h, r)) => (h, Some(r)),
        None => (path, None),
    };
    let short = match hive.to_ascii_uppercase().as_str() {
        "HKEY_LOCAL_MACHINE" | "HKLM" => "HKLM",
        "HKEY_CURRENT_USER" | "HKCU" => "HKCU",
        "HKEY_USERS" | "HKU" => "HKU",
        "HKEY_CLASSES_ROOT" | "HKCR" => "HKCR",
        "HKEY_CURRENT_CONFIG" | "HKCC" => "HKCC",
        _ => return path.to_string(),
    };
    match rest {
        Some(r) => format!("{}\\{}", short, r),
        None => short.to_string(),
    }
}

fn depth(path: &str) -> usize {
    path.matches('\\').count()
}

/// Keys that `scan::registry` leaves out: links to keys it reads elsewhere.
fn scanner_skips(path: &str) -> bool {
    if depth(path) > 5 {
        return false;
    }
    let l = path.to_ascii_lowercase();
    l == r"hklm\system\currentcontrolset"
        || (l.starts_with(r"hklm\system\controlset00") && l.ends_with(r"\control\hardware profiles\current"))
}

// ---------------------------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Scope {
    /// The key and everything below it.
    Tree,
    /// The key's values and the list of its subkeys; each subkey has its own watch.
    Node,
}

#[derive(Clone)]
struct Spec {
    path: String,
    scope: Scope,
    /// Keys covered (for ordering the reads).
    keys: u64,
    /// A large subtree with too many small subkeys to be cut.
    wide: bool,
}

/// Size of a subtree, and its subkeys where it is cut.
struct Count {
    keys: u64,
    /// A link to keys watched anyway: not watched here.
    redundant: bool,
    /// A link to keys outside the roots (HKCU\Software\Classes): it needs its own watch.
    link: bool,
    /// A link lies below.
    has_link: bool,
    /// Cut: watched non-recursively, with its subkeys (listed in `children`) watched apart.
    split: bool,
    children: Vec<(String, Count)>,
}

impl Count {
    fn leaf() -> Count {
        Count { keys: 1, redundant: false, link: false, has_link: false, split: false, children: Vec::new() }
    }
}

struct Counter<'a> {
    roots: &'a [String],
    p: &'a ScanProgress,
    counted: &'a AtomicU64,
}

impl Counter<'_> {
    fn count(&self, key: &RegKey, path: &str, level: usize) -> Count {
        self.counted.fetch_add(1, Relaxed);
        if self.p.cancelled() {
            return Count::leaf();
        }
        let names = key.subkeys();
        let child = |name: &String| -> Option<(String, Count)> {
            let path = format!("{}\\{}", path, name);
            if scanner_skips(&path) {
                return None;
            }
            let target = if depth(&path) <= LINK_DEPTH { link_target(key.0, name) } else { None };
            if target.as_deref().is_some_and(|t| self.roots.iter().any(|r| is_under(t, r))) {
                return Some((name.clone(), Count { keys: 0, redundant: true, ..Count::leaf() }));
            }
            let mut c = match key.open_sub(name) {
                Some(k) => self.count(&k, &path, level + 1),
                None => Count::leaf(),
            };
            c.link = target.is_some();
            Some((name.clone(), c))
        };
        let children: Vec<(String, Count)> = if level < PARALLEL_LEVELS && names.len() > 1 {
            names.par_iter().filter_map(child).collect()
        } else {
            names.iter().filter_map(child).collect()
        };
        let keys = 1 + children.iter().map(|(_, c)| c.keys).sum::<u64>();
        let has_link = children.iter().any(|(_, c)| c.link || c.redundant || c.has_link);
        let wide = (keys - 1) / (children.len().max(1) as u64) < WIDE_AVG;
        let split = has_link || (keys > SPLIT_KEYS && !wide);
        Count { keys, redundant: false, link: false, has_link, split, children: if split { children } else { Vec::new() } }
    }
}

fn plan(path: String, c: Count, out: &mut Vec<Spec>) {
    if c.redundant {
        return;
    }
    if !c.split {
        out.push(Spec { path, scope: Scope::Tree, keys: c.keys, wide: c.keys > SPLIT_KEYS });
        return;
    }
    out.push(Spec { path: path.clone(), scope: Scope::Node, keys: 1, wide: false });
    for (name, child) in c.children {
        plan(format!("{}\\{}", path, name), child, out);
    }
}

// ---------------------------------------------------------------------------------------------
// Plan kept between starts
// ---------------------------------------------------------------------------------------------

/// Escapes what would break a line of the plan.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            c => out.push(c),
        }
    }
    out
}

fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            if hex.len() != 2 {
                return None;
            }
            out.push(char::from(u8::from_str_radix(&hex, 16).ok()?));
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// One line per watch: "T" (a subtree) or "N" (a key alone), the keys covered, whether it is
/// wide, the path.
fn plan_text(specs: &[Spec]) -> String {
    let mut s = String::with_capacity(specs.len() * 80);
    s.push_str(PLAN_HEADER);
    s.push('\n');
    for spec in specs {
        let scope = if spec.scope == Scope::Tree { 'T' } else { 'N' };
        s.push_str(&format!("{}\t{}\t{}\t{}\n", scope, spec.keys, spec.wide as u8, escape(&spec.path)));
    }
    s
}

fn parse_plan(text: &str) -> Option<Vec<Spec>> {
    let mut lines = text.lines();
    if lines.next()? != PLAN_HEADER {
        return None;
    }
    let mut out = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let mut f = line.splitn(4, '\t');
        let scope = match f.next()? {
            "T" => Scope::Tree,
            "N" => Scope::Node,
            _ => return None,
        };
        let keys = f.next()?.parse().ok()?;
        let wide = f.next()? == "1";
        let path = unescape(f.next()?)?;
        if path.is_empty() {
            return None;
        }
        out.push(Spec { path, scope, keys, wide });
    }
    Some(out)
}

/// The plan kept by the last start, unless it is too old or cannot be read.
fn load_plan(file: &Path) -> Option<Vec<Spec>> {
    let age = std::fs::metadata(file).ok()?.modified().ok()?.elapsed().unwrap_or_default();
    if age > PLAN_MAX_AGE {
        return None;
    }
    parse_plan(&std::fs::read_to_string(file).ok()?)
}

/// Writes the plan through a temporary file: another DeltaScope may be reading it.
fn save_plan(file: &Path, specs: &[Spec]) {
    let tmp = file.with_extension(format!("{}.tmp", std::process::id()));
    if std::fs::write(&tmp, plan_text(specs)).is_err() || std::fs::rename(&tmp, file).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// The watches of the kept plan below `root`, if they make a whole plan of it: the root itself
/// is watched, each key once, and every other watch is a subkey of a non-recursive one.
fn kept_for(root: &str, kept: &[Spec]) -> Option<Vec<Spec>> {
    let specs: Vec<Spec> = kept.iter().filter(|s| is_under(&s.path, root)).cloned().collect();
    let nodes: HashSet<String> = specs.iter().filter(|s| s.scope == Scope::Node).map(|s| s.path.to_lowercase()).collect();
    let mut seen = HashSet::new();
    let whole = specs.iter().any(|s| name_eq(&s.path, root))
        && specs.iter().all(|s| seen.insert(s.path.to_lowercase()))
        && specs.iter().all(|s| name_eq(&s.path, root) || nodes.contains(&path_parent(&s.path).to_lowercase()));
    whole.then_some(specs)
}

// ---------------------------------------------------------------------------------------------
// Watches
// ---------------------------------------------------------------------------------------------

/// What the thread-pool callback of a watch needs.
struct Ctx {
    id: u64,
    tx: Sender<Msg>,
}

unsafe extern "system" fn on_signal(_: PTP_CALLBACK_INSTANCE, ctx: *mut c_void, _: PTP_WAIT, _: u32) {
    // SAFETY: `ctx` comes from the Arc<Ctx> of the watch, which outlives its wait (see Watch::drop).
    let ctx = unsafe { &*(ctx as *const Ctx) };
    let _ = ctx.tx.send(Msg::Signal { id: ctx.id, time: win::filetime_now(), at: Instant::now() });
}

/// What a watch covers, read from the registry.
enum State {
    Tree(Vec<RegKeyRecord>),
    /// The key alone, and the names of its subkeys.
    Node(RegKeyRecord, Vec<String>),
}

fn read_state(path: &str, scope: Scope, p: &ScanProgress) -> Result<State, u32> {
    match scope {
        Scope::Tree => {
            let recs = read_subtree(path, p);
            if recs.len() == 1 && recs[0].denied {
                // read_subtree does not tell a missing key from a denied one.
                open_key(path, KEY_READ)?;
            }
            Ok(State::Tree(recs))
        }
        Scope::Node => {
            let key = open_key(path, KEY_READ)?;
            let mut values: Vec<RegValue> =
                key.values().into_iter().map(|(name, t, data)| RegValue::from_data(name, t, &data)).collect();
            values.sort_by(|a, b| path_cmp(&a.name, &b.name));
            Ok(State::Node(RegKeyRecord { path: path.to_string(), denied: false, values, mtime: 0, sec: 0 }, key.subkeys()))
        }
    }
}

struct Watch {
    id: u64,
    path: String,
    scope: Scope,
    /// Opened with KEY_NOTIFY | KEY_QUERY_VALUE.
    key: RegKey,
    /// Auto-reset: signaled by the registry, waited for by the thread pool.
    event: Handle,
    wait: PTP_WAIT,
    /// What `on_signal` gets a pointer to: kept alive as long as the wait may call it.
    _ctx: Arc<Ctx>,
    /// A notification is requested (false once the key was deleted).
    armed: bool,
    /// Packed records: the whole subtree (Tree), or the key alone (Node).
    baseline: Vec<u8>,
    /// Node: names of the subkeys, by lowercase name.
    children: HashMap<String, String>,
    keys: u64,
    read_ms: u64,
    wide: bool,
}

impl Watch {
    /// Opens the key and requests its first notification. What it covers must be read after this.
    fn open(id: u64, spec: &Spec, tx: &Sender<Msg>) -> Result<Watch, u32> {
        let key = open_key(&spec.path, KEY_NOTIFY | KEY_QUERY_VALUE)?;
        let event = Handle(unsafe { CreateEventW(null(), 0, 0, null()) });
        if !event.is_valid() {
            return Err(win::last_error());
        }
        let ctx = Arc::new(Ctx { id, tx: tx.clone() });
        let wait = unsafe { CreateThreadpoolWait(Some(on_signal), Arc::as_ptr(&ctx) as *mut c_void, null()) };
        if wait == 0 {
            return Err(win::last_error());
        }
        let mut w = Watch {
            id,
            path: spec.path.clone(),
            scope: spec.scope,
            key,
            event,
            wait,
            _ctx: ctx,
            armed: false,
            baseline: Vec::new(),
            children: HashMap::new(),
            keys: 0,
            read_ms: 0,
            wide: spec.wide,
        };
        w.arm()?;
        Ok(w)
    }

    /// Requests the next notification.
    fn arm(&mut self) -> Result<(), u32> {
        let recursive = (self.scope == Scope::Tree) as i32;
        let rc = unsafe { RegNotifyChangeKeyValue(self.key.0, recursive, FILTER, self.event.0, 1) };
        self.armed = rc == ERROR_SUCCESS;
        if !self.armed {
            return Err(rc);
        }
        unsafe { SetThreadpoolWait(self.wait, self.event.0, null()) };
        Ok(())
    }

    /// Reads what the watch covers, after opening the key again if it was deleted (and maybe
    /// created again).
    fn refresh(&mut self, p: &ScanProgress) -> Result<State, u32> {
        if !self.armed || deleted(&self.key) {
            self.key = open_key(&self.path, KEY_NOTIFY | KEY_QUERY_VALUE)?;
            self.arm()?;
        }
        let t = Instant::now();
        let state = read_state(&self.path, self.scope, p);
        self.read_ms = t.elapsed().as_millis() as u64;
        state
    }

    fn set_baseline(&mut self, state: &State) {
        match state {
            State::Tree(recs) => {
                self.keys = recs.len() as u64;
                self.baseline = pack(recs);
            }
            State::Node(rec, names) => {
                self.keys = 1;
                self.baseline = pack(std::slice::from_ref(rec));
                self.children = names.iter().map(|n| (n.to_lowercase(), n.clone())).collect();
            }
        }
    }

    fn records(&self) -> Vec<RegKeyRecord> {
        unpack_keys(&self.baseline).unwrap_or_default()
    }

    /// How to watch the same keys the same way (for the kept plan).
    fn spec(&self) -> Spec {
        Spec { path: self.path.clone(), scope: self.scope, keys: self.keys, wide: self.wide }
    }

    /// How long to wait for more changes before reading again: longer for slow reads.
    fn delays(&self) -> (Duration, Duration) {
        let read = Duration::from_millis(self.read_ms);
        (SETTLE.max(read * 2), MAX_HOLD.max(read * 5))
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // Stop the wait and let a running callback finish before the context goes; the key (which
        // ends the notification), the event and the context are closed after this.
        unsafe {
            SetThreadpoolWait(self.wait, null_mut(), null());
            WaitForThreadpoolWaitCallbacks(self.wait, 1);
            CloseThreadpoolWait(self.wait);
        }
    }
}

/// `snapshot::pack_keys` returns a buffer sized for the worst case (about the unpacked size): the
/// baselines are kept for long, so they keep only what they use.
fn pack(recs: &[RegKeyRecord]) -> Vec<u8> {
    let mut v = pack_keys(recs);
    v.shrink_to_fit();
    v
}

/// Records of several watches, in path order.
/// Whether the hive holding `root` is not loaded: the keys right under HKLM and HKU are hives,
/// loaded and unloaded as a whole (HKLM\DRIVERS when the driver store is idle, the profile of a
/// user who signs out).
fn hive_unloaded(root: &str) -> bool {
    let mut parts = root.splitn(3, '\\');
    let (Some(hive), Some(name)) = (parts.next(), parts.next()) else { return false };
    if !hive.eq_ignore_ascii_case("HKLM") && !hive.eq_ignore_ascii_case("HKU") {
        return false;
    }
    matches!(open_key(&format!(r"{}\{}", hive, name), KEY_QUERY_VALUE), Err(e) if is_missing(e))
}

/// Records of parked copies, in order.
fn unpark(mut parked: Vec<(String, Vec<u8>)>) -> Vec<RegKeyRecord> {
    parked.sort_by(|a, b| path_cmp(&a.0, &b.0));
    parked.iter().flat_map(|(_, copy)| unpack_keys(copy).unwrap_or_default()).collect()
}

fn records_of<'a>(watches: impl Iterator<Item = &'a Watch>) -> Vec<RegKeyRecord> {
    let mut list: Vec<&Watch> = watches.collect();
    list.sort_by(|a, b| path_cmp(&a.path, &b.path));
    list.iter().flat_map(|w| w.records()).collect()
}

// ---------------------------------------------------------------------------------------------
// Worker
// ---------------------------------------------------------------------------------------------

struct Pending {
    first: Instant,
    last: Instant,
    /// FILETIME of the first signal.
    time: u64,
}

struct Worker {
    roots: Vec<String>,
    sink: Sink,
    p: Arc<ScanProgress>,
    pool: Option<Arc<rayon::ThreadPool>>,
    /// Handed to the watches.
    tx: Sender<Msg>,
    next_id: AtomicU64,
    watches: HashMap<u64, Watch>,
    /// Watches that signaled and are waiting to be read again.
    pending: HashMap<u64, Pending>,
    /// Roots that do not exist (yet).
    missing: Vec<String>,
    /// The packed copies (path, copy) of the watches of hives that Windows unloaded, by root in
    /// upper case: compared with what the hive holds once it is loaded again.
    parked: HashMap<String, Vec<(String, Vec<u8>)>>,
    root_check: Option<Instant>,
    /// See `Follow`.
    roots_now: Option<Box<dyn Fn() -> Vec<String> + Send>>,
    plan_file: Option<PathBuf>,
    /// When to look for hives loaded since the start.
    hive_check: Option<Instant>,
    /// Non-recursive watches of HKLM and HKU, which signal when a hive is loaded or unloaded.
    hive_watches: Vec<Watch>,
}

type Out = Vec<(Change, u64)>;

impl Worker {
    fn run(mut self, rx: Receiver<Msg>) {
        self.build_all();
        if self.p.cancelled() {
            return;
        }
        loop {
            let msg = match self.next_wake(Instant::now()) {
                None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(d) => rx.recv_timeout(d),
            };
            let mut stop = false;
            match msg {
                Ok(m) => {
                    stop = self.handle(m);
                    for m in rx.try_iter().take(10_000) {
                        stop |= self.handle(m);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => stop = true,
            }
            if stop || self.sink.stopping() {
                break;
            }
            let now = Instant::now();
            let due: Vec<u64> = self
                .pending
                .iter()
                .filter(|(id, pd)| {
                    let (settle, hold) = self.watches.get(id).map_or((SETTLE, MAX_HOLD), |w| w.delays());
                    now.duration_since(pd.last) >= settle || now.duration_since(pd.first) >= hold
                })
                .map(|(id, _)| *id)
                .collect();
            if !due.is_empty() {
                self.rescan(due);
            }
            if self.root_check.is_some_and(|t| now >= t) {
                self.check_missing_roots();
            }
            if self.hive_check.is_some_and(|t| now >= t) {
                self.check_new_roots();
            }
        }
    }

    /// Plans every root (or takes the plan kept by the last start), then opens the watches and
    /// reads the baselines.
    fn build_all(&mut self) {
        let started = Instant::now();
        let shared = self.sink.shared().clone();
        let reg = &shared.reg;
        reg.phase.store(1, Relaxed);
        let timing = std::env::var_os("DELTASCOPE_REG_TIMING").is_some();
        if self.roots_now.is_some() {
            for hive in ["HKLM", "HKU"] {
                let spec = Spec { path: hive.to_string(), scope: Scope::Node, keys: 0, wide: false };
                if let Ok(w) = Watch::open(self.next_id.fetch_add(1, Relaxed), &spec, &self.tx) {
                    self.hive_watches.push(w);
                }
            }
        }
        let kept = self.plan_file.as_deref().and_then(load_plan);
        let mut specs = Vec::new();
        let (mut from_kept, mut counted) = (0, false);
        for root in self.roots.clone() {
            if let Some(s) = kept.as_deref().and_then(|k| kept_for(&root, k)) {
                from_kept += s.len();
                specs.extend(s);
                continue;
            }
            counted = true;
            let (t, before) = (Instant::now(), reg.keys.load(Relaxed));
            match self.plan_path(&root, &reg.keys) {
                Ok(s) => specs.extend(s),
                Err(e) if is_missing(e) => self.missing.push(root.clone()),
                Err(_) => {}
            }
            if timing {
                eprintln!("registry timing: counted {}: {} keys, {:.2} s", root, reg.keys.load(Relaxed) - before, t.elapsed().as_secs_f64());
            }
        }
        if timing && from_kept > 0 {
            eprintln!("registry timing: {} watches taken from the plan kept by the last start", from_kept);
        }
        reg.total.store(specs.iter().map(|s| s.keys).sum(), Relaxed);
        reg.keys.store(0, Relaxed);
        reg.phase.store(2, Relaxed);
        let read = Instant::now();
        let mut watches = self.build(specs, Some(&reg.keys));
        let read_time = read.elapsed();
        let completing = Instant::now();
        let changed = from_kept > 0 && self.complete(&mut watches, from_kept);
        if timing {
            eprintln!(
                "registry timing: read {} watched subtrees, {} keys, {:.2} s (planning took {:.2} s, completing the kept plan {:.2} s)",
                watches.len(),
                watches.iter().map(|w| w.keys).sum::<u64>(),
                read_time.as_secs_f64(),
                read.duration_since(started).as_secs_f64(),
                completing.elapsed().as_secs_f64()
            );
            let mut slow: Vec<&Watch> = watches.iter().collect();
            slow.sort_by_key(|w| std::cmp::Reverse(w.read_ms));
            for w in slow.iter().take(8) {
                eprintln!("registry timing:   {} ms, {} keys: {}", w.read_ms, w.keys, w.path);
            }
        }
        if (counted || changed) && !self.p.cancelled() {
            if let Some(file) = &self.plan_file {
                let mut list: Vec<Spec> = watches.iter().map(Watch::spec).collect();
                // The plans of the roots not loaded now (HKLM\DRIVERS...) are kept for later
                let absent = kept.iter().flatten().filter(|s| !self.roots.iter().any(|r| is_under(&s.path, r)));
                list.extend(absent.cloned());
                list.sort_by(|a, b| path_cmp(&a.path, &b.path));
                save_plan(file, &list);
            }
        }
        self.insert(watches);
        if self.p.cancelled() {
            return;
        }
        self.update_totals();
        reg.phase.store(3, Relaxed);
        self.schedule_root_check();
        if self.roots_now.is_some() {
            // At once: a hive may have been loaded while the baselines were read
            self.hive_check = Some(Instant::now());
        }
        let keys = reg.keys.load(Relaxed);
        self.sink.info(
            "Registry",
            format!(
                "Registry baseline ready: {} keys in {} watched subtrees ({}), {:.1} s",
                text::num(keys),
                text::num(self.watches.len() as u64),
                text::size(reg.bytes.load(Relaxed)),
                started.elapsed().as_secs_f64()
            ),
        );
    }

    /// Counts the keys below `path` and decides how to watch them.
    fn plan_path(&self, path: &str, counted: &AtomicU64) -> Result<Vec<Spec>, u32> {
        let key = open_key(path, KEY_READ)?;
        let counter = Counter { roots: &self.roots, p: &self.p, counted };
        let c = run_in(self.pool.as_deref(), || counter.count(&key, path, 0));
        let mut specs = Vec::new();
        plan(path.to_string(), c, &mut specs);
        Ok(specs)
    }

    /// Completes watches made from a kept plan, which may be out of date: the subkeys of
    /// non-recursive watches that have no watch (new since, or left out then) and the roots left
    /// without one are planned now, and the subtrees that grew too large are cut. What they hold
    /// was there before the start: nothing is reported. Returns whether the watches differ from
    /// the kept plan.
    fn complete(&mut self, watches: &mut Vec<Watch>, from_kept: usize) -> bool {
        let unchanged = watches.len() == from_kept;
        let watched: HashSet<String> = watches.iter().map(|w| w.path.to_lowercase()).collect();
        let mut todo: Vec<String> = Vec::new();
        for w in watches.iter().filter(|w| w.scope == Scope::Node) {
            for name in w.children.values() {
                let path = format!("{}\\{}", w.path, name);
                if !watched.contains(&path.to_lowercase()) && !self.left_out(&path) {
                    todo.push(path);
                }
            }
        }
        for root in &self.roots {
            if !watched.contains(&root.to_lowercase()) && !self.missing.iter().any(|m| name_eq(m, root)) {
                todo.push(root.clone());
            }
        }
        let mut specs = Vec::new();
        for path in todo {
            match self.plan_path(&path, &AtomicU64::new(0)) {
                Ok(s) => specs.extend(s),
                Err(e) if is_missing(e) && self.roots.iter().any(|r| name_eq(r, &path)) => self.missing.push(path),
                Err(_) => {}
            }
        }
        let grown: Vec<String> =
            watches.iter().filter(|w| w.scope == Scope::Tree && !w.wide && w.keys > RESPLIT_KEYS).map(|w| w.path.clone()).collect();
        let mut recut = false;
        for path in grown {
            let Ok(s) = self.plan_path(&path, &AtomicU64::new(0)) else { continue };
            recut = true;
            if s.len() == 1 {
                // Too many small subkeys: it stays as it is
                if let Some(w) = watches.iter_mut().find(|w| w.path == path) {
                    w.wide = true;
                }
                continue;
            }
            watches.retain(|w| w.path != path);
            specs.extend(s);
        }
        let extra = self.build(specs, None);
        let changed = !unchanged || recut || !extra.is_empty();
        watches.extend(extra);
        changed
    }

    /// Keys the plans leave out (see `Counter::count`): links to keys watched anyway.
    fn left_out(&self, path: &str) -> bool {
        if scanner_skips(path) {
            return true;
        }
        let parent = path_parent(path);
        if parent.is_empty() || depth(path) > LINK_DEPTH {
            return false;
        }
        let target = open_key(parent, KEY_QUERY_VALUE).ok().and_then(|k| link_target(k.0, &path[parent.len() + 1..]));
        target.is_some_and(|t| self.roots.iter().any(|r| is_under(&t, r)))
    }

    /// Opens the watches, then reads what they cover, in parallel (largest first). Keys that
    /// cannot be opened are left out.
    fn build(&self, mut specs: Vec<Spec>, progress: Option<&AtomicU64>) -> Vec<Watch> {
        specs.sort_by_key(|s| std::cmp::Reverse(s.keys));
        let (p, tx, next_id) = (&*self.p, &self.tx, &self.next_id);
        run_in(self.pool.as_deref(), || {
            specs
                .par_iter()
                .with_max_len(1)
                .filter_map(|spec| {
                    if p.cancelled() {
                        return None;
                    }
                    let mut w = Watch::open(next_id.fetch_add(1, Relaxed), spec, tx).ok()?;
                    let t = Instant::now();
                    let state = read_state(&spec.path, spec.scope, p).ok()?;
                    w.read_ms = t.elapsed().as_millis() as u64;
                    w.set_baseline(&state);
                    if let Some(c) = progress {
                        c.fetch_add(w.keys, Relaxed);
                    }
                    Some(w)
                })
                .collect()
        })
    }

    fn insert(&mut self, watches: Vec<Watch>) {
        for w in watches {
            self.watches.insert(w.id, w);
        }
    }

    fn handle(&mut self, m: Msg) -> bool {
        match m {
            Msg::Stop => true,
            Msg::Signal { id, time, at } => {
                if let Some(w) = self.hive_watches.iter_mut().find(|w| w.id == id) {
                    // A hive was loaded or unloaded below HKLM or HKU
                    let _ = w.arm();
                    let t = at + HIVE_SETTLE;
                    self.hive_check = Some(self.hive_check.map_or(t, |c| c.min(t)));
                    if !self.missing.is_empty() {
                        self.root_check = Some(self.root_check.map_or(t, |c| c.min(t)));
                    }
                } else if let Some(w) = self.watches.get_mut(&id) {
                    // Renew the notification before reading: a change made from now on signals
                    // again. This fails when the key was deleted; the read finds out.
                    let _ = w.arm();
                    let pd = self.pending.entry(id).or_insert(Pending { first: at, last: at, time });
                    pd.last = pd.last.max(at);
                }
                false
            }
        }
    }

    fn next_wake(&self, now: Instant) -> Option<Duration> {
        let mut next = [self.root_check, self.hive_check].into_iter().flatten().min();
        for (id, pd) in &self.pending {
            let (settle, hold) = self.watches.get(id).map_or((SETTLE, MAX_HOLD), |w| w.delays());
            let t = (pd.last + settle).min(pd.first + hold);
            next = Some(next.map_or(t, |n| n.min(t)));
        }
        next.map(|t| t.saturating_duration_since(now))
    }

    /// Reads the signaled watches again and reports the differences.
    fn rescan(&mut self, ids: Vec<u64>) {
        let mut times: HashMap<u64, u64> = HashMap::with_capacity(ids.len());
        for id in ids {
            if let Some(pd) = self.pending.remove(&id) {
                times.insert(id, pd.time);
            }
        }
        let p = self.p.clone();
        let mut targets: Vec<&mut Watch> = self.watches.values_mut().filter(|w| times.contains_key(&w.id)).collect();
        targets.sort_by(|a, b| path_cmp(&a.path, &b.path));
        let states: Vec<(u64, Result<State, u32>)> =
            run_in(self.pool.as_deref(), || targets.par_iter_mut().with_max_len(1).map(|w| (w.id, w.refresh(&p))).collect());
        if p.cancelled() {
            return;
        }
        let mut out: Out = Vec::new();
        let mut gone: Vec<(String, u64)> = Vec::new();
        let mut born: Vec<(String, u64)> = Vec::new();
        let mut grown: Vec<u64> = Vec::new();
        let mut lost: Vec<(u64, u32)> = Vec::new();
        let mut missing: Vec<(u64, u64)> = Vec::new();
        for (id, state) in states {
            let time = times.get(&id).copied().unwrap_or_else(win::filetime_now);
            let Some(w) = self.watches.get_mut(&id) else { continue };
            match state {
                Err(e) if is_missing(e) => missing.push((id, time)),
                Err(e) => lost.push((id, e)),
                Ok(state) => {
                    let old = w.records();
                    let before = std::mem::take(&mut w.children);
                    w.set_baseline(&state);
                    let mut changes = Vec::new();
                    match state {
                        State::Tree(new) => {
                            let mut n = 0u64;
                            let _ = compare::diff_registry(&mut old.into_iter(), &mut new.into_iter(), &mut changes, &p, &mut n);
                            if !w.wide && w.keys > RESPLIT_KEYS {
                                grown.push(id);
                            }
                        }
                        State::Node(rec, _) => {
                            if let Some(old) = old.first() {
                                compare::diff_values(old, &rec, &mut changes);
                            }
                            for (k, n) in &before {
                                if !w.children.contains_key(k) {
                                    gone.push((format!("{}\\{}", w.path, n), time));
                                }
                            }
                            for (k, n) in &w.children {
                                if !before.contains_key(k) {
                                    born.push((format!("{}\\{}", w.path, n), time));
                                }
                            }
                        }
                    }
                    out.extend(changes.into_iter().map(|c| (c, time)));
                }
            }
        }
        for (id, e) in lost {
            if let Some(w) = self.watches.remove(&id) {
                self.sink.info(&w.path, format!("Stopped watching {}: {}", w.path, win::error_message(e)));
            }
        }
        for (id, time) in missing {
            let Some(path) = self.watches.get(&id).map(|w| w.path.clone()) else { continue };
            if self.parent_busy(&path) {
                // A larger deletion is under way (RegDeleteTree removes the subkeys first): wait for
                // the parent's own read, so that the whole deletion is reported as one group.
                let now = Instant::now();
                self.pending.insert(id, Pending { first: now, last: now, time });
            } else {
                gone.push((path, time));
            }
        }
        self.remove_gone(gone, &mut out);
        self.add_born(born, &mut out);
        self.resplit(grown, &mut out);
        self.emit(out);
        self.update_totals();
    }

    /// The non-recursive watch above `path` signaled and was not read again yet.
    fn parent_busy(&self, path: &str) -> bool {
        let parent = path_parent(path);
        self.watches
            .values()
            .any(|p| p.scope == Scope::Node && self.pending.contains_key(&p.id) && name_eq(&p.path, parent))
    }

    /// Deleted keys: one group per topmost deleted key, from the copies of the watches below it.
    fn remove_gone(&mut self, mut gone: Vec<(String, u64)>, out: &mut Out) {
        if gone.is_empty() {
            return;
        }
        gone.sort_by(|a, b| path_cmp(&a.0, &b.0));
        let mut top: Vec<(String, u64)> = Vec::new();
        for (path, time) in gone {
            match top.last_mut() {
                Some((t, tt)) if is_under(&path, t) => *tt = (*tt).min(time),
                _ => top.push((path, time)),
            }
        }
        for (path, time) in top {
            let ids: Vec<u64> = self.watches.values().filter(|w| is_under(&w.path, &path)).map(|w| w.id).collect();
            let mut removed: Vec<Watch> = ids.iter().filter_map(|id| self.watches.remove(id)).collect();
            for id in &ids {
                self.pending.remove(id);
            }
            let root = self.roots.iter().find(|r| is_under(r, &path)).cloned();
            match root.as_deref().filter(|r| hive_unloaded(r)) {
                // Nothing was deleted: Windows unloaded the hive. What it holds is compared with
                // these copies once it is loaded again.
                Some(r) => {
                    let copies = removed.iter_mut().map(|w| (w.path.clone(), std::mem::take(&mut w.baseline)));
                    self.parked.entry(r.to_ascii_uppercase()).or_default().extend(copies);
                    drop(removed);
                }
                None => {
                    let old = records_of(removed.iter());
                    drop(removed);
                    report(old, Vec::new(), time, &self.p, out);
                }
            }
            if let Some(root) = root {
                if !self.missing.iter().any(|m| name_eq(m, &root)) {
                    self.missing.push(root);
                }
                self.schedule_root_check();
            }
        }
    }

    /// New subkeys of non-recursive watches get their own watches and are reported with what
    /// they hold.
    fn add_born(&mut self, born: Vec<(String, u64)>, out: &mut Out) {
        for (path, time) in born {
            if self.p.cancelled() {
                return;
            }
            if self.watches.values().any(|w| name_eq(&w.path, &path)) || self.left_out(&path) {
                continue;
            }
            let Ok(specs) = self.plan_path(&path, &AtomicU64::new(0)) else { continue };
            let watches = self.build(specs, None);
            report(Vec::new(), records_of(watches.iter()), time, &self.p, out);
            self.insert(watches);
        }
    }

    /// A subtree that grew too large is cut again.
    fn resplit(&mut self, grown: Vec<u64>, out: &mut Out) {
        for id in grown {
            let Some(path) = self.watches.get(&id).map(|w| w.path.clone()) else { continue };
            let Ok(specs) = self.plan_path(&path, &AtomicU64::new(0)) else { continue };
            if specs.len() == 1 {
                // Too many small subkeys: it stays as it is.
                if let Some(w) = self.watches.get_mut(&id) {
                    w.wide = true;
                }
                continue;
            }
            let watches = self.build(specs, None);
            if self.p.cancelled() {
                return;
            }
            let Some(old) = self.watches.remove(&id) else { continue };
            self.pending.remove(&id);
            // What changed between the last read and the new watches
            report(old.records(), records_of(watches.iter()), win::filetime_now(), &self.p, out);
            drop(old);
            self.insert(watches);
        }
    }

    fn schedule_root_check(&mut self) {
        self.root_check = (!self.missing.is_empty()).then(|| Instant::now() + ROOT_RETRY);
    }

    /// Roots that did not exist: watched (and reported) once they appear. A hive that Windows
    /// loads again is compared with its copies from before it was unloaded.
    fn check_missing_roots(&mut self) {
        let mut out = Vec::new();
        for root in std::mem::take(&mut self.missing) {
            match self.plan_path(&root, &AtomicU64::new(0)) {
                Ok(specs) => {
                    let watches = self.build(specs, None);
                    let before = self.parked.remove(&root.to_ascii_uppercase()).map(unpark).unwrap_or_default();
                    report(before, records_of(watches.iter()), win::filetime_now(), &self.p, &mut out);
                    self.insert(watches);
                }
                Err(e) if is_missing(e) => self.missing.push(root),
                Err(_) => {}
            }
        }
        self.schedule_root_check();
        self.emit(out);
        self.update_totals();
    }

    /// Roots that appeared since the start (see `Follow::roots_now`): watched from now on. They
    /// are hives that Windows loaded (HKLM\DRIVERS once it needs it, the profile of a user who
    /// signs in): what they hold was there before, and is not reported.
    fn check_new_roots(&mut self) {
        self.hive_check = Some(Instant::now() + HIVE_CHECK);
        let Some(roots_now) = &self.roots_now else { return };
        let now: Vec<String> = roots_now().iter().map(|r| short_hive(r)).collect();
        let new: Vec<String> =
            normalize_roots(&now).into_iter().filter(|r| !self.roots.iter().any(|k| is_under(r, k) || is_under(k, r))).collect();
        if new.is_empty() {
            return;
        }
        // Known before any is planned: a link from one to another (HKU\<user>\Software\Classes)
        // is then left out
        self.roots.extend(new.iter().cloned());
        for root in new {
            let watches = match self.plan_path(&root, &AtomicU64::new(0)) {
                Ok(specs) => self.build(specs, None),
                Err(_) => Vec::new(),
            };
            if watches.is_empty() {
                // Unloaded again already: looked for again later
                self.roots.retain(|r| !name_eq(r, &root));
                continue;
            }
            let keys: u64 = watches.iter().map(|w| w.keys).sum();
            self.insert(watches);
            self.sink.info(&root, format!("{} was loaded after the start: watched from now on ({})", root, text::plural(keys, "key")));
        }
        self.update_totals();
    }

    fn emit(&self, out: Out) {
        if out.is_empty() || self.sink.stopping() {
            return;
        }
        let (mut changes, times): (Vec<Change>, Vec<u64>) = out.into_iter().unzip();
        run_in(self.pool.as_deref(), || compare::classify(&mut changes));
        for (c, t) in changes.into_iter().zip(times) {
            self.sink.send(LiveEvent::from_change(c, t));
        }
    }

    fn update_totals(&self) {
        let r = &self.sink.shared().reg;
        r.watches.store(self.watches.len() as u64, Relaxed);
        r.keys.store(self.watches.values().map(|w| w.keys).sum(), Relaxed);
        r.bytes.store(self.watches.values().map(|w| w.baseline.len() as u64).sum(), Relaxed);
    }
}

/// Differences between two sorted lists of keys, as changes.
fn report(before: Vec<RegKeyRecord>, after: Vec<RegKeyRecord>, time: u64, p: &ScanProgress, out: &mut Out) {
    if before.is_empty() && after.is_empty() {
        return;
    }
    let mut changes = Vec::new();
    let mut n = 0u64;
    let _ = compare::diff_registry(&mut before.into_iter(), &mut after.into_iter(), &mut changes, p, &mut n);
    out.extend(changes.into_iter().map(|c| (c, time)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hives() {
        assert_eq!(short_hive(r"HKEY_LOCAL_MACHINE\SOFTWARE\"), r"HKLM\SOFTWARE");
        assert_eq!(short_hive("hkcu"), "HKCU");
        assert_eq!(short_hive(r"Other\X"), r"Other\X");
        assert!(scanner_skips(r"HKLM\SYSTEM\CurrentControlSet"));
        assert!(!scanner_skips(r"HKLM\SYSTEM\ControlSet001"));
    }

    #[test]
    fn plan_text_round_trip() {
        let specs = vec![
            Spec { path: "HKCU".into(), scope: Scope::Node, keys: 1, wide: false },
            Spec { path: "HKCU\\100% odd\tname\r\n".into(), scope: Scope::Tree, keys: 4321, wide: true },
        ];
        let back = parse_plan(&plan_text(&specs)).expect("parsed");
        assert_eq!(back.len(), 2);
        assert_eq!(back[1].path, specs[1].path);
        assert!(back[0].scope == Scope::Node && back[1].scope == Scope::Tree && back[1].keys == 4321 && back[1].wide);
        assert!(parse_plan("Another file\nT\t1\t0\tHKCU\n").is_none());
        assert!(parse_plan(&format!("{}\nX\t1\t0\tHKCU\n", PLAN_HEADER)).is_none());
        assert!(parse_plan(&format!("{}\nT\t1\t0\tHKCU%2\n", PLAN_HEADER)).is_none());
        assert!(parse_plan(&format!("{}\nT\tmany\t0\tHKCU\n", PLAN_HEADER)).is_none());
    }

    #[test]
    fn kept_plan_must_be_whole() {
        let spec = |p: &str, scope| Spec { path: p.to_string(), scope, keys: 1, wide: false };
        let kept = vec![
            spec("HKCU", Scope::Node),
            spec(r"HKCU\A", Scope::Tree),
            spec(r"HKCU\B", Scope::Node),
            spec(r"HKCU\B\C", Scope::Tree),
            spec(r"HKLM\X\Y", Scope::Tree),
        ];
        assert_eq!(kept_for("HKCU", &kept).map(|s| s.len()), Some(4));
        assert_eq!(kept_for(r"HKCU\B\C", &kept).map(|s| s.len()), Some(1), "a root watched whole");
        assert!(kept_for(r"HKLM\X", &kept).is_none(), "the root itself is not watched");
        assert!(kept_for(r"HKLM\SOFTWARE", &kept).is_none(), "nothing kept");
        let mut below_tree = kept.clone();
        below_tree.push(spec(r"HKCU\A\D", Scope::Tree));
        assert!(kept_for("HKCU", &below_tree).is_none(), "a watch below a recursive one");
        let mut twice = kept.clone();
        twice.push(spec(r"HKCU\a", Scope::Tree));
        assert!(kept_for("HKCU", &twice).is_none(), "the same key twice");
    }

    /// Runs reg.exe (the test keys are in HKCU: no administrator rights needed).
    fn reg(args: &[&str]) {
        let status = std::process::Command::new("reg").args(args).output().map(|o| o.status);
        assert!(status.is_ok_and(|s| s.success()), "reg {:?}", args);
    }

    /// Takes events until `until` accepts one (true) or the time is up (false).
    fn wait_for(rx: &Receiver<LiveEvent>, seen: &mut Vec<LiveEvent>, secs: u64, until: impl Fn(&LiveEvent) -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let Ok(ev) = rx.recv_timeout(left) else { return false };
            let done = until(&ev);
            seen.push(ev);
            if done {
                return true;
            }
        }
        false
    }

    /// Live, in HKCU: a kept plan that is out of date is completed, and a root that appears later
    /// is watched from then on, without reporting what the keys held before.
    #[test]
    #[ignore]
    fn kept_plan_and_later_roots() {
        use crate::monitor::{LiveKind, Shared};
        use std::sync::atomic::AtomicBool;
        let base = r"HKCU\Software\DeltaScopeMonitorTest";
        let later = r"HKCU\Software\DeltaScopeMonitorTest2";
        for k in [base, later] {
            let _ = std::process::Command::new("reg").args(["delete", k, "/f"]).output();
        }
        reg(&["add", &format!(r"{}\A", base), "/v", "a", "/d", "1", "/f"]);
        reg(&["add", &format!(r"{}\B\C", base), "/v", "c", "/d", "1", "/f"]);
        reg(&["add", later, "/v", "x", "/d", "1", "/f"]);
        // Kept before B was created, with a key deleted since
        let file = std::env::temp_dir().join(format!("deltascope-plan-test-{}.tsv", std::process::id()));
        let spec = |p: String, scope| Spec { path: p, scope, keys: 1, wide: false };
        let kept = [spec(base.into(), Scope::Node), spec(format!(r"{}\A", base), Scope::Tree), spec(format!(r"{}\Gone", base), Scope::Tree)];
        std::fs::write(&file, plan_text(&kept)).unwrap();

        let appear = Arc::new(AtomicBool::new(false));
        let roots_now = {
            let appear = appear.clone();
            move || if appear.load(Relaxed) { vec![base.to_string(), later.to_string()] } else { vec![base.to_string()] }
        };
        let shared = Arc::new(Shared::default());
        let (tx, rx) = unbounded();
        let sink = Sink { tx, shared };
        let mut threads = Vec::new();
        let follow = Follow { roots_now: Some(Box::new(roots_now)), plan_file: Some(file.clone()) };
        let ctl = start(vec![base.to_string()], follow, sink, Arc::new(ScanProgress::new()), None, &mut threads);
        let mut seen = Vec::new();
        let ready = |e: &LiveEvent| e.kind == LiveKind::Info && e.change.summary.starts_with("Registry baseline ready");
        assert!(wait_for(&rx, &mut seen, 20, ready), "baseline");

        // The plan was completed and kept again: B is watched, Gone is not
        let plan = parse_plan(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let paths: Vec<String> = plan.iter().map(|s| s.path.clone()).collect();
        assert!(paths.contains(&format!(r"{}\B", base)) && !paths.iter().any(|p| p.ends_with("Gone")), "{:?}", paths);

        // A change in B, which the kept plan did not know
        reg(&["add", &format!(r"{}\B\C", base), "/v", "c", "/d", "2", "/f"]);
        let in_b = |e: &LiveEvent| e.kind == LiveKind::Modified && e.change.path.contains(r"DeltaScopeMonitorTest\B\C");
        assert!(wait_for(&rx, &mut seen, 10, in_b), "change in B");

        // A root that appears later
        appear.store(true, Relaxed);
        assert!(wait_for(&rx, &mut seen, 10, |e| e.kind == LiveKind::Info && name_eq(&e.change.path, later)), "later root");
        reg(&["add", later, "/v", "x", "/d", "2", "/f"]);
        let in_later = |e: &LiveEvent| e.kind == LiveKind::Modified && e.change.path.contains("DeltaScopeMonitorTest2");
        assert!(wait_for(&rx, &mut seen, 10, in_later), "change in the later root");

        // What the keys held before was not reported
        let added: Vec<&str> = seen.iter().filter(|e| e.kind == LiveKind::Added).map(|e| e.change.path.as_str()).collect();
        assert!(added.is_empty(), "{:?}", added);
        let infos: Vec<String> = seen.iter().filter(|e| e.kind == LiveKind::Info).map(|e| e.change.summary.clone()).collect();
        println!("{}", infos.join("\n"));

        let _ = ctl.send(Msg::Stop);
        for t in threads {
            let _ = t.join();
        }
        for k in [base, later] {
            reg(&["delete", k, "/f"]);
        }
        let _ = std::fs::remove_file(&file);
    }
}
