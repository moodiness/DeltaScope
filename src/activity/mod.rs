//! Live process activity. All instants are milliseconds relative to one monotonic origin.
//! UTC timestamps are Windows FILETIME (100 ns since 1601). Nothing here reads process memory.
mod analysis;
mod collect;
pub mod export;
#[cfg(test)]
mod tests;

use crate::win;
pub use analysis::Period;
pub use collect::Worker;
use crossbeam_channel::{bounded, Receiver, Sender};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::Instant;

pub const INTERVALS: [u64; 5] = [100, 250, 500, 1000, 2000];
pub const MIB: u64 = 1 << 20;
pub const LIMIT: &str = concat!(
    "Time proximity only. Destination and use of data are unknown. ETW byte counts include protocol activity. ",
    "File I/O requests can be cached or fail. Physical disk writes are not measured. ",
    "Private executable pages can be legitimate JIT code."
);
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub interval: u64,
    pub regions: bool,
    pub focus: Vec<Id>,
    pub transfer: u64,
    pub growth: u64,
    pub max_write_percent: u64,
    pub identifiers: bool,
    pub id_window_ms: u64,
    pub files: bool,
    pub network: bool,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            interval: 500,
            regions: false,
            focus: vec![],
            transfer: 5 * MIB,
            growth: 4 * MIB,
            max_write_percent: 10,
            identifiers: false,
            id_window_ms: 5000,
            files: true,
            network: true,
        }
    }
}
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Id {
    pub pid: u32,
    pub created: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Memory {
    pub working: u64,
    pub peak_working: u64,
    pub private: u64,
    pub peak_private: u64,
    pub commit: u64,
    pub faults: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Io {
    pub read_ops: u64,
    pub write_ops: u64,
    pub read: u64,
    pub write: u64,
    pub other: u64,
}
impl Io {
    pub fn delta(&self, old: &Self) -> Option<Self> {
        Some(Self {
            read_ops: self.read_ops.checked_sub(old.read_ops)?,
            write_ops: self.write_ops.checked_sub(old.write_ops)?,
            read: self.read.checked_sub(old.read)?,
            write: self.write.checked_sub(old.write)?,
            other: self.other.checked_sub(old.other)?,
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Rates {
    pub download: u64,
    pub upload: u64,
    pub read: Option<u64>,
    pub write: Option<u64>,
}
impl Rates {
    fn absorb(&mut self, other: &Self) {
        self.read = self.read.max(other.read);
        self.write = self.write.max(other.write);
        self.download = self.download.max(other.download);
        self.upload = self.upload.max(other.upload);
    }
}
pub fn rate(bytes: u64, dt: u64) -> u64 {
    bytes.saturating_mul(1000).checked_div(dt).unwrap_or_default()
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Sample {
    pub ms: u64,
    pub utc: u64,
    pub mem: Option<Memory>,
    pub virtual_size: Option<u64>,
    pub handles: Option<u32>,
    pub threads: Option<u32>,
    pub io: Option<Io>,
    pub io_delta: Option<Io>,
    pub rates: Rates,
    pub peak: Rates,
    pub down: u64,
    pub up: u64,
    pub exec_private: Option<u64>,
    pub high_private: Option<u64>,
    pub high_working: Option<u64>,
    pub high_exec: Option<u64>,
    pub private_delta: Option<i64>,
    pub working_delta: Option<i64>,
    pub span: u32,
}
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct Tuple {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub udp: bool,
}
impl Tuple {
    pub fn protocol(&self) -> &'static str {
        if self.udp {
            "UDP"
        } else {
            "TCP"
        }
    }
    pub fn reversed(self) -> Self {
        Self { local: self.remote, remote: self.local, ..self }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Kind {
    Start {
        created: u64,
        parent: u32,
        path: String,
    },
    Exit,
    Child(Id),
    Module(String),
    Identifier(crate::id_access::Access),
    Thread {
        peer: u32,
        incoming: bool,
    },
    Read(String),
    Write(String),
    Create(String),
    Delete(String),
    Rename(String),
    WatchedFile {
        path: String,
        action: String,
    },
    Disconnect(Tuple),
    Net {
        tuple: Tuple,
        connect: bool,
        incoming: bool,
    },
    /// A frame bucket supplements ETW. Only primary buckets contribute to rate counters.
    Packets {
        flow: u64,
        primary: bool,
        unique: u64,
    },
    Dns {
        name: String,
        addresses: String,
    },
    Region {
        before: Option<Region>,
        after: Option<Region>,
    },
    Gap(String),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub ms: u64,
    pub utc: u64,
    pub kind: Kind,
    pub bytes: u64,
    pub sent: u64,
    pub count: u32,
}
impl Event {
    pub fn label(&self) -> String {
        use Kind::*;
        match &self.kind {
            Read(p) | Write(p) => format!("{} {} B • {}", if matches!(self.kind, Read(_)) { "Read" } else { "Write" }, self.bytes, p),
            Create(p) => format!("Created {p}"),
            Delete(p) => format!("Deleted {p}"),
            Rename(p) => format!("Renamed {p}"),
            WatchedFile { path, action } => format!("Live file change • {action} {path}"),
            Module(p) => format!("Loaded {p}"),
            Identifier(a) => format!("{} • {} • {} confidence", a.label, a.description(), a.confidence()),
            Child(id) => format!("Started child PID {}", id.pid),
            Thread { peer, incoming } => format!("Thread {} PID {peer}", if *incoming { "from" } else { "in" }),
            Packets { flow, unique, .. } => {
                format!("Frame group • flow {flow} • ↓ {} B ↑ {} B • {unique} B observed unique TCP", self.bytes, self.sent)
            }
            Disconnect(t) => format!("TCP close {} ↔ {}", t.local, t.remote),
            Net { tuple, connect, .. } => format!(
                "{} {} {} ↔ {} • ↓ {} B ↑ {} B",
                tuple.protocol(),
                if *connect { "connection" } else { "transfer" },
                tuple.local,
                tuple.remote,
                self.bytes,
                self.sent
            ),
            Dns { name, addresses } => format!("DNS {name} {addresses}"),
            Region { before, after } => format!(
                "Region {} → {}",
                before.map_or("new".into(), self::Region::label),
                after.map_or("released".into(), self::Region::label)
            ),
            Gap(m) => format!("Incomplete • {m}"),
            Start { .. } => "Started".into(),
            Exit => "Exited".into(),
        }
    }
}
#[derive(Copy, Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Region {
    pub base: u64,
    pub size: u64,
    pub kind: u32,
    pub protection: u32,
    pub committed: bool,
}
impl Region {
    pub fn executable(self) -> bool {
        self.committed && crate::scan::memory::is_executable(self.protection)
    }
    pub fn rwx(self) -> bool {
        self.committed && crate::scan::memory::is_writable_executable(self.protection)
    }
    pub fn label(self) -> String {
        use windows_sys::Win32::System::Memory::*;
        let kind = match self.kind {
            MEM_PRIVATE => "MEM_PRIVATE",
            MEM_IMAGE => "MEM_IMAGE",
            MEM_MAPPED => "MEM_MAPPED",
            _ => "Unknown",
        };
        format!(
            "0x{:X} {} B {kind} {} 0x{:X} {}",
            self.base,
            self.size,
            if self.committed { "committed" } else { "reserved" },
            self.protection,
            if self.rwx() {
                "RWX • review"
            } else if self.executable() && self.kind != MEM_IMAGE {
                "executable without image • review"
            } else if self.executable() {
                "executable"
            } else {
                ""
            }
        )
    }
}
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct Inventory {
    pub ms: u64,
    pub committed: u64,
    pub reserved: u64,
    pub executable: u64,
    pub exec_private: u64,
    pub rwx: u64,
    pub regions: Vec<Region>,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Totals {
    #[serde(default)]
    pub identifier_events: u64,
    #[serde(default)]
    pub identifier_denied: u64,
    #[serde(default)]
    pub frames: u64,
    pub received: u64,
    pub sent: u64,
    pub connections: u64,
    pub first_connection: Option<u64>,
    pub last_connection: Option<u64>,
    pub read: u64,
    pub written: u64,
    pub created: u64,
    pub deleted: u64,
    pub temporary: u64,
    pub peaks: Rates,
    pub peak_working: Option<u64>,
    pub peak_private: Option<u64>,
    pub max_increase: Option<i64>,
    pub removed_events: u64,
    pub compacted: u64,
    pub missed: u64,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Finding {
    pub id: String,
    pub ms: u64,
    pub utc: u64,
    pub process: Id,
    pub name: String,
    pub related: Option<Id>,
    pub window_ms: Option<u64>,
    pub related_period: Option<Period>,
    pub title: String,
    pub confidence: String,
    pub explanation: String,
    pub limitations: String,
    pub period: Period,
    pub sources: Vec<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Destination {
    pub remote: SocketAddr,
    pub udp: bool,
    pub first: u64,
    pub last: u64,
    pub connections: u64,
    pub received: u64,
    pub sent: u64,
    pub host: Option<String>,
}
impl Destination {
    pub fn label(&self, measured: bool) -> String {
        let mut line = format!(
            "{} {} • {} • {} connections",
            self.host.as_deref().unwrap_or(""),
            self.remote,
            if self.udp { "UDP" } else { "TCP" },
            self.connections
        );
        if measured {
            line.push_str(&format!(" • ↓ {} B ↑ {} B", self.received, self.sent));
        }
        line
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Process {
    pub destinations: Vec<Destination>,
    pub id: Id,
    pub parent: u32,
    pub provisional: bool,
    pub name: String,
    pub path: String,
    pub first: u64,
    pub exit: Option<u64>,
    pub signature: Option<String>,
    pub sha256: Option<String>,
    pub issue: Option<String>,
    pub totals: Totals,
    pub initial: Option<Memory>,
    pub samples: VecDeque<Sample>,
    pub events: VecDeque<Event>,
    pub regions: Option<Inventory>,
    pub findings: Vec<Finding>,
    pub summary: String,
    #[serde(skip)]
    pub dirty: bool,
}
impl Process {
    pub fn network_available(&self, session: &Session) -> bool {
        session.config.network && (session.traced || self.totals.frames > 0)
    }
    pub fn current(&self) -> Option<&Memory> {
        self.samples.back()?.mem.as_ref()
    }
    pub fn duration(&self, origin: u64, ms: u64) -> u64 {
        self.exit.unwrap_or_else(|| origin.saturating_add(ms.saturating_mul(10000))).saturating_sub(self.id.created) / 10000
    }
    pub fn contains(&self, utc: u64) -> bool {
        self.id.created <= utc && self.exit.is_none_or(|t| utc <= t)
    }
    pub fn delta(&self) -> Option<i64> {
        Some(self.current()?.private as i64 - self.initial.as_ref()?.private as i64)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Gap {
    pub from: u64,
    pub through: u64,
    pub reason: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Session {
    pub traffic: Option<crate::capture::Report>,
    pub version: u32,
    pub origin_utc: u64,
    pub elapsed_ms: u64,
    pub config: Config,
    pub traced: bool,
    /// Progress of the live ETW consumer. Saved sessions never await more events.
    #[serde(skip)]
    pub(crate) trace_latest: Option<u64>,
    pub stopped: bool,
    pub limitations: String,
    pub gaps: Vec<Gap>,
    pub processes: Vec<Process>,
    pub dropped: u64,
    pub lost: (u64, u64),
    #[serde(skip)]
    pub(crate) index: HashMap<u32, Vec<usize>>,
}
impl Session {
    pub fn new(config: Config) -> Self {
        Self { version: 1, origin_utc: win::filetime_now(), config, limitations: LIMIT.into(), ..Default::default() }
    }
    pub fn gap(&mut self, from: u64, reason: String) {
        if self.gaps.len() >= 1024 {
            self.gaps.remove(0);
        }
        self.gaps.push(Gap { from, through: self.elapsed_ms, reason });
    }
    pub fn rebuild(&mut self) {
        self.index.clear();
        for (i, p) in self.processes.iter().enumerate() {
            self.index.entry(p.id.pid).or_default().push(i);
        }
    }
    pub fn at(&self, pid: u32, utc: u64) -> Option<usize> {
        self.index.get(&pid)?.iter().copied().filter(|&i| self.processes[i].contains(utc)).max_by_key(|&i| self.processes[i].id.created)
    }
    pub fn get(&self, id: Id) -> Option<&Process> {
        self.index.get(&id.pid)?.iter().map(|&i| &self.processes[i]).find(|p| p.id == id)
    }
    pub fn selected(&self, mut id: Id, ids: &[Id], paths: &[String], tree: bool) -> bool {
        for _ in 0..64 {
            let Some(p) = self.get(id) else { break };
            if !p.provisional && (ids.contains(&id) || paths.iter().any(|s| !s.is_empty() && s.eq_ignore_ascii_case(&p.path))) {
                return true;
            }
            if !tree || p.parent == id.pid {
                break;
            }
            let Some(i) = self.at(p.parent, id.created) else { break };
            id = self.processes[i].id;
        }
        false
    }
    fn ensure(&mut self, id: Id, parent: u32, path: String, provisional: bool) -> Option<usize> {
        // A start or the first counter poll can arrive after a packet for an as yet
        // unidentified process. Bind the provisional row only within the same lifetime.
        if !provisional {
            if let Some(i) = self
                .index
                .get(&id.pid)
                .and_then(|v| {
                    v.iter().copied().filter(|&i| self.processes[i].id.created >= id.created).min_by_key(|&i| self.processes[i].id.created)
                })
                .filter(|&i| self.processes[i].provisional && self.processes[i].exit.is_none())
            {
                let p = &mut self.processes[i];
                p.id = id;
                p.first = id.created.saturating_sub(self.origin_utc) / 10000;
                p.provisional = false;
                p.parent = parent;
                if !path.is_empty() {
                    p.name = basename(&path);
                    p.path = path;
                }
                return Some(i);
            }
        }
        if let Some(i) = self.at(id.pid, id.created) {
            let old = &mut self.processes[i];
            // A provisional observation before a verified birth cannot belong to
            // that new instance, even when we missed the old owner's exit.
            if old.id == id || provisional {
                if !provisional {
                    old.id = id;
                    old.provisional = false;
                }
                if parent != 0 {
                    old.parent = parent;
                }
                if !path.is_empty() && path.len() > old.path.len() {
                    old.name = basename(&path);
                    old.path = path;
                }
                return Some(i);
            }
            old.exit = Some(id.created.saturating_sub(1));
            old.dirty = true;
        }
        if self.processes.len() >= 8192 {
            self.dropped += 1;
            return None;
        }
        let first = id.created.saturating_sub(self.origin_utc) / 10000;
        let exit = self
            .index
            .get(&id.pid)
            .and_then(|v| v.iter().map(|&i| self.processes[i].id.created).filter(|&t| t > id.created).min())
            .map(|t| t - 1);
        let i = self.processes.len();
        self.index.entry(id.pid).or_default().push(i);
        self.processes.push(Process {
            id,
            parent,
            first,
            exit,
            provisional,
            name: if path.is_empty() { format!("PID {}", id.pid) } else { basename(&path) },
            path,
            dirty: true,
            ..Default::default()
        });
        Some(i)
    }
    pub fn filter_programs(&mut self, filter: &crate::program_filter::ProgramFilter) {
        if filter.is_empty() {
            return;
        }
        self.processes.retain(|p| filter.keeps_program(&p.path, Some(p.id.pid)));
        if let Some(report) = &mut self.traffic {
            report.flows.retain(|f| self.processes.iter().any(|p| p.id == f.owner));
            report.options.paths.clear();
            report.options.targets.clear();
        }
        self.rebuild();
    }
    pub fn limits(&self) -> (usize, usize) {
        let n = self.processes.len().max(1);
        ((250000 / n).clamp(24, 4096), (200000 / n).clamp(32, 8192))
    }
}
fn basename(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or("").into()
}
pub type Shared = Arc<Mutex<Session>>;
#[derive(Clone)]
pub struct Tap {
    tx: Sender<(u32, Event)>,
    dropped: Arc<AtomicU64>,
    pub files: bool,
}
impl Tap {
    pub fn send(&self, pid: u32, utc: u64, kind: Kind, bytes: u64, sent: u64) {
        if pid == 0 || pid == u32::MAX || pid == std::process::id() {
            return;
        }
        if self.tx.try_send((pid, Event { ms: 0, utc, kind, bytes, sent, count: 1 })).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}
pub struct Feed {
    session: Shared,
    rx: Receiver<(u32, Event)>,
    tap: Tap,
    start: Instant,
}
impl Feed {
    pub fn new(config: Config) -> Self {
        let (tx, rx) = bounded(32768);
        let tap = Tap { tx, files: config.files, dropped: Default::default() };
        Self { session: Arc::new(Mutex::new(Session::new(config))), rx, tap, start: Instant::now() }
    }
    pub fn tap(&self) -> Tap {
        self.tap.clone()
    }
}
