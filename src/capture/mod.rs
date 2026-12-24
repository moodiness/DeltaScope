//! Explicit, foreground-only packet capture. Raw bytes live in a private local folder,
//! never in .dsact archives. The packet worker has no network output.
mod backend;
mod decode;
mod pcapng;
#[cfg(test)]
mod tests;
use crate::{
    activity::{Id, Kind, Session, Shared, Tuple},
    win,
};
pub use backend::{interfaces, Interface};
use crossbeam_channel::{bounded, Receiver, Sender};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};
const UNIX_EPOCH_FT: u64 = 116444736000000000;

struct Packet {
    utc: u64,
    link: u16,
    len: u32,
    data: Vec<u8>,
}
struct Sink {
    headers: Option<usize>,
    filter: Filter,
    tx: Sender<Packet>,
    stop: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    loss: AtomicU64,
    backend_drops: AtomicU64,
    unknown: AtomicU64,
    failed: AtomicBool,
    bytes: AtomicU64,
    pool: Receiver<Vec<u8>>,
}
impl Sink {
    fn offer(&self, utc: u64, link: u16, len: u32, packet: &[u8]) {
        if self.stop.load(Relaxed) || self.pause.load(Relaxed) {
            return;
        }
        let Some(frame) = decode::Frame::parse(packet, link) else {
            self.unknown.fetch_add(1, Relaxed);
            return;
        };
        if !self.filter.matches(frame.pair, len) && !self.filter.matches(frame.pair.reversed(), len) {
            return;
        }
        let packet = &packet[..self.headers.map_or(packet.len(), |limit| limit.min(frame.header))];
        let n = packet.len() as u64;
        if self.bytes.fetch_add(n, Relaxed) + n > 48 * 1024 * 1024 {
            self.bytes.fetch_sub(n, Relaxed);
            self.loss.fetch_add(1, Relaxed);
            return;
        }
        let mut data = self.pool.try_recv().unwrap_or_default();
        data.clear();
        data.extend_from_slice(packet);
        if self.tx.try_send(Packet { utc, link, len, data }).is_err() {
            self.bytes.fetch_sub(n, Relaxed);
            self.loss.fetch_add(1, Relaxed);
        }
    }
}
#[cfg(test)]
#[test]
#[ignore = "Lists installed Windows packet providers. Does not start capture."]
fn windows_sources() {
    let (list, errors) = interfaces();
    println!("{} sources, {errors:?}", list.len());
    for x in &list {
        println!("{} {}", x.engine, x.name);
    }
    assert!(!list.is_empty());
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct Filter {
    pub local: Option<std::net::IpAddr>,
    pub remote: Option<std::net::IpAddr>,
    pub local_port: Option<u16>,
    pub remote_port: Option<u16>,
    pub udp: Option<bool>,
    pub incoming: Option<bool>,
    pub minimum: u32,
}
impl Filter {
    fn matches(&self, t: Tuple, len: u32) -> bool {
        self.local.is_none_or(|a| t.local.ip() == a)
            && self.remote.is_none_or(|a| t.remote.ip() == a)
            && self.local_port.is_none_or(|p| p == t.local.port())
            && self.remote_port.is_none_or(|p| p == t.remote.port())
            && self.udp.is_none_or(|u| t.udp == u)
            && len >= self.minimum
    }
}

pub mod export;
mod owners;
use decode::{Facts, Frame, Segments};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    #[default]
    Metadata,
    Headers,
    Full,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence {
    Confirmed,
    Probable,
    Ambiguous,
    #[default]
    Unknown,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Options {
    pub mode: Mode,
    pub targets: Vec<Id>,
    pub paths: Vec<String>,
    pub children: bool,
    pub interface: Option<Interface>,
    pub header_limit: usize,
    pub limit_mb: u64,
    pub rotate: bool,
    pub filter: Filter,
    #[serde(skip)]
    pub consent: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            mode: Mode::Metadata,
            targets: vec![],
            paths: vec![],
            children: false,
            interface: None,
            header_limit: 128,
            limit_mb: 500,
            rotate: false,
            filter: Default::default(),
            consent: false,
        }
    }
}
impl Options {
    fn includes(&self, s: &Session, id: Id) -> bool {
        (self.mode == Mode::Metadata && self.targets.is_empty() && self.paths.is_empty())
            || s.selected(id, &self.targets, &self.paths, self.children)
    }
    fn validate(&self) -> Result<(), String> {
        if self.mode == Mode::Full && !self.consent {
            return Err("Full payload capture needs explicit consent".into());
        }
        if self.mode != Mode::Metadata {
            if self.targets.is_empty() && self.paths.iter().all(|p| p.trim().is_empty()) {
                return Err("Select an instance or executable path first".into());
            }
            if self.interface.is_none() {
                return Err("Choose an installed capture source".into());
            }
        }
        if !(1..=100000).contains(&self.limit_mb) || !(32..=1024).contains(&self.header_limit) {
            return Err("Invalid storage or header limit".into());
        }
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct Stats {
    pub start: u64,
    pub end: u64,
    pub packets: u64,
    pub bytes: u64,
    pub size: u64,
    pub dropped: u64,
    pub unknown: u64,
    pub ambiguous: u64,
    pub truncated: u64,
    pub omitted: u64,
    pub unsupported: u64,
    pub active: usize,
    pub backend: String,
    pub message: String,
    pub stopped: bool,
    pub paused: bool,
    pub rotations: u64,
    pub gaps: Vec<(u64, u64)>,
}
#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct Bin {
    pub ms: u64,
    pub received: u64,
    pub sent: u64,
    pub unique: u64,
    pub retransmitted: u64,
    pub packets: u64,
}
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Flow {
    pub id: u64,
    pub owner: Id,
    pub program: String,
    pub pair: Tuple,
    pub first: u64,
    pub last: u64,
    pub ended: Option<u64>,
    /// None for a mid-connection capture without direction-of-open evidence.
    #[serde(default)]
    pub incoming: Option<bool>,
    pub interface: String,
    pub confidence: Confidence,
    pub sent: u64,
    pub received: u64,
    pub sent_packets: u64,
    pub received_packets: u64,
    pub captured: u64,
    pub overhead: u64,
    pub payload: u64,
    pub unique: u64,
    pub retransmitted: u64,
    pub truncated: u64,
    pub holes: usize,
    pub incomplete: bool,
    pub facts: Facts,
    pub bins: Vec<Bin>,
    pub origin: String,
}
impl Flow {
    pub fn packets(&self) -> u64 {
        self.sent_packets + self.received_packets
    }
    pub fn host(&self, s: &Session) -> String {
        if let Some(n) = &self.facts.server_name {
            return n.clone();
        }
        let ip = self.pair.remote.ip().to_string();
        s.get(self.owner)
            .and_then(|p| {
                p.events.iter().rev().find_map(|e| match &e.kind {
                    Kind::Dns { name, addresses } if e.utc <= self.last && addresses.split([';', ' ']).any(|a| a == ip) => {
                        Some(name.clone())
                    }
                    _ => None,
                })
            })
            .unwrap_or_default()
    }
    pub fn display_filter(&self) -> String {
        let proto = if self.pair.udp { "udp" } else { "tcp" };
        let ip = if self.pair.local.is_ipv4() { "ip" } else { "ipv6" };
        let a = self.pair.local;
        let b = self.pair.remote;
        let part = |a: std::net::SocketAddr, b: std::net::SocketAddr| {
            format!(
                "({ip}.src == {} && {proto}.srcport == {} && {ip}.dst == {} && {proto}.dstport == {})",
                a.ip(),
                a.port(),
                b.ip(),
                b.port()
            )
        };
        format!("{} || {}", part(a, b), part(b, a))
    }
    fn bin(&mut self, ms: u64) -> &mut Bin {
        let ms = ms / 100 * 100;
        let i = self.bins.partition_point(|v| v.ms < ms);
        if self.bins.get(i).is_none_or(|v| v.ms != ms) {
            if self.bins.len() >= 1024 {
                let mut out = Vec::with_capacity(768);
                for chunk in self.bins[..512].as_chunks::<2>().0 {
                    let mut b = chunk[0].clone();
                    let a = &chunk[1];
                    b.received += a.received;
                    b.sent += a.sent;
                    b.unique += a.unique;
                    b.retransmitted += a.retransmitted;
                    b.packets += a.packets;
                    out.push(b);
                }
                out.extend_from_slice(&self.bins[512..]);
                self.bins = out;
                return self.bin(ms);
            }
            self.bins.insert(i, Bin { ms, ..Default::default() });
        }
        &mut self.bins[i]
    }
}
#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct Report {
    pub options: Options,
    pub stats: Stats,
    pub flows: Vec<Flow>,
    // Never use paths supplied by a saved session to read raw capture data.
    #[serde(skip)]
    pub dir: Option<PathBuf>,
    #[serde(skip)]
    pub parts: Vec<PathBuf>,
}
impl Report {
    pub fn summary(&self, id: Id) -> String {
        let mut hosts = std::collections::HashSet::new();
        let (mut unique, mut repeated, mut packets) = (0, 0, 0);
        let mut incomplete = false;
        for f in self.flows.iter().filter(|f| f.owner == id) {
            hosts.insert(f.pair.remote.ip());
            unique += f.unique;
            repeated += f.retransmitted;
            packets += f.packets();
            incomplete |= f.incomplete || f.holes > 0 || f.truncated > 0;
        }
        if self.options.mode == Mode::Headers && packets > 0 {
            return format!(
                "{} remote IPs • {packets} header records • TCP payload unavailable • {} session drops",
                hosts.len(),
                self.stats.dropped
            );
        }
        if packets == 0 {
            return format!("{} observed remote IPs • no raw packets retained for this instance", hosts.len());
        }
        format!(
            "{} remote IPs • {packets} packets • {unique} B unique TCP payload observed • {repeated} B repeated • {} session drops • {}",
            hosts.len(),
            self.stats.dropped,
            if incomplete || self.stats.dropped > 0 || self.stats.omitted > 0 || self.stats.ambiguous > 0 || !self.stats.gaps.is_empty() {
                "partial capture"
            } else {
                "no known gaps • completeness not guaranteed"
            }
        )
    }
}
#[derive(Debug, PartialEq, Eq)]
enum PacketResult {
    Consumed,
    WaitForTrace,
    StorageLimit,
}

// ETW delivers buffers asynchronously. Give it time to catch up without
// widening the timestamp tolerance for attributing data to a process.
fn trace_pending(utc: u64, now: u64, latest: Option<u64>) -> bool {
    now.saturating_sub(utc) < 12_000_000 || latest.is_some_and(|t| t < utc.saturating_add(1_500_000))
}

type Key = (Id, Tuple);
#[derive(Default)]
struct State {
    index: HashMap<Key, usize>,
    sequences: HashMap<u64, [Segments; 2]>,
    syn: HashMap<Key, u32>,
    activity: HashMap<(Id, u64, u64), crate::activity::Event>,
}
impl State {
    #[allow(clippy::too_many_arguments)]
    fn flow(&mut self, r: &mut Report, owner: Id, program: &str, pair: Tuple, utc: u64, confidence: Confidence, new: bool) -> usize {
        let k = (owner, pair);
        if let Some(&i) = self.index.get(&k) {
            let f = &mut r.flows[i];
            if !new && utc <= f.last + if pair.udp { 300_000_000 } else { 3_000_000_000 } {
                f.first = f.first.min(utc);
                f.last = f.last.max(utc);
                if confidence == Confidence::Probable {
                    f.confidence = confidence;
                }
                return i;
            }
            f.ended.get_or_insert(f.last);
        }
        let i = r.flows.len();
        self.index.insert(k, i);
        r.flows.push(Flow {
            id: (i + 1) as u64,
            owner,
            program: program.into(),
            pair,
            first: utc,
            last: utc,
            ended: None,
            incoming: None,
            interface: r.options.interface.as_ref().map(|x| x.name.clone()).unwrap_or_default(),
            confidence,
            sent: 0,
            received: 0,
            sent_packets: 0,
            received_packets: 0,
            captured: 0,
            overhead: 0,
            payload: 0,
            unique: 0,
            retransmitted: 0,
            truncated: 0,
            holes: 0,
            incomplete: false,
            facts: Facts { protocol: pair.protocol().into(), visibility: "Insufficient captured data".into(), ..Default::default() },
            bins: vec![],
            origin: if r.options.mode == Mode::Metadata { "Windows events" } else { "Captured frames" }.into(),
        });
        i
    }
    fn packet(
        &mut self,
        r: &mut Report,
        w: &mut pcapng::Writer,
        s: &Session,
        owners: &owners::Owners,
        p: &Packet,
        may_retry: bool,
    ) -> Result<PacketResult, String> {
        let Some(frame) = Frame::parse(&p.data, p.link) else {
            r.stats.unsupported += 1;
            return Ok(PacketResult::Consumed);
        };
        let control = !frame.pair.udp && !frame.syn && frame.end == frame.header && p.data.len() == frame.end;
        let owner = match owners.resolve(s, frame.pair, p.utc, &r.options, control) {
            Ok(v) => v,
            Err(Confidence::Ambiguous) => {
                r.stats.ambiguous += 1;
                return Ok(PacketResult::Consumed);
            }
            Err(_) => {
                r.stats.unknown += 1;
                return Ok(PacketResult::Consumed);
            }
        };
        // Raw content may only be retained for positively matched instances.
        if r.options.mode == Mode::Full && owner.confidence != Confidence::Confirmed {
            if may_retry {
                return Ok(PacketResult::WaitForTrace);
            }
            r.stats.omitted += 1;
            return Ok(PacketResult::Consumed);
        }
        let pair = if owner.incoming { frame.pair.reversed() } else { frame.pair };
        let proc = s.get(owner.id).unwrap();
        let k = (owner.id, pair);
        let new = frame.syn
            && (self.syn.insert(k, frame.seq) != Some(frame.seq) || self.index.get(&k).is_some_and(|&i| r.flows[i].ended.is_some()));
        if r.flows.len() >= 16384 {
            return Err("Connection history limit reached".into());
        }
        let i = self.flow(r, owner.id, &proc.name, pair, p.utc, owner.confidence, new);
        let f = &mut r.flows[i];
        let ms = p.utc.saturating_sub(s.origin_utc) / 10000;
        let corr = proc.findings.iter().rev().find(|c| ms >= c.period.from && ms <= c.period.to).map_or("", |c| c.id.as_str());
        let comment = format!(
            "flow={} {} PID={} instance={}:{} {} {:?} correlation={}",
            f.id,
            proc.name,
            owner.id.pid,
            owner.id.pid,
            owner.id.created,
            if owner.incoming { "received" } else { "sent" },
            owner.confidence,
            corr
        );
        let n = if r.options.mode == Mode::Headers { frame.header.min(r.options.header_limit) } else { p.data.len() };
        if !w.packet(p, n, &comment).map_err(|e| e.to_string())? {
            return Ok(PacketResult::StorageLimit);
        }
        if frame.syn {
            f.incoming = Some(owner.incoming);
        }
        if frame.fin {
            f.ended = Some(p.utc);
        }
        let total = p.len as u64;
        if n < p.len as usize || n < frame.end {
            r.stats.truncated += 1;
            f.truncated += 1;
        }
        if p.data.len() < frame.end || frame.end > p.len as usize {
            f.incomplete = true;
        }
        f.captured += n as u64;
        f.overhead += n.min(frame.header) as u64;
        let payload = &p.data[frame.header.min(n)..frame.end.min(n)];
        if r.options.mode == Mode::Full {
            f.facts.observe(payload, pair.udp, p.utc);
        }
        let (mut unique, mut retransmitted) = (0, 0);
        if !pair.udp && !payload.is_empty() {
            let seq = self.sequences.entry(f.id).or_default();
            let bytes = payload.len() as u64;
            f.payload += bytes;
            if let Some(n) = seq[owner.incoming as usize].insert(frame.seq.wrapping_add(frame.syn as u32), bytes) {
                unique = n;
                retransmitted = bytes - n;
                f.unique += unique;
                f.retransmitted += retransmitted;
            } else {
                f.incomplete = true;
            }
            f.holes = seq[0].gaps() + seq[1].gaps();
        }
        if owner.incoming {
            f.received += total;
            f.received_packets += 1;
        } else {
            f.sent += total;
            f.sent_packets += 1;
        }
        let bin = f.bin(ms);
        bin.unique += unique;
        bin.retransmitted += retransmitted;
        bin.packets += 1;
        if owner.incoming {
            bin.received += total;
        } else {
            bin.sent += total;
        }
        let event = self.activity.entry((owner.id, f.id, ms / 100)).or_insert_with(|| crate::activity::Event {
            ms,
            utc: p.utc,
            kind: Kind::Packets { flow: f.id, primary: !s.traced, unique: 0 },
            bytes: 0,
            sent: 0,
            count: 0,
        });
        if let Kind::Packets { unique: sum, .. } = &mut event.kind {
            *sum += unique;
        }
        if owner.incoming {
            event.bytes += total;
        } else {
            event.sent += total;
        }
        event.count += 1;
        r.stats.packets += 1;
        r.stats.bytes += n as u64;
        Ok(PacketResult::Consumed)
    }
}

/// A run is owned by the Live tab. No command line or background service enables packet storage.
pub struct Capture {
    pub report: Arc<Mutex<Report>>,
    stop: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Capture {
    pub fn start(session: Shared, options: Options) -> Result<Self, String> {
        options.validate()?;
        let stats = Stats {
            start: win::filetime_now(),
            backend: options
                .interface
                .as_ref()
                .filter(|_| options.mode != Mode::Metadata)
                .map_or_else(|| "Windows ETW / IP Helper".into(), |x| x.engine.clone()),
            ..Default::default()
        };
        let report = Arc::new(Mutex::new(Report { options: options.clone(), stats, ..Default::default() }));
        let out = report.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let end = stop.clone();
        let pause = Arc::new(AtomicBool::new(false));
        let paused = pause.clone();
        let worker = thread::Builder::new()
            .name("traffic".into())
            .spawn(move || {
                let result = if options.mode == Mode::Metadata {
                    metadata(&session, &out, &end, &paused)
                } else {
                    raw(&session, &out, options, end.clone(), paused)
                };
                end.store(true, Relaxed);
                let mut r = out.lock().unwrap();
                r.stats.stopped = true;
                r.stats.end = win::filetime_now();
                r.stats.active = 0;
                if let Err(e) = result {
                    r.stats.message = e;
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self { report, stop, pause, worker: Some(worker) })
    }
    pub fn active(&self) -> bool {
        self.worker.as_ref().is_some_and(|t| !t.is_finished())
    }
    pub fn request_stop(&self) {
        self.stop.store(true, Relaxed);
    }
    pub fn toggle(&self) {
        self.pause.fetch_xor(true, Relaxed);
    }
    pub fn join(&mut self) {
        self.request_stop();
        if let Some(t) = self.worker.take() {
            let _ = t.join();
        }
    }
}
impl Drop for Capture {
    fn drop(&mut self) {
        self.join();
    }
}
fn tick(r: &mut Report, paused: bool, now: u64) {
    if paused && !r.stats.paused {
        r.stats.gaps.push((now, now));
    }
    if let Some(last) = r.stats.gaps.last_mut().filter(|_| paused) {
        last.1 = now;
    }
    r.stats.paused = paused;
    r.stats.end = now;
    r.stats.active = r.flows.iter().filter(|f| f.ended.is_none() && now.saturating_sub(f.last) < 300_000_000).count();
}
fn metadata(shared: &Shared, out: &Mutex<Report>, stop: &AtomicBool, pause: &AtomicBool) -> Result<(), String> {
    let mut state = State::default();
    let mut seen = HashMap::<(Id, Tuple, u64, bool, bool), (u64, u64)>::new();
    loop {
        let now = win::filetime_now();
        let mut r = out.lock().unwrap();
        tick(&mut r, pause.load(Relaxed), now);
        let s = shared.lock().unwrap();
        r.stats.dropped = s.lost.0 + s.dropped;
        for p in &s.processes {
            if !r.options.includes(&s, p.id) {
                continue;
            }
            let start = r.stats.start.max(now.saturating_sub(60_000_000));
            let i = p.events.partition_point(|e| e.utc < start);
            for e in p.events.range(i..) {
                if let Kind::Disconnect(pair) = e.kind {
                    // The close can precede data delivery or be reported from either endpoint.
                    // Never attach a late close to a reused connection.
                    let direct = state.index.get(&(p.id, pair));
                    let reverse = state.index.get(&(p.id, pair.reversed()));
                    if let (Some(&i), None) | (None, Some(&i)) = (direct, reverse) {
                        if e.utc >= r.flows[i].first && !r.stats.gaps.iter().any(|&(a, b)| (a..=b).contains(&e.utc)) {
                            let f = &mut r.flows[i];
                            f.ended = Some(e.utc);
                            f.last = f.last.max(e.utc);
                        }
                    }
                    continue;
                }
                let Kind::Net { tuple, connect, incoming } = e.kind else { continue };
                let filter = &r.options.filter;
                if !filter.matches(tuple, (e.bytes + e.sent).min(u32::MAX as u64) as u32) || filter.incoming.is_some_and(|v| v != incoming)
                {
                    continue;
                }
                let prev = seen.insert((p.id, tuple, e.utc, connect, incoming), (e.bytes, e.sent));
                if prev == Some((e.bytes, e.sent)) || r.stats.paused || r.stats.gaps.iter().any(|&(a, b)| (a..=b).contains(&e.utc)) {
                    continue;
                }
                let (rx, tx) = prev.unwrap_or_default();
                if r.flows.len() >= 16384 {
                    return Err("Connection history limit reached".into());
                }
                let i = state.flow(
                    &mut r,
                    p.id,
                    &p.name,
                    tuple,
                    e.utc,
                    if p.provisional {
                        Confidence::Unknown
                    } else if s.traced {
                        Confidence::Confirmed
                    } else {
                        Confidence::Probable
                    },
                    connect,
                );
                let f = &mut r.flows[i];
                if connect {
                    f.incoming = Some(incoming);
                }
                f.received += e.bytes.saturating_sub(rx);
                f.sent += e.sent.saturating_sub(tx);
                let b = f.bin(e.ms);
                b.received += e.bytes.saturating_sub(rx);
                b.sent += e.sent.saturating_sub(tx);
            }
        }
        seen.retain(|(_, _, t, _, _), _| t.saturating_add(60_000_000) >= now);
        let done = stop.load(Relaxed) || s.stopped;
        drop(s);
        drop(r);
        if done {
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}
pub(crate) fn capture_folder() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("DeltaScope").join("Captures"))
}
fn raw(shared: &Shared, out: &Mutex<Report>, options: Options, stop: Arc<AtomicBool>, pause: Arc<AtomicBool>) -> Result<(), String> {
    let iface = options.interface.clone().ok_or("Missing interface")?;
    let root = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).ok_or("Local application folder unavailable")?;
    if root.to_string_lossy().starts_with(r"\\") {
        return Err("Network capture folders are disabled".into());
    }
    pcapng::local_folder(&root).map_err(|e| e.to_string())?;
    let dir = capture_folder().ok_or("Local application folder unavailable")?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let dir = dir.join(format!("DeltaScope_capture_{}", win::filetime_now()));
    pcapng::private_folder(&dir).map_err(|e| e.to_string())?;
    out.lock().unwrap().dir = Some(dir.clone());
    let mut writer = pcapng::Writer::new(dir, iface.name.clone(), options.limit_mb * 1_000_000, options.rotate);
    let mut state = State::default();
    let mut owners = owners::Owners::default();
    let (tx, rx) = bounded(32768);
    let (pool, reuse) = bounded(256);
    let sink = Arc::new(Sink {
        tx,
        headers: (options.mode == Mode::Headers).then_some(1024),
        filter: options.filter,
        pool: reuse,
        stop: stop.clone(),
        pause: pause.clone(),
        loss: Default::default(),
        backend_drops: Default::default(),
        unknown: Default::default(),
        failed: Default::default(),
        bytes: Default::default(),
    });
    let source = sink.clone();
    let task = thread::Builder::new()
        .name("passive network provider".into())
        .spawn(move || backend::run(&iface, &source))
        .map_err(|e| e.to_string())?;
    struct StopGuard(Arc<AtomicBool>);
    impl Drop for StopGuard {
        fn drop(&mut self) {
            self.0.store(true, Relaxed);
        }
    }
    let _guard = StopGuard(stop.clone());
    let mut pending = VecDeque::new();
    let mut draining = None;
    let mut result = Ok(());
    loop {
        let now = win::filetime_now();
        let done = stop.load(Relaxed) || task.is_finished();
        owners.refresh(shared, now);
        pending.extend(rx.try_iter().take(32768usize.saturating_sub(pending.len())));
        let mut r = out.lock().unwrap();
        tick(&mut r, pause.load(Relaxed), now);
        let s = {
            let live = shared.lock().unwrap();
            let mut s = Session { origin_utc: live.origin_utc, traced: live.traced, trace_latest: live.trace_latest, ..Default::default() };
            for p in &live.processes {
                let mut row =
                    crate::activity::Process { id: p.id, provisional: p.provisional, parent: p.parent, exit: p.exit, ..Default::default() };
                if live.selected(p.id, &r.options.targets, &r.options.paths, r.options.children) {
                    row.name.clone_from(&p.name);
                    row.path.clone_from(&p.path);
                    row.findings.extend(p.findings.iter().rev().take(8).cloned());
                }
                s.processes.push(row);
            }
            s.rebuild();
            s
        };
        // A stop immediately ends intake. Drain only queued frames, preserving
        // their order, with a bounded wait even if the system clock moves.
        let expired = done && draining.get_or_insert_with(Instant::now).elapsed() >= Duration::from_millis(2800);
        let mut waiting = false;
        for _ in 0..8192 {
            let Some(p) = pending.front() else { break };
            let may_wait = !expired
                && (!done || s.trace_latest.is_some())
                && now.saturating_sub(p.utc) < 28_000_000
                && pending.len() < 24576
                && sink.bytes.load(Relaxed) < 36 * 1024 * 1024;
            if may_wait && trace_pending(p.utc, now, s.trace_latest) {
                waiting = true;
                break;
            }
            let retry = may_wait && s.trace_latest.is_some();
            match state.packet(&mut r, &mut writer, &s, &owners, p, retry) {
                Ok(PacketResult::Consumed) => {}
                Ok(PacketResult::WaitForTrace) => {
                    waiting = true;
                    break;
                }
                Ok(PacketResult::StorageLimit) => {
                    r.stats.message = "Storage limit reached • capture stopped".into();
                    stop.store(true, Relaxed);
                    break;
                }
                Err(e) => {
                    result = Err(e);
                    stop.store(true, Relaxed);
                    break;
                }
            }
            let p = pending.pop_front().unwrap();
            sink.bytes.fetch_sub(p.data.len() as u64, Relaxed);
            if p.data.capacity() <= 16384 {
                let _ = pool.try_send(p.data);
            }
        }
        let mut s = shared.lock().unwrap();
        let cap = s.limits().1;
        for ((id, _, _), event) in state.activity.drain() {
            if let Some(i) = s.at(id.pid, event.utc).filter(|&i| s.processes[i].id == id) {
                s.processes[i].event(event, cap);
            }
        }
        if s.stopped {
            s.analyze();
            stop.store(true, Relaxed);
        }
        drop(s);
        r.stats.dropped = sink.loss.load(Relaxed) + sink.backend_drops.load(Relaxed);
        r.stats.unsupported = sink.unknown.load(Relaxed);
        r.stats.size = writer.size + writer.parts.iter().rev().skip(1).filter_map(|p| p.metadata().ok()).map(|m| m.len()).sum::<u64>();
        r.stats.rotations = writer.rotations();
        r.parts = writer.parts.iter().cloned().collect();
        if let Err(e) = writer.flush() {
            result = Err(e.to_string());
            break;
        }
        if result.is_err() || !r.stats.message.is_empty() || done && pending.is_empty() && rx.is_empty() {
            break;
        }
        drop(r);
        thread::sleep(Duration::from_millis(if done && !waiting { 1 } else { 80 }));
    }
    stop.store(true, Relaxed);
    let provider = task.join().map_err(|_| "Capture provider failed".to_owned())?;
    writer.close().map_err(|e| e.to_string())?;
    let mut r = out.lock().unwrap();
    r.stats.size = r.parts.iter().filter_map(|p| p.metadata().ok()).map(|m| m.len()).sum();
    r.stats.dropped = sink.loss.load(Relaxed) + sink.backend_drops.load(Relaxed);
    result.and(provider)
}
