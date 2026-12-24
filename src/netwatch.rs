//! Network activity per program: which programs talk to which hosts, how much they send and
//! receive, and which names they look up.
//!
//! Two ways to see it:
//! - as administrator, the event trace (etw.rs) reads the kernel's network events, one for each
//!   TCP or UDP packet sent or received, with its process and size, and the DNS client's events:
//!   the names each program looks up and the addresses found. Nothing is missed, even a
//!   connection that lasts a few milliseconds;
//! - otherwise the table of TCP connections is read every 2 seconds: the connections and their
//!   programs are seen, but not the bytes they carry, nor UDP, nor a connection shorter than that,
//!   and hosts are shown by their address (the DNS cache can be read only as administrator).

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null_mut;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{select, Receiver};
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

use crate::{etw, text, win};

/// Hosts listed for each program; the others are not listed
const MAX_PEERS: usize = 5000;
/// Names listed for each program
const MAX_LOOKUPS: usize = 2000;
/// Programs followed
const MAX_PROGRAMS: usize = 5000;
/// Addresses whose names are remembered
const MAX_NAMES: usize = 200_000;
/// New hosts kept for the views that show them as they come
const MAX_NEWS: usize = 10_000;
/// How often the connection table is read without the trace
pub const POLL: Duration = Duration::from_secs(2);
/// How often the addresses of this PC are read again
const LOCAL_AGAIN: Duration = Duration::from_secs(30);
/// DNS status: the name has no record of this type (not a failure)
const DNS_NO_RECORDS: u32 = 9501;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
}

/// How the activity is seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Every packet, from the event trace (administrators)
    Trace,
    /// The connection table, read every 2 seconds
    Polling,
}

impl Source {
    pub fn note(self) -> &'static str {
        match self {
            Source::Trace => "Every packet is counted, and the names programs look up are seen (event trace, administrator).",
            Source::Polling => "The connections are read every 2 seconds: what they carry is counted only as administrator, and UDP and connections shorter than that are not seen.",
        }
    }
}

/// A remote end a program talked to.
#[derive(Clone, Debug)]
pub struct Peer {
    pub proto: Proto,
    pub addr: IpAddr,
    pub port: u16,
    /// Bytes sent to it and received from it (traced only)
    pub sent: u64,
    pub received: u64,
    /// TCP connections seen opening
    pub connections: u32,
    /// It connected to a server of this PC
    pub incoming: bool,
    /// It is this PC (loopback, or one of its addresses)
    pub local: bool,
    /// Open before watching started
    pub already: bool,
    /// FILETIMEs
    pub first: u64,
    pub last: u64,
    /// Its name when known: the name this program looked up for the address, else the one
    /// looked up last for it by any program when this program first talked to it. Many sites can
    /// share an address: later lookups by other programs do not change it.
    pub name: Option<String>,
    /// `name` is one this program looked up
    own_name: bool,
}

impl Peer {
    pub fn bytes(&self) -> u64 {
        self.sent + self.received
    }

    /// "1.2.3.4:443", "[::1]:80"
    pub fn endpoint(&self) -> String {
        endpoint(self.addr, self.port)
    }
}

pub fn endpoint(addr: IpAddr, port: u16) -> String {
    match addr {
        IpAddr::V4(a) => format!("{}:{}", a, port),
        IpAddr::V6(a) => format!("[{}]:{}", a, port),
    }
}

/// A name a program looked up.
#[derive(Clone, Debug, Default)]
pub struct Lookup {
    pub name: String,
    pub count: u32,
    /// The addresses found (the last 8)
    pub addrs: Vec<IpAddr>,
    /// The last lookup found nothing
    pub failed: bool,
    pub last: u64,
}

/// A program in the list.
#[derive(Clone, Debug)]
pub struct Summary {
    /// Its path when known, "System", or "process 1234"
    pub image: String,
    /// Its last process IDs
    pub pids: Vec<u32>,
    /// Bytes to and from other computers
    pub sent: u64,
    pub received: u64,
    pub peers: usize,
    pub lookups: usize,
    /// More hosts than are listed
    pub more_peers: bool,
    pub first: u64,
    pub last: u64,
}

/// A program, its hosts and the names it looked up.
#[derive(Clone, Debug)]
pub struct Detail {
    pub summary: Summary,
    /// Each host, the busiest first
    pub peers: Vec<Peer>,
    /// The most recent first
    pub lookups: Vec<Lookup>,
}

/// A host a program talked to for the first time.
#[derive(Clone, Debug)]
pub struct News {
    pub seq: u64,
    pub time: u64,
    pub image: String,
    pub pid: u32,
    pub proto: Proto,
    pub addr: IpAddr,
    pub port: u16,
    pub incoming: bool,
    pub local: bool,
    pub already: bool,
    pub name: Option<String>,
}

#[derive(Default)]
struct Prog {
    image: String,
    pids: Vec<u32>,
    sent: u64,
    received: u64,
    peers: HashMap<(Proto, IpAddr, u16), Peer>,
    more_peers: bool,
    lookups: HashMap<String, Lookup>,
    first: u64,
    last: u64,
}

impl Prog {
    fn touch(&mut self, pid: u32, time: u64) {
        if !self.pids.contains(&pid) {
            self.pids.push(pid);
            if self.pids.len() > 8 {
                self.pids.remove(0);
            }
        }
        self.first = if self.first == 0 { time } else { self.first.min(time) };
        self.last = self.last.max(time);
    }

    /// Its path, or one of its hosts or names, contains `find` (lowercase).
    fn matches(&self, find: &str) -> bool {
        self.image.to_lowercase().contains(find)
            || self.lookups.keys().any(|k| k.contains(find))
            || self.peers.values().any(|p| {
                p.endpoint().contains(find) || p.name.as_deref().is_some_and(|n| n.to_lowercase().contains(find))
            })
    }

    /// The name it looked up last that found `addr`.
    fn looked_up(&self, addr: IpAddr) -> Option<&str> {
        self.lookups.values().filter(|l| l.addrs.contains(&addr)).max_by_key(|l| l.last).map(|l| l.name.as_str())
    }

    fn summary(&self, local: bool) -> Summary {
        Summary {
            image: self.image.clone(),
            pids: self.pids.clone(),
            sent: self.sent,
            received: self.received,
            peers: self.peers.values().filter(|p| local || !p.local).count(),
            lookups: self.lookups.len(),
            more_peers: self.more_peers,
            first: self.first,
            last: self.last,
        }
    }
}

/// What one event or one reading saw.
struct Seen<'a> {
    pid: u32,
    image: &'a str,
    proto: Proto,
    remote: (IpAddr, u16),
    time: u64,
    sent: u64,
    received: u64,
    connection: bool,
    incoming: bool,
    already: bool,
}

#[derive(Default)]
struct State {
    programs: HashMap<String, Prog>,
    /// The name looked up last for each address, by any program
    names: HashMap<IpAddr, String>,
    news: VecDeque<News>,
    next_seq: u64,
    /// The addresses of this PC
    local: HashSet<IpAddr>,
    local_read: Option<Instant>,
    packets: u64,
}

impl State {
    fn refresh_local(&mut self) {
        if self.local_read.is_none_or(|t| t.elapsed() >= LOCAL_AGAIN) {
            self.local = local_addresses();
            self.local_read = Some(Instant::now());
        }
    }

    fn is_local(&self, a: &IpAddr) -> bool {
        a.is_loopback() || a.is_unspecified() || self.local.contains(a)
    }

    /// The remote end of two, as an event gives them: the one that is not this PC.
    fn remote_of(&mut self, a: (IpAddr, u16), b: (IpAddr, u16)) -> (IpAddr, u16) {
        self.refresh_local();
        let a = (a.0.to_canonical(), a.1);
        let b = (b.0.to_canonical(), b.1);
        if self.is_local(&b.0) && !self.is_local(&a.0) {
            a
        } else {
            b
        }
    }

    fn record(&mut self, s: Seen) {
        let addr = s.remote.0.to_canonical();
        let local = self.is_local(&addr);
        let Some(prog) = prog(&mut self.programs, s.image, s.pid, s.time) else { return };
        if !local {
            prog.sent += s.sent;
            prog.received += s.received;
        }
        let key = (s.proto, addr, s.remote.1);
        if let Some(p) = prog.peers.get_mut(&key) {
            p.sent += s.sent;
            p.received += s.received;
            p.connections += s.connection as u32;
            p.incoming |= s.incoming;
            p.first = p.first.min(s.time);
            p.last = p.last.max(s.time);
            if p.name.is_none() {
                p.name = self.names.get(&addr).cloned();
            }
            return;
        }
        if prog.peers.len() >= MAX_PEERS {
            prog.more_peers = true;
            return;
        }
        let (name, own_name) = match prog.looked_up(addr) {
            Some(n) => (Some(n.to_string()), true),
            None => (self.names.get(&addr).cloned(), false),
        };
        prog.peers.insert(
            key,
            Peer {
                proto: s.proto,
                addr,
                port: s.remote.1,
                sent: s.sent,
                received: s.received,
                connections: s.connection as u32,
                incoming: s.incoming,
                local,
                already: s.already,
                first: s.time,
                last: s.time,
                name: name.clone(),
                own_name,
            },
        );
        let image = prog.image.clone();
        if self.news.len() >= MAX_NEWS {
            self.news.pop_front();
        }
        self.news.push_back(News {
            seq: self.next_seq,
            time: s.time,
            image,
            pid: s.pid,
            proto: s.proto,
            addr,
            port: s.remote.1,
            incoming: s.incoming,
            local,
            already: s.already,
            name,
        });
        self.next_seq += 1;
    }

    fn name_addresses(&mut self, name: &str, addrs: &[IpAddr]) {
        for a in addrs {
            if self.names.len() >= MAX_NAMES && !self.names.contains_key(a) {
                self.names.clear();
            }
            self.names.insert(*a, name.to_string());
        }
    }
}

/// The program with this path, added when new.
fn prog<'a>(programs: &'a mut HashMap<String, Prog>, image: &str, pid: u32, time: u64) -> Option<&'a mut Prog> {
    let key = image.to_uppercase();
    if !programs.contains_key(&key) && programs.len() >= MAX_PROGRAMS {
        return None;
    }
    let p = programs.entry(key).or_insert_with(|| Prog { image: image.to_string(), ..Default::default() });
    p.touch(pid, time);
    Some(p)
}

/// The network activity seen while watching, per program.
pub struct NetWatch {
    activity: std::sync::OnceLock<crate::activity::Tap>,
    st: Mutex<State>,
    source: Source,
}

/// Kernel-Network reports the process end as saddr/sport on loopback TCP
/// receives too. Direction indicates the data transfer, not the order of the
/// endpoints. Canonicalize mapped IPv4 for comparison with the socket tables.
fn activity_tuple(a: (IpAddr, u16), b: (IpAddr, u16), remote: (IpAddr, u16), udp: bool) -> crate::activity::Tuple {
    let a = (a.0.to_canonical(), a.1);
    let b = (b.0.to_canonical(), b.1);
    let (local, remote) = if a == remote { (b, a) } else { (a, b) };
    crate::activity::Tuple { local: local.into(), remote: remote.into(), udp }
}

impl NetWatch {
    pub fn new(source: Source) -> Arc<NetWatch> {
        Arc::new(NetWatch { activity: Default::default(), st: Mutex::new(State::default()), source })
    }

    pub(crate) fn set_activity(&self, tap: Option<crate::activity::Tap>) {
        if let Some(t) = tap { let _ = self.activity.set(t); }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Tests: the addresses of this PC, instead of the ones it has.
    #[cfg(test)]
    pub(crate) fn set_local(&self, addrs: &[IpAddr]) {
        let mut st = self.lock();
        st.local = addrs.iter().copied().collect();
        st.local_read = Some(Instant::now());
    }

    pub fn source(&self) -> Source {
        self.source
    }

    /// Packets counted (traced only)
    pub fn packets(&self) -> u64 {
        self.lock().packets
    }

    /// A packet sent or received; `a` and `b` its two ends as the event gives them.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn packet(&self, pid: u32, image: &str, proto: Proto, sent: bool, a: (IpAddr, u16), b: (IpAddr, u16), size: u64, time: u64) {
        let mut st = self.lock();
        st.packets += 1;
        let remote = st.remote_of(a, b);
        // UDP receive events use wire order, unlike TCP. This matters when both
        // ends are local, where matching the IP alone cannot find the peer.
        let remote = if proto == Proto::Udp && !sent && st.is_local(&a.0) && st.is_local(&b.0) {
            (a.0.to_canonical(), a.1)
        } else {
            remote
        };
        if let Some(t) = self.activity.get() {
            let tuple = activity_tuple(a, b, remote, proto == Proto::Udp);
            let kind = crate::activity::Kind::Net { tuple, connect: false, incoming: !sent };
            t.send(pid, time, kind, if sent { 0 } else { size }, if sent { size } else { 0 });
        }
        let (sent, received) = if sent { (size, 0) } else { (0, size) };
        st.record(Seen { pid, image, proto, remote, time, sent, received, connection: false, incoming: false, already: false });
    }

    /// A TCP connection made (`incoming` false) or accepted (true).
    pub(crate) fn connection(&self, pid: u32, image: &str, a: (IpAddr, u16), b: (IpAddr, u16), incoming: bool, time: u64) {
        let mut st = self.lock();
        let remote = st.remote_of(a, b);
        if let Some(t) = self.activity.get() {
            let tuple = activity_tuple(a, b, remote, false);
            t.send(pid, time, crate::activity::Kind::Net { tuple, connect: true, incoming }, 0, 0);
        }
        st.record(Seen { pid, image, proto: Proto::Tcp, remote, time, sent: 0, received: 0, connection: true, incoming, already: false });
    }

    pub(crate) fn disconnect(&self, pid: u32, a: (IpAddr, u16), b: (IpAddr, u16), time: u64) {
        let Some(t) = self.activity.get() else { return };
        let tuple = crate::activity::Tuple { local: (a.0.to_canonical(), a.1).into(), remote: (b.0.to_canonical(), b.1).into(), udp: false };
        t.send(pid, time, crate::activity::Kind::Disconnect(tuple), 0, 0);
    }

    /// A connection read in the connection table. `new`: not there at the last reading.
    #[allow(clippy::too_many_arguments)]
    fn open_connection(&self, pid: u32, image: &str, remote: (IpAddr, u16), incoming: bool, new: bool, already: bool, time: u64) {
        let mut st = self.lock();
        st.refresh_local();
        st.record(Seen { pid, image, proto: Proto::Tcp, remote, time, sent: 0, received: 0, connection: new && !already, incoming, already });
    }

    /// A name a program looked up: the DNS status and the results as the DNS client gives them
    /// ("1.2.3.4;::ffff:5.6.7.8;type: 5 alias.example;").
    pub(crate) fn lookup(&self, pid: u32, image: &str, name: &str, status: u32, results: &str, time: u64) {
        let name = name.trim_end_matches('.');
        if name.is_empty() {
            return;
        }
        if let Some(t) = self.activity.get() {
            t.send(pid, time, crate::activity::Kind::Dns { name: name.into(), addresses: results.into() }, 0, 0);
        }
        let addrs = parse_results(results);
        let mut st = self.lock();
        st.name_addresses(name, &addrs);
        let Some(prog) = prog(&mut st.programs, image, pid, time) else { return };
        // The program's hosts at these addresses take this name, unless it looked up one for them before
        for p in prog.peers.values_mut() {
            if !p.own_name && addrs.contains(&p.addr) {
                p.name = Some(name.to_string());
                p.own_name = true;
            }
        }
        let key = name.to_ascii_lowercase();
        if !prog.lookups.contains_key(&key) && prog.lookups.len() >= MAX_LOOKUPS {
            return;
        }
        let l = prog.lookups.entry(key).or_insert_with(|| Lookup { name: name.to_string(), ..Default::default() });
        l.count += 1;
        l.last = l.last.max(time);
        l.failed = addrs.is_empty() && status != 0 && status != DNS_NO_RECORDS;
        for a in addrs {
            if !l.addrs.contains(&a) {
                l.addrs.push(a);
                if l.addrs.len() > 8 {
                    l.addrs.remove(0);
                }
            }
        }
    }

    /// Addresses found for a name, without the program that asked.
    pub(crate) fn names_found(&self, name: &str, results: &str) {
        let name = name.trim_end_matches('.');
        let addrs = parse_results(results);
        if !name.is_empty() && !addrs.is_empty() {
            self.lock().name_addresses(name, &addrs);
        }
    }

    /// The programs, the busiest first. `local`: count the hosts that are this PC too, and list
    /// the programs that talk only to this PC. `find`: only the programs whose path, or one of
    /// whose hosts or names, contains this text.
    pub fn summaries(&self, local: bool, find: &str) -> Vec<Summary> {
        let find = find.trim().to_lowercase();
        let st = self.lock();
        let mut v: Vec<Summary> = st
            .programs
            .values()
            .filter(|p| find.is_empty() || p.matches(&find))
            .map(|p| p.summary(local))
            .filter(|s| local || s.peers > 0 || s.lookups > 0)
            .collect();
        drop(st);
        v.sort_by(|a, b| {
            (b.sent + b.received).cmp(&(a.sent + a.received)).then(b.peers.cmp(&a.peers)).then(b.last.cmp(&a.last))
        });
        v
    }

    /// One program, its hosts and the names it looked up.
    pub fn detail(&self, image: &str, local: bool) -> Option<Detail> {
        let st = self.lock();
        let p = st.programs.get(&image.to_uppercase())?;
        let mut peers: Vec<Peer> = p.peers.values().filter(|x| local || !x.local).cloned().collect();
        let mut lookups: Vec<Lookup> = p.lookups.values().cloned().collect();
        let summary = p.summary(local);
        drop(st);
        peers.sort_by_key(|p| std::cmp::Reverse((p.bytes(), p.last)));
        lookups.sort_by_key(|l| std::cmp::Reverse(l.last));
        Some(Detail { summary, peers, lookups })
    }

    /// The hosts that programs talked to for the first time since `seq`, and the next `seq`.
    pub fn news_since(&self, seq: u64) -> (Vec<News>, u64) {
        let st = self.lock();
        (st.news.iter().filter(|n| n.seq >= seq).cloned().collect(), st.next_seq)
    }
}

/// The addresses in the results of a DNS lookup.
fn parse_results(results: &str) -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = Vec::new();
    for s in results.split(';') {
        let s = s.trim();
        if s.is_empty() || s.starts_with("type:") {
            continue;
        }
        if let Ok(a) = s.parse::<IpAddr>() {
            let a = a.to_canonical();
            if !v.contains(&a) {
                v.push(a);
            }
        }
    }
    v
}

/// A host with its name: "www.example.com (93.184.216.34:443)", or the address alone.
pub fn host(name: Option<&str>, addr: IpAddr, port: u16) -> String {
    match name {
        Some(n) => format!("{} ({})", n, endpoint(addr, port)),
        None => endpoint(addr, port),
    }
}

/// "www.example.com (93.184.216.34:443, received 2.1 MB)", "93.184.216.34:443".
pub fn describe(p: &Peer) -> String {
    let t = traffic(p.sent, p.received);
    match (&p.name, t.is_empty()) {
        (Some(n), true) => format!("{} ({})", n, p.endpoint()),
        (Some(n), false) => format!("{} ({}, {})", n, p.endpoint(), t),
        (None, true) => p.endpoint(),
        (None, false) => format!("{} ({})", p.endpoint(), t),
    }
}

/// "sent 1.2 MB, received 35 MB", or "" when nothing was counted.
pub fn traffic(sent: u64, received: u64) -> String {
    match (sent, received) {
        (0, 0) => String::new(),
        (s, 0) => format!("sent {}", text::size(s)),
        (0, r) => format!("received {}", text::size(r)),
        (s, r) => format!("sent {}, received {}", text::size(s), text::size(r)),
    }
}

// ---------------------------------------------------------------------------------------------
// Without the trace: the connection table and the DNS cache
// ---------------------------------------------------------------------------------------------

/// Reads the connection table every 2 seconds, until `stop` signals or is dropped.
pub fn start_polling(w: Arc<NetWatch>, stop: Receiver<()>) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new().name("network".into()).spawn(move || {
        let mut p = Poller::default();
        loop {
            p.poll(&w);
            select! {
                recv(stop) -> _ => break,
                default(POLL) => {}
            }
        }
    })
}

/// One TCP connection of the table: (local end, remote end, process ID)
type ConnKey = ((IpAddr, u16), (IpAddr, u16), u32);

#[derive(Default)]
pub(crate) struct Poller {
    known: HashSet<ConnKey>,
    images: HashMap<u32, String>,
    polls: u64,
}

impl Poller {
    pub(crate) fn poll(&mut self, w: &NetWatch) {
        let now = win::filetime_now();
        let (conns, listeners) = tcp_connections();
        if conns.iter().any(|c| !self.images.contains_key(&c.2)) {
            self.images = etw::running_processes().into_iter().map(|p| (p.pid, p.image.to_string())).collect();
        }
        let already = self.polls == 0;
        let mut seen = HashSet::with_capacity(conns.len());
        for c in conns {
            let image = self.images.get(&c.2).cloned().unwrap_or_else(|| format!("process {}", c.2));
            let incoming = listeners.contains(&(c.2, c.0 .1));
            if let Some(t) = w.activity.get().filter(|_| !self.known.contains(&c)) {
                let tuple = crate::activity::Tuple { local: c.0.into(), remote: c.1.into(), udp: false };
                t.send(c.2, now, crate::activity::Kind::Net { tuple, connect: true, incoming }, 0, 0);
            }
            w.open_connection(c.2, &image, c.1, incoming, !self.known.contains(&c), already, now);
            seen.insert(c);
        }
        self.known = seen;
        self.polls += 1;
    }
}

/// The TCP connections (local end, remote end, process ID), and the (process ID, port) of the
/// listening sockets.
pub(crate) fn tcp_connections() -> (Vec<ConnKey>, HashSet<(u32, u16)>) {
    let mut conns = Vec::new();
    let mut listeners = HashSet::new();
    for af in [AF_INET, AF_INET6] {
        let Some(bytes) = tcp_table(af as u32) else { continue };
        let n = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let v4 = af == AF_INET;
        // MIB_TCPROW_OWNER_PID 24 bytes, MIB_TCP6ROW_OWNER_PID 56
        let row = if v4 { 24 } else { 56 };
        for i in 0..n {
            let Some(r) = bytes.get(4 + i * row..4 + (i + 1) * row) else { break };
            let u32_at = |o: usize| u32::from_le_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]]);
            // Ports in network byte order
            let port_at = |o: usize| ((r[o] as u16) << 8) | r[o + 1] as u16;
            let (state, local, remote, pid) = if v4 {
                let a = |o: usize| IpAddr::V4(Ipv4Addr::new(r[o], r[o + 1], r[o + 2], r[o + 3]));
                (u32_at(0), (a(4), port_at(8)), (a(12), port_at(16)), u32_at(20))
            } else {
                let a = |o: usize| {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(&r[o..o + 16]);
                    IpAddr::V6(Ipv6Addr::from(b)).to_canonical()
                };
                (u32_at(48), (a(0), port_at(20)), (a(24), port_at(44)), u32_at(52))
            };
            // 2: listening; process 0: closed connections waiting to be forgotten
            if state == 2 {
                listeners.insert((pid, local.1));
            } else if pid != 0 && !remote.0.is_unspecified() {
                conns.push((local, remote, pid));
            }
        }
    }
    (conns, listeners)
}

fn tcp_table(af: u32) -> Option<Vec<u8>> {
    let mut size = 0u32;
    unsafe { GetExtendedTcpTable(null_mut(), &mut size, 0, af, TCP_TABLE_OWNER_PID_ALL, 0) };
    for _ in 0..4 {
        let mut buf = vec![0u32; (size as usize + 8192) / 4];
        let mut len = (buf.len() * 4) as u32;
        let rc = unsafe { GetExtendedTcpTable(buf.as_mut_ptr() as *mut c_void, &mut len, 0, af, TCP_TABLE_OWNER_PID_ALL, 0) };
        if rc == 0 {
            let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_le_bytes()).collect();
            return Some(bytes);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        size = len;
    }
    None
}

/// The unicast addresses of this PC.
fn local_addresses() -> HashSet<IpAddr> {
    let mut out = HashSet::new();
    unsafe {
        let mut t: *mut MIB_UNICASTIPADDRESS_TABLE = null_mut();
        if GetUnicastIpAddressTable(AF_UNSPEC, &mut t) != 0 || t.is_null() {
            return out;
        }
        let n = (*t).NumEntries as usize;
        let rows = std::ptr::addr_of!((*t).Table) as *const windows_sys::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_ROW;
        for i in 0..n {
            let a = &(*rows.add(i)).Address;
            match a.si_family {
                AF_INET => {
                    out.insert(IpAddr::V4(Ipv4Addr::from(a.Ipv4.sin_addr.S_un.S_addr.to_le_bytes())));
                }
                AF_INET6 => {
                    out.insert(IpAddr::V6(Ipv6Addr::from(a.Ipv6.sin6_addr.u.Byte)).to_canonical());
                }
                _ => {}
            }
        }
        FreeMibTable(t as *const c_void);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn results_are_parsed() {
        let r = parse_results("type:  5 edge.example.net;::ffff:93.184.216.34;2606:2800:220:1::1;93.184.216.34;");
        assert_eq!(r, vec![v4("93.184.216.34"), "2606:2800:220:1::1".parse().unwrap()]);
        assert!(parse_results("").is_empty());
    }

    #[test]
    fn activity_is_counted_per_program() {
        let w = NetWatch::new(Source::Trace);
        {
            let mut st = w.lock();
            st.local = [v4("192.168.1.10")].into_iter().collect();
            st.local_read = Some(Instant::now());
        }
        w.lookup(100, r"C:\App\app.exe", "example.com.", 0, "::ffff:93.184.216.34;", 10);
        // Sent: the remote end second; received: the remote end first. Both count for one host.
        w.connection(100, r"C:\App\app.exe", (v4("192.168.1.10"), 50000), (v4("93.184.216.34"), 443), false, 11);
        w.packet(100, r"C:\App\app.exe", Proto::Tcp, true, (v4("192.168.1.10"), 50000), (v4("93.184.216.34"), 443), 500, 12);
        w.packet(100, r"C:\APP\APP.EXE", Proto::Tcp, false, (v4("93.184.216.34"), 443), (v4("192.168.1.10"), 50000), 7000, 13);
        // Within this PC
        w.packet(100, r"C:\App\app.exe", Proto::Tcp, true, (v4("127.0.0.1"), 50001), (v4("127.0.0.1"), 8080), 99, 14);
        w.lookup(200, r"C:\Other\other.exe", "nothing.invalid", 9003, "", 15);

        let s = w.summaries(false, "");
        assert_eq!(s.len(), 2);
        assert_eq!(w.summaries(false, "EXAMPLE.com").len(), 1);
        assert_eq!(w.summaries(false, "216.34:443").len(), 1);
        assert_eq!(w.summaries(false, "other").len(), 1);
        assert!(w.summaries(false, "nowhere").is_empty());
        assert_eq!(s[0].image, r"C:\App\app.exe");
        assert_eq!((s[0].sent, s[0].received, s[0].peers, s[0].lookups), (500, 7000, 1, 1));
        let d = w.detail(r"c:\app\APP.exe", false).unwrap();
        assert_eq!(d.peers.len(), 1);
        let p = &d.peers[0];
        assert_eq!((p.endpoint().as_str(), p.sent, p.received, p.connections), ("93.184.216.34:443", 500, 7000, 1));
        assert_eq!(p.name.as_deref(), Some("example.com"));
        assert_eq!(w.detail(r"C:\App\app.exe", true).unwrap().peers.len(), 2);
        assert!(w.detail(r"C:\Other\other.exe", false).unwrap().lookups[0].failed);
        let (news, next) = w.news_since(0);
        assert_eq!((news.len(), next), (2, 2));
        assert_eq!(news[0].name.as_deref(), Some("example.com"));
        assert!(news[1].local);
        assert!(w.news_since(next).0.is_empty());
    }

    /// Many sites share an address (Cloudflare, for example): a host keeps the name it had when the
    /// program talked to it, and the program's own lookups win over those of other programs.
    #[test]
    fn shared_addresses_keep_their_names() {
        let w = NetWatch::new(Source::Trace);
        w.set_local(&[v4("192.168.1.10")]);
        let me = (v4("192.168.1.10"), 50000);
        let shared = (v4("188.114.97.6"), 443);
        let name_of = |image: &str| w.detail(image, false).unwrap().peers[0].name.clone();
        w.lookup(100, r"D:\tool.exe", "tool.example", 0, "188.114.97.6;", 10);
        w.packet(100, r"D:\tool.exe", Proto::Tcp, false, shared, me, 1000, 11);
        // Another program, with no lookup of its own, talks to it: the name looked up last then
        w.packet(200, r"C:\Windows\System32\svchost.exe", Proto::Tcp, false, shared, me, 1000, 12);
        // A browser looks up another site at the same address and talks to it
        w.lookup(300, r"C:\Browser\browser.exe", "ads.example", 0, "188.114.97.6;", 13);
        w.packet(300, r"C:\Browser\browser.exe", Proto::Tcp, false, shared, me, 1000, 14);
        w.packet(100, r"D:\tool.exe", Proto::Tcp, false, shared, me, 1000, 15);
        w.packet(200, r"C:\Windows\System32\svchost.exe", Proto::Tcp, false, shared, me, 1000, 16);
        assert_eq!(name_of(r"D:\tool.exe").as_deref(), Some("tool.example"));
        assert_eq!(name_of(r"C:\Windows\System32\svchost.exe").as_deref(), Some("tool.example"));
        assert_eq!(name_of(r"C:\Browser\browser.exe").as_deref(), Some("ads.example"));
        let found: Vec<String> = w.summaries(false, "tool.example").into_iter().map(|s| s.image).collect();
        assert_eq!(found.len(), 2, "{:?}", found);
        assert!(!found.contains(&r"C:\Browser\browser.exe".to_string()));

        // A connection seen before its program's lookup is reported: the lookup names it, and
        // stays its name
        let other = (v4("104.16.1.1"), 443);
        w.lookup(400, r"C:\Other\first.exe", "first.example", 0, "104.16.1.1;", 20);
        w.packet(500, r"C:\App\app.exe", Proto::Tcp, false, other, me, 1000, 21);
        assert_eq!(name_of(r"C:\App\app.exe").as_deref(), Some("first.example"));
        w.lookup(500, r"C:\App\app.exe", "app.example", 0, "104.16.1.1;", 20);
        w.lookup(500, r"C:\App\app.exe", "later.example", 0, "104.16.1.1;", 30);
        w.lookup(400, r"C:\Other\first.exe", "first.example", 0, "104.16.1.1;", 31);
        assert_eq!(name_of(r"C:\App\app.exe").as_deref(), Some("app.example"));
        // The first host told for a program carries the name it was given
        let (news, _) = w.news_since(0);
        let first = news.iter().find(|n| n.image == r"C:\Browser\browser.exe").unwrap();
        assert_eq!(first.name.as_deref(), Some("ads.example"));
    }

    /// The connection table of this PC can be read without administrator rights.
    #[test]
    fn this_pc_can_be_read() {
        let local = local_addresses();
        assert!(local.iter().any(|a| a.is_loopback()), "{:?}", local);
        let (conns, listeners) = tcp_connections();
        assert!(!listeners.is_empty());
        println!("{} connections, {} listening sockets", conns.len(), listeners.len());
        let w = NetWatch::new(Source::Polling);
        let mut p = Poller::default();
        p.poll(&w);
        p.poll(&w);
        println!("{} programs with connections", w.summaries(false, "").len());
    }
}
