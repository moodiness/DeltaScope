//! Event-time operations. ETW batches can trail a poll or process exit by seconds.
use super::*;
use windows_sys::Win32::System::Memory::MEM_IMAGE;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Period {
    pub frame_received: u64,
    pub frame_sent: u64,
    pub observed_unique_tcp: u64,
    pub from: u64,
    pub to: u64,
    pub received: u64,
    pub sent: u64,
    pub private_before: Option<u64>,
    pub private_after: Option<u64>,
    pub peak_private: Option<u64>,
    pub private_delta: Option<i64>,
    pub working_delta: Option<i64>,
    pub writes: u64,
    pub created: u64,
    pub deleted: u64,
    pub modules: u64,
    pub children: u64,
    pub first_rx: Option<u64>,
    pub file: Option<u64>,
    pub executable: Option<u64>,
    pub child: Option<Id>,
    pub peer: Option<u32>,
}
fn has_address(list: &str, ip: std::net::IpAddr) -> bool {
    list.split([';', ' ']).filter_map(|s| s.parse::<std::net::IpAddr>().ok()).any(|v| v.to_canonical() == ip.to_canonical())
}
impl Sample {
    fn absorb_earlier(&mut self, old: &Sample) {
        self.span += old.span;
        self.high_private = self.high_private.max(old.high_private);
        self.high_working = self.high_working.max(old.high_working);
        self.high_exec = self.high_exec.max(old.high_exec);
        self.down += old.down;
        self.up += old.up;
        self.peak.absorb(&old.peak);
        if let (Some(a), Some(b)) = (&mut self.io_delta, &old.io_delta) {
            a.read += b.read;
            a.write += b.write;
            a.other += b.other;
            a.read_ops += b.read_ops;
            a.write_ops += b.write_ops;
        } else {
            self.io_delta = None;
        }
        self.private_delta = self.private_delta.zip(old.private_delta).map(|(a, b)| a + b);
        self.working_delta = self.working_delta.zip(old.working_delta).map(|(a, b)| a + b);
    }
}
impl Process {
    pub fn sample(&mut self, mut s: Sample, cap: usize) {
        if let Some(last) = self.samples.back() {
            if last.ms >= s.ms {
                return;
            }
            let dt = s.ms - last.ms;
            if let Some((old, new)) = last.io.as_ref().zip(s.io.as_ref()) {
                s.io_delta = new.delta(old);
                if let Some(d) = &s.io_delta {
                    s.rates.read = Some(rate(d.read, dt));
                    s.rates.write = Some(rate(d.write, dt));
                } else {
                    self.totals.missed += 1;
                }
            }
            if let (Some(a), Some(b)) = (&last.mem, &s.mem) {
                s.private_delta = Some(b.private as i64 - a.private as i64);
                s.working_delta = Some(b.working as i64 - a.working as i64);
            }
            for e in self.events.iter().rev().take_while(|e| e.ms > last.ms) {
                if e.ms <= s.ms && matches!(e.kind, Kind::Net { .. } | Kind::Packets { primary: true, .. }) {
                    s.down += e.bytes;
                    s.up += e.sent;
                }
            }
            s.rates.download = rate(s.down, dt);
            s.rates.upload = rate(s.up, dt);
        }
        let t = &mut self.totals;
        if let Some(m) = &s.mem {
            s.high_private = Some(m.private);
            s.high_working = Some(m.working);
            let initial = self.initial.get_or_insert_with(|| m.clone());
            t.peak_private = t.peak_private.max(s.high_private);
            t.peak_working = t.peak_working.max(s.high_working);
            t.max_increase = Some(t.peak_private.unwrap_or(0) as i64 - initial.private as i64);
        }
        s.span = 1;
        s.peak = s.rates.clone();
        s.high_exec = s.exec_private;
        t.peaks.absorb(&s.peak);
        self.samples.push_back(s);
        self.compact(cap);
        self.dirty = true;
    }
    // Merge adjacent older buckets, keeping the endpoints and a separate upper envelope for every signal.
    fn compact(&mut self, cap: usize) {
        if self.samples.len() <= cap {
            return;
        }
        let mut next = VecDeque::with_capacity(cap);
        let boundary = self.samples.len() / 2;
        for i in 0..self.samples.len() {
            let mut s = self.samples.pop_front().unwrap();
            if i >= 2 && i <= boundary && i % 2 == 0 {
                s.absorb_earlier(&next.pop_back().unwrap());
                self.totals.compacted += 1;
            }
            next.push_back(s);
        }
        self.samples = next;
    }
    fn late_network(&mut self, e: &Event) {
        let at = self.samples.partition_point(|s| s.ms < e.ms);
        let prev = if at == 0 { self.first } else { self.samples[at - 1].ms };
        if let Some(s) = self.samples.get_mut(at) {
            s.down += e.bytes;
            s.up += e.sent;
            let dt = s.ms.saturating_sub(prev);
            if dt > 0 {
                s.rates.download = rate(s.down, dt);
                s.rates.upload = rate(s.up, dt);
                s.peak.absorb(&s.rates);
                self.totals.peaks.absorb(&s.peak);
            }
        }
    }
    pub fn event(&mut self, e: Event, cap: usize) {
        use Kind::*;
        self.dirty = true;
        match &e.kind {
            Packets { primary, .. } => {
                self.totals.frames += e.count as u64;
                if *primary {
                    self.late_network(&e);
                    self.totals.received += e.bytes;
                    self.totals.sent += e.sent;
                }
            }
            Dns { name, addresses } => {
                for dest in &mut self.destinations {
                    if has_address(addresses, dest.remote.ip()) {
                        dest.host = Some(name.clone());
                    }
                }
            }
            Net { tuple, connect, .. } => {
                let key = (tuple.remote, tuple.udp);
                let found = self.destinations.binary_search_by_key(&key, |d| (d.remote, d.udp));
                let at = match found {
                    Ok(i) => Some(i),
                    Err(i) if self.destinations.len() < 512 => {
                        let host = self.events.iter().rev().find_map(|e| match &e.kind {
                            Dns { name, addresses } if has_address(addresses, tuple.remote.ip()) => Some(name.clone()),
                            _ => None,
                        });
                        self.destinations.insert(
                            i,
                            Destination {
                                remote: tuple.remote,
                                udp: tuple.udp,
                                first: e.utc,
                                last: e.utc,
                                connections: 0,
                                received: 0,
                                sent: 0,
                                host,
                            },
                        );
                        Some(i)
                    }
                    Err(_) => {
                        self.totals.missed += 1;
                        None
                    }
                };
                if let Some(i) = at {
                    let d = &mut self.destinations[i];
                    d.first = d.first.min(e.utc);
                    d.last = d.last.max(e.utc);
                    d.connections += u64::from(*connect);
                    d.received += e.bytes;
                    d.sent += e.sent;
                }
                self.late_network(&e);
                let t = &mut self.totals;
                t.received += e.bytes;
                t.sent += e.sent;
                if *connect {
                    t.connections += 1;
                    t.first_connection = Some(t.first_connection.unwrap_or(e.utc).min(e.utc));
                    t.last_connection = t.last_connection.max(Some(e.utc));
                }
            }
            Identifier(a) => {
                self.totals.identifier_events += 1;
                self.totals.identifier_denied += u64::from(a.outcome == crate::id_access::Outcome::Denied);
            }
            Read(_) => self.totals.read += e.bytes,
            Write(_) => self.totals.written += e.bytes,
            Create(_) => self.totals.created += 1,
            Delete(_) => self.totals.deleted += 1,
            Exit => self.exit = Some(e.utc),
            Gap(_) => self.totals.missed += 1,
            _ => {}
        }
        let i = self.events.partition_point(|v| v.utc <= e.utc);
        // Keep exact flow/path and direction. Do not combine creates, deletes or connection starts.
        if matches!(e.kind, Read(_) | Write(_) | Net { connect: false, .. }) {
            for j in (i.saturating_sub(12)..i).rev() {
                let old = &mut self.events[j];
                if old.ms / 100 != e.ms / 100 {
                    break;
                }
                if matches!((&old.kind,&e.kind),(Write(a),Write(b))|(Read(a),Read(b)) if a==b)
                    || matches!((&old.kind,&e.kind),(Net{tuple:a,connect:false,incoming:x},Net{tuple:b,connect:false,incoming:y}) if a==b&&x==y)
                {
                    old.bytes += e.bytes;
                    old.sent += e.sent;
                    old.count += 1;
                    return;
                }
                if matches!(old.kind, Create(_) | Delete(_) | Identifier(_)) {
                    break;
                }
            }
        }
        let check = matches!(e.kind, Create(_) | Write(_) | Delete(_));
        self.events.insert(i, e);
        if check {
            let path = match &self.events[i].kind {
                Create(p) | Write(p) | Delete(p) => p,
                _ => unreachable!(),
            };
            if !path.is_empty() && (matches!(self.events[i].kind, Delete(_)) || i + 1 < self.events.len()) {
                let mut created = false;
                let mut written = false;
                for (j, ev) in self.events.iter().enumerate() {
                    match &ev.kind {
                        Create(p) if p.eq_ignore_ascii_case(path) => {
                            created = true;
                            written = false;
                        }
                        Write(p) if p.eq_ignore_ascii_case(path) && created => written = true,
                        Delete(p) if p.eq_ignore_ascii_case(path) => {
                            if written && j >= i && !self.findings.iter().any(|f| f.utc == ev.utc && f.explanation.ends_with(path)) {
                                self.totals.temporary += 1;
                                let detail = format!("Create, write and delete were observed for {path}");
                                let ms = ev.ms;
                                let utc = ev.utc;
                                self.add(ms, utc, "Temporary file activity", &detail, Some(30000), None, "High");
                                break;
                            }
                            created = false;
                            written = false;
                        }
                        _ => {}
                    }
                }
            }
        }
        while self.events.len() > cap {
            // Reserve a small part of the existing budget for sparse ID observations.
            // A burst of unrelated I/O must not erase the entire identifier history.
            let remove = self
                .events
                .iter()
                .take((cap / 5).min(32) + 1)
                .position(|v| !matches!(v.kind, Identifier(_)))
                .unwrap_or(0);
            self.events.remove(remove);
            self.totals.removed_events += 1;
        }
    }
    pub fn period(&self, from: u64, to: u64) -> Period {
        let mut r = Period { from, to, ..Default::default() };
        let lo = self.samples.partition_point(|s| s.ms <= from).saturating_sub(1);
        let hi = self.samples.partition_point(|s| s.ms <= to);
        if hi > lo {
            let a = self.samples[lo].mem.as_ref();
            let b = self.samples[hi - 1].mem.as_ref();
            r.private_before = a.map(|m| m.private);
            r.private_after = b.map(|m| m.private);
            r.peak_private = self.samples.range(lo..hi).filter_map(|s| s.high_private).max();
            r.private_delta = a.zip(b).map(|(a, b)| b.private as i64 - a.private as i64);
            r.working_delta = a.zip(b).map(|(a, b)| b.working as i64 - a.working as i64);
        }
        let lo = self.events.partition_point(|e| e.ms < from);
        for e in self.events.iter().skip(lo).take_while(|e| e.ms <= to) {
            match e.kind {
                Kind::Packets { primary, unique, .. } => {
                    r.frame_received += e.bytes;
                    r.frame_sent += e.sent;
                    r.observed_unique_tcp += unique;
                    if primary {
                        r.received += e.bytes;
                        r.sent += e.sent;
                    }
                    if e.bytes > 0 {
                        r.first_rx.get_or_insert(e.ms);
                    }
                }
                Kind::Net { .. } => {
                    r.received += e.bytes;
                    r.sent += e.sent;
                    if e.bytes > 0 {
                        r.first_rx.get_or_insert(e.ms);
                    }
                }
                Kind::WatchedFile { ref action, .. } if matches!(action.as_str(), "Modified" | "Added") && r.first_rx.is_some() => {
                    r.file = Some(e.ms)
                }
                Kind::Write(_) => {
                    r.writes += e.bytes;
                    if r.first_rx.is_some() {
                        r.file = Some(e.ms)
                    }
                }
                Kind::Create(_) => {
                    r.created += 1;
                    if r.first_rx.is_some() {
                        r.file = Some(e.ms)
                    }
                }
                Kind::Delete(_) => r.deleted += 1,
                Kind::Module(_) => r.modules += 1,
                Kind::Child(id) => {
                    r.children += 1;
                    if r.first_rx.is_some() {
                        r.child = Some(id)
                    }
                }
                Kind::Thread { peer, .. } => r.peer = Some(peer),
                Kind::Region { before, after: Some(a) }
                    if a.executable() && a.kind != MEM_IMAGE && before.is_none_or(|b| !b.executable()) && r.first_rx.is_some() =>
                {
                    r.executable = Some(e.ms)
                }
                _ => {}
            }
        }
        r
    }
    #[allow(clippy::too_many_arguments)]
    fn add(&mut self, ms: u64, utc: u64, title: &str, why: &str, window: Option<u64>, related: Option<Id>, confidence: &str) {
        let period = self.period(window.map_or(self.first, |d| ms.saturating_sub(d)), ms);
        self.record(ms, utc, title, why, window, related, confidence, period);
    }
    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        ms: u64,
        utc: u64,
        title: &str,
        why: &str,
        window: Option<u64>,
        related: Option<Id>,
        confidence: &str,
        period: Period,
    ) {
        let mut sources: Vec<_> = self
            .events
            .iter()
            .rev()
            .filter(|e| e.ms >= period.from && e.ms <= ms && !matches!(e.kind, Kind::Read(_) | Kind::Module(_)))
            .take(12)
            .map(|e| e.utc)
            .collect();
        if let Some(s) = self.samples.iter().rev().find(|s| s.ms <= ms) {
            sources.push(s.utc);
        }
        if let Some(s) = self.samples.iter().find(|s| s.ms >= period.from) {
            sources.push(s.utc);
        }
        let id = format!("{}-{}-{}-{}-{}", self.id.pid, self.id.created, utc, window.unwrap_or(0), title.replace(' ', "_"));
        let mut limitations = LIMIT.to_owned();
        if self.totals.removed_events > 0 || self.totals.missed > 0 || self.issue.is_some() {
            limitations.push_str(" Partial process coverage.");
        }
        let f = Finding {
            related_period: None,
            id,
            ms,
            utc,
            process: self.id,
            name: self.name.clone(),
            related,
            window_ms: window,
            title: title.into(),
            confidence: confidence.into(),
            explanation: why.into(),
            limitations,
            period,
            sources,
        };
        if let Some(old) = self.findings.iter_mut().rev().find(|old| {
            old.title == title
                && old.window_ms == window
                && old.related == related
                && ms.abs_diff(old.ms) <= window.unwrap_or(u64::MAX)
                && title != "Temporary file activity"
        }) {
            *old = f;
            return;
        }
        if self.findings.len() >= 128 {
            self.findings.remove(0);
        }
        self.findings.push(f);
    }
    /// Event time wins over delivery order. Keep the latest pair per window,
    /// with the actual two source times even on a busy process.
    fn identifier_network(&mut self, window: u64) {
        use crate::id_access::{Outcome, Source};
        const TITLE: &str = "Identifier request followed by outbound activity";
        if self.provisional || self.totals.identifier_events == 0 || (self.totals.sent == 0 && self.totals.connections == 0) {
            return;
        }
        let mut next = None;
        for e in self.events.iter().rev() {
            match &e.kind {
                Kind::Net {
                    tuple,
                    connect,
                    incoming: false,
                } if *connect || e.sent > 0 => {
                    next = Some((e.utc, e.ms, tuple, *connect));
                }
                Kind::Identifier(a)
                    if matches!(a.outcome, Outcome::Success | Outcome::Requested)
                        && !matches!(a.source, Source::Enumeration | Source::Multiple | Source::KeyOpen | Source::FileOpen) =>
                {
                    let Some((utc, ms, tuple, connect)) = next else { continue };
                    if utc <= e.utc || utc - e.utc > window * 10000 {
                        continue;
                    }
                    let (start, source) = (e.ms, e.utc);
                    if self.findings.iter().rev().any(|f| {
                        f.title == TITLE
                            && f.window_ms == Some(window)
                            && (f.utc > utc || (f.utc == utc && f.sources.first() == Some(&source)))
                    }) {
                        return;
                    }
                    let activity = if connect { "outbound connection" } else { "outbound transfer" };
                    let why = format!(
                        "{} • {}. {} ms later the same process had an {activity} to {} ({}). Timing alone cannot establish what was sent.",
                        a.label,
                        a.description(),
                        (utc - source) / 10000,
                        tuple.remote,
                        tuple.protocol()
                    );
                    self.record(ms, utc, TITLE, &why, Some(window), None, "Low", self.period(start, ms));
                    if let Some(f) = self
                        .findings
                        .iter_mut()
                        .rev()
                        .find(|f| f.title == TITLE && f.utc == utc && f.window_ms == Some(window))
                    {
                        f.sources = vec![source, utc];
                    }
                    return;
                }
                _ => {}
            }
        }
    }

    fn analyze(&mut self, origin: u64, now: u64, c: &Config, files: bool, network: bool, peers: &HashMap<u32, Vec<(Id, Option<u64>)>>) {
        if network && c.identifiers {
            self.identifier_network(c.id_window_ms.clamp(1000, 30000));
        }
        let end = self.exit.unwrap_or(origin + now * 10000);
        let ms = end.saturating_sub(origin) / 10000;
        if self.totals.received > 0
            || self.exit.is_some()
            || self.events.iter().rev().take(32).any(|e| matches!(e.kind, Kind::Thread { .. }))
        {
            for w in [Some(1000), Some(5000), Some(10000), Some(30000), None] {
                let from = w.map_or(self.first, |d| ms.saturating_sub(d));
                let mut r = self.period(from, ms);
                if w.is_none() {
                    r.received = self.totals.received;
                    r.sent = self.totals.sent;
                    r.writes = self.totals.written;
                }
                let growth = r.private_delta.is_some_and(|d| d >= c.growth as i64);
                let large = r.received >= c.transfer && r.received > 0;
                let exited = self.exit.is_some();
                let mut push = |title: &str, why: &str, peer, level: &str| self.record(ms, end, title, why, w, peer, level, r.clone());
                if large {
                    push(
                        "Large network transfer",
                        "Received bytes crossed the configured threshold. Transport volume can exceed unique content size.",
                        None,
                        "High",
                    );
                    if growth {
                        push(
                            "Transfer and memory growth",
                            "Private memory increased within the transfer window. The use of the received data is unknown.",
                            None,
                            "Medium",
                        );
                    }
                    if files && r.writes.saturating_mul(100) <= r.received.saturating_mul(c.max_write_percent) {
                        push("Limited observed file writes","No comparable volume of file writes was observed. Caching, missing events and other processes can affect this result.",None,"Low");
                    }
                    if exited {
                        push("Transfer before exit", "The process ended after receiving a large transfer.", None, "Medium");
                    }
                }
                if r.file.is_some() {
                    push("Transfer then file activity", "A create or write followed incoming traffic.", None, "Medium");
                }
                if r.executable.is_some() {
                    push(
                        "Transfer then executable memory",
                        "Executable pages without an image appeared after network activity. Review JIT and browser behavior.",
                        None,
                        "Low",
                    );
                }
                if let Some(child) = r.child {
                    push("Transfer then child process", "A process started a child after receiving data.", Some(child), "Medium");
                }
                if growth && exited {
                    push("Memory growth before exit", "Private memory grew before the last observation of this process.", None, "Medium");
                }
                if let Some(pid) = r.peer {
                    let when =
                        self.events.iter().rev().find(|e| matches!(e.kind,Kind::Thread{peer,..} if peer==pid)).map_or(end, |e| e.utc);
                    let peer = peers
                        .get(&pid)
                        .and_then(|v| v.iter().find(|(id, exit)| id.created <= when && exit.is_none_or(|t| t >= when)))
                        .map(|x| x.0);
                    self.record(
                        ms,
                        end,
                        "Cross-process activity",
                        &format!("Thread interaction with PID {pid}. Compare both process timelines for memory and network changes."),
                        w,
                        peer,
                        "Medium",
                        r,
                    );
                }
            }
        }
        if self.exit.is_some() {
            let t = &self.totals;
            let mut points = vec![];
            for f in &self.findings {
                if !points.contains(&f.title.as_str()) {
                    points.push(f.title.as_str())
                }
            }
            let show = |v: Option<u64>| v.map_or("unavailable".into(), |x| format!("{x} B"));
            self.summary=format!(
                "{} • PID {} • {:.2} s\nPrivate memory • initial {} • observed peak {} • maximum increase {}\nNetwork • ↓ {} ↑ {} • {} connections\nObserved file writes • {} • {} temporary • {} deleted\n{}\n{}",
                self.name,self.id.pid,self.duration(origin,now)as f64/1000.,
                show(self.initial.as_ref().map(|m|m.private)),show(t.peak_private),show(t.max_increase.map(|x|x as u64)),
                show(network.then_some(t.received)),show(network.then_some(t.sent)),
                if c.network{t.connections.to_string()}else{"unavailable".into()},
                if files{show(Some(t.written))}else{"incomplete".into()},
                t.temporary,t.deleted,points.join(" • "),LIMIT);
            if t.identifier_events > 0 {
                self.summary.push_str(&format!(
                    "\nIdentifier observations • {} total • {} denied",
                    t.identifier_events, t.identifier_denied
                ));
            }
            if !self.destinations.is_empty() {
                let mut top = self.destinations.iter().collect::<Vec<_>>();
                let hosts = top.iter().map(|d| d.remote.ip()).collect::<std::collections::HashSet<_>>();
                self.summary.push_str(&format!("\n{} remote IPs observed • busiest destinations", hosts.len()));
                top.sort_by_key(|v| std::cmp::Reverse(v.received.saturating_add(v.sent)));
                for d in top.iter().take(6) {
                    self.summary.push_str(&format!("\n{}", d.label(network)));
                }
            }
        }
        self.dirty = false;
    }
}
impl Session {
    pub fn analyze(&mut self) {
        let mut peers: HashMap<u32, Vec<(Id, Option<u64>)>> = HashMap::new();
        for p in &self.processes {
            peers.entry(p.id.pid).or_default().push((p.id, p.exit));
        }
        let files = self.traced && self.config.files && self.lost == (0, 0) && self.dropped == 0;
        let mut related = vec![];
        for (i, p) in self.processes.iter_mut().enumerate() {
            if !p.dirty {
                continue;
            }
            p.analyze(
                self.origin_utc,
                self.elapsed_ms,
                &self.config,
                files,
                (self.traced || p.totals.frames > 0) && self.config.network,
                &peers,
            );
            for (j, f) in p.findings.iter_mut().enumerate() {
                if let Some(id) = f.related.filter(|_| f.related_period.is_none()) {
                    related.push((i, j, id, f.period.from, f.period.to));
                }
                if !files && !f.limitations.contains("File attribution incomplete") {
                    f.limitations.push_str(" File attribution incomplete or disabled.");
                }
            }
        }
        for (i, j, id, from, to) in related {
            if let Some(p) = self.get(id) {
                let period = p.period(from, to);
                self.processes[i].findings[j].related_period = Some(period);
            }
        }
    }
    pub fn ingest(&mut self, pid: u32, mut e: Event) {
        if e.utc < self.origin_utc {
            return;
        }
        e.ms = (e.utc - self.origin_utc) / 10000;
        let cap = self.limits().1;
        let i = if let Kind::Start { created, parent, path } = &e.kind {
            let birth = if *created == 0 { e.utc } else { *created };
            let id = Id { pid, created: birth };
            if let Some(j) = self.at(*parent, birth) {
                self.processes[j].event(Event { kind: Kind::Child(id), ..e.clone() }, cap);
            }
            self.ensure(id, *parent, path.clone(), *created == 0)
        } else if matches!(e.kind, Kind::Exit) {
            // GetProcessTimes can report exit slightly before the ETW stop timestamp.
            // A delayed stop must never create a second, empty instance.
            self.at(pid, e.utc).or_else(|| {
                self.index
                    .get(&pid)?
                    .iter()
                    .copied()
                    .filter(|&i| self.processes[i].exit.is_some_and(|t| t <= e.utc && e.utc - t < 10_000_000))
                    .max_by_key(|&i| self.processes[i].id.created)
            })
        } else {
            self.at(pid, e.utc).or_else(|| {
                if self
                    .index
                    .get(&pid)
                    .is_some_and(|v| v.iter().any(|&i| self.processes[i].exit.is_some_and(|t| t <= e.utc && e.utc - t < 500_000)))
                {
                    self.dropped += 1;
                    None
                } else {
                    self.ensure(Id { pid, created: e.utc }, 0, String::new(), true)
                }
            })
        };
        if let Some(i) = i {
            self.processes[i].event(e, cap);
        }
    }
}
