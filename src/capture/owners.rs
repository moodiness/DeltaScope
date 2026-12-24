//! Evidence is tied to a socket tuple, a process lifetime and an observation time.
//! Resolve all competing owners before applying the selection, including other programs.
use super::*;
use std::net::SocketAddr;

type Sockets = (u64, Vec<(Tuple, u32)>, Vec<(SocketAddr, u32)>);
#[derive(Default)]
pub struct Owners {
    exact: HashMap<Tuple, Vec<Evidence>>,
    udp: HashMap<u16, Vec<(SocketAddr, Evidence)>>,
    sockets: VecDeque<Sockets>,
    closes: HashMap<(Id, Tuple), Vec<u64>>,
}
#[derive(Copy, Clone)]
struct Evidence {
    id: Id,
    before: u64,
    after: u64,
    trace: bool,
}
#[derive(Copy, Clone, Debug)]
pub struct Owner {
    pub id: Id,
    pub incoming: bool,
    pub confidence: Confidence,
}
impl Owners {
    pub fn refresh(&mut self, shared: &Shared, now: u64) {
        let tcp = crate::netwatch::tcp_connections()
            .0
            .into_iter()
            .map(|(a, b, pid)| (Tuple { local: a.into(), remote: b.into(), udp: false }, pid))
            .collect();
        let udp = [2, 23]
            .into_iter()
            .flat_map(|af| crate::scan::system::socket_table(false, af))
            .filter_map(|(a, p, pid)| format!("{a}:{p}").parse().ok().map(|addr| (addr, pid)))
            .collect();
        self.sockets.push_back((now, tcp, udp));
        while self.sockets.front().is_some_and(|s| s.0 + 30_000_000 < now) {
            self.sockets.pop_front();
        }
        self.exact.clear();
        self.udp.clear();
        self.closes.clear();
        let s = shared.lock().unwrap();
        for (t, rows, udp) in &self.sockets {
            let record = |pid| s.at(pid, *t).map(|i| Evidence { id: s.processes[i].id, before: *t, after: *t, trace: false });
            for &(pair, pid) in rows {
                if let Some(e) = record(pid) {
                    Self::merge(self.exact.entry(pair).or_default(), e);
                }
            }
            for &(addr, pid) in udp {
                if let Some(e) = record(pid) {
                    self.udp.entry(addr.port()).or_default().push((addr, e));
                }
            }
        }
        if s.traced {
            for p in &s.processes {
                for e in p.events.iter().rev().take_while(|e| e.utc + 40_000_000 >= now) {
                    match e.kind {
                        Kind::Net { tuple, .. } => Self::merge(
                            self.exact.entry(tuple).or_default(),
                            Evidence { id: p.id, before: e.utc, after: e.utc, trace: true },
                        ),
                        Kind::Disconnect(tuple) => self.closes.entry((p.id, tuple)).or_default().push(e.utc),
                        _ => {}
                    }
                }
            }
        }
    }
    fn merge(entries: &mut Vec<Evidence>, v: Evidence) {
        if let Some(e) = entries
            .iter_mut()
            .find(|e| e.id == v.id && e.trace == v.trace && e.before <= v.after + 3_000_000 && e.after + 3_000_000 >= v.before)
        {
            e.before = e.before.min(v.before);
            e.after = e.after.max(v.after);
        } else {
            entries.push(v)
        }
    }
    pub fn resolve(&self, s: &Session, pair: Tuple, utc: u64, opt: &Options, control: bool) -> Result<Owner, Confidence> {
        let mut winner = None;
        for (t, incoming) in [(pair, false), (pair.reversed(), true)] {
            if opt.filter.incoming.is_some_and(|v| v != incoming) || !opt.filter.matches(t, u32::MAX) {
                continue;
            }
            let mut owners = Vec::<(Id, bool)>::new();
            let mut add = |v: &Evidence| {
                let distance = v.before.saturating_sub(utc).max(utc.saturating_sub(v.after));
                if distance > if v.trace { 2_500_000 } else { 1_500_000 } || !s.get(v.id).is_some_and(|p| p.contains(utc)) {
                    return;
                }
                let strong = (v.trace && distance <= 1_500_000) || (!t.udp && v.before <= utc && utc <= v.after && v.before < v.after);
                if let Some((_, confirmed)) = owners.iter_mut().find(|o| o.0 == v.id) {
                    *confirmed |= strong
                } else {
                    owners.push((v.id, strong))
                }
            };
            if let Some(entries) = self.exact.get(&t) {
                for v in entries {
                    add(v);
                }
            }
            if t.udp {
                if let Some(entries) = self.udp.get(&t.local.port()) {
                    for (addr, v) in entries {
                        if addr.ip() == t.local.ip() || addr.ip().is_unspecified() && addr.is_ipv4() == t.local.is_ipv4() {
                            add(v)
                        }
                    }
                }
            }
            if owners.len() > 1 {
                return Err(Confidence::Ambiguous);
            }
            let Some(&(id, strong)) = owners.first() else { continue };
            if s.get(id).is_none_or(|p| p.provisional) || !opt.includes(s, id) {
                continue;
            }
            if winner.is_some() {
                return Err(Confidence::Ambiguous);
            }
            // The final FIN and ACK often follow a long idle period. A matching ETW
            // disconnect can corroborate an otherwise unique socket observation.
            // Never use the close alone to select an owner or retain payload bytes.
            let close = control
                && !t.udp
                && [t, t.reversed()]
                    .iter()
                    .any(|pair| self.closes.get(&(id, *pair)).is_some_and(|times| times.iter().any(|&v| v.abs_diff(utc) <= 1_500_000)));
            winner = Some(Owner { id, incoming, confidence: if strong || close { Confidence::Confirmed } else { Confidence::Probable } });
        }
        winner.ok_or(Confidence::Unknown)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_and_reused_sockets() {
        let mut s = Session::default();
        for (pid, created, exit) in [(7, 1, Some(90)), (7, 100, None), (8, 1, None)] {
            s.processes.push(crate::activity::Process { id: Id { pid, created }, exit, ..Default::default() });
        }
        s.rebuild();
        let t = Tuple { local: "127.0.0.1:8000".parse().unwrap(), remote: "127.0.0.1:4000".parse().unwrap(), udp: true };
        let mut owners = Owners::default();
        let opt = Options { targets: vec![s.processes[1].id], ..Default::default() };
        for p in &s.processes[..2] {
            owners.exact.entry(t).or_default().push(Evidence { id: p.id, before: 80, after: 120, trace: true });
        }
        assert_eq!(owners.resolve(&s, t, 85, &opt, false).unwrap_err(), Confidence::Unknown);
        assert_eq!(owners.resolve(&s, t, 110, &opt, false).unwrap().id.created, 100);
        owners.udp.entry(8000).or_default().push((t.local, Evidence { id: s.processes[2].id, before: 100, after: 120, trace: false }));
        assert_eq!(owners.resolve(&s, t, 110, &opt, false).unwrap_err(), Confidence::Ambiguous);
    }

    #[test]
    fn delayed_trace_retries_without_writing_unconfirmed_payload() {
        let p = super::super::tests::frame(true, false, 0, b"example");
        let t = Frame::parse(&p.data, p.link).unwrap().pair;
        let id = Id { pid: 7, created: p.utc - 100 };
        let mut s = Session::default();
        s.processes.push(crate::activity::Process { id, ..Default::default() });
        s.rebuild();
        let mut r =
            Report { options: Options { targets: vec![id], mode: Mode::Full, consent: true, ..Default::default() }, ..Default::default() };
        let mut owners = Owners::default();
        let weak = Evidence { id, before: p.utc, after: p.utc, trace: false };
        owners.exact.insert(t, vec![weak]);
        let mut state = State::default();
        let dir = super::super::tests::scratch();
        let mut writer = pcapng::Writer::new(dir.clone(), "Test".into(), 262144, false);
        assert!(trace_pending(p.utc, p.utc + 15_000_000, Some(p.utc - 1)));
        assert!(!trace_pending(p.utc, p.utc + 15_000_000, Some(p.utc + 2_000_000)));
        assert_eq!(state.packet(&mut r, &mut writer, &s, &owners, &p, true).unwrap(), PacketResult::WaitForTrace);
        assert!(r.flows.is_empty() && r.stats.omitted == 0 && writer.parts.is_empty());
        assert_eq!(state.packet(&mut r, &mut writer, &s, &owners, &p, false).unwrap(), PacketResult::Consumed);
        assert!(r.flows.is_empty() && r.stats.omitted == 1 && writer.parts.is_empty());
        owners.exact.insert(t, vec![Evidence { trace: true, ..weak }]);
        assert_eq!(state.packet(&mut r, &mut writer, &s, &owners, &p, true).unwrap(), PacketResult::Consumed);
        assert_eq!(r.stats.packets, 1);
        writer.close().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn close_only_confirms_control_frames_from_one_observed_owner() {
        let id = Id { pid: 42, created: 1 };
        let t = Tuple { local: "127.0.0.1:31000".parse().unwrap(), remote: "127.0.0.1:42000".parse().unwrap(), udp: false };
        let mut s = Session::default();
        s.processes.push(crate::activity::Process { id, ..Default::default() });
        s.rebuild();
        let options = Options { targets: vec![id], ..Default::default() };
        let mut owners = Owners::default();
        owners.closes.insert((id, t), vec![10_000_000]);
        assert_eq!(owners.resolve(&s, t, 10_000_000, &options, true).unwrap_err(), Confidence::Unknown);
        owners.exact.insert(t, vec![Evidence { id, before: 9_800_000, after: 9_800_000, trace: false }]);
        assert_eq!(owners.resolve(&s, t, 10_000_000, &options, false).unwrap().confidence, Confidence::Probable);
        let incoming = owners.resolve(&s, t.reversed(), 10_000_000, &options, true).unwrap();
        assert!(incoming.incoming && incoming.confidence == Confidence::Confirmed);
        owners.closes.insert((id, t), vec![7_000_000]);
        assert_eq!(owners.resolve(&s, t, 10_000_000, &options, true).unwrap().confidence, Confidence::Probable);
    }
}
