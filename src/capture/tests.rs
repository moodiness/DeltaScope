use super::export::Scope;
use super::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

#[test]
#[ignore = "Explicit Windows loopback probe, retains no packets"]
fn pktmon_loopback() {
    let (mut list, _) = interfaces();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    let mut count = 0;
    // Prefer the dedicated localhost adapter when present.
    list.sort_by_key(|i| !i.key.eq_ignore_ascii_case(r"\Device\NPF_Loopback"));
    for iface in list {
        let (tx, rx) = bounded(4096);
        let sink = Arc::new(Sink {
            tx,
            headers: Some(1024),
            filter: Filter { local: Some(addr.ip()), remote: Some(addr.ip()), remote_port: Some(addr.port()), ..Default::default() },
            pool: bounded(1).1,
            stop: Default::default(),
            pause: Default::default(),
            loss: Default::default(),
            unknown: Default::default(),
            bytes: Default::default(),
            failed: Default::default(),
            backend_drops: Default::default(),
        });
        let s = sink.clone();
        let key = iface.key.clone();
        let task = thread::spawn(move || backend::run(&iface, &s));
        thread::sleep(Duration::from_millis(350));
        let mut a = TcpStream::connect(addr).unwrap();
        let (mut b, _) = server.accept().unwrap();
        a.write_all(b"DeltaScope controlled loopback").unwrap();
        b.read_exact(&mut [0u8; 30]).unwrap();
        drop(a);
        drop(b);
        thread::sleep(Duration::from_millis(250));
        sink.stop.store(true, Relaxed);
        let result = task.join().unwrap();
        println!("{key} {result:?} matched {} frames, unsupported {}", rx.len(), sink.unknown.load(Relaxed));
        count += rx.len();
        if count > 0 {
            break;
        }
    }
    assert!(count > 0, "No matching loopback packets from these components");
}

pub(super) fn frame(ipv6: bool, udp: bool, seq: u32, body: &[u8]) -> Packet {
    let mut b = if ipv6 { vec![0u8; 40] } else { vec![0u8; 20] };
    let l4 = if udp { 8 } else { 20 };
    let n = l4 + body.len();
    let proto = if udp { 17 } else { 6 };
    if ipv6 {
        b[0] = 0x60;
        b[4..6].copy_from_slice(&(n as u16).to_be_bytes());
        b[6] = proto;
        b[7] = 64;
        b[23] = 1;
        b[39] = 1;
    } else {
        b[0] = 0x45;
        b[2..4].copy_from_slice(&((20 + n) as u16).to_be_bytes());
        b[8] = 64;
        b[9] = proto;
        b[12..20].copy_from_slice(&[127, 0, 0, 1, 127, 0, 0, 1]);
    }
    b.extend(30100u16.to_be_bytes());
    b.extend(40100u16.to_be_bytes());
    if udp {
        b.extend((n as u16).to_be_bytes());
        b.extend([0, 0]);
    } else {
        b.extend(seq.to_be_bytes());
        b.extend([0, 0, 0, 0, 0x50, 0x18, 0x20, 0, 0, 0, 0, 0]);
    }
    b.extend_from_slice(body);
    if !ipv6 {
        let mut eth = vec![0; 12];
        eth.extend([8, 0]);
        eth.extend(b);
        b = eth;
    }
    Packet {
        utc: UNIX_EPOCH_FT + 17_000_000_001_234_567 + seq as u64 * 10000,
        link: if ipv6 { 101 } else { 1 },
        len: b.len() as u32,
        data: b,
    }
}
pub(super) fn scratch() -> PathBuf {
    let path = std::env::temp_dir().join(format!("ds-pcap-test-{}-{:?}", win::filetime_now(), std::thread::current().id()));
    pcapng::private_folder(&path).unwrap();
    path
}
#[test]
fn transport_headers_and_partial_packets() {
    for ip in [false, true] {
        for udp in [false, true] {
            let p = frame(ip, udp, 44, b"payload");
            let f = Frame::parse(&p.data, p.link).unwrap();
            assert_eq!(f.end - f.header, 7);
            assert_eq!(f.pair.udp, udp);
            assert_eq!(f.pair.local.port(), 30100);
            for len in 0..f.header {
                assert!(Frame::parse(&p.data[..len], p.link).is_none());
            }
            assert!(Frame::parse(&p.data[..f.header], p.link).is_some());
        }
    }
}
#[test]
fn retransmit_partial_overlap_wrap_and_out_of_order() {
    let mut s = Segments::default();
    assert_eq!(s.insert(100, 50), Some(50));
    assert_eq!(s.insert(200, 20), Some(20));
    assert_eq!(s.gaps(), 1);
    assert_eq!(s.insert(125, 90), Some(50));
    assert_eq!(s.gaps(), 0);
    assert_eq!(s.insert(125, 90), Some(0));
    let mut wrap = Segments::default();
    assert_eq!(wrap.insert(u32::MAX - 4, 10), Some(10));
    assert_eq!(wrap.insert(1, 10), Some(6));
}
#[test]
fn protocols_need_evidence_and_discard_private_headers() {
    let mut f = Facts::default();
    f.observe(b"not TLS", false, 0);
    assert!(f.protocol.is_empty());
    f.observe(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\nSet-Cookie: fixture-private\r\n\r\nhello", false, 1);
    assert_eq!(f.observed_http_body, Some(5));
    assert_eq!(f.content_type.as_deref(), Some("text/plain"));
    assert!(!serde_json::to_string(&f).unwrap().contains("fixture-private"));
    f.observe(&[23, 3, 3, 0, 3, 0, 0, 0], false, 2);
    assert_eq!(f.protocol, "TLS");
    let dns = b"\x10\x02\x01\0\0\x01\0\0\0\0\0\0\x09localhost\0\0\x01\0\x01";
    f.observe(dns, true, 3);
    assert_eq!(f.protocol, "DNS");
    assert!(f.dns[0].1.contains("localhost"));
    f.observe(&[0xc0, 0, 0, 0, 1, 1, 1, 1, 2, 0, 0, 1], true, 4);
    assert!(f.protocol.starts_with("QUIC"));
}
#[test]
fn raw_capture_needs_consent_and_selection() {
    let mut o = Options { mode: Mode::Full, ..Default::default() };
    assert!(o.validate().is_err());
    o.consent = true;
    assert!(o.validate().is_err());
    o.mode = Mode::Metadata;
    assert!(o.validate().is_ok());
}
#[test]
fn bounded_queues_report_loss_and_pause() {
    let (tx, _rx) = bounded(1);
    let s = Sink {
        tx,
        headers: Some(1024),
        filter: Default::default(),
        pool: bounded(1).1,
        stop: Default::default(),
        pause: Default::default(),
        loss: Default::default(),
        backend_drops: Default::default(),
        unknown: Default::default(),
        failed: Default::default(),
        bytes: Default::default(),
    };
    let p = frame(false, false, 1, b"x");
    s.offer(p.utc, p.link, p.len, &p.data);
    s.offer(p.utc, p.link, p.len, &p.data);
    assert_eq!(s.loss.load(Relaxed), 1);
    assert_eq!(_rx.recv().unwrap().data.len(), 54);
    s.pause.store(true, Relaxed);
    s.offer(p.utc, p.link, p.len, &p.data);
    assert_eq!(s.loss.load(Relaxed), 1);
}
#[test]
fn pcapng_blocks_and_selective_export() {
    let dir = scratch();
    let mut w = pcapng::Writer::new(dir.clone(), "Controlled fixture".into(), 1000000, false);
    let got = frame(false, false, 1, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let dns = frame(true, true, 2, b"\x10\x02\x01\0\0\x01\0\0\0\0\0\0\x09localhost\0\0\x01\0\x01");
    let other = frame(false, false, 3, b"OTHER-FLOW");
    for (p, n, comment) in [
        (&got, got.data.len(), "flow=1 PID=11"),
        (&dns, dns.data.len(), "flow=2 PID=11"),
        (&other, other.data.len(), "flow=3 PID=12"),
        (&got, 54, "flow=1 PID=11"),
    ] {
        assert!(w.packet(p, n, comment).unwrap());
    }
    w.close().unwrap();
    let parts = Vec::from(w.parts.clone());
    let selected = dir.join("selected.pcapng");
    assert_eq!(pcapng::subset(&parts, &selected, |id, _| id != 3).unwrap(), 3);
    let data = std::fs::read(&selected).unwrap();
    assert!(!data.windows(10).any(|s| s == b"OTHER-FLOW"));
    assert!(data.windows(5).any(|v| v == b"hello"));
    let mut rest = data.as_slice();
    let mut kinds = vec![];
    let mut delivered = vec![];
    while !rest.is_empty() {
        let n = u32::from_le_bytes(rest[4..8].try_into().unwrap()) as usize;
        assert_eq!(n % 4, 0);
        assert_eq!(&rest[4..8], &rest[n - 4..n]);
        kinds.push(u32::from_le_bytes(rest[..4].try_into().unwrap()));
        if kinds.last() == Some(&5) {
            assert_eq!(u16::from_le_bytes(rest[20..22].try_into().unwrap()), 8);
            delivered.push(u64::from_le_bytes(rest[24..32].try_into().unwrap()));
        }
        rest = &rest[n..];
    }
    assert_eq!(kinds, [0x0a0d0d0a, 1, 6, 1, 6, 6, 5, 5]);
    assert_eq!(delivered, [2, 1]);
    let range = dir.join("range.pcapng");
    assert_eq!(pcapng::subset(&parts, &range, |_, utc| utc == dns.utc).unwrap(), 1);
    let bytes = std::fs::read(range).unwrap();
    assert!(bytes.windows(9).any(|s| s == b"localhost"));
    assert!(!bytes.windows(5).any(|s| s == b"hello"));
    if let Some(base) = std::env::var_os("DELTASCOPE_TEST_FIXTURES") {
        let base = PathBuf::from(base);
        std::fs::copy(&selected, base.join("selected.pcapng")).unwrap();
        std::fs::copy(&parts[0], base.join("complete.pcapng")).unwrap();
    }
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn quota_rotation_and_interrupted_tail() {
    for rotate in [false, true] {
        let dir = scratch();
        let mut w = pcapng::Writer::new(dir.clone(), "Test".into(), 2048, rotate);
        let mut written = 0;
        let p = frame(true, false, 0, &[0; 130]);
        for _ in 0..40 {
            if !w.packet(&p, p.data.len(), "flow=9 test").unwrap() {
                break;
            }
            written += 1;
        }
        w.close().unwrap();
        assert_eq!(written == 40, rotate);
        assert!(w.parts.len() <= 2);
        let size: u64 = w.parts.iter().map(|p| p.metadata().unwrap().len()).sum();
        assert!(size <= 2048);
        let mut f = std::fs::File::options().append(true).open(w.parts.back().unwrap()).unwrap();
        f.write_all(&[6, 0, 0, 0, 100, 0, 0, 0, 1]).unwrap();
        drop(f);
        assert!(pcapng::subset(&Vec::from(w.parts.clone()), &dir.join("survived.pcapng"), |_, _| true).unwrap() > 0);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn targeted_frames_flow_metrics_archive_and_anonymous_bundle() {
    // All packet bytes below are test fixtures. No capture provider is opened.
    for mode in [Mode::Full, Mode::Headers] {
        let first = frame(false, false, 100, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest");
        let mut unrelated = frame(false, false, 200, b"never-persist-this");
        unrelated.data[34..36].copy_from_slice(&31123u16.to_be_bytes());
        let target = Id { pid: 77, created: first.utc - 200000 };
        let other = Id { pid: 78, created: first.utc - 200000 };
        let shared = Arc::new(Mutex::new(Session {
            version: 1,
            origin_utc: first.utc - 1000000,
            elapsed_ms: 1000,
            traced: true,
            ..Default::default()
        }));
        {
            let mut s = shared.lock().unwrap();
            for (p, id) in [(&first, target), (&unrelated, other)] {
                s.processes.push(crate::activity::Process { id, path: format!("private-name-{}.exe", id.pid), ..Default::default() });
                s.rebuild();
                let tuple = Frame::parse(&p.data, p.link).unwrap().pair;
                s.ingest(
                    id.pid,
                    crate::activity::Event {
                        utc: p.utc,
                        ms: 0,
                        kind: Kind::Net { tuple, connect: false, incoming: false },
                        bytes: 0,
                        sent: 42,
                        count: 1,
                    },
                );
            }
        }
        let mut evidence = owners::Owners::default();
        evidence.refresh(&shared, first.utc + 3_000_000);
        let s = shared.lock().unwrap();
        let dir = scratch();
        let mut w = pcapng::Writer::new(dir.clone(), "fixture".into(), 1000000, false);
        let mut r = Report { options: Options { mode, targets: vec![target], consent: true, ..Default::default() }, ..Default::default() };
        let mut state = State::default();
        for p in [&unrelated, &first, &first] {
            assert_eq!(state.packet(&mut r, &mut w, &s, &evidence, p, false).unwrap(), PacketResult::Consumed);
        }
        w.close().unwrap();
        r.stats.stopped = true;
        r.parts = Vec::from(w.parts.clone());
        assert_eq!(r.flows.len(), 1);
        assert_eq!(r.stats.packets, 2);
        assert_eq!(r.stats.unknown, 1);
        let f = &r.flows[0];
        assert_eq!(f.owner, target);
        assert_eq!(f.unique, f.retransmitted);
        assert_eq!(f.unique > 0, mode == Mode::Full);
        let dir2 = export::bundle(&s, &r, &Scope { process: Some(target), ..Default::default() }, &dir).unwrap();
        for entry in std::fs::read_dir(dir2).unwrap() {
            let file = entry.unwrap().path();
            let b = std::fs::read(&file).unwrap();
            assert!(!b.windows(18).any(|s| s == b"never-persist-this"));
            if file.extension().is_some_and(|ext| ext == "pcapng") {
                assert_eq!(b.windows(8).any(|s| s == b"HTTP/1.1"), mode == Mode::Full);
            }
        }
        let anon = export::bundle(&s, &r, &Scope { anonymize: true, ..Default::default() }, &dir).unwrap();
        let contents = std::fs::read_to_string(anon.join("anonymous.json")).unwrap();
        assert!(!contents.contains("127.0.") && !contents.contains("private-name") && !contents.contains("PID"));
        assert_eq!(std::fs::read_dir(anon).unwrap().count(), 1);
        let mut copy = s.clone();
        copy.traffic = Some(r);
        crate::activity::export::write(&dir.join("session.dsact"), &copy).unwrap();
        let restored = crate::activity::export::read(&dir.join("session.dsact")).unwrap().traffic.unwrap();
        assert!(restored.parts.is_empty() && restored.dir.is_none() && !restored.options.consent);
        assert_eq!(restored.flows.len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

// Two instances of the same executable use the same local server. Only the
// selected process may appear in the raw segments or the scoped export.
const CHOSEN: &[u8] = b"GET /chosen HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
const OTHER: &[u8] = b"GET /unselected HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
const SELECTED_BODY: usize = 30 * 1024 * 1024;
const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 31457280\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n";

#[test]
#[ignore = "Child of npcap_targeted_loopback"]
fn loopback_client() {
    let Ok(port) = std::env::var("DS_CAPTURE_TEST_PORT") else { return };
    let selected = std::env::var_os("DS_CAPTURE_SELECTED").is_some();
    let mut go = [0u8];
    std::io::stdin().read_exact(&mut go).unwrap();
    let addr = ("127.0.0.1", port.parse::<u16>().unwrap());
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    tcp.write_all(if selected { CHOSEN } else { OTHER }).unwrap();
    let mut answer = Vec::new();
    tcp.read_to_end(&mut answer).unwrap();
    if selected {
        assert!(answer.starts_with(REPLY));
        assert_eq!(answer.len(), SELECTED_BODY + REPLY.len());
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        udp.connect(addr).unwrap();
        udp.send(b"controlled-udp-query").unwrap();
        let mut b = [0; 64];
        let n = udp.recv(&mut b).unwrap();
        assert_eq!(&b[..n], b"controlled-udp-answer");
        if let Some(dir) = std::env::var_os("DS_CAPTURE_TEST_FOLDER") {
            let path = PathBuf::from(dir).join(format!("download-{}.bin", std::process::id()));
            let mut file = std::fs::File::create_new(&path).unwrap();
            file.write_all(&answer[REPLY.len()..]).unwrap();
            drop(file);
            std::fs::remove_file(path).unwrap();
        }
        thread::sleep(Duration::from_millis(400));
        std::hint::black_box(answer);
    } else {
        assert_eq!(answer, b"unselected-response");
    }
}

#[test]
#[ignore = "Explicit local Npcap test. Administrator, loopback and ETW required."]
fn npcap_targeted_loopback() {
    use crate::monitor::{Monitor, MonitorOptions};
    let adapter = interfaces()
        .0
        .into_iter()
        .find(|i| i.engine == "Npcap" && i.key.eq_ignore_ascii_case(r"\Device\NPF_Loopback"))
        .expect("Npcap loopback not available");
    let files = std::env::var_os("DELTASCOPE_TEST_WITH_FILES").is_some();
    let folder = scratch();
    let mut monitor = Monitor::start(MonitorOptions {
        activity: Some(crate::activity::Config { interval: 100, ..Default::default() }),
        files,
        file_roots: vec![folder.display().to_string()],
        registry: false,
        system: false,
        vault: None,
        ..Default::default()
    });
    let shared = monitor.activity.as_ref().unwrap().session.clone();
    assert!(monitor.programs_traced(), "The Npcap integration test requires ETW");
    for mode in [Mode::Full, Mode::Headers] {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let udp = std::net::UdpSocket::bind(addr).unwrap();
        server.set_nonblocking(true).unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let child = |selected: bool| {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", "capture::tests::loopback_client", "--ignored"])
                .stdin(std::process::Stdio::piped())
                .env("DS_CAPTURE_TEST_PORT", addr.port().to_string())
                .env_remove("DS_CAPTURE_TEST_FOLDER")
                .env_remove("DS_CAPTURE_SELECTED");
            if selected {
                cmd.env("DS_CAPTURE_SELECTED", "1");
                if files && mode == Mode::Full {
                    cmd.env("DS_CAPTURE_TEST_FOLDER", &folder);
                }
            }
            cmd.spawn().unwrap()
        };
        let mut target = child(true);
        let mut other = child(false);
        let start = Instant::now();
        let id = loop {
            let s = shared.lock().unwrap();
            if let Some(p) = s.processes.iter().find(|p| p.id.pid == target.id() && !p.provisional && p.exit.is_none()) {
                break p.id;
            }
            drop(s);
            assert!(start.elapsed() < Duration::from_secs(6), "Missing test child");
            thread::sleep(Duration::from_millis(25));
        };
        let mut capture = Capture::start(
            shared.clone(),
            Options {
                interface: Some(adapter.clone()),
                mode,
                consent: mode == Mode::Full,
                targets: vec![id],
                filter: Filter { local: Some(addr.ip()), remote: Some(addr.ip()), remote_port: Some(addr.port()), ..Default::default() },
                ..Default::default()
            },
        )
        .unwrap();
        thread::sleep(Duration::from_millis(650));
        for c in [&mut target, &mut other] {
            c.stdin.take().unwrap().write_all(b"1").unwrap();
        }
        let mut jobs = vec![];
        while jobs.len() < 2 {
            assert!(start.elapsed() < Duration::from_secs(12));
            if let Ok((mut client, peer)) = server.accept() {
                assert!(peer.ip().is_loopback());
                jobs.push(thread::spawn(move || {
                    client.set_nonblocking(false).unwrap();
                    client.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") && request.len() < 512 {
                        let mut b = [0];
                        client.read_exact(&mut b).unwrap();
                        request.push(b[0]);
                    }
                    if request == CHOSEN {
                        client.write_all(REPLY).unwrap();
                        let data = [0x41; 32768];
                        for _ in 0..SELECTED_BODY / data.len() {
                            client.write_all(&data).unwrap();
                            thread::sleep(Duration::from_millis(1));
                        }
                        Some(peer)
                    } else {
                        assert_eq!(request, OTHER);
                        client.write_all(b"unselected-response").unwrap();
                        None
                    }
                }));
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
        let peers = jobs.into_iter().filter_map(|j| j.join().unwrap()).collect::<Vec<_>>();
        let mut b = [0; 64];
        let (n, from) = udp.recv_from(&mut b).unwrap();
        assert!(from.ip().is_loopback() && &b[..n] == b"controlled-udp-query");
        udp.send_to(b"controlled-udp-answer", from).unwrap();
        assert!(target.wait().unwrap().success() && other.wait().unwrap().success());
        thread::sleep(Duration::from_millis(1800));
        capture.join();
        let report = capture.report.lock().unwrap().clone();
        let s = shared.lock().unwrap().clone();
        println!("{mode:?} stats {:?} expected TCP local {peers:?} server {addr}", report.stats);
        let process = s.get(id).unwrap();
        let net = process.events.iter().filter(|e| matches!(e.kind, Kind::Net { .. })).count();
        let lag = s.trace_latest.map(|t| report.stats.end.saturating_sub(t) / 10_000);
        println!("Target network event buckets {net}, ETW lag {lag:?} ms, ETW loss {:?}, activity drops {}", s.lost, s.dropped);
        println!(
            "{} samples, {} bytes received, {} observed writes (bytes), {} temporary files, {} findings",
            process.samples.len(),
            process.totals.received,
            process.totals.written,
            process.totals.temporary,
            process.findings.len()
        );
        for f in &report.flows {
            println!(
                "{} {} -> {} rx {} tx {} packets {} unique {} repeated {} {:?} {}",
                f.pair.protocol(),
                f.pair.local,
                f.pair.remote,
                f.received,
                f.sent,
                f.packets(),
                f.unique,
                f.retransmitted,
                f.confidence,
                f.facts.protocol
            );
        }
        assert!(report.stats.stopped && report.stats.message.is_empty());
        assert!(process.samples.len() >= 2 && process.exit.is_some());
        assert!(process.totals.received >= SELECTED_BODY as u64);
        if files && mode == Mode::Full {
            assert!(process.totals.written >= SELECTED_BODY as u64);
            assert!(process.totals.temporary >= 1);
        }
        assert_eq!(report.flows.len(), 2);
        assert!(report.flows.iter().all(|f| f.owner == id && f.pair.remote == addr && f.sent_packets > 0 && f.received_packets > 0));
        let tcp = report.flows.iter().find(|f| !f.pair.udp).unwrap();
        assert_eq!(peers, [tcp.pair.local]);
        assert!(report.flows.iter().any(|f| f.pair.udp && f.pair.local == from));
        let dir = report.dir.as_ref().unwrap();
        let export = export::bundle(&s, &report, &Scope { process: Some(id), ..Default::default() }, dir).unwrap();
        drop(s);
        let file =
            std::fs::read_dir(&export).unwrap().map(|p| p.unwrap().path()).find(|p| p.extension().is_some_and(|e| e == "pcapng")).unwrap();
        for path in report.parts.iter().chain([&file]) {
            let bytes = std::fs::read(path).unwrap();
            let has = |value: &[u8]| bytes.windows(value.len()).any(|s| s == value);
            assert!(!has(b"unselected"));
            assert_eq!(has(CHOSEN), mode == Mode::Full);
            assert_eq!(has(b"controlled-udp-answer"), mode == Mode::Full);
        }
        if let Some(base) = std::env::var_os("DELTASCOPE_TEST_FIXTURES") {
            std::fs::copy(&file, PathBuf::from(base).join(format!("{mode:?}.pcapng"))).unwrap();
        }
        std::fs::remove_dir_all(dir).unwrap();
        if mode == Mode::Full {
            assert_eq!(tcp.facts.http_status, Some(200));
            assert_eq!(tcp.unique, (SELECTED_BODY + REPLY.len() + CHOSEN.len()) as u64);
            assert_eq!(report.stats.dropped, 0);
            assert_eq!(report.stats.truncated, 0);
        } else {
            assert_eq!(tcp.unique, 0);
            assert!(report.stats.truncated > 0);
        }
    }
    monitor.stop();
    std::fs::remove_dir(folder).unwrap();
}
