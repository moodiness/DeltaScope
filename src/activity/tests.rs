use super::*;
use std::time::Duration;
fn sample(ms: u64, private: u64) -> Sample {
    Sample { ms, utc: 10000 * ms, mem: Some(Memory { private, working: private * 2, ..Default::default() }), ..Default::default() }
}
fn event(ms: u64, kind: Kind, bytes: u64) -> Event {
    Event { ms, utc: ms * 10000, kind, bytes, sent: 0, count: 1 }
}
fn rx() -> Kind {
    Kind::Net {
        tuple: Tuple { local: "127.0.0.1:1234".parse().unwrap(), remote: "127.0.0.1:2345".parse().unwrap(), udp: false },
        connect: false,
        incoming: true,
    }
}
fn session() -> Session {
    let mut s = Session { version: 1, traced: true, elapsed_ms: 1000, ..Default::default() };
    s.ensure(Id { pid: 42, created: 1 }, 0, "test.exe".into(), false);
    s
}
#[test]
fn memory_and_io_deltas_missing_and_reset() {
    let mut p = Process::default();
    for (ms, n) in [(0, Some(300)), (250, Some(800)), (500, Some(0)), (750, None), (1000, Some(2200))] {
        let mut v = sample(ms, 2000 - ms);
        v.io = n.map(|x| Io { read: x, write: x * 2, read_ops: x / 100, ..Default::default() });
        p.sample(v, 100);
    }
    assert_eq!(p.delta(), Some(-1000));
    assert_eq!(p.samples[1].working_delta, Some(-500));
    assert_eq!(p.samples[1].rates.read, Some(2000));
    assert_eq!(p.totals.peaks.write, Some(4000));
    assert_eq!(p.samples[1].io_delta.as_ref().unwrap().read_ops, 5);
    for v in p.samples.iter().skip(2) {
        assert!(v.io_delta.is_none());
    }
    assert!(Process::default().delta().is_none());
}
#[test]
fn late_packets_land_in_the_original_interval() {
    let mut s = session();
    let p = &mut s.processes[0];
    p.sample(sample(0, 0), 100);
    p.sample(sample(500, 1), 100);
    p.sample(sample(1000, 2), 100);
    s.ingest(42, event(870, rx(), 400));
    s.ingest(42, event(215, rx(), 800));
    s.ingest(42, event(290, rx(), 100));
    let p = &s.processes[0];
    assert_eq!(p.samples[1].rates.download, 1800);
    assert_eq!(p.samples[2].rates.download, 800);
    assert_eq!(p.totals.received, 1300);
    assert_eq!(p.period(0, 500).received, 900);
}
#[test]
fn reused_pid_short_lived_child_and_late_exit() {
    let mut s = session();
    s.ingest(17, event(100, Kind::Start { created: 1_000_000, parent: 42, path: "child.exe".into() }, 0));
    s.ingest(17, event(200, Kind::Start { created: 2_000_000, parent: 0, path: "other.exe".into() }, 0));
    s.ingest(17, event(150, Kind::Exit, 0));
    s.ingest(17, event(130, rx(), 11));
    s.ingest(17, event(210, rx(), 9));
    s.analyze();
    assert_eq!(s.processes.len(), 3);
    let p = &s.processes[1];
    assert_eq!(p.totals.received, 11);
    assert!(!p.summary.is_empty());
    assert!(p.samples.is_empty());
    assert_eq!(s.processes[2].totals.received, 9);
    assert!(s.selected(p.id, &[s.processes[0].id], &[], true));
    assert!(!s.selected(s.processes[2].id, &[s.processes[0].id], &[], true));
}
#[test]
fn compaction_preserves_spikes_and_totals() {
    let mut p = Process::default();
    for i in 0..8000 {
        if i == 63 {
            p.event(event(i, rx(), 8192), 300);
        }
        p.sample(sample(i, if i == 41 { 9999 } else { 12 }), 160);
    }
    assert!(p.samples.len() <= 160);
    assert_eq!(p.samples.iter().filter_map(|s| s.high_private).max(), Some(9999));
    assert_eq!(p.samples.iter().map(|s| s.down).sum::<u64>(), 8192);
    assert_eq!(p.samples.iter().map(|s| s.peak.download).max(), Some(8192000));
}
#[test]
fn temporal_scenarios_and_incomplete_coverage() {
    for (net, growth, write) in [(true, true, false), (true, false, true), (true, false, false), (false, true, false)] {
        let mut s = session();
        let p = &mut s.processes[0];
        p.sample(sample(0, 1024), 100);
        p.sample(sample(900, if growth { 32 * MIB } else { 1024 }), 100);
        if net {
            s.ingest(42, event(100, rx(), 30 * MIB));
        }
        if write {
            s.ingest(42, event(200, Kind::Create("test".into()), 0));
            s.ingest(42, event(210, Kind::Write("test".into()), 30 * MIB));
        }
        s.ingest(42, event(1000, Kind::Exit, 0));
        s.analyze();
        let has = |title| s.processes[0].findings.iter().any(|f| f.title == title);
        assert_eq!(has("Transfer and memory growth"), net && growth);
        assert_eq!(has("Limited observed file writes"), net && !write);
        assert_eq!(has("Transfer then file activity"), net && write);
        assert_eq!(has("Memory growth before exit"), growth);
        if net {
            assert_eq!(s.processes[0].findings.iter().filter(|f| f.title == "Large network transfer").count(), 5);
        }
    }
    let mut s = session();
    s.lost = (1, 3);
    s.ingest(42, event(100, rx(), 30 * MIB));
    s.analyze();
    assert!(!s.processes[0].findings.iter().any(|f| f.title.contains("Limited")));
}
#[test]
fn temporary_file_requires_create_write_delete_even_out_of_order() {
    let mut s = session();
    s.ingest(42, event(500, Kind::Delete("tmp".into()), 0));
    s.ingest(42, event(200, Kind::Create("tmp".into()), 0));
    assert_eq!(s.processes[0].totals.temporary, 0);
    s.ingest(42, event(220, Kind::Write("TMP".into()), 128));
    assert_eq!(s.processes[0].totals.temporary, 1);
}
#[test]
fn executable_changes_and_peer_are_descriptive() {
    use windows_sys::Win32::System::Memory::*;
    let mut s = session();
    s.ingest(42, event(100, rx(), 300));
    s.ingest(42, event(200, Kind::Thread { peer: 12, incoming: true }, 0));
    let p = &mut s.processes[0];
    let mut r = Region { base: 4096, size: 4096, kind: MEM_PRIVATE, committed: true, protection: PAGE_READWRITE };
    p.inventory(Inventory { regions: vec![r], ms: 100, ..Default::default() }, 1000000, 200);
    r.protection = PAGE_EXECUTE_READWRITE;
    r.size *= 2;
    p.inventory(Inventory { regions: vec![r], ms: 300, ..Default::default() }, 3000000, 200);
    p.inventory(Inventory { ms: 500, ..Default::default() }, 5000000, 200);
    s.analyze();
    assert!(s.processes[0].findings.iter().any(|f| f.title.contains("executable")));
    assert!(s.processes[0].findings.iter().any(|f| f.title.contains("Cross-process")));
    assert!(s.processes[0].events.iter().any(|e| matches!(e.kind, Kind::Region { after: None, .. })));
}
fn id_query(ms: u64, status: u32) -> Event {
    let a = crate::id_access::Access::registry(Some(r"HKLM\SOFTWARE\Microsoft\Cryptography"), "MachineGuid", status).unwrap();
    event(ms, Kind::Identifier(a), 0)
}
fn outbound(ms: u64) -> Event {
    let Kind::Net { tuple, .. } = rx() else { unreachable!() };
    Event {
        sent: 9,
        ..event(
            ms,
            Kind::Net {
                tuple,
                connect: false,
                incoming: false,
            },
            0,
        )
    }
}

#[test]
fn identifier_timing_follows_instance_and_event_time() {
    let mut s = session();
    s.config.identifiers = true;
    s.ingest(42, outbound(101));
    s.ingest(42, event(103, rx(), 10));
    s.ingest(42, id_query(102, 0));
    s.ingest(42, event(105, Kind::Exit, 0));
    s.ingest(
        42,
        event(
            200,
            Kind::Start {
                created: 2_000_000,
                parent: 0,
                path: "other.exe".into(),
            },
            0,
        ),
    );
    s.ingest(42, outbound(210));
    s.analyze();
    assert!(s.processes.iter().all(|p| p.findings.is_empty()));
    s.ingest(42, outbound(104));
    s.analyze();
    let p = &s.processes[0];
    assert_eq!(p.totals.identifier_events, 1);
    let f = &p.findings[0];
    assert_eq!(f.sources, [1_020_000, 1_040_000]);
    assert_eq!(f.confidence, "Low");
    assert_eq!(f.period.sent, 9);
    assert!(f.explanation.contains("Machine GUID") && f.explanation.contains("127.0.0.1"));
    assert!(p.summary.contains("Identifier observations"));
    assert!(s.processes[1].findings.is_empty());
    s.ingest(42, event(300, rx(), 1));
    s.analyze();
    assert_eq!(s.processes[0].findings.len(), 1);
}
#[test]
fn no_identifier_inference_for_denied_missing_late_or_unverified_access() {
    for (status, when, provisional) in [(5, 800, false), (2, 800, false), (0, 1201, false), (0, 800, true), (0, 200, false)] {
        let mut s = session();
        s.config.identifiers = true;
        s.config.id_window_ms = 1000;
        s.processes[0].provisional = provisional;
        s.ingest(42, id_query(200, status));
        s.ingest(42, outbound(when));
        s.analyze();
        assert_eq!(s.processes[0].totals.identifier_denied, u64::from(status == 5));
        assert!(s.processes[0].findings.is_empty());
    }
    let mut p = Process::default();
    p.event(id_query(100, 5), 32);
    for n in 101..=400 {
        p.event(event(n, Kind::Module("test".into()), 0), 32);
    }
    assert_eq!(p.events.len(), 32);
    assert_eq!(p.totals.removed_events, 269);
    assert!(matches!(p.events[0].kind, Kind::Identifier(_)));
}

#[test]
fn archive_reports_and_legacy_defaults() {
    let mut s = session();
    s.processes[0].path = "</script><script>1</script>".into();
    s.processes[0].sample(sample(100, 4096), 100);
    s.config.identifiers = true;
    s.ingest(42, id_query(200, 0));
    s.ingest(42, outbound(500));
    s.ingest(42, event(800, rx(), 16 * MIB));
    s.analyze();
    let prefix = std::env::temp_dir().join(format!("activity-{}", win::filetime_now()));
    for ext in ["dsact", "html", "json", "csv"] {
        let p = prefix.with_extension(ext);
        export::write(&p, &s).unwrap();
        if ext == "dsact" {
            let copy = export::read(&p).unwrap();
            assert!(copy.config.identifiers);
            assert_eq!(copy.processes[0].totals.identifier_events, 1);
            assert!(copy.processes[0].findings.iter().any(|f| f.sources == [2_000_000, 5_000_000]));
            assert_eq!(copy.get(s.processes[0].id).unwrap().samples[0].mem.as_ref().unwrap().private, 4096);
        } else {
            let data = std::fs::read_to_string(&p).unwrap();
            assert!(data.contains("16777216"));
            assert!(data.contains("Machine GUID") && data.contains("Identifier request followed"));
            if ext == "html" {
                assert!(!data.contains("</script><script>1"));
            }
        }
        std::fs::remove_file(p).unwrap();
    }
    let legacy: Session = serde_json::from_str(r#"{"version":1,"processes":[{"parent":42}]}"#).unwrap();
    assert!(legacy.traffic.is_none());
    assert!(!legacy.config.identifiers);
    assert_eq!(legacy.config.id_window_ms, 5000);
    assert_eq!(legacy.processes[0].parent, 42);
}

// Isolated test processes running this test binary. The parent supplies a loopback port and
// a scratch file; the child never accesses any remote service or runs downloaded content.
#[test]
#[ignore = "Child of local_http_activity"]
fn local_client() {
    use std::io::{Read, Write};
    let Ok(port) = std::env::var("DS_TEST_PORT") else { return };
    let mode = std::env::var("DS_TEST_MODE").unwrap();
    if mode == "short" {
        return;
    }
    std::thread::sleep(Duration::from_millis(450));
    if mode == "dual-stack" {
        use std::net::{TcpStream, UdpSocket};
        let ports: Vec<u16> = port.split(',').map(|s| s.parse().unwrap()).collect();
        let timeout = Some(Duration::from_secs(3));
        for (ip, port) in [("127.0.0.1", ports[0]), ("::1", ports[1])] {
            let client = UdpSocket::bind((ip, 0)).unwrap();
            client.set_read_timeout(timeout).unwrap();
            client.connect((ip, port)).unwrap();
            client.send(b"loopback").unwrap();
            let mut answer = [0; 32];
            assert_eq!(client.recv(&mut answer).unwrap(), 5);
            assert_eq!(&answer[..5], b"reply");
        }
        let mut client = TcpStream::connect(("::1", ports[2])).unwrap();
        client.set_read_timeout(timeout).unwrap();
        client.write_all(b"loopback").unwrap();
        let mut answer = [0; 5];
        client.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"reply");
        return;
    }
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port.parse::<u16>().unwrap())).unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") && header.len() < 8192 {
        let mut b = [0];
        stream.read_exact(&mut b).unwrap();
        header.push(b[0]);
    }
    let mut buffer = vec![0u8; 65536];
    let mut data = Vec::new();
    let path = std::env::var("DS_TEST_FILE").unwrap();
    let mut file = (mode == "disk").then(|| std::fs::File::create_new(&path).unwrap());
    let mut bytes = 0;
    loop {
        let n = stream.read(&mut buffer).unwrap();
        if n == 0 {
            break;
        }
        bytes += n;
        if let Some(f) = &mut file {
            f.write_all(&buffer[..n]).unwrap()
        } else {
            data.extend_from_slice(&buffer[..n]);
        }
    }
    assert_eq!(bytes, 30 * 1024 * 1024);
    if let Some(f) = file {
        f.sync_all().unwrap();
        drop(f);
        std::fs::remove_file(path).unwrap();
    }
    std::thread::sleep(Duration::from_millis(700));
    std::hint::black_box(data);
}
#[test]
#[ignore = "Explicit administrator ETW test with a 60 MiB loopback fixture"]
fn local_http_activity() {
    use crate::monitor::{Monitor, MonitorOptions};
    use std::io::{Read, Write};
    let dir = std::env::temp_dir().join(format!("ds-http-test-{}", win::filetime_now()));
    std::fs::create_dir(&dir).unwrap();
    let mut m = Monitor::start(MonitorOptions {
        activity: Some(Config { interval: 100, ..Default::default() }),
        file_roots: vec![dir.display().to_string()],
        registry: false,
        system: false,
        ..Default::default()
    });
    let shared = m.activity.as_ref().unwrap().session.clone();
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let mut capture = crate::capture::Capture::start(
        shared.clone(),
        crate::capture::Options {
            paths: vec![std::env::current_exe().unwrap().display().to_string()],
            filter: crate::capture::Filter { remote: Some("127.0.0.1".parse().unwrap()), ..Default::default() },
            ..Default::default()
        },
    )
    .unwrap();
    let mut children = vec![];
    for mode in ["disk", "memory", "short"] {
        let c = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "activity::tests::local_client", "--ignored"])
            .env("DS_TEST_MODE", mode)
            .env("DS_TEST_PORT", port.to_string())
            .env("DS_TEST_FILE", dir.join("scratch.tmp"))
            .spawn()
            .unwrap();
        children.push((mode, c.id(), c));
    }
    server.set_nonblocking(true).unwrap();
    let mut jobs = vec![];
    let start = Instant::now();
    while jobs.len() < 2 && start.elapsed() < Duration::from_secs(8) {
        if let Ok((mut client, _)) = server.accept() {
            jobs.push(std::thread::spawn(move || {
                // Windows can carry the listener's nonblocking mode over to the accepted socket.
                client.set_nonblocking(false).unwrap();
                let timeout = Some(Duration::from_secs(8));
                client.set_read_timeout(timeout).unwrap();
                client.set_write_timeout(timeout).unwrap();
                let mut request = [0; 512];
                let n = client.read(&mut request).unwrap();
                assert!(request[..n].starts_with(b"GET "));
                let header =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 31457280\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n";
                client.write_all(header).unwrap();
                for _ in 0..480 {
                    client.write_all(&[0x41; 65536]).unwrap();
                    std::thread::sleep(Duration::from_millis(1));
                }
            }));
        } else {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    assert_eq!(jobs.len(), 2);
    for j in jobs {
        j.join().unwrap();
    }
    for (_, _, c) in &mut children {
        assert!(c.wait().unwrap().success());
    }
    // Both clients have exited, but the ETW consumer and the metadata worker
    // can still be catching up. Keep the volume and lifetime assertions below.
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let ready = {
            let r = capture.report.lock().unwrap();
            r.flows.len() == 2 && r.flows.iter().all(|f| f.received >= 30 * MIB && f.sent > 0)
        };
        if ready {
            let s = shared.lock().unwrap();
            if children.iter().all(|(_, pid, _)| s.processes.iter().any(|p| p.id.pid == *pid && p.exit.is_some())) {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    capture.join();
    m.stop();
    let report = capture.report.lock().unwrap();
    println!("Metadata engine: {} flows and {} B received", report.flows.len(), report.flows.iter().map(|f| f.received).sum::<u64>());
    for f in &report.flows {
        println!(
            "port {port} flow {} PID {} {} -> {} rx {} tx {} end {:?}",
            f.id,
            f.owner.pid,
            f.pair.local.port(),
            f.pair.remote.port(),
            f.received,
            f.sent,
            f.ended
        );
    }
    assert!(report.parts.is_empty() && report.stats.stopped);
    assert!(report.flows.iter().all(|f| f.pair.remote.ip().is_loopback()));
    let s = shared.lock().unwrap();
    println!("controlled run • {} ms, {} processes, lost {:?}, dropped {}", s.elapsed_ms, s.processes.len(), s.lost, s.dropped);
    for (mode, pid, _) in &children {
        for p in s.processes.iter().filter(|p| p.id.pid == *pid) {
            println!(
                "created={} first={} exit={:?} provisional={} first_etw_start={:?}",
                p.id.created,
                p.first,
                p.exit,
                p.provisional,
                p.events.iter().find(|e| matches!(e.kind, Kind::Start { .. })).map(|e| e.utc)
            );
            println!(
                "{mode}: {} samples • {} rx • {} writes • {} temporary • {} growth • {} correlations • exited {} • {} endpoints",
                p.samples.len(),
                p.totals.received,
                p.totals.written,
                p.totals.temporary,
                p.totals.max_increase.unwrap_or(0),
                p.findings.len(),
                p.exit.is_some(),
                p.totals.connections
            );
        }
    }
    let mut saved = s.clone();
    saved.processes.retain(|p| children.iter().any(|c| c.1 == p.id.pid));
    saved.traffic = Some(report.clone());
    let path = dir.join("session.dsact");
    export::write(&path, &saved).unwrap();
    let restored = export::read(&path).unwrap();
    assert!(restored.stopped && restored.traffic.as_ref().unwrap().stats.stopped);
    assert_eq!(restored.processes.len(), 3);
    assert_eq!(report.flows.len(), 2, "One TCP connection per HTTP client");
    assert!(report.flows.iter().all(|f| f.pair.remote.port() == port && f.sent > 0 && f.received >= 30 * MIB));
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    assert!(s.traced);
    for (mode, pid, _) in &children {
        assert_eq!(s.processes.iter().filter(|p| p.id.pid == *pid).count(), 1, "Duplicate lifetime for {mode}");
        let p = s.processes.iter().find(|p| p.id.pid == *pid).expect("Missing process");
        assert!(p.exit.is_some());
        assert!(!p.summary.is_empty());
        if *mode == "short" {
            continue;
        }
        assert!(p.samples.len() >= 2);
        if *mode == "memory" {
            assert!(p.totals.max_increase.unwrap() >= 20 * 1024 * 1024);
        }
        if *mode == "disk" {
            assert!(p.totals.written >= 30 * MIB);
            assert!(p.totals.temporary >= 1);
        }
        assert!(p.totals.received >= 30 * MIB);
        assert!(report.flows.iter().filter(|f| f.owner == p.id).map(|f| f.received).sum::<u64>() >= 30 * MIB);
    }
}

#[test]
#[ignore = "Explicit localhost TLS 1.2 transfer, ephemeral leaf certificate"]
fn local_https() {
    use crate::monitor::{Monitor, MonitorOptions};
    let mut m = Monitor::start(MonitorOptions {
        activity: Some(Config::default()),
        files: false,
        registry: false,
        system: false,
        ..Default::default()
    });
    let shared = m.activity.as_ref().unwrap().session.clone();
    let mut child = std::process::Command::new("powershell.exe")
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-File", "src/activity/loopback-https.ps1"])
        .spawn()
        .unwrap();
    let pid = child.id();
    assert!(child.wait().unwrap().success());
    std::thread::sleep(Duration::from_millis(1300));
    m.stop();
    let s = shared.lock().unwrap();
    let p = s.processes.iter().find(|p| p.id.pid == pid).unwrap();
    println!("HTTPS: {} B incoming, {} B outgoing, {} samples", p.totals.received, p.totals.sent, p.samples.len());
    assert!(p.totals.received >= MIB);
}
#[test]
fn earlier_provisional_activity_cannot_follow_a_reused_pid() {
    let mut s = session();
    s.ingest(63, event(40, rx(), 567));
    let id = Id { pid: 63, created: 500000 };
    let i = s.ensure(id, 42, "new.exe".into(), false).unwrap();
    s.processes[i].sample(sample(60, 300), 100);
    let old = &s.processes[s.at(63, 400000).unwrap()];
    assert!(old.provisional && old.samples.is_empty());
    assert_eq!(old.totals.received, 567);
    assert_eq!(s.get(id).unwrap().totals.received, 0);
}

#[test]
fn provisional_network_row_is_reconciled_with_earlier_creation() {
    let mut s = session();
    s.ingest(63, event(40, rx(), 567));
    s.ensure(Id { pid: 63, created: 3 }, 42, "client.exe".into(), false);
    assert_eq!(s.processes.len(), 2);
    let i = s.at(63, 400000).unwrap();
    assert_eq!(s.processes[i].name, "client.exe");
    assert!(!s.processes[i].provisional);
    s.processes[i].exit = Some(500000);
    s.ingest(63, event(51, Kind::Exit, 0));
    assert_eq!(s.processes.len(), 2);
}

#[test]
#[ignore = "Administrator ETW test on IPv4 and IPv6 loopback only"]
fn local_dual_stack() {
    use crate::monitor::{Monitor, MonitorOptions};
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    let mut m = Monitor::start(MonitorOptions {
        activity: Some(Config::default()),
        files: false,
        registry: false,
        system: false,
        ..Default::default()
    });
    let shared = m.activity.as_ref().unwrap().session.clone();
    let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let v6 = UdpSocket::bind("[::1]:0").unwrap();
    let tcp = TcpListener::bind("[::1]:0").unwrap();
    let ports = [v4.local_addr().unwrap().port(), v6.local_addr().unwrap().port(), tcp.local_addr().unwrap().port()];
    let mut c = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "activity::tests::local_client", "--ignored"])
        .env("DS_TEST_MODE", "dual-stack")
        .env("DS_TEST_PORT", format!("{},{},{}", ports[0], ports[1], ports[2]))
        .spawn()
        .unwrap();
    for socket in [v4, v6] {
        socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut b = [0; 16];
        let (n, from) = socket.recv_from(&mut b).unwrap();
        assert!(from.ip().is_loopback() && &b[..n] == b"loopback");
        socket.send_to(b"reply", from).unwrap();
    }
    tcp.set_nonblocking(true).unwrap();
    let start = Instant::now();
    loop {
        if let Ok((mut stream, _)) = tcp.accept() {
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
            let mut b = [0; 8];
            stream.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"loopback");
            stream.write_all(b"reply").unwrap();
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(c.wait().unwrap().success());
    std::thread::sleep(Duration::from_millis(1300));
    m.stop();
    let s = shared.lock().unwrap();
    let p = s.processes.iter().find(|p| p.id.pid == c.id()).unwrap();
    println!("controlled server ports {ports:?}");
    for e in p.events.iter().filter(|e| matches!(e.kind, Kind::Net { .. })) {
        println!("controlled {}", e.label());
    }
    assert_eq!(p.destinations.len(), 3);
    for (i, port) in ports.into_iter().enumerate() {
        let d = p.destinations.iter().find(|d| d.remote.port() == port && d.udp == (i < 2) && d.remote.ip().is_ipv6() == (i != 0)).unwrap();
        assert!(d.remote.ip().is_loopback() && d.received >= 5 && d.sent >= 8);
    }
}
