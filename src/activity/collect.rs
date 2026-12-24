//! Windows counters. Process handles never leave this thread. Inventory walks are staggered
//! and are published only after a complete pass, never as a list of spurious releases.
use super::*;
use std::mem::size_of;
use std::thread::JoinHandle;
use std::time::Duration;
use windows_sys::Wdk::System::SystemInformation::{NtQuerySystemInformation, SystemProcessInformation};
use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, FILETIME, WAIT_OBJECT_0};
use windows_sys::Win32::System::{Memory::*, ProcessStatus::*, Threading::*, WindowsProgramming::SYSTEM_PROCESS_INFORMATION};

pub struct Worker {
    pub session: Shared,
    cutoff: Arc<AtomicU64>,
    stop: Sender<()>,
    thread: Option<JoinHandle<()>>,
}
impl Worker {
    pub fn freeze(&self) {
        self.cutoff.fetch_min(win::filetime_now(), Ordering::Relaxed);
    }
    pub fn stop(&mut self) {
        let _ = self.stop.try_send(());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Open {
    handle: win::Handle,
    id: Id,
    path: String,
    issue: Option<String>,
    last: u64,
}
fn times(h: &win::Handle) -> Option<(u64, u64)> {
    let [mut start, mut end, mut kernel, mut user] = [FILETIME::default(); 4];
    (unsafe { GetProcessTimes(h.0, &mut start, &mut end, &mut kernel, &mut user) } != 0)
        .then(|| (win::ft_to_u64(&start), win::ft_to_u64(&end)))
}
impl Open {
    fn new(pid: u32, utc: u64, name: String) -> Self {
        let mut handle = win::Handle(unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid) });
        if !handle.is_valid() {
            handle = win::Handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid) });
        }
        let mut issue = None;
        let mut path = name;
        let mut created = utc;
        if handle.is_valid() {
            if let Some((t, _)) = times(&handle) {
                created = t;
            } else {
                issue = Some("Process creation time unavailable".into());
            }
            let mut buf = vec![0u16; 32768];
            let mut n = buf.len() as u32;
            if unsafe { QueryFullProcessImageNameW(handle.0, 0, buf.as_mut_ptr(), &mut n) } != 0 {
                path = String::from_utf16_lossy(&buf[..n as usize]);
            }
        } else {
            issue = Some(format!("OpenProcess failed ({}) • identity provisional, counters unavailable", win::last_error()));
        }
        Self { handle, id: Id { pid, created }, path, issue, last: 0 }
    }
    fn closed(&self) -> bool {
        self.handle.is_valid() && unsafe { WaitForSingleObject(self.handle.0, 0) } == WAIT_OBJECT_0
    }
    fn read(&self, ms: u64, utc: u64, extra: Option<&(u32, u64)>) -> Sample {
        let mut s = Sample { ms, utc, threads: extra.map(|v| v.0), virtual_size: extra.map(|v| v.1), ..Default::default() };
        if !self.handle.is_valid() {
            return s;
        }
        let h = self.handle.0;
        unsafe {
            let mut m = PROCESS_MEMORY_COUNTERS_EX { cb: size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32, ..Default::default() };
            if GetProcessMemoryInfo(h, (&mut m as *mut PROCESS_MEMORY_COUNTERS_EX).cast(), m.cb) != 0 {
                s.mem = Some(Memory {
                    working: m.WorkingSetSize as u64,
                    peak_working: m.PeakWorkingSetSize as u64,
                    private: m.PrivateUsage as u64,
                    peak_private: m.PeakPagefileUsage as u64,
                    commit: m.PagefileUsage as u64,
                    faults: m.PageFaultCount,
                });
            }
            let mut c = IO_COUNTERS::default();
            if GetProcessIoCounters(h, &mut c) != 0 {
                s.io = Some(Io {
                    read_ops: c.ReadOperationCount,
                    write_ops: c.WriteOperationCount,
                    read: c.ReadTransferCount,
                    write: c.WriteTransferCount,
                    other: c.OtherTransferCount,
                });
            }
            let mut count = 0;
            if GetProcessHandleCount(h, &mut count) != 0 {
                s.handles = Some(count);
            }
        }
        s
    }
}
// Follow the system scanner's NtQuerySystemInformation convention. Only the documented
// NumberOfThreads/VirtualSize fields are used; identity always comes from GetProcessTimes.
fn sizes(buf: &mut Vec<u64>) -> HashMap<u32, (u32, u64)> {
    let mut out = HashMap::new();
    for _ in 0..3 {
        let mut n = 0;
        let rc = unsafe { NtQuerySystemInformation(SystemProcessInformation, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut n) };
        if rc < 0 {
            if n == 0 || n > 64 * 1024 * 1024 {
                break;
            }
            buf.resize(n as usize / 8 + 8192, 0);
            continue;
        }
        let mut offset = 0;
        while offset + size_of::<SYSTEM_PROCESS_INFORMATION>() <= (n as usize).min(buf.len() * 8) {
            let info = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<u8>().add(offset).cast::<SYSTEM_PROCESS_INFORMATION>()) };
            out.insert(info.UniqueProcessId as usize as u32, (info.NumberOfThreads, info.VirtualSize as u64));
            if info.NextEntryOffset == 0 {
                break;
            }
            offset += info.NextEntryOffset as usize;
        }
        break;
    }
    out
}
fn inventory(h: &Open, ms: u64) -> Result<Inventory, String> {
    let mut result = Inventory { ms, ..Default::default() };
    let mut address = 0usize;
    let start = Instant::now();
    loop {
        let mut m = MEMORY_BASIC_INFORMATION::default();
        if unsafe { VirtualQueryEx(h.handle.0, address as *const _, &mut m, size_of::<MEMORY_BASIC_INFORMATION>()) } == 0 {
            let code = win::last_error();
            if address != 0 && code == ERROR_INVALID_PARAMETER {
                return Ok(result);
            }
            return Err(format!("VirtualQueryEx failed ({code})"));
        }
        let base = m.BaseAddress as usize;
        let next = base.saturating_add(m.RegionSize);
        if next <= address || start.elapsed() > Duration::from_millis(20) || result.regions.len() >= 16000 {
            return Err("Region scan budget reached • incomplete pass discarded".into());
        }
        address = next;
        if m.State == MEM_FREE {
            continue;
        }
        let r =
            Region { base: base as u64, size: m.RegionSize as u64, kind: m.Type, protection: m.Protect, committed: m.State == MEM_COMMIT };
        if r.committed {
            result.committed += r.size
        } else {
            result.reserved += r.size
        }
        if r.executable() {
            result.executable += r.size;
            if m.Type == MEM_PRIVATE {
                result.exec_private += r.size;
            }
        }
        if r.rwx() {
            result.rwx += r.size;
        }
        result.regions.push(r);
    }
}
impl Process {
    pub fn inventory(&mut self, new: Inventory, utc: u64, cap: usize) {
        if let Some(old) = self.regions.take() {
            let (mut i, mut j) = (0, 0);
            while i < old.regions.len() || j < new.regions.len() {
                let a = old.regions.get(i).copied();
                let b = new.regions.get(j).copied();
                let x = a.map_or(u64::MAX, |r| r.base);
                let y = b.map_or(u64::MAX, |r| r.base);
                if x <= y {
                    i += 1
                }
                if y <= x {
                    j += 1
                }
                if a != b {
                    let kind = Kind::Region { before: a.filter(|_| x <= y), after: b.filter(|_| y <= x) };
                    self.event(Event { ms: new.ms, utc, kind, bytes: 0, sent: 0, count: 1 }, cap);
                }
            }
        }
        self.regions = Some(new);
    }
}
impl Feed {
    pub fn start(self, tracer: Option<Arc<crate::etw::Tracer>>) -> Worker {
        let session = self.session.clone();
        let (stop, rx) = bounded(1);
        let cutoff = Arc::new(AtomicU64::new(u64::MAX));
        let deadline = cutoff.clone();
        let thread = std::thread::Builder::new().name("process activity".into()).spawn(move || self.run(rx, tracer, deadline)).ok();
        if thread.is_none() {
            session.lock().unwrap().gap(0, "Process activity worker failed to start".into());
        }
        Worker { session, stop, thread, cutoff }
    }
    fn run(self, stop: Receiver<()>, tracer: Option<Arc<crate::etw::Tracer>>, deadline: Arc<AtomicU64>) {
        let origin = {
            let mut s = self.session.lock().unwrap();
            s.traced = tracer.is_some();
            s.origin_utc
        };
        let mut handles = HashMap::<u32, Open>::new();
        let mut buf = vec![0u64; 131072];
        let mut last_scan = None;
        let mut next = 0;
        let mut region_cursor = 0;
        let mut last_analysis = 0;
        let mut last_drop = 0;
        let mut batch = Vec::new();
        loop {
            let finish = stop.recv_timeout(Duration::from_millis(25)).is_ok();
            let cutoff = deadline.load(Ordering::Relaxed);
            let ms = (self.start.elapsed().as_millis() as u64).min(cutoff.saturating_sub(origin) / 10000);
            let utc = origin + ms * 10000;
            let lost = tracer.as_ref().map_or((0, 0), |t| t.lost());
            let latest = tracer.as_ref().map(|t| t.latest());
            let drop = self.tap.dropped.load(Ordering::Relaxed);
            batch.extend(self.rx.try_iter().take(if finish { usize::MAX } else { 16384 }));
            batch.sort_by_key(|(_, e)| e.utc);
            let config = {
                let mut s = self.session.lock().unwrap();
                let last = s.elapsed_ms;
                s.elapsed_ms = ms;
                s.trace_latest = latest.filter(|_| s.config.network && !finish);
                if drop != last_drop || lost != s.lost {
                    s.gap(
                        last.saturating_sub(1000),
                        format!("{} activity events dropped • ETW lost {} events / {} buffers", drop - last_drop, lost.0, lost.1),
                    );
                    s.dropped += drop - last_drop;
                    s.lost = lost;
                    last_drop = drop;
                }
                for (pid, event) in batch.drain(..) {
                    if event.utc <= cutoff {
                        s.ingest(pid, event);
                    }
                }
                if ms >= last_analysis + 250 || finish {
                    s.analyze();
                    last_analysis = ms;
                }
                if finish {
                    s.stopped = true;
                    break;
                }
                if ms < next || cutoff != u64::MAX {
                    continue;
                }
                s.config.clone()
            };
            let interval = config.interval.clamp(100, 2000);
            let period = if config.focus.is_empty() { interval } else { 100 };
            next = ms + period;
            let mut rows = Vec::new();
            let mut closed = Vec::new();
            if last_scan.is_none_or(|t| ms >= t + interval) {
                if let Some(t) = last_scan.filter(|t| ms > *t + interval * 2) {
                    self.session.lock().unwrap().gap(t, "Counter sampling delayed".into());
                }
                last_scan = Some(ms);
                let list = crate::scan::system::process_list();
                if list.is_empty() {
                    self.session.lock().unwrap().gap(ms, "Process enumeration failed".into());
                    continue;
                }
                let mut seen = std::collections::HashSet::new();
                for (pid, parent, name) in list {
                    if pid == 0 || pid == std::process::id() {
                        continue;
                    }
                    seen.insert(pid);
                    if handles.get(&pid).is_some_and(Open::closed) {
                        let h = handles.remove(&pid).unwrap();
                        closed.push((h.id, times(&h.handle).map_or(utc, |t| t.1)));
                    }
                    let h = handles.entry(pid).or_insert_with(|| Open::new(pid, utc, name));
                    rows.push((h.id, parent, h.path.clone(), h.issue.clone()));
                }
                handles.retain(|pid, h| {
                    let alive = seen.contains(pid) || h.handle.is_valid() && !h.closed();
                    if !alive {
                        closed.push((h.id, times(&h.handle).map_or(utc, |t| t.1)));
                    }
                    alive
                });
            }
            let select = {
                let mut s = self.session.lock().unwrap();
                for (id, end) in closed {
                    if let Some(i) = s.at(id.pid, id.created) {
                        let p = &mut s.processes[i];
                        if p.exit.is_none() {
                            p.exit = Some(if end == 0 { utc } else { end });
                            p.dirty = true;
                        }
                    }
                }
                for (id, parent, path, issue) in rows {
                    if let Some(i) = s.ensure(id, parent, path, issue.is_some()) {
                        let p = &mut s.processes[i];
                        if issue.is_some() {
                            p.issue = issue;
                        }
                    }
                }
                handles
                    .values()
                    .filter_map(|h| {
                        let i = s.at(h.id.pid, utc)?;
                        let p = &s.processes[i];
                        let focus = !config.focus.is_empty() && s.selected(p.id, &config.focus, &[], true);
                        let dt = if focus {
                            100
                        } else if config.focus.is_empty() {
                            interval
                        } else {
                            2000
                        };
                        (h.last == 0 || ms >= h.last + dt).then_some((
                            h.id.pid,
                            i,
                            config.regions && (config.focus.is_empty() || focus) && p.regions.as_ref().is_none_or(|r| ms >= r.ms + 1000),
                        ))
                    })
                    .collect::<Vec<_>>()
            };
            if select.is_empty() {
                continue;
            }
            let extra = sizes(&mut buf);
            let mut region_ids = select.iter().filter(|x| x.2).map(|x| x.0).collect::<Vec<_>>();
            region_ids.sort_unstable();
            let region = region_ids.iter().find(|&&id| id > region_cursor).or(region_ids.first()).copied();
            let mut samples = Vec::with_capacity(select.len());
            for (pid, i, _) in select {
                let Some(h) = handles.get_mut(&pid) else { continue };
                if h.closed() {
                    continue;
                }
                h.last = ms;
                let sample = h.read(ms, utc, extra.get(&pid));
                let inv = (Some(pid) == region).then(|| {
                    region_cursor = pid;
                    inventory(h, ms)
                });
                samples.push((i, sample, inv));
            }
            let mut s = self.session.lock().unwrap();
            let (cap, events) = s.limits();
            let mut region_count: usize = s.processes.iter().filter_map(|p| p.regions.as_ref()).map(|r| r.regions.len()).sum();
            for (i, mut sample, inv) in samples {
                let p = &mut s.processes[i];
                if sample.mem.is_none() || sample.io.is_none() {
                    p.issue.get_or_insert_with(|| "Memory or generic I/O counter unavailable".into());
                    p.totals.missed += 1;
                }
                match inv {
                    Some(Ok(r)) if region_count + r.regions.len() <= 500000 + p.regions.as_ref().map_or(0, |r| r.regions.len()) => {
                        region_count -= p.regions.as_ref().map_or(0, |r| r.regions.len());
                        region_count += r.regions.len();
                        p.inventory(r, utc, events);
                    }
                    Some(Ok(_)) => p.issue = Some("Session region budget reached".into()),
                    Some(Err(e)) => p.issue = Some(e),
                    None => {}
                }
                sample.exec_private =
                    p.regions.as_ref().filter(|r| config.regions && ms.saturating_sub(r.ms) < 5000).map(|r| r.exec_private);
                p.sample(sample, cap);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "Explicit Windows check of the test process's own counters and region metadata"]
    fn own_region_inventory() {
        let pid = std::process::id();
        let process = Open::new(pid, win::filetime_now(), String::new());
        assert!(process.issue.is_none());
        let info = sizes(&mut vec![0; 131072]);
        let sample = process.read(10, win::filetime_now(), info.get(&pid));
        let mem = sample.mem.unwrap();
        assert!(
            mem.private > 0
                && mem.working > 0
                && sample.virtual_size.unwrap() > 0
                && sample.threads.unwrap() > 0
                && sample.handles.unwrap() > 0
        );
        assert!(sample.io.is_some() && !process.path.is_empty());
        let t = Instant::now();
        let map = inventory(&process, 20).unwrap();
        println!(
            "{} regions, {} committed, {} reserved, {} executable. Scan elapsed {:?}",
            map.regions.len(),
            map.committed,
            map.reserved,
            map.executable,
            t.elapsed()
        );
        assert!(map.committed > 0 && map.executable > 0);
    }
}
