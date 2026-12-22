//! System items: polled, since most of them have no change notification.
//!
//! Processes, services, drivers, kernel drivers and ports are scanned every 2 seconds, the other
//! categories every 15 seconds (identifiers every two minutes). A category whose scan is slow is scanned
//! less often, so that scanning it takes at most 1/20 of the time. The first scan of each category
//! is its baseline: it reports nothing.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, RecvTimeoutError};

use super::{run_in, LiveEvent, Sink};
use crate::compare;
use crate::model::{ScanProgress, SysItem};
use crate::rules;
use crate::win;

/// Watched otherwise (files and registry; threads, reads and scripts come from the event trace),
/// or too slow to read again and again (the files hidden from Windows read the whole master file
/// table; the network use by program copies and opens a database).
const NOT_WATCHED: &[&str] = &["files", "registry", "hidden", "srum", "threads", "reads", "scripts", "idaccess"];
/// Scanned every FAST_INTERVAL; the other categories every SLOW_INTERVAL.
const FAST: &[&str] = &["processes", "services", "drivers", "kernel", "ports"];
const FAST_INTERVAL: Duration = Duration::from_secs(2);
const SLOW_INTERVAL: Duration = Duration::from_secs(15);
/// The interval of a category is at least this many times its scan time.
const DUTY: u32 = 20;
/// After a failed scan, the next one waits this many intervals.
const BACKOFF: u32 = 10;

/// First scans done, shared by the two pollers.
struct Startup {
    total: usize,
    done: AtomicUsize,
}

struct Category {
    id: &'static str,
    base: Duration,
    interval: Duration,
    next: Instant,
    /// Smoothed scan time.
    cost: Option<Duration>,
    /// Items of the last successful scan.
    items: Option<Vec<SysItem>>,
    /// Scanned at least once (successfully or not).
    started: bool,
    failed: bool,
}

pub(crate) fn start(
    sink: Sink,
    stop: Receiver<()>,
    p: Arc<ScanProgress>,
    pool: Option<Arc<rayon::ThreadPool>>,
    threads: &mut Vec<JoinHandle<()>>,
) {
    let ids: Vec<&'static str> =
        rules::CATEGORIES.iter().map(|c| c.0).filter(|id| !NOT_WATCHED.contains(id)).collect();
    let startup = Arc::new(Startup { total: ids.len(), done: AtomicUsize::new(0) });
    set_status(&sink, &startup);
    let (fast, slow): (Vec<&'static str>, Vec<&'static str>) = ids.into_iter().partition(|id| FAST.contains(id));
    let now = Instant::now();
    for (name, ids, base) in [("fast system scans", fast, FAST_INTERVAL), ("system scans", slow, SLOW_INTERVAL)] {
        if ids.is_empty() {
            continue;
        }
        let cats = ids
            .into_iter()
            .map(|id| Category {
                id,
                // Registry notifications cover writes between these more expensive inventories.
                base: if crate::identity::category(id) { Duration::from_secs(120) } else { base },
                interval: base,
                next: now,
                cost: None,
                items: None,
                started: false,
                failed: false,
            })
            .collect();
        let poller = Poller {
            cats,
            sink: sink.clone(),
            stop: stop.clone(),
            p: p.clone(),
            pool: pool.clone(),
            startup: startup.clone(),
        };
        super::spawn(threads, name, move || poller.run());
    }
}

fn set_status(sink: &Sink, s: &Startup) {
    let done = s.done.load(Relaxed);
    let cats = if s.total == 1 { "1 category".to_string() } else { format!("{} categories", s.total) };
    let text = if done < s.total {
        format!("System: {} (first scan: {} done)", cats, done)
    } else {
        format!("System: {}", cats)
    };
    let shared = sink.shared();
    if let Ok(mut t) = shared.system.lock() {
        *t = text;
    }
    if done >= s.total {
        shared.system_ready.store(true, Relaxed);
    }
}

struct Poller {
    cats: Vec<Category>,
    sink: Sink,
    /// Disconnected when the monitor stops.
    stop: Receiver<()>,
    p: Arc<ScanProgress>,
    pool: Option<Arc<rayon::ThreadPool>>,
    startup: Arc<Startup>,
}

impl Poller {
    fn run(mut self) {
        loop {
            let Some(i) = (0..self.cats.len()).min_by_key(|&i| self.cats[i].next) else { return };
            let wait = self.cats[i].next.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                match self.stop.recv_timeout(wait) {
                    Err(RecvTimeoutError::Timeout) => {}
                    _ => return,
                }
            }
            if self.sink.stopping() {
                return;
            }
            self.scan(i);
        }
    }

    fn scan(&mut self, i: usize) {
        let time = win::filetime_now();
        let started = Instant::now();
        let id = self.cats[i].id;
        let p = &*self.p;
        // The scanners read many system sources: a bug in one must not end the monitor.
        let result = catch_unwind(AssertUnwindSafe(|| crate::scan::system::scan_categories(&[id], p)));
        let took = started.elapsed();
        if self.p.cancelled() {
            return;
        }
        let c = &mut self.cats[i];
        let cost = c.cost.map_or(took, |old| (old + took) / 2);
        c.cost = Some(cost);
        c.interval = c.base.max(cost * DUTY);
        c.next = Instant::now() + c.interval;
        let first = !c.started;
        c.started = true;
        match result {
            Ok(items) => {
                c.failed = false;
                if let Some(old) = c.items.replace(items) {
                    let mut changes = compare::diff_system(&old, c.items.as_deref().unwrap_or_default());
                    if !changes.is_empty() {
                        run_in(self.pool.as_deref(), || compare::classify(&mut changes));
                        for ch in changes {
                            self.sink.send(LiveEvent::from_change(ch, time));
                        }
                    }
                }
            }
            Err(_) => {
                c.next = Instant::now() + c.interval * BACKOFF;
                if !c.failed {
                    c.failed = true;
                    let label = rules::label(id);
                    self.sink.info(label, format!("Could not scan {}: the scanner failed", label));
                }
            }
        }
        if first {
            self.startup.done.fetch_add(1, Relaxed);
            set_status(&self.sink, &self.startup);
        }
    }
}
