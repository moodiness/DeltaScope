//! Events that clearing a log erased, read back from the shadow copies Windows made before.
//!
//! The important events tell when a log was cleared: event 1102 in the Security log, event 104 of
//! the System log for the others (its Channel field names the log). A shadow copy of the drive
//! that holds the log (System Restore, a backup, or the copy DeltaScope makes with a snapshot),
//! made before the clearing, still holds the log as it was then. As administrator (shadow copies
//! and the Security log need it), the log is copied out of each such shadow copy into a temporary
//! folder, deleted afterwards, and read with the same queries as the live log. An event is read
//! back when a clearing of its log came after it; the events written between the shadow copy and
//! the clearing are lost. The logs found in the shadow copies can tell older clearings, which the
//! last one erased: each event read back is said erased by the first clearing of its log after it.
//!
//! The result is kept until the clearings or the shadow copies change: the live monitor reads the
//! important events every few seconds.

use std::collections::HashSet;
use std::sync::Mutex;

use super::important_events::{read_events_in_file, EventQuery, EventRecord};
use crate::win;

/// Shadow copies read per log at most: the newest ones made before its last clearing.
const MAX_SHADOWS: usize = 4;
/// FILETIME ticks in a day.
const DAY: u64 = 24 * 3600 * 10_000_000;

/// A clearing of a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clearing {
    /// The log cleared ("Security", "Microsoft-Windows-PowerShell/Operational")
    pub log: String,
    /// When (FILETIME)
    pub time: u64,
}

/// An event read back from a shadow copy.
#[derive(Clone, Debug, PartialEq)]
pub struct ReadBack {
    pub event: EventRecord,
    /// The clearing that erased it: the first one of its log after it (FILETIME)
    pub erased: u64,
    /// When the shadow copy it was read from was made, as shown ("2026-12-19 22:43:05")
    pub shadow: String,
}

/// The clearings that `events` (important events) tell, by log then time.
pub fn clearings(events: &[EventRecord]) -> Vec<Clearing> {
    let mut v: Vec<Clearing> = events
        .iter()
        .filter_map(|e| {
            let log = match (e.channel.as_str(), e.id) {
                ("Security", 1102) => "Security".to_string(),
                ("System", 104) => e.data.iter().find(|(k, _)| k == "Channel").map(|(_, c)| c.trim().to_string()).filter(|c| !c.is_empty())?,
                _ => return None,
            };
            Some(Clearing { log, time: e.time })
        })
        .collect();
    v.sort_by(|a, b| a.log.cmp(&b.log).then(a.time.cmp(&b.time)));
    v.dedup();
    v
}

/// The events of the cleared logs that the shadow copies made before still hold, for the queries
/// of those logs (`queries` of the important events, `days` back). Administrators only: nothing
/// otherwise.
pub fn read_back(clearings: &[Clearing], queries: &[EventQuery], days: u32) -> Vec<ReadBack> {
    if clearings.is_empty() || !win::is_admin() {
        return Vec::new();
    }
    let shadows = crate::recover::shadow_copies();
    let key: Vec<String> = clearings.iter().map(|c| format!("{}@{}", c.log, c.time)).chain(shadows.iter().map(|s| s.id.clone())).collect();
    static CACHE: Mutex<Option<(Vec<String>, Vec<ReadBack>)>> = Mutex::new(None);
    if let Some((k, v)) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        if *k == key {
            return v.clone();
        }
    }
    // Shadow copies are dated in local time
    let mut local = crate::timeline::Local::default();
    let since = local.local(win::filetime_now().saturating_sub(u64::from(days) * DAY));
    // Each cleared log as the shadow copies made before its last clearing hold it, newest first
    let mut held: Vec<(&str, &str, Vec<EventRecord>)> = Vec::new();
    let mut logs: Vec<&str> = clearings.iter().map(|c| c.log.as_str()).collect();
    logs.sort_unstable();
    logs.dedup();
    for log in logs {
        let last = local.local(clearings.iter().filter(|c| c.log == log).map(|c| c.time).max().unwrap_or(0));
        let wanted: Vec<EventQuery> = queries.iter().filter(|q| q.channel == log).copied().collect();
        if wanted.is_empty() {
            continue;
        }
        let file = super::traces::log_file(log).unwrap_or_else(|| format!(r"{}\System32\winevt\Logs\{}.evtx", win::windows_dir(), log.replace('/', "%4")));
        let before = shadows.iter().filter(|s| crate::timeline::parse_local(&s.created).is_some_and(|t| t < last && t >= since));
        for s in before.take(MAX_SHADOWS) {
            let Some(path) = crate::recover::in_shadow(s, &file) else { continue };
            let Ok(dir) = super::locked::TempFolder::new("log") else { continue };
            let copy = dir.file("log.evtx");
            if std::fs::copy(&path, &copy).is_err() {
                continue;
            }
            held.push((log, &s.created, read_events_in_file(&copy.to_string_lossy(), &wanted, days).events));
        }
    }
    // The older clearings, which the last ones erased, are in the logs of the shadow copies
    let mut all = clearings.to_vec();
    for (_, _, events) in &held {
        all.extend(self::clearings(events));
    }
    let mut out = Vec::new();
    let mut seen: HashSet<(&str, u64, u64)> = HashSet::new();
    for (log, shadow, events) in held {
        let times: Vec<u64> = all.iter().filter(|c| c.log == log).map(|c| c.time).collect();
        out.extend(select(events, &times, shadow).into_iter().filter(|b| seen.insert((log, b.event.record_id, b.event.time))));
    }
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((key, out.clone()));
    out
}

/// The events of a shadow copy's log (made at `shadow`) that a clearing of the log erased: the
/// ones older than one of `clearings` (FILETIME), each with the first clearing after it.
fn select(events: Vec<EventRecord>, clearings: &[u64], shadow: &str) -> Vec<ReadBack> {
    events
        .into_iter()
        .filter_map(|e| {
            let erased = clearings.iter().copied().filter(|&t| t > e.time).min()?;
            Some(ReadBack { event: e, erased, shadow: shadow.to_string() })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(channel: &str, id: u32, record_id: u64, time: u64, data: &[(&str, &str)]) -> EventRecord {
        EventRecord {
            channel: channel.into(),
            provider: String::new(),
            id,
            record_id,
            time,
            data: data.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }
    }

    #[test]
    fn clearings_of_the_logs() {
        let events = [
            event("System", 7045, 1, 50, &[("ServiceName", "x")]),
            event("Security", 1102, 2, 300, &[]),
            event("System", 104, 3, 200, &[("Channel", "System")]),
            event("System", 104, 4, 100, &[("Channel", "Microsoft-Windows-PowerShell/Operational")]),
            event("System", 104, 5, 150, &[("Channel", " ")]),
            event("Security", 1102, 2, 300, &[]),
        ];
        let c = clearings(&events);
        let pairs: Vec<(&str, u64)> = c.iter().map(|c| (c.log.as_str(), c.time)).collect();
        assert_eq!(pairs, [("Microsoft-Windows-PowerShell/Operational", 100), ("Security", 300), ("System", 200)]);
    }

    #[test]
    fn events_a_clearing_erased() {
        // Cleared at 100 and 300 (in any order): an event at 50 was erased at 100, one at 200 at
        // 300; one at 400 came after (the live log has it)
        let shadow = vec![event("Security", 4720, 1, 50, &[]), event("Security", 4720, 2, 200, &[]), event("Security", 4720, 3, 400, &[])];
        let back = select(shadow, &[300, 100], "2026-12-19 22:43:05");
        let got: Vec<(u64, u64)> = back.iter().map(|b| (b.event.record_id, b.erased)).collect();
        assert_eq!(got, [(1, 100), (2, 300)]);
        assert!(back.iter().all(|b| b.shadow == "2026-12-19 22:43:05"));
        assert!(select(vec![event("Security", 4720, 9, 500, &[])], &[100], "x").is_empty());
    }

    /// A log saved to a file, as a shadow copy holds it, reads as the live one. Administrators only
    /// (wevtutil saves logs for them); prints counts only.
    #[test]
    fn reads_a_saved_copy_of_a_log() {
        if !win::is_admin() {
            println!("Not run: administrator rights are needed");
            return;
        }
        let dir = super::super::locked::TempFolder::new("test-log").unwrap();
        let file = dir.file("System.evtx");
        let saved = std::process::Command::new("wevtutil")
            .args(["epl", "System"])
            .arg(&file)
            .arg("/q:*[System[TimeCreated[timediff(@SystemTime) <= 86400000]]]")
            .status()
            .unwrap();
        assert!(saved.success());
        let all = |max| [EventQuery { channel: "System", ids: &[], filter: "", level_max: 0, max }];
        let copy = read_events_in_file(&file.to_string_lossy(), &all(50), 1);
        assert!(copy.problems.is_empty(), "{:?}", copy.problems);
        assert!(!copy.events.is_empty());
        assert!(copy.events.iter().all(|e| e.channel == "System"));
        assert!(copy.events.windows(2).all(|w| w[0].time >= w[1].time));
        let live = super::super::important_events::read_events(&all(1000), 1);
        assert!(live.events.iter().any(|e| e.record_id == copy.events[0].record_id && e.time == copy.events[0].time));
        println!("{} events read from a saved copy of the System log", copy.events.len());
    }

    /// Deletes what the end-to-end test made, even when it fails.
    struct Cleanup {
        log: &'static str,
        shadow: Option<String>,
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(id) = &self.shadow {
                let _ = crate::recover::delete_shadow(id);
            }
            let _ = std::process::Command::new("powershell")
                .args(["-NoProfile", "-Command", &format!("Remove-EventLog -LogName {}", self.log)])
                .status();
        }
    }

    #[test]
    #[ignore = "makes a log of its own and a shadow copy of drive C:, clears that log, then deletes both"]
    fn reads_back_a_cleared_log() {
        use std::time::{Duration, Instant};
        const LOG: &str = "DeltaScopeTest";
        let wanted = [EventQuery { channel: LOG, ids: &[4242], filter: "", level_max: 0, max: 10 }];
        assert!(win::is_admin(), "administrator rights are needed");
        let mut cleanup = Cleanup { log: LOG, shadow: None };
        let wrote = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command"])
            .arg(format!("New-EventLog -LogName {LOG} -Source {LOG}; Write-EventLog -LogName {LOG} -Source {LOG} -EventId 4242 -EntryType Warning -Message 'Erased, then read back'"))
            .status()
            .unwrap();
        assert!(wrote.success());
        // A shadow copy holds what the Event Log service has written to the file: wait for it
        let file = super::super::traces::log_file(LOG).expect("the test log has no file");
        let dir = super::super::locked::TempFolder::new("test-log").unwrap();
        let in_file = |from: &str, name: &str| {
            let copy = dir.file(name);
            super::super::locked::copy_file(std::path::Path::new(from), &copy).ok()?;
            Some(read_events_in_file(&copy.to_string_lossy(), &wanted, 1).events.len())
        };
        let started = Instant::now();
        while in_file(&file, "live.evtx") != Some(1) {
            assert!(started.elapsed() < Duration::from_secs(120), "the Event Log service did not write the event to {}", file);
            std::thread::sleep(Duration::from_secs(2));
        }
        let shadow = crate::recover::create_shadow("C:").unwrap();
        cleanup.shadow = Some(shadow.id.clone());
        assert!(std::process::Command::new("wevtutil").args(["cl", LOG]).status().unwrap().success());
        std::thread::sleep(Duration::from_secs(2));
        let clears = [EventQuery { channel: "System", ids: &[104], filter: "", level_max: 0, max: 50 }];
        let found = clearings(&super::super::important_events::read_events(&clears, 1).events);
        assert!(found.iter().any(|c| c.log == LOG), "{:?}", found);
        let back = read_back(&found, &wanted, 1);
        let held = crate::recover::in_shadow(&shadow, &file).and_then(|p| in_file(&p, "shadow.evtx"));
        assert_eq!(back.len(), 1, "{:?}; shadow copy {:?} holds {:?} of the events", back, shadow, held);
        assert_eq!((back[0].event.id, back[0].event.channel.as_str()), (4242, LOG));
        assert_eq!(back[0].shadow, shadow.created);
        assert!(found.iter().any(|c| c.log == LOG && c.time == back[0].erased));
    }
}
