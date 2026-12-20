//! What happened on a PC, day by day, as one snapshot tells it: files created and modified,
//! folders created, registry keys changed, programs run, the important events of its logs, files
//! opened, commands typed, devices plugged in and removed, BITS transfers, and program crashes.
//!
//! Times are local: files and keys are dated in UTC and converted with this PC's time zone; the
//! dates of system items were written in the local time of the PC that took the snapshot.

use std::collections::HashMap;

use rayon::prelude::*;

use crate::contents::{Contents, Entry};
use crate::model::SysItem;
use crate::scan::devices::{FIRST_INSTALLED, LAST_CONNECTED, LAST_REMOVED};
use crate::scan::exec_traces::PCA_LAUNCHED;
use crate::scan::recent::{FIRST_OPENED, LAST_OPENED, LAST_TYPED};

/// 100 ns ticks per second, hour and day.
const SECOND: u64 = 10_000_000;
const HOUR: u64 = 3600 * SECOND;
pub const DAY: u64 = 24 * HOUR;
/// A PCA launch this close to a run another source dated is the same run: the sources do not date
/// a start at the same instant (Prefetch writes its time about ten seconds after it).
const SAME_RUN: u64 = 30 * SECOND;
/// Dates before 1980 are placeholders (1601, 1970...) rather than real events.
const OLDEST: u64 = 119_600_064_000_000_000;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum What {
    FileCreated,
    FileModified,
    FolderCreated,
    KeyChanged,
    ProgramRun,
    Event,
    FileOpened,
    CommandTyped,
    DeviceConnected,
    DeviceRemoved,
    Transfer,
    Crash,
}

impl What {
    pub const COUNT: usize = 12;
    pub const ALL: [What; What::COUNT] = [
        What::FileCreated,
        What::FileModified,
        What::FolderCreated,
        What::KeyChanged,
        What::ProgramRun,
        What::Event,
        What::FileOpened,
        What::CommandTyped,
        What::DeviceConnected,
        What::DeviceRemoved,
        What::Transfer,
        What::Crash,
    ];

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn label(self) -> &'static str {
        match self {
            What::FileCreated => "File created",
            What::FileModified => "File modified",
            What::FolderCreated => "Folder created",
            What::KeyChanged => "Registry key changed",
            What::ProgramRun => "Program run",
            What::Event => "Event",
            What::FileOpened => "File opened",
            What::CommandTyped => "Command typed",
            What::DeviceConnected => "Device plugged in",
            What::DeviceRemoved => "Device removed",
            What::Transfer => "BITS transfer",
            What::Crash => "Program crashed",
        }
    }

    /// "12 files created"
    pub fn count(self, n: u64) -> String {
        let (one, many) = match self {
            What::FileCreated => ("file created", "files created"),
            What::FileModified => ("file modified", "files modified"),
            What::FolderCreated => ("folder created", "folders created"),
            What::KeyChanged => ("registry key changed", "registry keys changed"),
            What::ProgramRun => ("program run", "programs run"),
            What::Event => ("event", "events"),
            What::FileOpened => ("file opened", "files opened"),
            What::CommandTyped => ("command typed", "commands typed"),
            What::DeviceConnected => ("device plugged in", "devices plugged in"),
            What::DeviceRemoved => ("device removed", "devices removed"),
            What::Transfer => ("BITS transfer", "BITS transfers"),
            What::Crash => ("program crash", "program crashes"),
        };
        format!("{} {}", crate::text::num(n), if n == 1 { one } else { many })
    }
}

/// Where a moment of the timeline comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum At {
    Files(Entry),
    Registry(Entry),
    /// A system item, by index in `Contents::system`
    Item(u32),
}

/// One moment of the timeline.
#[derive(Clone, Copy, Debug)]
pub struct Moment {
    /// Local time in 100 ns ticks since 1601: the day is `time / DAY`
    pub time: u64,
    pub what: What,
    pub at: At,
}

/// Converts UTC FILETIMEs to local time. The offset is looked up once per hour of UTC time:
/// daylight saving time starts and ends on the hour.
#[derive(Default)]
pub struct Local {
    offsets: HashMap<u64, i64>,
}

impl Local {
    pub fn local(&mut self, utc: u64) -> u64 {
        let hour = utc / HOUR;
        let off = *self.offsets.entry(hour).or_insert_with(|| offset(hour * HOUR));
        (utc as i64 + off).max(0) as u64
    }
}

fn offset(utc: u64) -> i64 {
    let Some(t) = crate::win::local_time(utc) else { return 0 };
    systemtime_ticks(&t).map_or(0, |l| l as i64 - utc as i64)
}

fn systemtime_ticks(t: &windows_sys::Win32::Foundation::SYSTEMTIME) -> Option<u64> {
    let mut ft = windows_sys::Win32::Foundation::FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let ok = unsafe { windows_sys::Win32::System::Time::SystemTimeToFileTime(t, &mut ft) };
    (ok != 0).then(|| crate::win::ft_to_u64(&ft))
}

/// "2026-12-17 13:28:02" (local time, as system items keep it) to local ticks.
pub fn parse_local(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 16 || b[4] != b'-' || b[7] != b'-' || b[10] != b' ' || b[13] != b':' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<u16>().ok();
    let second = if b.len() >= 19 && b[16] == b':' { n(17..19)? } else { 0 };
    let t = windows_sys::Win32::Foundation::SYSTEMTIME {
        wYear: n(0..4)?,
        wMonth: n(5..7)?,
        wDayOfWeek: 0,
        wDay: n(8..10)?,
        wHour: n(11..13)?,
        wMinute: n(14..16)?,
        wSecond: second,
        wMilliseconds: 0,
    };
    systemtime_ticks(&t)
}

/// The dates a system item holds, with what they mean. "Run times" lists every run Prefetch
/// remembers; "Last run" is used when there is no such list. The launch PCA dates is one more
/// run, unless it is one of these.
pub fn item_moments(it: &SysItem) -> Vec<(u64, What)> {
    let mut v = Vec::new();
    match it.category.as_str() {
        "executed" => {
            let runs: Vec<u64> = it.get("Run times").map(|s| s.split(';').filter_map(|t| parse_local(t.trim())).collect()).unwrap_or_default();
            if runs.is_empty() {
                v.extend(it.get("Last run").and_then(parse_local).map(|t| (t, What::ProgramRun)));
            } else {
                v.extend(runs.into_iter().map(|t| (t, What::ProgramRun)));
            }
            if let Some(t) = it.get(PCA_LAUNCHED).and_then(parse_local).filter(|t| !v.iter().any(|(r, _)| r.abs_diff(*t) <= SAME_RUN)) {
                v.push((t, What::ProgramRun));
            }
        }
        "events" => v.extend(it.get("Time").and_then(parse_local).map(|t| (t, What::Event))),
        "eventlogs" => v.extend(it.get("Last cleared").and_then(parse_local).map(|t| (t, What::Event))),
        "opened" => {
            let last = it.get(LAST_OPENED).and_then(parse_local);
            let first = it.get(FIRST_OPENED).and_then(parse_local).filter(|f| Some(*f) != last);
            v.extend(first.into_iter().chain(last).map(|t| (t, What::FileOpened)));
        }
        "commands" => v.extend(it.get(LAST_TYPED).and_then(parse_local).map(|t| (t, What::CommandTyped))),
        "crashes" => v.extend(it.get(crate::scan::crashes::TIME).and_then(parse_local).map(|t| (t, What::Crash))),
        "devices" => {
            let last = it.get(LAST_CONNECTED).and_then(parse_local);
            let first = it.get(FIRST_INSTALLED).and_then(parse_local).filter(|f| Some(*f) != last);
            v.extend(first.into_iter().chain(last).map(|t| (t, What::DeviceConnected)));
            v.extend(it.get(LAST_REMOVED).and_then(parse_local).map(|t| (t, What::DeviceRemoved)));
        }
        "bits" => {
            let created = it.get("Created").and_then(parse_local);
            let completed = it.get("Completed").and_then(parse_local).filter(|c| Some(*c) != created);
            v.extend(created.into_iter().chain(completed).map(|t| (t, What::Transfer)));
        }
        _ => {}
    }
    v
}

/// What a moment of a system item was, when the item has several dates: "first opened",
/// "first plugged in", "created", "completed".
pub fn item_moment_name(it: &SysItem, time: u64, what: What) -> Option<&'static str> {
    let at = |k: &str| it.get(k).and_then(parse_local) == Some(time);
    match what {
        What::FileOpened if at(FIRST_OPENED) && !at(LAST_OPENED) => Some("first opened"),
        What::FileOpened if it.get(FIRST_OPENED).is_some() => Some("last opened"),
        What::DeviceConnected if at(FIRST_INSTALLED) && !at(LAST_CONNECTED) => Some("first plugged in"),
        What::DeviceConnected if it.get(FIRST_INSTALLED).is_some() => Some("last plugged in"),
        What::Transfer if at("Created") => Some("created"),
        What::Transfer if at("Completed") => Some("completed"),
        _ => None,
    }
}

/// The name of a system item in the timeline: events and crashes without the time their key
/// starts with.
pub fn item_name(it: &SysItem) -> &str {
    match it.key.split_once(" · ") {
        Some((_, rest)) if it.category == "events" || it.category == "crashes" => rest,
        _ => &it.key,
    }
}

/// The number of moments of each kind, per local day.
pub struct DayCounts {
    /// Local day number (`time / DAY`) and counts by `What::index`, newest day first
    pub days: Vec<(u64, [u64; What::COUNT])>,
}

/// Counts the moments of a snapshot per day.
pub fn days(c: &Contents) -> DayCounts {
    let mut counts: HashMap<u64, [u64; What::COUNT]> = HashMap::new();
    each(c, &mut |t, what, _| {
        counts.entry(t / DAY).or_insert([0; What::COUNT])[what.index()] += 1;
    });
    let mut days: Vec<(u64, [u64; What::COUNT])> = counts.into_iter().collect();
    days.sort_unstable_by_key(|d| std::cmp::Reverse(d.0));
    DayCounts { days }
}

/// The moments between two local times (`from..to`), newest first, of the kinds wanted.
pub fn moments(c: &Contents, from: u64, to: u64, wanted: &[bool; What::COUNT]) -> Vec<Moment> {
    let mut v = Vec::new();
    each(c, &mut |time, what, at| {
        if time >= from && time < to && wanted[what.index()] {
            v.push(Moment { time, what, at });
        }
    });
    v.par_sort_unstable_by(|a, b| b.time.cmp(&a.time).then_with(|| a.what.cmp(&b.what)));
    v
}

/// Calls `f` for every dated moment of the snapshot (local time).
fn each(c: &Contents, f: &mut dyn FnMut(u64, What, At)) {
    let mut local = Local::default();
    let mut add = |utc: u64, what: What, at: At, f: &mut dyn FnMut(u64, What, At)| {
        if utc >= OLDEST {
            f(local.local(utc), what, at);
        }
    };
    for (i, n) in c.dirs.iter().enumerate() {
        if n.added() {
            continue;
        }
        add(n.ctime, What::FolderCreated, At::Files(Entry::Node(i as u32)), f);
        for j in n.items..n.items + n.item_count {
            let file = &c.files[j as usize];
            add(file.ctime, What::FileCreated, At::Files(Entry::Item(j)), f);
            // A file written when it was created is only "created"
            if file.mtime > file.ctime + SECOND {
                add(file.mtime, What::FileModified, At::Files(Entry::Item(j)), f);
            }
        }
    }
    for (i, n) in c.keys.iter().enumerate() {
        if !n.added() && n.mtime > 0 {
            add(n.mtime, What::KeyChanged, At::Registry(Entry::Node(i as u32)), f);
        }
    }
    for (i, it) in c.system.iter().enumerate() {
        for (t, what) in item_moments(it) {
            if t >= OLDEST {
                f(t, what, At::Item(i as u32));
            }
        }
    }
}

/// "2026-12-18 (Friday)" for a local day number.
pub fn day_label(day: u64) -> String {
    let ft = crate::win::u64_to_ft(day * DAY);
    let mut t: windows_sys::Win32::Foundation::SYSTEMTIME = unsafe { std::mem::zeroed() };
    if unsafe { windows_sys::Win32::System::Time::FileTimeToSystemTime(&ft, &mut t) } == 0 {
        return "?".into();
    }
    const DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
    format!("{:04}-{:02}-{:02} ({})", t.wYear, t.wMonth, t.wDay, DAYS[t.wDayOfWeek as usize % 7])
}

/// "13:28:02" for local ticks.
pub fn time_label(time: u64) -> String {
    let s = (time / SECOND) % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// The local day number of a date typed as "2026-12-18".
pub fn parse_day(s: &str) -> Option<u64> {
    parse_local(&format!("{} 00:00:00", s.trim())).map(|t| t / DAY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_dates() {
        let t = parse_local("2026-12-18 13:28:02").unwrap();
        assert_eq!(time_label(t), "13:28:02");
        assert_eq!(day_label(t / DAY), "2026-12-18 (Friday)");
        assert_eq!(parse_day("2026-12-18"), Some(t / DAY));
        assert_eq!(parse_local("2026-12-18 13:28"), Some(t - 2 * SECOND));
        assert!(parse_local("18/12/2026").is_none());
        // UTC to local and back to the same text as format_filetime
        let utc = crate::win::filetime_now();
        let mut l = Local::default();
        let local = l.local(utc);
        let text = crate::win::format_filetime(utc);
        assert_eq!(parse_local(&text), Some(local / SECOND * SECOND));
    }

    #[test]
    fn dates_of_items() {
        let mut run = SysItem::new("executed", r"C:\Tools\x.exe");
        run.set("Last run", "2026-12-18 10:00:00");
        run.set("Run times", "2026-12-18 10:00:00; 2026-12-17 09:30:00");
        let m = item_moments(&run);
        assert_eq!(m.len(), 2);
        assert!(m.iter().all(|(_, w)| *w == What::ProgramRun));
        // The launch PCA dates: the same run as the one Prefetch dated seconds later, or one more
        run.set(PCA_LAUNCHED, "2026-12-18 09:59:52");
        assert_eq!(item_moments(&run).len(), 2);
        run.set(PCA_LAUNCHED, "2026-12-19 08:00:00");
        assert_eq!(item_moments(&run).len(), 3);
        let mut pca = SysItem::new("executed", r"C:\Tools\y.exe");
        pca.set(PCA_LAUNCHED, "2026-12-19 08:00:00");
        assert_eq!(item_moments(&pca), vec![(parse_local("2026-12-19 08:00:00").unwrap(), What::ProgramRun)]);
        let mut e = SysItem::new("events", "System 7045 #123");
        e.set("Time", "2026-12-18 10:05:00");
        assert_eq!(item_moments(&e), vec![(parse_local("2026-12-18 10:05:00").unwrap(), What::Event)]);
        let mut opened = SysItem::new("opened", r"D:\Report.docx");
        opened.set(LAST_OPENED, "2026-12-18 11:00:00");
        opened.set(FIRST_OPENED, "2026-12-01 08:00:00");
        let m = item_moments(&opened);
        assert_eq!(m.len(), 2);
        assert!(m.iter().all(|(_, w)| *w == What::FileOpened));
        assert_eq!(item_moment_name(&opened, parse_local("2026-12-01 08:00:00").unwrap(), What::FileOpened), Some("first opened"));
        assert_eq!(item_moment_name(&opened, parse_local("2026-12-18 11:00:00").unwrap(), What::FileOpened), Some("last opened"));
        let mut usb = SysItem::new("devices", "USB stick");
        usb.set(FIRST_INSTALLED, "2026-12-18 09:00:00");
        usb.set(LAST_CONNECTED, "2026-12-18 09:00:00");
        usb.set(LAST_REMOVED, "2026-12-18 09:30:00");
        assert_eq!(
            item_moments(&usb),
            vec![(parse_local("2026-12-18 09:00:00").unwrap(), What::DeviceConnected), (parse_local("2026-12-18 09:30:00").unwrap(), What::DeviceRemoved)]
        );
        let mut job = SysItem::new("bits", "Update");
        job.set("Created", "2026-12-18 09:00:00");
        job.set("Completed", "2026-12-18 09:05:00");
        job.set("Modified", "2026-12-18 09:05:00");
        assert_eq!(item_moments(&job).len(), 2);
        assert_eq!(item_moment_name(&job, parse_local("2026-12-18 09:05:00").unwrap(), What::Transfer), Some("completed"));
        let mut typed = SysItem::new("commands", "Run box · notepad");
        typed.set(LAST_TYPED, "2026-12-18 12:00:00");
        assert_eq!(item_moments(&typed), vec![(parse_local("2026-12-18 12:00:00").unwrap(), What::CommandTyped)]);
        let mut cleared = SysItem::new("eventlogs", "System");
        cleared.set("Last cleared", "2026-12-18 01:03:43 by PC\\user");
        assert_eq!(item_moments(&cleared).len(), 1);
        let mut crash = SysItem::new("crashes", "2026-12-18 13:00:00 · game.exe (fa153823)");
        crash.set(crate::scan::crashes::TIME, "2026-12-18 13:00:00");
        assert_eq!(item_moments(&crash), vec![(parse_local("2026-12-18 13:00:00").unwrap(), What::Crash)]);
        assert_eq!(item_name(&crash), "game.exe (fa153823)");
        assert!(item_moments(&SysItem::new("services", "x")).is_empty());
    }
}
