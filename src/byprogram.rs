//! Changes grouped by the program that made them. Watching as administrator, the live monitor,
//! the background watch and recordings name the program behind each change: this lists, for each
//! program, the files and folders, registry keys and values and system items it created,
//! modified, renamed or deleted, the repeated changes of one item merged into one line.
//!
//! Changes come from live events, comparisons, recordings, daily background logs and the CSV
//! exports of the live monitor and "monitor --log".

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use crate::etw;
use crate::model::{Change, ChangeKind};
use crate::monitor::{LiveEvent, LiveKind};
use crate::program_filter::ProgramFilter;
use crate::rules;
use crate::watchlog::Records;
use crate::win;

/// Where the changes that no program was tied to are listed.
pub const UNTRACED: &str = "(program not traced)";

/// What happened to an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Action {
    Created = 0,
    Modified = 1,
    Renamed = 2,
    Deleted = 3,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::Created => "Created",
            Action::Modified => "Modified",
            Action::Renamed => "Renamed",
            Action::Deleted => "Deleted",
        }
    }

    /// As the exports write it ("Added", "Modified", "Renamed", "Deleted"). None for the monitor's
    /// own messages ("Info").
    fn parse(s: &str) -> Option<Action> {
        match s.trim().to_ascii_lowercase().as_str() {
            "added" | "created" => Some(Action::Created),
            "modified" | "changed" => Some(Action::Modified),
            "renamed" | "moved" => Some(Action::Renamed),
            "deleted" | "removed" => Some(Action::Deleted),
            _ => None,
        }
    }
}

/// One change as it was seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// When, as shown ("2026-12-20 20:43:24"); empty when not known (comparisons).
    pub time: String,
    pub action: Action,
    /// Category id (see rules::CATEGORIES), or the label of a category this version does not know.
    pub category: String,
    pub path: String,
    pub details: String,
    pub noise: bool,
    /// Point of interest.
    pub poi: bool,
    pub reason: String,
    /// Writes merged into it (at least 1).
    pub count: u64,
    /// The programs that made it, as the monitor names them ("C:\…\setup.exe (process 12); …",
    /// "(probably)" at the end when it guessed); empty when not known.
    pub program: String,
}

impl Seen {
    /// A change of the live monitor or the background watch (None for its own messages).
    pub fn of_event(ev: &LiveEvent) -> Option<Seen> {
        let action = match ev.kind {
            LiveKind::Added => Action::Created,
            LiveKind::Modified => Action::Modified,
            LiveKind::Renamed => Action::Renamed,
            LiveKind::Deleted => Action::Deleted,
            LiveKind::Info => return None,
        };
        Some(Seen { time: win::format_filetime(ev.time), action, count: u64::from(ev.count.max(1)), ..Seen::of_change(&ev.change) })
    }

    /// A comparison may include the time of the last change from the background log.
    pub fn of_change(c: &Change) -> Seen {
        let c = &*crate::identity::shared(c);
        let action = match c.kind {
            ChangeKind::Added => Action::Created,
            ChangeKind::Deleted => Action::Deleted,
            ChangeKind::Modified if !c.old_path.is_empty() => Action::Renamed,
            ChangeKind::Modified => Action::Modified,
        };
        Seen {
            time: c.info(crate::model::CHANGED_AT).unwrap_or_default().to_string(),
            action,
            category: c.category.clone(),
            path: c.path.clone(),
            details: c.summary.clone(),
            noise: c.noise,
            poi: c.sensitive,
            reason: c.reason.clone(),
            count: 1,
            program: c.program().unwrap_or("").to_string(),
        }
    }
}

/// Read a live export, a daily log or "monitor --log" one record at a time. The column order
/// varies by source. Older command-line logs stored the reason under "Point of interest".
fn read_csv(path: &Path, mut add: impl FnMut(Seen)) -> Result<(), String> {
    let error = |e| format!("{}: {}", path.display(), e);
    let file = std::fs::File::open(path).map_err(error)?;
    let mut records = Records::new(std::io::BufReader::new(file));
    let head = records.next().map_err(error)?.unwrap_or_default();
    let columns = head.len();
    let col = |name: &str| head.iter().position(|h| h.trim().eq_ignore_ascii_case(name));
    let (Some(action), Some(category), Some(item)) = (col("Action"), col("Category"), col("Path")) else {
        return Err(format!(
            "{}: not a list of changes of DeltaScope (the live monitor's CSV export, a log of the background watch or of \"monitor --log\")",
            path.display()
        ));
    };
    let (time, details, noise, poi, reason, count, program) =
        (col("Time"), col("Details"), col("Noise"), col("Point of interest"), col("Reason"), col("Count"), col("Program"));
    fn get(r: &[String], i: Option<usize>) -> &str {
        i.and_then(|i| r.get(i)).map(|s| s.as_str()).unwrap_or("")
    }
    let yes = |s: &str| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("no");
    while let Some(r) = records.next().map_err(error)? {
        if r.len() != columns {
            continue;
        }
        let Some(act) = Action::parse(&r[action]) else { continue };
        let category = rules::id_of_label(&r[category]);
        if category == "monitor" {
            continue;
        }
        let flag = get(r, poi).trim();
        let reason = match reason {
            Some(i) => &r[i],
            None if yes(flag) && !flag.eq_ignore_ascii_case("yes") => flag,
            None => "",
        };
        add(Seen {
            time: get(r, time).trim().to_string(),
            action: act,
            category,
            path: r[item].clone(),
            details: get(r, details).to_string(),
            noise: yes(get(r, noise)),
            poi: if poi.is_some() { yes(flag) } else { !reason.trim().is_empty() },
            reason: reason.to_string(),
            count: get(r, count).trim().parse::<u64>().unwrap_or(1).max(1),
            program: get(r, program).trim().to_string(),
        });
    }
    Ok(())
}

/// Group multiple logs together, even when selected out of chronological order.
pub fn from_logs<'a>(files: impl IntoIterator<Item = &'a Path>) -> Result<Vec<ProgramChanges>, String> {
    let mut groups = Groups::default();
    let all = ProgramFilter::default();
    for file in files {
        read_csv(file, |s| groups.add(s, &all))?;
    }
    Ok(groups.finish())
}

/// One item and what a program did to it, its repeated changes merged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub category: String,
    pub action: Action,
    pub path: String,
    /// The details of the latest change.
    pub details: String,
    /// When it was first and last seen (empty when not known).
    pub first: String,
    pub last: String,
    /// The changes merged into it.
    pub events: u64,
    /// Noise each time.
    pub noise: bool,
    pub poi: bool,
    pub reasons: Vec<String>,
    /// Other programs made it too.
    pub shared: bool,
    /// The monitor only guessed the program each time (a registry key opened before it started).
    pub probably: bool,
}

/// The changes one program made.
#[derive(Clone, Debug, Default)]
pub struct ProgramChanges {
    /// Its path ("C:\…\setup.exe"), or UNTRACED.
    pub path: String,
    /// Its process numbers.
    pub pids: BTreeSet<u32>,
    pub entries: Vec<Entry>,
}

impl ProgramChanges {
    /// "setup.exe"
    pub fn name(&self) -> &str {
        if self.path == UNTRACED {
            UNTRACED
        } else {
            etw::file_name(&self.path)
        }
    }

    pub fn points_of_interest(&self) -> usize {
        self.entries.iter().filter(|e| e.poi).count()
    }

    pub fn not_noise(&self) -> usize {
        self.entries.iter().filter(|e| !e.noise).count()
    }
}

/// Merge repeated writes as they arrive, so a long watch need only keep one entry per item,
/// action and program. The indexes are discarded before sorting the report.
#[derive(Default)]
pub struct Groups {
    programs: Vec<ProgramChanges>,
    index: HashMap<String, usize>,
    items: Vec<HashMap<(String, Action, String), usize>>,
}

impl Groups {
    pub fn add(&mut self, s: Seen, filter: &ProgramFilter) {
        let line = s.program.trim();
        let probably = line.ends_with(etw::PROBABLY);
        let mut targets = Vec::new();
        let mut first_program = None;
        let mut shared = false;
        for (program, pid) in etw::programs(line) {
            let program = program.trim();
            if program.is_empty() {
                continue;
            }
            shared |= !first_program.get_or_insert(program).eq_ignore_ascii_case(program);
            // A change can match the filter through just one of its writers.
            if !filter.keeps_program(program, pid) {
                continue;
            }
            let i = self.program(program);
            if let Some(n) = pid {
                self.programs[i].pids.insert(n);
            }
            // One event can name several processes running the same executable.
            if !targets.contains(&i) {
                targets.push(i);
            }
        }
        if first_program.is_none() && !filter.shows_only() {
            targets.push(self.program(UNTRACED));
        }
        for i in targets {
            let p = &mut self.programs[i];
            let key = (s.category.clone(), s.action, s.path.to_lowercase());
            match self.items[i].get(&key) {
                Some(&j) => {
                    let e = &mut p.entries[j];
                    if !s.time.is_empty() {
                        if e.first.is_empty() || s.time < e.first {
                            e.first = s.time.clone();
                        }
                        if s.time >= e.last {
                            e.last = s.time.clone();
                            e.details = s.details.clone();
                        }
                    }
                    e.events = e.events.saturating_add(s.count);
                    e.noise &= s.noise;
                    e.poi |= s.poi;
                    if !s.reason.is_empty() && !e.reasons.contains(&s.reason) {
                        e.reasons.push(s.reason.clone());
                    }
                    e.shared |= shared;
                    e.probably &= probably;
                }
                None => {
                    self.items[i].insert(key, p.entries.len());
                    p.entries.push(Entry {
                        category: s.category.clone(),
                        action: s.action,
                        path: s.path.clone(),
                        details: s.details.clone(),
                        first: s.time.clone(),
                        last: s.time.clone(),
                        events: s.count,
                        noise: s.noise,
                        poi: s.poi,
                        reasons: if s.reason.is_empty() { Vec::new() } else { vec![s.reason.clone()] },
                        shared,
                        probably,
                    });
                }
            }
        }
    }

    fn program(&mut self, path: &str) -> usize {
        *self.index.entry(path.to_lowercase()).or_insert_with(|| {
            self.programs.push(ProgramChanges { path: path.to_string(), ..Default::default() });
            self.items.push(HashMap::new());
            self.programs.len() - 1
        })
    }

    /// Show flagged programs first, then the busiest, with untraced changes last.
    pub fn finish(self) -> Vec<ProgramChanges> {
        let mut out = self.programs;
        drop((self.index, self.items));
        for p in &mut out {
            p.entries.sort_by_cached_key(|e| (rules::index_of(&e.category), e.category.clone(), e.action, e.path.to_lowercase()));
        }
        out.sort_by_cached_key(|p| {
            (p.path == UNTRACED, Reverse(p.points_of_interest()), Reverse(p.not_noise()), Reverse(p.entries.len()), p.name().to_lowercase())
        });
        out
    }
}

pub fn group(seen: impl IntoIterator<Item = Seen>, filter: &ProgramFilter) -> Vec<ProgramChanges> {
    let mut groups = Groups::default();
    for s in seen {
        groups.add(s, filter);
    }
    groups.finish()
}

/// The first and last time a change was seen ("" when none is known).
pub fn time_span(groups: &[ProgramChanges]) -> (String, String) {
    let mut first = String::new();
    let mut last = String::new();
    for e in groups.iter().flat_map(|g| &g.entries) {
        if !e.first.is_empty() && (first.is_empty() || e.first < first) {
            first = e.first.clone();
        }
        if e.last > last {
            last = e.last.clone();
        }
    }
    (first, last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(time: &str, action: Action, category: &str, path: &str, program: &str) -> Seen {
        Seen {
            time: time.into(),
            action,
            category: category.into(),
            path: path.into(),
            details: format!("at {}", time),
            noise: false,
            poi: false,
            reason: String::new(),
            count: 1,
            program: program.into(),
        }
    }

    #[test]
    fn groups_changes_by_program() {
        let setup = r"C:\Temp\setup.exe (process 12)";
        let mut v = vec![
            seen("2026-12-20 20:43:10", Action::Modified, "files", r"C:\App\a.dll", setup),
            seen("2026-12-20 20:43:05", Action::Modified, "files", r"C:\APP\A.DLL", setup),
            seen("2026-12-20 20:43:20", Action::Created, "registry", r"HKLM\SOFTWARE\App", &format!("{}; C:\\Windows\\explorer.exe (process 7)", setup)),
            seen("2026-12-20 20:43:30", Action::Created, "services", "AppService", r"C:\Temp\setup.exe (process 13)"),
            seen("2026-12-20 20:43:40", Action::Created, "files", r"C:\App\b.txt", ""),
            seen("2026-12-20 20:43:50", Action::Modified, "registry", r"HKCU\Software\X > v", &format!("{}{}", setup, etw::PROBABLY)),
        ];
        v[0].poi = true;
        v[0].reason = "Unsigned program".into();
        v[1].count = 3;
        let g = group(v, &ProgramFilter::default());
        assert_eq!(g.iter().map(|p| p.name()).collect::<Vec<_>>(), ["setup.exe", "explorer.exe", UNTRACED]);
        let s = &g[0];
        assert_eq!(s.pids.iter().copied().collect::<Vec<_>>(), [12, 13]);
        // Files, registry, then system items; created before modified
        let order: Vec<(&str, Action)> = s.entries.iter().map(|e| (e.category.as_str(), e.action)).collect();
        assert_eq!(order, [("files", Action::Modified), ("registry", Action::Created), ("registry", Action::Modified), ("services", Action::Created)]);
        let dll = &s.entries[0];
        assert_eq!((dll.first.as_str(), dll.last.as_str(), dll.events), ("2026-12-20 20:43:05", "2026-12-20 20:43:10", 4));
        assert_eq!(dll.details, "at 2026-12-20 20:43:10");
        assert!(dll.poi && !dll.shared && !dll.probably);
        assert_eq!(dll.reasons, ["Unsigned program"]);
        assert!(s.entries[1].shared && g[1].entries[0].shared);
        assert!(s.entries[2].probably);
        assert_eq!(g[2].entries.len(), 1);
        assert_eq!(time_span(&g), ("2026-12-20 20:43:05".to_string(), "2026-12-20 20:43:50".to_string()));
    }

    #[test]
    fn one_change_from_two_processes_of_the_same_program() {
        let mut c = Change::new("files", ChangeKind::Modified, r"C:\folder\new.txt");
        c.old_path = r"C:\folder\old.txt".into();
        c.info.push((crate::model::PROGRAM.into(), r"C:\Test.exe (process 6); C:\test.exe (process 9)".into()));
        c.info.push((crate::model::CHANGED_AT.into(), "2026-12-20 09:00:00".into()));
        let groups = group([Seen::of_change(&c)], &ProgramFilter::default());
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].pids, BTreeSet::from([6, 9]));
        let entry = &groups[0].entries[0];
        assert_eq!(entry.action, Action::Renamed);
        assert_eq!(entry.last, "2026-12-20 09:00:00");
        assert!(!entry.shared);
        assert_eq!(entry.events, 1);
        let filtered = group([Seen::of_change(&c)], &ProgramFilter::parse("9"));
        assert_eq!(filtered[0].pids, BTreeSet::from([9]));
        assert!(!filtered[0].entries[0].shared);
    }

    #[test]
    fn a_shared_event_does_not_bring_back_a_hidden_program() {
        let shared = seen("", Action::Created, "files", "test.txt", r"C:\a.exe (process 1); C:\b.exe (process 2)");
        let unknown = seen("", Action::Modified, "files", "other.txt", "");
        let groups = group([shared, unknown], &ProgramFilter::parse("a.exe"));
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name(), "a.exe");
        assert!(groups[0].entries[0].shared);
    }

    #[test]
    fn live_and_daily_logs_agree() {
        let mut c = Change::new("registry", ChangeKind::Modified, r"HKCU\Software\Test > count");
        c.info.push((crate::model::PROGRAM.into(), r"C:\example.exe (process 42)".into()));
        c.add_reason("Test rule");
        let ev = LiveEvent::from_change(c, 134_000_000_000_000_000);
        let log = std::env::temp_dir().join(format!("deltascope-daily-{}.csv", std::process::id()));
        std::fs::write(&log, format!("{}{}", crate::background::CSV_HEADER, crate::background::csv_line(&ev))).unwrap();
        let logged = from_logs([log.as_path()]).unwrap();
        let _ = std::fs::remove_file(log);
        let live = group(Seen::of_event(&ev), &ProgramFilter::default());
        assert_eq!(logged[0].entries, live[0].entries);
        assert_eq!(logged[0].pids, live[0].pids);
        assert!(Seen::of_event(&LiveEvent::info("", "Ready")).is_none());
    }

    #[test]
    fn reads_csv_exports() {
        let read = |file: &Path| {
            let mut rows = Vec::new();
            read_csv(file, |s| rows.push(s)).map(|_| rows)
        };
        let dir = std::env::temp_dir().join(format!("deltascope-byprogram-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // The live monitor's export: quoted fields, a line end inside one
        let live = dir.join("live.csv");
        std::fs::write(
            &live,
            "\u{feff}\"Time\",\"Action\",\"Category\",\"Path\",\"Details\",\"Noise\",\"Point of interest\",\"Reason\",\"Signature\",\"Count\",\"Program\"\r\n\
             \"2026-12-20 20:43:24\",\"Added\",\"Files and folders\",\"C:\\a \"\"b\"\".txt\",\"1 KB\nnew\",\"\",\"yes\",\"Why\",\"\",\"3\",\"C:\\x.exe (process 9)\"\r\n\
             \"2026-12-20 20:43:25\",\"Info\",\"Monitor messages\",\"\",\"Started\",\"\",\"\",\"\",\"\",\"1\",\"\"\r\n\
             \"2026-12-20 20:43:26\",\"Deleted\",\"Registry\",\"HKCU\\K\",\"\",\"yes\",\"\",\"\",\"\",\"1\",\"\"\r\n",
        )
        .unwrap();
        let v = read(&live).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].path, "C:\\a \"b\".txt");
        assert_eq!(v[0].details, "1 KB\nnew");
        assert_eq!((v[0].action, v[0].category.as_str(), v[0].count, v[0].poi, v[0].noise), (Action::Created, "files", 3, true, false));
        assert_eq!(v[0].program, "C:\\x.exe (process 9)");
        assert_eq!((v[1].action, v[1].category.as_str(), v[1].noise), (Action::Deleted, "registry", true));
        // "monitor --log" with the old header: unquoted, the reason under "Point of interest", no count
        let log = dir.join("log.csv");
        std::fs::write(
            &log,
            "\u{feff}Time,Action,Category,Path,Details,Noise,Point of interest,Signature,Program\r\n\
             2026-12-20 20:43:24,Modified,Services,Spooler,\"Start: 2 → 4\",,Security service disabled,,C:\\x.exe (process 9)\r\n",
        )
        .unwrap();
        let v = read(&log).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].category.as_str(), v[0].poi, v[0].count), ("services", true, 1));
        assert_eq!(v[0].reason, "Security service disabled");
        // Another file
        let other = dir.join("other.csv");
        std::fs::write(&other, "a,b\r\n1,2\r\n").unwrap();
        assert!(read(&other).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn days() {
        use crate::watchlog::is_day;
        assert!(is_day("2026-12-18"));
        assert!(!is_day("2026-12-1x") && !is_day("2026/12/18") && !is_day("network-2026-12-18"));
    }
}
