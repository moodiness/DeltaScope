//! The history of one file, folder, registry key or value, or system item across the saved
//! snapshots: what it was in each one, and what changed from one snapshot to the next.
//!
//! Folders and keys are stored sorted in a snapshot, so a lookup stops as soon as it has passed
//! the place where the item would be; the snapshots are read in parallel.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use rayon::prelude::*;

use crate::model::{
    is_under, path_cmp, path_file_name, path_parent, Change, DirRecord, FileEntry, ProgramFacts, RegKeyRecord, ScanProgress,
    SnapshotHeader,
};
use crate::snapshot::SnapshotReader;
use crate::{rules, text, win};

/// What to follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A file or a folder, whichever the snapshots hold.
    Path(String),
    /// A registry key.
    Key(String),
    /// A value of a registry key ("" is the default value).
    Value { key: String, name: String },
    /// A system item: category id ("services") and key.
    Item { category: String, key: String },
}

impl Target {
    /// The target of a change of a comparison or a security check.
    pub fn of_change(c: &Change) -> Target {
        match c.category.as_str() {
            "files" => Target::Path(c.path.clone()),
            "registry" => match &c.value_name {
                Some(name) => Target::Value { key: c.key_path.clone(), name: name.clone() },
                None => Target::Key(c.key_path.clone()),
            },
            _ => Target::Item { category: c.category.clone(), key: c.path.clone() },
        }
    }

    pub fn label(&self) -> String {
        match self {
            Target::Path(p) | Target::Key(p) => p.clone(),
            Target::Value { key, name } => format!("{} → {}", key, value_label(name)),
            Target::Item { category, key } => format!("{}: {}", rules::label(category), key),
        }
    }
}

fn value_label(name: &str) -> &str {
    if name.is_empty() {
        "(Default)"
    } else {
        name
    }
}

/// What a snapshot holds of the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    /// The snapshot did not look there; the text says why.
    NotRecorded(String),
    /// The snapshot looked, and the target was not there.
    Absent,
    /// The target, as (property, value) pairs in display order.
    Present(Vec<(String, String)>),
}

/// The target in one snapshot.
#[derive(Clone, Debug)]
pub struct Step {
    pub header: SnapshotHeader,
    pub seen: Seen,
    /// What changed since the previous snapshot that recorded the target: (property, before, after).
    pub changes: Vec<(String, String, String)>,
    /// "Appeared", "Changed: Size, Modified", "Unchanged"...
    pub summary: String,
}

impl Step {
    /// The target appeared, disappeared or changed in this snapshot.
    pub fn changed(&self) -> bool {
        !self.changes.is_empty() || self.summary == APPEARED || self.summary == GONE
    }
}

pub struct History {
    pub target: Target,
    /// Oldest first.
    pub steps: Vec<Step>,
    /// Snapshot files that could not be read, and why.
    pub unreadable: Vec<(String, String)>,
    pub seconds: f64,
}

pub const APPEARED: &str = "Appeared";
pub const GONE: &str = "Gone";
const UNCHANGED: &str = "Unchanged";
const FIRST: &str = "Present";
const ABSENT: &str = "Absent";

/// The snapshots of these folders, oldest first, each file once. With `machine`, only those taken
/// on that PC.
pub fn snapshots(folders: &[String], machine: Option<&str>) -> Vec<SnapshotHeader> {
    let mut all: Vec<SnapshotHeader> = Vec::new();
    for f in folders {
        for h in crate::settings::list_snapshots(f) {
            if !all.iter().any(|x| x.file_path.eq_ignore_ascii_case(&h.file_path)) {
                all.push(h);
            }
        }
    }
    if let Some(m) = machine.filter(|m| !m.is_empty()) {
        all.retain(|h| h.machine.is_empty() || h.machine.eq_ignore_ascii_case(m));
    }
    all.sort_by(|a, b| a.created.cmp(&b.created).then_with(|| a.file_path.cmp(&b.file_path)));
    all
}

/// The folders to look in: the one of a snapshot, and the Snapshots folder.
pub fn folders_around(snapshot_file: &str) -> Vec<String> {
    let mut v = vec![crate::settings::snapshot_dir()];
    let dir = path_parent(&snapshot_file.replace('/', "\\")).to_string();
    if !dir.is_empty() && !v.iter().any(|x| x.eq_ignore_ascii_case(&dir)) {
        v.push(dir);
    }
    v
}

/// Follows the target through the snapshots (oldest first).
pub fn trace(target: &Target, snaps: Vec<SnapshotHeader>, p: &ScanProgress) -> History {
    let started = std::time::Instant::now();
    let total = snaps.len();
    let done = AtomicU64::new(0);
    p.set_phase(&format!("Reading {}…", text::plural(total as u64, "snapshot")));
    let seen: Vec<Result<Seen, String>> = snaps
        .par_iter()
        .map(|h| {
            if p.cancelled() {
                return Err(crate::compare::CANCELLED.to_string());
            }
            let r = look(target, &h.file_path);
            let n = done.fetch_add(1, Relaxed) + 1;
            p.set_phase(&format!("Read {} of {} snapshots…", n, total));
            ScanProgress::add(&p.compared, 1);
            r
        })
        .collect();
    let mut steps = Vec::with_capacity(total);
    let mut unreadable = Vec::new();
    for (h, s) in snaps.into_iter().zip(seen) {
        match s {
            Ok(seen) => steps.push(Step { header: h, seen, changes: Vec::new(), summary: String::new() }),
            Err(e) => unreadable.push((h.file_path, e)),
        }
    }
    describe(&mut steps);
    History { target: target.clone(), steps, unreadable, seconds: started.elapsed().as_secs_f64() }
}

/// Writes what changed from one snapshot to the next that recorded the target.
fn describe(steps: &mut [Step]) {
    let mut last: Option<Seen> = None;
    for s in steps.iter_mut() {
        let (summary, changes) = match (&last, &s.seen) {
            (_, Seen::NotRecorded(why)) => (format!("Not recorded: {}", why), Vec::new()),
            (None, Seen::Present(_)) => (FIRST.to_string(), Vec::new()),
            (None | Some(Seen::Absent), Seen::Absent) => (ABSENT.to_string(), Vec::new()),
            (Some(Seen::Absent), Seen::Present(_)) => (APPEARED.to_string(), Vec::new()),
            (Some(Seen::Present(_)), Seen::Absent) => (GONE.to_string(), Vec::new()),
            (Some(Seen::Present(a)), Seen::Present(b)) => {
                let d = diff(a, b);
                if d.is_empty() {
                    (UNCHANGED.to_string(), d)
                } else {
                    let names: Vec<&str> = d.iter().map(|(n, _, _)| n.as_str()).collect();
                    let shown = names.iter().take(4).copied().collect::<Vec<_>>().join(", ");
                    let more = if names.len() > 4 { format!(" and {} more", names.len() - 4) } else { String::new() };
                    (format!("Changed: {}{}", shown, more), d)
                }
            }
            (Some(Seen::NotRecorded(_)), _) => unreachable!("never kept as the last state"),
        };
        s.summary = summary;
        s.changes = changes;
        if !matches!(s.seen, Seen::NotRecorded(_)) {
            last = Some(s.seen.clone());
        }
    }
}

/// The properties that differ: (name, before, after), in the order of `b`, then those gone.
fn diff(a: &[(String, String)], b: &[(String, String)]) -> Vec<(String, String, String)> {
    let before: HashMap<&str, &str> = a.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let after: HashMap<&str, &str> = b.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let mut out = Vec::new();
    for (k, v) in b {
        match before.get(k.as_str()) {
            Some(old) if *old == v.as_str() => {}
            old => out.push((k.clone(), old.map_or(String::new(), |o| o.to_string()), v.clone())),
        }
    }
    for (k, v) in a {
        if !after.contains_key(k.as_str()) {
            out.push((k.clone(), v.clone(), String::new()));
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Lookups
// ---------------------------------------------------------------------------------------------

fn look(target: &Target, file: &str) -> Result<Seen, String> {
    let r = SnapshotReader::open(file).map_err(|e| e.to_string())?;
    match target {
        Target::Path(p) => look_path(&r, p),
        Target::Key(k) => look_key(&r, k, None),
        Target::Value { key, name } => look_key(&r, key, Some(name)),
        Target::Item { category, key } => look_item(&r, category, key),
    }
}

fn not_recorded(why: &str) -> Result<Seen, String> {
    Ok(Seen::NotRecorded(why.to_string()))
}

fn same(a: &str, b: &str) -> bool {
    path_cmp(a, b) == Ordering::Equal
}

fn under_roots(path: &str, roots: &[String]) -> bool {
    roots.iter().any(|r| same(path, r.trim_end_matches('\\')) || is_under(path, r))
}

fn look_path(r: &SnapshotReader, path: &str) -> Result<Seen, String> {
    let h = &r.header;
    if !h.has_files {
        return not_recorded("files were not scanned");
    }
    let path = if path.len() > 3 { path.trim_end_matches('\\') } else { path };
    if !under_roots(path, &h.file_roots) {
        return not_recorded("outside the folders it scanned");
    }
    let (parent, name) = (path_parent(path), path_file_name(path));
    let mut blocked: Option<&str> = None;
    let mut dirs = r.dirs().map_err(|e| e.to_string())?;
    for d in dirs.by_ref() {
        let order = path_cmp(&d.path, path);
        if order == Ordering::Greater {
            break;
        }
        if order == Ordering::Equal {
            return Ok(Seen::Present(folder_facts(&d)));
        }
        if !parent.is_empty() && same(&d.path, parent) {
            if let Ok(i) = d.files.binary_search_by(|f| path_cmp(&f.name, name)) {
                let programs = r.programs().unwrap_or_default();
                let facts = programs.iter().find(|f| same(&f.path, path));
                return Ok(Seen::Present(file_facts(&d.files[i], facts)));
            }
        }
        if (d.denied || d.reparse) && is_under(path, &d.path) {
            blocked = Some(if d.denied { "a folder above it could not be read" } else { "a folder above it is a link that is not followed" });
        }
    }
    if let Some(e) = dirs.error {
        return Err(e);
    }
    match blocked {
        Some(why) => not_recorded(why),
        None => Ok(Seen::Absent),
    }
}

fn file_facts(f: &FileEntry, program: Option<&ProgramFacts>) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = vec![
        ("Size".into(), format!("{} ({} bytes)", text::size(f.size), text::num(f.size))),
        ("Modified".into(), win::format_filetime(f.mtime)),
        ("Created".into(), win::format_filetime(f.ctime)),
        ("Attributes".into(), text::attr(f.attr)),
    ];
    if let Some(t) = crate::suspicious::appeared(f.ctime, f.backdated) {
        v.push(("Appeared in its folder".into(), win::format_filetime(t)));
    }
    for (name, size) in &f.streams {
        v.push((format!("Stream \"{}\"", name), text::size(*size)));
    }
    if let Some(p) = program {
        v.push(("Signature".into(), p.signature().text));
        v.extend(p.facts());
    }
    v
}

fn folder_facts(d: &DirRecord) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = vec![("Type".into(), "Folder".into())];
    if d.attr != 0 {
        v.push(("Attributes".into(), text::attr(d.attr)));
    }
    if d.ctime != 0 {
        v.push(("Created".into(), win::format_filetime(d.ctime)));
    }
    if d.mtime != 0 {
        v.push(("Modified".into(), win::format_filetime(d.mtime)));
    }
    if d.denied {
        v.push(("Contents".into(), "could not be listed".into()));
    } else if d.reparse {
        v.push(("Contents".into(), "a link, not followed".into()));
    } else {
        let size: u64 = d.files.iter().map(|f| f.size).sum();
        v.push(("Files in it".into(), format!("{} ({})", text::num(d.files.len() as u64), text::size(size))));
    }
    v
}

fn look_key(r: &SnapshotReader, key: &str, value: Option<&str>) -> Result<Seen, String> {
    let h = &r.header;
    if !h.has_registry {
        return not_recorded("the registry was not scanned");
    }
    let key = key.trim_end_matches('\\');
    if !h.reg_roots.is_empty() && !under_roots(key, &h.reg_roots) {
        return not_recorded("outside the keys it scanned");
    }
    let mut blocked = false;
    let mut keys = r.keys().map_err(|e| e.to_string())?;
    for k in keys.by_ref() {
        let order = path_cmp(&k.path, key);
        if order == Ordering::Greater {
            break;
        }
        if order == Ordering::Equal {
            if k.denied {
                return not_recorded("access denied");
            }
            return Ok(match value {
                None => Seen::Present(key_facts(&k)),
                Some(name) => match k.values.iter().find(|v| v.name.eq_ignore_ascii_case(name)) {
                    Some(v) => Seen::Present(vec![
                        ("Type".into(), text::reg_type(v.vtype)),
                        ("Data".into(), text::reg_value_text(v, 2000)),
                    ]),
                    None => Seen::Absent,
                },
            });
        }
        if k.denied && is_under(key, &k.path) {
            blocked = true;
        }
    }
    if let Some(e) = keys.error {
        return Err(e);
    }
    if blocked {
        not_recorded("a key above it could not be read")
    } else {
        Ok(Seen::Absent)
    }
}

fn key_facts(k: &RegKeyRecord) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    if k.mtime != 0 {
        v.push(("Last changed".into(), win::format_filetime(k.mtime)));
    }
    v.push(("Values".into(), text::num(k.values.len() as u64)));
    for x in &k.values {
        v.push((format!("Value {}", value_label(&x.name)), text::reg_value_text(x, 300)));
    }
    v
}

fn look_item(r: &SnapshotReader, category: &str, key: &str) -> Result<Seen, String> {
    let h = &r.header;
    if !h.has_system {
        return not_recorded("system items were not scanned");
    }
    if !crate::compare::recorded_by(h, category) {
        return not_recorded("its version of DeltaScope did not record them");
    }
    let items = r.system().map_err(|e| e.to_string())?;
    if crate::identity::category(category) && !crate::identity::recorded(&items) {
        return not_recorded("this snapshot has no identity inventory");
    }
    let found = items.iter().find(|i| i.category == category && i.key.eq_ignore_ascii_case(key));
    if found.is_some_and(crate::identity::unavailable)
        || (found.is_none() && crate::identity::category(category) && crate::identity::Gaps::new(&items).missing_key(category, key))
    {
        return not_recorded("the identifier source was unavailable");
    }
    if found.is_some_and(|it| crate::identity::category(category) && !crate::identity::present(it)) {
        return Ok(Seen::Absent);
    }
    Ok(match found {
        Some(it) => Seen::Present(
            it.props
                .iter()
                .filter(|(k, _)| crate::compare::compared_prop(category, k))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ),
        None => Seen::Absent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(seen: Seen) -> Step {
        Step { header: SnapshotHeader::default(), seen, changes: Vec::new(), summary: String::new() }
    }

    fn facts(v: &[(&str, &str)]) -> Seen {
        Seen::Present(v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect())
    }

    #[test]
    fn steps_say_what_changed() {
        let mut v = vec![
            step(Seen::Absent),
            step(facts(&[("Size", "1 KB"), ("Modified", "a")])),
            step(Seen::NotRecorded("files were not scanned".into())),
            step(facts(&[("Size", "1 KB"), ("Modified", "a")])),
            step(facts(&[("Size", "2 KB"), ("Modified", "b"), ("Stream \"x\"", "1 KB")])),
            step(facts(&[("Size", "2 KB")])),
            step(Seen::Absent),
        ];
        describe(&mut v);
        let s: Vec<&str> = v.iter().map(|s| s.summary.as_str()).collect();
        assert_eq!(
            s,
            [
                "Absent",
                "Appeared",
                "Not recorded: files were not scanned",
                "Unchanged",
                "Changed: Size, Modified, Stream \"x\"",
                "Changed: Modified, Stream \"x\"",
                "Gone"
            ]
        );
        assert_eq!(v[4].changes[0], ("Size".to_string(), "1 KB".to_string(), "2 KB".to_string()));
        assert_eq!(v[5].changes[0], ("Modified".to_string(), "b".to_string(), String::new()));
        assert!(v[1].changed() && !v[3].changed() && v[6].changed());
    }

    #[test]
    fn files_folders_keys_and_items_are_found() {
        use crate::model::{RegValue, SysItem};
        use crate::snapshot::SectionWriter;
        let dir = std::env::temp_dir().join(format!("deltascope-history-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.dsnap").to_string_lossy().to_string();
        let parts: Vec<String> = (0..5).map(|i| dir.join(format!("part{}", i)).to_string_lossy().to_string()).collect();
        let mut w: Vec<SectionWriter> = parts.iter().map(|p| SectionWriter::create(p).unwrap()).collect();
        let f = |name: &str, size: u64| FileEntry { name: name.into(), size, ..Default::default() };
        w[0].dir(&DirRecord { path: r"C:\".into(), ..Default::default() }).unwrap();
        w[0].dir(&DirRecord { path: r"C:\A".into(), files: vec![f("x.txt", 10), f("y.txt", 20)], ..Default::default() }).unwrap();
        w[0].dir(&DirRecord { path: r"C:\A\B".into(), ..Default::default() }).unwrap();
        w[0].dir(&DirRecord { path: r"C:\Locked".into(), denied: true, ..Default::default() }).unwrap();
        w[1].key(&RegKeyRecord {
            path: r"HKLM\SOFTWARE\Test".into(),
            values: vec![RegValue::from_data("Run".into(), 4, &7u32.to_le_bytes())],
            ..Default::default()
        })
        .unwrap();
        let mut svc = SysItem::new("services", "Spooler");
        svc.set("Start mode", "Automatic");
        w[2].sys(&svc).unwrap();
        for x in w {
            x.finish().unwrap();
        }
        let h = SnapshotHeader {
            has_files: true,
            has_registry: true,
            has_system: true,
            file_roots: vec![r"C:\".into()],
            reg_roots: vec!["HKLM".into()],
            app_version: env!("CARGO_PKG_VERSION").into(),
            ..Default::default()
        };
        crate::snapshot::commit(&file, &h, &parts).unwrap();

        let size = |s: &Seen| match s {
            Seen::Present(v) => v.iter().find(|(k, _)| k == "Size").map(|(_, v)| v.clone()),
            _ => None,
        };
        assert_eq!(size(&look(&Target::Path(r"C:\A\y.txt".into()), &file).unwrap()), Some("20 B (20 bytes)".into()));
        assert!(matches!(look(&Target::Path(r"c:\a\B".into()), &file).unwrap(), Seen::Present(v) if v[0].1 == "Folder"));
        assert_eq!(look(&Target::Path(r"C:\A\z.txt".into()), &file).unwrap(), Seen::Absent);
        assert!(matches!(look(&Target::Path(r"C:\Locked\z.txt".into()), &file).unwrap(), Seen::NotRecorded(_)));
        assert!(matches!(look(&Target::Path(r"D:\z.txt".into()), &file).unwrap(), Seen::NotRecorded(_)));
        let value = Target::Value { key: r"HKLM\SOFTWARE\Test".into(), name: "run".into() };
        assert!(matches!(look(&value, &file).unwrap(), Seen::Present(v) if v[1].1.contains("0x00000007")));
        assert_eq!(look(&Target::Key(r"HKLM\SOFTWARE\Other".into()), &file).unwrap(), Seen::Absent);
        let item = Target::Item { category: "services".into(), key: "spooler".into() };
        assert_eq!(look(&item, &file).unwrap(), Seen::Present(vec![("Start mode".into(), "Automatic".into())]));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
