//! Programs run, from the traces Windows keeps on its own: Prefetch (up to 8 run times and a run
//! count per program), BAM/DAM (last run per account), UserAssist (programs started from the
//! Explorer shell, per account), ShimCache (programs the compatibility engine looked at) and
//! Amcache (the inventory of programs, with their SHA-1, product, publisher and version). One
//! system item ("executed") per program, its sources merged. ShimCache and Amcache prove that a
//! program was on the PC, not that it ran: a note says so when only they list it.
//!
//! Prefetch, BAM and Amcache can be read only by administrators: without them, one item keyed
//! "<source> (could not be read)" says so, and comparisons leave out what only that source knew.

use std::collections::HashMap;

use super::exec_traces::{read_traces, Trace, TraceSource};
use crate::compare::Version;
use crate::model::{fold_path, path_file_name, Change, ChangeKind, FileEntry, SysItem, UNREADABLE};

/// Tools that attackers like to use, and what they can do. A home PC rarely runs them.
const ABUSED_TOOLS: &[(&str, &str)] = &[
    ("mshta.exe", "runs HTML applications, a favourite of malware"),
    ("certutil.exe", "can download and decode files"),
    ("bitsadmin.exe", "can download files in the background"),
    ("vssadmin.exe", "can delete shadow copies, as ransomware does"),
    ("wbadmin.exe", "can delete backups"),
    ("psexec.exe", "runs programs on other PCs"),
    ("psexec64.exe", "runs programs on other PCs"),
    ("psexesvc.exe", "the service PsExec installs on the PC it controls"),
    ("procdump.exe", "can copy the memory of the program that holds passwords"),
    ("procdump64.exe", "can copy the memory of the program that holds passwords"),
    ("mimikatz.exe", "steals passwords"),
    ("cmstp.exe", "can run code while getting around protections"),
];

struct Merged {
    path: String,
    runs: Vec<u64>,
    run_count: u32,
    sources: Vec<TraceSource>,
    sids: Vec<String>,
    prefetch: Vec<String>,
    /// Properties given by a source (Amcache), the first one of each name kept.
    facts: Vec<(&'static str, String)>,
}

/// The note of a program that only sources which do not prove a run list.
fn presence_note(sources: &[TraceSource]) -> Option<&'static str> {
    if sources.is_empty() || sources.iter().any(|s| s.proves_run()) {
        None
    } else if sources == [TraceSource::ShimCache] {
        Some("Listed by the compatibility cache only: the program was on this PC, but Windows does not say it ran")
    } else {
        Some("Listed by the inventory of programs (Amcache) or the compatibility cache only: the program was on this PC, but Windows does not say it ran")
    }
}

/// The programs run, one item each.
pub fn programs_run() -> Vec<SysItem> {
    let scan = read_traces();
    items_of(scan.traces, &scan.problems, &|sid| super::policies::account_name(sid))
}

fn items_of(traces: Vec<Trace>, problems: &[(TraceSource, String)], account: &dyn Fn(&str) -> Option<String>) -> Vec<SysItem> {
    let mut order: Vec<String> = Vec::new();
    let mut by: HashMap<String, Merged> = HashMap::new();
    for t in traces {
        let key = fold_path(&t.path);
        let m = by.entry(key.clone()).or_insert_with(|| {
            order.push(key);
            Merged { path: t.path.clone(), runs: Vec::new(), run_count: 0, sources: Vec::new(), sids: Vec::new(), prefetch: Vec::new(), facts: Vec::new() }
        });
        for (name, value) in &t.facts {
            if !m.facts.iter().any(|(n, _)| n == name) {
                m.facts.push((name, value.clone()));
            }
        }
        m.runs.extend(t.runs.iter().copied().filter(|&r| r > 0));
        m.run_count = m.run_count.max(t.run_count);
        if !m.sources.contains(&t.source) {
            m.sources.push(t.source);
        }
        if !t.sid.is_empty() && !m.sids.contains(&t.sid) {
            m.sids.push(t.sid.clone());
        }
        if t.source == TraceSource::Prefetch && !t.detail.is_empty() && !m.prefetch.contains(&t.detail) {
            m.prefetch.push(t.detail.clone());
        }
    }
    let mut out = Vec::with_capacity(order.len());
    for key in order {
        let Some(mut m) = by.remove(&key) else { continue };
        m.runs.sort_unstable_by(|a, b| b.cmp(a));
        m.runs.dedup();
        m.sources.sort_by_key(|s| TraceSource::ALL.iter().position(|x| x == s));
        let mut it = SysItem::new("executed", m.path.as_str());
        if let Some(last) = m.runs.first() {
            it.set("Last run", crate::win::format_filetime(*last));
        }
        if m.runs.len() > 1 {
            let times: Vec<String> = m.runs.iter().take(8).map(|t| crate::win::format_filetime(*t)).collect();
            it.set("Run times", times.join("; "));
        }
        if m.run_count > 0 {
            it.set("Runs", m.run_count.to_string());
        }
        let seen: Vec<&str> = m.sources.iter().map(|s| s.label()).collect();
        it.set("Seen by", seen.join(", "));
        if let Some(note) = presence_note(&m.sources) {
            it.set("Note", note);
        }
        if !m.sids.is_empty() {
            let names: Vec<String> = m.sids.iter().map(|s| account(s).unwrap_or_else(|| s.clone())).collect();
            it.set("Accounts", names.join(", "));
        }
        if !m.prefetch.is_empty() {
            it.set("Prefetch file", m.prefetch.join(", "));
        }
        for (name, value) in m.facts {
            it.set(name, value);
        }
        out.push(it);
    }
    for (source, why) in problems {
        let key = format!("{} {}", source.label(), UNREADABLE);
        if out.iter().any(|i| i.key == key) {
            continue;
        }
        let mut it = SysItem::new("executed", key);
        it.set("Source", source.label());
        it.set("Reason", why.as_str());
        out.push(it);
    }
    out
}

/// The sources an item comes from.
fn sources(it: &SysItem) -> Vec<&str> {
    it.get("Seen by").map(|s| s.split(", ").collect()).unwrap_or_default()
}

/// The sources the snapshot could not read.
fn unread(v: &[SysItem]) -> Vec<String> {
    v.iter().filter(|i| i.category == "executed" && i.key.ends_with(UNREADABLE)).filter_map(|i| i.get("Source").map(str::to_string)).collect()
}

/// When only one of two snapshots could read a source (Prefetch and BAM need administrator
/// rights), both leave out the programs only that source knew, so that they do not show as added
/// or deleted. Returns the sources concerned.
pub fn drop_unread(sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> Vec<String> {
    let (ua, ub) = (unread(sa), unread(sb));
    let mut differ: Vec<String> = ua.iter().chain(&ub).filter(|s| !(ua.contains(s) && ub.contains(s))).cloned().collect();
    differ.sort();
    differ.dedup();
    if differ.is_empty() {
        return differ;
    }
    for v in [sa, sb] {
        v.retain(|i| {
            if i.category != "executed" {
                return true;
            }
            if i.key.ends_with(UNREADABLE) {
                return !i.get("Source").is_some_and(|s| differ.iter().any(|d| d == s));
            }
            let s = sources(i);
            s.is_empty() || !s.iter().all(|x| differ.iter().any(|d| d == x))
        });
    }
    differ
}

/// The first release that read Amcache.
const AMCACHE_SINCE: Version = Version::Release("1.5.0");

/// When the older snapshot was taken by a version of DeltaScope that did not read Amcache, both
/// sides leave out the programs only Amcache lists and what it tells of the others (its
/// properties, its name in "Seen by"), so that they do not show as added or changed. Returns
/// what the warning calls them, when some were left out.
pub fn drop_unrecorded(older: Version, sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> Option<&'static str> {
    if !older.before(AMCACHE_SINCE) {
        return None;
    }
    let amcache = TraceSource::Amcache.label();
    let mut dropped = false;
    for v in [sa, sb] {
        v.retain_mut(|i| {
            if i.category != "executed" {
                return true;
            }
            if i.key.ends_with(UNREADABLE) {
                let ours = i.get("Source") == Some(amcache);
                dropped |= ours;
                return !ours;
            }
            let mut seen: Vec<TraceSource> =
                sources(i).iter().filter_map(|s| TraceSource::ALL.iter().find(|t| t.label() == *s).copied()).collect();
            let had = seen.len();
            seen.retain(|s| *s != TraceSource::Amcache);
            if seen.len() == had && !super::amcache::PROPS.iter().any(|p| i.props.contains_key(*p)) {
                return true;
            }
            dropped = true;
            if seen.is_empty() {
                return false;
            }
            i.set("Seen by", seen.iter().map(|s| s.label()).collect::<Vec<_>>().join(", "));
            i.props.retain(|k, _| !super::amcache::PROPS.contains(&k.as_str()) && k != "Note");
            if let Some(note) = presence_note(&seen) {
                i.set("Note", note);
            }
            true
        });
    }
    dropped.then_some("the programs run that only Amcache lists, and what it tells of the others")
}

/// Why a program that ran deserves a look: a name or place that disguises it, or a tool attackers
/// like.
pub fn reasons(it: &SysItem) -> Vec<String> {
    if it.key.ends_with(UNREADABLE) {
        return Vec::new();
    }
    let path = it.key.as_str();
    let mut v = Vec::new();
    let name = path_file_name(path).to_ascii_lowercase();
    // Windows comes with most of these tools: the compatibility cache and the inventory of
    // programs alone do not say they ran
    let seen = sources(it);
    let ran = TraceSource::ALL.iter().any(|t| t.proves_run() && seen.contains(&t.label()));
    if let Some((_, what)) = ABUSED_TOOLS.iter().find(|(n, _)| *n == name).filter(|_| ran) {
        v.push(format!("A tool attackers often use ran: {} ({})", name, what));
    }
    // A full path: the same checks as for the files of a snapshot
    if path.len() > 3 && path.as_bytes()[1] == b':' {
        let f = FileEntry { name: path_file_name(path).to_string(), ..Default::default() };
        let dir = crate::model::path_parent(path);
        v.extend(crate::suspicious::concerns(dir, &f).into_iter().map(|c| c.text));
    }
    v
}

/// In a comparison: a program that ran for the first time is shown, and can deserve a look.
/// One that ran again is noise, and traces that are gone have aged out (Windows keeps a limited
/// number of them).
pub fn classify(c: &mut Change) {
    if c.kind != ChangeKind::Added {
        c.noise = true;
        return;
    }
    c.noise = false;
    for r in c.new_item.as_ref().map(reasons).unwrap_or_default() {
        c.add_reason(&r);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace(source: TraceSource, path: &str, runs: &[u64]) -> Trace {
        Trace {
            source,
            path: path.into(),
            runs: runs.to_vec(),
            run_count: if source == TraceSource::Prefetch { 3 } else { 0 },
            sid: if source == TraceSource::Bam { "S-1-5-21-1-2-3-1001".into() } else { String::new() },
            file_time: 0,
            position: 0,
            detail: if source == TraceSource::Prefetch { "CMD.EXE-1234ABCD.pf".into() } else { String::new() },
            facts: if source == TraceSource::Amcache { vec![(super::super::amcache::SHA1, "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3".into())] } else { Vec::new() },
        }
    }

    #[test]
    fn sources_are_merged_per_program() {
        let t1 = 133_000_000_000_000_000;
        let t2 = t1 + 36_000_000_000;
        let traces = vec![
            trace(TraceSource::Prefetch, r"C:\Windows\System32\cmd.exe", &[t2, t1]),
            trace(TraceSource::Bam, r"C:\WINDOWS\system32\cmd.exe", &[t2]),
            trace(TraceSource::ShimCache, r"C:\Tools\x.exe", &[]),
        ];
        let items = items_of(traces, &[(TraceSource::UserAssist, "tracking is off".into())], &|_| Some("bob".into()));
        assert_eq!(items.len(), 3);
        let cmd = &items[0];
        assert_eq!(cmd.get("Seen by"), Some("Prefetch, BAM/DAM"));
        assert_eq!(cmd.get("Runs"), Some("3"));
        assert_eq!(cmd.get("Accounts"), Some("bob"));
        assert_eq!(cmd.get("Run times").map(|s| s.split("; ").count()), Some(2));
        assert_eq!(crate::timeline::item_moments(cmd).len(), 2);
        assert!(items[1].get("Note").is_some());
        assert!(items[2].key.ends_with(UNREADABLE));
    }

    #[test]
    fn what_deserves_a_look() {
        let mut mshta = SysItem::new("executed", r"C:\Windows\System32\mshta.exe");
        mshta.set("Seen by", "ShimCache");
        assert!(reasons(&mshta).is_empty());
        mshta.set("Seen by", "Prefetch, ShimCache");
        assert!(!reasons(&mshta).is_empty());
        mshta.set("Seen by", "ShimCache, Amcache");
        assert!(reasons(&mshta).is_empty());
        mshta.set("Seen by", "BAM/DAM, Amcache");
        assert!(!reasons(&mshta).is_empty());
        assert!(reasons(&SysItem::new("executed", r"C:\Windows\System32\notepad.exe")).is_empty());
        let r = reasons(&SysItem::new("executed", r"C:\Users\Bob\Downloads\invoice.pdf.exe"));
        assert!(r.iter().any(|x| x.contains("Double extension")), "{:?}", r);
        assert!(!reasons(&SysItem::new("executed", r"C:\ProgramData\svchost.exe")).is_empty());
        assert!(reasons(&SysItem::new("executed", "Microsoft.WindowsStore_8wekyb3d8bbwe")).is_empty());
    }

    #[test]
    fn amcache_tells_presence_and_a_hash() {
        let traces = vec![
            trace(TraceSource::Amcache, r"C:\Tools\x.exe", &[]),
            trace(TraceSource::ShimCache, r"C:\TOOLS\X.EXE", &[]),
            trace(TraceSource::Bam, r"C:\Tools\y.exe", &[133_000_000_000_000_000]),
            trace(TraceSource::Amcache, r"C:\Tools\y.exe", &[]),
        ];
        let items = items_of(traces, &[(TraceSource::Amcache, "access denied".into())], &|_| None);
        let x = &items[0];
        assert_eq!(x.get("Seen by"), Some("ShimCache, Amcache"));
        assert!(x.get("Note").is_some_and(|n| n.contains("Amcache")));
        assert_eq!(x.get("SHA-1"), Some("a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"));
        let y = &items[1];
        assert_eq!(y.get("Seen by"), Some("BAM/DAM, Amcache"));
        assert!(y.get("Note").is_none());
        assert!(items[2].key.ends_with(UNREADABLE));
    }

    #[test]
    fn amcache_is_left_out_against_older_versions() {
        let item = |path: &str, seen: &str, sha1: bool| {
            let mut it = SysItem::new("executed", path);
            it.set("Seen by", seen);
            if sha1 {
                it.set("SHA-1", "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3");
                it.set("Note", "Listed by the inventory of programs (Amcache) or the compatibility cache only");
            }
            it
        };
        let mut marker = SysItem::new("executed", format!("Amcache {}", UNREADABLE));
        marker.set("Source", "Amcache");
        let old = vec![item(r"C:\a.exe", "ShimCache", false), item(r"C:\b.exe", "Prefetch", false)];
        let new = vec![item(r"C:\a.exe", "ShimCache, Amcache", true), item(r"C:\b.exe", "Prefetch", false), item(r"C:\c.exe", "Amcache", true), marker];
        let (mut a, mut b) = (old.clone(), new.clone());
        assert!(drop_unrecorded(Version::Release("1.4.0"), &mut a, &mut b).is_some());
        assert_eq!(a, old);
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].get("Seen by"), Some("ShimCache"));
        assert_eq!(b[0].get("SHA-1"), None);
        assert_eq!(b[0].get("Note"), old[0].get("Note").or(presence_note(&[TraceSource::ShimCache])));
        // Both from 1.5.0 or later: nothing left out
        let (mut a, mut b) = (new.clone(), new.clone());
        assert!(drop_unrecorded(Version::Release("1.5.0"), &mut a, &mut b).is_none());
        assert_eq!(b, new);
    }

    #[test]
    fn sources_read_by_only_one_snapshot_are_left_out() {
        let item = |path: &str, seen: &str| {
            let mut it = SysItem::new("executed", path);
            it.set("Seen by", seen);
            it
        };
        let mut marker = SysItem::new("executed", format!("Prefetch {}", UNREADABLE));
        marker.set("Source", "Prefetch");
        let mut a = vec![item(r"C:\a.exe", "ShimCache"), marker];
        let mut b = vec![item(r"C:\a.exe", "Prefetch, ShimCache"), item(r"C:\b.exe", "Prefetch")];
        assert_eq!(drop_unread(&mut a, &mut b), vec!["Prefetch".to_string()]);
        assert_eq!(a.len(), 1);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].key, r"C:\a.exe");
    }
}
