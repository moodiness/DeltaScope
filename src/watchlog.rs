//! The programs behind the changes of a comparison, read from the background watch's log.
//!
//! A comparison of two snapshots tells what changed, not which program changed it: only the live
//! monitor's event trace (as administrator) knows that. The background watch (background.rs) is
//! the live monitor without a window, and writes every change it sees, with its program, to one
//! CSV file per day. When it ran between two snapshots of this PC, its log names the programs of
//! the changes it saw: the rows of the same category and path, between the times the two
//! snapshots were taken. Reading it needs no administrator rights (it is in the user's data
//! folder), but the watch names programs only when it runs as administrator.
//!
//! Matching: the watch and the comparison name files, registry keys, registry values ("key >
//! value") and system items the same way, since the live monitor builds its changes with the
//! comparison's own functions. Both sides are folded to upper case, and the long registry root
//! names (HKEY_LOCAL_MACHINE...) are taken as the short ones (HKLM...). A renamed or moved item is
//! looked up by its new path, then by its old one. What cannot match: a change the watch did not
//! see (made while it was not running, or in a folder or key it does not watch); a folder or key
//! added or deleted whole, whose files or values the watch saw one by one (only the folder's or
//! key's own row counts); a key named through HKU\<the current user's SID> on one side and HKCU on
//! the other; a file the watch saw under its short 8.3 name. The threads started in another
//! program, the sensitive files read and the scripts run are seen by the watch only, never by a
//! snapshot.
//!
//! Times are compared as the log writes them, in local time to the second: in the hour that is
//! repeated when daylight saving time ends, a row can be taken as inside the window or outside it
//! by mistake.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use crate::model::{fold_path, Change, CompareResult, ScanProgress, SnapshotHeader, CHANGED_AT, PROGRAM};
use crate::monitor::registry::short_hive;
use crate::{etw, rules, text, win};

/// A record longer than this (several lines joined because a quote was not closed) is malformed:
/// it is skipped.
const MAX_RECORD: usize = 1 << 20;
/// Programs named for one change at most, the most recent.
const MAX_PROGRAMS: usize = 20;
/// The columns of the log that are read (see `background::CSV_HEADER`).
const TIME: &str = "Time";
const CATEGORY: &str = "Category";
const PATH: &str = "Path";
const COLUMN_PROGRAM: &str = "Program";

/// Names the programs of the changes of a comparison of two snapshots of this PC, from the
/// background watch's log. Nothing is done for a security check, for snapshots of another PC, or
/// when no log covers the time between the two snapshots (then it costs one folder listing).
pub fn attach(res: &mut CompareResult, p: &ScanProgress) {
    let here = |h: &SnapshotHeader| !h.machine.is_empty() && h.machine.eq_ignore_ascii_case(&win::computer_name());
    if res.audit || !here(&res.a) || !here(&res.b) {
        return;
    }
    attach_from(res, &crate::background::log_dir(), p);
}

/// `attach` with the log in `dir`.
fn attach_from(res: &mut CompareResult, dir: &Path, p: &ScanProgress) {
    let Some(window) = Window::new(res.a.created, res.b.created) else { return };
    if !res.changes.iter().any(unnamed) {
        return;
    }
    let files = day_files(dir, &window);
    if files.is_empty() {
        return;
    }
    p.set_phase("Reading the background watch's log…");
    // Only the paths the comparison asks for are kept, so that a large log takes little memory
    let mut wanted: HashMap<String, Seen> = HashMap::new();
    for c in res.changes.iter().filter(|c| unnamed(c)) {
        let label = rules::label(&c.category);
        for path in paths(c) {
            wanted.entry(key(label, path)).or_default();
        }
    }
    let Some((first, last)) = read(&files, &window, &mut wanted, p) else { return };
    let mut named = 0u64;
    for c in res.changes.iter_mut().filter(|c| unnamed(c)) {
        let label = rules::label(&c.category);
        let Some(seen) = paths(c).find_map(|path| wanted.get(&key(label, path)).filter(|s| !s.programs.is_empty())) else { continue };
        c.info.insert(0, (PROGRAM.to_string(), seen.line()));
        c.info.insert(1, (CHANGED_AT.to_string(), seen.time.clone()));
        named += 1;
    }
    if named > 0 {
        res.warnings.push(note(named, &first, &last));
    }
}

/// A change whose program is not known yet.
fn unnamed(c: &Change) -> bool {
    c.program().is_none() && c.category != "monitor"
}

/// The paths a change is looked up by: its own, then where it was before a rename or a move.
fn paths(c: &Change) -> impl Iterator<Item = &str> {
    [c.path.as_str(), c.old_path.as_str()].into_iter().filter(|p| !p.is_empty())
}

/// The key of a row or a change: its category label, and its path folded to upper case with the
/// registry root named short (HKEY_LOCAL_MACHINE -> HKLM).
fn key(label: &str, path: &str) -> String {
    format!("{}\0{}", label, fold_path(&short_hive(path)))
}

/// The warning of a comparison whose changes got their programs from the log.
fn note(named: u64, first: &str, last: &str) -> String {
    format!(
        "The programs that made {} come from the background watch's log, from {} to {}: the changes made while it was not running name none.",
        text::plural(named, "change"),
        first,
        last
    )
}

/// The time between two snapshots, in local time as the log writes it ("2026-12-20 00:23:07").
struct Window {
    from: String,
    to: String,
}

impl Window {
    /// From the older of two FILETIMEs to the newer. None when one is unknown.
    fn new(a: u64, b: u64) -> Option<Window> {
        if a == 0 || b == 0 {
            return None;
        }
        let (from, to) = (win::format_filetime(a.min(b)), win::format_filetime(a.max(b)));
        (from.len() == 19 && to.len() == 19).then_some(Window { from, to })
    }

    /// The day ("2026-12-20") overlaps the window.
    fn has_day(&self, day: &str) -> bool {
        &self.from[..10] <= day && day <= &self.to[..10]
    }

    /// The time ("2026-12-20 00:23:07") is inside the window. The fixed width makes the text
    /// order the time order.
    fn has(&self, time: &str) -> bool {
        time.len() == 19 && self.from.as_str() <= time && time <= self.to.as_str()
    }
}

/// The log files of `dir` ("2026-12-20.csv") whose day overlaps the window, oldest first. The
/// network history kept in the same folder has other names.
fn day_files(dir: &Path, window: &Window) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else { return Vec::new() };
    let mut v: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let day = name.strip_suffix(".csv").filter(|d| is_day(d) && window.has_day(d))?;
            Some((day.to_string(), e.path()))
        })
        .collect();
    v.sort();
    v.into_iter().map(|(_, p)| p).collect()
}

/// "2026-12-20"
fn is_day(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10 && b.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() })
}

/// What the log says of one path: the programs that changed it, the most recent first, and when
/// it last changed.
#[derive(Default)]
struct Seen {
    /// Time of the newest row (local).
    time: String,
    /// "C:\…\setup.exe (process 1234)", the most recent first, each once.
    programs: Vec<String>,
    /// One row at least named its programs for sure (not "probably", see `etw::PROBABLY`).
    certain: bool,
}

impl Seen {
    /// Adds a row: its time and its Program column, one or more programs as `etw::describe`
    /// writes them ("a (process 1); b (process 2)", the most recent first).
    fn add(&mut self, time: &str, line: &str) {
        let (line, probably) = match line.strip_suffix(etw::PROBABLY) {
            Some(l) => (l, true),
            None => (line, false),
        };
        self.certain |= !probably;
        let list = line.split("; ").map(str::trim).filter(|p| !p.is_empty());
        let at = |v: &Vec<String>, p: &str| v.iter().position(|x| x.eq_ignore_ascii_case(p));
        if time >= self.time.as_str() {
            // The newest row so far: its programs come first, in their order
            self.time.clear();
            self.time.push_str(time);
            let mut next = 0;
            for p in list {
                if let Some(i) = at(&self.programs, p) {
                    self.programs.remove(i);
                    if i < next {
                        next -= 1;
                    }
                }
                self.programs.insert(next, p.to_string());
                next += 1;
            }
        } else {
            // An older row written later (events reach the log up to a few seconds late)
            for p in list {
                if at(&self.programs, p).is_none() {
                    self.programs.push(p.to_string());
                }
            }
        }
        self.programs.truncate(MAX_PROGRAMS);
    }

    /// The programs as one line, as the live monitor writes them (`etw::describe`), so that the
    /// program filter and menus read it the same way.
    fn line(&self) -> String {
        let mut s = self.programs.join("; ");
        if !self.certain {
            s.push_str(etw::PROBABLY);
        }
        s
    }
}

/// Reads the rows of the window from the day files into `wanted` (the paths asked for). Returns
/// the times of the first and the last row of the window, whatever their path: what the log
/// covers. None when it has no row in the window. A file that cannot be read is left out.
fn read(files: &[PathBuf], window: &Window, wanted: &mut HashMap<String, Seen>, p: &ScanProgress) -> Option<(String, String)> {
    let mut covers: Option<(String, String)> = None;
    let mut buf = Vec::new();
    let mut fields = Vec::new();
    for path in files {
        if p.cancelled() {
            break;
        }
        let Ok(f) = fs::File::open(path) else { continue };
        let mut records = Records::new(BufReader::new(f));
        // The header names the columns: older or newer logs may have others
        if !records.next(&mut buf) {
            continue;
        }
        let header = String::from_utf8_lossy(&buf);
        let Some(n) = split(header.strip_prefix('\u{feff}').unwrap_or(&header), &mut fields) else { continue };
        let column = |name: &str| fields[..n].iter().position(|f| f == name);
        let (Some(ti), Some(ci), Some(pi), Some(gi)) = (column(TIME), column(CATEGORY), column(PATH), column(COLUMN_PROGRAM)) else { continue };
        while records.next(&mut buf) {
            let record = String::from_utf8_lossy(&buf);
            if split(&record, &mut fields) != Some(n) {
                continue;
            }
            let time = fields[ti].as_str();
            if !window.has(time) {
                continue;
            }
            match covers.as_mut() {
                Some((first, last)) => {
                    if time < first.as_str() {
                        *first = time.to_string();
                    }
                    if time > last.as_str() {
                        *last = time.to_string();
                    }
                }
                None => covers = Some((time.to_string(), time.to_string())),
            }
            if fields[gi].is_empty() {
                continue;
            }
            if let Some(seen) = wanted.get_mut(&key(&fields[ci], &fields[pi])) {
                seen.add(time, &fields[gi]);
            }
        }
    }
    covers
}

/// The records of a CSV file, one by one.
struct Records<R> {
    r: R,
    /// A line read ahead that starts the next record.
    ahead: Vec<u8>,
}

impl<R: BufRead> Records<R> {
    fn new(r: R) -> Records<R> {
        Records { r, ahead: Vec::new() }
    }

    /// Reads the next record into `buf`: one line, or several when a quoted field holds a line
    /// break (an odd number of quotes so far). A line that starts with a quote and a digit starts
    /// a row (its time) and never continues a field, where a quote is doubled: an unclosed quote
    /// (a line cut short) then spoils only its own record. False at the end of the file.
    fn next(&mut self, buf: &mut Vec<u8>) -> bool {
        buf.clear();
        if self.ahead.is_empty() {
            if !matches!(self.r.read_until(b'\n', buf), Ok(n) if n > 0) {
                return false;
            }
        } else {
            std::mem::swap(buf, &mut self.ahead);
        }
        let mut quotes = buf.iter().filter(|&&b| b == b'"').count();
        while quotes % 2 == 1 && buf.len() <= MAX_RECORD {
            self.ahead.clear();
            if !matches!(self.r.read_until(b'\n', &mut self.ahead), Ok(n) if n > 0) {
                self.ahead.clear();
                break;
            }
            if self.ahead.first() == Some(&b'"') && self.ahead.get(1).is_some_and(u8::is_ascii_digit) {
                break;
            }
            quotes += self.ahead.iter().filter(|&&b| b == b'"').count();
            buf.append(&mut self.ahead);
        }
        true
    }
}

/// Splits one CSV record into the first fields of `out` (whose strings are reused) and returns
/// how many it has; the line break at its end is left out. None when it is malformed: a quote not
/// closed, text after a closing quote, or a quote inside an unquoted field.
fn split(record: &str, out: &mut Vec<String>) -> Option<usize> {
    let record = record.strip_suffix('\n').unwrap_or(record);
    let record = record.strip_suffix('\r').unwrap_or(record);
    let mut chars = record.chars().peekable();
    let mut n = 0;
    loop {
        if n == out.len() {
            out.push(String::new());
        }
        let f = &mut out[n];
        f.clear();
        n += 1;
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next()? {
                    '"' if chars.peek() == Some(&'"') => {
                        chars.next();
                        f.push('"');
                    }
                    '"' => break,
                    c => f.push(c),
                }
            }
            match chars.next() {
                None => return Some(n),
                Some(',') => {}
                Some(_) => return None,
            }
        } else {
            loop {
                match chars.next() {
                    None => return Some(n),
                    Some(',') => break,
                    Some('"') => return None,
                    Some(c) => f.push(c),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ChangeKind;
    use crate::monitor::LiveEvent;
    use std::io::Cursor;

    fn records(data: &str) -> Vec<Vec<String>> {
        let mut r = Records::new(Cursor::new(data.as_bytes().to_vec()));
        let (mut buf, mut fields, mut out) = (Vec::new(), Vec::new(), Vec::new());
        while r.next(&mut buf) {
            let s = String::from_utf8_lossy(&buf).to_string();
            match split(s.strip_prefix('\u{feff}').unwrap_or(&s), &mut fields) {
                Some(n) => out.push(fields[..n].to_vec()),
                None => out.push(vec!["(malformed)".to_string()]),
            }
        }
        out
    }

    #[test]
    fn csv_records() {
        let data = "\u{feff}\"Time\",\"Path\"\r\n\
                    \"2026-12-20 00:23:07\",\"C:\\a, b \"\"c\"\".txt\"\r\n\
                    \"2026-12-20 00:23:08\",\"HKCU\\X > line 1\r\nline 2\"\r\n\
                    \"2026-12-20 00:23:09\",\"cut short\r\n\
                    \"2026-12-20 00:23:10\",\"\",unquoted\r\n\
                    \"2026-12-20 00:23:11\",\"no line break at the end\"";
        let r = records(data);
        assert_eq!(r[0], ["Time", "Path"], "the byte order mark is left out");
        assert_eq!(r[1], ["2026-12-20 00:23:07", "C:\\a, b \"c\".txt"]);
        assert_eq!(r[2], ["2026-12-20 00:23:08", "HKCU\\X > line 1\r\nline 2"], "a line break inside a field");
        assert_eq!(r[3], ["(malformed)"], "a quote never closed spoils its own line only");
        assert_eq!(r[4], ["2026-12-20 00:23:10", "", "unquoted"]);
        assert_eq!(r[5], ["2026-12-20 00:23:11", "no line break at the end"]);
        assert_eq!(r.len(), 6);
        let mut f = Vec::new();
        assert_eq!(split("\"a\"b,\"c\"", &mut f), None, "text after a closing quote");
        assert_eq!(split("a\"b", &mut f), None, "a quote in an unquoted field");
    }

    /// The reader reads what the background watch writes.
    #[test]
    fn reads_the_watch_s_lines() {
        let mut c = Change::new("registry", ChangeKind::Modified, r#"HKCU\Software\A "b", c > v"#);
        c.info.push((PROGRAM.to_string(), r"C:\x.exe (process 4); C:\y.exe (process 8)".to_string()));
        let mut data = crate::background::CSV_HEADER.to_string();
        data.push_str(&crate::background::csv_line(&LiveEvent::from_change(c.clone(), 134_000_000_000_000_000)));
        let r = records(&data);
        let col = |name: &str| r[0].iter().position(|f| f == name).unwrap();
        assert_eq!(r[1].len(), r[0].len());
        assert_eq!(r[1][col(CATEGORY)], rules::label("registry"));
        assert_eq!(r[1][col(PATH)], c.path);
        assert_eq!(r[1][col(COLUMN_PROGRAM)], c.program().unwrap());
        assert_eq!(r[1][col(TIME)], win::format_filetime(134_000_000_000_000_000));
    }

    #[test]
    fn keys_match() {
        let reg = rules::label("registry");
        let files = rules::label("files");
        assert_eq!(key(files, r"C:\Users\Me\A.txt"), key(files, r"c:\users\me\a.TXT"), "case");
        assert_eq!(key(reg, r"HKEY_LOCAL_MACHINE\SOFTWARE\X > v"), key(reg, r"HKLM\Software\X > V"), "registry root names");
        assert_eq!(key(reg, r"hkey_current_user\X"), key(reg, r"HKCU\X"));
        assert_ne!(key(reg, r"HKCU\X"), key(reg, r"HKU\X"));
        assert_ne!(key(files, r"HKLM\X"), key(reg, r"HKLM\X"), "a file and a key with the same text");
        assert_ne!(key(rules::label("services"), "X"), key(rules::label("drivers"), "X"), "two kinds of system items");
    }

    #[test]
    fn several_programs_newest_first() {
        let mut s = Seen::default();
        s.add("2026-12-20 10:00:00", r"C:\a.exe (process 1)");
        s.add("2026-12-20 11:00:00", r"C:\b.exe (process 2); C:\a.exe (process 1)");
        s.add("2026-12-20 12:00:00", r"C:\c.exe (process 3) (probably)");
        // Written late: older than the newest row
        s.add("2026-12-20 09:00:00", r"C:\d.exe (process 4); C:\c.exe (process 3)");
        assert_eq!(s.time, "2026-12-20 12:00:00");
        assert_eq!(s.line(), r"C:\c.exe (process 3); C:\b.exe (process 2); C:\a.exe (process 1); C:\d.exe (process 4)");
        assert_eq!(etw::programs(&s.line()).count(), 4);

        let mut p = Seen::default();
        p.add("2026-12-20 12:00:00", r"C:\c.exe (process 3) (probably)");
        assert_eq!(p.line(), r"C:\c.exe (process 3) (probably)", "only probably named");

        let mut many = Seen::default();
        for i in 0..MAX_PROGRAMS + 5 {
            many.add(&format!("2026-12-20 12:00:{:02}", i), &format!(r"C:\p{}.exe (process {})", i, i));
        }
        assert_eq!(many.programs.len(), MAX_PROGRAMS);
        assert_eq!(many.programs[0], format!(r"C:\p{}.exe (process {})", MAX_PROGRAMS + 4, MAX_PROGRAMS + 4));
    }

    /// A day's log as the background watch writes it.
    fn write_log(dir: &Path, rows: &[(u64, Change)]) {
        let mut days: Vec<(String, String)> = Vec::new();
        for (t, c) in rows {
            let line = crate::background::csv_line(&LiveEvent::from_change(c.clone(), *t));
            let day = win::format_filetime(*t)[..10].to_string();
            match days.iter_mut().find(|(d, _)| *d == day) {
                Some((_, text)) => text.push_str(&line),
                None => days.push((day, format!("{}{}", crate::background::CSV_HEADER, line))),
            }
        }
        for (day, text) in days {
            fs::write(dir.join(format!("{}.csv", day)), text).unwrap();
        }
    }

    fn by(mut c: Change, program: &str) -> Change {
        c.info.push((PROGRAM.to_string(), program.to_string()));
        c
    }

    fn header(created: u64) -> SnapshotHeader {
        SnapshotHeader { created, machine: win::computer_name(), ..Default::default() }
    }

    #[test]
    fn programs_from_the_log() {
        const HOUR: u64 = 3600 * 10_000_000;
        let dir = crate::scan::locked::TempFolder::new("test-watchlog").unwrap();
        let start = win::filetime_now() - 100 * HOUR;
        let end = start + 50 * HOUR;
        let file = || Change::new("files", ChangeKind::Added, r"C:\Users\Me\New.exe");
        let value = || Change::new("registry", ChangeKind::Modified, r"HKLM\SOFTWARE\Run > App");
        let moved = || Change::new("files", ChangeKind::Deleted, r"C:\Old.txt");
        let early = || Change::new("files", ChangeKind::Added, r"C:\Early.txt");
        let named = || Change::new("services", ChangeKind::Added, "Svc");
        write_log(
            dir.path(),
            &[
                (start - HOUR, by(early(), r"C:\before.exe (process 1)")),
                (start + HOUR, by(Change::new("files", ChangeKind::Added, r"c:\users\me\new.EXE"), r"C:\setup.exe (process 10)")),
                (start + 2 * HOUR, by(Change::new("registry", ChangeKind::Added, r"HKEY_LOCAL_MACHINE\SOFTWARE\Run > App"), r"C:\a.exe (process 20)")),
                // A day later, in another file: the newest program comes first
                (start + 30 * HOUR, by(Change::new("registry", ChangeKind::Modified, r"HKLM\SOFTWARE\Run > App"), r"C:\b.exe (process 21)")),
                // The same text in another category names nothing
                (start + 3 * HOUR, by(Change::new("startup", ChangeKind::Added, r"C:\Users\Me\New.exe"), r"C:\other.exe (process 30)")),
                (start + 4 * HOUR, by(moved(), r"C:\mover.exe (process 40)")),
                (start + 5 * HOUR, by(named(), r"C:\log.exe (process 50)")),
                (start + 6 * HOUR, Change::new("files", ChangeKind::Added, r"C:\Unnamed.txt")),
            ],
        );
        let mut renamed = Change::new("files", ChangeKind::Modified, r"C:\New place.txt");
        renamed.old_path = r"C:\Old.txt".into();
        let mut res = CompareResult {
            a: header(start),
            b: header(end),
            changes: vec![file(), value(), renamed, early(), by(named(), r"C:\recorded.exe (process 60)"), Change::new("files", ChangeKind::Added, r"C:\Unnamed.txt")],
            ..Default::default()
        };
        attach_from(&mut res, dir.path(), &ScanProgress::new());
        let program = |i: usize| res.changes[i].program();
        assert_eq!(program(0), Some(r"C:\setup.exe (process 10)"));
        assert_eq!(res.changes[0].info(CHANGED_AT), Some(win::format_filetime(start + HOUR).as_str()));
        assert_eq!(program(1), Some(r"C:\b.exe (process 21); C:\a.exe (process 20)"));
        assert_eq!(res.changes[1].info(CHANGED_AT), Some(win::format_filetime(start + 30 * HOUR).as_str()));
        assert_eq!(program(2), Some(r"C:\mover.exe (process 40)"), "a move found by its old path");
        assert_eq!(program(3), None, "a row before the first snapshot");
        assert_eq!(program(4), Some(r"C:\recorded.exe (process 60)"), "a program already known is kept");
        assert_eq!(res.changes[4].info(CHANGED_AT), None);
        assert_eq!(program(5), None, "a row without a program");
        assert_eq!(res.warnings.len(), 1);
        let note = &res.warnings[0];
        assert!(note.starts_with("The programs that made 3 changes come from the background watch's log"), "{}", note);
        assert!(note.contains(&format!("from {} to {}", win::format_filetime(start + HOUR), win::format_filetime(start + 30 * HOUR))), "{}", note);

        // Snapshots of the same PC as a security check, or of another PC: the log is not read
        for (audit, machine) in [(true, win::computer_name()), (false, "ANOTHER-PC".to_string())] {
            let mut other = CompareResult { a: header(start), b: header(end), changes: vec![file()], audit, ..Default::default() };
            other.b.machine = machine;
            attach(&mut other, &ScanProgress::new());
            assert!(other.changes[0].program().is_none() && other.warnings.is_empty());
        }

        // No log for the window: no note
        let mut later = CompareResult { a: header(end + HOUR), b: header(end + 2 * HOUR), changes: vec![file()], ..Default::default() };
        attach_from(&mut later, dir.path(), &ScanProgress::new());
        assert!(later.changes[0].program().is_none() && later.warnings.is_empty());
    }
}
