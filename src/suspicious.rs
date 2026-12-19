//! Files that deserve a look whatever changed: names that hide their real extension, programs in
//! places where programs do not belong or named like a Windows program somewhere else, hidden
//! programs, programs hidden in alternate data streams, and creation dates set back.
//!
//! Used by the security check of a snapshot (every file it lists) and by comparisons and the live
//! monitor (new and changed files).

use std::sync::OnceLock;

use crate::model::{path_combine, path_extension, Change, ChangeKind, DirRecord, FileEntry};
use crate::rules::{self, PathRules};
use crate::text;

const HIDDEN: u32 = 0x2;
const TICKS: u64 = 10_000_000;
const DAY: u32 = 86_400;
/// An alternate data stream this large is worth a look (unless it is a known kind).
const LARGE_STREAM: u64 = 1 << 20;
/// At most this many files are reported by the security check of a snapshot.
pub const MAX_FLAGGED: usize = 5_000;

/// Characters that reverse the direction of the text after them: "photo\u{202E}gpj.exe" shows as
/// "photoexe.jpg".
const OVERRIDES: &[char] = &['\u{202E}', '\u{202D}', '\u{202A}', '\u{202B}', '\u{2066}', '\u{2067}', '\u{2068}'];

/// Extensions of programs and scripts that Windows runs on a double-click.
const PROGRAM_EXT: &[&str] =
    &["exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "msi", "ps1", "cpl", "jar"];

/// Extensions of documents, pictures, music, videos and archives: what a program pretends to be.
const DOCUMENT_EXT: &[&str] = &[
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "odt", "ods", "rtf", "txt", "csv", "jpg", "jpeg", "png", "gif", "bmp",
    "tif", "tiff", "webp", "heic", "mp3", "wav", "mp4", "avi", "mkv", "mov", "wmv", "zip", "rar", "7z", "iso", "eml", "msg",
];

/// Folders where programs do not belong, at any depth: Windows folders that anyone can write to
/// (often used to slip past application control), and the folders of pictures, music and videos.
const NO_PROGRAMS: &[&str] = &[
    r"?:\PerfLogs",
    r"?:\Users\Public",
    r"?:\Windows\Fonts",
    r"?:\Windows\Tasks",
    r"?:\Windows\System32\Tasks",
    r"?:\Windows\SysWOW64\Tasks",
    r"?:\Windows\Tracing",
    r"?:\Windows\Registration\CRMLog",
    r"?:\Windows\System32\FxsTmp",
    r"?:\Windows\SysWOW64\FxsTmp",
    r"?:\Windows\System32\com\dmp",
    r"?:\Windows\SysWOW64\com\dmp",
    r"?:\Windows\System32\Microsoft\Crypto\RSA\MachineKeys",
    r"?:\Windows\System32\spool\PRINTERS",
    r"?:\Windows\System32\spool\SERVERS",
    r"?:\Windows\System32\spool\drivers\color",
    r"?:\Windows\debug",
    r"?:\Users\*\Music",
    r"?:\Users\*\Pictures",
    r"?:\Users\*\Videos",
    r"?:\Users\*\Favorites",
    r"?:\Users\*\Contacts",
    r"?:\Users\*\Links",
    r"?:\Users\*\Searches",
    r"?:\Users\*\3D Objects",
];

/// Folders where programs do not belong directly: installed programs have a folder of their own
/// there, a program dropped on its own does not.
const NO_PROGRAMS_DIRECTLY: &[&str] = &[
    r"?:\ProgramData$",
    r"?:\Users\*\AppData\Roaming$",
    r"?:\Users\*\AppData\Local$",
    r"?:\Users\*\AppData\LocalLow$",
    r"?:\Users\*$",
    r"?:\Users\*\AppData\Local\Temp$",
    r"?:\Windows\Temp$",
];

/// Windows programs that live only in the Windows folders: the same name elsewhere is a classic
/// disguise of malware.
const SYSTEM_NAMES: &[&str] = &[
    "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe", "services.exe", "spoolsv.exe", "taskhostw.exe",
    "dllhost.exe", "conhost.exe", "rundll32.exe", "sihost.exe", "dwm.exe", "lsaiso.exe", "fontdrvhost.exe", "ctfmon.exe", "userinit.exe",
    "logonui.exe", "audiodg.exe", "runtimebroker.exe", "smartscreen.exe", "wmiprvse.exe", "searchindexer.exe", "explorer.exe",
];

/// Hidden files Windows keeps at the root of drives.
const PAGING_FILES: &[&str] = &["pagefile.sys", "swapfile.sys", "hiberfil.sys"];

/// Names imitated with one letter changed ("scvhost.exe", "lsas.exe", "expl0rer.exe").
const IMITATED: &[&str] = &["svchost", "lsass", "csrss", "winlogon", "wininit", "spoolsv", "taskhostw", "dllhost", "conhost", "rundll32", "explorer"];

/// Where Windows keeps its programs, and the copies it keeps to repair and update itself.
const WINDOWS_PLACES: &[&str] = &[
    r"?:\Windows$",
    r"?:\Windows\System32$",
    r"?:\Windows\SysWOW64$",
    r"?:\Windows\System32\wbem$",
    r"?:\Windows\SysWOW64\wbem$",
    r"?:\Windows\WinSxS",
    r"?:\Windows\servicing",
    r"?:\Windows\SoftwareDistribution",
    r"?:\Windows\WinRE",
    r"?:\Windows.old",
    r"?:\$WINDOWS.~BT",
    r"?:\$Windows.~WS",
    r"?:\$WinREAgent",
];

/// Kinds of alternate data streams that are large for good reasons (files copied from a Mac,
/// Office property sets).
fn known_large_stream(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l.starts_with("afp_") || l.starts_with("com.apple.") || name.starts_with('\u{5}')
}

struct Places {
    no_programs: PathRules,
    no_programs_directly: PathRules,
    windows: PathRules,
}

fn places() -> &'static Places {
    static P: OnceLock<Places> = OnceLock::new();
    P.get_or_init(|| Places {
        no_programs: PathRules::new(NO_PROGRAMS),
        no_programs_directly: PathRules::new(NO_PROGRAMS_DIRECTLY),
        windows: PathRules::new(WINDOWS_PLACES),
    })
}

fn ext_in(e: &str, list: &[&str]) -> bool {
    let e = e.trim_start_matches('.');
    list.iter().any(|x| x.eq_ignore_ascii_case(e))
}

/// "invoice.pdf.exe", "photo.jpg      .scr": the extension shown before the real one, when it is
/// one of a document.
fn double_extension(name: &str) -> Option<(&str, &str)> {
    let real = path_extension(name);
    if real.is_empty() || !ext_in(real, PROGRAM_EXT) {
        return None;
    }
    let stem = name[..name.len() - real.len()].trim_end_matches([' ', '_', '\u{a0}']);
    let shown = path_extension(stem);
    (!shown.is_empty() && ext_in(shown, DOCUMENT_EXT)).then_some((shown, real))
}

/// Two names differ by exactly one letter added, removed, changed, or two neighbours swapped
/// (case ignored).
fn one_letter_apart(a: &str, b: &str) -> bool {
    let a: Vec<u8> = a.bytes().map(|c| c.to_ascii_lowercase()).collect();
    let b: Vec<u8> = b.bytes().map(|c| c.to_ascii_lowercase()).collect();
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    // Skip the common start and end: what is left must be one edit
    let start = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let end = a[start..].iter().rev().zip(b[start..].iter().rev()).take_while(|(x, y)| x == y).count();
    let (x, y) = (&a[start..a.len() - end], &b[start..b.len() - end]);
    match (x.len(), y.len()) {
        (1, 0) | (0, 1) | (1, 1) => true,
        (2, 2) => x[0] == y[1] && x[1] == y[0],
        _ => false,
    }
}

/// One reason a file deserves a look.
pub struct Concern {
    pub text: String,
    /// A trick no ordinary program plays: shown even in places classified as noise
    pub strong: bool,
}

fn strong(text: String) -> Concern {
    Concern { text, strong: true }
}

fn weak(text: &str) -> Concern {
    Concern { text: text.to_string(), strong: false }
}

/// Why a file deserves a look whatever changed: an empty list for nearly all files. `dir` is the
/// folder holding it.
pub fn concerns(dir: &str, f: &FileEntry) -> Vec<Concern> {
    let mut v = Vec::new();
    let name = f.name.as_str();
    if name.contains(OVERRIDES) {
        v.push(strong("Its name contains an invisible character that reverses the text after it, to disguise its real extension".into()));
    }
    if let Some((shown, real)) = double_extension(name) {
        v.push(strong(format!(
            "Double extension: it looks like a {} file, but it is a program ({})",
            shown.trim_start_matches('.').to_uppercase(),
            real.to_lowercase()
        )));
    }
    for (s, size) in &f.streams {
        if rules::is_executable(s) {
            v.push(strong(format!("A program is hidden in an alternate data stream of this file (\"{}\", {})", s, text::size(*size))));
        } else if *size >= LARGE_STREAM && !known_large_stream(s) {
            v.push(Concern {
                text: format!("Large alternate data stream (\"{}\", {}): data kept out of sight, behind the file", s, text::size(*size)),
                strong: false,
            });
        }
    }
    let program = rules::is_signable(name) || ext_in(path_extension(name), PROGRAM_EXT);
    if !program {
        return v;
    }
    let pl = places();
    let windows = pl.windows.is_match(dir) || rules::is_under_windows(dir);
    let lower = name.to_ascii_lowercase();
    if let Some(stem) = lower.strip_suffix(".exe") {
        if SYSTEM_NAMES.contains(&lower.as_str()) {
            if !pl.windows.is_match(dir) {
                v.push(strong(format!("Named like the Windows program {}, but not in its Windows folder", lower)));
            }
        } else if let Some(imitated) = IMITATED.iter().find(|n| one_letter_apart(stem, n)) {
            v.push(strong(format!("Its name imitates the Windows program {}.exe with one letter changed", imitated)));
        }
    }
    if pl.no_programs.is_match(dir) {
        v.push(weak("Program in a folder where programs do not belong"));
    } else if pl.no_programs_directly.is_match(dir) {
        v.push(weak(if dir.to_ascii_lowercase().ends_with("temp") {
            "Program dropped directly in a temporary folder"
        } else {
            "Program dropped directly in a folder where installed programs have a folder of their own"
        }));
    }
    if f.attr & HIDDEN != 0 && !windows && !(dir.len() <= 3 && PAGING_FILES.contains(&lower.as_str())) {
        v.push(weak("Hidden program"));
    }
    v
}

/// The start of the reason given to a program whose creation date was set back (see `backdated`).
pub const BACKDATED: &str = "Its creation date was set back by";
/// Files of a folder that appeared within this time of each other came together.
const TOGETHER: u64 = 3_600 * TICKS;
/// 1980-01-02 (UTC): archives that keep no date give their files 1980-01-01, the first date their
/// format can hold, and such a date hides nothing.
const NO_DATE_BEFORE: u64 = 119_600_928_000_000_000;
/// Installers, unpacked archives and updates set back the dates of all the files they write: a
/// program that came with this many other files whose dates were set back is one of them.
const BATCH: usize = 3;

/// A program whose creation date was set back to the exact second, long before it appeared in its
/// folder, and that came on its own among files older than it: a way to hide a new program among
/// old ones. Installers and archives also set back the dates of the files they write (often to the
/// second, as their formats keep them), but they write many at once, usually in folders of their
/// own. `siblings`: the files of its folder, itself included. Needs a snapshot that read the
/// master file table (administrator).
pub fn backdated(dir: &str, f: &FileEntry, siblings: &[FileEntry]) -> Option<Concern> {
    if f.backdated < DAY
        || !f.ctime.is_multiple_of(TICKS)
        || f.ctime < NO_DATE_BEFORE
        || !program_outside_windows(dir, &f.name)
        || !came_alone_among_older(f, siblings)
    {
        return None;
    }
    Some(strong(format!(
        "{} {} before the file appeared here, to the exact second, and it came on its own among older files: a way to hide a new program among old ones",
        BACKDATED,
        text::plural((f.backdated / DAY) as u64, "day")
    )))
}

/// A creation date moved back by less than this is not counted (seconds).
const MIN_SET_BACK: u64 = 60;

/// How far, in seconds, the creation date of a file present in both snapshots was set back: its
/// creation date moved back, or, when both snapshots read files the same way (`same_method`: the
/// master file table both times), the date shown got further behind the creation of its name.
/// None when it was not, or by less than a minute.
pub fn set_back(a: &FileEntry, b: &FileEntry, same_method: bool) -> Option<u64> {
    let moved = if a.ctime != 0 && b.ctime != 0 && b.ctime < a.ctime { (a.ctime - b.ctime) / TICKS } else { 0 };
    let grew = if same_method { b.backdated.saturating_sub(a.backdated) as u64 } else { 0 };
    Some(moved.max(grew)).filter(|&s| s >= MIN_SET_BACK)
}

/// A program, script or driver present in both snapshots whose creation date was set back by
/// `by` seconds (see `set_back`): a way to make a changed program look as old as the files around
/// it. Windows Update replaces its own files by others whose dates were set back: a file of the
/// Windows folders replaced by another one (another NTFS file ID) is left out.
pub fn forged_dates(dir: &str, a: &FileEntry, b: &FileEntry, by: u64) -> Option<Concern> {
    if !rules::is_executable(&b.name) {
        return None;
    }
    let replaced = a.id != 0 && b.id != 0 && a.id != b.id;
    if replaced && (places().windows.is_match(dir) || rules::is_under_windows(dir)) {
        return None;
    }
    let dates = if a.ctime != b.ctime {
        format!("created {} → {}", text::filetime(a.ctime), text::filetime(b.ctime))
    } else {
        match named_time(b) {
            Some(t) => format!("created {}, but its name appeared in the folder on {}", text::filetime(b.ctime), text::filetime(t)),
            None => format!("created {}", text::filetime(b.ctime)),
        }
    };
    Some(strong(format!(
        "{} {} between the two snapshots while it stayed in its folder ({}): a way to make a changed program look old",
        BACKDATED,
        span(by),
        dates
    )))
}

/// A duration in seconds as shown: "400 days", "5 hours", "12 minutes", "none".
pub fn span(secs: u64) -> String {
    match secs {
        0 => "none".into(),
        s if s >= DAY as u64 => text::plural(s / DAY as u64, "day"),
        s if s >= 3_600 => text::plural(s / 3_600, "hour"),
        s if s >= 60 => text::plural(s / 60, "minute"),
        s => text::plural(s, "second"),
    }
}

/// A program, outside the Windows folders (Windows Update sets back the dates of its files).
fn program_outside_windows(dir: &str, name: &str) -> bool {
    let program = rules::is_signable(name) || ext_in(path_extension(name), PROGRAM_EXT);
    program && !places().windows.is_match(dir) && !rules::is_under_windows(dir)
}

/// The folder holds a file that appeared at least a day before `f`, and fewer than BATCH files
/// whose dates were set back appeared within TOGETHER of it.
fn came_alone_among_older(f: &FileEntry, siblings: &[FileEntry]) -> bool {
    let at = appeared_at(f);
    let day = DAY as u64 * TICKS;
    let (mut older, mut together) = (false, 0);
    for s in siblings.iter().filter(|s| !std::ptr::eq(*s, f) && s.ctime != 0) {
        let t = appeared_at(s);
        older |= t + day <= at;
        if s.backdated > 0 && t.abs_diff(at) <= TOGETHER {
            together += 1;
        }
    }
    older && together < BATCH
}

/// When a file appeared in its folder: its creation date, or when its name was created when that
/// date was set back.
fn appeared_at(f: &FileEntry) -> u64 {
    appeared(f.ctime, f.backdated).unwrap_or(f.ctime)
}

/// When the file appeared in its folder, as the master file table recorded it (MFT snapshots).
pub fn named_time(f: &FileEntry) -> Option<u64> {
    appeared(f.ctime, f.backdated)
}

/// When a file whose creation date was set back by `backdated` seconds appeared in its folder.
pub fn appeared(ctime: u64, backdated: u32) -> Option<u64> {
    (backdated > 0 && ctime > 0).then(|| ctime + backdated as u64 * TICKS)
}

/// Adds the concerns of a new or changed file to its change.
pub fn flag_change(c: &mut Change) {
    let Some(f) = c.new_file.as_ref() else { return };
    let dir = crate::model::path_parent(&c.path).to_string();
    for r in concerns(&dir, f) {
        c.add_reason(&r.text);
        if r.strong {
            c.noise = false;
        }
    }
    // Added by the comparison of its folder, which knows the other files (see `backdated`)
    if c.reason.contains(BACKDATED) {
        c.noise = false;
    }
}

/// The files of a folder that deserve a look, as points of interest of a security check.
pub fn flag_dir(d: &DirRecord, out: &mut Vec<Change>) {
    for f in &d.files {
        let mut reasons = concerns(&d.path, f);
        reasons.extend(backdated(&d.path, f, &d.files));
        if reasons.is_empty() {
            continue;
        }
        let mut c = Change::new("files", ChangeKind::Added, path_combine(&d.path, &f.name));
        c.summary = format!("{}  ·  {}", text::size(f.size), text::filetime(f.mtime));
        for r in &reasons {
            c.add_reason(&r.text);
        }
        if let Some(t) = named_time(f) {
            c.info.push(("Created (shown)".into(), text::filetime(f.ctime)));
            c.info.push(("Appeared in its folder".into(), text::filetime(t)));
        }
        c.new_file = Some(f.clone());
        out.push(c);
    }
}

/// The note of a security check about the files flagged.
pub fn note(flagged: usize, files: bool) -> Option<String> {
    if !files {
        return Some("The snapshot has no files: names, places, hidden streams and dates of files were not checked.".into());
    }
    (flagged >= MAX_FLAGGED).then(|| format!("Only the first {} files that deserve a look are listed.", text::num(MAX_FLAGGED as u64)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> FileEntry {
        FileEntry { name: name.into(), size: 1000, ctime: 133_000_000_001_234_567, mtime: 133_000_000_001_234_567, ..Default::default() }
    }

    fn says(dir: &str, f: &FileEntry, what: &str) -> bool {
        concerns(dir, f).iter().any(|r| r.text.contains(what))
    }

    #[test]
    fn names_that_hide_a_program() {
        assert!(says(r"C:\Users\Bob\Downloads", &file("invoice.pdf.exe"), "looks like a PDF file, but it is a program (.exe)"));
        assert!(says(r"C:\Users\Bob\Downloads", &file("photo.JPG        .scr"), "looks like a JPG file"));
        assert!(says(r"C:\Users\Bob\Downloads", &file("report\u{202E}fdp.exe"), "reverses the text"));
        assert!(concerns(r"C:\Users\Bob\Downloads", &file("setup.x64.exe")).is_empty());
        assert!(concerns(r"C:\Users\Bob\AppData\Roaming\Microsoft\Windows\Recent", &file("report.pdf.lnk")).is_empty());
        assert!(concerns(r"C:\Users\Bob\Projects", &file("jquery.min.js")).is_empty());
        assert!(concerns(r"C:\Users\Bob\Documents", &file("notes.txt")).is_empty());
    }

    #[test]
    fn programs_in_odd_places() {
        assert!(says(r"C:\ProgramData", &file("update.exe"), "directly in a folder"));
        assert!(concerns(r"C:\ProgramData\Vendor\App", &file("update.exe")).is_empty());
        assert!(says(r"C:\Users\Bob\AppData\Roaming", &file("x.dll"), "directly in a folder"));
        assert!(says(r"C:\Users\Bob\AppData\Local\Temp", &file("a.exe"), "temporary folder"));
        assert!(concerns(r"C:\Users\Bob\AppData\Local\Temp\nsx1.tmp", &file("a.exe")).is_empty());
        assert!(says(r"C:\Windows\System32\spool\drivers\color", &file("x.dll"), "do not belong"));
        assert!(says(r"C:\Users\Bob\Pictures\2024", &file("x.scr"), "do not belong"));
        assert!(concerns(r"C:\Windows\Fonts", &file("arial.ttf")).is_empty());
    }

    #[test]
    fn windows_names_elsewhere() {
        assert!(says(r"C:\Users\Bob\AppData\Local\Microsoft", &file("svchost.exe"), "Named like the Windows program svchost.exe"));
        assert!(concerns(r"C:\Windows\System32", &file("svchost.exe")).is_empty());
        assert!(concerns(r"C:\Windows\WinSxS\amd64_microsoft-windows-services-svchost_31bf3856ad364e35_10.0.26100.1_none_x", &file("svchost.exe")).is_empty());
        assert!(concerns(r"C:\Windows", &file("explorer.exe")).is_empty());
        assert!(concerns(r"C:\Windows\System32\wbem", &file("WmiPrvSE.exe")).is_empty());
        assert!(says(r"C:\Program Files\X", &file("scvhost.exe"), "imitates the Windows program svchost.exe"));
        assert!(says(r"C:\Program Files\X", &file("expl0rer.exe"), "explorer.exe"));
        assert!(says(r"C:\Program Files\X", &file("lsas.exe"), "lsass.exe"));
        assert!(concerns(r"C:\Program Files\X", &file("service.exe")).is_empty());
        assert!(one_letter_apart("svchosts", "svchost") && !one_letter_apart("svchost", "svchost") && !one_letter_apart("svhst", "svchost"));
        assert!(one_letter_apart("scvhost", "svchost") && one_letter_apart("svch0st", "svchost") && one_letter_apart("vchost", "svchost"));
        assert!(!one_letter_apart("scvhots", "svchost") && !one_letter_apart("SVCHOST", "svchost"));
    }

    #[test]
    fn hidden_programs_streams_and_dates() {
        let mut f = file("tool.exe");
        f.attr = HIDDEN;
        assert!(says(r"C:\Users\Bob\AppData\Local\Tool", &f, "Hidden program"));
        assert!(concerns(r"C:\Windows\System32", &f).is_empty());
        let mut pf = file("pagefile.sys");
        pf.attr = HIDDEN | 0x4;
        assert!(concerns(r"C:\", &pf).is_empty());
        let mut t = file("notes.txt");
        t.streams = vec![("Zone.Identifier".into(), 100), ("payload.exe".into(), 50_000)];
        assert!(says(r"C:\Users\Bob\Documents", &t, "hidden in an alternate data stream"));
        t.streams = vec![("data".into(), 5 << 20)];
        assert!(says(r"C:\Users\Bob\Documents", &t, "Large alternate data stream"));
        t.streams = vec![("AFP_Resource".into(), 5 << 20)];
        assert!(concerns(r"C:\Users\Bob\Documents", &t).is_empty());
    }

    #[test]
    fn backdated_programs_hidden_among_old_files() {
        const T0: u64 = 133_000_000_000_000_000; // a time at an exact second
        let day = DAY as u64 * TICKS;
        let dir = r"C:\Users\Bob\AppData\Local\Upd";
        // Files of the folder, there for a month
        let old = |name: &str| FileEntry { name: name.into(), ctime: T0 - 30 * day + 1234, mtime: T0 - 30 * day + 1234, ..Default::default() };
        // A program that appeared at T0, its creation date set back 400 days to the exact second
        let stomped = |name: &str| FileEntry { name: name.into(), ctime: T0 - 400 * day, mtime: T0 - 400 * day, backdated: 400 * DAY, ..Default::default() };
        let says = |files: &[FileEntry], i: usize, dir: &str| {
            backdated(dir, &files[i], files).is_some_and(|c| c.strong && c.text.contains("set back by 400 days"))
        };

        // Alone among older files: flagged
        let files = vec![old("config.ini"), old("upd.dll"), stomped("upd.exe")];
        assert!(says(&files, 2, dir));
        assert_eq!(named_time(&files[2]), Some(T0));
        // A fraction of a second, a day or less, not a program, or in Windows: not flagged
        let mut f = files.clone();
        f[2].ctime += 1;
        assert!(!says(&f, 2, dir));
        f = files.clone();
        f[2].backdated = DAY - 1;
        assert!(backdated(dir, &f[2], &f).is_none());
        f = files.clone();
        f[2].name = "notes.txt".into();
        assert!(backdated(dir, &f[2], &f).is_none());
        assert!(!says(&files, 2, r"C:\Windows\System32"));
        // The first date of zip archives (1980-01-01, here in UTC+1), given to files without one: not flagged
        f = files.clone();
        f[2].ctime = 119_600_064_000_000_000 - 3_600 * TICKS;
        f[2].backdated = ((T0 - f[2].ctime) / TICKS) as u32;
        assert!(!says(&f, 2, dir));
        // In a folder of its own (an installer, an archive unpacked): not flagged
        assert!(!says(&files[2..], 0, dir));
        // With two other files set back: still flagged; with three (an installation): not
        let mut f = files.clone();
        f.push(stomped("helper.dll"));
        f.push(stomped("lang.dll"));
        assert!(says(&f, 2, dir));
        f.push(stomped("readme.txt"));
        assert!(!says(&f, 2, dir));
        // Files that came together but not set back do not make an installation of it
        let mut f = files.clone();
        f.extend((0..5).map(|i| FileEntry { name: format!("log{}.txt", i), ctime: T0 + 1234, ..Default::default() }));
        assert!(says(&f, 2, dir));
        // Files set back that came more than an hour apart did not come together
        let mut f = files.clone();
        for i in 0..3 {
            let mut s = stomped(&format!("old{}.dll", i));
            s.backdated -= 2 * 3_600;
            f.push(s);
        }
        assert!(says(&f, 2, dir));
        // concerns() leaves it to backdated()
        assert!(concerns(dir, &files[2]).is_empty());
    }
}
