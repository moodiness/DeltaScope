//! Shows only, or hides, the changes made by chosen programs. The live monitor and recordings
//! know which program made each change (as administrator, see etw).
//!
//! A filter lists programs, separated by commas or semicolons:
//! - a name, with or without its extension: "setup" or "setup.exe";
//! - a name with wildcards, * for any text and ? for one character: "*setup*";
//! - a folder or a full path (any text with a "\"): the programs in that folder or below it, also
//!   with wildcards: "C:\Program Files\App", "C:\Users\*\Downloads";
//! - a process number: "1234".
//!
//! A minus sign (or "!") in front hides the changes of that program instead: "-svchost.exe".

use crate::etw;
use crate::model::Change;

/// The category of the live monitor's own messages: not changes, so always kept.
const MONITOR_MESSAGES: &str = "monitor";

#[derive(Clone, Debug, Default)]
pub struct ProgramFilter {
    show: Vec<Term>,
    hide: Vec<Term>,
    /// The programs as one line, for notes: "setup.exe, -svchost.exe".
    text: String,
}

#[derive(Clone, Debug, PartialEq)]
enum Term {
    /// A file name, lower case, with or without its extension.
    Name(String),
    /// A file name with wildcards, lower case.
    NamePattern(Vec<char>),
    /// A folder or a full path, lower case, without a "\" at the end.
    Path(String),
    /// A folder or a full path with wildcards, lower case.
    PathPattern(Vec<char>),
    /// A process number.
    Process(u32),
}

impl ProgramFilter {
    /// Reads a filter as typed (see the module).
    pub fn parse(text: &str) -> ProgramFilter {
        let mut f = ProgramFilter::default();
        f.add(text, false);
        f
    }

    /// The command line: programs to show and programs to hide, each value read as by `parse`.
    pub fn from_lists(show: &[String], hide: &[String]) -> ProgramFilter {
        let mut f = ProgramFilter::default();
        for s in show {
            f.add(s, false);
        }
        for s in hide {
            f.add(s, true);
        }
        f
    }

    fn add(&mut self, text: &str, hide_all: bool) {
        for item in text.split([',', ';']) {
            let mut t = item.trim();
            let mut hide = hide_all;
            if let Some(rest) = t.strip_prefix(['-', '!']) {
                hide = true;
                t = rest.trim();
            }
            // Quotes around a name with spaces are not needed, but harmless
            let t = t.trim_matches('"').trim();
            let Some(term) = Term::new(t) else { continue };
            if !self.text.is_empty() {
                self.text.push_str(", ");
            }
            if hide {
                self.text.push('-');
                self.hide.push(term);
            } else {
                self.show.push(term);
            }
            self.text.push_str(t);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.show.is_empty() && self.hide.is_empty()
    }

    /// True when the filter names programs to show: the changes of the others are left out.
    pub fn shows_only(&self) -> bool {
        !self.show.is_empty()
    }

    /// The programs as one line: "setup.exe, -svchost.exe".
    pub fn text(&self) -> &str {
        &self.text
    }

    /// True when the filter keeps the change: one of the programs that made it is to be shown and
    /// is not hidden. A change whose program is unknown is kept, unless the filter names programs
    /// to show.
    pub fn matches(&self, c: &Change) -> bool {
        if self.is_empty() || c.category == MONITOR_MESSAGES {
            return true;
        }
        match c.program() {
            Some(line) => etw::programs(line).any(|(path, pid)| self.keeps(path, pid)),
            None => self.show.is_empty(),
        }
    }

    /// The filter keeps this program (its path, and its process ID when known).
    pub fn keeps_program(&self, path: &str, pid: Option<u32>) -> bool {
        self.keeps(path, pid)
    }

    fn keeps(&self, path: &str, pid: Option<u32>) -> bool {
        (self.show.is_empty() || self.show.iter().any(|t| t.matches(path, pid))) && !self.hide.iter().any(|t| t.matches(path, pid))
    }

    /// The note of a report made with the filter on.
    pub fn note(&self) -> String {
        format!("Program filter \"{}\": the changes it leaves out are not in this report.", self.text)
    }
}

impl Term {
    fn new(t: &str) -> Option<Term> {
        let t = t.to_lowercase().replace('/', "\\");
        let wild = t.contains(['*', '?']);
        if t.contains('\\') {
            let t = t.trim_end_matches('\\');
            return match (t.is_empty(), wild) {
                (true, _) => None,
                (false, true) => Some(Term::PathPattern(t.chars().collect())),
                (false, false) => Some(Term::Path(t.to_string())),
            };
        }
        if t.is_empty() {
            return None;
        }
        if t.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = t.parse() {
                return Some(Term::Process(n));
            }
        }
        Some(if wild { Term::NamePattern(t.chars().collect()) } else { Term::Name(t) })
    }

    /// `path`: the program's path, or its name when the trace could not read the path.
    fn matches(&self, path: &str, pid: Option<u32>) -> bool {
        match self {
            Term::Process(n) => pid == Some(*n),
            Term::Name(t) => {
                let name = etw::file_name(path);
                eq_ci(name, t) || eq_ci(stem(name), t)
            }
            Term::NamePattern(p) => {
                let name = etw::file_name(path).to_lowercase();
                wildcard(p, &name) || wildcard(p, stem(&name))
            }
            Term::Path(t) => folders(path).any(|f| eq_ci(f, t)),
            Term::PathPattern(p) => folders(path).any(|f| wildcard(p, &f.to_lowercase())),
        }
    }
}

/// Case-insensitive equality; `lower` is lower case.
fn eq_ci(s: &str, lower: &str) -> bool {
    if s.is_ascii() {
        s.eq_ignore_ascii_case(lower)
    } else {
        s.to_lowercase() == lower
    }
}

/// A file name without its extension.
fn stem(name: &str) -> &str {
    name.rsplit_once('.').map(|(s, _)| s).filter(|s| !s.is_empty()).unwrap_or(name)
}

/// A path and the folders above it: "C:\A\b.exe", "C:\A", "C:".
fn folders(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |p| p.rsplit_once('\\').map(|(up, _)| up).filter(|up| !up.is_empty()))
}

/// Whole-text match of a pattern with * (any text) and ? (one character); both are lower case.
pub(crate) fn wildcard(p: &[char], text: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    // The last * met in the pattern, and where the text it covers ends
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            // That * covers one more character
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ChangeKind, PROGRAM};

    const SETUP: &str = r"C:\Users\Me\Downloads\Firefox Setup 120.0.exe (process 4321)";
    const SVCHOST: &str = r"C:\Windows\System32\svchost.exe (process 1200)";

    /// A change made by these programs (none: unknown).
    fn by(program: &str) -> Change {
        let mut c = Change::new("files", ChangeKind::Added, r"C:\Temp\a.txt");
        if !program.is_empty() {
            c.info.push((PROGRAM.to_string(), program.to_string()));
        }
        c
    }

    fn keeps(filter: &str, program: &str) -> bool {
        ProgramFilter::parse(filter).matches(&by(program))
    }

    #[test]
    fn program_lines() {
        let line = format!(r"C:\A\a.exe (process 12); System (process 4){}", etw::PROBABLY);
        assert_eq!(etw::programs(&line).collect::<Vec<_>>(), vec![(r"C:\A\a.exe", Some(12)), ("System", Some(4))]);
        assert_eq!(etw::programs("smss.exe").collect::<Vec<_>>(), vec![("smss.exe", None)]);
    }

    #[test]
    fn names_with_or_without_extension() {
        assert!(keeps("svchost", SVCHOST));
        assert!(keeps("SVCHOST.EXE", SVCHOST));
        // A name is a whole name, not part of one
        assert!(!keeps("host", SVCHOST));
        assert!(!keeps("svchost.ex", SVCHOST));
        assert!(keeps("firefox setup 120.0", SETUP));
        assert!(keeps("Firefox Setup 120.0.exe", SETUP));
    }

    #[test]
    fn wildcards() {
        assert!(keeps("*setup*", SETUP));
        assert!(keeps("firefox*", SETUP));
        assert!(keeps("svc?ost", SVCHOST));
        assert!(keeps("*.exe", SVCHOST));
        assert!(!keeps("*setup*", SVCHOST));
        assert!(!keeps("svc?", SVCHOST));
        assert!(wildcard(&['a', '*', 'b', '*'], "axxbyyb"));
        assert!(!wildcard(&['a', '*', 'b'], "axxbyyc"));
        assert!(wildcard(&['*'], ""));
    }

    #[test]
    fn folders_and_paths() {
        assert!(keeps(r"C:\Windows", SVCHOST));
        assert!(keeps(r"c:/windows/system32/", SVCHOST));
        assert!(keeps(r"C:\Windows\System32\svchost.exe", SVCHOST));
        // A folder is a whole folder
        assert!(!keeps(r"C:\Win", SVCHOST));
        assert!(keeps(r"C:\Users\*\Downloads", SETUP));
        assert!(!keeps(r"C:\Users\*\Desktop", SETUP));
        assert!(!keeps(r"C:\Users", SVCHOST));
    }

    #[test]
    fn process_numbers() {
        assert!(keeps("1200", SVCHOST));
        assert!(!keeps("120", SVCHOST));
        assert!(!keeps("1200", "smss.exe"));
    }

    #[test]
    fn show_and_hide() {
        assert!(!keeps("-svchost.exe", SVCHOST));
        assert!(keeps("-svchost.exe", SETUP));
        // Unknown program: kept when only hiding, left out when showing chosen programs
        assert!(keeps("-svchost.exe", ""));
        assert!(!keeps("setup", ""));
        // Several programs made the change: hidden only when all of them are hidden...
        let both = format!("{}; {}", SVCHOST, SETUP);
        assert!(keeps("-svchost", &both));
        assert!(!keeps("-svchost, !firefox*", &both));
        // ...and shown when one of them is shown and not hidden
        assert!(keeps("*setup*, svchost, -svchost", &both));
        assert!(!keeps("svchost, -svchost", &both));
    }

    #[test]
    fn probably_and_monitor_messages() {
        let probably = format!("{}{}", SVCHOST, etw::PROBABLY);
        assert!(keeps("1200", &probably));
        assert!(keeps("svchost.exe", &probably));
        // The live monitor's own messages are not changes
        let msg = Change::new(MONITOR_MESSAGES, ChangeKind::Modified, "Registry");
        assert!(ProgramFilter::parse("setup.exe").matches(&msg));
    }

    #[test]
    fn lists_and_text() {
        let f = ProgramFilter::parse(" setup.exe ;; -svchost.exe, ! MsMpEng , \"Firefox Setup 120.0.exe\" ,");
        assert_eq!(f.text(), "setup.exe, -svchost.exe, -MsMpEng, Firefox Setup 120.0.exe");
        assert_eq!((f.show.len(), f.hide.len()), (2, 2));
        assert!(ProgramFilter::parse(r" , ; - \ ").is_empty());
        let cli = ProgramFilter::from_lists(&["setup.exe, msiexec".into()], &["svchost.exe".into(), "-MsMpEng".into()]);
        assert_eq!(cli.text(), "setup.exe, msiexec, -svchost.exe, -MsMpEng");
        assert_eq!((cli.show.len(), cli.hide.len()), (2, 2));
        assert!(ProgramFilter::default().matches(&by("")));
    }
}
