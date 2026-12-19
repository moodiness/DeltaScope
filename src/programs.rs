//! The programs that the system items of a snapshot start or load (services, drivers, programs
//! started with Windows, scheduled tasks, running programs and their DLLs), recorded with what is
//! needed to check them from the snapshot alone, on any PC: their digital signature as the PC
//! judged it when the snapshot was taken, their SHA-256 and Authenticode hashes (to compare with
//! the list of vulnerable drivers), their version and where they were downloaded from.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};

use rayon::prelude::*;

use crate::compare::{item_program, sys_change};
use crate::loldrivers::{self, FileHashes};
use crate::model::{ChangeKind, ProgramFacts, ScanProgress, SysItem};
use crate::signature::{self, SigInfo};

/// At most this many programs are recorded: a PC has a few thousand.
const MAX_PROGRAMS: usize = 20_000;

pub const NOT_FOUND: &str = "File not found";
pub const ORIGIN: &str = "Downloaded from";
pub const SHA256: &str = "SHA-256";

/// The programs of the items, each once (case ignored), in the order of the items.
pub fn programs_of(items: &[SysItem]) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .iter()
        .filter_map(|it| item_program(&sys_change(it, ChangeKind::Added)))
        .filter(|f| seen.insert(f.to_lowercase()))
        .take(MAX_PROGRAMS)
        .collect()
}

/// Threads that record programs while a snapshot reads files and the registry: enough to be done
/// before them, few enough not to slow them down.
const SNAPSHOT_THREADS: usize = 4;

/// `record` alongside the rest of a snapshot: on a few threads of low priority.
pub fn record_in_background(items: &[SysItem], p: &ScanProgress) -> Vec<ProgramFacts> {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(SNAPSHOT_THREADS)
        .thread_name(|i| format!("programs-{}", i))
        .start_handler(|_| unsafe {
            use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL};
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
        })
        .build();
    match pool {
        Ok(pool) => pool.install(|| record(items, p)),
        Err(_) => record(items, p),
    }
}

/// Reads the signature, hashes, version and download origin of the programs of the items, in
/// parallel. Counts them in `p.signatures`.
pub fn record(items: &[SysItem], p: &ScanProgress) -> Vec<ProgramFacts> {
    let paths = programs_of(items);
    let done = AtomicU64::new(0);
    paths
        .par_iter()
        .filter_map(|f| {
            if p.cancelled() {
                return None;
            }
            let r = read(f);
            p.signatures.store(done.fetch_add(1, Ordering::Relaxed) + 1, Ordering::Relaxed);
            Some(r)
        })
        .collect()
}

/// What one program file tells, read now.
pub fn read(path: &str) -> ProgramFacts {
    let Some(meta) = std::fs::metadata(path).ok().filter(|m| m.is_file()) else {
        return ProgramFacts { path: path.into(), sig_text: NOT_FOUND.into(), ..Default::default() };
    };
    let sig = signature::check(path);
    let hashes = loldrivers::file_hashes(path);
    let mut info = signature::version_facts(path);
    if let Some(o) = signature::download_origin(path) {
        info.push((ORIGIN.into(), o));
    }
    ProgramFacts {
        path: path.into(),
        found: true,
        signed: sig.signed,
        valid: sig.valid,
        catalog: sig.catalog,
        untrusted: sig.untrusted,
        signer: sig.signer,
        sig_text: sig.text,
        size: meta.len(),
        sha256: hashes.map(|h| h.sha256),
        authentihash: hashes.and_then(|h| h.authentihash),
        info,
    }
}

pub fn hex(h: &[u8]) -> String {
    h.iter().map(|b| format!("{:02x}", b)).collect()
}

impl ProgramFacts {
    pub fn signature(&self) -> SigInfo {
        SigInfo {
            valid: self.valid,
            signed: self.signed,
            catalog: self.catalog,
            untrusted: self.untrusted,
            signer: self.signer.clone(),
            text: if self.found { self.sig_text.clone() } else { NOT_FOUND.into() },
        }
    }

    pub fn hashes(&self) -> Option<FileHashes> {
        self.sha256.map(|sha256| FileHashes { sha256, authentihash: self.authentihash })
    }

    /// Version, SHA-256 and download origin, in the order the details of a change show them.
    pub fn facts(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = self.info.iter().filter(|(k, _)| k != ORIGIN).cloned().collect();
        if let Some(h) = &self.sha256 {
            v.push((SHA256.into(), hex(h)));
        }
        v.extend(self.info.iter().filter(|(k, _)| k == ORIGIN).cloned());
        v
    }
}

/// The programs a snapshot recorded, by path (case ignored).
#[derive(Default)]
pub struct Recorded {
    by_path: HashMap<String, ProgramFacts>,
}

impl Recorded {
    pub fn new(list: Vec<ProgramFacts>) -> Recorded {
        Recorded { by_path: list.into_iter().map(|f| (f.path.to_lowercase(), f)).collect() }
    }

    pub fn get(&self, path: &str) -> Option<&ProgramFacts> {
        self.by_path.get(&path.to_lowercase())
    }

    pub fn is_empty(&self) -> bool {
        self.by_path.is_empty()
    }

    pub fn len(&self) -> usize {
        self.by_path.len()
    }
}

/// Where the signatures, hashes and details of programs come from: what a snapshot recorded when
/// it was taken, then, for the files of this PC, the files as they are now.
#[derive(Clone, Copy)]
pub struct Source<'a> {
    pub recorded: Option<&'a Recorded>,
    /// The files are on this PC: the programs not recorded are read now
    pub disk: bool,
}

impl Source<'static> {
    /// The files of this PC as they are now.
    pub const DISK: Source<'static> = Source { recorded: None, disk: true };
}

impl Source<'_> {
    fn recorded(&self, f: &str) -> Option<&ProgramFacts> {
        self.recorded.and_then(|r| r.get(f))
    }

    /// None when the program can be checked neither way.
    pub fn signature(&self, f: &str) -> Option<SigInfo> {
        match self.recorded(f) {
            Some(r) => Some(r.signature()),
            None => self.disk.then(|| signature::check(f)),
        }
    }

    pub fn hashes(&self, f: &str) -> Option<FileHashes> {
        match self.recorded(f) {
            Some(r) => r.hashes(),
            None if self.disk => loldrivers::file_hashes(f),
            None => None,
        }
    }

    /// Version, SHA-256 and download origin.
    pub fn facts(&self, f: &str) -> Vec<(String, String)> {
        match self.recorded(f) {
            Some(r) if r.found => r.facts(),
            Some(_) => Vec::new(),
            None if self.disk && std::path::Path::new(f).is_file() => crate::compare::file_facts(f),
            None => Vec::new(),
        }
    }

    /// Something can be checked.
    pub fn any(&self) -> bool {
        self.disk || self.recorded.is_some_and(|r| !r.is_empty())
    }

    /// Recorded facts are used: the programs are judged as they were when the snapshot was taken.
    pub fn uses_records(&self) -> bool {
        self.recorded.is_some_and(|r| !r.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_facts_come_first_and_stand_for_missing_files() {
        let f = ProgramFacts {
            path: r"C:\Users\Bob\AppData\Local\Upd\upd.exe".into(),
            found: true,
            signed: true,
            valid: false,
            signer: "Somebody".into(),
            sig_text: "INVALID signature: the file was modified after it was signed by Somebody".into(),
            sha256: Some([0xAB; 32]),
            info: vec![("Company".into(), "Upd Ltd".into()), (ORIGIN.into(), "https://example.com/upd.exe".into())],
            ..Default::default()
        };
        let rec = Recorded::new(vec![f, ProgramFacts { path: r"C:\Gone\x.exe".into(), sig_text: NOT_FOUND.into(), ..Default::default() }]);
        let src = Source { recorded: Some(&rec), disk: false };
        // case ignored
        let s = src.signature(r"c:\users\bob\appdata\local\upd\UPD.EXE").unwrap();
        assert!(s.signed && !s.valid && s.text.starts_with("INVALID"));
        assert_eq!(src.hashes(r"C:\Users\Bob\AppData\Local\Upd\upd.exe").unwrap().sha256, [0xAB; 32]);
        let facts = src.facts(r"C:\Users\Bob\AppData\Local\Upd\upd.exe");
        let keys: Vec<&str> = facts.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["Company", SHA256, ORIGIN]);
        assert_eq!(facts[1].1, "ab".repeat(32));
        assert_eq!(src.signature(r"C:\Gone\x.exe").unwrap().text, NOT_FOUND);
        assert!(src.facts(r"C:\Gone\x.exe").is_empty());
        // Not recorded, not on this PC: nothing to say
        assert!(src.signature(r"C:\Other\y.exe").is_none());
        assert!(src.hashes(r"C:\Other\y.exe").is_none());
        assert!(src.any() && src.uses_records());
        let none = Source { recorded: None, disk: false };
        assert!(!none.any());
    }

    #[test]
    fn programs_of_items_are_listed_once() {
        let mut a = SysItem::new("services", "A");
        a.set("Executable", r"C:\Windows\system32\svchost.exe -k netsvcs");
        let mut b = SysItem::new("services", "B");
        b.set("Executable", r"C:\WINDOWS\System32\svchost.exe -k LocalService");
        let mut d = SysItem::new("modules", r"C:\Program Files\App\x.dll");
        d.set("Path", r"C:\Program Files\App\x.dll");
        let v = programs_of(&[a, b, d]);
        assert_eq!(v.len(), 2, "{:?}", v);
        assert!(v[0].to_lowercase().ends_with(r"system32\svchost.exe"));
    }

    #[test]
    fn this_program_reads_as_found_with_hashes() {
        let exe = std::env::current_exe().unwrap().to_string_lossy().to_string();
        let f = read(&exe);
        assert!(f.found && f.size > 0 && f.sha256.is_some() && f.authentihash.is_some());
        let missing = read(r"C:\DeltaScope-test-missing\x.exe");
        assert!(!missing.found && missing.signature().text == NOT_FOUND);
    }
}
