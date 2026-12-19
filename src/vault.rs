//! Copies of files as they appear, kept for a while: when a program deletes a file it has just made
//! (a dropper cleaning up after itself, an installer's temporary files…), or changes one the user
//! listed, a copy stays. The live monitor offers every file it sees appear or change; the vault
//! keeps new files that are not noise, new executables and scripts anywhere, and every version of
//! the files that match the user's patterns.
//!
//! Copies wait until nothing has written to the file for a moment, so a file that lives less than
//! that is missed. They end in ".kept", so that Windows does not run them when they are opened,
//! and are deleted after some days, or when they take more space than allowed (oldest first).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossbeam_channel::{unbounded, Receiver, RecvTimeoutError, Sender};
use sha2::{Digest, Sha256};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

use crate::model::{fold_path, path_file_name, FileEntry};
use crate::rules::{self, PathRules};
use crate::win;

/// A file is copied once nothing has written to it for this long.
const QUIET: Duration = Duration::from_millis(400);
/// A file another program keeps open without sharing it is tried again this often…
const RETRY: Duration = Duration::from_secs(1);
/// …for this long.
const GIVE_UP: Duration = Duration::from_secs(60);
/// Offers waiting at most: during a flood of new files, the others are not kept.
const MAX_PENDING: usize = 20_000;
/// The kept copies are checked against the limits this often.
const PRUNE_EVERY: Duration = Duration::from_secs(600);
/// Suffix of the copies: Windows does not run them when they are opened.
pub const SUFFIX: &str = ".kept";
const INDEX: &str = "index.tsv";
const GENERIC_READ: u32 = 0x8000_0000;

/// Places whose files are never copied: secrets (registry hives, DPAPI keys, saved credentials),
/// what Windows keeps itself, and DeltaScope's own copies.
const NEVER: &[&str] = &[
    r"?:\Windows\System32\config",
    r"?:\Windows\System32\Microsoft\Protect",
    r"?:\Users\*\AppData\Roaming\Microsoft\Protect",
    r"?:\Users\*\AppData\Roaming\Microsoft\Credentials",
    r"?:\Users\*\AppData\Local\Microsoft\Credentials",
    r"?:\Users\*\AppData\Roaming\Microsoft\Vault",
    r"?:\Users\*\AppData\Local\Microsoft\Vault",
    r"?:\Users\*\NTUSER.DAT*",
    r"?:\Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat*",
    r"?:\pagefile.sys",
    r"?:\swapfile.sys",
    r"?:\hiberfil.sys",
    r"?:\$Recycle.Bin",
    r"?:\System Volume Information",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultOptions {
    /// Keep a copy of new files (not noise), and of new executables and scripts anywhere.
    pub added: bool,
    /// Patterns (as for noise rules) of files kept each time they appear or change.
    pub patterns: Vec<String>,
    /// Larger files are not kept.
    pub max_file: u64,
    /// Space the copies may take, at most.
    pub max_total: u64,
    pub keep_days: u64,
}

impl Default for VaultOptions {
    fn default() -> Self {
        VaultOptions { added: true, patterns: Vec::new(), max_file: 256 << 20, max_total: 2 << 30, keep_days: 7 }
    }
}

impl VaultOptions {
    pub fn is_on(&self) -> bool {
        self.added || self.patterns.iter().any(|p| !p.trim().is_empty() && !p.trim().starts_with('#'))
    }
}

/// One kept copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// FILETIME of the copy.
    pub time: u64,
    pub size: u64,
    /// FILETIME of the file's last write.
    pub mtime: u64,
    pub sha256: String,
    /// File name in the vault folder.
    pub stored: String,
    /// "new file" or "listed".
    pub why: String,
    pub path: String,
}

impl Kept {
    fn line(&self) -> String {
        format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\r\n", self.time, self.size, self.mtime, self.sha256, self.stored, self.why, self.path)
    }

    fn parse(line: &str) -> Option<Kept> {
        let mut f = line.trim_end_matches(['\r', '\n']).splitn(7, '\t');
        let k = Kept {
            time: f.next()?.parse().ok()?,
            size: f.next()?.parse().ok()?,
            mtime: f.next()?.parse().ok()?,
            sha256: f.next()?.to_string(),
            stored: f.next()?.to_string(),
            why: f.next()?.to_string(),
            path: f.next()?.to_string(),
        };
        (!k.stored.is_empty() && !k.stored.contains(['\\', '/']) && k.path.len() > 2).then_some(k)
    }

    /// Full path of the copy.
    pub fn copy_path(&self) -> String {
        dir().join(&self.stored).to_string_lossy().to_string()
    }
}

/// Where the copies are kept.
pub fn dir() -> PathBuf {
    crate::settings::data_dir().join("Kept files")
}

/// What the vault holds, oldest first.
pub fn kept() -> Vec<Kept> {
    read_index(&dir())
}

fn read_index(dir: &Path) -> Vec<Kept> {
    fs::read_to_string(dir.join(INDEX)).unwrap_or_default().lines().filter_map(Kept::parse).collect()
}

fn write_index(dir: &Path, list: &[Kept]) {
    let text: String = list.iter().map(Kept::line).collect();
    let tmp = dir.join(format!("{}.tmp", INDEX));
    if fs::write(&tmp, text).is_ok() {
        let _ = fs::rename(&tmp, dir.join(INDEX));
    }
}

/// The newest copy of a file, of the version with this size and last write time when given.
pub fn find_in(list: &[Kept], path: &str, version: Option<(u64, u64)>) -> Option<Kept> {
    let key = fold_path(path);
    list.iter()
        .rev()
        .filter(|k| version.is_none_or(|(size, mtime)| k.size == size && k.mtime == mtime))
        .find(|k| fold_path(&k.path) == key && dir().join(&k.stored).exists())
        .cloned()
}

/// The newest kept copy of a file that is another version than the one of this size and last
/// write time.
pub fn earlier_version(path: &str, current: (u64, u64)) -> Option<Kept> {
    let key = fold_path(path);
    kept().into_iter().rev().filter(|k| fold_path(&k.path) == key && (k.size, k.mtime) != current).find(|k| dir().join(&k.stored).exists())
}

/// Counters shown by the live monitor.
#[derive(Default)]
pub struct VaultStats {
    pub kept: AtomicU64,
    pub bytes: AtomicU64,
    /// Gone (or still written to, or locked) before a copy could be made.
    pub missed: AtomicU64,
    /// Larger than allowed.
    pub too_large: AtomicU64,
}

enum Msg {
    /// A file appeared (true) or was written to.
    Offer(String, bool),
    Stop,
}

/// The copier of the live monitor.
pub struct Vault {
    tx: Sender<Msg>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    pub stats: Arc<VaultStats>,
    list: Arc<Mutex<Vec<Kept>>>,
}

impl Vault {
    pub fn start(o: VaultOptions) -> Vault {
        let (tx, rx) = unbounded();
        let stats = Arc::new(VaultStats::default());
        let dir = dir();
        let _ = fs::create_dir_all(&dir);
        let list = Arc::new(Mutex::new(read_index(&dir)));
        let w = Worker::new(o, dir, stats.clone(), list.clone());
        let thread = std::thread::Builder::new().name("vault".into()).spawn(move || w.run(rx)).ok();
        Vault { tx, thread: Mutex::new(thread), stats, list }
    }

    /// A file appeared (`added`) or was written to.
    pub fn offer(&self, path: &str, added: bool) {
        let _ = self.tx.send(Msg::Offer(path.to_string(), added));
    }

    /// The newest copy of a file.
    pub fn find(&self, path: &str, version: Option<(u64, u64)>) -> Option<Kept> {
        let list = self.list.lock().ok()?;
        find_in(&list, path, version)
    }

    /// Ends the copier; files still settling are not copied.
    pub fn stop(&self) {
        let _ = self.tx.send(Msg::Stop);
        if let Some(t) = self.thread.lock().ok().and_then(|mut t| t.take()) {
            let _ = t.join();
        }
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Pending {
    path: String,
    added: bool,
    first: Instant,
    /// When to look at it again.
    next: Instant,
    /// Size and last write time last seen.
    seen: Option<(u64, u64)>,
}

struct Worker {
    o: VaultOptions,
    dir: PathBuf,
    never: PathRules,
    listed: PathRules,
    stats: Arc<VaultStats>,
    list: Arc<Mutex<Vec<Kept>>>,
    pending: HashMap<String, Pending>,
    seq: u64,
    /// Bytes stored since the limits were last checked.
    since_prune: u64,
}

impl Worker {
    fn new(o: VaultOptions, dir: PathBuf, stats: Arc<VaultStats>, list: Arc<Mutex<Vec<Kept>>>) -> Worker {
        let mut never: Vec<String> = NEVER.iter().map(|s| s.to_string()).collect();
        never.push(dir.to_string_lossy().to_string());
        never.push(crate::settings::snapshot_dir());
        let listed = PathRules::new(&o.patterns);
        Worker { o, dir, never: PathRules::new(&never), listed, stats, list, pending: HashMap::new(), seq: 0, since_prune: 0 }
    }

    fn run(mut self, rx: Receiver<Msg>) {
        self.prune();
        let mut pruned = Instant::now();
        loop {
            let wait = self.pending.values().map(|p| p.next).min().map_or(Duration::from_secs(1), |t| {
                t.saturating_duration_since(Instant::now()).clamp(Duration::from_millis(20), Duration::from_secs(1))
            });
            match rx.recv_timeout(wait) {
                Ok(Msg::Offer(path, added)) => self.take(path, added),
                Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {}
            }
            let mut stop = false;
            while let Ok(m) = rx.try_recv() {
                match m {
                    Msg::Offer(path, added) => self.take(path, added),
                    Msg::Stop => stop = true,
                }
            }
            if stop {
                break;
            }
            let now = Instant::now();
            let due: Vec<String> = self.pending.iter().filter(|(_, p)| p.next <= now).map(|(k, _)| k.clone()).collect();
            for k in due {
                if let Some(p) = self.pending.remove(&k) {
                    if let Some(p) = self.look(p) {
                        self.pending.insert(k, p);
                    }
                }
            }
            if pruned.elapsed() >= PRUNE_EVERY {
                self.prune();
                pruned = Instant::now();
            }
        }
    }

    /// Whether a file is worth a copy.
    fn wanted(&self, path: &str, added: bool) -> Option<bool> {
        if self.never.is_match(path) {
            return None;
        }
        if self.listed.is_match(path) {
            return Some(added);
        }
        if added && self.o.added && (!rules::is_file_noise(path) || rules::is_executable(path)) {
            return Some(true);
        }
        None
    }

    fn take(&mut self, path: String, added: bool) {
        let Some(added) = self.wanted(&path, added) else { return };
        let now = Instant::now();
        let key = fold_path(&path);
        if let Some(p) = self.pending.get_mut(&key) {
            // Still being written: wait for it to settle
            p.next = now + QUIET;
            p.added |= added;
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            self.stats.missed.fetch_add(1, Relaxed);
            return;
        }
        self.pending.insert(key, Pending { path, added, first: now, next: now + QUIET, seen: None });
    }

    /// Copies the file once it has settled. Returns it when it must be looked at again.
    fn look(&mut self, mut p: Pending) -> Option<Pending> {
        let now = Instant::now();
        let Some(f) = crate::monitor::files::file_info(&p.path) else {
            self.stats.missed.fetch_add(1, Relaxed);
            return None;
        };
        if f.attr & 0x10 != 0 {
            return None;
        }
        if f.size > self.o.max_file {
            self.stats.too_large.fetch_add(1, Relaxed);
            return None;
        }
        let version = (f.size, f.mtime);
        if p.seen != Some(version) {
            p.seen = Some(version);
            p.next = now + QUIET;
            return Some(p);
        }
        if self.list.lock().is_ok_and(|l| l.iter().any(|k| k.size == f.size && k.mtime == f.mtime && fold_path(&k.path) == fold_path(&p.path))) {
            return None;
        }
        match self.copy(&p, &f) {
            Ok(true) => None,
            // Written to again meanwhile
            Ok(false) => {
                p.seen = None;
                p.next = now + QUIET;
                Some(p)
            }
            Err(_) if now.duration_since(p.first) < GIVE_UP => {
                p.next = now + RETRY;
                Some(p)
            }
            Err(_) => {
                self.stats.missed.fetch_add(1, Relaxed);
                None
            }
        }
    }

    /// Ok(false) when the file changed while it was copied.
    fn copy(&mut self, p: &Pending, f: &FileEntry) -> std::io::Result<bool> {
        let mut src = open_shared(&p.path)?;
        self.seq += 1;
        let incoming = self.dir.join(format!(".incoming-{}-{}", std::process::id(), self.seq));
        let mut out = fs::File::create(&incoming)?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut total = 0u64;
        let r = (|| -> std::io::Result<()> {
            loop {
                let n = src.read(&mut buf)?;
                if n == 0 {
                    return Ok(());
                }
                h.update(&buf[..n]);
                out.write_all(&buf[..n])?;
                total += n as u64;
            }
        })();
        drop(out);
        drop(src);
        let after = crate::monitor::files::file_info(&p.path);
        if let Err(e) = r {
            let _ = fs::remove_file(&incoming);
            return Err(e);
        }
        // Written to meanwhile (a file deleted right after it was read is kept)
        if total != f.size || after.as_ref().is_some_and(|a| (a.size, a.mtime) != (f.size, f.mtime)) {
            let _ = fs::remove_file(&incoming);
            return Ok(false);
        }
        let sha256: String = h.finalize().iter().map(|b| format!("{:02x}", b)).collect();
        // The same contents are kept once
        let same = self.list.lock().ok().and_then(|l| {
            l.iter().find(|k| k.sha256 == sha256 && k.size == total && self.dir.join(&k.stored).exists()).map(|k| k.stored.clone())
        });
        let stored = match same {
            Some(s) => {
                let _ = fs::remove_file(&incoming);
                s
            }
            None => {
                let name: String = path_file_name(&p.path).chars().take(120).collect();
                let stamp = win::format_filetime_compact(win::filetime_now());
                let stored = format!("{}-{:04} {}{}", stamp, self.seq % 10_000, name, SUFFIX);
                fs::rename(&incoming, self.dir.join(&stored)).inspect_err(|_| {
                    let _ = fs::remove_file(&incoming);
                })?;
                self.stats.bytes.fetch_add(total, Relaxed);
                self.since_prune += total;
                stored
            }
        };
        let k = Kept {
            time: win::filetime_now(),
            size: total,
            mtime: f.mtime,
            sha256,
            stored,
            why: if self.listed.is_match(&p.path) { "listed" } else { "new file" }.into(),
            path: p.path.clone(),
        };
        if let Ok(mut idx) = fs::OpenOptions::new().create(true).append(true).open(self.dir.join(INDEX)) {
            let _ = idx.write_all(k.line().as_bytes());
        }
        if let Ok(mut l) = self.list.lock() {
            l.push(k);
        }
        self.stats.kept.fetch_add(1, Relaxed);
        if self.since_prune > self.o.max_total / 8 {
            self.since_prune = 0;
            self.prune();
        }
        Ok(true)
    }

    /// Deletes the copies older than allowed, then the oldest ones while they take too much space,
    /// and files the index no longer lists.
    fn prune(&mut self) {
        let Ok(mut list) = self.list.lock() else { return };
        // The window and the background watch may both keep copies here: what the other one
        // listed meanwhile is kept too
        let id = |k: &Kept| (k.time, k.stored.clone(), k.path.clone());
        let mut seen: HashSet<(u64, String, String)> = list.iter().map(id).collect();
        let theirs: Vec<Kept> = read_index(&self.dir).into_iter().filter(|k| seen.insert(id(k))).collect();
        if !theirs.is_empty() {
            list.extend(theirs);
            list.sort_by_key(|k| k.time);
        }
        let before = list.len();
        let oldest = win::filetime_now().saturating_sub(self.o.keep_days.saturating_mul(24 * 3600 * 10_000_000));
        list.retain(|k| k.time >= oldest);
        // Sizes on disk: one file per contents
        let mut sizes: HashMap<&str, u64> = HashMap::new();
        for k in list.iter() {
            sizes.insert(k.stored.as_str(), k.size);
        }
        let mut total: u64 = sizes.values().sum();
        let mut drop_n = 0;
        while total > self.o.max_total && drop_n < list.len() {
            let gone = &list[drop_n].stored;
            if !list[drop_n + 1..].iter().any(|k| &k.stored == gone) {
                total = total.saturating_sub(list[drop_n].size);
            }
            drop_n += 1;
        }
        list.drain(..drop_n);
        let keep: HashSet<String> = list.iter().map(|k| k.stored.to_lowercase()).collect();
        if let Ok(rd) = fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                let ours = name.ends_with(SUFFIX) || name.starts_with(".incoming-");
                if ours && !keep.contains(&name.to_lowercase()) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
        if list.len() != before {
            write_index(&self.dir, &list);
        }
    }
}

/// Opens a file for reading while other programs keep it open for writing or deleting.
fn open_shared(path: &str) -> std::io::Result<fs::File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    let w = win::long_path(path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { fs::File::from_raw_handle(h as _) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_lines() {
        let k = Kept {
            time: 134_000_000_000_000_000,
            size: 12,
            mtime: 133_999_999_999_000_000,
            sha256: "ab".repeat(32),
            stored: "20261217-204500-0001 setup.exe.kept".into(),
            why: "new file".into(),
            path: r"C:\Users\Test\AppData\Local\Temp\setup.exe".into(),
        };
        assert_eq!(Kept::parse(&k.line()), Some(k.clone()));
        assert_eq!(Kept::parse("1\t2\t3\tx\t..\\evil\tnew file\tC:\\a"), None);
        assert_eq!(Kept::parse("garbage"), None);
    }

    #[test]
    fn what_is_kept() {
        let dir = std::env::temp_dir().join(format!("deltascope-vault-rules-{}", std::process::id()));
        let o = VaultOptions { patterns: vec![r"C:\Users\*\Documents\*.docx".into()], ..Default::default() };
        let w = Worker::new(o, dir, Arc::default(), Arc::default());
        assert_eq!(w.wanted(r"C:\Users\Test\Documents\Report.docx", false), Some(false));
        assert_eq!(w.wanted(r"C:\Users\Test\Documents\Report.docx", true), Some(true));
        assert_eq!(w.wanted(r"C:\Users\Test\Documents\notes.txt", true), Some(true));
        assert_eq!(w.wanted(r"C:\Users\Test\Documents\notes.txt", false), None);
        // Executables in noisy places too, but never secrets
        assert_eq!(w.wanted(r"C:\Users\Test\AppData\Local\Temp\x\payload.exe", true), Some(true));
        assert_eq!(w.wanted(r"C:\Windows\System32\config\SAM", true), None);
        assert_eq!(w.wanted(r"C:\Users\Test\AppData\Roaming\Microsoft\Protect\S-1-5-21-1\key", true), None);
    }

    /// A new file is copied once it settles, an identical one is stored once, a deleted one is
    /// still there.
    #[test]
    fn keeps_new_files() {
        let root = std::env::temp_dir().join(format!("deltascope-vault-{}", std::process::id()));
        let vault_dir = root.join("vault");
        let watched = root.join("Documents");
        fs::create_dir_all(&vault_dir).unwrap();
        fs::create_dir_all(&watched).unwrap();
        let stats = Arc::new(VaultStats::default());
        let list = Arc::new(Mutex::new(Vec::new()));
        let pattern = format!("{}\\*.txt", watched.to_string_lossy());
        let o = VaultOptions { added: false, patterns: vec![pattern], ..Default::default() };
        let w = Worker::new(o, vault_dir.clone(), stats.clone(), list.clone());
        let (tx, rx) = unbounded();
        let t = std::thread::spawn(move || w.run(rx));
        let a = watched.join("a.txt");
        let b = watched.join("b.txt");
        fs::write(&a, b"same contents").unwrap();
        fs::write(&b, b"same contents").unwrap();
        let offer = |p: &Path| tx.send(Msg::Offer(p.to_string_lossy().to_string(), true)).unwrap();
        offer(&a);
        offer(&b);
        offer(&watched.join("other.bin"));
        let t0 = Instant::now();
        while stats.kept.load(Relaxed) < 2 && t0.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(50));
        }
        fs::remove_file(&a).unwrap();
        drop(tx);
        t.join().unwrap();
        let kept = read_index(&vault_dir);
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].stored, kept[1].stored, "identical contents are stored once");
        let copy = vault_dir.join(&kept[0].stored);
        assert_eq!(fs::read(&copy).unwrap(), b"same contents");
        assert!(kept[0].stored.ends_with(SUFFIX));
        assert_eq!(kept[0].why, "listed");
        let _ = fs::remove_dir_all(&root);
    }
}
