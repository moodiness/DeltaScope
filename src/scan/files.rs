//! File scan: a parallel directory walk, or the NTFS master file table (see `mft`) when the caller
//! prefers it and the process runs as administrator.
//!
//! Folders reach the sink in depth-first order with children sorted by `path_cmp` on their names,
//! which is the order of sorting all the folder paths with `path_cmp`. Names that only differ by
//! case (case-sensitive folders) are ordered by their UTF-8 bytes, so the output is deterministic.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};

use rayon::{Scope, ThreadPool, ThreadPoolBuilder};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, ERROR_PATH_NOT_FOUND,
    HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
    GetVolumeInformationByHandleW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FIND_FIRST_EX_LARGE_FETCH, FIND_FIRST_EX_ON_DISK_ENTRIES_ONLY, OPEN_EXISTING,
    WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::mft;
use crate::model::{
    is_under, name_eq, path_cmp, path_combine, volume_root_len, DirRecord, FileEntry, JournalWrites, ScanProgress, SecurityTable,
    VolumeJournal, EFI_LABEL,
};
use crate::win;

/// Value of `FileScanOutput::method` when the master file table was read.
pub const METHOD_MFT: &str = "NTFS master file table";
/// Value of `FileScanOutput::method` when folders were listed one by one.
pub const METHOD_WALK: &str = "directory walk";

/// What the file scan did, besides the records it produced.
#[derive(Clone, Debug, Default)]
pub struct FileScanOutput {
    /// "NTFS master file table", "directory walk", or both with the volumes they applied to.
    pub method: String,
    /// Human-readable sentences (for example why the master file table could not be used).
    pub warnings: Vec<String>,
    /// Change journal position of every local NTFS volume scanned, before and after reading it.
    pub journals: Vec<VolumeJournal>,
    /// The files those journals knew to be written before the scan started.
    pub journal_writes: Vec<JournalWrites>,
    /// The owners and access lists of the security IDs of the files read through the master file
    /// table, per volume.
    pub security: Vec<SecurityTable>,
}

/// Scans the folders below `roots` (absolute, normalized, sorted with `path_cmp`, not nested),
/// skipping the `exclude` folders and everything below them. `sink` receives every folder once,
/// in depth-first order, starting with each root. When `prefer_mft` is set and the process is
/// elevated, local NTFS volumes are read through their master file table (much faster).
pub fn scan_files(
    roots: &[String],
    exclude: &[String],
    prefer_mft: bool,
    progress: &ScanProgress,
    sink: &mut dyn FnMut(DirRecord),
) -> FileScanOutput {
    scan_files_with(roots, exclude, prefer_mft && win::is_admin(), default_threads(), progress, sink)
}

/// Threads used by the directory walk. With the file system metadata in memory, 8 to 12 threads
/// are fastest (more of them mostly wait on each other in the kernel, about 10% slower at 32); when
/// it has to come from the disk, more requests in flight pay off much more, hence up to 32.
pub(crate) fn default_threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(4, 32)
}

/// `scan_files` with an explicit choice of method and thread count.
pub(crate) fn scan_files_with(
    roots: &[String],
    exclude: &[String],
    use_mft: bool,
    threads: usize,
    progress: &ScanProgress,
    sink: &mut dyn FnMut(DirRecord),
) -> FileScanOutput {
    let mut out = FileScanOutput::default();
    let exclude: Vec<String> = exclude.iter().map(|e| normalize_dir(e)).filter(|e| !e.is_empty()).collect();
    let roots: Vec<&String> = roots.iter().filter(|r| !exclude.iter().any(|e| is_under(r, e))).collect();

    // Volumes read through their master file table, in order of first use
    let mut volumes: Vec<char> = Vec::new();
    let plans: Vec<Option<usize>> = roots
        .iter()
        .map(|r| {
            let letter = mft::drive_letter(r)?;
            if !use_mft {
                return None;
            }
            if let Some(i) = volumes.iter().position(|&v| v == letter) {
                return Some(i);
            }
            if !mft::is_local_ntfs(letter) {
                return None;
            }
            volumes.push(letter);
            Some(volumes.len() - 1)
        })
        .collect();
    let last_use: Vec<usize> =
        (0..volumes.len()).map(|v| plans.iter().rposition(|p| *p == Some(v)).unwrap_or(0)).collect();

    let ctx = WalkCtx {
        progress,
        exclude: &exclude,
        stop: AtomicBool::new(false),
        on_disk_only: AtomicBool::new(true),
    };
    let pool = ThreadPoolBuilder::new()
        .num_threads(threads.max(1))
        .thread_name(|i| format!("file-walk-{}", i))
        .build()
        .ok();
    let mut used: Vec<(String, &'static str)> = Vec::new();

    // Each NTFS volume's change journal: where it stands before the files are read, and the files
    // it knows were written until then (read while the files are)
    let mut letters: Vec<char> = roots.iter().filter_map(|r| mft::drive_letter(r)).collect();
    letters.sort_unstable();
    letters.dedup();
    let journals: Vec<(char, VolumeJournal)> = letters
        .into_iter()
        .filter(|&l| mft::is_local_ntfs(l))
        .filter_map(|l| crate::usn::position(l).map(|j| (l, j)))
        .collect();
    let reads: Vec<Result<crate::usn::JournalRead, String>> = std::thread::scope(|s| {
        let readers: Vec<_> = journals.iter().map(|(l, j)| s.spawn(move || crate::usn::read_writes(*l, j))).collect();
        readers.into_iter().map(|h| h.join().unwrap_or_else(|_| Err("internal error".into()))).collect()
    });
    // Files written lately are read one by one: while a program keeps a file open, its folder's
    // listing (and its master file table record) can still show its old size and date
    let written: Vec<(String, HashSet<u64>)> = journals
        .iter()
        .zip(&reads)
        .filter_map(|((_, j), r)| r.as_ref().ok().map(|r| (j.volume.clone(), r.written())))
        .collect();
    for ((_, j), r) in journals.iter().zip(reads) {
        match r {
            Ok(r) => out.journal_writes.push(r.writes),
            Err(e) => out.warnings.push(format!(
                "The NTFS change journal of {} could not be read ({}): files whose contents changed while their size and date stayed the same cannot be found there.",
                j.volume,
                e.trim_end_matches('.')
            )),
        }
    }
    // The security IDs of each volume read through its master file table, with a few files that
    // have each, to read its descriptor from once the files are read
    let mut secs: HashMap<String, HashMap<u32, Vec<String>>> = HashMap::new();
    let outer_sink = sink;
    let sink = &mut |mut d: DirRecord| {
        let ids = d.path.get(..2).and_then(|v| written.iter().find(|(vol, _)| vol.eq_ignore_ascii_case(v)));
        if let Some((_, ids)) = ids {
            for f in d.files.iter_mut().filter(|f| f.id != 0 && ids.contains(&f.id)) {
                crate::usn::refresh(&path_combine(&d.path, &f.name), f);
            }
        }
        if let Some(vol) = d.path.get(..2).filter(|_| d.sec != 0 || d.files.iter().any(|f| f.sec != 0)) {
            let ids = secs.entry(vol.to_ascii_uppercase()).or_default();
            if d.sec != 0 {
                let paths = ids.entry(d.sec).or_default();
                if paths.len() < crate::perms::MAX_TRIES {
                    paths.push(d.path.clone());
                }
            }
            for f in d.files.iter().filter(|f| f.sec != 0) {
                let paths = ids.entry(f.sec).or_default();
                if paths.len() < crate::perms::MAX_TRIES {
                    paths.push(path_combine(&d.path, &f.name));
                }
            }
        }
        outer_sink(d)
    };

    std::thread::scope(|ts| {
        // Whatever happens below (end, cancellation, a panicking sink), stop the helper threads
        let _stop = StopOnDrop(&ctx.stop);
        let ctx = &ctx;
        let pool = &pool;

        let mut loaders: Vec<_> = volumes
            .iter()
            .map(|&letter| Some(ts.spawn(move || mft::read_volume(letter, progress, &|| ctx.stopped()))))
            .collect();
        let mut loaded: Vec<Option<Result<mft::MftVolume, String>>> = volumes.iter().map(|_| None).collect();

        let walk_roots: Vec<String> =
            roots.iter().zip(&plans).filter(|(_, p)| p.is_none()).map(|(r, _)| (*r).clone()).collect();
        let mut walked = start_walk(ts, pool, ctx, walk_roots).into_iter();

        for (i, (&root, plan)) in roots.iter().zip(&plans).enumerate() {
            if ctx.stopped() {
                break;
            }
            let Some(v) = *plan else {
                if let Some(node) = walked.next() {
                    emit_walk(node, ctx, stable_ids(root), sink);
                }
                used.push((volume_label(root), METHOD_WALK));
                continue;
            };
            if loaded[v].is_none() {
                let res = match loaders[v].take().map(|h| h.join()) {
                    Some(Ok(r)) => r,
                    _ => Err("internal error while reading it".to_string()),
                };
                match &res {
                    Ok(vol) => {
                        if vol.torn > 0 {
                            out.warnings.push(format!(
                                "{} damaged file records in the NTFS master file table of {} were skipped.",
                                vol.torn, vol.volume
                            ));
                        }
                    }
                    Err(e) if !ctx.stopped() => out.warnings.push(format!(
                        "The NTFS master file table of {}: could not be read ({}). Its folders were listed one by one instead.",
                        volumes[v],
                        e.trim_end_matches('.')
                    )),
                    Err(_) => {}
                }
                loaded[v] = Some(res);
            }
            let walk_it = match &loaded[v] {
                Some(Ok(vol)) => match vol.emit_root(root, &exclude, progress, &|| ctx.stopped(), sink) {
                    mft::RootOutcome::Emitted => {
                        used.push((volume_label(root), METHOD_MFT));
                        false
                    }
                    // Junction, symbolic link or other reparse point on the way: the walk follows it
                    mft::RootOutcome::NeedsWalk => true,
                },
                _ => true,
            };
            if walk_it && !ctx.stopped() {
                for node in start_walk(ts, pool, ctx, vec![root.clone()]) {
                    emit_walk(node, ctx, stable_ids(root), sink);
                }
                let label = if matches!(loaded[v], Some(Ok(_))) { root.clone() } else { volume_label(root) };
                used.push((label, METHOD_WALK));
            }
            if last_use[v] == i {
                loaded[v] = None; // frees the volume's index
            }
        }
    });
    out.journals = journals
        .into_iter()
        .map(|(l, mut j)| {
            if let Some(now) = crate::usn::position(l).filter(|now| now.journal_id == j.journal_id) {
                j.end_usn = now.next_usn;
            }
            j
        })
        .collect();

    out.method = describe_methods(&used, if use_mft { METHOD_MFT } else { METHOD_WALK });
    // Not `ctx.stopped()`: the helper threads are told to stop whenever the scope ends
    if !progress.cancelled() {
        let mut vols: Vec<(String, HashMap<u32, Vec<String>>)> = secs.into_iter().collect();
        vols.sort_by(|a, b| a.0.cmp(&b.0));
        out.security = vols.into_iter().map(|(vol, ids)| crate::perms::file_table(&vol, ids)).collect();
    }
    out
}

/// "C:\Windows\" -> "C:\Windows", "c:" -> "c:\", "\\?\Volume{…}" -> "\\?\Volume{…}\".
fn normalize_dir(p: &str) -> String {
    let t = p.trim();
    let t = t.trim_end_matches('\\');
    if t.len() == 2 && t.as_bytes()[1] == b':' {
        return format!("{}\\", t);
    }
    if volume_root_len(t).is_some_and(|n| t.len() < n) {
        return format!("{}\\", t);
    }
    t.to_string()
}

/// "C:" for drive paths, "\\server\share" for UNC paths, "EFI system partition" or the volume
/// root ("\\?\Volume{…}\") for volumes without a drive letter.
fn volume_label(root: &str) -> String {
    if let Some(l) = mft::drive_letter(root) {
        return format!("{}:", l.to_ascii_uppercase());
    }
    if let Some(n) = volume_root_len(root) {
        let volume = root.get(..n).unwrap_or(root);
        if win::efi_partition().is_some_and(|e| name_eq(&e, volume)) {
            return EFI_LABEL.to_string();
        }
        return volume.to_string();
    }
    if let Some(rest) = root.strip_prefix(r"\\") {
        let mut parts = rest.splitn(3, '\\');
        if let (Some(server), Some(share)) = (parts.next(), parts.next()) {
            return format!(r"\\{}\{}", server, share);
        }
    }
    root.to_string()
}

/// One method name, or "NTFS master file table (C:), directory walk (D:)" when they differ.
fn describe_methods(used: &[(String, &'static str)], default: &'static str) -> String {
    let mut groups: Vec<(&'static str, Vec<&str>)> = Vec::new();
    for (label, method) in used {
        let g = match groups.iter().position(|g| g.0 == *method) {
            Some(i) => &mut groups[i],
            None => {
                groups.push((method, Vec::new()));
                groups.last_mut().unwrap()
            }
        };
        if !g.1.iter().any(|l| name_eq(l, label)) {
            g.1.push(label);
        }
    }
    match groups.len() {
        0 => default.to_string(),
        1 => groups[0].0.to_string(),
        _ => groups.iter().map(|(m, labels)| format!("{} ({})", m, labels.join(", "))).collect::<Vec<_>>().join(", "),
    }
}

/// Order of names inside a folder: `path_cmp`, then the bytes, so that names differing only by case
/// (possible in case-sensitive folders) still come out in a stable order.
#[inline]
pub(crate) fn name_order(a: &str, b: &str) -> Ordering {
    path_cmp(a, b).then_with(|| a.cmp(b))
}

/// True when `path` is one of the excluded folders (already normalized).
#[inline]
pub(crate) fn is_excluded(path: &str, exclude: &[String]) -> bool {
    exclude.iter().any(|e| name_eq(path, e))
}

struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, AtomicOrdering::Relaxed);
    }
}

// ---------------------------------------------------------------------------------------------
// Parallel directory walk
// ---------------------------------------------------------------------------------------------
//
// Every folder is a `Node`, listed by a rayon task that creates the nodes of its subfolders and
// spawns their tasks (newest first: each thread goes depth-first in the output order, idle threads
// steal the oldest, biggest pending subtrees). The calling thread consumes the nodes in output
// order as soon as they are listed, so the sink works while the walk is still running.

struct WalkCtx<'a> {
    progress: &'a ScanProgress,
    exclude: &'a [String],
    /// Set when the caller stops consuming: the remaining folders are skipped.
    stop: AtomicBool,
    /// FIND_FIRST_EX_ON_DISK_ENTRIES_ONLY is accepted (it is unknown before Windows 8).
    on_disk_only: AtomicBool,
}

impl WalkCtx<'_> {
    #[inline]
    fn stopped(&self) -> bool {
        self.stop.load(AtomicOrdering::Relaxed) || self.progress.cancelled()
    }
}

/// A file inside a listed folder. The name is in the folder's `names` buffer.
#[derive(Clone, Copy)]
struct CFile {
    size: u64,
    mtime: u64,
    ctime: u64,
    id: u64,
    name_off: u32,
    name_len: u32,
    attr: u32,
}

/// A folder's own attributes, times and file ID, as its parent's listing shows them (unknown for
/// the folders the walk starts from).
#[derive(Clone, Copy, Default)]
struct DirMeta {
    attr: u32,
    ctime: u64,
    mtime: u64,
    id: u64,
}

/// A subfolder found while listing: name range in the UTF-8 and UTF-16 name buffers.
#[derive(Clone, Copy)]
struct SubDir {
    off: u32,
    len: u32,
    off16: u32,
    len16: u32,
    reparse: bool,
    meta: DirMeta,
}

/// Contents of a listed folder.
#[derive(Default)]
struct Listing {
    path: String,
    denied: bool,
    reparse: bool,
    meta: DirMeta,
    /// Names of the files, one after another.
    names: String,
    /// Sorted by name.
    files: Vec<CFile>,
    /// Subfolders (reparse points included, excluded folders left out), sorted by name.
    children: Vec<Arc<Node>>,
}

/// A folder whose listing is produced by one task and consumed once by the emitting thread.
#[derive(Default)]
struct Node {
    slot: Mutex<Option<Listing>>,
    ready: Condvar,
}

impl Node {
    fn lock(&self) -> MutexGuard<'_, Option<Listing>> {
        self.slot.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn fill(&self, listing: Listing) {
        *self.lock() = Some(listing);
        self.ready.notify_one();
    }

    /// Waits until the folder is listed and takes its listing.
    fn take(&self) -> Listing {
        let mut g = self.lock();
        loop {
            if let Some(l) = g.take() {
                return l;
            }
            g = self.ready.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// A folder being listed. If the task unwinds before finishing, the folder is reported as denied
/// so that the emitting thread never waits forever.
struct Job {
    node: Arc<Node>,
    path: String,
    meta: DirMeta,
    done: bool,
}

impl Job {
    fn finish(mut self, mut listing: Listing) {
        listing.path = std::mem::take(&mut self.path);
        listing.meta = self.meta;
        self.node.fill(listing);
        self.done = true;
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if !self.done {
            self.node.fill(Listing {
                path: std::mem::take(&mut self.path),
                denied: true,
                meta: self.meta,
                ..Default::default()
            });
        }
    }
}

/// Starts listing `roots` in the background. Returns their nodes, in the same order.
fn start_walk<'scope, 'env>(
    ts: &'scope std::thread::Scope<'scope, 'env>,
    pool: &'env Option<ThreadPool>,
    ctx: &'env WalkCtx<'env>,
    roots: Vec<String>,
) -> Vec<Arc<Node>> {
    let nodes: Vec<Arc<Node>> = roots.iter().map(|_| Arc::new(Node::default())).collect();
    if roots.is_empty() {
        return nodes;
    }
    let jobs: Vec<(Arc<Node>, String)> = nodes.iter().cloned().zip(roots).collect();
    ts.spawn(move || {
        let run = |s: &Scope<'env>| {
            // Newest first: the first root is listed first
            for (node, path) in jobs.into_iter().rev() {
                s.spawn(move |s| walk_dir(s, ctx, node, path, None, DirMeta::default()));
            }
        };
        match pool {
            Some(p) => p.scope(run),
            None => rayon::scope(run),
        }
    });
    nodes
}

/// Lists one folder, creates its subfolder nodes and spawns their tasks.
fn walk_dir<'s>(
    s: &Scope<'s>,
    ctx: &'s WalkCtx<'s>,
    node: Arc<Node>,
    path: String,
    rel: Option<RelName>,
    meta: DirMeta,
) {
    let job = Job { node, path, meta, done: false };
    if ctx.stopped() {
        job.finish(Listing::default());
        return;
    }

    let mut names = String::new();
    let mut files: Vec<CFile> = Vec::new();
    let mut dir_names = String::new();
    let mut dir_names16: Vec<u16> = Vec::new();
    let mut dirs: Vec<SubDir> = Vec::new();
    let mut handle: Option<DirHandle> = None;
    let outcome = match open_dir(&job.path, rel) {
        Ok(h) => {
            let r = list_dir_nt(&h, &mut names, &mut files, &mut dir_names, &mut dir_names16, &mut dirs);
            if r == Status::Listed {
                handle = Some(h);
            }
            r
        }
        Err(st) => st,
    };
    let denied = match outcome {
        Status::Listed | Status::Missing => false,
        Status::Denied => true,
        Status::Other => {
            // Unusual file system or status: let the Win32 listing decide
            names.clear();
            files.clear();
            dir_names.clear();
            dirs.clear();
            !list_dir(ctx, &job.path, &mut names, &mut files, &mut dir_names, &mut dirs)
        }
    };
    if denied {
        names = String::new();
        files = Vec::new();
        dirs.clear();
    }

    files.sort_unstable_by(|a, b| name_order(cfile_name(&names, a), cfile_name(&names, b)));
    dirs.sort_unstable_by(|a, b| name_order(range_str(&dir_names, a.off, a.len), range_str(&dir_names, b.off, b.len)));

    let mut children = Vec::with_capacity(dirs.len());
    let mut tasks: Vec<(Arc<Node>, String, Option<RelName>, DirMeta)> = Vec::new();
    let mut reparse_count = 0u64;
    let parent = handle.map(Arc::new);
    for d in &dirs {
        let child_path = path_combine(&job.path, range_str(&dir_names, d.off, d.len));
        if is_excluded(&child_path, ctx.exclude) {
            continue;
        }
        let child = Arc::new(Node::default());
        if d.reparse {
            // Junctions, symbolic links, mount points...: recorded, not followed
            child.fill(Listing { path: child_path, reparse: true, meta: d.meta, ..Default::default() });
            reparse_count += 1;
        } else {
            let rel = parent
                .as_ref()
                .map(|p| (p.clone(), dir_names16[d.off16 as usize..(d.off16 + d.len16) as usize].to_vec()));
            tasks.push((child.clone(), child_path, rel, d.meta));
        }
        children.push(child);
    }
    drop(parent);
    // Newest first: this thread continues with the first subfolder, thieves take the last ones
    for (child, child_path, rel, meta) in tasks.into_iter().rev() {
        s.spawn(move |s| walk_dir(s, ctx, child, child_path, rel, meta));
    }

    let p = ctx.progress;
    ScanProgress::add(&p.files, files.len() as u64);
    let before = p.dirs.fetch_add(1 + reparse_count, AtomicOrdering::Relaxed);
    if before.is_multiple_of(64) {
        p.set_dir(&job.path);
    }
    job.finish(Listing { denied, names, files, children, ..Default::default() });
}

#[inline]
fn range_str(s: &str, off: u32, len: u32) -> &str {
    &s[off as usize..(off + len) as usize]
}

#[inline]
fn cfile_name<'a>(names: &'a str, f: &CFile) -> &'a str {
    range_str(names, f.name_off, f.name_len)
}

/// Closes a search handle.
struct FindHandle(HANDLE);

impl Drop for FindHandle {
    fn drop(&mut self) {
        unsafe {
            FindClose(self.0);
        }
    }
}

/// Appends UTF-16 text (invalid sequences replaced) and returns its range in `dst`.
fn push_utf16(dst: &mut String, src: &[u16]) -> (u32, u32) {
    let start = dst.len();
    if src.iter().all(|&c| c < 0x80) {
        dst.extend(src.iter().map(|&c| c as u8 as char));
    } else {
        dst.extend(char::decode_utf16(src.iter().copied()).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)));
    }
    (start as u32, (dst.len() - start) as u32)
}

/// Appends UTF-16LE bytes as text (invalid sequences replaced) and returns its range in `dst`.
fn push_utf16le(dst: &mut String, src: &[u8]) -> (u32, u32) {
    let start = dst.len();
    let (pairs, _) = src.as_chunks::<2>();
    if pairs.iter().all(|c| c[1] == 0 && c[0] < 0x80) {
        dst.extend(pairs.iter().map(|c| c[0] as char));
    } else {
        let units = pairs.iter().map(|c| u16::from_le_bytes(*c));
        dst.extend(char::decode_utf16(units).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)));
    }
    (start as u32, (dst.len() - start) as u32)
}

/// Lists a folder with FindFirstFileExW (fallback of `list_dir_nt`): files into `files` (names in
/// `names`), subfolders into `dirs` (names in `dir_names`). False when it could not be read.
fn list_dir(
    ctx: &WalkCtx,
    path: &str,
    names: &mut String,
    files: &mut Vec<CFile>,
    dir_names: &mut String,
    dirs: &mut Vec<SubDir>,
) -> bool {
    let pattern = win::long_path(&path_combine(path, "*"));
    let mut fd: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let open = |flags: u32, fd: &mut WIN32_FIND_DATAW| unsafe {
        FindFirstFileExW(
            pattern.as_ptr(),
            FindExInfoBasic,
            fd as *mut WIN32_FIND_DATAW as *mut c_void,
            FindExSearchNameMatch,
            std::ptr::null(),
            flags,
        )
    };
    let mut h = INVALID_HANDLE_VALUE;
    let mut err = 0;
    if ctx.on_disk_only.load(AtomicOrdering::Relaxed) {
        // On-disk entries only: what the master file table holds, and no cloud provider is asked
        // to fill in the folder
        h = open(FIND_FIRST_EX_LARGE_FETCH | FIND_FIRST_EX_ON_DISK_ENTRIES_ONLY, &mut fd);
        if h == INVALID_HANDLE_VALUE {
            err = unsafe { GetLastError() };
            if err == ERROR_INVALID_PARAMETER {
                ctx.on_disk_only.store(false, AtomicOrdering::Relaxed);
            }
        }
    }
    if h == INVALID_HANDLE_VALUE && !ctx.on_disk_only.load(AtomicOrdering::Relaxed) {
        h = open(FIND_FIRST_EX_LARGE_FETCH, &mut fd);
        if h == INVALID_HANDLE_VALUE {
            err = unsafe { GetLastError() };
        }
    }
    if h == INVALID_HANDLE_VALUE {
        // Vanished during the scan or empty; anything else (mostly access denied) means unreadable
        return matches!(err, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_NO_MORE_FILES);
    }
    let h = FindHandle(h);
    loop {
        let n = fd.cFileName.iter().position(|&c| c == 0).unwrap_or(fd.cFileName.len());
        let name = &fd.cFileName[..n];
        let dot = u16::from(b'.');
        if !(name == [dot] || name == [dot, dot]) {
            let attr = fd.dwFileAttributes;
            let mtime = win::ft_to_u64(&fd.ftLastWriteTime);
            let ctime = win::ft_to_u64(&fd.ftCreationTime);
            if attr & FILE_ATTRIBUTE_DIRECTORY != 0 {
                let (off, len) = push_utf16(dir_names, name);
                dirs.push(SubDir {
                    off,
                    len,
                    off16: 0,
                    len16: 0,
                    reparse: attr & FILE_ATTRIBUTE_REPARSE_POINT != 0,
                    meta: DirMeta { attr, ctime, mtime, id: 0 },
                });
            } else {
                let (name_off, name_len) = push_utf16(names, name);
                files.push(CFile {
                    size: ((fd.nFileSizeHigh as u64) << 32) | fd.nFileSizeLow as u64,
                    mtime,
                    ctime,
                    id: 0,
                    name_off,
                    name_len,
                    attr,
                });
            }
        }
        if unsafe { FindNextFileW(h.0, &mut fd) } == 0 {
            return unsafe { GetLastError() } == ERROR_NO_MORE_FILES;
        }
    }
}

// ---- Listing through the native API: folders are opened relative to their parent's handle, so
// the file system does not walk the whole path again for every folder (and the threads do not
// all compete for the locks of the top folders).

/// An open folder, closed when the last subfolder opened from it is done with it.
struct DirHandle(HANDLE);

// SAFETY: a kernel handle belongs to the process and can be used and closed from any thread.
unsafe impl Send for DirHandle {}
unsafe impl Sync for DirHandle {}

/// A subfolder to open: its parent's handle and its name in UTF-16.
type RelName = (Arc<DirHandle>, Vec<u16>);

impl Drop for DirHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

windows_targets::link!("ntdll.dll" "system" fn NtOpenFile(filehandle : *mut HANDLE, desiredaccess : u32, objectattributes : *const OBJECT_ATTRIBUTES, iostatusblock : *mut IO_STATUS_BLOCK, shareaccess : u32, openoptions : u32) -> NTSTATUS);
windows_targets::link!("ntdll.dll" "system" fn NtQueryDirectoryFile(filehandle : HANDLE, event : HANDLE, apcroutine : *const c_void, apccontext : *const c_void, iostatusblock : *mut IO_STATUS_BLOCK, fileinformation : *mut c_void, length : u32, fileinformationclass : i32, returnsingleentry : u8, filename : *const UNICODE_STRING, restartscan : u8) -> NTSTATUS);

/// NtQueryDirectoryFileEx (Windows 10 1709 and later).
type QueryDirectoryEx = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    *const c_void,
    *const c_void,
    *mut IO_STATUS_BLOCK,
    *mut c_void,
    u32,
    i32,
    u32,
    *const UNICODE_STRING,
) -> NTSTATUS;

fn query_directory_ex() -> Option<QueryDirectoryEx> {
    static F: OnceLock<Option<QueryDirectoryEx>> = OnceLock::new();
    *F.get_or_init(|| unsafe {
        let ntdll = GetModuleHandleW(win::wide("ntdll.dll").as_ptr());
        if ntdll.is_null() {
            return None;
        }
        GetProcAddress(ntdll, c"NtQueryDirectoryFileEx".as_ptr().cast())
            .map(|f| std::mem::transmute::<unsafe extern "system" fn() -> isize, QueryDirectoryEx>(f))
    })
}

const FILE_LIST_DIRECTORY: u32 = 0x0001;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_DIRECTORY_FILE: u32 = 0x0001;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0020;
const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x4000;
const OBJ_CASE_INSENSITIVE: u32 = 0x0040;
/// FILE_ID_FULL_DIR_INFORMATION: the FILE_FULL_DIR_INFORMATION fields and the file ID.
const FILE_ID_FULL_DIRECTORY_INFORMATION: i32 = 38;
/// Offsets in FILE_ID_FULL_DIR_INFORMATION.
const ID_FULL_FILE_ID: usize = 0x48;
const ID_FULL_NAME: usize = 0x50;
/// Only entries stored on disk: no cloud provider is asked to fill in the folder.
const FILE_QUERY_RETURN_ON_DISK_ENTRIES_ONLY: u32 = 0x0008;
const STATUS_NO_MORE_FILES: NTSTATUS = 0x8000_0006_u32 as i32;
const STATUS_NO_SUCH_FILE: NTSTATUS = 0xC000_000F_u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: NTSTATUS = 0xC000_0034_u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: NTSTATUS = 0xC000_003A_u32 as i32;
const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022_u32 as i32;
const STATUS_DELETE_PENDING: NTSTATUS = 0xC000_0056_u32 as i32;
const STATUS_NOT_A_DIRECTORY: NTSTATUS = 0xC000_0103_u32 as i32;

/// Result of opening or listing a folder.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Status {
    Listed,
    /// Vanished during the scan: an empty folder, like FindFirstFile's "not found" errors.
    Missing,
    /// Access denied, being deleted, not a folder any more.
    Denied,
    /// Anything else: the folder is listed again with FindFirstFileExW.
    Other,
}

fn classify(st: NTSTATUS) -> Status {
    match st {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_NO_SUCH_FILE => Status::Missing,
        STATUS_ACCESS_DENIED | STATUS_DELETE_PENDING | STATUS_NOT_A_DIRECTORY => Status::Denied,
        _ => Status::Other,
    }
}

/// Opens a folder for listing: by path for roots, relative to the parent's handle otherwise.
fn open_dir(path: &str, rel: Option<RelName>) -> Result<DirHandle, Status> {
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    match rel {
        None => {
            let w = win::long_path(path);
            let h = unsafe {
                CreateFileW(
                    w.as_ptr(),
                    FILE_LIST_DIRECTORY | SYNCHRONIZE,
                    share,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    std::ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE {
                let e = unsafe { GetLastError() };
                return Err(if e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND {
                    Status::Missing
                } else {
                    Status::Other
                });
            }
            Ok(DirHandle(h))
        }
        Some((parent, name)) => {
            let bytes = (name.len() * 2).min(u16::MAX as usize & !1) as u16;
            let us = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: name.as_ptr() as *mut u16 };
            let oa = OBJECT_ATTRIBUTES {
                Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: parent.0,
                ObjectName: &us,
                Attributes: OBJ_CASE_INSENSITIVE,
                SecurityDescriptor: std::ptr::null(),
                SecurityQualityOfService: std::ptr::null(),
            };
            let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
            let mut h: HANDLE = std::ptr::null_mut();
            let st = unsafe {
                NtOpenFile(
                    &mut h,
                    FILE_LIST_DIRECTORY | SYNCHRONIZE,
                    &oa,
                    &mut iosb,
                    share,
                    FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT,
                )
            };
            if st < 0 {
                return Err(classify(st));
            }
            Ok(DirHandle(h))
        }
    }
}

thread_local! {
    static DIR_BUF: std::cell::RefCell<Vec<u64>> = std::cell::RefCell::new(vec![0u64; 16 * 1024]);
}

/// Lists an open folder (see `list_dir`); subfolder names are also kept in UTF-16 in `dir_names16`
/// for opening them.
fn list_dir_nt(
    h: &DirHandle,
    names: &mut String,
    files: &mut Vec<CFile>,
    dir_names: &mut String,
    dir_names16: &mut Vec<u16>,
    dirs: &mut Vec<SubDir>,
) -> Status {
    DIR_BUF.with(|cell| {
        let mut guard = cell.borrow_mut();
        let buf: &mut Vec<u64> = &mut guard;
        let ex = query_directory_ex();
        let mut first = true;
        loop {
            let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
            let len = (buf.len() * 8) as u32;
            let st = unsafe {
                match ex {
                    Some(q) => q(
                        h.0,
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                        &mut iosb,
                        buf.as_mut_ptr() as *mut c_void,
                        len,
                        FILE_ID_FULL_DIRECTORY_INFORMATION,
                        FILE_QUERY_RETURN_ON_DISK_ENTRIES_ONLY,
                        std::ptr::null(),
                    ),
                    None => NtQueryDirectoryFile(
                        h.0,
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                        &mut iosb,
                        buf.as_mut_ptr() as *mut c_void,
                        len,
                        FILE_ID_FULL_DIRECTORY_INFORMATION,
                        0,
                        std::ptr::null(),
                        0,
                    ),
                }
            };
            if st == STATUS_NO_MORE_FILES || (first && st == STATUS_NO_SUCH_FILE) {
                return Status::Listed;
            }
            if st < 0 {
                return classify(st);
            }
            first = false;
            let filled = iosb.Information.min(buf.len() * 8);
            let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, filled) };
            let mut at = 0usize;
            // FILE_ID_FULL_DIR_INFORMATION entries
            while let Some(e) = bytes.get(at..at + ID_FULL_NAME) {
                let rd32 = |o: usize| u32::from_le_bytes([e[o], e[o + 1], e[o + 2], e[o + 3]]);
                let rd64 = |o: usize| u64::from_le_bytes(e[o..o + 8].try_into().unwrap_or([0; 8]));
                let next = rd32(0) as usize;
                let name_len = rd32(0x3C) as usize;
                let Some(nb) = bytes.get(at + ID_FULL_NAME..at + ID_FULL_NAME + name_len) else { break };
                if !(nb == b".\0" || nb == b".\0.\0") {
                    let attr = rd32(0x38);
                    let (ctime, mtime, id) = (rd64(0x08), rd64(0x18), rd64(ID_FULL_FILE_ID));
                    if attr & FILE_ATTRIBUTE_DIRECTORY != 0 {
                        let (off, len) = push_utf16le(dir_names, nb);
                        let off16 = dir_names16.len() as u32;
                        dir_names16.extend(nb.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)));
                        dirs.push(SubDir {
                            off,
                            len,
                            off16,
                            len16: (nb.len() / 2) as u32,
                            reparse: attr & FILE_ATTRIBUTE_REPARSE_POINT != 0,
                            meta: DirMeta { attr, ctime, mtime, id },
                        });
                    } else {
                        let (name_off, name_len) = push_utf16le(names, nb);
                        files.push(CFile { size: rd64(0x28), mtime, ctime, id, name_off, name_len, attr });
                    }
                }
                if next == 0 {
                    break;
                }
                at += next;
            }
        }
    })
}

/// File IDs are kept only on local NTFS volumes: there they survive renames and moves, and the
/// sequence number in their top 16 bits changes when a record is reused. Elsewhere they can be
/// made up from the position of the entry (FAT, exFAT), wider than 64 bits (ReFS) or reused at
/// once (network shares).
fn stable_ids(root: &str) -> bool {
    if !mft::drive_letter(root).is_some_and(mft::is_local_ntfs) {
        return false;
    }
    // The folder itself may be on another volume (a junction on the way)
    let w = win::long_path(root);
    unsafe {
        let h = CreateFileW(
            w.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut fs = [0u16; 64];
        let ok = GetVolumeInformationByHandleW(
            h,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs.as_mut_ptr(),
            fs.len() as u32,
        );
        CloseHandle(h);
        ok != 0 && win::from_wide(&fs).eq_ignore_ascii_case("NTFS")
    }
}

const FILE_READ_ATTRIBUTES: u32 = 0x0080;

/// Sends the folders of one walked root to the sink, in order, as soon as they are listed.
/// `ids`: the file IDs can be trusted (see `stable_ids`).
fn emit_walk(root: Arc<Node>, ctx: &WalkCtx, ids: bool, sink: &mut dyn FnMut(DirRecord)) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if ctx.stopped() {
            return;
        }
        let listing = node.take();
        drop(node);
        if ctx.stopped() {
            return;
        }
        let Listing { path, denied, reparse, meta, names, files, children } = listing;
        stack.extend(children.into_iter().rev());
        let id = |v: u64| if ids { v } else { 0 };
        let files = files
            .iter()
            .map(|f| FileEntry {
                name: cfile_name(&names, f).to_string(),
                size: f.size,
                mtime: f.mtime,
                ctime: f.ctime,
                attr: f.attr,
                streams: Vec::new(),
                id: id(f.id),
                backdated: 0,
                sec: 0,
            })
            .collect();
        sink(DirRecord {
            path,
            denied,
            reparse,
            files,
            attr: meta.attr,
            ctime: meta.ctime,
            mtime: meta.mtime,
            id: id(meta.id),
            sec: 0,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_are_described_per_volume() {
        assert_eq!(describe_methods(&[], METHOD_WALK), METHOD_WALK);
        let one = vec![("C:".to_string(), METHOD_MFT), ("C:".to_string(), METHOD_MFT)];
        assert_eq!(describe_methods(&one, METHOD_MFT), METHOD_MFT);
        let mixed = vec![
            ("C:".to_string(), METHOD_MFT),
            ("D:".to_string(), METHOD_WALK),
            ("E:".to_string(), METHOD_MFT),
        ];
        assert_eq!(
            describe_methods(&mixed, METHOD_MFT),
            "NTFS master file table (C:, E:), directory walk (D:)"
        );
    }

    /// A folder reached through the GUID path of its volume ("\\?\Volume{…}\…") is walked like
    /// through its drive letter.
    #[test]
    fn walks_a_volume_by_its_guid_path() {
        use windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW;
        let dir = std::env::temp_dir().join(format!("deltascope-volume-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), b"abc").unwrap();
        std::fs::write(dir.join("sub").join("b.exe"), b"MZ").unwrap();
        let path = dir.to_string_lossy().to_string();
        let mut name = [0u16; 64];
        let ok = unsafe { GetVolumeNameForVolumeMountPointW(win::wide(&path[..3]).as_ptr(), name.as_mut_ptr(), name.len() as u32) };
        assert!(ok != 0);
        let volume = win::from_wide(&name);
        let by_guid = crate::scan::normalize_file_roots(&[format!("{}{}", volume, &path[3..])]);
        let walk = |root: &[String]| {
            let mut out: Vec<DirRecord> = Vec::new();
            scan_files_with(root, &[], false, 2, &ScanProgress::new(), &mut |d| out.push(d));
            out
        };
        let (a, b) = (walk(std::slice::from_ref(&path)), walk(&by_guid));
        let shown = |v: &[DirRecord], root: &str| {
            v.iter()
                .map(|d| (d.path[root.len()..].to_string(), d.files.iter().map(|f| (f.name.clone(), f.size)).collect::<Vec<_>>()))
                .collect::<Vec<_>>()
        };
        assert_eq!(shown(&b, &by_guid[0]), shown(&a, &path));
        assert_eq!(b[1].path, format!(r"{}\sub", by_guid[0]));
        // The volume root itself: a folder whose parent is nothing
        assert_eq!(crate::model::path_parent(&b[0].path[..volume.len()]), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// As administrator: the EFI system partition is found, its files listed, and the signature of
    /// the Windows boot manager checked there.
    #[test]
    fn efi_system_partition() {
        let Some(efi) = win::efi_partition() else {
            println!("EFI system partition: none found");
            return;
        };
        assert!(crate::model::volume_root_len(&efi) == Some(efi.len()), "not a volume root");
        if !win::is_admin() {
            println!("EFI system partition: found, not read without administrator rights");
            return;
        }
        let roots = crate::scan::normalize_file_roots(std::slice::from_ref(&efi));
        assert_eq!(roots, vec![efi.clone()]);
        let mut recs: Vec<DirRecord> = Vec::new();
        let t = std::time::Instant::now();
        let out = scan_files(&roots, &[], true, &ScanProgress::new(), &mut |d| recs.push(d));
        let files: usize = recs.iter().map(|d| d.files.len()).sum();
        let boot: Vec<String> = recs
            .iter()
            .flat_map(|d| d.files.iter().map(move |f| path_combine(&d.path, &f.name)))
            .filter(|p| p.to_ascii_lowercase().ends_with(".efi"))
            .collect();
        println!(
            "EFI system partition: {} folders, {} files, {} .efi files, {} denied, read in {} ms with: {}",
            recs.len(),
            files,
            boot.len(),
            recs.iter().filter(|d| d.denied).count(),
            t.elapsed().as_millis(),
            out.method
        );
        assert_eq!(recs[0].path, efi);
        assert!(!recs[0].denied, "the root of the EFI system partition could not be listed");
        assert_eq!(volume_label(&efi), EFI_LABEL);
        if let Some(manager) = boot.iter().find(|p| p.to_ascii_lowercase().ends_with(r"\efi\microsoft\boot\bootmgfw.efi")) {
            let s = crate::signature::check(manager);
            println!("bootmgfw.efi: signed {}, valid {}, catalog {}, {}", s.signed, s.valid, s.catalog, s.text);
        }
    }

    /// As administrator: what reading the descriptors of the security IDs costs on the system
    /// drive, read through its master file table.
    #[test]
    #[ignore]
    fn file_permissions_cost() {
        if !win::is_admin() {
            println!("needs administrator rights");
            return;
        }
        let root = crate::scan::system_drive();
        let mut ids: HashMap<u32, Vec<String>> = HashMap::new();
        let (mut files, mut known) = (0u64, 0u64);
        let t = std::time::Instant::now();
        let out = scan_files(std::slice::from_ref(&root), &[], true, &ScanProgress::new(), &mut |d| {
            for f in &d.files {
                files += 1;
                if f.sec != 0 {
                    known += 1;
                    let paths = ids.entry(f.sec).or_default();
                    if paths.len() < crate::perms::MAX_TRIES {
                        paths.push(path_combine(&d.path, &f.name));
                    }
                }
            }
        });
        let total = t.elapsed();
        let n = ids.len();
        let t = std::time::Instant::now();
        let table = crate::perms::file_table(&root[..2], ids);
        println!(
            "file permissions: {} files, {} with a security ID, {} IDs, {} descriptors read ({} in the scan), {} names; scan {:.2} s with: {}, descriptors again {:.2} s",
            files,
            known,
            n,
            table.entries.len(),
            out.security.iter().map(|t| t.entries.len()).sum::<usize>(),
            table.names.len(),
            total.as_secs_f64(),
            out.method,
            t.elapsed().as_secs_f64()
        );
        assert!(known > files / 2 && table.entries.len() > n / 2);
    }

    #[test]
    fn names_and_labels() {
        assert_eq!(normalize_dir("C:\\Windows\\"), "C:\\Windows");
        assert_eq!(normalize_dir("c:"), "c:\\");
        assert_eq!(normalize_dir("C:\\"), "C:\\");
        assert_eq!(normalize_dir(r"\\?\Volume{x}"), r"\\?\Volume{x}\");
        assert_eq!(normalize_dir(r"\\?\Volume{x}\EFI\"), r"\\?\Volume{x}\EFI");
        assert_eq!(volume_label(r"\\?\Volume{x}\EFI"), r"\\?\Volume{x}\");
        assert_eq!(volume_label("c:\\x"), "C:");
        assert_eq!(volume_label("\\\\srv\\share\\dir"), "\\\\srv\\share");
        assert_eq!(name_order("a", "B"), Ordering::Less);
        assert_eq!(name_order("A", "a"), Ordering::Less);
        assert_eq!(name_order("a b", "a"), Ordering::Greater);
        assert!(is_excluded("C:\\WINDOWS\\temp", &["C:\\Windows\\Temp".to_string()]));
    }
}
