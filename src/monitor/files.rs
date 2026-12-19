//! File watcher.
//!
//! One thread waits on the change notifications of up to 62 roots at a time:
//! `ReadDirectoryChangesExW` with extended information (size, times and attributes come with each
//! notification), recursive, overlapped, with a 1 MB buffer (64 KB on network drives), and a stop
//! event that ends the wait at once. Drive roots can be watched without administrator rights.
//!
//! The coalescer merges the raw notifications of a path while they keep coming. An event goes out
//! once its path has been quiet for 300 ms, and is never held longer than 2 seconds:
//! - repeated modifications become one event with a count;
//! - created then modified stays "Added", with the final size;
//! - created then deleted becomes one "temporary file" event, marked as noise;
//! - old name + new name becomes one Renamed event, and a file saved through a temporary file
//!   (write a temporary file, rename the original away, rename the temporary file to the
//!   original name, delete the original) becomes one Modified event;
//! - a new or deleted folder is reported once, with the files and folders inside it;
//! - a folder is reported as modified only when its attributes change (its times change whenever
//!   its contents do, and those changes are reported on their own).

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::offset_of;
use std::ptr::{null, null_mut};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOTIFY_ENUM_DIR, ERROR_NOT_SUPPORTED,
    ERROR_OPERATION_ABORTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileStandardInfo, GetDriveTypeW, GetFileAttributesExW, GetFileExInfoStandard,
    GetFileInformationByHandleEx, GetLogicalDriveStringsW, ReadDirectoryChangesW, ReadDirectoryNotifyExtendedInformation, FILE_ACTION_ADDED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_CREATION,
    FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SECURITY, FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_EXTENDED_INFORMATION, FILE_NOTIFY_INFORMATION,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, OPEN_EXISTING,
    READ_DIRECTORY_NOTIFY_INFORMATION_CLASS, WIN32_FILE_ATTRIBUTE_DATA,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
};
use windows_sys::Win32::System::WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOTE};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, LPOVERLAPPED_COMPLETION_ROUTINE, OVERLAPPED};

use super::{LiveEvent, LiveKind, Sink};
use crate::model::{is_under, name_eq, path_cmp, path_combine, path_file_name, path_parent, Change, ChangeKind, FileEntry, PropDiff};
use crate::rules;
use crate::text;
use crate::win::{self, wide, Handle};

/// A path is reported once it has been quiet this long...
const QUIET: Duration = Duration::from_millis(300);
/// ...or once this much time has passed since its first notification.
const MAX_HOLD: Duration = Duration::from_secs(2);
/// Notifications of one path closer than this are one write (one save sends two or three).
const WRITE_GAP: Duration = Duration::from_millis(50);
/// Wake-up period while changes are waiting.
const TICK_MS: u32 = 100;
/// A folder that could not be watched is tried again after this.
const RETRY: Duration = Duration::from_secs(10);
/// At most one overflow warning per folder in this time.
const OVERFLOW_REPORT: Duration = Duration::from_secs(10);
const LOCAL_BUFFER: usize = 1 << 20;
/// Network file systems refuse more.
const REMOTE_BUFFER: usize = 64 << 10;
/// WaitForMultipleObjects takes 64 handles: the stop event and 63 folders.
const ROOTS_PER_THREAD: usize = 63;
/// Last known state of files, to show what a modification changed.
const KNOWN_MAX: usize = 100_000;
const GROUP_CHILDREN: usize = 500;
const GROUP_EXECUTABLES: usize = 300;
/// Attribute changes worth showing: read-only, hidden, system, reparse point (as compare.rs).
const ATTR_MASK: u32 = 0x1 | 0x2 | 0x4 | 0x400;
const FILTER: u32 = FILE_NOTIFY_CHANGE_FILE_NAME
    | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_SIZE
    | FILE_NOTIFY_CHANGE_LAST_WRITE
    | FILE_NOTIFY_CHANGE_ATTRIBUTES
    | FILE_NOTIFY_CHANGE_CREATION
    | FILE_NOTIFY_CHANGE_SECURITY;

// ---------------------------------------------------------------------------------------------
// Roots
// ---------------------------------------------------------------------------------------------

/// Every fixed local drive ("C:\", "D:\"...).
pub(crate) fn fixed_drives() -> Vec<String> {
    let mut buf = [0u16; 1024];
    let n = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if n == 0 || n > buf.len() {
        return Vec::new();
    }
    buf[..n]
        .split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .filter(|d| unsafe { GetDriveTypeW(wide(d).as_ptr()) } == DRIVE_FIXED)
        .collect()
}

/// "C:" -> "C:\", "D:\Data\" -> "D:\Data".
pub(crate) fn normalize_dir(p: &str) -> String {
    let t = p.trim().replace('/', "\\");
    let t = t.trim_end_matches('\\');
    if t.len() == 2 && t.as_bytes()[1] == b':' {
        format!("{}\\", t)
    } else {
        t.to_string()
    }
}

/// Sorted folders without duplicates or folders nested in other folders.
pub(crate) fn normalize_roots(roots: &[String]) -> Vec<String> {
    let mut v: Vec<String> = roots.iter().map(|r| normalize_dir(r)).filter(|r| !r.is_empty()).collect();
    v.sort_by(|a, b| path_cmp(a, b));
    let mut out: Vec<String> = Vec::new();
    for r in v {
        if !out.iter().any(|o| is_under(&r, o)) {
            out.push(r);
        }
    }
    out
}

fn is_remote(path: &str) -> bool {
    if path.starts_with(r"\\") {
        return true;
    }
    match path.get(..3) {
        Some(root) => {
            let t = unsafe { GetDriveTypeW(wide(root).as_ptr()) };
            t == DRIVE_REMOTE
        }
        None => false,
    }
}

/// Size, times and attributes of a file or folder.
pub(crate) fn file_info(path: &str) -> Option<FileEntry> {
    let w = if path.len() >= 250 { win::long_path(path) } else { wide(path) };
    let mut d: WIN32_FILE_ATTRIBUTE_DATA = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileAttributesExW(w.as_ptr(), GetFileExInfoStandard, &mut d as *mut _ as *mut c_void) };
    if ok == 0 {
        return None;
    }
    Some(FileEntry {
        name: path_file_name(path).to_string(),
        size: ((d.nFileSizeHigh as u64) << 32) | d.nFileSizeLow as u64,
        mtime: win::ft_to_u64(&d.ftLastWriteTime),
        ctime: win::ft_to_u64(&d.ftCreationTime),
        attr: d.dwFileAttributes,
        streams: Vec::new(),
        id: 0,
        backdated: 0,
        sec: 0,
    })
}

fn is_dir(f: &FileEntry) -> bool {
    f.attr & FILE_ATTRIBUTE_DIRECTORY != 0
}

type ReadChangesEx = unsafe extern "system" fn(
    HANDLE,
    *mut c_void,
    u32,
    BOOL,
    u32,
    *mut u32,
    *mut OVERLAPPED,
    LPOVERLAPPED_COMPLETION_ROUTINE,
    READ_DIRECTORY_NOTIFY_INFORMATION_CLASS,
) -> BOOL;

/// ReadDirectoryChangesExW exists since Windows 10 1709: looked up at run time, so that the
/// program still starts without it (it then uses ReadDirectoryChangesW).
fn read_changes_ex() -> Option<ReadChangesEx> {
    static F: OnceLock<Option<ReadChangesEx>> = OnceLock::new();
    *F.get_or_init(|| unsafe {
        let m = GetModuleHandleW(wide("kernel32.dll").as_ptr());
        if m.is_null() {
            return None;
        }
        GetProcAddress(m, c"ReadDirectoryChangesExW".as_ptr().cast())
            .map(|f| std::mem::transmute::<unsafe extern "system" fn() -> isize, ReadChangesEx>(f))
    })
}

/// Errors meaning "this file system does not support the extended notifications".
fn unsupported(e: u32) -> bool {
    e == ERROR_INVALID_PARAMETER || e == ERROR_INVALID_FUNCTION || e == ERROR_NOT_SUPPORTED
}

/// One watched folder.
struct Root {
    path: String,
    dir: Handle,
    /// Signaled when the read completes (manual reset).
    event: Handle,
    /// Must not move while a read is pending: boxed.
    ov: Box<OVERLAPPED>,
    /// The kernel writes the notifications here: DWORD-aligned.
    buf: Vec<u64>,
    extended: bool,
    pending: bool,
    /// When watching stopped working; tried again later.
    failed: Option<Instant>,
    error: String,
    overflow_at: Option<Instant>,
    overflows: u32,
}

impl Root {
    fn new(path: String) -> Root {
        let size = if is_remote(&path) { REMOTE_BUFFER } else { LOCAL_BUFFER };
        Root {
            path,
            dir: Handle(INVALID_HANDLE_VALUE),
            event: Handle(unsafe { CreateEventW(null(), 1, 0, null()) }),
            ov: Box::new(unsafe { std::mem::zeroed() }),
            buf: vec![0u64; size / 8],
            extended: read_changes_ex().is_some(),
            pending: false,
            failed: None,
            error: String::new(),
            overflow_at: None,
            overflows: 0,
        }
    }

    /// Opens the folder and queues the first read.
    fn open(&mut self) -> Result<(), u32> {
        self.close();
        if !self.event.is_valid() {
            return Err(win::last_error());
        }
        let w = win::long_path(&self.path);
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(win::last_error());
        }
        self.dir = Handle(h);
        self.read()
    }

    /// Queues the next read, falling back to the plain notifications where the extended ones
    /// are not supported, and to a 64 KB buffer on network shares.
    fn read(&mut self) -> Result<(), u32> {
        loop {
            match self.issue() {
                Ok(()) => return Ok(()),
                Err(e) if self.extended && unsupported(e) => self.extended = false,
                Err(e) if e == ERROR_INVALID_PARAMETER && self.buf.len() * 8 > REMOTE_BUFFER => {
                    self.buf = vec![0u64; REMOTE_BUFFER / 8];
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn issue(&mut self) -> Result<(), u32> {
        let len = (self.buf.len() * 8) as u32;
        let buf = self.buf.as_mut_ptr() as *mut c_void;
        let ok = unsafe {
            *self.ov = std::mem::zeroed();
            self.ov.hEvent = self.event.0;
            ResetEvent(self.event.0);
            match (self.extended, read_changes_ex()) {
                (true, Some(read_ex)) => read_ex(
                    self.dir.0,
                    buf,
                    len,
                    1,
                    FILTER,
                    null_mut(),
                    &mut *self.ov,
                    None,
                    ReadDirectoryNotifyExtendedInformation,
                ),
                _ => ReadDirectoryChangesW(self.dir.0, buf, len, 1, FILTER, null_mut(), &mut *self.ov, None),
            }
        };
        if ok == 0 {
            return Err(win::last_error());
        }
        self.pending = true;
        Ok(())
    }

    fn signaled(&self) -> bool {
        self.pending && unsafe { WaitForSingleObject(self.event.0, 0) } == WAIT_OBJECT_0
    }

    /// Outcome of the finished read: bytes returned, or the error.
    fn result(&mut self) -> Result<usize, u32> {
        self.pending = false;
        let mut n = 0u32;
        if unsafe { GetOverlappedResult(self.dir.0, &*self.ov, &mut n, 0) } == 0 {
            return Err(win::last_error());
        }
        Ok((n as usize).min(self.buf.len() * 8))
    }

    /// The watched folder was deleted: it stays "delete pending" while this handle is open, and
    /// reads fail with "access denied".
    fn delete_pending(&self) -> bool {
        let mut info: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<FILE_STANDARD_INFO>() as u32;
        let ok = unsafe { GetFileInformationByHandleEx(self.dir.0, FileStandardInfo, &mut info as *mut _ as *mut c_void, size) };
        ok != 0 && info.DeletePending != 0
    }

    /// Stops watching. A pending read is cancelled and waited for, since the kernel writes into
    /// the buffer until it ends.
    fn close(&mut self) {
        if self.pending {
            unsafe {
                CancelIoEx(self.dir.0, &*self.ov);
                let mut n = 0u32;
                GetOverlappedResult(self.dir.0, &*self.ov, &mut n, 1);
            }
            self.pending = false;
        }
        self.dir = Handle(INVALID_HANDLE_VALUE);
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        self.close();
    }
}

/// Copies the first `n` bytes the kernel wrote.
fn copy_bytes(buf: &[u64], n: usize, out: &mut Vec<u8>) {
    out.clear();
    out.reserve(n + 8);
    for w in &buf[..n.div_ceil(8).min(buf.len())] {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.truncate(n);
}

// ---------------------------------------------------------------------------------------------
// Watcher thread
// ---------------------------------------------------------------------------------------------

/// Ends the file watcher threads.
pub(crate) struct Stopper(Arc<Handle>);

impl Stopper {
    pub(crate) fn signal(&self) {
        unsafe {
            SetEvent(self.0 .0);
        }
    }
}

pub(crate) fn start(roots: Vec<String>, exclude: Vec<String>, sink: Sink, threads: &mut Vec<JoinHandle<()>>) -> Stopper {
    // Manual reset: it stays signaled for every watcher thread.
    let stop = Arc::new(Handle(unsafe { CreateEventW(null(), 1, 0, null()) }));
    let shared = sink.shared().clone();
    let problem = if stop.is_valid() { String::new() } else { win::error_message(win::last_error()) };
    if let Ok(mut f) = shared.files.lock() {
        *f = roots.iter().map(|r| (r.clone(), problem.clone())).collect();
    }
    if !problem.is_empty() {
        sink.info("Files", format!("Cannot watch files: {}", problem));
        return Stopper(stop);
    }
    let chunks: Vec<Vec<String>> = roots.chunks(ROOTS_PER_THREAD).map(|c| c.to_vec()).collect();
    shared.files_starting.store(chunks.len(), Relaxed);
    for chunk in chunks {
        let (exclude, sink, stop) = (exclude.clone(), sink.clone(), stop.clone());
        // Built on its own thread: the pending reads must stay where they were issued.
        super::spawn(threads, "files", move || Watcher::new(chunk, exclude, sink, stop).run());
    }
    Stopper(stop)
}

struct Watcher {
    roots: Vec<Root>,
    co: Coalescer,
    sink: Sink,
    stop: Arc<Handle>,
    scratch: Vec<u8>,
}

impl Watcher {
    fn new(roots: Vec<String>, exclude: Vec<String>, sink: Sink, stop: Arc<Handle>) -> Watcher {
        let mut co = Coalescer::new(exclude);
        if sink.shared().vault.get().is_some() {
            co.offers = Some(Vec::new());
        }
        Watcher { roots: roots.into_iter().map(Root::new).collect(), co, sink, stop, scratch: Vec::new() }
    }

    fn run(mut self) {
        for i in 0..self.roots.len() {
            if let Err(e) = self.roots[i].open() {
                self.failed(i, e, "Cannot watch");
            }
        }
        self.publish();
        self.sink.shared().files_starting.fetch_sub(1, Relaxed);
        let mut last_prune = Instant::now();
        loop {
            let mut handles: Vec<HANDLE> = vec![self.stop.0];
            let mut which = Vec::new();
            for (i, r) in self.roots.iter().enumerate() {
                if r.pending {
                    handles.push(r.event.0);
                    which.push(i);
                }
            }
            let timeout = if self.co.busy() {
                TICK_MS
            } else if self.roots.iter().any(|r| r.failed.is_some()) {
                RETRY.as_millis() as u32
            } else {
                INFINITE
            };
            let rc = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, timeout) };
            if rc == WAIT_OBJECT_0 || self.sink.stopping() {
                break;
            }
            if rc == WAIT_FAILED {
                std::thread::sleep(Duration::from_millis(TICK_MS as u64));
            }
            let now = Instant::now();
            for i in which {
                if self.roots[i].signaled() {
                    self.completed(i, now);
                }
            }
            for ev in self.co.flush(now, false) {
                self.sink.send(ev);
            }
            if now.duration_since(last_prune) >= Duration::from_secs(5) {
                self.sink.shared().activity.prune(now, Duration::from_secs(30));
                last_prune = now;
            }
            self.retry(now);
        }
        for r in &mut self.roots {
            r.close();
        }
    }

    fn completed(&mut self, i: usize, now: Instant) {
        let time = win::filetime_now();
        let r = &mut self.roots[i];
        match r.result() {
            Ok(0) => {
                let rearm = r.read();
                self.overflow(i);
                if let Err(e) = rearm {
                    self.failed(i, e, "Stopped watching");
                }
            }
            Ok(n) => {
                // Copy, queue the next read at once, then parse: the kernel buffers changes meanwhile.
                copy_bytes(&r.buf, n, &mut self.scratch);
                let extended = r.extended;
                let rearm = r.read();
                let root = r.path.clone();
                let touched = self.co.ingest(&root, &self.scratch, extended, now, time);
                self.sink.shared().activity.touch(touched, now);
                if let (Some(v), Some(offers)) = (self.sink.shared().vault.get(), self.co.offers.as_mut()) {
                    for (path, added) in offers.drain(..) {
                        v.offer(&path, added);
                    }
                }
                if let Err(e) = rearm {
                    self.failed(i, e, "Stopped watching");
                }
            }
            Err(ERROR_NOTIFY_ENUM_DIR) => {
                let rearm = r.read();
                self.overflow(i);
                if let Err(e) = rearm {
                    self.failed(i, e, "Stopped watching");
                }
            }
            Err(ERROR_OPERATION_ABORTED) if self.sink.stopping() => {}
            Err(e) if r.extended && unsupported(e) => {
                r.extended = false;
                if let Err(e) = r.read() {
                    self.failed(i, e, "Stopped watching");
                }
            }
            Err(ERROR_OPERATION_ABORTED) => {
                if let Err(e) = r.read() {
                    self.failed(i, e, "Stopped watching");
                }
            }
            Err(e) => self.failed(i, e, "Stopped watching"),
        }
    }

    fn overflow(&mut self, i: usize) {
        let r = &mut self.roots[i];
        let now = Instant::now();
        if r.overflow_at.is_none_or(|t| now.duration_since(t) >= OVERFLOW_REPORT) {
            let more = if r.overflows > 0 {
                format!(" ({} more since the last warning)", text::plural(r.overflows as u64, "time"))
            } else {
                String::new()
            };
            let msg = format!("Too many changes at once on {}: some were not reported{}", r.path, more);
            r.overflow_at = Some(now);
            r.overflows = 0;
            let path = r.path.clone();
            self.sink.info(&path, msg);
        } else {
            r.overflows += 1;
        }
    }

    fn failed(&mut self, i: usize, e: u32, what: &str) {
        let r = &mut self.roots[i];
        r.error = if r.delete_pending() { "the folder was deleted".to_string() } else { win::error_message(e) };
        r.close();
        r.failed = Some(Instant::now());
        let (path, msg) = (r.path.clone(), format!("{} {}: {}", what, r.path, r.error));
        self.sink.info(&path, msg);
        self.publish();
    }

    fn retry(&mut self, now: Instant) {
        let mut changed = false;
        for i in 0..self.roots.len() {
            let r = &mut self.roots[i];
            if !r.failed.is_some_and(|t| now.duration_since(t) >= RETRY) {
                continue;
            }
            match r.open() {
                Ok(()) => {
                    r.failed = None;
                    r.error.clear();
                    let (path, msg) = (r.path.clone(), format!("Watching {} again", r.path));
                    self.sink.info(&path, msg);
                    changed = true;
                }
                Err(_) => r.failed = Some(now),
            }
        }
        if changed {
            self.publish();
        }
    }

    /// Updates the status of this thread's folders.
    fn publish(&self) {
        if let Ok(mut f) = self.sink.shared().files.lock() {
            for r in &self.roots {
                if let Some(e) = f.iter_mut().find(|(p, _)| *p == r.path) {
                    e.1 = if r.failed.is_some() { r.error.clone() } else { String::new() };
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Raw notifications
// ---------------------------------------------------------------------------------------------

struct Raw {
    action: u32,
    path: String,
    info: Option<FileEntry>,
}

fn u32_at(d: &[u8], i: usize) -> u32 {
    d.get(i..i + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(d: &[u8], i: usize) -> u64 {
    d.get(i..i + 8).and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes)
}

/// Decodes the FILE_NOTIFY_EXTENDED_INFORMATION or FILE_NOTIFY_INFORMATION records of one read.
fn parse(root: &str, data: &[u8], extended: bool) -> Vec<Raw> {
    type Ext = FILE_NOTIFY_EXTENDED_INFORMATION;
    let (len_at, name_at) = if extended {
        (offset_of!(Ext, FileNameLength), offset_of!(Ext, FileName))
    } else {
        (offset_of!(FILE_NOTIFY_INFORMATION, FileNameLength), offset_of!(FILE_NOTIFY_INFORMATION, FileName))
    };
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + name_at <= data.len() {
        let next = u32_at(data, off) as usize;
        let action = u32_at(data, off + 4);
        let name_len = u32_at(data, off + len_at) as usize;
        let start = off + name_at;
        let Some(name) = data.get(start..start + name_len) else { break };
        let units: Vec<u16> = name.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        let path = path_combine(root, &String::from_utf16_lossy(&units));
        let info = extended.then(|| FileEntry {
            name: path_file_name(&path).to_string(),
            size: u64_at(data, off + offset_of!(Ext, FileSize)),
            mtime: u64_at(data, off + offset_of!(Ext, LastModificationTime)),
            ctime: u64_at(data, off + offset_of!(Ext, CreationTime)),
            attr: u32_at(data, off + offset_of!(Ext, FileAttributes)),
            streams: Vec::new(),
            id: 0,
            backdated: 0,
            sec: 0,
        });
        out.push(Raw { action, path, info });
        if next == 0 {
            break;
        }
        off += next;
    }
    out
}

enum Op {
    Added,
    Modified,
    Removed,
    Renamed { from: String, from_info: Option<FileEntry> },
}

struct RawOp {
    op: Op,
    path: String,
    info: Option<FileEntry>,
}

/// Pairs old and new names into renames. An old name without a new one was moved out of the
/// watched folder; a new name without an old one was moved in.
fn ops(raws: Vec<Raw>) -> Vec<RawOp> {
    let mut ops = Vec::with_capacity(raws.len());
    let mut old: Option<Raw> = None;
    let removed = |r: Raw| RawOp { op: Op::Removed, path: r.path, info: r.info };
    for r in raws {
        match r.action {
            FILE_ACTION_RENAMED_OLD_NAME => {
                if let Some(o) = old.replace(r) {
                    ops.push(removed(o));
                }
            }
            FILE_ACTION_RENAMED_NEW_NAME => match old.take() {
                Some(o) => ops.push(RawOp { op: Op::Renamed { from: o.path, from_info: o.info }, path: r.path, info: r.info }),
                None => ops.push(RawOp { op: Op::Added, path: r.path, info: r.info }),
            },
            action => {
                if let Some(o) = old.take() {
                    ops.push(removed(o));
                }
                let op = match action {
                    FILE_ACTION_ADDED => Op::Added,
                    FILE_ACTION_REMOVED => Op::Removed,
                    _ => Op::Modified,
                };
                ops.push(RawOp { op, path: r.path, info: r.info });
            }
        }
    }
    if let Some(o) = old {
        ops.push(removed(o));
    }
    ops
}

// ---------------------------------------------------------------------------------------------
// Coalescer
// ---------------------------------------------------------------------------------------------

fn key(path: &str) -> String {
    path.to_lowercase()
}

/// What happened to one path since its first notification.
struct Entry {
    /// Latest spelling of the path.
    path: String,
    first: Instant,
    last: Instant,
    /// FILETIME of the first notification.
    time: u64,
    count: u32,
    /// Bursts of notifications at least WRITE_GAP apart: about how many times it was written.
    writes: u32,
    /// The path existed before the first notification.
    existed: bool,
    /// The path exists now.
    exists: bool,
    /// The original file was deleted or renamed away, and another one took its name.
    replaced: bool,
    /// The current content arrived by renaming this path.
    moved_from: Option<String>,
    /// The original content left by a rename to this path.
    moved_to: Option<String>,
    /// Content that only passed through this name (renamed in and out, or created and renamed
    /// away): its origin or destination reports it.
    transit: bool,
    /// State before the first notification, when known.
    old: Option<FileEntry>,
    /// Latest state.
    new: Option<FileEntry>,
    is_dir: bool,
}

impl Entry {
    fn due(&self, now: Instant) -> bool {
        now.duration_since(self.last) >= QUIET || self.overdue(now)
    }

    fn overdue(&self, now: Instant) -> bool {
        now.duration_since(self.first) >= MAX_HOLD
    }

    fn set_new(&mut self, info: Option<FileEntry>) {
        if let Some(i) = info {
            self.is_dir = is_dir(&i);
            self.new = Some(i);
        }
    }

    /// A folder created during the window, still being filled.
    fn new_folder(&self) -> bool {
        self.is_dir && !self.existed && self.exists && self.moved_from.is_none()
    }
}

#[derive(PartialEq)]
enum Note {
    None,
    Temporary,
    Replaced,
    RenamedFrom(String),
    ReplacedByRename,
}

/// Counts of a folder reported with its contents.
#[derive(Default)]
struct Group {
    files: u64,
    dirs: u64,
    size: u64,
    children: Vec<String>,
    executables: Vec<String>,
}

/// One event, before it becomes a `Change`.
struct Out {
    kind: LiveKind,
    path: String,
    old_path: Option<String>,
    old: Option<FileEntry>,
    new: Option<FileEntry>,
    is_dir: bool,
    time: u64,
    count: u32,
    note: Note,
    group: Group,
}

impl Out {
    fn of(kind: LiveKind, e: &Entry, note: Note) -> Out {
        Out {
            kind,
            path: e.path.clone(),
            old_path: None,
            old: None,
            new: None,
            is_dir: e.is_dir,
            time: e.time,
            count: e.writes,
            note,
            group: Group::default(),
        }
    }

    fn added(e: Entry) -> Out {
        let note = match &e.moved_from {
            Some(f) => Note::RenamedFrom(f.clone()),
            None => Note::None,
        };
        let mut o = Out::of(LiveKind::Added, &e, note);
        o.new = current(&e);
        o.is_dir |= o.new.as_ref().is_some_and(is_dir);
        o
    }

    fn temporary(e: Entry) -> Out {
        let mut o = Out::of(LiveKind::Deleted, &e, Note::Temporary);
        o.old = e.new.or(e.old);
        o
    }

    fn deleted(e: Entry) -> Out {
        let mut o = Out::of(LiveKind::Deleted, &e, Note::None);
        o.old = e.old;
        o
    }

    fn modified(e: Entry) -> Out {
        let mut o = Out::of(LiveKind::Modified, &e, if e.replaced { Note::Replaced } else { Note::None });
        o.new = current(&e);
        o.old = e.old;
        o
    }

    fn renamed(src: &Entry, dst: &Entry) -> Out {
        let mut o = Out::of(LiveKind::Renamed, dst, if dst.existed { Note::ReplacedByRename } else { Note::None });
        o.old_path = Some(src.path.clone());
        o.old = src.old.clone();
        o.new = current(dst);
        o.is_dir = dst.is_dir || src.is_dir;
        o.time = src.time.min(dst.time);
        o.count = src.writes + dst.writes;
        o
    }

    /// A modification a snapshot comparison would show. A folder's times change whenever its
    /// contents do, and those changes are reported on their own: only its attributes count. A
    /// notification without a visible difference (security, last access) is not reported.
    fn shows_change(&self) -> bool {
        if self.note == Note::Replaced {
            return true;
        }
        match (&self.old, &self.new) {
            (Some(a), Some(b)) if self.is_dir => (a.attr ^ b.attr) & ATTR_MASK != 0,
            _ if self.is_dir => false,
            (Some(a), Some(b)) => a.size != b.size || a.mtime != b.mtime || (a.attr ^ b.attr) & ATTR_MASK != 0,
            // Earlier state unknown: shown as it is now.
            _ => true,
        }
    }

    /// A folder reported with what is inside it.
    fn is_group(&self) -> bool {
        self.is_dir && self.old_path.is_none() && matches!(self.kind, LiveKind::Added | LiveKind::Deleted)
    }

    /// Can `o`, which lies below this folder, be counted in it?
    fn takes(&self, o: &Out) -> bool {
        o.old_path.is_none()
            && match self.kind {
                LiveKind::Added => o.kind == LiveKind::Added && !matches!(o.note, Note::RenamedFrom(_)),
                LiveKind::Deleted => o.kind == LiveKind::Deleted,
                _ => false,
            }
    }

    fn absorb(&mut self, o: Out) {
        let g = &mut self.group;
        self.count = self.count.saturating_add(o.count);
        if o.is_dir {
            g.dirs += 1 + o.group.dirs;
            g.files += o.group.files;
            g.size += o.group.size;
            for c in o.group.children {
                if g.children.len() < GROUP_CHILDREN {
                    g.children.push(c);
                }
            }
            for x in o.group.executables {
                if g.executables.len() < GROUP_EXECUTABLES {
                    g.executables.push(x);
                }
            }
        } else {
            g.files += 1;
            g.size += o.new.as_ref().or(o.old.as_ref()).map_or(0, |f| f.size);
            if rules::is_signable(&o.path) && g.executables.len() < GROUP_EXECUTABLES {
                g.executables.push(o.path.clone());
            }
            if g.children.len() < GROUP_CHILDREN {
                g.children.push(o.path);
            }
        }
    }
}

/// Latest state of an existing path: from the notification, or read from the disk when the file
/// system does not send it.
fn current(e: &Entry) -> Option<FileEntry> {
    if !e.exists {
        return None;
    }
    e.new.clone().or_else(|| file_info(&e.path))
}

pub(crate) struct Coalescer {
    /// By lowercase path.
    entries: HashMap<String, Entry>,
    /// Last known state of files seen earlier, by lowercase path.
    known: HashMap<String, FileEntry>,
    exclude: Vec<String>,
    /// Files that appeared (true) or were written to, for the vault (None: not collected).
    pub(crate) offers: Option<Vec<(String, bool)>>,
}

impl Coalescer {
    pub(crate) fn new(exclude: Vec<String>) -> Coalescer {
        Coalescer { entries: HashMap::new(), known: HashMap::new(), exclude, offers: None }
    }

    /// Changes are waiting to be reported.
    pub(crate) fn busy(&self) -> bool {
        !self.entries.is_empty()
    }

    fn excluded(&self, path: &str) -> bool {
        self.exclude.iter().any(|x| is_under(path, x))
    }

    /// Takes the raw notifications of one read. Returns the executables written (lowercase).
    pub(crate) fn ingest(&mut self, root: &str, data: &[u8], extended: bool, now: Instant, time: u64) -> Vec<String> {
        let mut touched = Vec::new();
        for op in ops(parse(root, data, extended)) {
            let op = match op.op {
                Op::Renamed { from, from_info } => match (self.excluded(&from), self.excluded(&op.path)) {
                    (true, true) => continue,
                    (true, false) => RawOp { op: Op::Added, path: op.path, info: op.info },
                    (false, true) => RawOp { op: Op::Removed, path: from, info: from_info },
                    (false, false) => RawOp { op: Op::Renamed { from, from_info }, path: op.path, info: op.info },
                },
                _ if self.excluded(&op.path) => continue,
                _ => op,
            };
            if !matches!(op.op, Op::Removed) && rules::is_signable(&op.path) {
                touched.push(key(&op.path));
            }
            if let Some(offers) = &mut self.offers {
                let is_dir = op.info.as_ref().is_some_and(|f| f.attr & FILE_ATTRIBUTE_DIRECTORY != 0);
                match op.op {
                    _ if is_dir => {}
                    Op::Added | Op::Renamed { .. } => offers.push((op.path.clone(), true)),
                    Op::Modified => offers.push((op.path.clone(), false)),
                    Op::Removed => {}
                }
            }
            self.apply(op, now, time);
        }
        touched
    }

    /// The entry of a path, created at its first notification.
    fn touch(&mut self, path: &str, now: Instant, time: u64, existed: bool) -> &mut Entry {
        let known = &self.known;
        let e = self.entries.entry(key(path)).or_insert_with_key(|k| {
            let old = if existed { known.get(k).cloned() } else { None };
            let is_dir = old.as_ref().is_some_and(is_dir);
            Entry {
                path: path.to_string(),
                first: now,
                last: now,
                time,
                count: 0,
                writes: 0,
                existed,
                exists: existed,
                replaced: false,
                moved_from: None,
                moved_to: None,
                transit: false,
                old,
                new: None,
                is_dir,
            }
        });
        if e.count == 0 || now.duration_since(e.last) >= WRITE_GAP {
            e.writes = e.writes.saturating_add(1);
        }
        e.last = now;
        e.count = e.count.saturating_add(1);
        if e.path != path {
            e.path = path.to_string();
        }
        e
    }

    fn apply(&mut self, op: RawOp, now: Instant, time: u64) {
        match op.op {
            Op::Added => {
                let e = self.touch(&op.path, now, time, false);
                if !e.exists && e.existed {
                    e.replaced = true;
                }
                e.exists = true;
                e.transit = false;
                e.moved_from = None;
                e.set_new(op.info);
            }
            Op::Modified => {
                let e = self.touch(&op.path, now, time, true);
                if !e.exists {
                    e.exists = true;
                    e.replaced |= e.existed;
                }
                e.set_new(op.info);
            }
            Op::Removed => {
                let e = self.touch(&op.path, now, time, true);
                if e.count == 1 && e.old.is_none() {
                    // First notification: the file as it was
                    e.old = op.info.clone();
                }
                if op.info.as_ref().is_some_and(is_dir) {
                    e.is_dir = true;
                }
                if e.moved_from.take().is_some() {
                    e.transit = true;
                }
                e.exists = false;
                e.new = None;
            }
            Op::Renamed { from, from_info } => {
                let (origin, was_dir) = {
                    let s = self.touch(&from, now, time, true);
                    if s.count == 1 && s.old.is_none() {
                        s.old = from_info.clone();
                    }
                    // Where the content that moves comes from
                    let origin = if !s.exists {
                        None
                    } else if let Some(f) = s.moved_from.take() {
                        Some(f)
                    } else if s.existed && !s.replaced {
                        Some(s.path.clone())
                    } else {
                        None // created during the window
                    };
                    if origin.as_deref().is_some_and(|o| name_eq(o, &s.path)) {
                        s.moved_to = Some(op.path.clone());
                    } else {
                        s.transit = true;
                    }
                    s.exists = false;
                    s.new = None;
                    (origin, s.is_dir || from_info.as_ref().is_some_and(is_dir))
                };
                if let Some(o) = &origin {
                    if !name_eq(o, &from) {
                        if let Some(src) = self.entries.get_mut(&key(o)) {
                            src.moved_to = Some(op.path.clone());
                        }
                    }
                }
                let t = self.touch(&op.path, now, time, false);
                t.replaced |= t.existed;
                t.exists = true;
                t.transit = false;
                t.moved_from = origin;
                t.is_dir = was_dir;
                t.set_new(op.info);
            }
        }
    }

    fn remember(&mut self, e: &Entry) {
        let k = key(&e.path);
        match (&e.new, e.exists) {
            (Some(n), true) => {
                if self.known.len() >= KNOWN_MAX {
                    self.known.clear();
                }
                self.known.insert(k, n.clone());
            }
            (_, false) => {
                self.known.remove(&k);
            }
            _ => {}
        }
    }

    /// A due entry waits for the new folder it lies in, and a deleted one for the folder being
    /// emptied around it, so that they are reported together.
    fn waits_for_folder(&self, k: &str, now: Instant) -> bool {
        let Some(e) = self.entries.get(k) else { return false };
        if e.overdue(now) {
            return false;
        }
        let deleted = e.existed && !e.exists;
        let mut p = path_parent(k);
        while !p.is_empty() {
            if self.entries.get(p).is_some_and(|a| !a.due(now) && (a.new_folder() || (deleted && a.is_dir))) {
                return true;
            }
            p = path_parent(p);
        }
        false
    }

    /// Events for the paths that are quiet, or held too long (all of them when `all`).
    pub(crate) fn flush(&mut self, now: Instant, all: bool) -> Vec<LiveEvent> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        let mut due: Vec<String> = self.entries.iter().filter(|(_, e)| all || e.due(now)).map(|(k, _)| k.clone()).collect();
        if !all {
            due.retain(|k| !self.waits_for_folder(k, now));
        }
        if due.is_empty() {
            return Vec::new();
        }
        due.sort_by(|a, b| path_cmp(a, b));
        let mut outs = Vec::new();
        for k in due {
            if let Some(e) = self.entries.remove(&k) {
                self.finish(e, &mut outs);
            }
        }
        self.group(outs).into_iter().map(event).collect()
    }

    /// Decides what an entry amounts to.
    fn finish(&mut self, e: Entry, outs: &mut Vec<Out>) {
        // Renamed, seen from the new name
        if e.exists {
            if let Some(src) = e.moved_from.as_deref().and_then(|f| self.take_source(f, &e.path)) {
                outs.push(Out::renamed(&src, &e));
                self.known.remove(&key(&src.path));
                self.remember(&e);
                self.rest_of_source(src, outs);
                return;
            }
        }
        // Renamed, seen from the old name
        if let Some(dst) = e.moved_to.as_deref().and_then(|t| self.take_target(t, &e.path)) {
            outs.push(Out::renamed(&e, &dst));
            self.known.remove(&key(&e.path));
            self.remember(&dst);
            self.rest_of_source(e, outs);
            return;
        }
        self.remember(&e);
        match (e.existed, e.exists) {
            (false, true) => outs.push(Out::added(e)),
            (false, false) => {
                if !e.transit {
                    outs.push(Out::temporary(e));
                }
            }
            (true, false) => outs.push(Out::deleted(e)),
            (true, true) => {
                let o = Out::modified(e);
                if o.shows_change() {
                    outs.push(o);
                }
            }
        }
    }

    /// The entry of `src` if its original content went to `dst`.
    fn take_source(&mut self, src: &str, dst: &str) -> Option<Entry> {
        let k = key(src);
        let pair = self.entries.get(&k).is_some_and(|s| s.moved_to.as_deref().is_some_and(|t| name_eq(t, dst)));
        if pair {
            self.entries.remove(&k)
        } else {
            None
        }
    }

    /// The entry of `dst` if it holds the original content of `src`.
    fn take_target(&mut self, dst: &str, src: &str) -> Option<Entry> {
        let k = key(dst);
        let pair = self
            .entries
            .get(&k)
            .is_some_and(|t| t.exists && t.moved_from.as_deref().is_some_and(|f| name_eq(f, src)));
        if pair {
            self.entries.remove(&k)
        } else {
            None
        }
    }

    /// After a rename, a new file may have taken the old name (log rotation).
    fn rest_of_source(&mut self, mut s: Entry, outs: &mut Vec<Out>) {
        if s.exists {
            s.existed = false;
            s.moved_to = None;
            s.replaced = false;
            s.old = None;
            self.remember(&s);
            outs.push(Out::added(s));
        }
    }

    /// Reports new and deleted folders once, with what they contain.
    fn group(&mut self, mut outs: Vec<Out>) -> Vec<Out> {
        if !outs.iter().any(Out::is_group) {
            return outs;
        }
        outs.sort_by(|a, b| path_cmp(&a.path, &b.path));
        // A deleted path with deleted paths below it was a folder, even if the notification did not say so.
        for i in 1..outs.len() {
            let (head, tail) = outs.split_at_mut(i);
            let (a, b) = (&mut head[i - 1], &tail[0]);
            if a.kind == LiveKind::Deleted && b.kind == LiveKind::Deleted && b.path.len() > a.path.len() && is_under(&b.path, &a.path) {
                a.is_dir = true;
            }
        }
        let mut res: Vec<Out> = Vec::with_capacity(outs.len());
        let mut open: Vec<usize> = Vec::new();
        for o in outs {
            while let Some(&g) = open.last() {
                if is_under(&o.path, &res[g].path) && o.path.len() > res[g].path.len() {
                    break;
                }
                open.pop();
            }
            if let Some(&g) = open.last() {
                if res[g].takes(&o) {
                    res[g].absorb(o);
                    continue;
                }
            }
            let starts = o.is_group();
            res.push(o);
            if starts {
                open.push(res.len() - 1);
            }
        }
        // What is below these folders and still settling joins them now.
        for g in res.iter_mut().filter(|o| o.is_group()) {
            self.absorb_pending(g);
        }
        res
    }

    fn absorb_pending(&mut self, g: &mut Out) {
        let prefix = format!("{}\\", key(&g.path).trim_end_matches('\\'));
        let added = g.kind == LiveKind::Added;
        let mut keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(k, e)| {
                k.starts_with(&prefix)
                    && e.moved_from.is_none()
                    && if added { !e.existed && e.exists } else { !e.exists && e.moved_to.is_none() && !e.transit }
            })
            .map(|(k, _)| k.clone())
            .collect();
        keys.sort_by(|a, b| path_cmp(a, b));
        for k in keys {
            if let Some(e) = self.entries.remove(&k) {
                self.remember(&e);
                let o = if added {
                    Out::added(e)
                } else if e.existed {
                    Out::deleted(e)
                } else {
                    Out::temporary(e)
                };
                g.absorb(o);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

fn entry_text(f: Option<&FileEntry>) -> String {
    match f {
        Some(f) if is_dir(f) => text::filetime(f.mtime),
        Some(f) => format!("{}  ·  {}", text::size(f.size), text::filetime(f.mtime)),
        None => String::new(),
    }
}

/// Size, time and attribute differences, as the snapshot comparison shows them.
fn file_props(a: &FileEntry, b: &FileEntry, props: &mut Vec<PropDiff>) {
    if a.size != b.size && !is_dir(b) {
        props.push(PropDiff { name: "Size".into(), before: text::size(a.size), after: text::size(b.size) });
    }
    if a.mtime != b.mtime {
        props.push(PropDiff { name: "Modified".into(), before: text::filetime(a.mtime), after: text::filetime(b.mtime) });
    }
    if (a.attr ^ b.attr) & ATTR_MASK != 0 {
        props.push(PropDiff { name: "Attributes".into(), before: text::attr(a.attr), after: text::attr(b.attr) });
    }
}

/// Names shown for a rename: just the names in the same folder, full paths otherwise.
fn rename_names(old: &str, new: &str) -> (String, String) {
    if name_eq(path_parent(old), path_parent(new)) {
        (path_file_name(old).to_string(), path_file_name(new).to_string())
    } else {
        (old.to_string(), new.to_string())
    }
}

fn event(o: Out) -> LiveEvent {
    let kind = match o.kind {
        LiveKind::Added => ChangeKind::Added,
        LiveKind::Deleted => ChangeKind::Deleted,
        _ => ChangeKind::Modified,
    };
    let group = o.is_group();
    let mut c = Change::new("files", kind, o.path.clone());
    c.is_dir = o.is_dir;
    match o.kind {
        LiveKind::Renamed => {
            let old_path = o.old_path.clone().unwrap_or_default();
            let (before, after) = rename_names(&old_path, &o.path);
            c.summary = format!("renamed from {}", before);
            c.old_path = old_path.clone();
            if o.note == Note::ReplacedByRename {
                c.summary.push_str(", replacing the previous file");
            }
            c.props.push(PropDiff { name: "Name".into(), before, after });
            if let (Some(a), Some(b)) = (&o.old, &o.new) {
                file_props(a, b, &mut c.props);
            }
        }
        LiveKind::Modified => {
            if let (Some(a), Some(b)) = (&o.old, &o.new) {
                file_props(a, b, &mut c.props);
            }
            c.summary = if !c.props.is_empty() {
                c.props.iter().map(|x| format!("{} → {}", x.before, x.after)).collect::<Vec<_>>().join("  ·  ")
            } else if o.is_dir {
                "attributes, times or permissions changed".to_string()
            } else {
                entry_text(o.new.as_ref())
            };
            if o.note == Note::Replaced {
                c.summary = format!("replaced  ·  {}", c.summary);
            }
        }
        LiveKind::Added => {
            c.summary = entry_text(o.new.as_ref());
            if let Note::RenamedFrom(f) = &o.note {
                c.summary = format!("{}  ·  renamed from {}", c.summary, f);
            }
        }
        _ => {
            c.summary = if o.note == Note::Temporary {
                "temporary file (created and deleted)".to_string()
            } else {
                entry_text(o.old.as_ref())
            };
        }
    }
    if group {
        c.file_count = o.group.files;
        c.dir_count = o.group.dirs;
        c.total_size = o.group.size;
        c.children = o.group.children;
        c.executables = o.group.executables;
    }
    c.old_file = o.old;
    c.new_file = o.new;
    c.noise = o.note == Note::Temporary || rules::is_file_noise(&c.path);
    if c.kind != ChangeKind::Deleted {
        if let Some(r) = rules::file_sensitivity(&c.path, c.is_dir) {
            c.add_reason(r);
        }
    }
    if group {
        c.summary = text::group_summary(&c);
    }
    // Repeated writes are worth counting; the notifications of one creation, deletion or rename
    // (a folder's contents included) are not
    let count = if o.kind == LiveKind::Modified { o.count.max(1) } else { 1 };
    LiveEvent { time: o.time, kind: o.kind, change: c, count }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(co: &mut Coalescer, list: &[(u32, &str)]) {
        let raws = list
            .iter()
            .map(|(a, p)| Raw {
                action: *a,
                path: p.to_string(),
                info: Some(FileEntry { name: path_file_name(p).into(), size: 10, attr: 0x20, ..Default::default() }),
            })
            .collect();
        let now = Instant::now() - Duration::from_secs(5);
        for op in ops(raws) {
            co.apply(op, now, 1);
        }
    }

    fn run(list: &[(u32, &str)]) -> Vec<String> {
        let mut co = Coalescer::new(Vec::new());
        feed(&mut co, list);
        let mut v: Vec<String> = co
            .flush(Instant::now(), false)
            .iter()
            .map(|e| format!("{:?} {}{}", e.kind, e.change.path, if e.change.noise { " noise" } else { "" }))
            .collect();
        v.sort();
        v
    }

    const A: u32 = FILE_ACTION_ADDED;
    const R: u32 = FILE_ACTION_REMOVED;
    const M: u32 = 3;
    const O: u32 = FILE_ACTION_RENAMED_OLD_NAME;
    const N: u32 = FILE_ACTION_RENAMED_NEW_NAME;

    #[test]
    fn coalescing() {
        assert_eq!(run(&[(A, r"C:\T\a"), (M, r"C:\T\a"), (M, r"C:\T\a")]), vec![r"Added C:\T\a"]);
        assert_eq!(run(&[(A, r"C:\T\a"), (R, r"C:\T\a")]), vec![r"Deleted C:\T\a noise"]);
        assert_eq!(run(&[(O, r"C:\T\a"), (N, r"C:\T\b")]), vec![r"Renamed C:\T\b"]);
        // Saved through a temporary file
        assert_eq!(
            run(&[(A, r"C:\T\t1"), (O, r"C:\T\doc"), (N, r"C:\T\t2"), (O, r"C:\T\t1"), (N, r"C:\T\doc"), (R, r"C:\T\t2")]),
            vec![r"Modified C:\T\doc"]
        );
        // Log rotation
        assert_eq!(run(&[(O, r"C:\T\l"), (N, r"C:\T\l.1"), (A, r"C:\T\l")]), vec![r"Added C:\T\l", r"Renamed C:\T\l.1"]);
        // Created, then renamed: only the final name
        assert_eq!(run(&[(A, r"C:\T\x.tmp"), (O, r"C:\T\x.tmp"), (N, r"C:\T\x.exe")]), vec![r"Added C:\T\x.exe"]);
        // Renamed twice
        assert_eq!(run(&[(O, r"C:\T\a"), (N, r"C:\T\b"), (O, r"C:\T\b"), (N, r"C:\T\c")]), vec![r"Renamed C:\T\c"]);
        // Moved out of the watched folder
        assert_eq!(run(&[(O, r"C:\T\a")]), vec![r"Deleted C:\T\a"]);
    }

    #[test]
    fn folders() {
        let mut co = Coalescer::new(Vec::new());
        let raws = vec![
            Raw { action: A, path: r"C:\T\D".into(), info: Some(FileEntry { attr: 0x10, ..Default::default() }) },
            Raw { action: A, path: r"C:\T\D\a.exe".into(), info: Some(FileEntry { size: 5, attr: 0x20, ..Default::default() }) },
            Raw { action: A, path: r"C:\T\D\S".into(), info: Some(FileEntry { attr: 0x10, ..Default::default() }) },
            Raw { action: A, path: r"C:\T\D\S\b".into(), info: Some(FileEntry { size: 7, attr: 0x20, ..Default::default() }) },
            Raw { action: M, path: r"C:\T".into(), info: Some(FileEntry { attr: 0x10, ..Default::default() }) },
        ];
        let then = Instant::now() - Duration::from_secs(5);
        for op in ops(raws) {
            co.apply(op, then, 1);
        }
        let ev = co.flush(Instant::now(), false);
        assert_eq!(ev.len(), 1, "{:?}", ev.iter().map(|e| &e.change.path).collect::<Vec<_>>());
        let c = &ev[0].change;
        assert_eq!((c.path.as_str(), c.file_count, c.dir_count, c.total_size), (r"C:\T\D", 2, 1, 12));
        assert_eq!(c.executables, vec![r"C:\T\D\a.exe".to_string()]);
    }

    #[test]
    fn excluded() {
        let mut co = Coalescer::new(vec![r"C:\T\X".into()]);
        let raws = vec![Raw { action: A, path: r"C:\T\X\a".into(), info: None }];
        for op in ops(raws) {
            if !co.excluded(&op.path) {
                co.apply(op, Instant::now(), 1);
            }
        }
        assert!(!co.busy());
    }
}
