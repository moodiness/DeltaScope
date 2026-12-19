//! The DLLs and drivers loaded while the live monitor watches, and by which process (what Sysmon
//! calls image loads), and the threads that a process starts in another one (code injection).
//!
//! As administrator only: the event trace tells of every image Windows maps into a process or
//! into the kernel, and of every thread started (etw.rs, Kernel-Process events 5 and 3). Each
//! process keeps each image once; the most recent MAX_KEPT loads are kept.
//!
//! Points of interest, each path once while watching: a driver loaded into the kernel; a DLL
//! loaded from a folder writable without administrator rights; a DLL that has the name of a
//! Windows DLL (one in System32), loaded from a folder outside Windows (DLL side-loading: a
//! signed program made to load a planted DLL). A thread started by a process in another one is
//! a point of interest too, except the first thread of a new process, the threads Windows starts
//! that way on its own (WINDOWS_CREATORS) and DeltaScope's own.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::model::path_parent;
use crate::win;

/// Loads kept, the most recent.
pub const MAX_KEPT: usize = 200_000;
/// Distinct paths remembered (to report each one once); the list starts again beyond.
const MAX_PATHS: usize = 100_000;
/// Pairs of processes whose remote threads were reported (each pair once); the list starts
/// again beyond.
const MAX_THREAD_PAIRS: usize = 10_000;
/// New processes waiting for their first thread, at most (a process whose first thread never
/// comes in the trace is forgotten when there are more).
const MAX_FRESH: usize = 10_000;

/// Why a DLL loaded from a folder writable without administrator rights deserves a look (the
/// words of the "Loaded DLLs" category, so that both read the same).
pub const WRITABLE_REASON: &str = "DLL loaded from a folder that is writable without administrator rights";
/// Why a DLL with the name of a Windows DLL, loaded from elsewhere, deserves a look.
pub const SIDE_LOADING_REASON: &str =
    "DLL with the name of a Windows DLL, loaded from another folder (DLL side-loading: a program made to load a planted DLL)";
/// Why a driver loaded deserves a look (the words of the "Loaded kernel drivers" category).
pub const DRIVER_REASON: &str = "Driver loaded into the kernel";
/// Why a thread started by another process deserves a look.
pub const THREAD_REASON: &str = "Thread started by another program (a way to run code inside another program: code injection)";

/// Windows DLLs that programs commonly bring along in their own folder: the C and C++ runtimes,
/// the API sets, DirectX shader compilers, Vulkan and the debugging library. Lower case; a
/// trailing "*" matches any end.
const REDISTRIBUTED: &[&str] = &[
    "msvcp*", "msvcr*", "vcruntime*", "vccorlib*", "concrt*", "vcomp*", "mfc*", "ucrtbase*", "api-ms-win-*", "ext-ms-win-*",
    "d3dcompiler_*", "d3d12core.dll", "d3d12sdklayers.dll", "dxcompiler.dll", "dxil.dll", "vulkan-1.dll", "dbghelp.dll",
    "dbgcore.dll", "symsrv.dll", "srcsrv.dll",
];

/// Programs of Windows that start threads in other processes on their own, by file name (lower
/// case), when they run from System32: the console's control handlers (Ctrl+C, closing the
/// window) are threads that csrss.exe starts in each console program.
const WINDOWS_CREATORS: &[&str] = &["csrss.exe"];

/// A DLL or driver loaded.
#[derive(Clone, Debug)]
pub struct Load {
    /// Process that loaded it; 0 for a driver loaded into the kernel.
    pub pid: u32,
    /// Its program ("System" for the kernel).
    pub program: Arc<str>,
    /// Full path of the DLL or driver.
    pub path: Arc<str>,
    /// FILETIME (UTC) of the load.
    pub time: u64,
    /// Where the image is in the process's memory, and its size in bytes.
    pub base: u64,
    pub size: u64,
    /// A driver, loaded into the kernel.
    pub driver: bool,
    /// Why it deserves a look, when it does.
    pub reason: Option<&'static str>,
    /// The instance of the process (process numbers are reused).
    generation: u32,
}

/// What `LoadLog::add` found out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Added {
    /// The process had not loaded this image yet.
    pub new: bool,
    /// The first load of this path while watching (by any process).
    pub first: bool,
    /// Why it deserves a look, when it does.
    pub reason: Option<&'static str>,
}

#[derive(Default)]
struct Inner {
    list: VecDeque<Load>,
    /// (process, generation, path as interned) of the loads in `list`
    keys: HashSet<(u32, u32, usize)>,
    /// Upper-case path → the path and why it deserves a look
    paths: HashMap<Box<str>, (Arc<str>, Option<&'static str>)>,
    /// Instance of each process number, raised when a process starts
    generations: HashMap<u32, u32>,
    version: u64,
    dropped: u64,
}

pub struct LoadLog {
    inner: Mutex<Inner>,
}

impl LoadLog {
    pub fn new() -> Arc<LoadLog> {
        Arc::new(LoadLog { inner: Mutex::new(Inner::default()) })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn version(&self) -> u64 {
        self.lock().version
    }

    pub fn len(&self) -> usize {
        self.lock().list.len()
    }

    /// Loads forgotten because there were too many.
    pub fn dropped(&self) -> u64 {
        self.lock().dropped
    }

    /// The loads, oldest first.
    pub fn list(&self) -> Vec<Load> {
        self.lock().list.iter().cloned().collect()
    }

    /// A process started: what an earlier process of the same number loaded is not its own.
    pub fn process_started(&self, pid: u32) {
        *self.lock().generations.entry(pid).or_default() += 1;
    }

    /// An image loaded. `reason` tells why its path deserves a look; it is asked once per path.
    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &self,
        pid: u32,
        program: &Arc<str>,
        path: &str,
        base: u64,
        size: u64,
        time: u64,
        driver: bool,
        reason: impl FnOnce(&str) -> Option<&'static str>,
    ) -> Added {
        let mut i = self.lock();
        let upper = path.to_uppercase();
        let (interned, why, first) = match i.paths.get(upper.as_str()) {
            Some((p, r)) => (p.clone(), *r, false),
            None => {
                if i.paths.len() >= MAX_PATHS {
                    i.paths.clear();
                }
                let p: Arc<str> = Arc::from(path);
                let r = reason(path);
                i.paths.insert(upper.into_boxed_str(), (p.clone(), r));
                (p, r, true)
            }
        };
        let generation = i.generations.get(&pid).copied().unwrap_or(0);
        let key = (pid, generation, Arc::as_ptr(&interned) as *const u8 as usize);
        if !i.keys.insert(key) {
            return Added { new: false, first, reason: why };
        }
        i.list.push_back(Load { pid, program: program.clone(), path: interned, time, base, size, driver, reason: why, generation });
        if i.list.len() > MAX_KEPT {
            if let Some(old) = i.list.pop_front() {
                let k = (old.pid, old.generation, Arc::as_ptr(&old.path) as *const u8 as usize);
                i.keys.remove(&k);
            }
            i.dropped += 1;
        }
        i.version += 1;
        Added { new: true, first, reason: why }
    }

    /// The image of this process that holds `address`: a DLL, or the program itself.
    pub fn module_at(&self, pid: u32, address: u64) -> Option<Arc<str>> {
        let i = self.lock();
        let generation = i.generations.get(&pid).copied().unwrap_or(0);
        i.list
            .iter()
            .rev()
            .find(|l| l.pid == pid && l.generation == generation && address >= l.base && address - l.base < l.size)
            .map(|l| l.path.clone())
    }
}

/// The file names of the DLLs in System32, lower case.
pub fn windows_dll_names() -> HashSet<Box<str>> {
    let mut out = HashSet::new();
    let dir = format!(r"{}\System32", win::windows_dir());
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            if name.ends_with(".dll") {
                out.insert(name.into_boxed_str());
            }
        }
    }
    out
}

fn matches_name(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == pattern,
    }
}

/// Why a DLL loaded from `path` deserves a look: a folder writable without administrator rights,
/// or the name of a Windows DLL (in `windows_dlls`, lower case) outside the Windows folder.
/// Programs (.exe) are left out: the processes started tell of them.
pub fn dll_reason(path: &str, windows_dlls: &HashSet<Box<str>>) -> Option<&'static str> {
    let name = crate::etw::file_name(path).to_lowercase();
    if name.ends_with(".exe") || !path.contains('\\') || crate::rules::is_under_windows(path) {
        return None;
    }
    if crate::rules::in_user_writable(path) {
        return Some(WRITABLE_REASON);
    }
    if windows_dlls.contains(name.as_str()) && !REDISTRIBUTED.iter().any(|p| matches_name(p, &name)) {
        return Some(SIDE_LOADING_REASON);
    }
    None
}

/// Tells which of the threads started across processes deserve a look. Lives on the trace's
/// thread.
#[derive(Default)]
pub struct ThreadFilter {
    /// Processes started whose first thread has not come yet
    fresh: HashSet<u32>,
    /// Processes whose first thread came before the event of their start (the trace's buffers
    /// are per processor: events of different processors can come out of order)
    early: HashSet<u32>,
    /// (creator, target) already reported
    reported: HashSet<(u32, u32)>,
}

impl ThreadFilter {
    /// A process started.
    pub fn process_started(&mut self, pid: u32) {
        if self.early.remove(&pid) {
            return;
        }
        if self.fresh.len() >= MAX_FRESH {
            self.fresh.clear();
        }
        self.fresh.insert(pid);
        self.reported.retain(|&(_, t)| t != pid);
    }

    /// A thread of `target` started by `creator`, another process. `target_known`: the trace
    /// knows the target (it was running when the trace started, or its start was seen). True
    /// when it deserves a look: not the first thread of a new process, nor started by System,
    /// by DeltaScope (`own`) or by Windows on its own (`creator_image`), and the first between
    /// these two processes.
    pub fn deserves_a_look(&mut self, creator: u32, target: u32, own: u32, creator_image: &str, target_known: bool) -> bool {
        if creator == target || creator <= crate::etw::SYSTEM_PID || target <= crate::etw::SYSTEM_PID {
            return false;
        }
        // The first thread of a new process: started by its parent (or, for a program run as
        // administrator, by the service that asked for consent)
        if self.fresh.remove(&target) || creator == own {
            return false;
        }
        if !target_known {
            if self.early.len() >= MAX_FRESH {
                self.early.clear();
            }
            self.early.insert(target);
            return false;
        }
        if is_windows_creator(creator_image) {
            return false;
        }
        if self.reported.len() >= MAX_THREAD_PAIRS {
            self.reported.clear();
        }
        self.reported.insert((creator, target))
    }
}

/// A program of Windows that starts threads in other processes on its own.
pub fn is_windows_creator(image: &str) -> bool {
    let name = crate::etw::file_name(image).to_lowercase();
    WINDOWS_CREATORS.contains(&name.as_str()) && path_parent(image).eq_ignore_ascii_case(&format!(r"{}\System32", win::windows_dir()))
}

/// The module of a running process that holds `address`, read from the process itself (for the
/// processes that were running before the trace started).
pub fn module_of(pid: u32, address: u64) -> Option<String> {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
    };
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return None;
        }
        let mut me: MODULEENTRY32W = zeroed();
        me.dwSize = size_of::<MODULEENTRY32W>() as u32;
        let mut found = None;
        let mut ok = Module32FirstW(snap, &mut me) != 0;
        while ok {
            let base = me.modBaseAddr as u64;
            if address >= base && address - base < me.modBaseSize as u64 {
                found = Some(win::from_wide(&me.szExePath));
                break;
            }
            ok = Module32NextW(snap, &mut me) != 0;
        }
        CloseHandle(snap);
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each process keeps each image once; a new process of the same number starts afresh; the
    /// reason is asked once per path; the module of an address is found.
    #[test]
    fn loads_are_kept_once_per_process() {
        let log = LoadLog::new();
        let app: Arc<str> = Arc::from(r"C:\App\app.exe");
        let asked = std::cell::Cell::new(0);
        let add = |pid: u32, path: &str, base: u64| {
            log.add(pid, &app, path, base, 0x1000, 1, false, |_| {
                asked.set(asked.get() + 1);
                Some(WRITABLE_REASON)
            })
        };
        let a = add(10, r"C:\App\x.dll", 0x10000);
        assert_eq!(a, Added { new: true, first: true, reason: Some(WRITABLE_REASON) });
        // The same DLL again in the same process; then in another process, written differently
        assert!(!add(10, r"C:\App\x.dll", 0x10000).new);
        let b = add(11, r"c:\app\X.DLL", 0x20000);
        assert!(b.new && !b.first && b.reason == Some(WRITABLE_REASON));
        assert_eq!(asked.get(), 1);
        // Process 10 ends and its number is reused
        log.process_started(10);
        assert!(add(10, r"C:\App\x.dll", 0x30000).new);
        assert_eq!(log.len(), 3);
        assert_eq!(log.module_at(10, 0x30800).as_deref(), Some(r"C:\App\x.dll"));
        assert_eq!(log.module_at(10, 0x10800), None, "the earlier process's DLL");
        assert_eq!(log.module_at(11, 0x21000), None, "past the end");
    }

    #[test]
    fn loads_are_capped() {
        let log = LoadLog::new();
        let app: Arc<str> = Arc::from("app.exe");
        for i in 0..MAX_KEPT + 10 {
            log.add(1, &app, &format!(r"C:\d\{}.dll", i), 0, 0, 0, false, |_| None);
        }
        assert_eq!(log.len(), MAX_KEPT);
        assert_eq!(log.dropped(), 10);
        // A forgotten load can be added again
        assert!(log.add(1, &app, r"C:\d\0.dll", 0, 0, 0, false, |_| None).new);
    }

    /// Side-loading: the name of a Windows DLL outside the Windows folder, except the runtimes
    /// programs bring along; writable folders first.
    #[test]
    fn side_loading_names() {
        let names: HashSet<Box<str>> = ["version.dll", "msvcp140.dll", "dbghelp.dll", "api-ms-win-core-file-l1-1-0.dll", "uxtheme.dll"]
            .iter()
            .map(|s| Box::from(*s))
            .collect();
        let win = win::windows_dir();
        assert_eq!(dll_reason(r"C:\Program Files\Vendor\VERSION.dll", &names), Some(SIDE_LOADING_REASON));
        assert_eq!(dll_reason(r"D:\Tools\uxtheme.dll", &names), Some(SIDE_LOADING_REASON));
        assert_eq!(dll_reason(r"C:\Program Files\Vendor\msvcp140.dll", &names), None);
        assert_eq!(dll_reason(r"C:\Program Files\Vendor\dbghelp.dll", &names), None);
        assert_eq!(dll_reason(r"C:\Program Files\Vendor\api-ms-win-core-file-l1-1-0.dll", &names), None);
        assert_eq!(dll_reason(r"C:\Program Files\Vendor\own.dll", &names), None);
        assert_eq!(dll_reason(&format!(r"{}\SysWOW64\version.dll", win), &names), None);
        assert_eq!(dll_reason(&format!(r"{}\WinSxS\x\version.dll", win), &names), None);
        assert_eq!(dll_reason(r"C:\Users\Bob\AppData\Local\Temp\x\version.dll", &names), Some(WRITABLE_REASON));
        assert_eq!(dll_reason(r"C:\Users\Bob\Downloads\tool.exe", &names), None);
        assert_eq!(dll_reason("version.dll", &names), None);
    }

    /// The first thread of a new process, Windows' own threads, System, DeltaScope, and a pair
    /// reported already are left out.
    #[test]
    fn remote_threads() {
        let csrss = format!(r"{}\System32\csrss.exe", win::windows_dir());
        let mut f = ThreadFilter::default();
        let own = 77;
        // A new process: its first thread is started by its parent, then its own threads
        f.process_started(100);
        assert!(!f.deserves_a_look(50, 100, own, r"C:\App\parent.exe", true));
        // Then another program starts one: reported once
        assert!(f.deserves_a_look(60, 100, own, r"C:\Evil\inject.exe", true));
        assert!(!f.deserves_a_look(60, 100, own, r"C:\Evil\inject.exe", true));
        // The same pair again once the target's number is reused
        f.process_started(100);
        assert!(!f.deserves_a_look(50, 100, own, r"C:\App\parent.exe", true));
        assert!(f.deserves_a_look(60, 100, own, r"C:\Evil\inject.exe", true));
        // Same process, System, DeltaScope
        assert!(!f.deserves_a_look(100, 100, own, r"C:\App\app.exe", true));
        assert!(!f.deserves_a_look(4, 100, own, "System", true));
        assert!(!f.deserves_a_look(60, 4, own, r"C:\Evil\inject.exe", true));
        assert!(!f.deserves_a_look(own, 100, own, r"C:\DeltaScope.exe", true));
        // The console's control handlers; a csrss.exe elsewhere is not Windows'
        assert!(!f.deserves_a_look(500, 101, own, &csrss, true));
        assert!(f.deserves_a_look(501, 101, own, r"C:\Users\Bob\csrss.exe", true));
        // A program DeltaScope started: its first thread is DeltaScope's, then another program's
        f.process_started(300);
        assert!(!f.deserves_a_look(own, 300, own, r"C:\DeltaScope.exe", true));
        assert!(f.deserves_a_look(60, 300, own, r"C:\Evil\inject.exe", true));
        // The first thread came before the start of its process
        assert!(!f.deserves_a_look(50, 200, own, r"C:\App\parent.exe", false));
        f.process_started(200);
        assert!(f.deserves_a_look(60, 200, own, r"C:\Evil\inject.exe", true));
    }
}
