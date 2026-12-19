//! The processes started while the live monitor watches, one by one, with their command lines and
//! their parents: what Sysmon calls process creation events.
//!
//! As administrator the event trace tells of every process the moment it starts (etw.rs), and a
//! kernel trace gives the command line of each, even of the processes that end at once. Without
//! administrator rights the list of processes is read twice a second: a process that ends sooner
//! is missed, and the command lines of other accounts' processes cannot be read.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use crossbeam_channel::{Receiver, RecvTimeoutError};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

use crate::win;

/// Process starts kept, the most recent.
pub const MAX_KEPT: usize = 100_000;
/// How far apart the start of a process and its command line from the kernel trace may be.
const SAME_START: u64 = 10 * 10_000_000;
const POLL: Duration = Duration::from_millis(500);

/// A process started while watching.
#[derive(Clone, Debug, Default)]
pub struct Started {
    pub pid: u32,
    pub parent: u32,
    /// Full path of the program, or its name when the path could not be read.
    pub image: Arc<str>,
    /// The program of the parent, when known.
    pub parent_image: Arc<str>,
    pub command_line: Option<Arc<str>>,
    /// FILETIME (UTC)
    pub started: u64,
    pub exited: Option<u64>,
    pub exit_code: Option<u32>,
    /// Run as administrator (elevated)
    pub elevated: Option<bool>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    /// The event trace: every process (administrator)
    Trace,
    /// The process list, read twice a second
    Polling,
}

#[derive(Default)]
struct Inner {
    list: VecDeque<Started>,
    /// Command lines from the kernel trace that came before their process: pid -> (time, line)
    pending: HashMap<u32, (u64, Arc<str>)>,
    /// Changes at every start, end or command line, for the views to know when to read again
    version: u64,
    /// Starts forgotten (beyond MAX_KEPT)
    dropped: u64,
}

pub struct ProcLog {
    inner: Mutex<Inner>,
    pub source: Source,
}

impl ProcLog {
    pub fn new(source: Source) -> Arc<ProcLog> {
        Arc::new(ProcLog { inner: Mutex::new(Inner::default()), source })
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

    /// Starts forgotten because there were too many.
    pub fn dropped(&self) -> u64 {
        self.lock().dropped
    }

    /// The processes started, oldest first.
    pub fn list(&self) -> Vec<Started> {
        self.lock().list.iter().cloned().collect()
    }

    /// The starts after the first `skip` (oldest first), and how many there are in all.
    #[cfg(test)]
    pub fn since(&self, skip: usize) -> (Vec<Started>, usize) {
        let i = self.lock();
        (i.list.iter().skip(skip).cloned().collect(), i.list.len())
    }

    /// A process started.
    pub fn started(&self, mut s: Started) {
        let mut i = self.lock();
        if s.command_line.is_none() {
            if let Some((t, c)) = i.pending.remove(&s.pid) {
                if t.abs_diff(s.started) <= SAME_START {
                    s.command_line = Some(c);
                }
            }
        }
        if s.parent_image.is_empty() {
            if let Some(p) = i.list.iter().rev().take(5_000).find(|p| p.pid == s.parent && p.exited.is_none()) {
                s.parent_image = p.image.clone();
            }
        }
        i.list.push_back(s);
        if i.list.len() > MAX_KEPT {
            i.list.pop_front();
            i.dropped += 1;
        }
        i.version += 1;
    }

    /// The command line of a process from the kernel trace: it can come before or after `started`.
    pub fn command_line(&self, pid: u32, time: u64, line: &str) {
        let mut i = self.lock();
        let line: Arc<str> = Arc::from(line.trim());
        let at = i.list.iter().rposition(|s| s.pid == pid && s.started.abs_diff(time) <= SAME_START);
        match at {
            Some(at) => {
                if i.list[at].command_line.as_deref().is_none_or(str::is_empty) {
                    i.list[at].command_line = Some(line);
                    i.version += 1;
                }
            }
            None => {
                if i.pending.len() >= 10_000 {
                    let old = time.saturating_sub(60 * 10_000_000);
                    i.pending.retain(|_, (t, _)| *t >= old);
                }
                i.pending.insert(pid, (time, line));
            }
        }
    }

    /// A process ended.
    pub fn exited(&self, pid: u32, time: u64, code: Option<u32>) {
        let mut i = self.lock();
        if let Some(at) = i.list.iter().rposition(|s| s.pid == pid && s.exited.is_none()) {
            i.list[at].exited = Some(time.max(i.list[at].started));
            i.list[at].exit_code = code;
            i.version += 1;
        }
    }
}

/// What can be read of a running process: (Win32 path, command line, creation time, elevated).
pub fn details(pid: u32) -> (Option<String>, Option<String>, u64, Option<bool>) {
    let (path, cmd) = crate::scan::system::process_path_and_command_line(pid);
    let (mut created, mut elevated) = (0, None);
    unsafe {
        let h: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if !h.is_null() {
            let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let (mut c, mut e, mut k, mut u) = (z, z, z, z);
            if GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) != 0 {
                created = win::ft_to_u64(&c);
            }
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(h, TOKEN_QUERY, &mut token) != 0 {
                let mut te = TOKEN_ELEVATION { TokenIsElevated: 0 };
                let mut n = 0u32;
                if GetTokenInformation(token, TokenElevation, &mut te as *mut _ as *mut _, std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut n) != 0 {
                    elevated = Some(te.TokenIsElevated != 0);
                }
                CloseHandle(token);
            }
            CloseHandle(h);
        }
    }
    (path, cmd, created, elevated)
}

/// Without the event trace: reads the process list twice a second until `stop` is dropped.
pub fn start_polling(log: Arc<ProcLog>, stop: Receiver<()>) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new().name("process list".into()).spawn(move || {
        // The processes already running are not "started while watching"
        let mut known: HashMap<u32, (u64, Arc<str>)> = crate::scan::system::process_list()
            .into_iter()
            .map(|(pid, _, exe)| (pid, (details(pid).2, Arc::from(exe.as_str()))))
            .collect();
        loop {
            match stop.recv_timeout(POLL) {
                Err(RecvTimeoutError::Timeout) => {}
                _ => return,
            }
            let now = win::filetime_now();
            let list = crate::scan::system::process_list();
            let mut seen: HashMap<u32, (u64, Arc<str>)> = HashMap::with_capacity(list.len());
            for (pid, parent, exe) in list {
                match known.get(&pid) {
                    // The same process, unless its process ID was given to a new one meanwhile
                    Some((created, image)) if exe.eq_ignore_ascii_case(crate::etw::file_name(image)) => {
                        seen.insert(pid, (*created, image.clone()));
                        continue;
                    }
                    Some(_) => log.exited(pid, now, None),
                    None => {}
                }
                let (path, cmd, created, elevated) = details(pid);
                let image: Arc<str> = Arc::from(path.unwrap_or(exe).as_str());
                let parent_image = known.get(&parent).map(|p| p.1.clone()).unwrap_or_else(|| Arc::from(""));
                log.started(Started {
                    pid,
                    parent,
                    image: image.clone(),
                    parent_image,
                    command_line: cmd.map(|c| Arc::from(c.as_str())),
                    started: if created != 0 { created } else { now },
                    exited: None,
                    exit_code: None,
                    elevated,
                });
                seen.insert(pid, (created, image));
            }
            for pid in known.keys().filter(|p| !seen.contains_key(p)) {
                log.exited(*pid, now, None);
            }
            known = seen;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(pid: u32, parent: u32, image: &str, started: u64) -> Started {
        Started { pid, parent, image: Arc::from(image), started, ..Default::default() }
    }

    #[test]
    fn starts_command_lines_and_ends() {
        let log = ProcLog::new(Source::Trace);
        log.started(s(10, 4, r"C:\Windows\explorer.exe", 1_000));
        // The command line before the start, then after
        log.command_line(20, 2_000, "cmd.exe /c whoami ");
        log.started(s(20, 10, r"C:\Windows\System32\cmd.exe", 2_000));
        log.started(s(30, 20, r"C:\Windows\System32\whoami.exe", 3_000));
        log.command_line(30, 3_001, "whoami");
        log.exited(30, 4_000, Some(0));
        let l = log.list();
        assert_eq!(l[1].command_line.as_deref(), Some("cmd.exe /c whoami"));
        assert_eq!(&*l[1].parent_image, r"C:\Windows\explorer.exe");
        assert_eq!(&*l[2].parent_image, r"C:\Windows\System32\cmd.exe");
        assert_eq!((l[2].command_line.as_deref(), l[2].exited, l[2].exit_code), (Some("whoami"), Some(4_000), Some(0)));
        // A command line from long before is another process's
        log.command_line(40, 1, "old");
        log.started(s(40, 10, "x.exe", 1 + 2 * SAME_START));
        assert_eq!(log.list()[3].command_line, None);
        // A process ID used again: the new process ends, not the old one
        log.exited(20, 5_000, None);
        log.started(s(20, 10, "y.exe", 6_000));
        log.exited(20, 7_000, Some(1));
        let l = log.list();
        assert_eq!((l[1].exited, l[4].exited), (Some(5_000), Some(7_000)));
        assert_eq!(log.since(3).0.len(), 2);
    }

    #[test]
    #[ignore]
    fn polling_sees_a_process_start() {
        let log = ProcLog::new(Source::Polling);
        let (tx, rx) = crossbeam_channel::bounded::<()>(1);
        let h = start_polling(log.clone(), rx).unwrap();
        std::thread::sleep(Duration::from_millis(700));
        let mut child = std::process::Command::new("cmd.exe").args(["/c", "ping -n 3 127.0.0.1 >nul"]).spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        std::thread::sleep(Duration::from_millis(1_200));
        drop(tx);
        h.join().unwrap();
        let l = log.list();
        let me = l.iter().find(|s| s.pid == pid).expect("cmd.exe seen");
        println!("{} started: cmd {:?} parent {} ended {}", l.len(), me.command_line, crate::etw::file_name(&me.parent_image), me.exited.is_some());
        assert!(me.command_line.as_deref().is_some_and(|c| c.contains("ping -n 3")));
        assert!(me.exited.is_some());
    }
}
