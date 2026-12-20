//! Recording an installation: a snapshot before, the program run under an event trace that follows
//! it and every process it starts, a snapshot after, then the comparison, each change tied to the
//! program that made it. Changes that only other programs made meanwhile are classified as noise.
//!
//! The Windows Installer does its work in its own processes (msiexec.exe started by a service):
//! every msiexec.exe started during the recording counts as part of the recorded program. Changes
//! that Windows services make for a program (a service or a scheduled task created through them)
//! are kept: the trace cannot tell for whom a service works.

use std::collections::HashSet;
use std::mem::{size_of, zeroed};
use std::ptr::null;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{GetProcessId, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::etw::{self, Process, Tracer};
use crate::model::{CompareResult, ScanProgress, PROGRAM};
use crate::scan::{self, ScanOptions};
use crate::{compare, text, win};

/// Once the recorded programs have all ended, wait this long for what they set in motion
/// (a service starting, files written late).
const SETTLE: Duration = Duration::from_secs(3);
/// Extra fact of the changes that other programs made during a recording.
pub const OTHER_PROGRAM: &str = "Made by another program during the recording";

/// Programs of Windows that work for other programs (services, scheduled tasks, COM, the Windows
/// Installer, driver installation): what they change during a recording is kept, since the trace
/// cannot tell for whom they worked.
const BROKERS: &[&str] = &[
    "services.exe",
    "svchost.exe",
    "lsass.exe",
    "msiexec.exe",
    "trustedinstaller.exe",
    "tiworker.exe",
    "drvinst.exe",
    "dllhost.exe",
    "wmiprvse.exe",
    "taskhostw.exe",
    "taskeng.exe",
    "consent.exe",
];

pub struct RecordOptions {
    /// Program to run: an .exe, an .msi or anything Windows can open.
    pub program: String,
    /// Its command line arguments, as typed (see `command_line`).
    pub args: String,
    /// What the two snapshots read (their names and files are set here).
    pub scan: ScanOptions,
    pub check_signatures: bool,
}

/// Recording state shared with the user interface.
#[derive(Default)]
pub struct Recording {
    /// The user says the installation is done (the recorded programs may keep running).
    pub done: AtomicBool,
}

pub struct Recorded {
    pub result: CompareResult,
    pub before: String,
    pub after: String,
}

/// Runs the whole recording. `p` reports the phases; cancelling it stops before the second
/// snapshot (the program keeps running).
pub fn run(o: &RecordOptions, r: &Recording, p: &ScanProgress) -> Result<Recorded, String> {
    let name = etw::file_name(&o.program).to_string();
    let mut before_opts = o.scan.clone();
    before_opts.name = format!("Before {}", name);
    p.set_phase("Snapshot before running the program…");
    let before = scan::take_snapshot(&before_opts, p)?;
    if p.cancelled() {
        return Err(scan::CANCELLED.into());
    }

    let tracer = Tracer::start(etw::TraceOptions { keep_all: true, changes: true, network: true, ..Default::default() });
    let started = win::filetime_now();
    let mut polled = Polled { before: etw::running_processes().iter().map(|p| p.pid).collect(), tree: HashSet::new() };
    p.set_phase(&format!("Starting {}…", name));
    let root = launch(&o.program, &o.args)?;
    let root_pid = root.pid;
    polled.tree.insert(root_pid);

    // Wait for the program and everything it started
    let mut quiet_since: Option<Instant> = None;
    loop {
        if p.cancelled() {
            return Err(scan::CANCELLED.into());
        }
        if r.done.load(Relaxed) {
            break;
        }
        let root_alive = root.alive();
        let running: Vec<Process> = match &tracer {
            Ok(t) => tree(&t.processes(), root_pid, started).into_iter().filter(|p| p.exited.is_none() && p.pid != root_pid).collect(),
            Err(_) => polled.running(root_pid),
        };
        if !root_alive && running.is_empty() {
            let since = *quiet_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= SETTLE {
                break;
            }
            p.set_phase("The program has ended: waiting a moment for what it started…");
        } else {
            quiet_since = None;
            let mut names: Vec<String> = Vec::new();
            if root_alive {
                names.push(name.clone());
            }
            for q in &running {
                let n = etw::file_name(&q.image).to_string();
                if !names.contains(&n) {
                    names.push(n);
                }
            }
            p.set_phase(&format!("Recording: waiting for {} to end…", names.join(", ")));
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    drop(root);

    let mut after_opts = o.scan.clone();
    after_opts.name = format!("After {}", name);
    // Only the snapshot before needs a copy of the drive to bring files back from
    after_opts.shadow_copy = false;
    p.set_phase("Snapshot after running the program…");
    let after = scan::take_snapshot(&after_opts, p)?;
    if let Ok(t) = &tracer {
        // Reads what is still in the trace's buffers
        t.stop();
    }
    p.set_phase("Comparing…");
    let mut result = compare::run_without_log(&before, &after, p, o.check_signatures)?;
    match &tracer {
        Ok(t) => {
            let procs = t.processes();
            let tree = tree(&procs, root_pid, started);
            let (mine, other) = attribute(t, &tree, &mut result, started);
            if let Some(net) = t.network() {
                result.warnings.insert(0, network_note(&net, &tree, &name));
            }
            result.warnings.insert(
                0,
                format!(
                    "Recorded {}: {} made by it and the programs it started{}.",
                    name,
                    text::plural(mine as u64, "change"),
                    if other > 0 {
                        format!(
                            "; {} other programs made meanwhile are classified as noise",
                            text::plural(other as u64, "change")
                        )
                    } else {
                        String::new()
                    }
                ),
            );
        }
        Err(e) => result.warnings.insert(
            0,
            format!(
                "Recorded {}: every change is shown, including those of other programs, because {}. Run DeltaScope as administrator to keep only the program's own changes.",
                name, e
            ),
        ),
    }
    // The changes the recording's own trace did not name, from the background watch's log
    crate::watchlog::attach(&mut result, p);
    Ok(Recorded { result, before, after })
}

/// Hosts and names listed in the note
const NOTE_LIST: usize = 10;

/// What the recorded program and the programs it started did on the network.
fn network_note(net: &crate::netwatch::NetWatch, tree: &[Process], name: &str) -> String {
    use crate::netwatch::{self, Peer};
    let mut images: Vec<String> = Vec::new();
    for p in tree {
        if !images.iter().any(|i| i.eq_ignore_ascii_case(&p.image)) {
            images.push(p.image.to_string());
        }
    }
    let mut hosts: Vec<Peer> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for i in &images {
        let Some(d) = net.detail(i, false) else { continue };
        for p in d.peers {
            match hosts.iter_mut().find(|q| q.proto == p.proto && q.addr == p.addr && q.port == p.port) {
                Some(q) => {
                    q.sent += p.sent;
                    q.received += p.received;
                    if q.name.is_none() {
                        q.name = p.name;
                    }
                }
                None => hosts.push(p),
            }
        }
        for l in d.lookups {
            if !names.iter().any(|n| n.eq_ignore_ascii_case(&l.name)) {
                names.push(l.name);
            }
        }
    }
    if hosts.is_empty() && names.is_empty() {
        return format!("Network: {} and the programs it started did not use the network.", name);
    }
    hosts.sort_by_key(|h| std::cmp::Reverse(h.bytes()));
    let mut s = format!("Network: {} and the programs it started talked to {}", name, text::plural(hosts.len() as u64, "host"));
    if !hosts.is_empty() {
        let list: Vec<String> = hosts.iter().take(NOTE_LIST).map(netwatch::describe).collect();
        s.push_str(&format!(": {}", list.join(", ")));
        if hosts.len() > NOTE_LIST {
            s.push_str(&format!(" and {} more", hosts.len() - NOTE_LIST));
        }
    }
    if !names.is_empty() {
        s.push_str(&format!("; looked up {}: {}", text::plural(names.len() as u64, "name"), names.iter().take(NOTE_LIST).cloned().collect::<Vec<_>>().join(", ")));
        if names.len() > NOTE_LIST {
            s.push_str(&format!(" and {} more", names.len() - NOTE_LIST));
        }
    }
    s.push('.');
    s
}

/// Without the trace: the recorded program's processes, found by polling the process list.
struct Polled {
    /// Processes running before the recording (their ids cannot be the program's while they run)
    before: HashSet<u32>,
    tree: HashSet<u32>,
}

impl Polled {
    /// The program's processes running now, but the first one.
    fn running(&mut self, root: u32) -> Vec<Process> {
        let now = etw::running_processes();
        self.before.retain(|pid| now.iter().any(|p| p.pid == *pid));
        loop {
            let found: Vec<u32> = now
                .iter()
                .filter(|p| !self.tree.contains(&p.pid) && !self.before.contains(&p.pid))
                .filter(|p| self.tree.contains(&p.parent) || etw::file_name(&p.image).eq_ignore_ascii_case("msiexec.exe"))
                .map(|p| p.pid)
                .collect();
            if found.is_empty() {
                break;
            }
            self.tree.extend(found);
        }
        now.into_iter().filter(|p| p.pid != root && self.tree.contains(&p.pid)).collect()
    }
}

/// The recorded program's process and every process it started, directly or not, plus the
/// Windows Installer processes started during the recording (and theirs).
pub fn tree(procs: &[Process], root: u32, since: u64) -> Vec<Process> {
    // A second of margin: the program's start time is read by Windows, after `since`
    let since = since.saturating_sub(10_000_000);
    let mut list: Vec<&Process> = procs.iter().filter(|p| p.started >= since).collect();
    list.sort_by_key(|p| p.started);
    let mut out: Vec<Process> = Vec::new();
    for p in list {
        let child = out.iter().any(|q| q.pid == p.parent && q.started <= p.started && q.exited.is_none_or(|e| e >= p.started));
        let root_itself = p.pid == root && !out.iter().any(|q| q.pid == root);
        if root_itself || child || etw::file_name(&p.image).eq_ignore_ascii_case("msiexec.exe") {
            out.push(p.clone());
        }
    }
    out
}

/// Ties each change to its programs. Returns (changes of the recorded programs or unknown, changes
/// of other programs, now classified as noise).
fn attribute(t: &Tracer, tree: &[Process], res: &mut CompareResult, since: u64) -> (usize, usize) {
    let in_tree = |a: &etw::Actor| {
        tree.iter().any(|p| p.pid == a.pid && p.started <= a.time && p.exited.is_none_or(|e| a.time <= e))
    };
    let (mut mine, mut other) = (0, 0);
    for c in res.changes.iter_mut() {
        let mut actors = crate::monitor::actors_for(t, c, since);
        let mut probably = false;
        if actors.is_empty() {
            // Written through a key opened before the recording started: the recorded programs
            // all started after it, so such a write is another program's
            actors = crate::monitor::unnamed_actors_for(t, c, since, false);
            probably = !actors.is_empty();
        }
        if !actors.is_empty() && c.program().is_none() {
            let who = etw::describe(&actors);
            c.info.insert(0, (PROGRAM.to_string(), if probably { format!("{}{}", who, etw::PROBABLY) } else { who }));
        }
        let known: Vec<&etw::Actor> = actors.iter().filter(|a| a.pid != etw::SYSTEM_PID).collect();
        let by_tree = known.iter().any(|a| in_tree(a));
        let by_windows = known.iter().all(|a| BROKERS.iter().any(|b| etw::file_name(&a.image).eq_ignore_ascii_case(b)));
        if by_tree || by_windows {
            if !c.noise {
                mine += 1;
            }
        } else {
            if !c.noise {
                other += 1;
            }
            c.noise = true;
            c.info.push((OTHER_PROGRAM.to_string(), "yes".into()));
        }
    }
    (mine, other)
}

/// A started program, until it is dropped.
struct Launched {
    pid: u32,
    handle: HANDLE,
}

impl Launched {
    fn alive(&self) -> bool {
        !self.handle.is_null() && unsafe { WaitForSingleObject(self.handle, 0) } != WAIT_OBJECT_0
    }
}

impl Drop for Launched {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

/// Starts the program as Windows would when it is opened (an .msi through the Windows Installer;
/// a program that needs administrator rights asks for them).
fn launch(program: &str, args: &str) -> Result<Launched, String> {
    let file = win::wide(program);
    let params = win::wide(args.trim());
    let dir = std::path::Path::new(program).parent().map(|d| d.to_string_lossy().to_string()).unwrap_or_default();
    let wdir = win::wide(&dir);
    unsafe {
        let mut info: SHELLEXECUTEINFOW = zeroed();
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = null();
        info.lpFile = file.as_ptr();
        info.lpParameters = if args.trim().is_empty() { null() } else { params.as_ptr() };
        info.lpDirectory = if dir.is_empty() { null() } else { wdir.as_ptr() };
        info.nShow = SW_SHOWNORMAL;
        if ShellExecuteExW(&mut info) == 0 {
            return Err(format!("{} could not be started: {}", program, win::error_message(win::last_error())));
        }
        let handle = info.hProcess;
        let pid = if !handle.is_null() { GetProcessId(handle) } else { 0 };
        if pid == 0 {
            return Err(format!(
                "{} was opened by another program that DeltaScope cannot follow: record with a program file (.exe or .msi)",
                program
            ));
        }
        Ok(Launched { pid, handle })
    }
}

/// Arguments as one command line, each read back by the program as given.
pub fn command_line(args: &[String]) -> String {
    args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ")
}

/// An argument as the program will read it back (Windows command line rules).
fn quote_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_string();
    }
    let mut s = String::from("\"");
    let mut backslashes = 0;
    for ch in a.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                s.push_str(&"\\".repeat(backslashes * 2 + 1));
                s.push('"');
                backslashes = 0;
            }
            _ => {
                s.push_str(&"\\".repeat(backslashes));
                s.push(ch);
                backslashes = 0;
            }
        }
    }
    s.push_str(&"\\".repeat(backslashes * 2));
    s.push('"');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    fn p(pid: u32, parent: u32, image: &str, started: u64, exited: Option<u64>) -> Process {
        Process { pid, parent, image: Arc::from(image), started, exited }
    }

    #[test]
    fn process_tree() {
        let procs = vec![
            p(10, 1, r"C:\x\explorer.exe", 0, None),
            p(100, 10, r"C:\dl\setup.exe", 50, Some(90)),
            p(101, 100, r"C:\tmp\setup.tmp", 60, Some(85)),
            p(102, 101, r"C:\Windows\System32\cmd.exe", 70, Some(75)),
            // Windows Installer server, started by the service
            p(200, 700, r"C:\Windows\System32\msiexec.exe", 65, Some(95)),
            p(201, 200, r"C:\Windows\System32\rundll32.exe", 66, Some(67)),
            // Unrelated, and a reused id: 102 again, after the first 102 ended, child of something else
            p(300, 10, r"C:\x\notepad.exe", 55, None),
            p(102, 300, r"C:\x\other.exe", 80, None),
            // Before the recording started
            p(400, 10, r"C:\x\old.exe", 40, None),
        ];
        let t = tree(&procs, 100, 45);
        let ids: Vec<(u32, &str)> = t.iter().map(|q| (q.pid, etw::file_name(&q.image))).collect();
        assert_eq!(
            ids,
            vec![(100, "setup.exe"), (101, "setup.tmp"), (200, "msiexec.exe"), (201, "rundll32.exe"), (102, "cmd.exe")]
        );
    }

    #[test]
    fn arguments() {
        assert_eq!(quote_arg("/S"), "/S");
        assert_eq!(quote_arg("a b"), "\"a b\"");
        assert_eq!(quote_arg(r"C:\a b\"), r#""C:\a b\\""#);
        assert_eq!(quote_arg(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(command_line(&["/S".into(), "/D=C:\\My Apps".into()]), "/S \"/D=C:\\My Apps\"");
    }

    #[test]
    fn network_note_covers_the_programs_started() {
        use crate::netwatch::{NetWatch, Proto, Source};
        use std::net::IpAddr;
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let (me, web, other) = ((ip("192.168.1.10"), 50000), (ip("93.184.216.34"), 443), (ip("1.1.1.1"), 443));
        let tree = vec![p(100, 10, r"C:\dl\setup.exe", 50, Some(90)), p(101, 100, r"C:\tmp\setup.tmp", 60, Some(85))];

        let net = NetWatch::new(Source::Trace);
        net.set_local(&[me.0]);
        assert_eq!(network_note(&net, &tree, "setup.exe"), "Network: setup.exe and the programs it started did not use the network.");

        net.lookup(100, r"C:\dl\setup.exe", "example.com.", 0, "::ffff:93.184.216.34;", 10);
        net.packet(100, r"C:\dl\setup.exe", Proto::Tcp, true, me, web, 500, 11);
        net.packet(100, r"C:\dl\setup.exe", Proto::Tcp, false, web, me, 7000, 12);
        // The same host, from the program it started: counted once
        net.packet(101, r"C:\TMP\SETUP.TMP", Proto::Tcp, false, web, me, 3000, 13);
        net.lookup(101, r"C:\tmp\setup.tmp", "cdn.example.net", 0, "", 14);
        // A program the recording did not start
        net.packet(300, r"C:\x\other.exe", Proto::Tcp, true, me, other, 900, 15);

        let note = network_note(&net, &tree, "setup.exe");
        assert!(note.starts_with("Network: setup.exe and the programs it started talked to 1 host: example.com (93.184.216.34:443"), "{}", note);
        assert!(note.contains("looked up 2 names: example.com, cdn.example.net."), "{}", note);
        assert!(!note.contains("1.1.1.1"), "{}", note);
    }
}
