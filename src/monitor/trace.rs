//! What the event trace saw that deserves a look (etw::Notice), as live events: drivers loaded
//! into the kernel, DLLs loaded from a writable folder or side-loaded, threads started in another
//! program, sensitive files read by a program they do not belong to, and scripts that deserve a
//! look. They then reach the Changes view, the command line, the background watch and the
//! exports like every other change; drivers and DLLs get their signature checked (and drivers are
//! compared with the LOLDrivers list) on their way.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crossbeam_channel::{select, Receiver};

use super::{LiveEvent, Sink};
use crate::compare;
use crate::etw::{self, Notice};
use crate::loads::{self, LoadLog};
use crate::model::{ChangeKind, SysItem, PROGRAM};
use crate::text;

/// Property of the DLLs and drivers the trace saw loading: the program that loaded it.
pub(crate) const LOADED_BY: &str = "Loaded by";
/// Script text shown in a change's details, at most (the Scripts view shows all of it).
const MAX_SHOWN_TEXT: usize = 4_000;
/// Paths of the DLLs and drivers reported by the trace, remembered at most.
const MAX_TRACED: usize = 100_000;

/// Paths (lower case) of the DLLs and drivers the trace reported: the system pollers' report of
/// the same load is left out (it cannot name the program).
#[derive(Default)]
pub(crate) struct Traced(Mutex<HashSet<String>>);

impl Traced {
    fn add(&self, path: &str) {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if s.len() >= MAX_TRACED {
            s.clear();
        }
        s.insert(path.to_lowercase());
    }

    /// A load reported by a system poller that the trace reported already.
    pub(crate) fn already(&self, ev: &LiveEvent) -> bool {
        let c = &ev.change;
        matches!(c.category.as_str(), "kernel" | "modules")
            && c.kind == ChangeKind::Added
            && c.new_item.as_ref().is_some_and(|it| it.get(LOADED_BY).is_none())
            && self.0.lock().unwrap_or_else(|e| e.into_inner()).contains(&c.path.to_lowercase())
    }
}

/// Hands the trace's notices to the watch until `stop` is dropped.
pub(crate) fn run(rx: Receiver<Notice>, stop: Receiver<()>, sink: Sink, loads: Option<Arc<LoadLog>>) {
    loop {
        select! {
            recv(rx) -> n => match n {
                Ok(n) => {
                    if let Notice::Driver { path, .. } | Notice::Dll { path, .. } = &n {
                        sink.shared().traced.add(path);
                    }
                    sink.send(event(n, loads.as_deref()));
                }
                Err(_) => return,
            },
            recv(stop) -> _ => return,
            default(Duration::from_secs(3600)) => {}
        }
    }
}

fn program(pid: u32, image: &Arc<str>, time: u64) -> String {
    etw::describe(&[etw::Actor { pid, image: image.clone(), time }])
}

/// The event of a notice.
pub(crate) fn event(n: Notice, loads: Option<&LoadLog>) -> LiveEvent {
    match n {
        Notice::Driver { path, time } => {
            let mut it = SysItem::new("kernel", path.to_string());
            it.set("Name", etw::file_name(&path));
            it.set(LOADED_BY, "System (the kernel)");
            let mut c = compare::sys_change(&it, ChangeKind::Added);
            c.add_reason(loads::DRIVER_REASON);
            LiveEvent::from_change(c, time)
        }
        Notice::Dll { pid, program: image, path, reason, time } => {
            let by = program(pid, &image, time);
            let mut it = SysItem::new("modules", path.to_string());
            it.set(LOADED_BY, by.as_str());
            let mut c = compare::sys_change(&it, ChangeKind::Added);
            c.add_reason(reason);
            c.info.insert(0, (PROGRAM.to_string(), by));
            LiveEvent::from_change(c, time)
        }
        Notice::Thread { creator, creator_image, target, target_image, thread, start, time } => {
            let module = loads.and_then(|l| l.module_at(target, start)).map(|m| m.to_string()).or_else(|| loads::module_of(target, start));
            let by = program(creator, &creator_image, time);
            let mut it = SysItem::new("threads", target_image.to_string());
            it.set("Started by", by.as_str());
            it.set("Started in", program(target, &target_image, time));
            it.set("Thread", thread.to_string());
            it.set("Start address", format!("{:#x}", start));
            it.set(
                "Code in",
                module.unwrap_or_else(|| "no DLL or program known (memory the program wrote itself, or a DLL loaded before watching started)".into()),
            );
            let mut c = compare::sys_change(&it, ChangeKind::Added);
            let at = it.get("Code in").filter(|m| !m.starts_with("no DLL")).map(|m| format!(", at code of {}", etw::file_name(m))).unwrap_or_default();
            c.summary = format!(
                "{} started a thread in {} (process {}){}",
                etw::file_name(&creator_image),
                etw::file_name(&target_image),
                target,
                at
            );
            c.add_reason(loads::THREAD_REASON);
            c.info.insert(0, (PROGRAM.to_string(), by));
            LiveEvent::from_change(c, time)
        }
        Notice::Read { pid, program: image, path, kind, time } => {
            let by = program(pid, &image, time);
            let mut it = SysItem::new("reads", path.to_string());
            it.set("Holds", kind.what());
            it.set("Read by", by.as_str());
            let mut c = compare::sys_change(&it, ChangeKind::Added);
            c.summary = format!("{} read it · {}", etw::file_name(&image), kind.what());
            c.add_reason(kind.reason());
            c.info.insert(0, (PROGRAM.to_string(), by));
            LiveEvent::from_change(c, time)
        }
        Notice::Identifier {
            pid,
            program: image,
            access,
            alert,
            time,
        } => {
            let by = program(pid, &image, time);
            let mut it = SysItem::new("idaccess", access.label.as_str());
            it.set("Requested by", by.as_str());
            it.set("Source", access.source.text());
            it.set("Result", access.outcome.text());
            it.set("Identification confidence", access.confidence());
            let mut c = compare::sys_change(&it, ChangeKind::Added);
            c.summary = format!(
                "{} · {} · {} confidence",
                etw::file_name(&image),
                access.description(),
                access.confidence()
            );
            if alert {
                c.add_reason("Identifier access alert");
            }
            c.info.insert(0, (PROGRAM.to_string(), by));
            LiveEvent::from_change(c, time)
        }
        Notice::Script(s) => {
            let by = program(s.pid, &s.program, s.time);
            let first_line = s.text.as_deref().and_then(|t| t.lines().map(str::trim).find(|l| !l.is_empty())).unwrap_or("");
            let path = match (s.file.is_empty(), &s.sha256) {
                (false, _) => s.file.clone(),
                (true, Some(sha)) => format!("{} {}", s.language, sha),
                (true, None) => format!("{}: {}", s.language, text::cut(first_line, 100)),
            };
            let mut it = SysItem::new("scripts", path);
            it.set("Language", s.language);
            it.set("Run by", by.as_str());
            it.set("Seen by", s.sources.join(", "));
            it.set("Size", text::size(s.size));
            if let Some(sha) = &s.sha256 {
                it.set("SHA-256", sha.as_str());
            }
            if let Some(t) = &s.text {
                it.set("Text", text::cut(t, MAX_SHOWN_TEXT));
            }
            let mut c = compare::sys_change(&it, ChangeKind::Added);
            c.summary = format!("{} ran {} · {}", etw::file_name(&s.program), s.language, text::cut(first_line, 120));
            if let Some(r) = &s.reason {
                c.add_reason(r);
            }
            c.info.insert(0, (PROGRAM.to_string(), by));
            LiveEvent::from_change(c, s.time)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::LiveKind;

    /// Each notice becomes a point of interest that names its program; a load the trace reported
    /// is not reported again by the pollers.
    #[test]
    fn notices_become_points_of_interest() {
        let tool: Arc<str> = Arc::from(r"C:\Tools\tool.exe");
        let app: Arc<str> = Arc::from(r"C:\App\app.exe");
        let dll = event(Notice::Dll { pid: 5, program: app.clone(), path: Arc::from(r"C:\App\version.dll"), reason: loads::SIDE_LOADING_REASON, time: 1 }, None);
        let thread = event(Notice::Thread { creator: 6, creator_image: tool.clone(), target: 5, target_image: app, thread: 9, start: 0x1234, time: 2 }, None);
        let read = event(
            Notice::Read { pid: 6, program: tool, path: Arc::from(r"C:\Users\Bob\.ssh\id_rsa"), kind: crate::reads::Kind::SshKey, time: 3 },
            None,
        );
        let driver = event(Notice::Driver { path: Arc::from(r"C:\Windows\System32\drivers\x.sys"), time: 4 }, None);
        for (ev, category, program) in [(&dll, "modules", Some(r"C:\App\app.exe (process 5)")), (&thread, "threads", Some(r"C:\Tools\tool.exe (process 6)")), (&read, "reads", Some(r"C:\Tools\tool.exe (process 6)")), (&driver, "kernel", None)] {
            assert_eq!(ev.kind, LiveKind::Added);
            assert_eq!(ev.change.category, category);
            assert!(ev.change.sensitive && !ev.change.reason.is_empty(), "{:?}", ev.change);
            assert_eq!(ev.change.program(), program);
        }
        assert!(thread.change.props.iter().any(|p| p.name == "Start address" && p.after == "0x1234"));
        assert_eq!(read.change.reason, "Read an SSH private key");
        // The drivers and DLLs get their signature checked
        assert_eq!(compare::item_program(&driver.change).as_deref(), Some(r"C:\Windows\System32\drivers\x.sys"));
        assert_eq!(compare::item_program(&dll.change).as_deref(), Some(r"C:\App\version.dll"));

        let traced = Traced::default();
        traced.add(r"C:\App\VERSION.dll");
        let mut it = SysItem::new("modules", r"C:\App\version.dll");
        it.set("Processes", "app.exe");
        let polled = LiveEvent::from_change(compare::sys_change(&it, ChangeKind::Added), 5);
        assert!(traced.already(&polled));
        assert!(!traced.already(&dll), "the trace's own event");
        let mut other = SysItem::new("modules", r"C:\App\other.dll");
        other.set("Processes", "app.exe");
        assert!(!traced.already(&LiveEvent::from_change(compare::sys_change(&other, ChangeKind::Added), 5)));
    }
}
