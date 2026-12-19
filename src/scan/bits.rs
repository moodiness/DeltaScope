//! Background Intelligent Transfer Service (BITS) jobs: the downloads and uploads Windows runs in
//! the background, for Windows Update and many updaters. A job can also start a program when its
//! transfer ends or fails, and set itself up again from that program: a discreet way to download
//! a program and to run it again and again (MITRE ATT&CK T1197).
//!
//! Every account's jobs as administrator; otherwise the current user's, and an item keyed
//! "Jobs of other accounts (could not be read)" says so.

use std::ffi::c_void;

use windows::core::{Interface, PWSTR};
use windows::Win32::Foundation::FILETIME;
use windows::Win32::Networking::BackgroundIntelligentTransferService::{
    BackgroundCopyManager, IBackgroundCopyJob, IBackgroundCopyJob2, IBackgroundCopyManager, BG_JOB_ENUM_ALL_USERS,
    BG_JOB_PROGRESS, BG_JOB_TIMES, BG_NOTIFY_DISABLE, BG_NOTIFY_JOB_ERROR, BG_NOTIFY_JOB_TRANSFERRED,
};
use windows::Win32::System::Com::{CoCreateInstance, CoTaskMemFree, CLSCTX_LOCAL_SERVER};

use super::system::ComGuard;
use crate::model::{SysItem, UNREADABLE};
use crate::{rules, text};

/// Jobs read at most (Windows allows 300 per user by default).
const MAX_JOBS: usize = 5_000;
/// Files listed per job.
const MAX_FILES: usize = 10;

/// The program a job starts when its transfer ends or fails.
pub const PROGRAM: &str = "Program run when it ends";
/// The files a job transfers: "URL → local file".
pub const FILES: &str = "Files";

/// Every BITS job, keyed "display name {job id}".
pub fn jobs() -> Vec<SysItem> {
    let _com = ComGuard::new();
    let mut out = Vec::new();
    unsafe {
        let mgr = match CoCreateInstance::<_, IBackgroundCopyManager>(&BackgroundCopyManager, None, CLSCTX_LOCAL_SERVER) {
            Ok(m) => m,
            Err(_) => return vec![not_read(UNREADABLE, "the Background Intelligent Transfer Service did not answer")],
        };
        let (all, list) = match mgr.EnumJobs(BG_JOB_ENUM_ALL_USERS) {
            Ok(l) => (true, l),
            Err(_) => match mgr.EnumJobs(0) {
                Ok(l) => (false, l),
                Err(_) => return vec![not_read(UNREADABLE, "the Background Intelligent Transfer Service did not answer")],
            },
        };
        while out.len() < MAX_JOBS {
            let mut job = [None];
            let mut fetched = 0u32;
            if list.Next(&mut job, &mut fetched).is_err() || fetched == 0 {
                break;
            }
            if let Some(j) = job[0].take() {
                out.push(item(&j));
            }
        }
        if !all {
            out.push(super::recent::other_accounts_not_read("bits", "Jobs"));
        }
    }
    out
}

fn not_read(key: &str, why: &str) -> SysItem {
    let mut it = SysItem::new("bits", key);
    it.set("Reason", why);
    it
}

/// A string BITS allocated, freed.
unsafe fn take(s: windows::core::Result<PWSTR>) -> String {
    match s {
        Ok(p) if !p.is_null() => {
            let v = p.to_string().unwrap_or_default();
            CoTaskMemFree(Some(p.0 as *const c_void));
            v
        }
        _ => String::new(),
    }
}

fn filetime(t: FILETIME) -> u64 {
    (t.dwHighDateTime as u64) << 32 | t.dwLowDateTime as u64
}

unsafe fn item(job: &IBackgroundCopyJob) -> SysItem {
    let name = take(job.GetDisplayName());
    let id = job.GetId().map(|g| format!("{{{:?}}}", g)).unwrap_or_default();
    let mut it = SysItem::new("bits", format!("{} {}", if name.is_empty() { "(no name)" } else { &name }, id).trim());
    it.set("Name", name.as_str());
    it.set("Description", take(job.GetDescription()));
    if let Ok(t) = job.GetType() {
        it.set("Type", ["Download", "Upload", "Upload with a reply"].get(t.0 as usize).copied().unwrap_or("?"));
    }
    if let Ok(s) = job.GetState() {
        let states = ["Queued", "Connecting", "Transferring", "Suspended", "Error", "Transient error", "Transferred", "Acknowledged", "Cancelled"];
        it.set("State", states.get(s.0 as usize).copied().unwrap_or("?"));
    }
    if let Ok(p) = job.GetPriority() {
        it.set("Priority", ["Foreground", "High", "Normal", "Low"].get(p.0 as usize).copied().unwrap_or("?"));
    }
    let owner = take(job.GetOwner());
    if !owner.is_empty() {
        it.set("Owner", super::policies::account_name(&owner).unwrap_or(owner));
    }
    let mut times = BG_JOB_TIMES::default();
    if job.GetTimes(&mut times).is_ok() {
        for (k, t) in [("Created", times.CreationTime), ("Modified", times.ModificationTime), ("Completed", times.TransferCompletionTime)] {
            if filetime(t) != 0 {
                it.set(k, text::filetime(filetime(t)));
            }
        }
    }
    let mut progress = BG_JOB_PROGRESS::default();
    if job.GetProgress(&mut progress).is_ok() {
        let total = if progress.BytesTotal == u64::MAX { "?".to_string() } else { text::size(progress.BytesTotal) };
        it.set(
            "Progress",
            format!("{} of {} files, {} of {}", progress.FilesTransferred, progress.FilesTotal, text::size(progress.BytesTransferred), total),
        );
    }
    let mut files = Vec::new();
    if let Ok(list) = job.EnumFiles() {
        while files.len() < MAX_FILES {
            let mut f = [None];
            let mut fetched = 0u32;
            if list.Next(&mut f, &mut fetched).is_err() || fetched == 0 {
                break;
            }
            if let Some(f) = f[0].take() {
                files.push(format!("{} → {}", take(f.GetRemoteName()), take(f.GetLocalName())));
            }
        }
    }
    it.set(FILES, files.join("\n"));
    // The program it starts, and when
    let flags = job.GetNotifyFlags().unwrap_or(0);
    if let Ok(job2) = job.cast::<IBackgroundCopyJob2>() {
        let (mut program, mut args) = (PWSTR::null(), PWSTR::null());
        if job2.GetNotifyCmdLine(&mut program, &mut args).is_ok() {
            let (program, args) = (take(Ok(program)), take(Ok(args)));
            let when = match (flags & BG_NOTIFY_JOB_TRANSFERRED != 0, flags & BG_NOTIFY_JOB_ERROR != 0) {
                _ if flags & BG_NOTIFY_DISABLE != 0 => "never (notifications are off)",
                (true, true) => "when the transfer ends or fails",
                (true, false) => "when the transfer ends",
                (false, true) => "when the transfer fails",
                _ => "never (no notification chosen)",
            };
            if !program.is_empty() {
                // The parameters start with the program name, as a command line does
                let line = if args.is_empty() { program.clone() } else { args };
                it.set(PROGRAM, format!("{} ({})", line, when));
            }
        }
    }
    // Windows Update and the updaters come and go on their own: only what deserves a look counts
    it.noise = reason(&it).is_none();
    it
}

/// Why a job deserves a look: it starts a program, or it downloads a program into a folder that
/// any program of the user can write to.
pub fn reason(it: &SysItem) -> Option<&'static str> {
    if it.key.ends_with(UNREADABLE) {
        return None;
    }
    if it.get(PROGRAM).is_some_and(|p| !p.contains("(never")) {
        return Some("A BITS job starts a program when its transfer ends: a way to download a program discreetly and to run it again and again");
    }
    let program_downloaded = it.get(FILES).unwrap_or("").lines().any(|f| {
        let local = f.rsplit(" → ").next().unwrap_or("");
        rules::is_executable(local) && rules::in_user_writable(local)
    });
    (it.get("Type") == Some("Download") && program_downloaded)
        .then_some("A BITS job downloads a program into a folder that any program of the user can write to")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jobs_that_deserve_a_look() {
        let mut it = SysItem::new("bits", "Updater {1}");
        it.set("Type", "Download");
        it.set(FILES, r"https://example.com/a.zip → C:\Users\Bob\AppData\Local\Temp\a.zip");
        assert_eq!(reason(&it), None);
        it.set(FILES, r"https://example.com/a.exe → C:\Users\Bob\AppData\Local\Temp\a.exe");
        assert!(reason(&it).unwrap().contains("downloads a program"));
        it.set(PROGRAM, r"C:\Users\Bob\AppData\Local\Temp\a.exe /run (when the transfer ends)");
        assert!(reason(&it).unwrap().contains("starts a program"));
        it.set(PROGRAM, r"C:\x.exe (never (notifications are off))");
        assert!(reason(&it).unwrap().contains("downloads a program"));
        assert_eq!(reason(&not_read(&format!("Jobs of other accounts {}", UNREADABLE), "x")), None);
    }

    #[test]
    #[ignore]
    fn jobs_of_this_pc() {
        // Counts only: the names, addresses and accounts of the jobs stay private
        let v = jobs();
        let me = crate::scan::recent::current_account();
        let real: Vec<&SysItem> = v.iter().filter(|i| !i.key.ends_with(UNREADABLE)).collect();
        let is_mine = |i: &SysItem| i.get("Owner").is_some_and(|o| o.eq_ignore_ascii_case(&me));
        let is_other = |i: &SysItem| i.get("Owner").is_some_and(|o| !o.eq_ignore_ascii_case(&me));
        let others: std::collections::BTreeSet<String> =
            real.iter().filter(|i| is_other(i)).filter_map(|i| i.get("Owner")).map(str::to_lowercase).collect();
        let mut states = std::collections::BTreeMap::<&str, usize>::new();
        for i in &real {
            *states.entry(i.get("State").unwrap_or("?")).or_default() += 1;
        }
        println!(
            "as {}: {} jobs, {} of this account, {} of {} other accounts, {} without an owner; other accounts not read: {}; with a concern {}; states {:?}",
            if crate::win::is_admin() { "administrator" } else { "user" },
            real.len(),
            real.iter().filter(|i| is_mine(i)).count(),
            real.iter().filter(|i| is_other(i)).count(),
            others.len(),
            real.iter().filter(|i| i.get("Owner").is_none()).count(),
            v.iter().any(|i| i.key.ends_with(UNREADABLE) && i.key.contains("other accounts")),
            real.iter().filter(|i| reason(i).is_some()).count(),
            states
        );
        for i in v.iter().filter(|i| i.key.ends_with(UNREADABLE) && !i.key.contains("other accounts")) {
            println!("not read: {}", i.get("Reason").unwrap_or(""));
        }
    }
}
