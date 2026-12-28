//! Watching in the background: the live monitor without a window, from an icon in the notification
//! area. It keeps copies of new files, writes what changes to a log per day, notifies points of
//! interest and takes a snapshot each day. Started as "DeltaScope.exe --background", by the window
//! or with Windows (only when the user chose so): from a value in HKCU\...\Run, or, with
//! administrator rights, from a scheduled task that runs a copy of DeltaScope kept in Program Files.

use std::cell::RefCell;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use windows::core::{Interface, BSTR};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows::Win32::System::TaskScheduler::{
    IExecAction, ITaskFolder, ITaskService, TaskScheduler, TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN,
};
use windows::Win32::System::Variant::VARIANT;
use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, WAIT_OBJECT_0, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE,
    REG_SZ,
};
use windows_sys::Win32::System::Threading::{CreateEventW, CreateMutexW, OpenEventW, OpenMutexW, SetEvent};
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos,
    LoadIconW, MsgWaitForMultipleObjects, PeekMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetForegroundWindow,
    SetTimer, TrackPopupMenu, TranslateMessage, IDI_APPLICATION, MF_SEPARATOR, MF_STRING, MSG, PM_REMOVE, QS_ALLINPUT, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, WM_APP, WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK, WM_QUIT, WM_RBUTTONUP, WM_TIMER, WM_USER, WNDCLASSW,
    WS_OVERLAPPED,
};

use crate::model::{Change, ScanProgress};
use crate::monitor::{LiveEvent, LiveKind, Monitor, MonitorOptions};
use crate::scan::{self, ScanOptions};
use crate::settings::{self, Settings};
use crate::{rules, text, win};

/// The command-line argument that starts it.
pub const ARG: &str = "--background";
const MUTEX: &str = "Local\\DeltaScope.Background";
const STOP_EVENT: &str = "Local\\DeltaScope.Background.Stop";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "DeltaScope";
/// The name of the snapshots it takes each day.
pub const DAILY_NAME: &str = "Daily (automatic)";
/// Daily snapshots kept.
const DAILY_KEEP: usize = 7;
/// Days of logs kept.
const LOG_DAYS: u64 = 30;
/// Points of interest close together are shown in one notification.
const NOTIFY_GAP: Duration = Duration::from_secs(20);
/// The first daily snapshot waits this long after the start (not to slow down signing in).
const FIRST_SNAPSHOT_DELAY: Duration = Duration::from_secs(180);
const SNAPSHOT_CHECK: Duration = Duration::from_secs(600);
const WM_TRAY: u32 = WM_APP + 1;
const NIN_BALLOONUSERCLICK: u32 = WM_USER + 5;
const TIMER_ID: usize = 1;
const SYNCHRONIZE: u32 = 0x0010_0000;
const EVENT_MODIFY_STATE: u32 = 0x0002;

const MENU_OPEN: usize = 1;
const MENU_LOG: usize = 2;
const MENU_KEPT: usize = 3;
const MENU_SNAPSHOT: usize = 4;
const MENU_EXIT: usize = 5;

/// It runs (in this session).
pub fn is_running() -> bool {
    let h = unsafe { OpenMutexW(SYNCHRONIZE, 0, win::wide(MUTEX).as_ptr()) };
    if !h.is_null() {
        let _ = win::Handle(h);
        return true;
    }
    false
}

/// Starts it, without a window.
pub fn start() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    std::process::Command::new(exe).arg(ARG).spawn().map(|_| ()).map_err(|e| format!("Cannot start watching in the background: {}", e))
}

/// Asks it to end.
pub fn stop() {
    let h = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, win::wide(STOP_EVENT).as_ptr()) };
    if !h.is_null() {
        unsafe { SetEvent(h) };
        let _ = win::Handle(h);
    }
}

/// The command Windows runs at sign-in.
fn run_command() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    Some(format!("\"{}\" {}", exe.to_string_lossy(), ARG))
}

fn run_key(access: u32) -> Option<HKEY> {
    let mut key: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegCreateKeyExW(HKEY_CURRENT_USER, win::wide(RUN_KEY).as_ptr(), 0, std::ptr::null(), 0, access, std::ptr::null(), &mut key, std::ptr::null_mut())
    };
    (rc == 0).then_some(key)
}

/// It starts with Windows (for this user), from this copy of DeltaScope.
pub fn starts_with_windows() -> bool {
    let Some(key) = run_key(KEY_READ) else { return false };
    let mut buf = vec![0u16; 2048];
    let mut len = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegQueryValueExW(key, win::wide(RUN_VALUE).as_ptr(), std::ptr::null(), std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut len)
    };
    unsafe { RegCloseKey(key) };
    rc == 0 && run_command().is_some_and(|c| win::from_wide(&buf).eq_ignore_ascii_case(&c))
}

/// Makes it start with Windows for this user, or not.
pub fn set_starts_with_windows(on: bool) -> Result<(), String> {
    let key = run_key(KEY_WRITE).ok_or("Cannot open the Run key of the registry")?;
    let rc = if on {
        let cmd = run_command().ok_or("Cannot find DeltaScope.exe")?;
        let w = win::wide(&cmd);
        unsafe { RegSetValueExW(key, win::wide(RUN_VALUE).as_ptr(), 0, REG_SZ, w.as_ptr().cast(), (w.len() * 2) as u32) }
    } else {
        match unsafe { RegDeleteValueW(key, win::wide(RUN_VALUE).as_ptr()) } {
            2 => 0,
            rc => rc,
        }
    };
    unsafe { RegCloseKey(key) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("Cannot change the Run key of the registry: {}", win::error_message(rc)))
    }
}

// ---------------------------------------------------------------------------------------------
// Starting with Windows with administrator rights
// ---------------------------------------------------------------------------------------------

/// The scheduled task that starts it with administrator rights when the user signs in.
const ADMIN_TASK: &str = "DeltaScope background watch";
/// The folder in Program Files that holds the copy of DeltaScope the task runs.
const ADMIN_FOLDER: &str = "DeltaScope background watch";
const ADMIN_EXE: &str = "DeltaScope.exe";
/// The priority of the task: normal (scheduled tasks run below normal unless told otherwise).
const TASK_PRIORITY: u32 = 4;
/// HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND): there is no such task.
const NO_TASK: i32 = 0x8007_0002_u32 as i32;

/// Where the copy of DeltaScope started with administrator rights is kept. Only administrators can
/// change what is in Program Files, so a program without administrator rights cannot swap the
/// program the task starts, as it could a DeltaScope.exe in the user's folders.
fn admin_dir() -> PathBuf {
    settings::program_files_dir().join(ADMIN_FOLDER)
}

/// What the Task Scheduler answered when it failed.
#[derive(Debug)]
struct TaskError {
    /// HRESULT
    code: i32,
    message: String,
}

/// Runs `f` on the root folder of the Task Scheduler, in a thread of its own (the window's thread
/// is a single-threaded apartment).
fn with_tasks<T: Send>(f: impl FnOnce(&ITaskFolder) -> windows::core::Result<T> + Send) -> Result<T, TaskError> {
    std::thread::scope(|s| {
        s.spawn(|| {
            let _com = crate::scan::system::ComGuard::new();
            // The error is read, and its COM objects released, before COM is uninitialized
            unsafe { on_root(f) }.map_err(|e| TaskError { code: e.code().0, message: e.message() })
        })
        .join()
        .unwrap_or_else(|_| Err(TaskError { code: windows::Win32::Foundation::E_FAIL.0, message: "The Task Scheduler failed".into() }))
    })
}

/// `f` on the root folder of the Task Scheduler, in a thread where COM is initialized. Every object
/// is released on return (a temporary of the last expression of the thread would be released
/// after COM is uninitialized).
unsafe fn on_root<T>(f: impl FnOnce(&ITaskFolder) -> windows::core::Result<T>) -> windows::core::Result<T> {
    let svc: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
    let none = VARIANT::default();
    svc.Connect(&none, &none, &none, &none)?;
    let root = svc.GetFolder(&BSTR::from("\\"))?;
    f(&root)
}

/// It starts with Windows with administrator rights: the version of the copy the scheduled task
/// starts ("1.8.1", empty when it cannot be read). None without that task.
pub fn starts_as_admin() -> Option<String> {
    let exe = with_tasks(|root| unsafe {
        let action: IExecAction = root.GetTask(&BSTR::from(ADMIN_TASK))?.Definition()?.Actions()?.get_Item(1)?.cast()?;
        let mut path = BSTR::new();
        action.Path(&mut path)?;
        let path = path.display().to_string();
        Ok(path)
    })
    .ok()?;
    Some(crate::signature::version_facts(&exe).into_iter().find(|(k, _)| k == "Version").map(|(_, v)| v).unwrap_or_default())
}

/// Makes it start with Windows with administrator rights, or not: a scheduled task, at the user's
/// sign-in, runs a copy of this DeltaScope.exe kept in Program Files, with the data of this one.
/// The Run value goes then, not to start it twice. Administrators only.
pub fn set_starts_as_admin(on: bool) -> Result<(), String> {
    if !win::is_admin() {
        return Err("Run DeltaScope as administrator to change this".into());
    }
    let dir = admin_dir();
    if !on {
        match with_tasks(|root| unsafe { root.DeleteTask(&BSTR::from(ADMIN_TASK), 0) }) {
            Err(e) if e.code != NO_TASK => return Err(format!("Cannot delete the scheduled task \"{}\": {}", ADMIN_TASK, e.message)),
            _ => {}
        }
        remove_copy(&dir);
        return Ok(());
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = install_copy(&me, &dir)?;
    let user = crate::scan::exec_traces::current_user_sid().ok_or("Cannot read the account of this user")?;
    let (xml, sddl) = (task_xml(&exe, settings::data_dir(), &user), task_permissions(&user));
    with_tasks(|root| unsafe {
        root.RegisterTask(
            &BSTR::from(ADMIN_TASK),
            &BSTR::from(xml.as_str()),
            TASK_CREATE_OR_UPDATE.0,
            &VARIANT::default(),
            &VARIANT::default(),
            TASK_LOGON_INTERACTIVE_TOKEN,
            &VARIANT::from(sddl.as_str()),
        )
        .map(|_| ())
    })
    .map_err(|e| format!("Cannot add the scheduled task \"{}\": {}", ADMIN_TASK, e.message))?;
    set_starts_with_windows(false)
}

/// The scheduled task: at the user's sign-in, `exe` with the data of this DeltaScope, with the
/// highest rights of the account, without a time limit, at normal priority, on battery too.
fn task_xml(exe: &Path, data: &Path, user_sid: &str) -> String {
    let dir = exe.parent().unwrap_or(exe);
    let args = format!("{} {} {}", ARG, settings::DATA_ARG, quote_arg(&data.to_string_lossy()));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>DeltaScope</Author>
    <Description>Starts the background watch of DeltaScope with administrator rights when you sign in.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>{priority}</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>{args}</Arguments>
      <WorkingDirectory>{dir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#,
        user = xml_text(user_sid),
        priority = TASK_PRIORITY,
        exe = xml_text(&exe.to_string_lossy()),
        args = xml_text(&args),
        dir = xml_text(&dir.to_string_lossy()),
    )
}

/// Who may do what with the task: administrators and the system everything, the user read it (to
/// show the option without administrator rights). Nothing is inherited from the folder.
fn task_permissions(user_sid: &str) -> String {
    format!("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;{})", user_sid)
}

/// `s` between double quotes for a command line. Backslashes before the closing quote are doubled,
/// or it would read as a quote in the text ("C:\" would).
fn quote_arg(s: &str) -> String {
    let trailing = s.len() - s.trim_end_matches('\\').len();
    format!("\"{}{}\"", s, "\\".repeat(trailing))
}

fn xml_text(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Puts a copy of `me` in `dir`, unless the one there is the same. The one there may be running
/// (the background watch started with Windows): it is renamed then, and deleted when Windows
/// restarts.
fn install_copy(me: &Path, dir: &Path) -> Result<PathBuf, String> {
    let target = dir.join(ADMIN_EXE);
    if same_content(me, &target) {
        return Ok(target);
    }
    let fail = |e: std::io::Error| format!("Cannot copy DeltaScope to {}: {}", dir.display(), e);
    fs::create_dir_all(dir).map_err(fail)?;
    let new = dir.join(format!("{}.new", ADMIN_EXE));
    fs::copy(me, &new).map_err(fail)?;
    // Not marked as downloaded from the internet
    let _ = fs::remove_file(format!("{}:Zone.Identifier", new.display()));
    if target.exists() && fs::remove_file(&target).is_err() {
        let old = (1..100)
            .map(|i| dir.join(format!("{}.{}.old", ADMIN_EXE, i)))
            .find(|p| !p.exists() || fs::remove_file(p).is_ok())
            .ok_or_else(|| format!("Cannot replace {}", target.display()))?;
        fs::rename(&target, &old).map_err(fail)?;
        delete_at_restart(&old);
    }
    fs::rename(&new, &target).map_err(fail)?;
    Ok(target)
}

/// Deletes the copy and its folder; what is running is deleted when Windows restarts.
fn remove_copy(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        if fs::remove_file(e.path()).is_err() {
            delete_at_restart(&e.path());
        }
    }
    if fs::remove_dir(dir).is_err() {
        delete_at_restart(dir);
    }
}

/// The two files hold the same bytes.
fn same_content(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(x), Ok(y)) if x.len() == y.len() => matches!((fs::read(a), fs::read(b)), (Ok(p), Ok(q)) if p == q),
        _ => false,
    }
}

fn delete_at_restart(p: &Path) {
    let w = win::wide(&p.to_string_lossy());
    unsafe { MoveFileExW(w.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
}

/// Where the logs are written, one CSV file per day (left out of what the monitor watches).
pub fn log_dir() -> PathBuf {
    settings::data_dir().join("Background log")
}

fn today() -> String {
    let t = win::format_filetime(win::filetime_now());
    t.get(..10).unwrap_or("today").to_string()
}

fn log_file(day: &str) -> PathBuf {
    log_dir().join(format!("{}.csv", day))
}

/// Deletes the logs older than LOG_DAYS (named by their day, "2026-12-17.csv").
fn prune_logs() {
    let Ok(rd) = fs::read_dir(log_dir()) else { return };
    let mut days: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n.len() == 14 && n.ends_with(".csv")).collect();
    days.sort();
    let n = days.len().saturating_sub(LOG_DAYS as usize);
    for d in days.into_iter().take(n) {
        let _ = fs::remove_file(log_dir().join(d));
    }
}

/// The daily snapshots, oldest first.
pub fn daily_snapshots() -> Vec<PathBuf> {
    let suffix = format!(" - {}.dsnap", DAILY_NAME).to_lowercase();
    let mut v: Vec<PathBuf> = fs::read_dir(settings::snapshot_dir())
        .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.to_string_lossy().to_lowercase().ends_with(&suffix)).collect())
        .unwrap_or_default();
    v.sort();
    v
}

/// A daily snapshot is due: none was taken in the last 23 hours.
fn snapshot_due() -> bool {
    let newest = daily_snapshots().into_iter().filter_map(|p| fs::metadata(p).and_then(|m| m.modified()).ok()).max();
    newest.is_none_or(|t| t.elapsed().unwrap_or_default() >= Duration::from_secs(23 * 3600))
}

/// One row of the log (read back by watchlog.rs, which names the programs of comparisons).
pub(crate) fn csv_line(ev: &LiveEvent) -> String {
    let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
    let c = &*crate::identity::shared(&ev.change);
    let kind = match ev.kind {
        LiveKind::Added => "Added",
        LiveKind::Modified => "Modified",
        LiveKind::Deleted => "Deleted",
        LiveKind::Renamed => "Renamed",
        LiveKind::Info => "Info",
    };
    let recovery = c.info.iter().find(|(k, _)| k == crate::model::RECOVERY).map(|(_, v)| v.as_str()).unwrap_or("");
    format!(
        "{},{},{},{},{},{},{},{},{},{},{}\r\n",
        q(&win::format_filetime(ev.time)),
        q(kind),
        q(rules::label(&c.category)),
        q(crate::identity::log_path(&ev.change).as_deref().unwrap_or(&c.path)),
        q(&c.summary),
        q(if c.noise { "yes" } else { "" }),
        q(if c.sensitive { "yes" } else { "" }),
        q(&c.reason),
        q(&c.signer),
        q(c.program().unwrap_or("")),
        q(recovery)
    )
}

pub(crate) const CSV_HEADER: &str = "\u{feff}\"Time\",\"Action\",\"Category\",\"Path\",\"Details\",\"Noise\",\"Point of interest\",\"Reason\",\"Signature\",\"Program\",\"Can be recovered from\"\r\n";

fn notice(c: &Change) -> String {
    let what = format!("{} · {}", text::kind(c.kind), rules::label(&c.category));
    let reason = if c.reason.is_empty() { String::new() } else { format!("\n{}", c.reason) };
    format!("{}: {}{}", what, text::cut(&c.path, 120), reason)
}

struct State {
    hwnd: HWND,
    monitor: Monitor,
    settings: Settings,
    day: String,
    log: Option<fs::File>,
    changes: u64,
    interest: u64,
    /// Points of interest not notified yet.
    notes: Vec<String>,
    last_note: Option<Instant>,
    started: Instant,
    last_check: Option<Instant>,
    snapshot: Option<std::thread::JoinHandle<Result<String, String>>>,
    /// The network activity, and its history day by day
    net: Option<(std::sync::Arc<crate::netwatch::NetWatch>, crate::nethistory::History)>,
    /// Programs that used the network for the first time, not notified yet
    net_notes: Vec<String>,
    last_net_note: Option<Instant>,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    static TASKBAR_CREATED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut d: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    d.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    d.hWnd = hwnd;
    d.uID = 1;
    d
}

fn copy_into(dst: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
    dst[..w.len()].copy_from_slice(&w);
    dst[w.len()] = 0;
}

fn add_icon(hwnd: HWND, tip: &str) {
    let mut d = icon_data(hwnd);
    d.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    d.uCallbackMessage = WM_TRAY;
    d.hIcon = unsafe {
        let own = LoadIconW(GetModuleHandleW(std::ptr::null()), 1 as _);
        if !own.is_null() {
            own
        } else {
            LoadIconW(std::ptr::null_mut(), IDI_APPLICATION)
        }
    };
    copy_into(&mut d.szTip, tip);
    unsafe { Shell_NotifyIconW(NIM_ADD, &d) };
}

fn set_tip(hwnd: HWND, tip: &str) {
    let mut d = icon_data(hwnd);
    d.uFlags = NIF_TIP;
    copy_into(&mut d.szTip, tip);
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &d) };
}

fn notify(hwnd: HWND, title: &str, body: &str, warning: bool) {
    let mut d = icon_data(hwnd);
    d.uFlags = NIF_INFO;
    copy_into(&mut d.szInfoTitle, title);
    copy_into(&mut d.szInfo, body);
    d.dwInfoFlags = if warning { NIIF_WARNING } else { NIIF_INFO };
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &d) };
}

fn open_gui() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe).spawn();
    }
}

fn open_path(p: &std::path::Path) {
    let _ = fs::create_dir_all(if p.extension().is_some() { p.parent().unwrap_or(p) } else { p });
    let _ = crate::gui::open_file(&p.to_string_lossy());
}

impl State {
    fn tip(&self) -> String {
        let mut t = format!("DeltaScope: watching · {}", text::plural(self.changes, "change"));
        if self.interest > 0 {
            t.push_str(&format!(" · {}", text::plural(self.interest, "point of interest")));
        }
        if self.snapshot.is_some() {
            t.push_str(" · taking a snapshot");
        }
        t
    }

    fn write(&mut self, ev: &LiveEvent) {
        self.write_line(&csv_line(ev));
    }

    fn write_line(&mut self, line: &str) {
        let day = today();
        if self.log.is_none() || day != self.day {
            let _ = fs::create_dir_all(log_dir());
            let path = log_file(&day);
            let new = !path.exists();
            self.log = fs::OpenOptions::new().create(true).append(true).open(&path).ok();
            if new {
                if let Some(f) = self.log.as_mut() {
                    let _ = f.write_all(CSV_HEADER.as_bytes());
                }
                prune_logs();
            }
            self.day = day;
        }
        if let Some(f) = self.log.as_mut() {
            let _ = f.write_all(line.as_bytes());
        }
    }

    /// Programs that used the network for the first time: written to the log, and notified.
    fn network(&mut self) {
        let Some((net, history)) = self.net.as_mut() else { return };
        let first = history.tick(net);
        for f in first {
            let sig = crate::signature::check(&f.program);
            let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
            let unsigned = !sig.signed || !sig.valid;
            let details = format!("{} for the first time: {}", if f.incoming { "Reached from the network" } else { "Used the network" }, f.host);
            let line = format!(
                "{},{},{},{},{},{},{},{},{},{},{}\r\n",
                q(&win::format_filetime(f.time)),
                q("First use"),
                q("Network"),
                q(&f.program),
                q(&details),
                q(""),
                q(if unsigned { "yes" } else { "" }),
                q(if unsigned { "A program that is not signed used the network for the first time" } else { "" }),
                q(&sig.text),
                q(""),
                q("")
            );
            self.write_line(&line);
            self.changes += 1;
            if unsigned {
                self.interest += 1;
            }
            if self.settings.bg_notify {
                let name = crate::etw::file_name(&f.program).to_string();
                self.net_notes.push(format!("{} → {}{}", name, f.host, if unsigned { format!(" ({})", sig.text) } else { String::new() }));
            }
        }
        if !self.net_notes.is_empty() && self.last_net_note.is_none_or(|t| t.elapsed() >= NOTIFY_GAP) {
            let n = self.net_notes.len();
            let title = if n == 1 { "DeltaScope: a program used the network for the first time".to_string() } else { format!("DeltaScope: {} programs used the network for the first time", n) };
            let mut body = self.net_notes[..n.min(3)].join("\n");
            if n > 3 {
                body.push_str(&format!("\n… and {} more: see today's log", n - 3));
            }
            notify(self.hwnd, &title, &body, false);
            self.net_notes.clear();
            self.last_net_note = Some(Instant::now());
        }
    }

    /// Every second: new events, notifications, the network, the daily snapshot.
    fn tick(&mut self) {
        self.network();
        let events: Vec<LiveEvent> = self.monitor.events().try_iter().take(50_000).collect();
        for ev in &events {
            // Noise is left out, unless it deserves a look (a program dropped in a temporary
            // folder) or a copy of it was kept: then it is written down, without a notification
            let kept = ev.change.info(crate::model::RECOVERY_COPY).is_some();
            if ev.kind == LiveKind::Info || (ev.change.noise && !ev.change.sensitive && !kept) {
                continue;
            }
            self.changes += 1;
            self.write(ev);
            if ev.change.sensitive && !ev.change.noise {
                self.interest += 1;
                // The user's own alert rules are always notified
                if self.settings.bg_notify || rules::is_alert(&ev.change) {
                    self.notes.push(notice(&ev.change));
                }
            }
        }
        if !self.notes.is_empty() && self.last_note.is_none_or(|t| t.elapsed() >= NOTIFY_GAP) {
            let n = self.notes.len() as u64;
            let title = if n == 1 { "DeltaScope: a point of interest".to_string() } else { format!("DeltaScope: {} points of interest", n) };
            let mut body = self.notes[0].clone();
            if n > 1 {
                body.push_str(&format!("\n… and {} more: see today's log", n - 1));
            }
            notify(self.hwnd, &title, &body, true);
            self.notes.clear();
            self.last_note = Some(Instant::now());
        }
        // The daily snapshot
        if let Some(h) = self.snapshot.take_if(|h| h.is_finished()) {
            match h.join() {
                Ok(Ok(_)) => {
                    let all = daily_snapshots();
                    for old in all.iter().take(all.len().saturating_sub(DAILY_KEEP)) {
                        let _ = fs::remove_file(old);
                    }
                }
                Ok(Err(e)) => settings::log(&format!("Daily snapshot: {}", e)),
                Err(_) => settings::log("Daily snapshot: stopped unexpectedly"),
            }
        }
        let check_now = self.last_check.map_or(self.started.elapsed() >= FIRST_SNAPSHOT_DELAY, |t| t.elapsed() >= SNAPSHOT_CHECK);
        if check_now && self.snapshot.is_none() {
            self.last_check = Some(Instant::now());
            if self.settings.bg_snapshots && snapshot_due() {
                self.take_snapshot();
            }
        }
        set_tip(self.hwnd, &self.tip());
    }

    fn take_snapshot(&mut self) {
        if self.snapshot.is_some() {
            return;
        }
        let s = &self.settings;
        let o = ScanOptions {
            name: DAILY_NAME.into(),
            file_roots: s.file_roots(),
            exclude: vec![settings::snapshot_dir()],
            registry: s.registry,
            reg_roots: Vec::new(),
            system: s.system,
            prefer_mft: s.prefer_mft,
            output_dir: settings::snapshot_dir(),
            output_file: None,
            shadow_copy: false,
            wsl_files: s.wsl_files,
        };
        self.snapshot = std::thread::Builder::new()
            .name("daily snapshot".into())
            .spawn(move || scan::take_snapshot(&o, &ScanProgress::new()))
            .ok();
    }
}

fn with_state(f: impl FnOnce(&mut State)) {
    STATE.with(|s| {
        // A menu or a dialog runs its own message loop: a timer then finds the state in use
        if let Ok(mut s) = s.try_borrow_mut() {
            if let Some(s) = s.as_mut() {
                f(s);
            }
        }
    });
}

fn menu(hwnd: HWND) {
    unsafe {
        let m = CreatePopupMenu();
        let item = |id: usize, label: &str| {
            AppendMenuW(m, MF_STRING, id, win::wide(label).as_ptr());
        };
        item(MENU_OPEN, "Open DeltaScope");
        item(MENU_LOG, "Today's log");
        item(MENU_KEPT, "Kept copies of files");
        item(MENU_SNAPSHOT, "Take a snapshot now");
        AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
        item(MENU_EXIT, "Stop watching in the background");
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        // Needed for the menu to close when clicking elsewhere
        SetForegroundWindow(hwnd);
        let id = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, std::ptr::null()) as usize;
        DestroyMenu(m);
        command(hwnd, id);
    }
}

fn command(hwnd: HWND, id: usize) {
    match id {
        MENU_OPEN => open_gui(),
        MENU_LOG => open_path(&log_file(&today())),
        MENU_KEPT => open_path(&crate::vault::dir()),
        MENU_SNAPSHOT => with_state(|s| {
            s.take_snapshot();
            notify(hwnd, "DeltaScope", "Taking a snapshot…", false);
        }),
        MENU_EXIT => unsafe {
            DestroyWindow(hwnd);
        },
        _ => {}
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_TIMER => {
            with_state(|s| s.tick());
            0
        }
        WM_TRAY => {
            match lparam as u32 {
                WM_RBUTTONUP => menu(hwnd),
                WM_LBUTTONDBLCLK | NIN_BALLOONUSERCLICK => open_gui(),
                _ => {}
            }
            0
        }
        WM_COMMAND => {
            command(hwnd, wparam & 0xFFFF);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        m if m != 0 && m == TASKBAR_CREATED.with(|t| t.get()) => {
            // Explorer started again: the icon is gone with it
            let tip = STATE.with(|s| s.try_borrow().ok().and_then(|s| s.as_ref().map(|s| s.tip()))).unwrap_or_default();
            add_icon(hwnd, &tip);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Runs until asked to stop (from the window, the icon's menu, or when the user signs out).
pub fn run() -> i32 {
    // One at a time
    let mutex = unsafe { CreateMutexW(std::ptr::null(), 1, win::wide(MUTEX).as_ptr()) };
    if mutex.is_null() || unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        return 0;
    }
    let _mutex = win::Handle(mutex);
    let stop = unsafe { CreateEventW(std::ptr::null(), 1, 0, win::wide(STOP_EVENT).as_ptr()) };
    if stop.is_null() {
        return 1;
    }
    let _stop = win::Handle(stop);

    let s = Settings::load();
    let o = MonitorOptions {
        activity: None,
        files: true,
        file_roots: Vec::new(),
        exclude: vec![settings::snapshot_dir(), log_dir().to_string_lossy().to_string()],
        registry: true,
        reg_roots: Vec::new(),
        system: true,
        programs: true,
        // For the network history of each day, and the programs that use it for the first time
        network: true,
        // Without a program filter: the sensitive files read by programs they do not belong to
        reads: s.live_reads,
        id_alerts: s.id_alerts,
        vault: Some(s.vault()),
    };

    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let class = win::wide("DeltaScopeBackground");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: hinst,
            lpszClassName: class.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(0, class.as_ptr(), win::wide("DeltaScope").as_ptr(), WS_OVERLAPPED, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), hinst, std::ptr::null());
        if hwnd.is_null() {
            return 1;
        }
        TASKBAR_CREATED.with(|t| t.set(RegisterWindowMessageW(win::wide("TaskbarCreated").as_ptr())));
        let monitor = Monitor::start(o);
        let net = monitor.network().map(|n| (n, crate::nethistory::History::new(&log_dir())));
        let state = State {
            hwnd,
            net,
            net_notes: Vec::new(),
            last_net_note: None,
            monitor,
            settings: s,
            day: String::new(),
            log: None,
            changes: 0,
            interest: 0,
            notes: Vec::new(),
            last_note: None,
            started: Instant::now(),
            last_check: None,
            snapshot: None,
        };
        let tip = state.tip();
        STATE.with(|st| *st.borrow_mut() = Some(state));
        add_icon(hwnd, &tip);
        SetTimer(hwnd, TIMER_ID, 1000, None);

        let mut msg: MSG = std::mem::zeroed();
        'run: loop {
            let rc = MsgWaitForMultipleObjects(1, &stop, 0, u32::MAX, QS_ALLINPUT);
            if rc == WAIT_OBJECT_0 {
                DestroyWindow(hwnd);
            }
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                if msg.message == WM_QUIT {
                    break 'run;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        Shell_NotifyIconW(NIM_DELETE, &icon_data(hwnd));
    }
    if let Some(mut st) = STATE.with(|s| s.borrow_mut().take()) {
        st.tick();
        if let Some((net, history)) = st.net.as_mut() {
            history.write(net);
        }
        st.monitor.stop();
        if let Some(h) = st.snapshot.take() {
            let _ = h.join();
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_lines() {
        let mut c = Change::new("files", crate::model::ChangeKind::Added, r#"C:\Users\Test\a "b".exe"#);
        c.sensitive = true;
        c.reason = "Executable in a folder that is writable without administrator rights".into();
        let ev = LiveEvent::from_change(c, 134_000_000_000_000_000);
        let line = csv_line(&ev);
        assert!(line.contains(r#""C:\Users\Test\a ""b"".exe""#), "{}", line);
        assert!(line.ends_with("\r\n") && line.contains("\"yes\""));
        assert_eq!(line.matches("\",\"").count() + 1, CSV_HEADER.matches("\",\"").count() + 1);
    }

    #[test]
    fn run_command_names_this_program() {
        let c = run_command().unwrap();
        assert!(c.starts_with('"') && c.ends_with(ARG));
    }

    /// The Task Scheduler accepts the task as written (nothing is registered): the copy, with the
    /// data folder quoted even at the root of a drive, at sign-in, with the highest rights,
    /// without a time limit, at normal priority.
    #[test]
    fn the_task_is_accepted() {
        use windows::Win32::System::TaskScheduler::{TASK_RUNLEVEL_HIGHEST, TASK_RUNLEVEL_TYPE, TASK_VALIDATE_ONLY};
        let user = crate::scan::exec_traces::current_user_sid().unwrap();
        let exe = Path::new(r"C:\Program Files\R&D <tools>\DeltaScope.exe");
        let xml = task_xml(exe, Path::new(r"C:\"), &user);
        let sddl = task_permissions(&user);
        let (path, args, dir, level, limit, priority, validated) = with_tasks(|root| unsafe {
            let svc: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
            let none = VARIANT::default();
            svc.Connect(&none, &none, &none, &none)?;
            let def = svc.NewTask(0)?;
            def.SetXmlText(&BSTR::from(xml.as_str()))?;
            let action: IExecAction = def.Actions()?.get_Item(1)?.cast()?;
            let (mut path, mut args, mut dir) = (BSTR::new(), BSTR::new(), BSTR::new());
            action.Path(&mut path)?;
            action.Arguments(&mut args)?;
            action.WorkingDirectory(&mut dir)?;
            let mut level = TASK_RUNLEVEL_TYPE(0);
            def.Principal()?.RunLevel(&mut level)?;
            let (mut limit, mut priority) = (BSTR::new(), 0i32);
            def.Settings()?.ExecutionTimeLimit(&mut limit)?;
            def.Settings()?.Priority(&mut priority)?;
            // Registering a task that runs with the highest rights is for administrators. Only
            // checked, the task is not registered: there is no registered task to return then
            let validated = win::is_admin().then(|| {
                match root.RegisterTask(
                    &BSTR::from(ADMIN_TASK),
                    &BSTR::from(xml.as_str()),
                    TASK_VALIDATE_ONLY.0,
                    &VARIANT::default(),
                    &VARIANT::default(),
                    TASK_LOGON_INTERACTIVE_TOKEN,
                    &VARIANT::from(sddl.as_str()),
                ) {
                    Err(e) if e.code().is_err() => Err(e.message()),
                    _ => Ok(()),
                }
            });
            let text = |b: &BSTR| b.display().to_string();
            Ok((text(&path), text(&args), text(&dir), level, text(&limit), priority, validated))
        })
        .unwrap();
        assert_eq!(path, exe.to_string_lossy());
        assert_eq!(args, r#"--background --data "C:\\""#);
        assert_eq!(dir, r"C:\Program Files\R&D <tools>");
        assert_eq!((level, limit.as_str(), priority), (TASK_RUNLEVEL_HIGHEST, "PT0S", TASK_PRIORITY as i32));
        if let Some(v) = validated {
            v.unwrap();
        }
    }

    #[test]
    fn arguments_are_quoted() {
        assert_eq!(quote_arg(r"C:\Users\me\DeltaScope"), r#""C:\Users\me\DeltaScope""#);
        assert_eq!(quote_arg(r"D:\"), r#""D:\\""#);
    }

    /// The copy is made once, replaced when this DeltaScope differs, and removed with its folder.
    #[test]
    fn the_copy_is_made_replaced_and_removed() {
        let root = std::env::temp_dir().join(format!("deltascope-admin-copy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let (one, two, dir) = (root.join("one.exe"), root.join("two.exe"), root.join(ADMIN_FOLDER));
        fs::write(&one, b"first version").unwrap();
        fs::write(&two, b"second version").unwrap();
        let exe = install_copy(&one, &dir).unwrap();
        assert_eq!(exe, dir.join(ADMIN_EXE));
        assert_eq!(fs::read(&exe).unwrap(), b"first version");
        let written = fs::metadata(&exe).unwrap().modified().unwrap();
        assert_eq!(install_copy(&one, &dir).unwrap(), exe);
        assert_eq!(fs::metadata(&exe).unwrap().modified().unwrap(), written, "the same program is not copied again");
        install_copy(&two, &dir).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"second version");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        remove_copy(&dir);
        assert!(!dir.exists());
        let _ = fs::remove_dir_all(&root);
    }
}
