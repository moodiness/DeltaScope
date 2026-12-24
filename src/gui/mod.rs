//! The window: snapshots, comparison results, a snapshot opened on its own, live monitor and folder
//! comparison.

mod browse;
mod changes;
mod diff_view;
mod folders;
mod history_view;
mod identity_view;
mod actions_ui;
mod load_view;
mod network_view;
mod process_view;
mod read_view;
mod script_view;
mod live;
mod activity_view;
mod activity_chart;
mod traffic_view;
mod results;
mod snapshots;
mod timeline_view;

use std::sync::Arc;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, TryRecvError};
use eframe::egui::{self, Color32, RichText};

use crate::model::{ChangeKind, CompareResult, ScanProgress};
use crate::settings::{self, Settings};
use crate::{text, update, win};

/// Opens the window; `open`: a snapshot file to open in it.
pub fn run(open: Option<String>) {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(window_title())
            .with_inner_size([1360.0, 860.0])
            .with_min_inner_size([960.0, 620.0])
            .with_icon(Arc::new(app_icon())),
        centered: true,
        ..Default::default()
    };
    if let Err(e) = eframe::run_native(
        "DeltaScope",
        options,
        Box::new(|cc| {
            let mut app = App::new(cc);
            if let Some(f) = open {
                app.open_snapshot(f);
            }
            Ok(Box::new(app))
        }),
    ) {
        settings::log(&format!("Cannot open the window: {}", e));
        message_box(&format!("DeltaScope cannot open its window: {}", e));
    }
}

const UPDATE_CHECK_HOVER: &str = "Asks GitHub for the number of the latest version of DeltaScope; nothing is downloaded or installed.";
const RESTART_AS_ADMIN: &str = "Restart as administrator";
const RESTART_AS_ADMIN_HOVER: &str = "Reads protected folders and registry keys, and reads files much faster (NTFS master file table).";

/// The width of a button with this text in a row, with the space after it.
fn button_width(ui: &egui::Ui, text: &str) -> f32 {
    let font = egui::TextStyle::Button.resolve(ui.style());
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, Color32::PLACEHOLDER);
    galley.size().x + 2.0 * ui.spacing().button_padding.x + ui.spacing().item_spacing.x
}

fn window_title() -> String {
    format!("DeltaScope {}{}", env!("CARGO_PKG_VERSION"), if win::is_admin() { " (Administrator)" } else { "" })
}

fn message_box(text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    unsafe {
        MessageBoxW(std::ptr::null_mut(), win::wide(text).as_ptr(), win::wide("DeltaScope").as_ptr(), MB_OK | MB_ICONERROR);
    }
}

/// A delta (triangle) drawn in code, used as the window icon.
fn app_icon() -> egui::IconData {
    let n = 64usize;
    let mut rgba = vec![0u8; n * n * 4];
    let (ax, ay, bx, by, cx, cy) = (32.0f32, 6.0f32, 4.0f32, 58.0f32, 60.0f32, 58.0f32);
    let edge = |px: f32, py: f32, x0: f32, y0: f32, x1: f32, y1: f32| (x1 - x0) * (py - y0) - (y1 - y0) * (px - x0);
    for y in 0..n {
        for x in 0..n {
            // 4x4 supersampling for smooth edges
            let mut cover = 0u32;
            let mut inner = 0u32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let px = x as f32 + (sx as f32 + 0.5) / 4.0;
                    let py = y as f32 + (sy as f32 + 0.5) / 4.0;
                    let e0 = edge(px, py, ax, ay, bx, by);
                    let e1 = edge(px, py, bx, by, cx, cy);
                    let e2 = edge(px, py, cx, cy, ax, ay);
                    let inside = (e0 <= 0.0 && e1 <= 0.0 && e2 <= 0.0) || (e0 >= 0.0 && e1 >= 0.0 && e2 >= 0.0);
                    if inside {
                        cover += 1;
                        // Hollow centre: a smaller triangle
                        let (qx, qy) = ((px - 32.0) * 1.9 + 32.0, (py - 44.0) * 1.9 + 44.0);
                        let f0 = edge(qx, qy, ax, ay, bx, by);
                        let f1 = edge(qx, qy, bx, by, cx, cy);
                        let f2 = edge(qx, qy, cx, cy, ax, ay);
                        if (f0 <= 0.0 && f1 <= 0.0 && f2 <= 0.0) || (f0 >= 0.0 && f1 >= 0.0 && f2 >= 0.0) {
                            inner += 1;
                        }
                    }
                }
            }
            let i = (y * n + x) * 4;
            let t = y as f32 / n as f32;
            let (r, g, b) = ((40.0 + 30.0 * t) as u8, (150.0 + 60.0 * t) as u8, (250.0 - 40.0 * t) as u8);
            let a = ((cover - inner.min(cover)) as f32 / 16.0 * 255.0) as u8;
            rgba[i..i + 4].copy_from_slice(&[r, g, b, a]);
        }
    }
    egui::IconData { rgba, width: n as u32, height: n as u32 }
}

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let dir = format!("{}\\Fonts", win::windows_dir());
    let mut add = |name: &str, file: &str, family: egui::FontFamily, first: bool| {
        if let Ok(data) = std::fs::read(format!("{}\\{}", dir, file)) {
            fonts.font_data.insert(name.to_string(), Arc::new(egui::FontData::from_owned(data)));
            let list = fonts.families.entry(family).or_default();
            if first {
                list.insert(0, name.to_string());
            } else {
                list.push(name.to_string());
            }
        }
    };
    add("segoe", "segoeui.ttf", egui::FontFamily::Proportional, true);
    add("consolas", "consola.ttf", egui::FontFamily::Monospace, true);
    add("symbols", "seguisym.ttf", egui::FontFamily::Proportional, false);
    add("symbols-mono", "seguisym.ttf", egui::FontFamily::Monospace, false);
    ctx.set_fonts(fonts);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 5.0);
        s.spacing.button_padding = egui::vec2(10.0, 4.0);
        s.spacing.interact_size.y = 24.0;
        for (style, size) in [
            (egui::TextStyle::Body, 14.0),
            (egui::TextStyle::Button, 14.0),
            (egui::TextStyle::Monospace, 13.0),
            (egui::TextStyle::Small, 11.5),
            (egui::TextStyle::Heading, 20.0),
        ] {
            if let Some(f) = s.text_styles.get_mut(&style) {
                f.size = size;
            }
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Shared look
// ---------------------------------------------------------------------------------------------

pub fn kind_color(ui: &egui::Ui, k: ChangeKind) -> Color32 {
    let dark = ui.visuals().dark_mode;
    match (k, dark) {
        (ChangeKind::Added, true) => Color32::from_rgb(87, 201, 110),
        (ChangeKind::Added, false) => Color32::from_rgb(26, 127, 55),
        (ChangeKind::Modified, true) => Color32::from_rgb(110, 170, 255),
        (ChangeKind::Modified, false) => Color32::from_rgb(9, 105, 218),
        (ChangeKind::Deleted, true) => Color32::from_rgb(255, 115, 105),
        (ChangeKind::Deleted, false) => Color32::from_rgb(207, 34, 46),
    }
}

pub fn flag_color(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(245, 166, 35)
    } else {
        Color32::from_rgb(190, 100, 0)
    }
}

pub fn accent(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(80, 170, 255)
    } else {
        Color32::from_rgb(20, 100, 210)
    }
}

/// Fill of the main action buttons (white text on it stays readable).
pub fn button_fill(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(30, 105, 200)
    } else {
        Color32::from_rgb(20, 95, 200)
    }
}

/// The list of known vulnerable drivers in use, with the button that downloads the latest one
/// (DeltaScope goes online only then, and for the check for new versions the user agreed to). A
/// list not updated for more than STALE_DAYS days is pointed out. True when the button was
/// clicked: the caller then starts `App::update_driver_list`.
pub fn driver_list(ui: &mut egui::Ui) -> bool {
    let list = crate::loldrivers::current();
    let text = format!("Known vulnerable drivers: {}", list.describe());
    let hover = "Downloads the latest list from www.loldrivers.io: DeltaScope connects to it only when you click here. The next checks and comparisons use it.";
    // Wrapped: the button goes below the text where it does not fit beside it
    ui.horizontal_wrapped(|ui| match list.age_days().filter(|&d| d > crate::loldrivers::STALE_DAYS) {
        Some(days) => {
            ui.label(RichText::new(format!("⚠ {} · not updated for {} days", text, days)).small().color(flag_color(ui)));
            ui.button("⟳ Update").on_hover_text(hover).clicked()
        }
        None => {
            ui.label(RichText::new(text).small().weak());
            ui.small_button("Update").on_hover_text(hover).clicked()
        }
    })
    .inner
}

pub fn card(ui: &egui::Ui) -> egui::Frame {
    egui::Frame::NONE
        .fill(ui.visuals().faint_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(8.0)
        .inner_margin(egui::Margin::same(12))
}

// ---------------------------------------------------------------------------------------------
// Opening things
// ---------------------------------------------------------------------------------------------

fn shell_open(verb: &str, file: &str, args: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            win::wide(verb).as_ptr(),
            win::wide(file).as_ptr(),
            if args.is_empty() { std::ptr::null() } else { win::wide(args).as_ptr() },
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // Not a real handle: a number above 32 for success, else an error code
    let r = r as isize;
    if r > 32 {
        Ok(())
    } else {
        Err(format!("Cannot open {} (error {})", file, r))
    }
}

pub fn open_file(path: &str) -> Result<(), String> {
    shell_open("open", path, "")
}

/// Opens a web page in the default browser, through Explorer: the browser then never runs as
/// administrator, even when DeltaScope does.
pub fn open_url(url: &str) -> Result<(), String> {
    let explorer = format!(r"{}\explorer.exe", win::windows_dir());
    std::process::Command::new(explorer).arg(url).spawn().map(|_| ()).map_err(|e| format!("Cannot open {}: {}", url, e))
}

/// Shows a file or folder in Explorer, or its nearest existing parent.
pub fn show_in_explorer(path: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let mut p = std::path::PathBuf::from(path);
    if p.exists() {
        std::process::Command::new("explorer.exe").raw_arg(format!("/select,\"{}\"", path)).spawn().map_err(|e| e.to_string())?;
        return Ok(());
    }
    while let Some(parent) = p.parent().map(|x| x.to_path_buf()) {
        if parent.is_dir() {
            return open_file(&parent.to_string_lossy());
        }
        p = parent;
    }
    Err(format!("{} no longer exists", path))
}

/// Opens Registry Editor at a key (Registry Editor reopens the last key it showed).
pub fn open_regedit(key: &str) -> Result<(), String> {
    let long = |s: &str| -> String {
        let (root, rest) = s.split_once('\\').unwrap_or((s, ""));
        let root = match root.to_ascii_uppercase().as_str() {
            "HKLM" => "HKEY_LOCAL_MACHINE",
            "HKCU" => "HKEY_CURRENT_USER",
            "HKU" => "HKEY_USERS",
            "HKCR" => "HKEY_CLASSES_ROOT",
            "HKCC" => "HKEY_CURRENT_CONFIG",
            _ => root,
        }
        .to_string();
        if rest.is_empty() {
            format!("Computer\\{}", root)
        } else {
            format!("Computer\\{}\\{}", root, rest)
        }
    };
    // The deepest key that still exists
    let mut k = key.to_string();
    while crate::win::RegKey::open_path(&k).is_none() {
        match k.rfind('\\') {
            Some(i) => k.truncate(i),
            None => break,
        }
    }
    let applet = r"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit";
    let data = win::wide(&long(&k));
    unsafe {
        use windows_sys::Win32::System::Registry::{RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ};
        let mut h = std::ptr::null_mut();
        if RegCreateKeyExW(HKEY_CURRENT_USER, win::wide(applet).as_ptr(), 0, std::ptr::null(), 0, KEY_SET_VALUE, std::ptr::null(), &mut h, std::ptr::null_mut()) == 0 {
            RegSetValueExW(h, win::wide("LastKey").as_ptr(), 0, REG_SZ, data.as_ptr() as *const u8, (data.len() * 2) as u32);
            RegCloseKey(h);
        }
    }
    // "/m" opens another window if Registry Editor is already open
    shell_open("open", "regedit.exe", "/m")
}

fn restart_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    shell_open("runas", &exe.to_string_lossy(), "")
}

// ---------------------------------------------------------------------------------------------
// Background jobs
// ---------------------------------------------------------------------------------------------

pub enum JobOutput {
    Snapshot(Result<String, String>),
    Identity { result: Result<Box<crate::identity::Inventory>, String>, before: bool },
    Compare { result: Result<Box<CompareResult>, String>, folders: bool, title: String },
    /// A task that ends with a message (updating the list of vulnerable drivers)
    Message(Result<String, String>),
    /// A snapshot opened on its own
    Opened(Result<Box<browse::Opened>, String>),
    /// The history of an item across the saved snapshots
    History(Result<Box<crate::history::History>, String>),
    /// What changed in a text file
    TextDiff(Result<Box<diff_view::DiffView>, String>),
}

pub struct Job {
    pub title: String,
    pub progress: Arc<ScanProgress>,
    pub started: Instant,
    rx: Receiver<JobOutput>,
    /// The job counts folder comparison bytes in MB rather than files
    pub bytes: bool,
    /// Recording an installation: the user says when it is done.
    pub recording: Option<Arc<crate::record::Recording>>,
}

pub struct Toast {
    text: String,
    error: bool,
    since: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Snapshots,
    Results,
    Browse,
    Identity,
    Live,
    Folders,
}

/// Self-test used during development: DELTASCOPE_UI_SHOT="<tab>|<file.png>|<seconds>" opens a tab,
/// saves a screenshot of the window after the delay, then closes the window.
/// DELTASCOPE_UI_COMPARE="<before.dsnap>|<after.dsnap>", "folders|<a>|<b>" or "check" fills the results first,
/// DELTASCOPE_UI_LIVE=1 starts the live monitor, DELTASCOPE_UI_PROGRAM="<filter>" sets the program filter,
/// DELTASCOPE_UI_OPEN="<file.dsnap>|files|<folder>|<search>" (or "|registry|<key>") opens a snapshot.
struct Shot {
    file: String,
    at: Instant,
    requested: bool,
}

/// The check for a new version running in the background. `asked`: the user asked for it, and is
/// told its result even when there is nothing new.
struct UpdateCheck {
    rx: Receiver<Result<update::Version, String>>,
    asked: bool,
}

pub struct App {
    pub settings: Settings,
    shot: Option<Shot>,
    tab: Tab,
    snaps: snapshots::SnapshotsTab,
    results: Option<results::ResultsView>,
    browse: browse::BrowseTab,
    identity: identity_view::IdentityView,
    live: live::LiveTab,
    folders: folders::FoldersTab,
    job: Option<Job>,
    toast: Option<Toast>,
    history: Option<history_view::HistoryView>,
    diff: Option<diff_view::DiffView>,
    update_check: Option<UpdateCheck>,
    /// A newer version of DeltaScope, until the user closes its bar.
    new_version: Option<update::Version>,
}

impl App {
    fn new(cc: &eframe::CreationContext) -> App {
        setup_fonts(&cc.egui_ctx);
        let settings = Settings::load();
        // Shadow copies of snapshots deleted since: deleted too (as administrator)
        std::thread::spawn(crate::recover::forget_orphan_shadows);
        let mut app = App {
            snaps: snapshots::SnapshotsTab::new(&settings),
            live: live::LiveTab::new(&settings),
            folders: folders::FoldersTab::default(),
            settings,
            shot: None,
            tab: Tab::Snapshots,
            results: None,
            browse: browse::BrowseTab::default(),
            identity: identity_view::IdentityView::default(),
            job: None,
            history: None,
            diff: None,
            toast: None,
            update_check: None,
            new_version: None,
        };
        app.self_test();
        app.daily_update_check(&cc.egui_ctx);
        app
    }

    /// The check for a new version at start, once a day, when the user agreed to it; in between,
    /// the version the last check found.
    fn daily_update_check(&mut self, ctx: &egui::Context) {
        if self.settings.update_check != Some(true) {
            return;
        }
        if update::due(self.settings.update_checked, win::filetime_now()) {
            self.check_for_update(ctx, false);
        } else {
            self.new_version = update::parse(&self.settings.update_latest).filter(|&v| v > update::current());
        }
    }

    /// Asks GitHub for the latest version, in the background; `asked`: by the user.
    fn check_for_update(&mut self, ctx: &egui::Context, asked: bool) {
        if self.update_check.is_some() {
            return;
        }
        let (tx, rx) = crossbeam_channel::bounded(1);
        let ctx = ctx.clone();
        std::thread::Builder::new()
            .name("update check".into())
            .spawn(move || {
                let _ = tx.send(update::latest());
                ctx.request_repaint();
            })
            .expect("thread");
        self.update_check = Some(UpdateCheck { rx, asked });
    }

    fn poll_update_check(&mut self) {
        let Some(check) = &self.update_check else { return };
        let result = match check.rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("the check stopped unexpectedly".into()),
        };
        let asked = check.asked;
        self.update_check = None;
        match result {
            Ok(latest) => {
                self.settings.update_checked = win::filetime_now();
                self.settings.update_latest = update::text(latest);
                self.settings.save();
                if latest > update::current() {
                    self.new_version = Some(latest);
                    if asked {
                        self.info(format!("DeltaScope {} is out.", update::text(latest)));
                    }
                } else if asked {
                    self.info(format!("No newer version: the latest is DeltaScope {}.", update::text(latest)));
                }
            }
            // The check at start fails quietly (no Internet...): it is made again at the next start
            Err(e) if asked => self.error(format!("Cannot check for a new version: {}.", e)),
            Err(_) => {}
        }
    }

    fn self_test(&mut self) {
        let Ok(v) = std::env::var("DELTASCOPE_UI_SHOT") else { return };
        let parts: Vec<&str> = v.split('|').collect();
        self.tab = match parts.first().copied().unwrap_or("") {
            "results" => Tab::Results,
            "browse" => Tab::Browse,
            "identity" => Tab::Identity,
            "live" => Tab::Live,
            "folders" => Tab::Folders,
            _ => Tab::Snapshots,
        };
        let secs: f64 = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(1.5);
        if let Some(f) = parts.get(1) {
            self.shot = Some(Shot { file: f.to_string(), at: Instant::now() + Duration::from_secs_f64(secs), requested: false });
        }
        if let Ok(c) = std::env::var("DELTASCOPE_UI_COMPARE") {
            let p = ScanProgress::new();
            let c: Vec<&str> = c.split('|').collect();
            let (r, folders) = if c.first() == Some(&"check") {
                (crate::scan::security_check(&p, self.settings.signatures), false)
            } else if c.first() == Some(&"folders") && c.len() == 3 {
                (crate::dircompare::run(c[1], c[2], true, &p), true)
            } else if c.len() == 2 {
                (crate::compare::run(c[0], c[1], &p, self.settings.signatures), false)
            } else {
                (Err("DELTASCOPE_UI_COMPARE: expected two paths".into()), false)
            };
            match r {
                Ok(r) => self.results = Some(results::ResultsView::new(r, "Self-test comparison".into(), folders, self.settings.hide_noise)),
                Err(e) => self.error(e),
            }
        }
        if let Ok(o) = std::env::var("DELTASCOPE_UI_OPEN") {
            let (file, rest) = o.split_once('|').unwrap_or((o.as_str(), ""));
            match browse::open(file, &ScanProgress::new(), self.settings.signatures) {
                Ok(opened) => {
                    let mut b = browse::Browse::new(*opened, self.settings.hide_noise);
                    b.go_to(rest);
                    self.browse.open = Some(b);
                }
                Err(e) => self.error(e),
            }
        }
        // "<old file>|<new file>": the window of the lines that changed
        if let Some((old, new)) = std::env::var("DELTASCOPE_UI_DIFF").ok().as_deref().and_then(|v| v.split_once('|')) {
            match crate::textdiff::diff_files(old, new) {
                Ok(d) => self.diff = Some(diff_view::DiffView::new(new.to_string(), format!("the file {}", old), d)),
                Err(e) => self.error(e),
            }
        }
        // "<snapshot folder>|<path>": the history of a file or folder
        if let Some((folder, path)) = std::env::var("DELTASCOPE_UI_HISTORY").ok().as_deref().and_then(|v| v.split_once('|')) {
            self.show_history(crate::history::Target::Path(path.to_string()), vec![folder.to_string()], crate::win::computer_name());
        }
        if let Ok(v) = std::env::var("DELTASCOPE_UI_LIVE") {
            if v.starts_with("reads") {
                self.live.follow_reads();
            }
            self.live.start_now();
            if matches!(v.as_str(), "activity" | "packets" | "activity-chart") {
                self.live.show_activity(v.as_str());
            }
            // "network|<program>": the network activity, that program selected
            if let Some(rest) = v.strip_prefix("network-day|") {
                self.live.show_network_day(rest);
            } else if let Some(rest) = v.strip_prefix("network") {
                self.live.show_network(rest.trim_start_matches('|'));
            }
            // "processes|<find>": the processes started, filtered
            if let Some(rest) = v.strip_prefix("processes") {
                self.live.show_processes(rest.trim_start_matches('|'));
            }
            // "loads|<find>", "reads|<find>", "scripts|<find>": the DLLs and drivers loaded, the
            // files read (the option is turned on first), the scripts run
            if let Some(rest) = v.strip_prefix("loads") {
                self.live.show_loads(rest.trim_start_matches('|'));
            }
            if let Some(rest) = v.strip_prefix("reads") {
                self.live.show_reads(rest.trim_start_matches('|'));
            }
            if let Some(rest) = v.strip_prefix("scripts") {
                self.live.show_scripts(rest.trim_start_matches('|'));
            }
        }
        if let Ok(p) = std::env::var("DELTASCOPE_UI_PROGRAM") {
            self.live.set_program_filter(&p);
            if let Some(r) = self.results.as_mut() {
                r.set_program_filter(&p);
            }
        }
    }

    fn poll_shot(&mut self, ctx: &egui::Context) {
        let Some(s) = &mut self.shot else { return };
        if !s.requested && Instant::now() >= s.at {
            let (file, window) = (s.file.clone(), ctx.clone());
            ctx.request_screenshot(move |img| {
                if let Err(e) = image::save_buffer(&file, img.as_raw(), img.width() as u32, img.height() as u32, image::ExtendedColorType::Rgba8) {
                    settings::log(&format!("Screenshot failed: {}", e));
                }
                window.send_viewport_cmd(egui::ViewportCommand::Close);
            });
            s.requested = true;
        }
        ctx.request_repaint_after(Duration::from_millis(50));
    }

    pub fn info(&mut self, text: impl Into<String>) {
        self.toast = Some(Toast { text: text.into(), error: false, since: Instant::now() });
    }

    pub fn error(&mut self, text: impl Into<String>) {
        let t = text.into();
        settings::log(&t);
        self.toast = Some(Toast { text: t, error: true, since: Instant::now() });
    }

    pub fn busy(&self) -> bool {
        self.job.is_some()
    }

    /// Opens a snapshot on its own, in the Browse snapshot tab.
    pub fn open_snapshot(&mut self, file: String) {
        if self.busy() {
            return;
        }
        let sig = self.settings.signatures;
        // The one open is replaced: free its memory first
        self.browse.open = None;
        self.start_job("Opening the snapshot", false, move |p| JobOutput::Opened(browse::open(&file, p, sig)));
    }

    /// Reads the history of an item in the snapshots of these folders taken on that PC.
    pub fn show_history(&mut self, target: crate::history::Target, folders: Vec<String>, machine: String) {
        self.start_job("Reading the history", false, move |p| {
            let snaps = crate::history::snapshots(&folders, Some(&machine));
            if snaps.is_empty() {
                return JobOutput::History(Err(format!("There is no saved snapshot of this PC in {}.", folders.join(" or "))));
            }
            JobOutput::History(Ok(Box::new(crate::history::trace(&target, snaps, p))))
        });
    }

    /// Compares a changed text file with an earlier version of it, when one was kept.
    pub fn show_text_diff(&mut self, c: &crate::model::Change) {
        let Some((old, from)) = crate::recover::earlier_version(c) else {
            self.error(
                "No earlier version of this file was kept, so its lines cannot be compared. The live monitor keeps every version of the files listed in \"Keep copies of new files\"; shadow copies keep earlier versions of whole drives."
                    .to_string(),
            );
            return;
        };
        let path = c.path.clone();
        self.start_job("Comparing the two versions", false, move |_| {
            JobOutput::TextDiff(crate::textdiff::diff_files(&old, &path).map(|d| Box::new(diff_view::DiffView::new(path, from, d))))
        });
    }

    /// Downloads the latest list of known vulnerable drivers.
    pub fn update_driver_list(&mut self) {
        self.start_job("Updating the list of vulnerable drivers", false, |p| JobOutput::Message(crate::loldrivers::update(None, p)));
    }

    /// Runs `work` on a background thread; its output is handled in `poll_job`.
    pub fn start_job(&mut self, title: &str, bytes: bool, work: impl FnOnce(&ScanProgress) -> JobOutput + Send + 'static) {
        let progress = Arc::new(ScanProgress::new());
        let (tx, rx) = crossbeam_channel::bounded(1);
        let p = progress.clone();
        std::thread::Builder::new()
            .name("job".into())
            .spawn(move || {
                let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&p)))
                    .unwrap_or_else(|_| JobOutput::Snapshot(Err("Internal error (see error.log)".into())));
                let _ = tx.send(out);
            })
            .expect("thread");
        self.job = Some(Job { title: title.to_string(), progress, started: Instant::now(), rx, bytes, recording: None });
    }

    fn poll_job(&mut self) {
        let Some(job) = &self.job else { return };
        let out = match job.rx.try_recv() {
            Ok(o) => o,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => JobOutput::Snapshot(Err("The task stopped unexpectedly".into())),
        };
        let cancelled = job.progress.cancelled();
        let secs = job.started.elapsed().as_secs_f64();
        self.job = None;
        match out {
            JobOutput::Identity { result: Ok(data), before } => {
                self.identity.loaded(*data, before);
                self.tab = Tab::Identity;
            }
            JobOutput::Snapshot(Ok(file)) => {
                self.snaps.refresh();
                self.snaps.select_only(&file);
                self.info(format!("Snapshot saved in {:.1} s.", secs));
            }
            JobOutput::Compare { result: Ok(r), folders, title } => {
                let n = r.changes.iter().filter(|c| !c.noise).count();
                self.info(format!("{} found in {:.1} s.", text::plural(n as u64, "change"), secs));
                self.results = Some(results::ResultsView::new(*r, title, folders, self.settings.hide_noise));
                self.tab = Tab::Results;
                self.snaps.refresh();
            }
            JobOutput::Opened(Ok(o)) => {
                let flagged = o.check.as_ref().map_or(0, |r| r.changes.iter().filter(|c| c.sensitive && !c.noise).count() as u64);
                self.browse.open = Some(browse::Browse::new(*o, self.settings.hide_noise));
                self.tab = Tab::Browse;
                self.info(if flagged > 0 {
                    let what = if flagged == 1 { "point of interest" } else { "points of interest" };
                    format!("Snapshot opened in {:.1} s: {} {} to look at.", secs, text::num(flagged), what)
                } else {
                    format!("Snapshot opened in {:.1} s.", secs)
                });
            }
            JobOutput::History(Ok(h)) => {
                let changed = h.steps.iter().filter(|s| s.changed()).count();
                self.info(format!(
                    "{} read in {:.1} s: {}.",
                    text::plural(h.steps.len() as u64, "snapshot"),
                    secs,
                    if changed == 0 { "no change".to_string() } else { text::plural(changed as u64, "change") }
                ));
                self.history = Some(history_view::HistoryView::new(*h, false));
            }
            JobOutput::TextDiff(Ok(v)) => self.diff = Some(*v),
            JobOutput::Message(r) => match r {
                Ok(m) => self.info(m),
                Err(e) if cancelled || e == crate::compare::CANCELLED => self.info("Cancelled."),
                Err(e) => self.error(e),
            },
            JobOutput::Snapshot(Err(e))
            | JobOutput::Compare { result: Err(e), .. }
            | JobOutput::Identity { result: Err(e), .. }
            | JobOutput::Opened(Err(e))
            | JobOutput::History(Err(e))
            | JobOutput::TextDiff(Err(e)) => {
                if cancelled || e == crate::scan::CANCELLED || e == crate::compare::CANCELLED {
                    self.info("Cancelled.");
                } else {
                    self.error(e);
                }
            }
        }
    }

    fn job_window(&mut self, ctx: &egui::Context) {
        let Some(job) = &self.job else { return };
        let p = &job.progress;
        let mut cancel = false;
        egui::Window::new(RichText::new(&job.title).strong())
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .fixed_size([520.0, 0.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    let phase = p.phase();
                    ui.label(if phase.is_empty() { "Working…".to_string() } else { phase });
                });
                ui.add_space(6.0);
                let get = |c: &std::sync::atomic::AtomicU64| ScanProgress::get(c);
                egui::Grid::new("job-grid").num_columns(2).spacing([24.0, 4.0]).show(ui, |ui| {
                    let rows = [
                        ("Files", get(&p.files), ""),
                        ("Folders", get(&p.dirs), ""),
                        ("Registry keys", get(&p.keys), ""),
                        if job.bytes { ("Data compared", get(&p.values), " MB") } else { ("Registry values", get(&p.values), "") },
                        ("System items", get(&p.sys_items), ""),
                        ("Items compared", get(&p.compared), ""),
                        ("Signatures checked", get(&p.signatures), ""),
                    ];
                    for (label, v, unit) in rows {
                        if v > 0 {
                            ui.label(label);
                            ui.label(format!("{}{}", text::num(v), unit));
                            ui.end_row();
                        }
                    }
                    ui.label("Elapsed");
                    ui.label(format!("{:.1} s", job.started.elapsed().as_secs_f64()));
                    ui.end_row();
                });
                let dir = p.dir();
                let key = p.key();
                for s in [dir, key] {
                    if !s.is_empty() {
                        ui.add(egui::Label::new(RichText::new(s).small().weak()).truncate());
                    }
                }
                ui.add_space(6.0);
                if let Some(r) = &job.recording {
                    if !r.done.load(std::sync::atomic::Ordering::Relaxed) && !p.cancelled() {
                        ui.label(
                            RichText::new("When the installation is done but a program keeps running (an app it opened, for example), say so here.")
                                .small()
                                .weak(),
                        );
                    }
                }
                ui.horizontal(|ui| {
                    if let Some(r) = &job.recording {
                        if !r.done.load(std::sync::atomic::Ordering::Relaxed) && !p.cancelled() && ui.button("✔  The installation is done").clicked() {
                            r.done.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    if p.cancelled() {
                        ui.label("Stopping…");
                    } else if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        if cancel {
            p.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Δ").size(24.0).strong().color(accent(ui)));
                ui.label(RichText::new("DeltaScope").size(19.0).strong());
                ui.add_space(18.0);
                let live_label = self.live.activity.capture_label().unwrap_or(if self.live.running() { "● Live" } else { "Live monitor" });
                let tabs = [
                    (Tab::Snapshots, "Snapshots"),
                    (Tab::Results, "Results"),
                    (Tab::Browse, "Browse snapshot"),
                    (Tab::Identity, "Identity"),
                    (Tab::Live, live_label),
                    (Tab::Folders, "Compare folders"),
                ];
                for (t, label) in tabs {
                    let mut text = RichText::new(label).size(15.0);
                    if t == Tab::Live && self.live.running() {
                        text = text.color(Color32::from_rgb(235, 80, 80));
                    }
                    if ui.selectable_label(self.tab == t, text).clicked() {
                        self.tab = t;
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // The tabs come first: where the window is too narrow for the administrator
                    // state beside them, the title bar tells it, and the menu has the restart
                    let admin = win::is_admin();
                    let state = if admin { "Administrator" } else { RESTART_AS_ADMIN };
                    let beside = button_width(ui, "☰") + button_width(ui, state) <= ui.available_width();
                    ui.menu_button("☰", |ui| self.menu(ui, !beside && !admin)).response.on_hover_text("Noise rules, alert rules, data folder, new versions");
                    if beside {
                        if admin {
                            ui.label(RichText::new(state).color(Color32::from_rgb(87, 201, 110)));
                        } else if ui.button(state).on_hover_text(RESTART_AS_ADMIN_HOVER).clicked() {
                            self.restart_elevated(ui.ctx());
                        }
                    }
                });
            });
            ui.add_space(4.0);
        });
    }

    /// The menu of the top bar. `restart`: with "Restart as administrator", the bar having no room
    /// for it.
    fn menu(&mut self, ui: &mut egui::Ui, restart: bool) {
        if ui.button("Noise rules").on_hover_text("Your own noise rules (a text file)").clicked() {
            ui.close();
            let _ = settings::load_noise_patterns();
            if let Err(e) = shell_open("open", "notepad.exe", &format!("\"{}\"", settings::noise_file().display())) {
                self.error(e);
            }
        }
        if ui
            .button("Alert rules")
            .on_hover_text("Your own alert rules (a text file): the changes in the folders, files and registry keys you list there are points of interest, notified by the background watch")
            .clicked()
        {
            ui.close();
            let _ = settings::load_alert_patterns();
            if let Err(e) = shell_open("open", "notepad.exe", &format!("\"{}\"", settings::alert_file().display())) {
                self.error(e);
            }
        }
        if ui.button("Data folder").on_hover_text(settings::data_dir().display().to_string()).clicked() {
            ui.close();
            if let Err(e) = open_file(&settings::data_dir().to_string_lossy()) {
                self.error(e);
            }
        }
        if restart {
            ui.separator();
            if ui.button(RESTART_AS_ADMIN).on_hover_text(RESTART_AS_ADMIN_HOVER).clicked() {
                ui.close();
                self.restart_elevated(ui.ctx());
            }
        }
        ui.separator();
        if let Some(v) = self.new_version {
            if ui.button(format!("⬆ DeltaScope {} is out", update::text(v))).on_hover_text(update::release_page(v)).clicked() {
                ui.close();
                self.open_release_page(v);
            }
        }
        let checking = self.update_check.is_some();
        let label = if checking { "Checking for a new version…" } else { "Check for a new version" };
        if ui.add_enabled(!checking, egui::Button::new(label)).on_hover_text(UPDATE_CHECK_HOVER).clicked() {
            ui.close();
            self.check_for_update(ui.ctx(), true);
        }
        let mut daily = self.settings.update_check == Some(true);
        if ui.checkbox(&mut daily, "Check once a day").on_hover_text(UPDATE_CHECK_HOVER).changed() {
            self.settings.update_check = Some(daily);
            self.settings.save();
            self.daily_update_check(ui.ctx());
        }
    }

    fn open_release_page(&mut self, v: update::Version) {
        if let Err(e) = open_url(&update::release_page(v)) {
            self.error(e);
        }
    }

    /// Below the top bar: whether to check for new versions, until the user answered, then the
    /// new version when there is one.
    fn update_bar(&mut self, ui: &mut egui::Ui) {
        if self.settings.update_check.is_none() {
            let mut answer = None;
            egui::Panel::top("update").show(ui, |ui| {
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("ℹ").color(accent(ui)));
                    ui.label("Check once a day whether a new version of DeltaScope is out? It only asks GitHub for the number of the latest version: nothing is downloaded or installed.");
                    if ui.button("Check once a day").clicked() {
                        answer = Some(true);
                    }
                    if ui.button("Do not check").clicked() {
                        answer = Some(false);
                    }
                });
                ui.add_space(2.0);
            });
            if let Some(a) = answer {
                self.settings.update_check = Some(a);
                self.settings.save();
                self.daily_update_check(ui.ctx());
            }
            return;
        }
        let Some(v) = self.new_version else { return };
        let mut close = false;
        egui::Panel::top("update").show(ui, |ui| {
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("⬆ DeltaScope {} is out (this one is {}).", update::text(v), env!("CARGO_PKG_VERSION"))).color(accent(ui)));
                if ui.button("Open its page").on_hover_text(update::release_page(v)).clicked() {
                    self.open_release_page(v);
                }
                if ui.small_button("✕").on_hover_text("Hides this until DeltaScope starts again").clicked() {
                    close = true;
                }
            });
            ui.add_space(2.0);
        });
        if close {
            self.new_version = None;
        }
    }

    fn restart_elevated(&mut self, ctx: &egui::Context) {
        match restart_as_admin() {
            Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Err(_) => self.info("Restart cancelled."),
        }
    }

    fn toast_bar(&mut self, ui: &mut egui::Ui) {
        let expired = self.toast.as_ref().is_some_and(|t| t.since.elapsed() > Duration::from_secs(if t.error { 20 } else { 8 }));
        if expired {
            self.toast = None;
        }
        let Some(t) = &self.toast else { return };
        let (text, error) = (t.text.clone(), t.error);
        let mut close = false;
        egui::Panel::bottom("toast").show(ui, |ui| {
            ui.horizontal(|ui| {
                let c = if error { Color32::from_rgb(255, 110, 100) } else { accent(ui) };
                ui.label(RichText::new(if error { "⚠" } else { "ℹ" }).color(c));
                ui.add(egui::Label::new(RichText::new(text).color(c)).wrap());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("✕").clicked() {
                        close = true;
                    }
                });
            });
        });
        if close {
            self.toast = None;
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &ui.ctx().clone();
        self.poll_shot(ctx);
        self.poll_job();
        self.poll_update_check();
        self.live.poll();
        self.top_bar(ui);
        if self.live.activity.capture_label().is_some() {
            egui::Panel::top("active-packet-capture").show(ui, |ui| {
                ui.horizontal_wrapped(|ui| self.live.activity.traffic.badge(ui));
            });
        }
        self.update_bar(ui);
        self.toast_bar(ui);
        // A snapshot dropped on the window opens
        let dropped = ctx.input(|i| {
            i.raw.dropped_files.iter().map(|f| f.path()).find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("dsnap"))).map(|p| p.to_path_buf())
        });
        if let Some(f) = dropped {
            self.open_snapshot(f.to_string_lossy().to_string());
        }
        let busy = self.busy();
        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_enabled_ui(!busy, |ui| match self.tab {
                Tab::Snapshots => snapshots::show(self, ui),
                Tab::Results => results::show(self, ui),
                Tab::Browse => browse::show(self, ui),
                Tab::Identity => identity_view::show(self, ui),
                Tab::Live => live::show(self, ui),
                Tab::Folders => folders::show(self, ui),
            });
        });
        if let Some(v) = self.history.as_mut() {
            if !history_view::show(ctx, v) {
                self.history = None;
            }
        }
        if let Some(v) = self.diff.as_mut() {
            if !diff_view::show(ctx, v) {
                self.diff = None;
            }
        }
        self.job_window(ctx);
        if self.job.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        } else if self.live.running() {
            ctx.request_repaint_after(Duration::from_millis(250));
        } else if self.toast.is_some() {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.live.shutdown();
        if let Some(j) = &self.job {
            j.progress.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.settings.save();
    }
}
