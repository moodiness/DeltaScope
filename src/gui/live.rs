//! Live monitor: changes appear as they happen.

use std::io::Write;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};

use super::changes::{self, Counts, DetailAction, Filters, ProgramBox, Row, TableAction};
use super::{open_file, App};
use crate::model::{CompareResult, SnapshotHeader};
use crate::monitor::{LiveEvent, LiveKind, Monitor, MonitorOptions};
use crate::settings::{self, Settings};
use crate::{byprogram, compare, report, rules, text, win};

/// Oldest events are dropped beyond this many.
const MAX_EVENTS: usize = 2_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LiveView {
    Activity,
    Capture,
    Changes,
    Network,
    Processes,
    Loads,
    Reads,
    Scripts,
}

pub struct LiveTab {
    monitor: Option<Monitor>,
    pub(super) activity: super::activity_view::Pane,
    starting: Option<std::thread::JoinHandle<Monitor>>,
    finishing: Option<std::thread::JoinHandle<()>>,
    period: Option<(u64, u64)>,
    events: Vec<LiveEvent>,
    filtered: Vec<usize>,
    filters: Filters,
    counts: Counts,
    selected: Option<usize>,
    follow: bool,
    paused: bool,
    dirty: bool,
    files: bool,
    registry: bool,
    system: bool,
    network: bool,
    /// Follow the files read (the program filter's programs, and sensitive files)
    reads: bool,
    id_alerts: crate::id_access::Alerts,
    id_banner: Option<(String, Instant)>,
    /// The program filter given to the monitor for the files read
    read_programs: Option<String>,
    /// The changes, or the network activity per program
    view: LiveView,
    net: super::network_view::NetPane,
    procs: super::process_view::ProcPane,
    loads: super::load_view::LoadPane,
    read_pane: super::read_view::ReadPane,
    scripts: super::script_view::ScriptPane,
    /// Keep copies of new files, and of these patterns.
    vault: bool,
    vault_patterns: Vec<String>,
    /// The patterns being edited.
    patterns_dialog: Option<String>,
    /// Watching in the background: whether it runs and starts with Windows, read now and then.
    bg_running: bool,
    bg_with_windows: bool,
    bg_checked: Option<Instant>,
    /// It starts with Windows with administrator rights: the version of the copy that starts. Read
    /// less often, from the Task Scheduler.
    bg_admin: Option<String>,
    bg_admin_checked: Option<Instant>,
    started: Option<Instant>,
    started_ft: u64,
    ran_for: Duration,
    noise_dialog: Option<String>,
    status: String,
}

impl LiveTab {
    pub fn new(s: &Settings) -> LiveTab {
        LiveTab {
            monitor: None,
            activity: Default::default(),
            starting: None,
            finishing: None,
            period: None,
            events: Vec::new(),
            filtered: Vec::new(),
            filters: Filters::new(s.hide_noise),
            counts: Counts::default(),
            selected: None,
            follow: true,
            paused: false,
            dirty: false,
            files: s.live_files,
            registry: s.live_registry,
            system: s.live_system,
            network: s.live_network,
            reads: s.live_reads,
            id_alerts: s.id_alerts,
            id_banner: None,
            read_programs: None,
            view: LiveView::Changes,
            net: Default::default(),
            procs: Default::default(),
            loads: Default::default(),
            read_pane: Default::default(),
            scripts: Default::default(),
            vault: s.vault_added,
            vault_patterns: s.vault_patterns.clone(),
            patterns_dialog: None,
            bg_running: false,
            bg_with_windows: false,
            bg_checked: None,
            bg_admin: None,
            bg_admin_checked: None,
            started: None,
            started_ft: 0,
            ran_for: Duration::ZERO,
            noise_dialog: None,
            status: String::new(),
        }
    }

    pub fn show_activity(&mut self, view: &str) {
        self.view = if view == "packets" { LiveView::Capture } else { LiveView::Activity };
        self.activity.auto_chart = view == "activity-chart";
    }

    pub fn running(&self) -> bool {
        self.monitor.is_some() || self.starting.is_some()
    }

    /// Starts watching (used by the self-test).
    /// Shows the network activity, and selects the first program whose path contains `select`.
    pub fn show_network(&mut self, select: &str) {
        self.view = LiveView::Network;
        self.net.select_later(select);
    }

    /// Shows a day of the network history (used by the self-test).
    pub fn show_network_day(&mut self, day: &str) {
        self.view = LiveView::Network;
        self.net.show_day(day);
    }

    /// Shows the processes started, filtered with `find` (used by the self-test).
    pub fn show_processes(&mut self, find: &str) {
        self.view = LiveView::Processes;
        self.procs.find_later(find);
    }

    /// Shows the DLLs and drivers loaded, filtered with `find` (used by the self-test).
    pub fn show_loads(&mut self, find: &str) {
        self.view = LiveView::Loads;
        self.loads.find_later(find);
    }

    /// Shows the files read, filtered with `find` (used by the self-test).
    pub fn show_reads(&mut self, find: &str) {
        self.view = LiveView::Reads;
        self.read_pane.find_later(find);
    }

    /// Shows the scripts run, filtered with `find` (used by the self-test).
    pub fn show_scripts(&mut self, find: &str) {
        self.view = LiveView::Scripts;
        self.scripts.find_later(find);
    }

    /// Follows the files read from the next start (used by the self-test).
    pub fn follow_reads(&mut self) {
        self.reads = true;
    }

    pub fn start_now(&mut self) {
        self.start();
    }

    /// Sets the program filter (used by the self-test).
    pub fn set_program_filter(&mut self, text: &str) {
        self.filters.set_program(text.to_string());
        self.refilter();
    }

    fn start(&mut self) {
        let o = MonitorOptions {
            activity: Some(crate::activity::Config { focus: Vec::new(), ..self.activity.config.clone() }),
            files: self.files,
            file_roots: Vec::new(),
            exclude: vec![settings::snapshot_dir()],
            registry: self.registry,
            reg_roots: Vec::new(),
            system: self.system,
            programs: true,
            network: self.network,
            reads: self.reads,
            id_alerts: self.id_alerts,
            vault: Some(crate::vault::VaultOptions {
                added: self.vault,
                patterns: self.vault_patterns.clone(),
                ..Default::default()
            }),
        };
        self.status = "Starting collectors…".into();
        self.starting = Some(std::thread::spawn(move || Monitor::start(o)));
    }

    fn attach(&mut self, monitor: Monitor) {
        self.id_banner = None;
        self.monitor = Some(monitor);
        self.activity.attach(self.monitor.as_ref().and_then(|m| m.activity.as_ref()).map(|a| a.session.clone()));
        self.period = None;
        self.net.set(self.monitor.as_ref().and_then(|m| m.network()));
        self.procs.set(self.monitor.as_ref().map(|m| m.processes()), self.monitor.as_ref().is_some_and(|m| m.traces_command_lines()));
        self.loads.set(self.monitor.as_ref().and_then(|m| m.loads()));
        self.read_pane.set(self.monitor.as_ref().and_then(|m| m.reads()), self.reads);
        self.scripts.set(self.monitor.as_ref().and_then(|m| m.scripts()), self.monitor.as_ref().map_or((false, false), |m| m.script_sources()));
        self.read_programs = None;
        self.started = Some(Instant::now());
        if self.started_ft == 0 {
            self.started_ft = win::filetime_now();
        }
    }

    pub fn stop(&mut self) {
        if let Some(t) = self.starting.take() {
            self.finishing = Some(std::thread::spawn(move || {
                if let Ok(mut m) = t.join() { m.stop(); }
            }));
        }
        if let Some(mut m) = self.monitor.take() {
            self.activity.stop();
            self.finishing = Some(std::thread::spawn(move || m.stop()));
        }
        if let Some(t) = self.started.take() {
            self.ran_for += t.elapsed();
        }
    }

    pub fn shutdown(&mut self) {
        self.stop();
        if let Some(c) = &mut self.activity.traffic.capture { c.join(); }
        if let Some(t) = self.finishing.take() { let _ = t.join(); }
    }

    fn clear(&mut self) {
        self.events.clear();
        self.filtered.clear();
        self.counts = Counts::default();
        self.selected = None;
        self.ran_for = Duration::ZERO;
        self.started_ft = if self.running() { win::filetime_now() } else { 0 };
        if self.started.is_some() {
            self.started = Some(Instant::now());
        }
    }

    /// Takes the new events from the monitor (called every frame, also when another tab is shown).
    pub fn poll(&mut self) {
        self.activity.poll();
        if self.starting.as_ref().is_some_and(|t| t.is_finished()) {
            match self.starting.take().unwrap().join() {
                Ok(m) => self.attach(m),
                Err(_) => self.activity.message = "Live monitor failed to start".into(),
            }
        }
        if self.finishing.as_ref().is_some_and(|t| t.is_finished()) {
            let _ = self.finishing.take().unwrap().join();
        }
        if self.activity.open {
            self.activity.open = false;
            self.view = LiveView::Activity;
        }
        let Some(m) = &self.monitor else { return };
        self.status = m.status();
        // The files read: the programs of the program filter
        if self.read_programs.as_deref() != Some(self.filters.program.as_str()) {
            m.set_read_programs(self.filters.programs());
            self.read_programs = Some(self.filters.program.clone());
        }
        let needle = self.filters.search.to_lowercase();
        for ev in m.events().try_iter().take(100_000) {
            if ev.change.category == "idaccess"
                && ev.change.reason.contains("Identifier access alert")
                && self.filters.programs().matches(&ev.change)
            {
                self.id_banner = Some((format!("ID alert • {} • {}", ev.change.path, ev.change.summary), Instant::now()));
            }
            self.counts.add(&ev.change);
            let i = self.events.len();
            let keep = self.period.is_none_or(|(a, b)| (a..=b).contains(&ev.time)) && !self.paused && !self.dirty && self.filters.matches(&ev.change, &needle);
            self.events.push(ev);
            if keep {
                self.filtered.push(i);
            }
        }
        if self.events.len() > MAX_EVENTS {
            let drop = self.events.len() - MAX_EVENTS + MAX_EVENTS / 10;
            self.events.drain(..drop);
            self.counts = Counts::of(self.events.iter().map(|e| &e.change));
            self.selected = None;
            self.dirty = true;
        }
    }

    fn refilter(&mut self) {
        let needle = self.filters.search.to_lowercase();
        self.filtered = self.events.iter().enumerate().filter(|(_, e)| self.period.is_none_or(|(a, b)| (a..=b).contains(&e.time)) && self.filters.matches(&e.change, &needle)).map(|(i, _)| i).collect();
        self.dirty = false;
    }

    fn elapsed(&self) -> Duration {
        self.ran_for + self.started.map(|t| t.elapsed()).unwrap_or_default()
    }

    fn as_result(&self, only_shown: bool) -> CompareResult {
        let programs = self.filters.programs();
        let pick: Vec<&LiveEvent> = if only_shown {
            self.filtered.iter().map(|&i| &self.events[i]).collect()
        } else {
            // The HTML report has its own switches, but none for programs
            self.events.iter().filter(|e| programs.matches(&e.change)).collect()
        };
        let mut warnings = vec![format!("Changes seen live over {}.", duration_text(self.elapsed()))];
        if !programs.is_empty() {
            warnings.push(programs.note());
        }
        let now = win::filetime_now();
        let h = |name: &str, t: u64| SnapshotHeader {
            name: name.into(),
            created: t,
            machine: win::computer_name(),
            user: win::user_name(),
            admin: win::is_admin(),
            os_version: win::os_description(),
            app_version: env!("CARGO_PKG_VERSION").into(),
            ..Default::default()
        };
        CompareResult {
            a: h("Live monitor: start", self.started_ft),
            b: h("Live monitor: export", now),
            changes: pick.into_iter().filter(|e| e.kind != LiveKind::Info).map(|e| e.change.clone()).collect(),
            warnings,
            elapsed_ms: 0,
            audit: false,
        }
    }

    fn write_csv(&self, path: &str) -> std::io::Result<()> {
        let mut f = std::io::BufWriter::new(std::fs::File::create(path)?);
        f.write_all(b"\xEF\xBB\xBF\"Time\",\"Action\",\"Category\",\"Path\",\"Details\",\"Noise\",\"Point of interest\",\"Reason\",\"Signature\",\"Count\",\"Program\"\r\n")?;
        let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
        for &i in &self.filtered {
            let e = &self.events[i];
            let c = &*crate::identity::shared(&e.change);
            writeln!(
                f,
                "{},{},{},{},{},{},{},{},{},{},{}\r",
                q(&win::format_filetime(e.time)),
                q(kind_label(e.kind)),
                q(rules::label(&c.category)),
                q(&c.path),
                q(&c.summary),
                q(if c.noise { "yes" } else { "" }),
                q(if c.sensitive { "yes" } else { "" }),
                q(&c.reason),
                q(&c.signer),
                e.count,
                q(c.program().unwrap_or(""))
            )?;
        }
        f.flush()
    }
}

/// Save and open one report for the selected daily logs or live exports.
fn logs_by_program() -> Option<Result<String, String>> {
    let dir = crate::background::log_dir();
    let files = rfd::FileDialog::new().set_title("Logs to list by program").set_directory(&dir).add_filter("Logs (CSV)", &["csv"]).pick_files()?;
    let mut names = Vec::new();
    for f in &files {
        let stem = f.file_stem().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        names.push(if f.parent() == Some(dir.as_path()) && crate::watchlog::is_day(&stem) { format!("Background watch, {}", stem) } else { stem });
    }
    let name = match names.as_slice() {
        [one] => format!("DeltaScope by program - {}.html", one.trim_start_matches("Background watch, ")),
        _ => format!("DeltaScope by program {}.html", win::format_filetime_compact(win::filetime_now())),
    };
    let out = rfd::FileDialog::new().set_title("Save the changes by program").set_file_name(name).add_filter("HTML page", &["html"]).save_file()?;
    let out = out.to_string_lossy().to_string();
    Some(byprogram::from_logs(files.iter().map(|f| f.as_path())).and_then(|groups| {
        report::write_by_program_html(&groups, &names.join(", "), &out).map_err(|e| e.to_string())?;
        let _ = open_file(&out);
        Ok(out)
    }))
}

fn kind_label(k: LiveKind) -> &'static str {
    match k {
        LiveKind::Added => "Added",
        LiveKind::Modified => "Modified",
        LiveKind::Deleted => "Deleted",
        LiveKind::Renamed => "Renamed",
        LiveKind::Info => "Info",
    }
}

fn duration_text(d: Duration) -> String {
    text::duration(d)
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let mut msg: Option<Result<String, String>> = None;
    let l = &mut app.live;

    // Controls
    ui.horizontal_wrapped(|ui| {
        if l.running() {
            let b = egui::Button::new(RichText::new("■  Stop").size(15.0).color(Color32::WHITE)).fill(Color32::from_rgb(200, 60, 60));
            if ui.add(b).clicked() {
                l.stop();
            }
        } else {
            let b = egui::Button::new(RichText::new("▶  Start watching").size(15.0).color(Color32::WHITE)).fill(Color32::from_rgb(40, 140, 70));
            if ui.add_enabled(l.finishing.is_none() && !l.activity.busy() && l.activity.capture_label().is_none(), b).clicked() {
                l.start();
            }
        }
        ui.add_enabled_ui(!l.running(), |ui| {
            ui.checkbox(&mut l.files, "Files (all local drives)");
            ui.checkbox(&mut l.registry, "Registry");
            ui.checkbox(&mut l.system, "Processes, services, drivers, DLLs, ports, tasks…");
            ui.checkbox(&mut l.network, "Network activity").on_hover_text(
                "Which programs connect to which hosts. As administrator: every packet counted, and the names each program looks up. Otherwise: the connections, read every 2 seconds.",
            );
            ui.checkbox(&mut l.reads, "File and ID reads").on_hover_text(
                "As administrator, with Registry on, Identifier access shows registry results, possible identifier files and supported local WMI requests. Cached data and direct API calls can be invisible. Also follows every file the programs of the program filter read, and the sensitive files (saved passwords and cookies, password vaults, registry hives, SSH and private keys, mailboxes) any program reads. A sensitive file read by a program it does not belong to is a point of interest. It makes the event trace busier.",
            );
        });
    });
    ui.horizontal_wrapped(|ui| {
        ui.add_enabled_ui(!l.running() && l.files, |ui| {
            ui.checkbox(&mut l.vault, "Keep copies of new files").on_hover_text(
                "Each new file (not noise), and each new program or script anywhere, is copied as soon as nothing writes to it any more: if a program deletes it, it can be brought back. Copies are kept 7 days, 2 GB at most, files over 256 MB are skipped. They end in .kept, so they cannot run by mistake.",
            );
            let n = l.vault_patterns.iter().filter(|p| !p.trim().is_empty() && !p.trim().starts_with('#')).count();
            let label = if n == 0 { "Files to always keep…".to_string() } else { format!("Files to always keep ({})…", n) };
            if ui.button(label).on_hover_text("Patterns of files copied each time they appear or change").clicked() {
                l.patterns_dialog = Some(l.vault_patterns.join("\r\n"));
            }
        });
        if l.registry && l.reads {
            use crate::id_access::Alerts;
            ui.add_enabled_ui(!l.running(), |ui| {
                ui.menu_button(format!("ID alerts • {}", l.id_alerts.option()), |ui| {
                    ui.selectable_value(&mut l.id_alerts, Alerts::Off, "Log only");
                    ui.selectable_value(&mut l.id_alerts, Alerts::Denied, "Access denied");
                    ui.selectable_value(&mut l.id_alerts, Alerts::All, "All observations");
                    ui.weak("One alert per process and outcome each minute. Events remain in the log.");
                });
            });
        }
        if ui.button("Open the kept copies").clicked() {
            let d = crate::vault::dir();
            let _ = std::fs::create_dir_all(&d);
            let _ = open_file(&d.to_string_lossy());
        }
    });
    if let Some((message, started)) = &l.id_banner {
        if let Some(delay) = Duration::from_secs(8).checked_sub(started.elapsed()) {
            ui.colored_label(ui.visuals().warn_fg_color, message);
            ui.ctx().request_repaint_after(delay);
        }
    }
    ui.horizontal_wrapped(|ui| {
        let running = l.running();
        if l.finishing.is_some() {
            ui.spinner();
            ui.weak("Stopping Windows event tracing…");
            if l.activity.session.as_ref().is_some_and(|s| s.try_lock().is_ok_and(|s| s.stopped)) {
                l.activity.controls(ui, false);
            }
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        } else {
            l.activity.controls(ui, running);
        }
    });
    // Watching in the background
    if l.bg_checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(2)) {
        l.bg_running = crate::background::is_running();
        l.bg_with_windows = crate::background::starts_with_windows();
        l.bg_checked = Some(Instant::now());
    }
    if l.bg_admin_checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
        l.bg_admin = crate::background::starts_as_admin();
        l.bg_admin_checked = Some(Instant::now());
    }
    ui.horizontal_wrapped(|ui| {
        let mut on = l.bg_running;
        if ui
            .checkbox(&mut on, "Watch in the background")
            .on_hover_text("Keeps watching without this window, from an icon in the notification area (next to the clock): a log of the changes per day, copies of new files, a notification for each point of interest, and a snapshot each day. Right-click the icon for its menu.")
            .changed()
        {
            if on {
                // It reads the settings when it starts
                app.settings.vault_added = l.vault;
                app.settings.vault_patterns = l.vault_patterns.clone();
                app.settings.save();
                if let Err(e) = crate::background::start() {
                    msg = Some(Err(e));
                }
            } else {
                crate::background::stop();
            }
            l.bg_checked = Some(Instant::now() - Duration::from_millis(1500));
        }
        let mut with_windows = l.bg_with_windows || l.bg_admin.is_some();
        if ui
            .checkbox(&mut with_windows, "Start it with Windows")
            .on_hover_text("Adds DeltaScope to the programs that start when you sign in, for your account only. Without administrator rights, the program behind each change is not named.")
            .changed()
        {
            let r = crate::background::set_starts_with_windows(with_windows);
            let r = if with_windows || l.bg_admin.is_none() { r } else { r.and_then(|_| crate::background::set_starts_as_admin(false)) };
            if let Err(e) = r {
                msg = Some(Err(e));
            }
            l.bg_checked = None;
            l.bg_admin_checked = None;
        }
        let mut as_admin = l.bg_admin.is_some();
        if ui
            .add_enabled(with_windows && crate::win::is_admin(), egui::Checkbox::new(&mut as_admin, "With administrator rights"))
            .on_hover_text(
                "Starts it with administrator rights: the program behind each change is named, as when you start it from DeltaScope run as administrator. A scheduled task starts a copy of DeltaScope kept in Program Files, which only administrators can change: a program without administrator rights cannot swap it.",
            )
            .on_disabled_hover_text(if with_windows { "Run DeltaScope as administrator to change this." } else { "Tick \"Start it with Windows\" first." })
            .changed()
        {
            let r = if as_admin {
                crate::background::set_starts_as_admin(true)
            } else {
                crate::background::set_starts_as_admin(false).and_then(|_| crate::background::set_starts_with_windows(true))
            };
            if let Err(e) = r {
                msg = Some(Err(e));
            }
            l.bg_checked = None;
            l.bg_admin_checked = None;
        }
        // The copy started with Windows stays as it was when DeltaScope is updated
        if let Some(v) = l.bg_admin.as_deref().filter(|v| crate::update::parse(v).is_some_and(|v| v < crate::update::current())) {
            let update = ui.add_enabled(crate::win::is_admin(), egui::Button::new(format!("Update the copy ({})", v)).small());
            if update
                .on_hover_text("The copy started with Windows is an older version: replace it with this one.")
                .on_disabled_hover_text("The copy started with Windows is an older version: run DeltaScope as administrator to replace it with this one.")
                .clicked()
            {
                if let Err(e) = crate::background::set_starts_as_admin(true) {
                    msg = Some(Err(e));
                }
                l.bg_admin_checked = None;
            }
        }
        ui.checkbox(&mut app.settings.bg_notify, "Notify points of interest");
        ui.checkbox(&mut app.settings.bg_snapshots, "A snapshot each day (the last 7 are kept)");
        if ui.button("Logs").on_hover_text("One file per day, the last 30 days").clicked() {
            let d = crate::background::log_dir();
            let _ = std::fs::create_dir_all(&d);
            let _ = open_file(&d.to_string_lossy());
        }
        if ui
            .button("Logs by program…")
            .on_hover_text("Group changes by program from one or more daily logs or CSV exports of the live monitor.")
            .clicked()
        {
            msg = logs_by_program();
        }
    });
    if let Some(text) = l.patterns_dialog.as_mut() {
        let mut close = false;
        let mut save = false;
        egui::Window::new("Files to always keep")
            .collapsible(false)
            .resizable(true)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .default_size([640.0, 320.0])
            .show(ui.ctx(), |ui| {
                ui.label("A copy is kept each time one of these files appears or changes, even in noisy places. One pattern per line:");
                ui.label(RichText::new("*  any name on one level      **  any number of levels      ?  one character").monospace().small());
                ui.label(RichText::new(r"e.g.  C:\Users\*\Documents\**\*.docx      C:\**\*.ps1      C:\Users\*\Desktop").monospace().small().weak());
                ui.add(egui::TextEdit::multiline(text).desired_width(f32::INFINITY).desired_rows(10).font(egui::TextStyle::Monospace));
                ui.horizontal(|ui| {
                    if ui.button("Save").clicked() {
                        save = true;
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
                ui.label(RichText::new("Applies the next time watching starts.").small().weak());
            });
        if save {
            l.vault_patterns = text.lines().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
        }
        if close {
            l.patterns_dialog = None;
        }
    }
    if l.running() {
        ui.horizontal(|ui| {
            ui.label(RichText::new("●").color(Color32::from_rgb(235, 80, 80)));
            ui.label(format!("Watching for {}", duration_text(l.elapsed())));
            ui.label(RichText::new(&l.status).weak());
        });
    } else if l.events.is_empty() && !l.net.has_watch() && l.activity.session.is_none() {
        ui.add_space(30.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("See every change the moment it happens").size(20.0).strong());
            ui.add_space(6.0);
            ui.label("Files created, modified, renamed or deleted on every drive, registry values, new processes,");
            ui.label("loaded DLLs and kernel drivers, services, scheduled tasks, open ports, autostart entries…");
            ui.label("And which programs connect to which hosts, with what they send and receive.");
            ui.label("As administrator: the DLLs and drivers each program loads, the threads started in another program,");
            ui.label("the scripts that run, and the files programs read (saved passwords, keys…).");
            ui.add_space(4.0);
            ui.label(RichText::new("Install or run a program while watching to see exactly what it does.").weak());
        });
        return;
    } else {
        ui.label(RichText::new(format!("Stopped. Watched for {}.", duration_text(l.elapsed()))).weak());
    }

    // The changes, or the network activity
    ui.horizontal_wrapped(|ui| {
        ui.selectable_value(&mut l.view, LiveView::Activity, RichText::new("Process Activity").strong());
        ui.selectable_value(&mut l.view, LiveView::Capture, RichText::new("Packet Capture").strong());
        ui.selectable_value(&mut l.view, LiveView::Changes, RichText::new(format!("Changes ({})", text::num(l.events.len() as u64))).strong());
        let n = l.net.programs();
        let label = if n == 0 { "Network activity".to_string() } else { format!("Network activity ({})", text::plural(n as u64, "program")) };
        ui.selectable_value(&mut l.view, LiveView::Network, RichText::new(label).strong());
        let n = l.procs.count();
        let label = if n == 0 { "Processes started".to_string() } else { format!("Processes started ({})", text::num(n as u64)) };
        ui.selectable_value(&mut l.view, LiveView::Processes, RichText::new(label).strong())
            .on_hover_text("Every program started while watching, with its command line and the program that started it");
        let n = l.loads.count();
        let label = if n == 0 { "DLLs and drivers".to_string() } else { format!("DLLs and drivers ({})", text::num(n as u64)) };
        ui.selectable_value(&mut l.view, LiveView::Loads, RichText::new(label).strong())
            .on_hover_text("Every DLL each process loaded while watching, and the drivers loaded into the kernel (administrators)");
        let n = l.read_pane.count();
        let label = if n == 0 { "Files read".to_string() } else { format!("Files read ({})", text::num(n as u64)) };
        ui.selectable_value(&mut l.view, LiveView::Reads, RichText::new(label).strong())
            .on_hover_text("The files the programs of the program filter read, and the sensitive files any program read (option \"File and ID reads\", administrators)");
        let n = l.scripts.count();
        let label = if n == 0 { "Scripts".to_string() } else { format!("Scripts ({})", text::num(n as u64)) };
        ui.selectable_value(&mut l.view, LiveView::Scripts, RichText::new(label).strong())
            .on_hover_text("PowerShell, VBScript, JScript, macros and .NET code that programs ran, as the antimalware scans saw them (administrators)");
    });
    if l.starting.is_some() {
        ui.spinner();
        ui.ctx().request_repaint_after(Duration::from_millis(100));
        finish(app, msg);
        return;
    }
    if matches!(l.view, LiveView::Activity | LiveView::Capture) {
        let running = l.running();
        l.activity.show(ui, l.view == LiveView::Capture, running);
        if let Some(period) = l.activity.changes.take() {
            l.period = Some(period);
            l.view = LiveView::Changes;
            l.selected = None;
            l.refilter();
        }
        finish(app, msg);
        return;
    }
    if l.view == LiveView::Network {
        let running = l.running();
        super::network_view::show(ui, &mut l.net, running);
        finish(app, msg);
        return;
    }
    if l.view == LiveView::Processes {
        let running = l.running();
        super::process_view::show(ui, &mut l.procs, running);
        finish(app, msg);
        return;
    }
    if l.view == LiveView::Loads {
        let running = l.running();
        super::load_view::show(ui, &mut l.loads, running);
        finish(app, msg);
        return;
    }
    if l.view == LiveView::Reads {
        let running = l.running();
        super::read_view::show(ui, &mut l.read_pane, running, &l.filters.program);
        finish(app, msg);
        return;
    }
    if l.view == LiveView::Scripts {
        let running = l.running();
        super::script_view::show(ui, &mut l.scripts, running);
        finish(app, msg);
        return;
    }

    ui.horizontal(|ui| {
        if let Some((a, b)) = l.period {
            if ui.button(format!("{} – {} ×", win::format_time_ms(a), win::format_time_ms(b))).clicked() {
                l.period = None;
                l.refilter();
            }
        }
        ui.checkbox(&mut l.follow, "Follow the newest").on_hover_text("Keep the newest change in view");
        if ui.checkbox(&mut l.paused, "Freeze the list").on_hover_text("Changes are still recorded, the list stops moving").changed() && !l.paused {
            l.dirty = true;
        }
        if ui.button("Clear").clicked() {
            l.clear();
        }
        ui.menu_button("Export ⏷", |ui| {
            if ui.button("HTML report (interactive)…").clicked() {
                ui.close();
                let name = format!("DeltaScope live {}.html", win::format_filetime_compact(win::filetime_now()));
                if let Some(f) = rfd::FileDialog::new().set_file_name(name).add_filter("HTML report", &["html"]).save_file() {
                    let f = f.to_string_lossy().to_string();
                    msg = Some(report::write_html(&l.as_result(false), &f).map(|_| f.clone()).map_err(|e| e.to_string()));
                    if msg.as_ref().is_some_and(|m| m.is_ok()) {
                        let _ = open_file(&f);
                    }
                }
            }
            if ui.button("CSV (the changes shown, with times)…").clicked() {
                ui.close();
                let name = format!("DeltaScope live {}.csv", win::format_filetime_compact(win::filetime_now()));
                if let Some(f) = rfd::FileDialog::new().set_file_name(name).add_filter("CSV", &["csv"]).save_file() {
                    let f = f.to_string_lossy().to_string();
                    msg = Some(l.write_csv(&f).map(|_| f).map_err(|e| e.to_string()));
                }
            }
            if ui.button("JSON (the changes shown)…").clicked() {
                ui.close();
                let name = format!("DeltaScope live {}.json", win::format_filetime_compact(win::filetime_now()));
                if let Some(f) = rfd::FileDialog::new().set_file_name(name).add_filter("JSON", &["json"]).save_file() {
                    let f = f.to_string_lossy().to_string();
                    msg = Some(report::write_json(&l.as_result(true), &f).map(|_| f).map_err(|e| e.to_string()));
                }
            }
            let changes = l.events.iter().filter_map(byprogram::Seen::of_event);
            if let Some(result) = super::results::export_by_program(ui, changes, l.filters.programs(), || format!("Live monitor, {}", duration_text(l.elapsed()))) {
                msg = Some(result);
            }
        });
    });

    if let Some(Ok(path)) = &msg {
        if l.activity.session.is_some() && !l.activity.restored && [".html", ".csv", ".json"].iter().any(|ext| path.ends_with(ext)) {
            l.activity.companion(path.clone(), l.filters.programs().clone());
        }
    }
    // Which program made each change: traced as administrator
    let programs = l.monitor.as_ref().is_some_and(|m| m.programs_traced()) || l.events.iter().rev().take(200).any(|e| e.change.program().is_some());
    let program_box = if programs || win::is_admin() { ProgramBox::Yes } else { ProgramBox::NotTraced };
    let mut changed = changes::category_chips(ui, &mut l.filters, &l.counts);
    changed |= changes::filter_bar(ui, &mut l.filters, &l.counts, l.filtered.len(), program_box);
    if changed || (l.dirty && !l.paused) {
        l.refilter();
    }
    ui.separator();

    let mut action = TableAction::None;
    let mut detail = DetailAction::None;
    egui::Panel::bottom("live-details").resizable(true).default_size(230.0).min_size(110.0).show(ui, |ui| {
        match l.selected.and_then(|i| l.events.get(i)) {
            Some(e) => {
                let extra = format!(
                    "· {}{}",
                    win::format_filetime(e.time),
                    if e.count > 1 { format!(" · changed {} times", e.count) } else { String::new() }
                );
                detail = changes::details(ui, &e.change, Some(extra), None, true);
            }
            None => {
                ui.add_space(20.0);
                ui.label(RichText::new("Select a change to see its details.").weak());
            }
        }
    });
    egui::CentralPanel::default().show(ui, |ui| {
        let events = &l.events;
        let get = |i: usize| {
            let e = &events[i];
            Row {
                change: &e.change,
                time: Some(e.time),
                action: Some(kind_label(e.kind)),
                count: e.count,
            }
        };
        let follow = l.follow && !l.paused;
        action = changes::table(ui, "live-table", &l.filtered, &get, &mut l.selected, follow, true, programs);
    });

    if let TableAction::Activity(i) = &action {
        if let Some(ev) = l.events.get(*i) {
            l.activity.pick_program(ev.change.program().unwrap_or_default(), ev.time);
            l.view = LiveView::Activity;
        }
    }
    let open = match (&action, &detail) {
        (TableAction::Open(i), _) => Some(*i),
        (_, DetailAction::Open) => l.selected,
        _ => None,
    };
    if let DetailAction::MarkNoise(p) = &detail {
        l.noise_dialog = Some(p.clone());
    }
    let history = match (&detail, l.selected.and_then(|i| l.events.get(i))) {
        (DetailAction::History, Some(e)) => Some(crate::history::Target::of_change(&e.change)),
        _ => None,
    };
    let text_diff = match (&detail, l.selected.and_then(|i| l.events.get(i))) {
        (DetailAction::TextDiff, Some(e)) => Some(e.change.clone()),
        _ => None,
    };
    if let (DetailAction::BringBack, Some(e)) = (&detail, l.selected.and_then(|i| l.events.get(i))) {
        msg = Some(crate::recover::bring_back(&e.change).map(|p| format!("Brought back: {}", p)));
    }
    if let (DetailAction::SaveCode, Some(e)) = (&detail, l.selected.and_then(|i| l.events.get(i))) {
        if let Some(m) = changes::save_code(&e.change) {
            msg = Some(m);
        }
    }
    if let Some(i) = open {
        if let Some(e) = l.events.get(i) {
            if let Err(e) = changes::open_location(&e.change) {
                msg = Some(Err(e));
            }
        }
    }
    if let Some(p) = changes::picked_program(&action, &detail) {
        l.filters.pick_program(p);
        l.refilter();
    }
    if let Some(pattern) = changes::noise_dialog(ui.ctx(), &mut l.noise_dialog) {
        match settings::add_noise_pattern(&pattern) {
            Ok(()) => {
                let mut list: Vec<_> = l.events.iter().map(|e| e.change.clone()).collect();
                compare::classify(&mut list);
                for (e, c) in l.events.iter_mut().zip(list) {
                    // A new rule can only add noise.
                    if c.noise {
                        e.change.noise = true;
                    }
                }
                l.counts = Counts::of(l.events.iter().map(|e| &e.change));
                l.dirty = true;
                msg = Some(Ok(format!("Rule added: {}", pattern)));
            }
            Err(e) => msg = Some(Err(e.to_string())),
        }
    }
    finish(app, msg);
    if let Some(t) = history {
        app.show_history(t, vec![settings::snapshot_dir()], win::computer_name());
    }
    if let Some(c) = text_diff {
        app.show_text_diff(&c);
    }
}

/// Keeps the settings in step with the options, and reports `msg`.
fn finish(app: &mut App, msg: Option<Result<String, String>>) {
    let l = &app.live;
    let s = &mut app.settings;
    s.live_files = l.files;
    s.live_registry = l.registry;
    s.live_system = l.system;
    s.live_network = l.network;
    s.live_reads = l.reads;
    s.id_alerts = l.id_alerts;
    s.vault_added = l.vault;
    if s.vault_patterns != l.vault_patterns {
        s.vault_patterns = l.vault_patterns.clone();
        s.save();
    }
    if let Some(m) = msg {
        match m {
            Ok(t) if t.starts_with("Rule added") || t.starts_with("Brought back") || t.starts_with("No code") => app.info(t),
            Ok(t) => app.info(format!("Saved: {}", t)),
            Err(e) => app.error(e),
        }
    }
}
