//! The processes started while watching, in the live tab: when, which program, with which command
//! line, started by which program, and when they ended. From here a process can be ended, and a
//! program blocked in Windows Firewall: the window asks first, every time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

use super::actions_ui::Actions;
use crate::proclog::{ProcLog, Source, Started};
use crate::{etw, text, win};

/// How often the view reads the list again while watching
const REFRESH: Duration = Duration::from_millis(700);

#[derive(Default)]
pub struct ProcPane {
    log: Option<Arc<ProcLog>>,
    /// The kernel trace gives every command line
    all_lines: bool,
    /// Newest first
    list: Vec<Started>,
    shown: Vec<usize>,
    version: u64,
    read: Option<Instant>,
    /// (process ID, start time)
    selected: Option<(u32, u64)>,
    find: String,
    running_only: bool,
    /// Program path → what its signature says ("" while it is checked)
    signatures: Arc<Mutex<HashMap<String, String>>>,
    actions: Actions,
}

impl ProcPane {
    /// Shows the processes of a new watch.
    pub fn set(&mut self, log: Option<Arc<ProcLog>>, all_lines: bool) {
        *self = ProcPane { log, all_lines, signatures: self.signatures.clone(), find: std::mem::take(&mut self.find), ..Default::default() };
    }

    /// Sets the search (used by the self-test).
    pub fn find_later(&mut self, find: &str) {
        self.find = find.to_string();
    }

    /// Processes started so far.
    pub fn count(&self) -> usize {
        self.log.as_ref().map_or(0, |l| l.len())
    }

    fn refresh(&mut self) {
        let Some(log) = &self.log else { return };
        self.read = Some(Instant::now());
        let v = log.version();
        if v != self.version {
            self.version = v;
            self.list = log.list();
            self.list.reverse();
        }
        let find = self.find.trim().to_lowercase();
        self.shown = (0..self.list.len())
            .filter(|&i| {
                let s = &self.list[i];
                (!self.running_only || s.exited.is_none())
                    && (find.is_empty()
                        || s.image.to_lowercase().contains(&find)
                        || s.parent_image.to_lowercase().contains(&find)
                        || s.command_line.as_deref().is_some_and(|c| c.to_lowercase().contains(&find))
                        || s.pid.to_string() == find)
            })
            .collect();
    }

    fn selected(&self) -> Option<&Started> {
        let (pid, started) = self.selected?;
        self.list.iter().find(|s| s.pid == pid && s.started == started)
    }
}

fn time(ft: u64) -> String {
    if ft == 0 {
        String::new()
    } else {
        win::format_time(ft)
    }
}

fn parent_text(s: &Started) -> String {
    if s.parent_image.is_empty() {
        format!("process {}", s.parent)
    } else {
        format!("{} ({})", etw::file_name(&s.parent_image), s.parent)
    }
}

fn ended_text(s: &Started) -> String {
    match (s.exited, s.exit_code) {
        (None, _) => "running".into(),
        (Some(t), Some(c)) if c != 0 => format!("{} (code {})", time(t), c),
        (Some(t), _) => time(t),
    }
}

pub fn show(ui: &mut egui::Ui, p: &mut ProcPane, running: bool) {
    let Some(log) = p.log.clone() else {
        ui.add_space(20.0);
        ui.label(RichText::new("Start watching to see every program started, with its command line.").weak());
        return;
    };
    if p.read.is_none_or(|t| running && t.elapsed() >= REFRESH) {
        p.refresh();
    }
    if running {
        ui.ctx().request_repaint_after(REFRESH);
    }
    ui.horizontal(|ui| {
        ui.label("Find:");
        let mut changed =
            ui.add(egui::TextEdit::singleline(&mut p.find).hint_text("program, command line, parent or process ID").desired_width(300.0)).changed();
        changed |= ui.checkbox(&mut p.running_only, "Only the ones still running").changed();
        if changed {
            p.refresh();
        }
    });
    let note = match (log.source, p.all_lines) {
        (Source::Trace, true) => "Every process started is seen, with its command line, even the ones that end at once.",
        (Source::Trace, false) => {
            "Every process started is seen. Windows refused the kernel trace that gives every command line: the command line of a process that ends within a second may be missing."
        }
        (Source::Polling, _) => {
            "Without administrator rights the list of processes is read twice a second: a process that ends sooner is missed, and the command lines of other accounts' processes cannot be read."
        }
    };
    let mut note = note.to_string();
    if log.dropped() > 0 {
        note.push_str(&format!(" The oldest {} starts were forgotten.", text::num(log.dropped())));
    }
    ui.label(RichText::new(note).small().weak());
    ui.separator();

    egui::TopBottomPanel::bottom("proc-details").resizable(true).default_height(250.0).min_height(110.0).show_inside(ui, |ui| {
        match p.selected().cloned() {
            Some(s) => details(ui, p, &s, running),
            None => {
                ui.add_space(20.0);
                ui.label(RichText::new("Select a process to see its whole command line, its parent and its signature.").weak());
            }
        }
    });
    egui::CentralPanel::default().show_inside(ui, |ui| table(ui, p));
    p.actions.confirm(ui.ctx());
}

fn table(ui: &mut egui::Ui, p: &mut ProcPane) {
    if p.shown.is_empty() {
        ui.add_space(12.0);
        let t = if p.list.is_empty() { "No process started yet." } else { "No process matches." };
        ui.label(RichText::new(t).weak());
        return;
    }
    let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
    let mut clicked = None;
    TableBuilder::new(ui)
        .id_salt("proc-started")
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .auto_shrink([false, false])
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(70.0))
        .column(Column::initial(190.0).at_least(80.0).clip(true))
        .column(Column::initial(60.0))
        .column(Column::initial(170.0).clip(true))
        .column(Column::initial(420.0).at_least(120.0).clip(true))
        .column(Column::remainder().at_least(70.0))
        .header(row_h, |mut h| {
            for t in ["Started", "Program", "Process", "Started by", "Command line", "Ended"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(row_h, p.shown.len(), |mut row| {
                let s = &p.list[p.shown[row.index()]];
                row.set_selected(p.selected == Some((s.pid, s.started)));
                row.col(|ui| {
                    ui.label(time(s.started));
                });
                row.col(|ui| {
                    let mut name = etw::file_name(&s.image).to_string();
                    if s.elevated == Some(true) {
                        name.push_str("  (admin)");
                    }
                    ui.add(egui::Label::new(name).truncate()).on_hover_text(&*s.image);
                });
                row.col(|ui| {
                    ui.label(s.pid.to_string());
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(parent_text(s)).truncate()).on_hover_text(&*s.parent_image);
                });
                row.col(|ui| {
                    match &s.command_line {
                        Some(c) => ui.add(egui::Label::new(RichText::new(c.as_ref()).monospace()).truncate()),
                        None => ui.label(RichText::new("—").weak()),
                    };
                });
                row.col(|ui| {
                    let t = ended_text(s);
                    ui.label(if s.exited.is_none() { RichText::new(t).weak() } else { RichText::new(t) });
                });
                if row.response().clicked() {
                    clicked = Some((s.pid, s.started));
                }
            });
        });
    if clicked.is_some() {
        p.selected = clicked;
        p.actions.outcome = None;
    }
}

fn details(ui: &mut egui::Ui, p: &mut ProcPane, s: &Started, running: bool) {
    let path = s.image.to_string();
    let full_path = path.contains('\\');
    ui.horizontal(|ui| {
        ui.add(egui::Label::new(RichText::new(&path).strong()).truncate());
        if ui.small_button("Copy as text").on_hover_text("Everything shown about this process").clicked() {
            ui.ctx().copy_text(as_text(s));
        }
        if s.exited.is_none() && running {
            p.actions.end_button(ui, s.pid, &path, s.started);
        }
        p.actions.firewall_button(ui, &path);
    });
    p.actions.outcome(ui);
    let mut facts = vec![format!("Process {}", s.pid), format!("started {}", win::format_filetime(s.started))];
    match s.exited {
        Some(t) => facts.push(format!("ended {}{}", win::format_filetime(t), s.exit_code.map(|c| format!(" (exit code {})", c)).unwrap_or_default())),
        None => facts.push("still running".into()),
    }
    match s.elevated {
        Some(true) => facts.push("run as administrator".into()),
        Some(false) => facts.push("not run as administrator".into()),
        None => {}
    }
    ui.label(RichText::new(facts.join("  ·  ")).weak());
    ui.label(format!(
        "Started by: {}",
        if s.parent_image.is_empty() { format!("process {} (not known)", s.parent) } else { format!("{} (process {})", s.parent_image, s.parent) }
    ));
    if full_path {
        let sig = {
            let mut m = p.signatures.lock().unwrap_or_else(|e| e.into_inner());
            match m.get(&path) {
                Some(t) => t.clone(),
                None => {
                    m.insert(path.clone(), String::new());
                    let (cache, ctx, file) = (p.signatures.clone(), ui.ctx().clone(), path.clone());
                    std::thread::spawn(move || {
                        let t = crate::signature::check(&file).text;
                        cache.lock().unwrap_or_else(|e| e.into_inner()).insert(file, t);
                        ctx.request_repaint();
                    });
                    String::new()
                }
            }
        };
        ui.label(format!("Signature: {}", if sig.is_empty() { "checking…" } else { &sig }));
    }
    ui.add_space(4.0);
    ui.strong("Command line");
    let mut line = s.command_line.as_deref().unwrap_or("(not read: the process ended before, or it belongs to another account)").to_string();
    egui::ScrollArea::vertical().id_salt("proc-cmd").show(ui, |ui| {
        ui.add(egui::TextEdit::multiline(&mut line).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).desired_rows(3).interactive(true));
    });
}

fn as_text(s: &Started) -> String {
    let mut t = format!("{}\r\nProcess {}\r\nStarted: {}\r\n", s.image, s.pid, win::format_filetime(s.started));
    if let Some(e) = s.exited {
        t.push_str(&format!("Ended: {}{}\r\n", win::format_filetime(e), s.exit_code.map(|c| format!(" (exit code {})", c)).unwrap_or_default()));
    }
    if let Some(e) = s.elevated {
        t.push_str(&format!("Run as administrator: {}\r\n", if e { "yes" } else { "no" }));
    }
    t.push_str(&format!("Started by: {} (process {})\r\n", if s.parent_image.is_empty() { "?" } else { &s.parent_image }, s.parent));
    t.push_str(&format!("Command line: {}\r\n", s.command_line.as_deref().unwrap_or("(not read)")));
    t
}
