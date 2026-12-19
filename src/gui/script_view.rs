//! The scripts run while watching, in the live tab: what PowerShell ran, and what the antimalware
//! scans saw (PowerShell, VBScript, JScript, Office macros, .NET assemblies loaded from memory),
//! with their text. The same text run again by the same program is one line. The ones that
//! deserve a look are marked, and are in the changes too.

use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};

use crate::scripts::{Script, ScriptLog};
use crate::{etw, text, win};

/// How often the view reads the list again while watching
const REFRESH: Duration = Duration::from_millis(700);

#[derive(Default)]
pub struct ScriptPane {
    log: Option<Arc<ScriptLog>>,
    /// Whether PowerShell's script block events, and the antimalware scans, are followed
    sources: (bool, bool),
    /// PowerShell's script block logging policy is on
    block_logging: bool,
    /// Newest first
    list: Vec<Script>,
    shown: Vec<usize>,
    version: u64,
    read: Option<Instant>,
    /// (process ID, time)
    selected: Option<(u32, u64)>,
    find: String,
    flagged_only: bool,
}

impl ScriptPane {
    /// Shows the scripts of a new watch.
    pub fn set(&mut self, log: Option<Arc<ScriptLog>>, sources: (bool, bool)) {
        let block_logging = log.is_some() && crate::scripts::script_block_logging();
        *self = ScriptPane { log, sources, block_logging, find: std::mem::take(&mut self.find), ..Default::default() };
    }

    /// Sets the search (used by the self-test).
    pub fn find_later(&mut self, find: &str) {
        self.find = find.to_string();
    }

    /// Scripts seen so far.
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
                (!self.flagged_only || s.reason.is_some())
                    && (find.is_empty()
                        || s.program.to_lowercase().contains(&find)
                        || s.file.to_lowercase().contains(&find)
                        || s.language.to_lowercase().contains(&find)
                        || s.text.as_deref().is_some_and(|t| t.to_lowercase().contains(&find))
                        || s.pid.to_string() == find)
            })
            .collect();
    }

    fn selected(&self) -> Option<&Script> {
        let (pid, time) = self.selected?;
        self.list.iter().find(|s| s.pid == pid && s.time == time)
    }
}

fn first_line(s: &Script) -> String {
    match (&s.text, &s.sha256) {
        (Some(t), _) => t.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").to_string(),
        (None, Some(sha)) => format!("{} of binary content, SHA-256 {}", text::size(s.size), sha),
        (None, None) => String::new(),
    }
}

pub fn show(ui: &mut egui::Ui, p: &mut ScriptPane, running: bool) {
    let Some(log) = p.log.clone() else {
        ui.add_space(20.0);
        ui.label(RichText::new("Run DeltaScope as administrator, then start watching, to see the scripts each program runs.").weak());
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
        let mut changed = ui.add(egui::TextEdit::singleline(&mut p.find).hint_text("text, program, file or process ID").desired_width(300.0)).changed();
        changed |= ui.checkbox(&mut p.flagged_only, "Only the ones that deserve a look").changed();
        if changed {
            p.refresh();
        }
    });
    let mut note = match p.sources {
        (_, false) => "The antimalware scans (AMSI) could not be followed: only PowerShell's own script block events are seen.".to_string(),
        (false, true) => "What the antimalware scans (AMSI) saw: PowerShell, VBScript and JScript, Office macros, .NET assemblies loaded from memory.".to_string(),
        (true, true) if p.block_logging => {
            "What the antimalware scans (AMSI) saw (PowerShell, VBScript and JScript, Office macros, .NET assemblies loaded from memory), and every script block PowerShell ran (its script block logging is on).".to_string()
        }
        (true, true) => {
            "What the antimalware scans (AMSI) saw: PowerShell, VBScript and JScript, Office macros, .NET assemblies loaded from memory; and the script blocks PowerShell itself finds suspicious (its script block logging is off).".to_string()
        }
    };
    note.push_str(" The antimalware scan gives at most 32 KB of each. Marked ⚠: a script that deserves a look; it is in the changes too.");
    if log.dropped() > 0 {
        note.push_str(&format!(" The oldest {} scripts were forgotten.", text::num(log.dropped())));
    }
    ui.label(RichText::new(note).small().weak());
    ui.separator();

    egui::Panel::bottom("script-details").resizable(true).default_size(280.0).min_size(120.0).show(ui, |ui| match p.selected().cloned() {
        Some(s) => details(ui, &s),
        None => {
            ui.add_space(20.0);
            ui.label(RichText::new("Select a script to see its whole text and who ran it.").weak());
        }
    });
    egui::CentralPanel::default().show(ui, |ui| table(ui, p));
}

fn table(ui: &mut egui::Ui, p: &mut ScriptPane) {
    if p.shown.is_empty() {
        ui.add_space(12.0);
        let t = if p.list.is_empty() { "No script run yet." } else { "No script matches." };
        ui.label(RichText::new(t).weak());
        return;
    }
    let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
    let flag = if ui.visuals().dark_mode { Color32::from_rgb(255, 170, 60) } else { Color32::from_rgb(200, 110, 0) };
    let mut clicked = None;
    TableBuilder::new(ui)
        .id_salt("scripts")
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .auto_shrink([false, false])
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::exact(18.0))
        .column(Column::initial(70.0))
        .column(Column::initial(160.0).clip(true))
        .column(Column::initial(130.0).clip(true))
        .column(Column::initial(110.0).clip(true))
        .column(Column::initial(50.0))
        .column(Column::remainder().at_least(200.0).clip(true))
        .header(row_h, |mut h| {
            for t in ["", "Ran", "Program", "Language", "Seen by", "Times", "Script"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(row_h, p.shown.len(), |mut row| {
                let s = &p.list[p.shown[row.index()]];
                row.set_selected(p.selected == Some((s.pid, s.time)));
                row.col(|ui| {
                    if let Some(r) = &s.reason {
                        ui.label(RichText::new("⚠").color(flag)).on_hover_text(r);
                    }
                });
                row.col(|ui| {
                    ui.label(win::format_time(s.time));
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(etw::file_name(&s.program)).truncate()).on_hover_text(format!("{} (process {})", s.program, s.pid));
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(s.language).truncate());
                });
                row.col(|ui| {
                    let by = match (s.sources.contains(&crate::scripts::AMSI), s.sources.contains(&crate::scripts::SCRIPT_BLOCK)) {
                        (true, true) => "AMSI, PowerShell log",
                        (true, false) => "AMSI",
                        _ => "PowerShell log",
                    };
                    ui.add(egui::Label::new(by).truncate()).on_hover_text(s.sources.join(", "));
                });
                row.col(|ui| {
                    ui.label(text::num(s.count as u64));
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(RichText::new(first_line(s)).monospace()).truncate());
                });
                if row.response().clicked() {
                    clicked = Some((s.pid, s.time));
                }
            });
        });
    if clicked.is_some() {
        p.selected = clicked;
    }
}

fn details(ui: &mut egui::Ui, s: &Script) {
    ui.horizontal(|ui| {
        ui.add(egui::Label::new(RichText::new(format!("{} · {}", s.language, etw::file_name(&s.program))).strong()).truncate());
        if let Some(t) = &s.text {
            if ui.small_button("Copy the text").clicked() {
                ui.ctx().copy_text(t.to_string());
            }
        }
    });
    if let Some(r) = &s.reason {
        ui.label(RichText::new(format!("⚠ {}", r)).color(if ui.visuals().dark_mode { Color32::from_rgb(255, 170, 60) } else { Color32::from_rgb(200, 110, 0) }));
    }
    ui.label(format!("Run by: {} (process {})", s.program, s.pid));
    if !s.file.is_empty() {
        ui.label(format!("File: {}", s.file));
    }
    let mut facts = vec![format!("first {}", win::format_filetime(s.time))];
    if s.count > 1 {
        facts.push(format!("{}, last {}", text::plural(s.count as u64, "time"), win::format_filetime(s.last)));
    }
    facts.push(text::size(s.size));
    facts.push(format!("seen by: {}", s.sources.join(", ")));
    ui.label(RichText::new(facts.join("  ·  ")).weak());
    match (&s.text, &s.sha256) {
        (Some(t), _) => {
            let mut t = t.to_string();
            if s.size > t.encode_utf16().count() as u64 * 2 {
                ui.label(RichText::new("Only the beginning of it was seen.").small().weak());
            }
            egui::ScrollArea::vertical().id_salt("script-text").show(ui, |ui| {
                ui.add(egui::TextEdit::multiline(&mut t).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).desired_rows(6).interactive(true));
            });
        }
        (None, Some(sha)) => {
            ui.label(format!("Binary content ({}), SHA-256: {}", text::size(s.size), sha));
        }
        (None, None) => {}
    }
}
