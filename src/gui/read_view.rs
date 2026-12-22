//! The files read while watching, in the live tab, when "File and ID reads" is on: per program and file,
//! how many bytes, how many reads, first and last time. The programs of the program filter, and
//! the sensitive files read by any program; a sensitive file read by a program it does not belong
//! to is marked, and is in the changes too.

use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};

use crate::reads::{Read, ReadLog};
use crate::{etw, text, win};

/// How often the view reads the list again while watching
const REFRESH: Duration = Duration::from_millis(700);

#[derive(Default)]
pub struct ReadPane {
    log: Option<Arc<ReadLog>>,
    /// The option was on when watching started (as administrator or not)
    asked: bool,
    /// Most recent first
    list: Vec<Read>,
    shown: Vec<usize>,
    version: u64,
    read: Option<Instant>,
    /// (program, path)
    selected: Option<(Arc<str>, Arc<str>)>,
    find: String,
    sensitive_only: bool,
}

impl ReadPane {
    /// Shows the reads of a new watch. `asked`: the option was on.
    pub fn set(&mut self, log: Option<Arc<ReadLog>>, asked: bool) {
        *self = ReadPane { log, asked, find: std::mem::take(&mut self.find), ..Default::default() };
    }

    /// Sets the search (used by the self-test).
    pub fn find_later(&mut self, find: &str) {
        self.find = find.to_string();
    }

    /// Pairs of program and file so far.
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
            self.list.sort_by_key(|r| std::cmp::Reverse(r.last));
        }
        let find = self.find.trim().to_lowercase();
        self.shown = (0..self.list.len())
            .filter(|&i| {
                let r = &self.list[i];
                (!self.sensitive_only || r.kind.is_some())
                    && (find.is_empty() || r.path.to_lowercase().contains(&find) || r.program.to_lowercase().contains(&find) || r.pid.to_string() == find)
            })
            .collect();
    }

    fn selected(&self) -> Option<&Read> {
        let (program, path) = self.selected.as_ref()?;
        self.list.iter().find(|r| Arc::ptr_eq(&r.program, program) && Arc::ptr_eq(&r.path, path))
    }
}

fn time(ft: u64) -> String {
    win::format_time(ft)
}

pub fn show(ui: &mut egui::Ui, p: &mut ReadPane, running: bool, programs: &str) {
    let Some(log) = p.log.clone() else {
        ui.add_space(20.0);
        let t = if p.asked {
            "Only administrators can see the files programs read: run DeltaScope as administrator."
        } else {
            "Turn on \"File and ID reads\" before you start watching to see the files the programs of the program filter read, and the sensitive files (saved passwords, keys, registry hives…) any program reads."
        };
        ui.label(RichText::new(t).weak());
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
        let mut changed = ui.add(egui::TextEdit::singleline(&mut p.find).hint_text("file, program or process ID").desired_width(300.0)).changed();
        changed |= ui.checkbox(&mut p.sensitive_only, "Only sensitive files").changed();
        if changed {
            p.refresh();
        }
    });
    let chosen = if programs.trim().is_empty() {
        "Name programs in the program filter of the changes to see every file they read.".to_string()
    } else {
        format!("The files read by the programs of the program filter ({}), ", programs.trim())
    };
    let mut note = if programs.trim().is_empty() {
        format!("The sensitive files (saved passwords and cookies, password vaults, registry hives, Windows' protected secrets, SSH and private keys, mailboxes) read by any program. {}", chosen)
    } else {
        format!("{}and the sensitive files (saved passwords and cookies, password vaults, registry hives, Windows' protected secrets, SSH and private keys, mailboxes) read by any program.", chosen)
    };
    note.push_str(" Marked ⚠: read by a program it does not belong to. A file already open when watching started is not named, so its reads are not seen. DeltaScope never reads these files itself.");
    if log.lost() > 0 {
        note.push_str(&format!(" {} were not kept: too many files.", text::plural(log.lost(), "read")));
    }
    ui.label(RichText::new(note).small().weak());
    ui.separator();

    egui::Panel::bottom("read-details").resizable(true).default_size(170.0).min_size(90.0).show(ui, |ui| match p.selected().cloned() {
        Some(r) => details(ui, &r),
        None => {
            ui.add_space(20.0);
            ui.label(RichText::new("Select a file to see who read it, how much and when.").weak());
        }
    });
    egui::CentralPanel::default().show(ui, |ui| table(ui, p));
}

fn table(ui: &mut egui::Ui, p: &mut ReadPane) {
    if p.shown.is_empty() {
        ui.add_space(12.0);
        let t = if p.list.is_empty() { "No file read yet." } else { "No file matches." };
        ui.label(RichText::new(t).weak());
        return;
    }
    let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
    let flag = if ui.visuals().dark_mode { Color32::from_rgb(255, 170, 60) } else { Color32::from_rgb(200, 110, 0) };
    let mut clicked = None;
    TableBuilder::new(ui)
        .id_salt("reads")
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .auto_shrink([false, false])
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::exact(18.0))
        .column(Column::initial(160.0).clip(true))
        .column(Column::initial(380.0).at_least(120.0).clip(true))
        .column(Column::initial(190.0).clip(true))
        .column(Column::initial(60.0))
        .column(Column::initial(80.0))
        .column(Column::initial(70.0))
        .column(Column::remainder().at_least(70.0))
        .header(row_h, |mut h| {
            for t in ["", "Program", "File", "Holds", "Reads", "Read", "First", "Last"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(row_h, p.shown.len(), |mut row| {
                let r = &p.list[p.shown[row.index()]];
                row.set_selected(p.selected.as_ref().is_some_and(|s| Arc::ptr_eq(&s.0, &r.program) && Arc::ptr_eq(&s.1, &r.path)));
                row.col(|ui| {
                    if r.flagged {
                        if let Some(k) = r.kind {
                            ui.label(RichText::new("⚠").color(flag)).on_hover_text(k.reason());
                        }
                    }
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(etw::file_name(&r.program)).truncate()).on_hover_text(&*r.program);
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(&*r.path).truncate()).on_hover_text(&*r.path);
                });
                row.col(|ui| {
                    if let Some(k) = r.kind {
                        ui.add(egui::Label::new(k.what()).truncate());
                    }
                });
                row.col(|ui| {
                    ui.label(text::num(r.count));
                });
                row.col(|ui| {
                    ui.label(text::size(r.bytes));
                });
                row.col(|ui| {
                    ui.label(time(r.first));
                });
                row.col(|ui| {
                    ui.label(time(r.last));
                });
                if row.response().clicked() {
                    clicked = Some((r.program.clone(), r.path.clone()));
                }
            });
        });
    if clicked.is_some() {
        p.selected = clicked;
    }
}

fn details(ui: &mut egui::Ui, r: &Read) {
    let path = r.path.to_string();
    ui.horizontal(|ui| {
        ui.add(egui::Label::new(RichText::new(&path).strong()).truncate());
        if ui.small_button("Copy the path").clicked() {
            ui.ctx().copy_text(path.clone());
        }
    });
    if let Some(k) = r.kind {
        ui.label(format!("Holds: {}", k.what()));
        if r.flagged {
            ui.label(RichText::new(format!("⚠ {}", k.reason())).color(if ui.visuals().dark_mode { Color32::from_rgb(255, 170, 60) } else { Color32::from_rgb(200, 110, 0) }));
        }
    }
    ui.label(format!("Read by: {} (process {}, the last one)", r.program, r.pid));
    ui.label(
        RichText::new(format!(
            "{} in {}  ·  first {}  ·  last {}",
            text::size(r.bytes),
            text::plural(r.count, "read"),
            win::format_filetime(r.first),
            win::format_filetime(r.last)
        ))
        .weak(),
    );
}
