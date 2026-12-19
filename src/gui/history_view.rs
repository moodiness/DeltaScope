//! The history window: what a file, folder, registry key or value, or system item was in each
//! saved snapshot, and what changed from one snapshot to the next.

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};

use super::kind_color;
use crate::history::{History, Seen, Step, APPEARED, GONE};
use crate::model::ChangeKind;
use crate::{text, win};

pub struct HistoryView {
    h: History,
    selected: Option<usize>,
    changes_only: bool,
    /// Taken on several PCs
    all_pcs: bool,
}

impl HistoryView {
    pub fn new(h: History, all_pcs: bool) -> HistoryView {
        // The last change, else the last snapshot
        let selected = h.steps.iter().rposition(Step::changed).or(h.steps.len().checked_sub(1));
        HistoryView { h, selected, changes_only: false, all_pcs }
    }
}

fn color(ui: &egui::Ui, s: &Step) -> Color32 {
    match (&s.seen, s.summary.as_str()) {
        (_, APPEARED) => kind_color(ui, ChangeKind::Added),
        (_, GONE) => kind_color(ui, ChangeKind::Deleted),
        _ if !s.changes.is_empty() => kind_color(ui, ChangeKind::Modified),
        (Seen::NotRecorded(_) | Seen::Absent, _) => ui.visuals().weak_text_color(),
        _ => ui.visuals().text_color(),
    }
}

/// Shows the window; false once the user closed it.
pub fn show(ctx: &egui::Context, v: &mut HistoryView) -> bool {
    let mut open = true;
    egui::Window::new(RichText::new("History across snapshots").strong())
        .id(egui::Id::unique("history-window"))
        .open(&mut open)
        .default_size([900.0, 580.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| body(ui, v));
    open
}

fn body(ui: &mut egui::Ui, v: &mut HistoryView) {
    let h = &v.h;
    ui.add(egui::Label::new(RichText::new(h.target.label()).monospace().strong()).wrap());
    let changed = h.steps.iter().filter(|s| s.changed()).count();
    ui.horizontal(|ui| {
        let changes = match changed {
            0 => "no change".to_string(),
            n => text::plural(n as u64, "change"),
        };
        let pcs = if v.all_pcs { "" } else { " of this PC" };
        ui.label(
            RichText::new(format!("{}{}, read in {:.1} s: {}", text::plural(h.steps.len() as u64, "snapshot"), pcs, h.seconds, changes))
                .weak(),
        );
        ui.checkbox(&mut v.changes_only, "Only where it changed");
    });
    for (file, e) in &h.unreadable {
        ui.label(RichText::new(format!("Could not read {}: {}", file, e)).small().weak());
    }
    ui.separator();
    let rows: Vec<usize> = (0..h.steps.len()).filter(|&i| !v.changes_only || h.steps[i].changed()).collect();
    let mut clicked = None;
    TableBuilder::new(ui)
        .id_salt("history-table")
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .max_scroll_height(220.0)
        .column(Column::exact(150.0))
        .column(Column::initial(240.0).clip(true))
        .column(Column::remainder().at_least(200.0).clip(true))
        .header(20.0, |mut hd| {
            for t in ["Taken", "Snapshot", "What it was"] {
                hd.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(20.0, rows.len(), |mut row| {
                let i = rows[row.index()];
                let s = &h.steps[i];
                row.set_selected(v.selected == Some(i));
                row.col(|ui| {
                    ui.label(RichText::new(win::format_filetime(s.header.created)).monospace());
                });
                row.col(|ui| {
                    let name = if v.all_pcs { format!("{} ({})", s.header.name, s.header.machine) } else { s.header.name.clone() };
                    ui.add(egui::Label::new(name).truncate());
                });
                row.col(|ui| {
                    let c = color(ui, s);
                    ui.add(egui::Label::new(RichText::new(&s.summary).color(c)).truncate());
                });
                if row.response().clicked() {
                    clicked = Some(i);
                }
            });
        });
    if clicked.is_some() {
        v.selected = clicked;
    }
    ui.separator();
    let Some(s) = v.selected.and_then(|i| h.steps.get(i)) else {
        ui.label(RichText::new("Select a snapshot to see what it holds.").weak());
        return;
    };
    egui::ScrollArea::vertical().id_salt("history-details").auto_shrink([false, false]).show(ui, |ui| details(ui, s));
}

fn details(ui: &mut egui::Ui, s: &Step) {
    ui.label(RichText::new(format!("In \"{}\", taken on {}", s.header.name, win::format_filetime(s.header.created))).strong());
    ui.add_space(4.0);
    if !s.changes.is_empty() {
        ui.label(RichText::new("Changed since the snapshot before").color(kind_color(ui, ChangeKind::Modified)));
        egui::Grid::new("history-changes").num_columns(3).striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
            ui.strong("Property");
            ui.strong("Before");
            ui.strong("After");
            ui.end_row();
            for (k, before, after) in &s.changes {
                let shown = |x: &str| if x.is_empty() { "(none)".to_string() } else { text::cut(x, 300) };
                ui.label(k);
                ui.add(egui::Label::new(RichText::new(shown(before)).monospace()).wrap());
                ui.add(egui::Label::new(RichText::new(shown(after)).monospace()).wrap());
                ui.end_row();
            }
        });
        ui.add_space(8.0);
    }
    match &s.seen {
        Seen::NotRecorded(why) => {
            ui.label(format!("This snapshot did not record it: {}.", why));
        }
        Seen::Absent if s.summary == GONE => {
            ui.label(RichText::new("It was gone.").color(kind_color(ui, ChangeKind::Deleted)));
        }
        Seen::Absent => {
            ui.label("It was not there.");
        }
        Seen::Present(facts) => {
            egui::Grid::new("history-facts").num_columns(2).striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
                for (k, x) in facts {
                    ui.label(RichText::new(k).weak());
                    ui.add(egui::Label::new(RichText::new(text::cut(x, 600)).monospace()).wrap());
                    ui.end_row();
                }
            });
        }
    }
}
