//! The window that shows what changed in a text file, line by line.

use eframe::egui::{self, Color32, RichText};

use crate::text;
use crate::textdiff::{Kind, TextDiff};

pub struct DiffView {
    path: String,
    /// Where the earlier version comes from
    from: String,
    d: TextDiff,
    /// (hunk, line) of each row; line None: the hunk's header
    rows: Vec<(usize, Option<usize>)>,
}

impl DiffView {
    pub fn new(path: String, from: String, d: TextDiff) -> DiffView {
        let mut rows = Vec::new();
        for (h, hunk) in d.hunks.iter().enumerate() {
            rows.push((h, None));
            rows.extend((0..hunk.lines.len()).map(|l| (h, Some(l))));
        }
        DiffView { path, from, d, rows }
    }
}

fn background(ui: &egui::Ui, k: Kind) -> Color32 {
    let dark = ui.visuals().dark_mode;
    match (k, dark) {
        (Kind::Added, true) => Color32::from_rgb(28, 66, 38),
        (Kind::Added, false) => Color32::from_rgb(220, 248, 226),
        (Kind::Removed, true) => Color32::from_rgb(78, 32, 32),
        (Kind::Removed, false) => Color32::from_rgb(255, 228, 228),
        (Kind::Same, _) => Color32::TRANSPARENT,
    }
}

/// Shows the window; false once the user closed it.
pub fn show(ctx: &egui::Context, v: &mut DiffView) -> bool {
    let mut open = true;
    egui::Window::new(RichText::new("What changed in the file").strong())
        .id(egui::Id::unique("diff-window"))
        .open(&mut open)
        .default_size([980.0, 620.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| body(ui, v));
    open
}

fn body(ui: &mut egui::Ui, v: &mut DiffView) {
    let d = &v.d;
    ui.add(egui::Label::new(RichText::new(&v.path).monospace().strong()).wrap());
    ui.label(RichText::new(format!("Before: {}.  After: the file as it is now.", v.from)).weak());
    ui.horizontal(|ui| {
        if d.same() {
            ui.label("The lines are the same.");
        } else {
            let added = RichText::new(format!("+{}", text::num(d.added as u64))).color(super::kind_color(ui, crate::model::ChangeKind::Added));
            let removed = RichText::new(format!("−{}", text::num(d.removed as u64))).color(super::kind_color(ui, crate::model::ChangeKind::Deleted));
            ui.label(added.strong());
            ui.label(removed.strong());
            ui.label(RichText::new(format!("lines, in {} ({} lines before, {} now)", text::plural(d.hunks.len() as u64, "place"), text::num(d.lines.0 as u64), text::num(d.lines.1 as u64))).weak());
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Copy as a diff").on_hover_text("The changes in the unified diff format (diff -u)").clicked() {
                ui.ctx().copy_text(d.unified(&format!("{} (before)", v.path), &v.path));
            }
        });
    });
    for n in d.notes() {
        ui.label(RichText::new(n).italics());
    }
    ui.separator();
    if d.same() {
        return;
    }
    let row_h = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
    let digits = d.lines.0.max(d.lines.1).max(1).to_string().len().max(3);
    egui::ScrollArea::both().id_salt("diff-lines").auto_shrink([false, false]).show_rows(ui, row_h, v.rows.len(), |ui, range| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for r in range {
            let (h, line) = v.rows[r];
            let hunk = &d.hunks[h];
            match line {
                None => {
                    let t = format!("@@ lines {}–{} before, {}–{} now @@", hunk.old_start, hunk.old_start + hunk.old_len.saturating_sub(1), hunk.new_start, hunk.new_start + hunk.new_len.saturating_sub(1));
                    let c = super::accent(ui);
                    ui.horizontal(|ui| {
                        ui.set_min_height(row_h);
                        ui.add(egui::Label::new(RichText::new(t).monospace().color(c)).extend());
                    });
                }
                Some(l) => {
                    let x = &hunk.lines[l];
                    let num = |n: usize| if n == 0 { " ".repeat(digits) } else { format!("{:>w$}", n, w = digits) };
                    let mark = match x.kind {
                        Kind::Same => ' ',
                        Kind::Removed => '−',
                        Kind::Added => '+',
                    };
                    let shown = text::cut(&x.text.replace('\t', "    "), 2000);
                    let t = format!("{} {} {} {}", num(x.old_no), num(x.new_no), mark, shown);
                    let w = ui.available_width();
                    egui::Frame::NONE.fill(background(ui, x.kind)).show(ui, |ui| {
                        ui.set_min_size(egui::vec2(w, row_h));
                        ui.add(egui::Label::new(RichText::new(t).monospace()).extend());
                    });
                }
            }
        }
    });
}
