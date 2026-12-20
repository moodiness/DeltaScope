//! Comparison results: summary by category, filters, the list of changes and their details.

use eframe::egui::{self, RichText};

use super::changes::{self, Counts, DetailAction, Filters, ProgramBox, Row, TableAction};
use super::{accent, card, driver_list, flag_color, open_file, App};
use crate::model::{Change, CompareResult};
use crate::{byprogram, compare, report, settings, text, undo, win};

pub struct ResultsView {
    pub res: CompareResult,
    pub title: String,
    /// Folder comparison (no undo script, no system items)
    pub folders: bool,
    filters: Filters,
    filtered: Vec<usize>,
    dirty: bool,
    counts: Counts,
    selected: Option<usize>,
    noise_dialog: Option<String>,
    /// Some changes name the program that made them (a recording or the background log).
    programs: bool,
    /// The changes are on this PC: their places can be opened, their files brought back
    here: bool,
    /// Start of the ids of its widgets: each view keeps its own scroll position
    id: &'static str,
    /// History asked for the selected change; the tab that shows the view starts it.
    pub history: Option<crate::history::Target>,
    /// The lines that changed in the selected file, asked for
    pub text_diff: Option<Box<Change>>,
    /// The latest list of known vulnerable drivers, asked for; the tab that shows the view
    /// downloads it.
    pub update_driver_list: bool,
}

impl ResultsView {
    pub fn new(res: CompareResult, title: String, folders: bool, hide_noise: bool) -> ResultsView {
        let counts = Counts::of(res.changes.iter());
        let mut filters = Filters::new(hide_noise);
        if folders {
            filters.hide_noise = false;
        }
        if res.audit {
            // A security check lists everything: start on the points of interest when there are some.
            filters.audit = true;
            filters.only_flagged = counts.flagged > 0;
        }
        let programs = res.changes.iter().any(|c| c.program().is_some());
        let here = compare::from_this_pc(&res.a) && compare::from_this_pc(&res.b);
        let mut v = ResultsView {
            res,
            title,
            folders,
            filters,
            filtered: Vec::new(),
            dirty: true,
            counts,
            selected: None,
            noise_dialog: None,
            programs,
            here,
            id: "result",
            history: None,
            text_diff: None,
            update_driver_list: false,
        };
        v.refilter();
        v.selected = v.filtered.first().copied();
        v
    }

    /// The same view with its own widget ids (shown in another tab).
    pub fn with_id(mut self, id: &'static str) -> ResultsView {
        self.id = id;
        self
    }

    /// Sets the program filter (used by the self-test).
    pub fn set_program_filter(&mut self, text: &str) {
        self.filters.set_program(text.to_string());
        self.refilter();
    }

    fn refilter(&mut self) {
        let needle = self.filters.search.to_lowercase();
        self.filtered = self
            .res
            .changes
            .iter()
            .enumerate()
            .filter(|(_, c)| self.filters.matches(c, &needle))
            .map(|(i, _)| i)
            .collect();
        // Points of interest first, then the scan order (category, then path)
        self.filtered.sort_by_key(|&i| !self.res.changes[i].sensitive);
        self.dirty = false;
    }

    fn shown(&self) -> Vec<&Change> {
        self.filtered.iter().map(|&i| &self.res.changes[i]).collect()
    }

    fn shown_result(&self) -> CompareResult {
        self.result_of(self.shown().into_iter())
    }

    /// What the HTML report gets: every change, since the page has its own switches, but none for
    /// programs.
    fn page_result(&self) -> CompareResult {
        let p = self.filters.programs();
        self.result_of(self.res.changes.iter().filter(|c| p.matches(c)))
    }

    fn result_of<'a>(&'a self, changes: impl Iterator<Item = &'a Change>) -> CompareResult {
        let mut warnings = self.res.warnings.clone();
        if !self.filters.programs().is_empty() {
            warnings.push(self.filters.programs().note());
        }
        CompareResult {
            a: self.res.a.clone(),
            b: self.res.b.clone(),
            changes: changes.cloned().collect(),
            warnings,
            elapsed_ms: self.res.elapsed_ms,
            audit: self.res.audit,
        }
    }
}

fn default_file_name(v: &ResultsView, ext: &str) -> String {
    let stamp = win::format_filetime_compact(win::filetime_now());
    let what = if v.folders {
        "folders"
    } else if v.res.audit {
        "security check"
    } else {
        "changes"
    };
    format!("DeltaScope {} {}.{}", what, stamp, ext)
}

fn save_dialog(title: &str, name: &str, filter: (&str, &[&str])) -> Option<String> {
    rfd::FileDialog::new()
        .set_title(title)
        .set_file_name(name)
        .add_filter(filter.0, filter.1)
        .save_file()
        .map(|p| p.to_string_lossy().to_string())
}

/// Shared by the live monitor and comparison results. Group only after a file is chosen.
/// Both formats keep the program filter and let the reader decide whether to include noise.
pub(super) fn export_by_program(
    ui: &mut egui::Ui,
    changes: impl Iterator<Item = byprogram::Seen>,
    programs: &crate::program_filter::ProgramFilter,
    source: impl FnOnce() -> String,
) -> Option<Result<String, String>> {
    ui.separator();
    for (ext, kind) in [("html", "HTML"), ("csv", "CSV")] {
        if ui
            .button(format!("Changes by program, {}…", kind))
            .on_hover_text("Group changes by the program that made them. Programs are traced when watching as administrator.")
            .clicked()
        {
            ui.close();
            let name = format!("DeltaScope by program {}.{}", win::format_filetime_compact(win::filetime_now()), ext);
            let f = save_dialog("Save the changes by program", &name, (kind, &[ext]))?;
            let groups = byprogram::group(changes, programs);
            let result = if ext == "csv" {
                report::write_by_program_csv(&groups, &f)
            } else {
                report::write_by_program_html(&groups, &source(), &f)
            };
            if result.is_ok() && ext == "html" {
                let _ = open_file(&f);
            }
            return Some(result.map(|_| f).map_err(|e| e.to_string()));
        }
    }
    None
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let Some(v) = app.results.as_mut() else {
        ui.add_space(60.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("No comparison yet").size(22.0).strong());
            ui.add_space(8.0);
            ui.label("Select two snapshots and click Compare, or compare a snapshot with the current state.");
            ui.label("You can also compare two folders or backups.");
        });
        return;
    };
    let msg = view(v, ui, true);
    let update_driver_list = std::mem::take(&mut v.update_driver_list);
    let history = v.history.take().map(|t| {
        let (a, b) = (&v.res.a, &v.res.b);
        // The snapshots of the PC compared, next to the newer one
        let file = if b.file_path.is_empty() { a.file_path.clone() } else { b.file_path.clone() };
        let machine = if a.machine.is_empty() { b.machine.clone() } else { a.machine.clone() };
        (t, crate::history::folders_around(&file), machine)
    });
    let text_diff = v.text_diff.take();
    if let Some((t, folders, machine)) = history {
        app.show_history(t, folders, machine);
    }
    if let Some(c) = text_diff {
        app.show_text_diff(&c);
    }
    if update_driver_list {
        app.update_driver_list();
    }
    if let Some(m) = msg {
        report(app, m);
    }
}

/// Tells the user how an action of a view went.
pub fn report(app: &mut App, m: Result<String, String>) {
    match m {
        Ok(s) if s.starts_with("Rule added") || s.starts_with("Brought back") || s.starts_with("No code") => app.info(s),
        Ok(s) => app.info(format!("Saved: {}", s)),
        Err(e) => app.error(e),
    }
}

/// A comparison or a security check: summary, filters, list and details. `header`: with its title
/// and what was compared (the snapshot tab shows its own). Returns how an action went.
pub fn view(v: &mut ResultsView, ui: &mut egui::Ui, header: bool) -> Option<Result<String, String>> {
    let mut msg: Option<Result<String, String>> = None;

    // Header
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            if !header {
                return;
            }
            ui.label(RichText::new(&v.title).size(18.0).strong());
            let a = &v.res.a;
            let b = &v.res.b;
            if v.res.audit {
                ui.label(format!(
                    "{}  ·  {}{}",
                    b.machine,
                    win::format_filetime(b.created),
                    if b.admin { "" } else { "  ·  not run as administrator" }
                ));
                ui.label(format!("{} checked: autostart entries, services, drivers, scheduled tasks, programs, DLLs…", text::plural(b.sys_count, "item")));
            } else if v.folders {
                ui.label(format!("First:  {}  ({} files)", a.name, text::num(a.file_count)));
                ui.label(format!("Second: {}  ({} files)", b.name, text::num(b.file_count)));
            } else {
                ui.label(format!("Before: {}  ·  {}", a.name, win::format_filetime(a.created)));
                ui.label(format!("After:  {}  ·  {}", b.name, win::format_filetime(b.created)));
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
            ui.menu_button("Export ⏷", |ui| {
                if ui.button("HTML report (interactive)…").clicked() {
                    ui.close();
                    if let Some(f) = save_dialog("Save the HTML report", &default_file_name(v, "html"), ("HTML report", &["html"])) {
                        // The page has its own switches, but none for programs
                        let r = if v.filters.programs().is_empty() { report::write_html(&v.res, &f) } else { report::write_html(&v.page_result(), &f) };
                        msg = Some(r.map(|_| f.clone()).map_err(|e| e.to_string()));
                        if msg.as_ref().is_some_and(|m| m.is_ok()) {
                            let _ = open_file(&f);
                        }
                    }
                }
                if ui.button("CSV (the changes shown)…").clicked() {
                    ui.close();
                    if let Some(f) = save_dialog("Save as CSV", &default_file_name(v, "csv"), ("CSV", &["csv"])) {
                        msg = Some(report::write_csv(&v.shown_result(), &f).map(|_| f).map_err(|e| e.to_string()));
                    }
                }
                if ui.button("JSON (the changes shown)…").clicked() {
                    ui.close();
                    if let Some(f) = save_dialog("Save as JSON", &default_file_name(v, "json"), ("JSON", &["json"])) {
                        msg = Some(report::write_json(&v.shown_result(), &f).map(|_| f).map_err(|e| e.to_string()));
                    }
                }
                if !v.folders && !v.res.audit {
                    ui.separator();
                    if ui
                        .button("Undo script (the changes shown)…")
                        .on_hover_text("A PowerShell script that reverts the changes shown. It only simulates unless run with -Apply.")
                        .clicked()
                    {
                        ui.close();
                        if let Some(f) = save_dialog("Save the undo script", "Undo changes.ps1", ("PowerShell script", &["ps1"])) {
                            let shown = v.shown();
                            msg = Some(
                                undo::write_undo(&v.res, &shown, &f)
                                    .map(|s| {
                                        format!(
                                            "{} ({}). To see what it would do: powershell -ExecutionPolicy Bypass -File \"{}\"  then add -Apply to do it.",
                                            f, s, f
                                        )
                                    })
                                    .map_err(|e| e.to_string()),
                            );
                        }
                    }
                }
                if v.programs {
                    let changes = v.res.changes.iter().map(byprogram::Seen::of_change);
                    if let Some(result) = export_by_program(ui, changes, v.filters.programs(), || format!("{} → {}", v.res.a.name, v.res.b.name)) {
                        msg = Some(result);
                    }
                }
            });
            if header {
                let verb = if v.res.audit { "Checked" } else { "Compared" };
                ui.label(RichText::new(format!("{} in {:.1} s", verb, v.res.elapsed_ms as f64 / 1000.0)).weak());
            }
        });
    });
    // A security check: the list its drivers are compared with, and its update
    if v.res.audit && v.res.b.has_system && driver_list(ui) {
        v.update_driver_list = true;
    }
    if !v.res.warnings.is_empty() {
        egui::CollapsingHeader::new(RichText::new(format!("ℹ {}", text::plural(v.res.warnings.len() as u64, "note"))).color(accent(ui)))
            .id_salt(format!("{}-notes", v.id))
            .show(ui, |ui| {
                for w in &v.res.warnings {
                    ui.label(format!("• {}", w));
                }
            });
    }
    ui.add_space(4.0);

    // Summary
    if v.counts.total == 0 {
        card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("No difference found.").size(16.0));
        });
        return msg;
    }
    let fc = flag_color(ui);
    if v.counts.flagged > 0 {
        let what = if v.counts.flagged == 1 { "point of interest" } else { "points of interest" };
        ui.label(RichText::new(format!("⚠ {} {} to look at", text::num(v.counts.flagged), what)).color(fc).strong());
    }
    let mut changed = changes::category_chips(ui, &mut v.filters, &v.counts);
    let program_box = if v.programs { ProgramBox::Yes } else { ProgramBox::No };
    changed |= changes::filter_bar(ui, &mut v.filters, &v.counts, v.filtered.len(), program_box);
    if changed || v.dirty {
        v.refilter();
    }
    ui.separator();

    // List and details
    let mut action = TableAction::None;
    let mut detail = DetailAction::None;
    let present = if v.res.audit { Some("Present") } else { None };
    egui::Panel::bottom(format!("{}-details", v.id)).resizable(true).default_size(250.0).min_size(120.0).show(ui, |ui| {
        match v.selected.and_then(|i| v.res.changes.get(i)) {
            Some(c) => detail = changes::details(ui, c, None, present, v.here),
            None => {
                ui.add_space(20.0);
                ui.label(RichText::new("Select a change to see its details.").weak());
            }
        }
    });
    egui::CentralPanel::default().show(ui, |ui| {
        let list = &v.res.changes;
        let get = |i: usize| Row { change: &list[i], time: None, action: present, count: 1 };
        action = changes::table(ui, &format!("{}-table", v.id), &v.filtered, &get, &mut v.selected, false, false, v.programs);
    });

    let open = match (&action, &detail) {
        (TableAction::Open(i), _) => Some(*i),
        (_, DetailAction::Open) => v.selected,
        _ => None,
    }
    // What another PC holds is not here to open
    .filter(|_| v.here);
    if let DetailAction::MarkNoise(p) = &detail {
        v.noise_dialog = Some(p.clone());
    }
    if let DetailAction::History = detail {
        v.history = v.selected.and_then(|i| v.res.changes.get(i)).map(crate::history::Target::of_change);
    }
    if let DetailAction::TextDiff = detail {
        v.text_diff = v.selected.and_then(|i| v.res.changes.get(i)).map(|c| Box::new(c.clone()));
    }
    if let (DetailAction::BringBack, Some(c)) = (&detail, v.selected.and_then(|i| v.res.changes.get(i))) {
        msg = Some(crate::recover::bring_back(c).map(|p| format!("Brought back: {}", p)));
    }
    if let (DetailAction::SaveCode, Some(c)) = (&detail, v.selected.and_then(|i| v.res.changes.get(i))) {
        if let Some(m) = changes::save_code(c) {
            msg = Some(m);
        }
    }
    if let Some(i) = open {
        if let Err(e) = changes::open_location(&v.res.changes[i]) {
            msg = Some(Err(e));
        }
    }
    if let Some(p) = changes::picked_program(&action, &detail) {
        v.filters.pick_program(p);
        v.refilter();
    }
    if let Some(pattern) = changes::noise_dialog(ui.ctx(), &mut v.noise_dialog) {
        match settings::add_noise_pattern(&pattern) {
            Ok(()) => {
                if !v.res.audit {
                    compare::classify(&mut v.res.changes);
                }
                v.counts = Counts::of(v.res.changes.iter());
                v.dirty = true;
                msg = Some(Ok(format!("Rule added: {} (in {})", pattern, settings::noise_file().display())));
            }
            Err(e) => msg = Some(Err(e.to_string())),
        }
    }
    msg
}
