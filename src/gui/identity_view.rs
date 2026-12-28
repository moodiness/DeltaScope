//! Local identity inventory, or the same slots side by side before and after a reinstall.

use super::{accent, button_fill, flag_color, kind_color, App, JobOutput};
use crate::identity::{self, Inventory, Row, State};
use crate::model::{path_file_name, ChangeKind};
use crate::{history, report, settings, text, win};
use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

#[derive(Default)]
pub(super) struct IdentityView {
    before: Option<Inventory>,
    after: Option<Inventory>,
    rows: Vec<Row>,
    coverage: identity::Coverage,
    selected: Option<usize>,
    find: String,
    apps: bool,
    scope: Option<&'static str>,
    status: Option<State>,
    reveal: bool,
    single: bool,
    tried: bool,
}

impl IdentityView {
    pub fn loaded(&mut self, data: Inventory, before: bool) {
        if before {
            self.before = Some(data);
        } else {
            self.coverage = identity::Coverage::from_items(&data.items);
            self.after = Some(data);
        }
        self.refresh();
    }

    fn refresh(&mut self) {
        self.rows = self.after.as_ref().map(|a| identity::rows(self.before.as_ref(), a)).unwrap_or_default();
        self.selected = None;
        self.status = None;
        self.single = false;
        self.reveal = false;
        self.find.clear();
    }
}

fn load(app: &mut App, file: String, before: bool) {
    if app.busy() {
        return;
    }
    app.identity.tried = true;
    app.start_job("Reading identifiers", false, move |p| JobOutput::Identity { result: Inventory::load(&file, p).map(Box::new), before });
}

fn pick(title: &str) -> Option<String> {
    rfd::FileDialog::new()
        .set_title(title)
        .set_directory(settings::snapshot_dir())
        .add_filter("DeltaScope identities and snapshots", &["dsid", "dsnap"])
        .pick_file()
        .map(|f| f.to_string_lossy().to_string())
}

fn caption(data: &Inventory) -> String {
    let source = if data.path.is_empty() { "This PC" } else { path_file_name(&data.path) };
    format!("{} · {}", source, win::format_filetime(data.time))
}

pub(super) fn show(app: &mut App, ui: &mut egui::Ui) {
    if !app.identity.tried && !app.busy() {
        load(app, String::new(), false);
    }
    let mut request = None;
    let mut message = None;
    let mut history = None;
    let v = &mut app.identity;
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        ui.heading("Identity");
        ui.add_space(10.0);
        let b = egui::Button::new(RichText::new("Scan this PC").color(egui::Color32::WHITE)).fill(button_fill(ui));
        if ui.add(b).clicked() {
            request = Some((String::new(), false));
        }
        if ui.button("Open inventory…").on_hover_text("Read a saved snapshot or a private .dsid file without scanning this PC.").clicked()
        {
            request = pick("Open an inventory").map(|f| (f, false));
        }
        ui.menu_button("Live context", |ui| {
            ui.strong("This session only");
            for line in crate::scan::identity::session_context() {
                ui.label(line);
            }
            ui.weak("Shown on demand. No key contents, input history or saved session data.");
            ui.ctx().request_repaint_after(std::time::Duration::from_secs(1));
        });
        ui.menu_button("Monitor ID access", |ui| {
            ui.set_max_width(360.);
            ui.label("Run as administrator. Enable Registry and File and ID reads in Live Monitor before starting the program.");
            ui.label(
                "Use Changes > Identifier access or Process Activity > Identifiers. Turn on Network activity for timing correlations.",
            );
            ui.weak("Windows can omit cached values, direct device calls and reads made through another service.");
        });
        let Some(data) = v.after.as_ref() else {
            return;
        };
        let compare = if v.before.is_some() { "Replace baseline…" } else { "Compare with baseline…" };
        if ui
            .button(compare)
            .on_hover_text("Select the earlier .dsnap or .dsid. You can compare installations with different PC names.")
            .clicked()
        {
            request = pick("Select the earlier inventory").map(|f| (f, true));
        }
        if ui
            .button("Save private baseline…")
            .on_hover_text("Includes ALL values, even when hidden. Store the file off this drive before reinstalling Windows.")
            .clicked()
        {
            let name = format!("DeltaScope Identity {}.dsid", win::format_filetime_compact(data.time));
            if let Some(f) = rfd::FileDialog::new()
                .set_title("Save all identifiers in a new private file (unencrypted)")
                .set_file_name(name)
                .add_filter("Private identity file", &["dsid"])
                .save_file()
            {
                message = Some(
                    data.save(&f.to_string_lossy()).map(|_| "Private baseline saved with all values. Keep this file private.".to_string()),
                );
            }
        }
    });
    if let Some(after) = v.after.as_ref() {
        let compare = v.before.is_some();
        let mut clear = false;
        ui.horizontal_wrapped(|ui| {
            if let Some(b) = v.before.as_ref() {
                ui.strong("Before");
                ui.weak(caption(b));
                if ui.small_button("Remove baseline").clicked() {
                    clear = true;
                }
                ui.separator();
                ui.strong("After");
            }
            ui.weak(caption(after));
            let counts = &v.coverage;
            ui.menu_button(format!("Coverage · {} fields", counts.fields), |ui| {
                ui.set_max_width(348.0);
                ui.strong(if compare { "After · all groups" } else { "Inventory · all groups" });
                ui.label(counts.summary());
                ui.weak("Repeated strings count once. Models, names and settings can be shared by multiple devices.");
                if !counts.problems.is_empty() {
                    ui.separator();
                    ui.strong("Gaps in this scan");
                    for (reason, n) in &counts.problems {
                        ui.label(format!("{reason}  ·  {n}"));
                    }
                    ui.weak("Choose Unavailable in either list to inspect the affected sources.");
                }
            });
            if after.partial || v.before.as_ref().is_some_and(|b| b.partial) {
                ui.colored_label(flag_color(ui), "Partial inventory from a snapshot without an identity scan");
            }
            if v.before.as_ref().is_some_and(|b| b.time > after.time) {
                ui.colored_label(flag_color(ui), "The baseline is newer.");
            }
        });
        if clear {
            v.before = None;
            v.refresh();
            return;
        }
        ui.separator();
        let apps = v.rows.iter().filter(|r| r.item().category == "appids").count();
        ui.horizontal_wrapped(|ui| {
            let system_tab = ui.selectable_value(
                &mut v.apps,
                false,
                RichText::new(format!("System Identity  {}", text::num((v.rows.len() - apps) as u64))).strong(),
            );
            let apps_tab = ui.selectable_value(
                &mut v.apps,
                true,
                RichText::new(format!("Application Identifiers  {}", text::num(apps as u64))).strong(),
            );
            if system_tab.changed() || apps_tab.changed() {
                v.selected = None;
                v.status = None;
                v.single = false;
            }
            ui.separator();
            if !v.apps {
                egui::ComboBox::from_id_salt("id-scope").selected_text(v.scope.unwrap_or("All groups")).width(118.0).show_ui(ui, |ui| {
                    ui.selectable_value(&mut v.scope, None, "All groups");
                    for &s in identity::SCOPE.iter().filter(|&&s| s != "Applications") {
                        ui.selectable_value(&mut v.scope, Some(s), s);
                    }
                });
            }
            ui.add(
                egui::TextEdit::singleline(&mut v.find)
                    .hint_text(if v.reveal { "Find a name, value or source" } else { "Find an identifier" })
                    .desired_width(196.0),
            );
            if !v.find.is_empty() && ui.small_button("Clear").clicked() {
                v.find.clear();
            }
            if ui.checkbox(&mut v.reveal, "Show all values").changed() {
                v.single = false;
                if !v.reveal {
                    v.find.clear();
                }
            }
        });
        let needle = v.find.trim().to_lowercase();
        let mut shown: Vec<usize> = v
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                (r.item().category == "appids") == v.apps
                    && (v.apps || v.scope.is_none_or(|s| s == r.get("Scope")))
                    && r.matches(&needle, v.reveal)
            })
            .map(|(i, _)| i)
            .collect();
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut v.status, None, format!("All  {}", shown.len()));
            for state in [
                State::Present,
                State::Changed,
                State::Same,
                State::Added,
                State::Removed,
                State::Unavailable,
                State::Missing,
                State::Unrecorded,
            ] {
                let n = shown.iter().filter(|&&i| v.rows[i].state == state).count();
                if n == 0 && v.status != Some(state) {
                    continue;
                }
                let color = state_color(ui, state);
                ui.selectable_value(&mut v.status, Some(state), RichText::new(format!("{}  {}", state.label(), n)).color(color));
            }
            shown.retain(|&i| v.status.is_none_or(|s| v.rows[i].state == s));
            ui.separator();
            ui.menu_button("Export…", |ui| {
                ui.weak("Filtered rows only");
                for (title, reveal, json) in [
                    ("Masked CSV…", false, false),
                    ("Masked JSON…", false, true),
                    ("Private CSV with values…", true, false),
                    ("Private JSON with values…", true, true),
                ] {
                    if ui.button(title).clicked() {
                        ui.close();
                        let ext = if json { "json" } else { "csv" };
                        let name = format!("DeltaScope {}.{}", if reveal { "private identifiers" } else { "masked identifiers" }, ext);
                        if let Some(f) = rfd::FileDialog::new().set_title(title).set_file_name(name).add_filter(ext, &[ext]).save_file() {
                            message = Some(
                                report::write_identity(shown.iter().map(|&i| &v.rows[i]), &f.to_string_lossy(), json, reveal).map(|_| {
                                    format!(
                                        "{} rows exported {}.",
                                        shown.len(),
                                        if reveal { "with private values" } else { "with values hidden" }
                                    )
                                }),
                            );
                        }
                    }
                }
            });
        });
        if v.apps {
            ui.weak("Candidates match an ID name and format. An ID can be shared by many users. Its presence does not prove tracking.");
        } else if compare {
            ui.weak(
                "Matched by identifier and slot. Check disk numbers, adapter names and profiles if the hardware or installation changed.",
            );
        } else {
            ui.weak("Before reinstalling Windows, save a private baseline on another drive. After setup, scan this PC and compare with that file.");
        }
        if !v.selected.is_some_and(|i| shown.contains(&i)) {
            v.selected = shown.first().copied();
            v.single = false;
        }
        ui.separator();
        egui::Panel::bottom("identity-details").resizable(true).default_size(184.0).min_size(98.0).show(ui, |ui| {
            if let Some(i) = v.selected {
                let r = &v.rows[i];
                let data = if r.after.is_some() { v.after.as_ref() } else { v.before.as_ref() };
                egui::ScrollArea::vertical().id_salt("identity-detail-scroll").show(ui, |ui| {
                    if details(ui, r, compare, v.reveal, &mut v.single) {
                        if let Some(s) = data {
                            history = Some((
                                history::Target::Item { category: r.item().category.clone(), key: r.item().key.clone() },
                                history::folders_around(&s.path),
                                s.machine.clone(),
                            ));
                        }
                    }
                });
            }
        });
        egui::CentralPanel::default().show(ui, |ui| {
            if shown.is_empty() {
                ui.weak("No identifiers match this selection.");
                return;
            }
            if let Some(i) = table(ui, v, &shown, compare) {
                v.selected = Some(i);
                v.single = false;
            }
        });
    } else {
        ui.add_space(12.0);
        ui.weak("Scan this PC or open a saved inventory to see Windows, account, hardware and application identifiers.");
    }
    if let Some((file, before)) = request {
        load(app, file, before);
    }
    if let Some(r) = message {
        match r {
            Ok(m) => app.info(m),
            Err(e) => app.error(e.to_string()),
        }
    }
    if let Some((t, folders, machine)) = history {
        app.show_history(t, folders, machine);
    }
}

fn state_color(ui: &egui::Ui, state: State) -> egui::Color32 {
    match state {
        State::Added => kind_color(ui, ChangeKind::Added),
        State::Changed => kind_color(ui, ChangeKind::Modified),
        State::Removed => kind_color(ui, ChangeKind::Deleted),
        State::Missing | State::Unrecorded => ui.visuals().weak_text_color(),
        State::Unavailable => flag_color(ui),
        _ => ui.visuals().text_color(),
    }
}

fn table(ui: &mut egui::Ui, v: &IdentityView, shown: &[usize], compare: bool) -> Option<usize> {
    let mut clicked = None;
    let mut table = TableBuilder::new(ui)
        .id_salt(("identifiers", compare, v.apps, v.scope, v.status.map(State::label)))
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .auto_shrink([false, false])
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(112.0).clip(true))
        .column(Column::initial(225.0).clip(true))
        .column(Column::initial(172.0).clip(true))
        .column(Column::exact(103.0));
    if compare {
        table = table.column(Column::initial(152.0).clip(true));
    }
    table
        .column(Column::remainder().at_least(110.0).clip(true))
        .header(24.0, |mut h| {
            for s in [
                if v.apps { "Evidence" } else { "Group" },
                "Identifier",
                if v.reveal { "Applies to" } else { "Usually tied to" },
                "Status",
                if compare { "Before" } else { "Value" },
            ] {
                h.col(|ui| {
                    ui.strong(s);
                });
            }
            if compare {
                h.col(|ui| {
                    ui.strong("After");
                });
            }
        })
        .body(|body| {
            body.rows(23.0, shown.len(), |mut row| {
                let i = shown[row.index()];
                let r = &v.rows[i];
                row.set_selected(v.selected == Some(i));
                row.col(|ui| {
                    ui.add(egui::Label::new(r.get(if v.apps { "Evidence" } else { "Scope" })).truncate());
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(r.get("Identifier")).truncate()).on_hover_text(r.get("Purpose"));
                });
                row.col(|ui| {
                    let hint = r.get(if v.reveal { "Context" } else { "Persistence" });
                    let s = if hint.is_empty() {
                        "—"
                    } else if v.reveal {
                        hint
                    } else {
                        hint.split('.').next().unwrap_or(hint)
                    };
                    ui.add(egui::Label::new(s).truncate()).on_hover_text(hint);
                });
                row.col(|ui| {
                    ui.colored_label(state_color(ui, r.state), r.state.label());
                });
                for &before in if compare { &[true, false][..] } else { &[false][..] } {
                    row.col(|ui| {
                        let val = r.visible(before, v.reveal);
                        let val = if val.is_empty() { "—" } else { val };
                        ui.add(egui::Label::new(RichText::new(val).monospace()).truncate()).on_hover_text(val);
                    });
                }
                if row.response().clicked() {
                    clicked = Some(i);
                }
            })
        });
    clicked
}

fn details(ui: &mut egui::Ui, r: &Row, compare: bool, all: bool, single: &mut bool) -> bool {
    let mut history = false;
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(r.get("Identifier")).strong().size(16.0).color(accent(ui)));
        if r.get("Evidence") == "Candidate" {
            ui.colored_label(flag_color(ui), "Candidate");
        }
        if !all && ui.small_button(if *single { "Hide" } else { "Reveal this row" }).clicked() {
            *single = !*single;
        }
        if ui
            .add_enabled(all || *single, egui::Button::new("History…").small())
            .on_hover_text("Reveal this row to see its unmasked history in saved snapshots for this PC name.")
            .clicked()
        {
            history = true;
        }
    });
    let reveal = all || *single;
    if reveal && !r.get("Context").is_empty() {
        ui.label(r.get("Context"));
    }
    for &before in if compare { &[true, false][..] } else { &[false][..] } {
        let val = r.visible(before, reveal);
        if val.is_empty() {
            continue;
        }
        ui.horizontal_wrapped(|ui| {
            ui.strong(if before {
                "Before"
            } else if compare {
                "After"
            } else {
                "Value"
            });
            if reveal && !matches!(val, crate::model::UNREADABLE | crate::scan::identity::MISSING) && ui.small_button("Copy").clicked() {
                ui.ctx().copy_text(val.to_string());
            }
            ui.add(egui::Label::new(RichText::new(val).monospace()).wrap());
        });
    }
    if reveal || r.get("Context").is_empty() && r.get("Scope") != "Applications" {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Source");
            ui.add(egui::Label::new(RichText::new(r.get("Source")).monospace()).wrap());
        });
    }
    if r.item().get("Incomplete").is_some() && !r.get("Evidence").is_empty() {
        ui.colored_label(flag_color(ui), r.get("Evidence"));
    }
    ui.label(r.get("Purpose"));
    if !r.get("Persistence").is_empty() {
        ui.label(RichText::new(r.get("Persistence")).weak());
    }
    history
}
