//! The Timeline section of an open snapshot: what happened day by day.

use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

use super::accent;
use crate::contents::{Contents, Entry, Part};
use crate::text;
use crate::timeline::{self, At, DayCounts, Moment, What, DAY};

/// At most this many moments are listed for a day (the day Windows was installed has them all).
const MAX_ROWS: usize = 500_000;

pub struct TimelineView {
    pub days: DayCounts,
    wanted: [bool; What::COUNT],
    day: Option<u64>,
    rows: Vec<Moment>,
    /// Moments of the day before they are cut to MAX_ROWS
    total: usize,
    search: String,
    selected: Option<usize>,
    dirty: bool,
    go_day: String,
    /// Scroll the days to the selected one
    reveal: bool,
    /// Select the first line once the list is made (self-test)
    select_first: bool,
}

/// What the user asked to see elsewhere.
pub enum Jump {
    Place(Part, Entry),
    System,
}

impl TimelineView {
    pub fn new(days: DayCounts) -> TimelineView {
        let day = days.days.first().map(|d| d.0);
        TimelineView {
            days,
            wanted: [true; What::COUNT],
            day,
            rows: Vec::new(),
            total: 0,
            search: String::new(),
            selected: None,
            dirty: true,
            go_day: String::new(),
            reveal: false,
            select_first: false,
        }
    }

    /// Shows a day ("2026-12-18", or the closest one with something) filtered by a text (self-test).
    pub fn go(&mut self, day: &str, search: &str) {
        if let Some(d) = timeline::parse_day(day) {
            self.day = self.days.days.iter().min_by_key(|x| x.0.abs_diff(d)).map(|x| x.0);
            self.reveal = true;
        }
        self.search = search.to_string();
        self.dirty = true;
        self.select_first = true;
    }

    fn day_total(&self, counts: &[u64; What::COUNT]) -> u64 {
        What::ALL.iter().filter(|w| self.wanted[w.index()]).map(|w| counts[w.index()]).sum()
    }

    fn refresh(&mut self, c: &Contents) {
        self.rows.clear();
        self.selected = None;
        self.dirty = false;
        let Some(day) = self.day else { return };
        let mut rows = timeline::moments(c, day * DAY, (day + 1) * DAY, &self.wanted);
        let needle = self.search.trim().to_lowercase();
        if !needle.is_empty() {
            rows.retain(|m| what_text(c, m).to_lowercase().contains(&needle));
        }
        self.total = rows.len();
        rows.truncate(MAX_ROWS);
        self.rows = rows;
    }
}

/// The path or name a moment is about.
fn what_text(c: &Contents, m: &Moment) -> String {
    match m.at {
        At::Files(e) => c.path(Part::Files, e),
        At::Registry(e) => c.path(Part::Registry, e),
        At::Item(i) => c.system.get(i as usize).map(|it| crate::timeline::item_name(it).to_string()).unwrap_or_default(),
    }
}

/// More about a moment: size of a file, what a program or event is.
fn detail_text(c: &Contents, m: &Moment) -> String {
    match m.at {
        At::Files(Entry::Item(i)) => {
            let f = &c.files[i as usize];
            match m.what {
                What::FileCreated if f.mtime > f.ctime => format!("{}  ·  modified since", text::size(f.size)),
                _ => text::size(f.size),
            }
        }
        At::Registry(Entry::Node(i)) => {
            let n = &c.keys[i as usize];
            text::plural(n.item_count as u64, "value")
        }
        At::Item(i) => match c.system.get(i as usize) {
            Some(it) if it.category == "executed" => {
                let runs = it.get("Runs").map(|r| format!("{} runs", r)).unwrap_or_default();
                [runs, it.get("Seen by").unwrap_or("").to_string()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("  ·  ")
            }
            Some(it) => {
                let mut parts: Vec<String> = crate::timeline::item_moment_name(it, m.time, m.what).map(|n| n.to_string()).into_iter().collect();
                match it.category.as_str() {
                    "opened" => {
                        parts.extend(it.get("Times opened").map(|n| format!("opened {} times", n)));
                        parts.extend(it.get("Seen by").map(|s| s.to_string()));
                        parts.extend(it.get("Drive").filter(|d| !d.is_empty()).map(|d| d.to_string()));
                    }
                    "devices" => parts.extend(["Kind", "Serial number"].iter().filter_map(|k| it.get(k)).filter(|v| !v.is_empty()).map(|v| v.to_string())),
                    "bits" => parts.extend(["Type", "State", "Owner"].iter().filter_map(|k| it.get(k)).filter(|v| !v.is_empty()).map(|v| v.to_string())),
                    "commands" => parts.extend(it.get("Seen by").map(|s| s.to_string())),
                    "crashes" => {
                        use crate::scan::crashes::{EVENT, EXCEPTION_CODE, FAULT_MODULE};
                        parts.extend([EVENT, FAULT_MODULE, EXCEPTION_CODE].iter().filter_map(|k| it.get(k)).map(|v| v.to_string()));
                    }
                    _ => parts.extend(it.get("Summary").or_else(|| it.get("Event")).map(|s| s.to_string())),
                }
                parts.join("  ·  ")
            }
            None => String::new(),
        },
        _ => String::new(),
    }
}

pub fn show(ui: &mut egui::Ui, c: &Contents, v: &mut TimelineView) -> Option<Jump> {
    let mut jump = None;
    if v.days.days.is_empty() {
        ui.add_space(30.0);
        ui.label("Nothing in this snapshot is dated.");
        return None;
    }
    // Totals of each kind, and the filters
    let mut totals = [0u64; What::COUNT];
    for (_, d) in &v.days.days {
        for (t, n) in totals.iter_mut().zip(d) {
            *t += n;
        }
    }
    ui.horizontal_wrapped(|ui| {
        for w in What::ALL {
            if totals[w.index()] == 0 && w != What::KeyChanged {
                continue;
            }
            if ui.checkbox(&mut v.wanted[w.index()], w.count(totals[w.index()])).changed() {
                v.dirty = true;
            }
        }
    });
    if totals[What::KeyChanged.index()] == 0 && c.header.has_registry {
        ui.label(RichText::new("This snapshot was taken by a version of DeltaScope that did not record when registry keys changed (before 2.4).").small().weak());
    }
    ui.add_space(4.0);
    let height = ui.available_height();
    ui.horizontal_top(|ui| {
        // The days, newest first
        ui.allocate_ui_with_layout(egui::vec2(300.0, height), egui::Layout::top_down(egui::Align::Min), |ui| {
            ui.horizontal(|ui| {
                let r = ui.add(egui::TextEdit::singleline(&mut v.go_day).hint_text("Go to a day: 2026-12-18").desired_width(190.0));
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    if let Some(d) = timeline::parse_day(&v.go_day) {
                        // That day, or the closest one with something
                        let best = v.days.days.iter().min_by_key(|x| x.0.abs_diff(d)).map(|x| x.0);
                        v.day = best;
                        v.dirty = true;
                        v.reveal = true;
                    }
                }
            });
            let days: Vec<(u64, u64)> = v.days.days.iter().map(|(d, n)| (*d, v.day_total(n))).filter(|(_, n)| *n > 0).collect();
            let max = days.iter().map(|d| d.1).max().unwrap_or(1).max(1) as f32;
            let row_h = 22.0;
            let mut sa = egui::ScrollArea::vertical().id_salt("timeline-days").auto_shrink([false, false]);
            if std::mem::take(&mut v.reveal) {
                if let Some(pos) = days.iter().position(|d| Some(d.0) == v.day) {
                    sa = sa.vertical_scroll_offset((pos as f32 * (row_h + ui.spacing().item_spacing.y) - 100.0).max(0.0));
                }
            }
            sa.show_rows(ui, row_h, days.len(), |ui, range| {
                for (d, n) in &days[range] {
                    let selected = v.day == Some(*d);
                    let (rect, r) = ui.allocate_exact_size(egui::vec2(ui.available_width(), row_h), egui::Sense::click());
                    if selected {
                        ui.painter().rect_filled(rect, 3.0, ui.visuals().selection.bg_fill);
                    } else if r.hovered() {
                        ui.painter().rect_filled(rect, 3.0, ui.visuals().widgets.hovered.weak_bg_fill);
                    }
                    // A bar for how busy the day was (logarithmic: a few changes still show)
                    let frac = ((*n as f32).ln_1p() / max.ln_1p()).clamp(0.02, 1.0);
                    let bar = egui::Rect::from_min_size(egui::pos2(rect.right() - 80.0, rect.center().y - 4.0), egui::vec2(76.0 * frac, 8.0));
                    ui.painter().rect_filled(bar, 2.0, accent(ui).gamma_multiply(0.7));
                    let color = if selected { ui.visuals().selection.stroke.color } else { ui.visuals().text_color() };
                    ui.painter().text(
                        rect.left_center() + egui::vec2(6.0, 0.0),
                        egui::Align2::LEFT_CENTER,
                        format!("{}   {}", timeline::day_label(*d), text::num(*n)),
                        egui::FontId::proportional(13.0),
                        color,
                    );
                    if r.clicked() {
                        v.day = Some(*d);
                        v.dirty = true;
                    }
                }
            });
        });
        ui.separator();
        // The moments of the day
        ui.vertical(|ui| {
            if v.dirty {
                v.refresh(c);
                if std::mem::take(&mut v.select_first) && !v.rows.is_empty() {
                    v.selected = Some(0);
                }
            }
            let Some(day) = v.day else { return };
            ui.horizontal(|ui| {
                ui.label(RichText::new(timeline::day_label(day)).size(16.0).strong());
                let n = if v.total > v.rows.len() {
                    format!("{} (the first {} listed)", text::num(v.total as u64), text::num(v.rows.len() as u64))
                } else {
                    text::num(v.total as u64)
                };
                ui.label(RichText::new(n).weak());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let s = ui.add(egui::TextEdit::singleline(&mut v.search).hint_text("Filter this day…").desired_width(220.0));
                    if s.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) || s.changed() && v.search.is_empty() {
                        v.dirty = true;
                    }
                    s.on_hover_text("Part of a path or name; press Enter");
                });
            });
            let details_h = if v.selected.is_some() { 74.0 } else { 0.0 };
            let table_h = (ui.available_height() - details_h).max(120.0);
            let mut clicked = None;
            // Every column can be widened by dragging its right edge; the last one takes the room left
            let path_w = (ui.available_width() - 70.0 - 150.0 - 180.0 - 24.0).max(300.0);
            TableBuilder::new(ui)
                .id_salt("timeline-moments")
                .striped(true)
                .resizable(true)
                .sense(egui::Sense::click())
                .max_scroll_height(table_h)
                .min_scrolled_height(table_h)
                .column(Column::initial(70.0).at_least(50.0).clip(true))
                .column(Column::initial(150.0).at_least(60.0).clip(true))
                .column(Column::initial(path_w).at_least(150.0).clip(true))
                .column(Column::remainder().at_least(100.0).clip(true))
                .header(20.0, |mut h| {
                    for t in ["Time", "What", "Path or name", "Details"] {
                        h.col(|ui| {
                            ui.strong(t);
                        });
                    }
                })
                .body(|body| {
                    body.rows(20.0, v.rows.len(), |mut row| {
                        let i = row.index();
                        let m = v.rows[i];
                        row.set_selected(v.selected == Some(i));
                        row.col(|ui| {
                            ui.label(RichText::new(timeline::time_label(m.time)).monospace());
                        });
                        row.col(|ui| {
                            ui.label(m.what.label());
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(RichText::new(what_text(c, &m)).monospace()).truncate());
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(RichText::new(detail_text(c, &m)).weak()).truncate());
                        });
                        if row.response().clicked() {
                            clicked = Some(i);
                        }
                    });
                });
            if let Some(i) = clicked {
                v.selected = Some(i);
            }
            if let Some(m) = v.selected.and_then(|i| v.rows.get(i)).copied() {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(what_text(c, &m)).monospace());
                    let (label, j) = match m.at {
                        At::Files(e) => (if matches!(e, Entry::Node(_)) { "Show the folder" } else { "Show in its folder" }, Jump::Place(Part::Files, e)),
                        At::Registry(e) => ("Show the key", Jump::Place(Part::Registry, e)),
                        At::Item(_) => ("Show the system items", Jump::System),
                    };
                    if ui.button(label).clicked() {
                        jump = Some(j);
                    }
                });
                if let At::Item(i) = m.at {
                    if let Some(it) = c.system.get(i as usize) {
                        let props: Vec<String> = it.props.iter().take(8).map(|(k, v)| format!("{}: {}", k, text::cut(v, 120))).collect();
                        ui.label(RichText::new(props.join("  |  ")).small());
                    }
                }
            }
        });
    });
    jump
}
