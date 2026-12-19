//! A snapshot opened on its own, without comparing it: the security check of its system items,
//! its folders and files, its registry keys and values. It can come from another PC: nothing shown
//! here is read from this one.

use std::collections::HashSet;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

use super::results::{self, ResultsView};
use super::timeline_view::{self, Jump, TimelineView};
use super::{accent, flag_color, App};
use crate::contents::{self, Contents, Entry, Listed, Needle, Part, Sort};
use crate::model::{CompareResult, ScanProgress};
use crate::delete::{self, Target};
use crate::{compare, settings, text, win};

/// What opening a snapshot gives, on a background thread.
pub struct Opened {
    pub contents: Contents,
    /// Security check of its system items, when it has some
    pub check: Option<CompareResult>,
    /// What happened day by day
    pub days: crate::timeline::DayCounts,
}

/// Reads a snapshot and checks its system items.
pub fn open(path: &str, p: &ScanProgress, signatures: bool) -> Result<Box<Opened>, String> {
    let contents = Contents::load(path, p)?;
    let (check, days) = rayon::join(
        || -> Result<Option<CompareResult>, String> {
            if !contents.header.has_system && !contents.header.has_files {
                return Ok(None);
            }
            let listed = Listed::of(&contents);
            Ok(Some(compare::audit_saved(&contents.system, contents.header.clone(), &listed, &contents.programs, p, signatures)?))
        },
        || crate::timeline::days(&contents),
    );
    Ok(Box::new(Opened { check: check?, contents, days }))
}

/// Asks for a snapshot file.
pub fn pick_snapshot() -> Option<String> {
    rfd::FileDialog::new()
        .set_title("Open a snapshot")
        .set_directory(settings::snapshot_dir())
        .add_filter("DeltaScope snapshot", &["dsnap"])
        .pick_file()
        .map(|p| p.to_string_lossy().to_string())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    System,
    Files,
    Registry,
    Timeline,
}

/// Where the user is in the folders, or in the registry.
struct Place {
    part: Part,
    /// The folder or key shown; None: the drives or hives
    at: Option<u32>,
    /// Places seen before, for Back
    back: Vec<Option<u32>>,
    search: String,
    /// Registry: the search also looks in the text of values
    in_data: bool,
    sort: Sort,
    rows: Vec<Entry>,
    selected: Option<Entry>,
    /// The rows no longer match the place, search or sort
    dirty: bool,
    /// When the search text last changed: the search waits for a pause in the typing
    typed: Option<Instant>,
    /// The text of the address bar
    address: String,
    /// Scroll the list to the selected row
    reveal: bool,
    /// Totals of the selected folder: (folder, (files, folders, bytes))
    totals: Option<(u32, (u64, u64, u64))>,
    /// Select the first line once the list is made (self-test)
    select_first: bool,
    /// History asked for the selected file, folder, key or value
    history: Option<crate::history::Target>,
    /// The lines chosen with Ctrl or Shift, when two or more; otherwise `selected` alone
    marked: HashSet<Entry>,
    /// Where a Shift-click range starts
    anchor: Option<Entry>,
    /// Changes whenever the lines chosen change
    chosen_version: u64,
    /// What the lines chosen hold: (chosen_version, text, their first paths)
    chosen_totals: Option<(u64, String, Vec<String>)>,
    /// Lines deleted from this PC since the snapshot was opened
    removed: HashSet<Entry>,
    /// A deletion waiting for the user's yes
    ask: Option<DeleteAsk>,
    /// A deletion under way
    deleting: Option<Deleting>,
    /// Self-test: once the list is made, "all" selects every line, "ask" also asks to delete them
    then: String,
}

/// A deletion waiting for the user's yes: what will be deleted, and what will not.
struct DeleteAsk {
    todo: Vec<(Entry, Target)>,
    /// Lines kept: (path, why)
    refused: Vec<(String, &'static str)>,
    /// Lines no longer on this PC
    missing: usize,
    /// Lines that changed since the snapshot was taken
    changed: usize,
    /// Lines past the most deleted at once
    too_many: usize,
    registry: bool,
    /// "2 files and 1 folder (with 45 files inside), 12 MB in all"
    what: String,
}

/// The most lines deleted at once.
const MAX_DELETE: usize = 10_000;

struct Deleting {
    entries: Vec<Entry>,
    targets: Vec<Target>,
    done: mpsc::Receiver<delete::Report>,
}

impl Place {
    fn new(part: Part, at: Option<u32>) -> Place {
        Place {
            part,
            at,
            back: Vec::new(),
            search: String::new(),
            in_data: false,
            sort: Sort::Name,
            rows: Vec::new(),
            selected: None,
            dirty: true,
            typed: None,
            address: String::new(),
            reveal: false,
            totals: None,
            select_first: false,
            history: None,
            marked: HashSet::new(),
            anchor: None,
            chosen_version: 0,
            chosen_totals: None,
            removed: HashSet::new(),
            ask: None,
            deleting: None,
            then: String::new(),
        }
    }

    /// Selects one line, or none.
    fn select_only(&mut self, e: Option<Entry>) {
        self.selected = e;
        self.marked.clear();
        self.anchor = e;
        self.chosen_version += 1;
    }

    /// The lines chosen, in list order.
    fn chosen(&self) -> Vec<Entry> {
        if self.marked.len() > 1 {
            self.rows.iter().copied().filter(|e| self.marked.contains(e)).collect()
        } else {
            self.selected.into_iter().collect()
        }
    }

    fn is_chosen(&self, e: Entry) -> bool {
        if self.marked.len() > 1 {
            self.marked.contains(&e)
        } else {
            self.selected == Some(e)
        }
    }

    /// A click on a line: alone, with Ctrl (adds or removes it) or with Shift (the lines from the
    /// last one clicked).
    fn click(&mut self, e: Entry, ctrl: bool, shift: bool) {
        self.chosen_version += 1;
        if shift {
            let from = self.anchor.or(self.selected).unwrap_or(e);
            let pos = |x: Entry| self.rows.iter().position(|&r| r == x);
            if let (Some(a), Some(b)) = (pos(from), pos(e)) {
                if !ctrl {
                    self.marked.clear();
                }
                self.marked.extend(self.rows[a.min(b)..=a.max(b)].iter().copied());
                self.selected = Some(e);
                self.anchor = Some(from);
                if self.marked.len() < 2 {
                    self.marked.clear();
                }
                return;
            }
        } else if ctrl {
            if self.marked.len() < 2 {
                self.marked.clear();
                self.marked.extend(self.selected);
            }
            if self.marked.remove(&e) {
                if self.selected == Some(e) {
                    self.selected = self.rows.iter().copied().find(|r| self.marked.contains(r));
                }
            } else {
                self.marked.insert(e);
                self.selected = Some(e);
            }
            self.anchor = Some(e);
            if self.marked.len() < 2 {
                // One line left, or none: a plain selection
                self.selected = self.marked.iter().next().copied();
                self.marked.clear();
            }
            return;
        }
        self.select_only(Some(e));
    }

    fn select_all(&mut self) {
        self.marked = self.rows.iter().copied().collect();
        if self.selected.is_none() {
            self.selected = self.rows.first().copied();
        }
        if self.marked.len() < 2 {
            self.marked.clear();
        }
        self.chosen_version += 1;
    }

    fn go(&mut self, c: &Contents, at: Option<u32>) {
        if at != self.at {
            self.back.push(self.at);
        }
        self.at = at;
        self.search.clear();
        self.select_only(None);
        self.dirty = true;
        self.address = at.map(|i| c.node_path(self.part, i)).unwrap_or_default();
    }

    fn refresh(&mut self, c: &Contents) {
        self.rows = match Needle::new(&self.search, self.in_data && self.part == Part::Registry) {
            Some(n) => c.search(self.part, self.at, &n),
            None => c.list(self.part, self.at),
        };
        c.sort(self.part, &mut self.rows, self.sort);
        if self.selected.is_some_and(|s| !self.rows.contains(&s)) {
            self.selected = None;
        }
        if !self.marked.is_empty() {
            let rows: HashSet<Entry> = self.rows.iter().copied().collect();
            self.marked.retain(|e| rows.contains(e));
            if self.marked.len() < 2 {
                self.marked.clear();
            }
            self.chosen_version += 1;
        }
        if std::mem::take(&mut self.select_first) {
            self.select_only(self.rows.first().copied());
        }
        match std::mem::take(&mut self.then).as_str() {
            "all" => self.select_all(),
            "ask" => {
                self.select_all();
                self.ask = Some(DeleteAsk::new(c, self.part, &self.chosen()));
            }
            _ => {}
        }
        self.dirty = false;
        self.typed = None;
    }

    fn searching(&self) -> bool {
        !self.search.trim().is_empty()
    }
}

pub struct Browse {
    pub c: Contents,
    system: Option<ResultsView>,
    flagged: u64,
    /// Folders and keys, and how many of them could not be read
    folders: (u64, u64),
    keys: (u64, u64),
    section: Section,
    files: Place,
    registry: Place,
    timeline: TimelineView,
    /// Taken on this PC
    here: bool,
}

impl Browse {
    pub fn new(o: Opened, hide_noise: bool) -> Browse {
        let c = o.contents;
        let flagged = o.check.as_ref().map_or(0, |r| r.changes.iter().filter(|c| c.sensitive && !c.noise).count() as u64);
        let system = o.check.map(|r| ResultsView::new(r, "Security check".into(), false, hide_noise).with_id("snapshot-system"));
        // Start in the drive or hive when there is only one
        let start = |part: Part| {
            let tops = c.children(part, None);
            if tops.len() == 1 {
                Some(tops[0])
            } else {
                None
            }
        };
        let mut files = Place::new(Part::Files, start(Part::Files));
        let mut registry = Place::new(Part::Registry, start(Part::Registry));
        files.address = files.at.map(|i| c.node_path(Part::Files, i)).unwrap_or_default();
        registry.address = registry.at.map(|i| c.node_path(Part::Registry, i)).unwrap_or_default();
        let section = if system.is_some() && c.header.has_system {
            Section::System
        } else if c.header.has_files {
            Section::Files
        } else {
            Section::Registry
        };
        let here = compare::from_this_pc(&c.header);
        let count = |n: &[contents::Node]| {
            n.iter().filter(|x| !x.added()).fold((0u64, 0u64), |(all, unread), x| (all + 1, unread + u64::from(x.denied())))
        };
        let (folders, keys) = (count(&c.dirs), count(&c.keys));
        let timeline = TimelineView::new(o.days);
        Browse { c, system, flagged, folders, keys, section, files, registry, timeline, here }
    }

    /// Shows a folder or key (used by the self-test): "files|<folder>" or "registry|<key>",
    /// optionally followed by "|<search>" and "|all" (selects every line) or "|ask" (also asks
    /// to delete them; nothing is deleted without a click).
    pub fn go_to(&mut self, what: &str) {
        let mut parts = what.split('|');
        let section = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");
        let search = parts.next().unwrap_or("");
        let (s, place) = match section {
            "files" => (Section::Files, &mut self.files),
            "registry" => (Section::Registry, &mut self.registry),
            "timeline" => {
                self.section = Section::Timeline;
                self.timeline.go(path, search);
                return;
            }
            _ => {
                self.section = Section::System;
                return;
            }
        };
        self.section = s;
        if let Some(n) = self.c.find(place.part, path) {
            place.go(&self.c, Some(n));
        }
        place.search = search.to_string();
        place.dirty = true;
        place.select_first = true;
        place.then = parts.next().unwrap_or("").to_string();
    }
}

#[derive(Default)]
pub struct BrowseTab {
    pub open: Option<Browse>,
}

fn place_label(part: Part) -> (&'static str, &'static str) {
    match part {
        Part::Files => ("folder", "file"),
        Part::Registry => ("key", "value"),
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let mut msg: Option<Result<String, String>> = None;
    let mut open_file: Option<String> = None;
    let mut close = false;
    match app.browse.open.as_mut() {
        None => {
            ui.add_space(60.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("No snapshot open").size(22.0).strong());
                ui.add_space(8.0);
                ui.label("Open a snapshot to see what it holds, without comparing it: the security check of its system items,");
                ui.label("its folders and files, its registry keys and values. It can come from another PC: nothing is read from this one.");
                ui.add_space(14.0);
                if ui.button(RichText::new("Open a snapshot file…").size(15.0)).clicked() {
                    open_file = pick_snapshot();
                }
                ui.add_space(8.0);
                ui.label(RichText::new("You can also drop a .dsnap file on this window, or tick a snapshot in the Snapshots tab and click Open.").weak());
            });
        }
        Some(b) => {
            for p in [&mut b.files, &mut b.registry] {
                if let Some(m) = deletion_done(p) {
                    msg = Some(m);
                }
            }
            if b.files.deleting.is_some() || b.registry.deleting.is_some() {
                ui.ctx().request_repaint_after(Duration::from_millis(150));
            }
            header(ui, b, &mut open_file, &mut close);
            let mut elsewhere = None;
            match b.section {
                Section::System => match b.system.as_mut() {
                    Some(v) => msg = results::view(v, ui, false),
                    None => {
                        ui.add_space(30.0);
                        ui.label("This snapshot was taken without the system items (services, drivers, scheduled tasks, programs…).");
                    }
                },
                Section::Files => (msg, elsewhere) = place(ui, &b.c, &mut b.files, b.here),
                Section::Registry => (msg, elsewhere) = place(ui, &b.c, &mut b.registry, b.here),
                Section::Timeline => match timeline_view::show(ui, &b.c, &mut b.timeline) {
                    Some(Jump::Place(part, e)) => {
                        let (target, s) = if part == Part::Files { (&mut b.files, Section::Files) } else { (&mut b.registry, Section::Registry) };
                        let at = match e {
                            Entry::Item(i) => Some(b.c.item_node(part, i)),
                            Entry::Node(i) => Some(b.c.nodes(part)[i as usize].parent).filter(|&x| x != contents::TOP),
                        };
                        target.go(&b.c, at);
                        target.select_only(Some(e));
                        target.reveal = true;
                        b.section = s;
                    }
                    Some(Jump::System) => b.section = Section::System,
                    None => {}
                },
            }
            // A registry key typed in the folders' address bar, or a folder in the registry's
            if let Some((part, path)) = elsewhere {
                let (target, s) = if part == Part::Files { (&mut b.files, Section::Files) } else { (&mut b.registry, Section::Registry) };
                match b.c.find(part, &path) {
                    Some(n) => {
                        target.go(&b.c, Some(n));
                        b.section = s;
                    }
                    None => msg = Some(Err(not_found(&b.c, part, &path))),
                }
            }
        }
    }
    let history = app.browse.open.as_mut().and_then(|b| {
        let t = b.files.history.take().or(b.registry.history.take()).or_else(|| b.system.as_mut().and_then(|v| v.history.take()))?;
        Some((t, b.c.header.file_path.clone(), b.c.header.machine.clone()))
    });
    if let Some((t, file, machine)) = history {
        app.show_history(t, crate::history::folders_around(&file), machine);
    }
    if app.browse.open.as_mut().and_then(|b| b.system.as_mut()).is_some_and(|v| std::mem::take(&mut v.update_driver_list)) {
        app.update_driver_list();
    }
    if close {
        app.browse.open = None;
    }
    if let Some(f) = open_file {
        app.open_snapshot(f);
    }
    if let Some(m) = msg {
        results::report(app, m);
    }
}

fn not_found(c: &Contents, part: Part, path: &str) -> String {
    let has = if part == Part::Files { c.header.has_files } else { c.header.has_registry };
    if !has {
        format!("This snapshot was taken without {}.", if part == Part::Files { "files" } else { "the registry" })
    } else {
        format!("Not in this snapshot: {}", path)
    }
}

/// The snapshot's name, where and when it was taken, and its sections.
fn header(ui: &mut egui::Ui, b: &mut Browse, open_file: &mut Option<String>, close: &mut bool) {
    let h = &b.c.header;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(&h.name).size(18.0).strong());
            ui.label(format!(
                "Taken on {} on {} by {}  ·  {}{}",
                win::format_filetime(h.created),
                h.machine,
                h.user,
                if h.admin { "administrator" } else { "without administrator rights" },
                if h.os_version.is_empty() { String::new() } else { format!("  ·  {}", h.os_version) }
            ));
            ui.label(
                RichText::new(format!(
                    "{}  ({}, DeltaScope {}, read in {:.1} s)",
                    h.file_path,
                    text::size(h.file_size),
                    h.app_version,
                    b.c.load_ms as f64 / 1000.0
                ))
                .weak(),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
            if ui.button("Close").on_hover_text("Frees the memory it uses").clicked() {
                *close = true;
            }
            if ui.button("Open another…").clicked() {
                *open_file = pick_snapshot();
            }
        });
    });
    if !b.here {
        ui.label(
            RichText::new(format!(
                "ℹ Taken on another PC ({}): everything shown comes from the snapshot, and nothing can be opened or checked on this PC.",
                h.machine
            ))
            .color(accent(ui)),
        );
    }
    let notes: Vec<&String> = h.warnings.iter().chain(&b.c.warnings).collect();
    if !notes.is_empty() {
        egui::CollapsingHeader::new(RichText::new(format!("ℹ {}", text::plural(notes.len() as u64, "note"))).color(accent(ui)))
            .id_salt("snapshot-notes")
            .show(ui, |ui| {
                for w in notes {
                    ui.label(format!("• {}", w));
                }
            });
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let fc = flag_color(ui);
        // The drives and folders, or hives, the snapshot holds
        let places = |r: &[String]| match r.len() {
            0..=3 => r.join(", "),
            n => format!("{}… ({} places)", r[..2].join(", "), n),
        };
        let unread = |n: u64, what: &str| {
            if n == 0 {
                String::new()
            } else {
                format!("\n{} {} could not be read when the snapshot was taken (access denied).", text::num(n), what)
            }
        };
        let sections = [
            (
                Section::System,
                match &b.system {
                    Some(v) if !h.has_system => format!("🛡 Files that deserve a look · {}", text::num(v.res.changes.len() as u64)),
                    Some(v) => format!("🛡 System items · {}", text::num(v.res.changes.len() as u64)),
                    None => "🛡 System items · not read".to_string(),
                },
                b.flagged,
                if h.has_system {
                    "Its services, drivers, scheduled tasks, programs started with Windows, accounts, protections… and their security check."
                        .to_string()
                } else {
                    "The snapshot was taken without the system items: the security check of its files (programs in odd places, hidden streams, disguised names, creation dates set back…)."
                        .to_string()
                },
            ),
            (
                Section::Files,
                if h.has_files {
                    format!(
                        "📁 Files of {} · {} in {} folders",
                        places(&h.file_roots.iter().map(|r| h.root_label(r)).collect::<Vec<_>>()),
                        text::num(b.c.files.len() as u64),
                        text::num(b.folders.0)
                    )
                } else {
                    "📁 Files · not read".to_string()
                },
                0,
                if h.has_files {
                    format!(
                        "Its folders and files, in {}: the drives and folders chosen when the snapshot was taken.{}",
                        h.roots_text(", "),
                        unread(b.folders.1, "of these folders")
                    )
                } else {
                    "The snapshot was taken without files.".to_string()
                },
            ),
            (
                Section::Registry,
                if h.has_registry {
                    // As the scan counts them: the keys that could not be read are not counted
                    format!("🔑 Registry · {} values in {} keys", text::num(b.c.values.len() as u64), text::num(b.keys.0 - b.keys.1))
                } else {
                    "🔑 Registry · not read".to_string()
                },
                0,
                if h.has_registry {
                    format!("Its registry keys and values, in {}.{}", h.reg_roots.join(", "), unread(b.keys.1, "more keys"))
                } else {
                    "The snapshot was taken without the registry.".to_string()
                },
            ),
            (
                Section::Timeline,
                "🕑 Timeline".to_string(),
                0,
                "What happened day by day: files created and modified, folders created, registry keys changed, programs run, important events."
                    .to_string(),
            ),
        ];
        for (s, label, flagged, hover) in sections {
            // Real buttons, framed: plain text is not seen as something to click
            let r = ui
                .add(egui::Button::new(RichText::new(label).size(15.0)).selected(b.section == s).min_size(egui::vec2(0.0, 32.0)))
                .on_hover_text(hover);
            if r.clicked() {
                b.section = s;
            }
            if flagged > 0 {
                let what = if flagged == 1 { "point of interest" } else { "points of interest" };
                ui.label(RichText::new(format!("⚠ {} {}", text::num(flagged), what)).color(fc));
            }
            ui.add_space(8.0);
        }
    });
    ui.separator();
}

/// How an action in a place went, and a path of the other part typed in its address bar.
type PlaceOut = (Option<Result<String, String>>, Option<(Part, String)>);

/// The folders and files, or keys and values, of a place: address bar, search, list and details.
fn place(ui: &mut egui::Ui, c: &Contents, p: &mut Place, here: bool) -> PlaceOut {
    let has = if p.part == Part::Files { c.header.has_files } else { c.header.has_registry };
    if !has {
        ui.add_space(30.0);
        ui.label(not_found(c, p.part, ""));
        return (None, None);
    }
    let mut msg = None;
    let mut elsewhere = None;
    // A text field that has the keyboard keeps the arrow keys, Enter and Backspace for itself. Read
    // before the fields are drawn: Enter takes the keyboard away from them.
    let typing = ui.ctx().memory(|m| m.focused()).is_some_and(|id| egui::TextEdit::load_state(ui.ctx(), id).is_some());
    let (node_word, item_word) = place_label(p.part);

    // Address bar and search
    ui.horizontal(|ui| {
        if ui.add_enabled(!p.back.is_empty(), egui::Button::new("⬅")).on_hover_text("Back").clicked() {
            let to = p.back.pop().flatten();
            p.at = to;
            p.search.clear();
            p.select_only(None);
            p.dirty = true;
            p.address = to.map(|i| c.node_path(p.part, i)).unwrap_or_default();
        }
        let parent = p.at.map(|i| c.nodes(p.part)[i as usize].parent);
        if ui.add_enabled(parent.is_some(), egui::Button::new("⬆")).on_hover_text("Up").clicked() {
            let up = parent.filter(|&x| x != contents::TOP);
            let from = p.at;
            p.go(c, up);
            p.select_only(from.map(Entry::Node));
            p.reveal = true;
        }
        let search_width = 260.0;
        let width = (ui.available_width() - search_width - if p.part == Part::Registry { 125.0 } else { 185.0 }).max(200.0);
        let hint = if p.part == Part::Files { r"A folder, for example C:\Users" } else { r"A key, for example HKLM\SOFTWARE\Microsoft" };
        let r = ui.add(egui::TextEdit::singleline(&mut p.address).hint_text(hint).desired_width(width).font(egui::TextStyle::Monospace));
        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            let typed = p.address.trim().to_string();
            let (part, path) = match contents::registry_path(&typed) {
                Some(k) => (Part::Registry, k),
                None => (Part::Files, typed.clone()),
            };
            let current = p.at.map(|i| c.node_path(p.part, i)).unwrap_or_default();
            if typed.is_empty() {
                p.go(c, None);
            } else if part != p.part {
                // The caller holds the other part
                elsewhere = Some((part, path));
                p.address = current;
            } else {
                match c.find(part, &path) {
                    Some(n) => p.go(c, Some(n)),
                    None => {
                        msg = Some(Err(not_found(c, part, &path)));
                        p.address = current;
                    }
                }
            }
        }
        r.on_hover_text("Type or paste a path, then press Enter. Registry Editor's addresses work too.");
        let hint = format!("Search the {}s and {}s below…", node_word, item_word);
        let s = ui.add(egui::TextEdit::singleline(&mut p.search).hint_text(hint).desired_width(search_width));
        if s.changed() {
            p.typed = Some(Instant::now());
        }
        s.on_hover_text("Part of a name, or a whole name with * and ? as wildcards (*.exe). Searches below the place shown.");
        if p.part == Part::Registry {
            if ui.checkbox(&mut p.in_data, "in the data").on_hover_text("Also searches the text of the values").changed() {
                p.dirty = true;
            }
        } else {
            let before = p.sort;
            egui::ComboBox::from_id_salt("snapshot-sort")
                .selected_text(match p.sort {
                    Sort::Name => "By name",
                    Sort::Size => "Largest first",
                    Sort::Modified => "Last modified first",
                    Sort::Created => "Last created first",
                })
                .width(140.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut p.sort, Sort::Name, "By name");
                    ui.selectable_value(&mut p.sort, Sort::Size, "Largest first");
                    ui.selectable_value(&mut p.sort, Sort::Modified, "Last modified first");
                    ui.selectable_value(&mut p.sort, Sort::Created, "Last created first");
                });
            if p.sort != before {
                p.dirty = true;
            }
        }
    });

    // The search waits for a short pause in the typing
    if let Some(t) = p.typed {
        if t.elapsed() >= Duration::from_millis(250) {
            p.dirty = true;
        } else {
            ui.ctx().request_repaint_after(Duration::from_millis(60));
        }
    }
    if p.dirty {
        p.refresh(c);
    }
    let (nodes, items) = p.rows.iter().fold((0u64, 0u64), |(n, i), e| match e {
        Entry::Node(_) => (n + 1, i),
        Entry::Item(_) => (n, i + 1),
    });
    let counts = format!("{}, {}", text::plural(nodes, node_word), text::plural(items, item_word));
    let place_name = p.at.map(|i| c.node_path(p.part, i)).unwrap_or_else(|| "everywhere".to_string());
    ui.horizontal(|ui| {
        ui.label(RichText::new(if p.searching() { format!("Found {} — in {}", counts, place_name) } else { counts }).weak());
        if p.marked.len() > 1 {
            ui.label(RichText::new(format!("· {} selected", text::num(p.marked.len() as u64))).strong());
        }
        if p.deleting.is_some() {
            ui.spinner();
            ui.label("Deleting…");
        }
    });

    // Details of the selection
    egui::Panel::bottom(if p.part == Part::Files { "snapshot-file-details" } else { "snapshot-key-details" })
        .resizable(true)
        .default_size(190.0)
        .min_size(90.0)
        .show(ui, |ui| match p.selected {
            Some(_) if p.marked.len() > 1 => many(ui, c, p, here),
            Some(e) => details(ui, c, p, e, here),
            None => {
                ui.add_space(16.0);
                ui.label(
                    RichText::new("Select a line to see its details. Double-click a folder or key to open it. Ctrl+click or Shift+click selects several lines.")
                        .weak(),
                );
            }
        });

    egui::CentralPanel::default().show(ui, |ui| table(ui, c, p, typing, here));
    confirm_delete(ui.ctx(), p);
    (msg, elsewhere)
}

/// Read-only, hidden, system, link: nothing when none of them.
fn attributes(a: u32) -> String {
    if a & crate::compare::ATTR_MASK == 0 {
        String::new()
    } else {
        text::attr(a)
    }
}

fn date(t: u64) -> String {
    if t == 0 {
        String::new()
    } else {
        win::format_filetime(t).get(..16).unwrap_or("").to_string()
    }
}

/// The list of the place or of the search. Double-click opens a folder or key, or, in a search,
/// shows a file or value in its folder or key.
fn table(ui: &mut egui::Ui, c: &Contents, p: &mut Place, typing: bool, here: bool) {
    // Arrow keys (with Shift: more lines), Enter, Backspace, Ctrl+A and Delete, when no text field
    // has the keyboard
    let mut open: Option<Entry> = None;
    let mods = ui.input(|i| i.modifiers);
    if !typing && p.ask.is_none() {
        let (down, up, enter, back) = ui.input(|i| {
            (i.key_pressed(egui::Key::ArrowDown), i.key_pressed(egui::Key::ArrowUp), i.key_pressed(egui::Key::Enter), i.key_pressed(egui::Key::Backspace))
        });
        let (all, del) = ui.input(|i| (i.modifiers.command && i.key_pressed(egui::Key::A), i.key_pressed(egui::Key::Delete)));
        if (down || up) && !p.rows.is_empty() {
            let pos = p.selected.and_then(|s| p.rows.iter().position(|&r| r == s));
            let new = match pos {
                None => 0,
                Some(i) if down => (i + 1).min(p.rows.len() - 1),
                Some(i) => i.saturating_sub(1),
            };
            if mods.shift {
                p.click(p.rows[new], false, true);
            } else {
                p.select_only(Some(p.rows[new]));
            }
            p.reveal = true;
        }
        if all {
            p.select_all();
        }
        if del && here && p.deleting.is_none() && p.ask.is_none() && p.selected.is_some() {
            p.ask = Some(DeleteAsk::new(c, p.part, &p.chosen()));
        }
        if enter {
            open = p.selected;
        }
        if back {
            if let Some(i) = p.at {
                let up = c.nodes(p.part)[i as usize].parent;
                p.go(c, (up != contents::TOP).then_some(up));
                p.select_only(Some(Entry::Node(i)));
                p.reveal = true;
            }
        }
    }
    let searching = p.searching();
    let files = p.part == Part::Files;
    let weak = ui.visuals().weak_text_color();
    let reveal = std::mem::take(&mut p.reveal).then(|| p.selected.and_then(|s| p.rows.iter().position(|&r| r == s))).flatten();
    ui.style_mut().interaction.selectable_labels = false;
    let avail = ui.available_width();
    // Every column can be widened by dragging its right edge; the last one takes the room left
    let mut t = TableBuilder::new(ui)
        .id_salt(match (files, searching) {
            (true, false) => "snapshot-files",
            (true, true) => "snapshot-files-found",
            (false, false) => "snapshot-keys",
            (false, true) => "snapshot-keys-found",
        })
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .auto_shrink([false, false]);
    if let Some(r) = reveal {
        t = t.scroll_to_row(r, Some(egui::Align::Center));
    }
    let headers: Vec<&str>;
    let size_col = || Column::initial(80.0).at_least(50.0).clip(true);
    let date_col = || Column::initial(128.0).at_least(70.0).clip(true);
    if files {
        if searching {
            let folder = (avail - 300.0 - 80.0 - 2.0 * 128.0 - 24.0).max(220.0);
            t = t
                .column(Column::initial(300.0).at_least(100.0).clip(true))
                .column(Column::initial(folder).at_least(100.0).clip(true))
                .column(size_col())
                .column(date_col())
                .column(Column::remainder().at_least(70.0).clip(true));
        } else {
            t = t
                .column(Column::initial(420.0).at_least(100.0).clip(true))
                .column(size_col())
                .column(date_col())
                .column(date_col())
                .column(Column::remainder().at_least(80.0).clip(true));
        }
        headers = if searching {
            vec!["Name", "Folder", "Size", "Modified", "Created"]
        } else {
            vec!["Name", "Size", "Modified", "Created", "Attributes"]
        };
    } else {
        t = t.column(Column::initial(if searching { 240.0 } else { 300.0 }).at_least(100.0).clip(true));
        if searching {
            t = t.column(Column::initial(320.0).at_least(100.0).clip(true));
        }
        t = t.column(Column::initial(150.0).at_least(60.0).clip(true)).column(Column::remainder().at_least(120.0).clip(true));
        headers = if searching { vec!["Name", "Key", "Type", "Data"] } else { vec!["Name", "Type", "Data"] };
    }
    // Where each hit of a search is, from the place searched (nothing: in it)
    let (part, base) = (p.part, p.at.map(|i| c.node_path(p.part, i)));
    let place_of = |e: Entry| -> String {
        let loc = c.location(part, e);
        match base.as_deref().and_then(|b| loc.strip_prefix(b)) {
            Some(rest) => rest.trim_start_matches('\\').to_string(),
            None => loc,
        }
    };
    let rows = &p.rows;
    let mut clicked: Option<Entry> = None;
    let mut right: Option<Entry> = None;
    // From the menu of a line: Some(false) copies the paths, Some(true) asks to delete
    let mut menu: Option<bool> = None;
    t.header(22.0, |mut h| {
        for title in &headers {
            h.col(|ui| {
                ui.strong(*title);
            });
        }
    })
    .body(|body| {
        body.rows(22.0, rows.len(), |mut row| {
            let e = rows[row.index()];
            row.set_selected(p.is_chosen(e));
            let name = c.name(p.part, e);
            // Deleted from this PC since: struck out
            let gone = p.removed.contains(&e);
            let shown = |s: String| if gone { RichText::new(s).strikethrough().color(weak) } else { RichText::new(s) };
            match (files, e) {
                (true, Entry::Node(i)) => {
                    let n = &c.dirs[i as usize];
                    row.col(|ui| {
                        let note = if n.denied() { "  (could not be read)" } else if n.reparse() { "  (link)" } else { "" };
                        ui.add(egui::Label::new(shown(format!("📁 {}{}", name, note))).truncate());
                    });
                    if searching {
                        row.col(|ui| {
                            ui.add(egui::Label::new(RichText::new(place_of(e)).color(weak)).truncate());
                        });
                    }
                    row.col(|_| {});
                    row.col(|ui| {
                        ui.label(date(n.mtime));
                    });
                    row.col(|ui| {
                        ui.label(date(n.ctime));
                    });
                    if !searching {
                        row.col(|ui| {
                            ui.label(RichText::new(attributes(n.attr)).color(weak));
                        });
                    }
                }
                (true, Entry::Item(i)) => {
                    let f = &c.files[i as usize];
                    row.col(|ui| {
                        ui.add(egui::Label::new(shown(format!("📄 {}", name))).truncate());
                    });
                    if searching {
                        row.col(|ui| {
                            ui.add(egui::Label::new(RichText::new(place_of(e)).color(weak)).truncate());
                        });
                    }
                    row.col(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(text::size(f.size));
                        });
                    });
                    row.col(|ui| {
                        ui.label(date(f.mtime));
                    });
                    row.col(|ui| {
                        ui.label(date(f.ctime));
                    });
                    if !searching {
                        row.col(|ui| {
                            ui.label(RichText::new(attributes(f.attr)).color(weak));
                        });
                    }
                }
                (false, Entry::Node(i)) => {
                    let k = &c.keys[i as usize];
                    row.col(|ui| {
                        let note = if k.denied() { "  (could not be read)" } else { "" };
                        ui.add(egui::Label::new(shown(format!("📁 {}{}", name, note))).truncate());
                    });
                    if searching {
                        row.col(|ui| {
                            ui.add(egui::Label::new(RichText::new(place_of(e)).color(weak)).truncate());
                        });
                    }
                    row.col(|ui| {
                        ui.label(RichText::new("key").color(weak));
                    });
                    row.col(|ui| {
                        let subkeys = c.children(Part::Registry, Some(i)).len();
                        ui.label(RichText::new(format!("{}, {}", text::plural(subkeys as u64, "subkey"), text::plural(k.item_count as u64, "value"))).color(weak));
                    });
                }
                (false, Entry::Item(i)) => {
                    let v = c.value(i);
                    row.col(|ui| {
                        ui.add(egui::Label::new(shown(format!("▫ {}", text::value_name(name)))).truncate());
                    });
                    if searching {
                        row.col(|ui| {
                            ui.add(egui::Label::new(RichText::new(place_of(e)).color(weak)).truncate());
                        });
                    }
                    row.col(|ui| {
                        ui.label(text::reg_type(v.vtype));
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(text::reg_value_text(&v, 300)).truncate());
                    });
                }
            }
            let r = row.response();
            if r.clicked() {
                clicked = Some(e);
            }
            // A right-click on a line not chosen chooses it alone
            if r.secondary_clicked() && !p.is_chosen(e) {
                right = Some(e);
            }
            if r.double_clicked() {
                open = Some(e);
            }
            r.context_menu(|ui| {
                let n = if p.is_chosen(e) { p.chosen().len() } else { 1 };
                if ui.button(if n > 1 { format!("Copy the {} paths", text::num(n as u64)) } else { "Copy path".into() }).clicked() {
                    menu = Some(false);
                    ui.close();
                }
                if here {
                    let what = if n > 1 { format!("Delete these {} from this PC…", text::num(n as u64)) } else { "Delete from this PC…".into() };
                    if ui.add_enabled(p.deleting.is_none(), egui::Button::new(what)).clicked() {
                        menu = Some(true);
                        ui.close();
                    }
                }
            });
        });
    });
    if let Some(e) = clicked {
        p.click(e, mods.command, mods.shift);
    }
    if let Some(e) = right {
        p.select_only(Some(e));
    }
    match menu {
        Some(false) => ui.ctx().copy_text(p.chosen().iter().map(|&e| c.path(p.part, e)).collect::<Vec<_>>().join("\r\n")),
        Some(true) => p.ask = Some(DeleteAsk::new(c, p.part, &p.chosen())),
        None => {}
    }
    if let Some(e) = open {
        match e {
            Entry::Node(i) => p.go(c, Some(i)),
            // In a search: show the file or value in its folder or key
            Entry::Item(i) if searching => {
                let at = c.item_node(p.part, i);
                p.go(c, Some(at));
                p.select_only(Some(e));
                p.reveal = true;
            }
            Entry::Item(_) => {}
        }
    }
}

/// Everything about the selected line, and what can be copied.
fn details(ui: &mut egui::Ui, c: &Contents, p: &mut Place, e: Entry, here: bool) {
    let path = c.path(p.part, e);
    let mut show_in_place = false;
    let mut delete_now = false;
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let what = match (p.part, e) {
            (Part::Files, Entry::Node(_)) => "Folder",
            (Part::Files, Entry::Item(_)) => "File",
            (Part::Registry, Entry::Node(_)) => "Registry key",
            (Part::Registry, Entry::Item(_)) => "Registry value",
        };
        ui.label(RichText::new(what).strong());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if here
                && !p.removed.contains(&e)
                && ui
                    .add_enabled(p.deleting.is_none(), egui::Button::new("🗑 Delete from this PC…"))
                    .on_hover_text(DELETE_HINT)
                    .clicked()
            {
                delete_now = true;
            }
            if ui.button("Copy path").clicked() {
                ui.ctx().copy_text(path.clone());
            }
            if let (Part::Registry, Entry::Item(i)) = (p.part, e) {
                if ui.button("Copy data").clicked() {
                    ui.ctx().copy_text(value_data(c, i));
                }
            }
            if p.searching() && ui.button(if p.part == Part::Files { "Show in its folder" } else { "Show in its key" }).clicked() {
                show_in_place = true;
            }
            if ui.button("🕑 History").on_hover_text("What it was in each saved snapshot of this PC").clicked() {
                use crate::history::Target;
                p.history = Some(match (p.part, e) {
                    (Part::Files, _) => Target::Path(path.clone()),
                    (Part::Registry, Entry::Node(_)) => Target::Key(path.clone()),
                    (Part::Registry, Entry::Item(i)) => {
                        Target::Value { key: c.node_path(Part::Registry, c.item_node(Part::Registry, i)), name: c.value(i).name }
                    }
                });
            }
        });
    });
    ui.add(egui::Label::new(RichText::new(&path).monospace()).wrap());
    ui.separator();
    let mut lines: Vec<(String, String)> = Vec::new();
    match (p.part, e) {
        (Part::Files, Entry::Item(i)) => {
            let f = &c.files[i as usize];
            lines.push(("Size".into(), format!("{} ({} bytes)", text::size(f.size), text::num(f.size))));
            lines.push(("Modified".into(), win::format_filetime(f.mtime)));
            lines.push(("Created".into(), win::format_filetime(f.ctime)));
            if let Some(t) = crate::suspicious::appeared(f.ctime, f.backdated) {
                lines.push(("Appeared in its folder".into(), win::format_filetime(t)));
            }
            lines.push(("Attributes".into(), text::attr(f.attr)));
            for (name, size) in c.streams(i) {
                lines.push(("Alternate data stream".into(), format!("{} ({})", name, text::size(*size))));
            }
        }
        (Part::Files, Entry::Node(i)) => {
            let n = c.dirs[i as usize];
            let totals = match p.totals {
                Some((at, t)) if at == i => t,
                _ => {
                    let t = c.folder_totals(i);
                    p.totals = Some((i, t));
                    t
                }
            };
            lines.push((
                "Holds".into(),
                format!(
                    "{} and {}, {} in all (below it, as far as the snapshot read)",
                    text::plural(totals.0, "file"),
                    text::plural(totals.1, "folder"),
                    text::size(totals.2)
                ),
            ));
            if n.added() {
                lines.push(("Note".into(), "Drive holding the folders scanned; it was not scanned itself.".into()));
            } else {
                if n.mtime != 0 {
                    lines.push(("Modified".into(), win::format_filetime(n.mtime)));
                    lines.push(("Created".into(), win::format_filetime(n.ctime)));
                    lines.push(("Attributes".into(), text::attr(n.attr & !0x10)));
                }
                if n.denied() {
                    lines.push(("Note".into(), "Its contents could not be read (access denied when the snapshot was taken).".into()));
                }
                if n.reparse() {
                    lines.push(("Note".into(), "A link to another place (junction or symbolic link): not followed.".into()));
                }
            }
        }
        (Part::Registry, Entry::Node(i)) => {
            let k = c.keys[i as usize];
            let subkeys = c.children(Part::Registry, Some(i)).len();
            lines.push(("Holds".into(), format!("{}, {}", text::plural(subkeys as u64, "subkey"), text::plural(k.item_count as u64, "value"))));
            if k.added() {
                lines.push(("Note".into(), "Hive holding the keys read; it was not read as a whole.".into()));
            }
            if k.denied() {
                lines.push(("Note".into(), "Its contents could not be read (access denied when the snapshot was taken).".into()));
            }
        }
        (Part::Registry, Entry::Item(i)) => {
            let v = c.value(i);
            lines.push(("Type".into(), text::reg_type(v.vtype)));
            lines.push(("Size".into(), text::plural(v.len as u64, "byte")));
        }
    }
    if p.removed.contains(&e) {
        lines.insert(0, ("Note".into(), "Deleted from this PC since the snapshot was opened.".into()));
    }
    egui::Grid::new("snapshot-detail-grid").num_columns(2).spacing([16.0, 3.0]).show(ui, |ui| {
        for (k, v) in &lines {
            ui.label(RichText::new(k).weak());
            ui.label(v);
            ui.end_row();
        }
    });
    if let (Part::Registry, Entry::Item(i)) = (p.part, e) {
        ui.add_space(4.0);
        let mut data = value_data(c, i);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.add(egui::TextEdit::multiline(&mut data).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).interactive(true));
        });
    }
    if delete_now {
        p.ask = Some(DeleteAsk::new(c, p.part, &[e]));
    }
    if show_in_place {
        let at = match e {
            Entry::Item(i) => Some(c.item_node(p.part, i)),
            Entry::Node(i) => Some(c.nodes(p.part)[i as usize].parent).filter(|&x| x != contents::TOP),
        };
        p.go(c, at);
        p.select_only(Some(e));
        p.reveal = true;
    }
}

/// The whole data of a value: text, one line per string of a list, numbers, or bytes in hex.
fn value_data(c: &Contents, i: u32) -> String {
    let v = c.value(i);
    let Some(d) = &v.data else {
        return format!("({} bytes: the snapshot keeps the data of values up to 1 KB only)", text::num(v.len as u64));
    };
    match v.vtype {
        1 | 2 | 6 => win::utf16_bytes(d),
        7 => win::utf16_multi(d).join("\n"),
        4 | 11 => text::reg_value_text(&v, 100),
        _ => {
            if d.is_empty() {
                return "(empty)".into();
            }
            d.chunks(16)
                .enumerate()
                .map(|(n, l)| format!("{:04x}  {}", n * 16, l.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ")))
                .collect::<Vec<_>>()
                .join("\n")
        }
    }
}

const DELETE_HINT: &str = "Files and folders go to the Recycle Bin; registry keys and values are saved in a .reg file first. Asks first.";

/// What the lines chosen hold, and what can be done with them all.
fn many(ui: &mut egui::Ui, c: &Contents, p: &mut Place, here: bool) {
    if p.chosen_totals.as_ref().is_none_or(|t| t.0 != p.chosen_version) {
        let chosen = p.chosen();
        let (mut nodes, mut items, mut bytes, mut inside) = (0u64, 0u64, 0u64, 0u64);
        for &e in &chosen {
            match (p.part, e) {
                (Part::Files, Entry::Item(i)) => {
                    items += 1;
                    bytes += c.files[i as usize].size;
                }
                (Part::Files, Entry::Node(i)) => {
                    nodes += 1;
                    let t = c.folder_totals(i);
                    bytes += t.2;
                    inside += t.0;
                }
                (Part::Registry, Entry::Item(_)) => items += 1,
                (Part::Registry, Entry::Node(i)) => {
                    nodes += 1;
                    inside += c.subtree_items(Part::Registry, i).len() as u64;
                }
            }
        }
        let paths = chosen.iter().take(200).map(|&e| c.path(p.part, e)).collect();
        p.chosen_totals = Some((p.chosen_version, holds(p.part, nodes, items, bytes, inside), paths));
    }
    let Some((_, summary, paths)) = p.chosen_totals.clone() else { return };
    let n = p.marked.len();
    let mut delete_now = false;
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{} lines selected", text::num(n as u64))).strong());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if here && ui.add_enabled(p.deleting.is_none(), egui::Button::new("🗑 Delete from this PC…")).on_hover_text(DELETE_HINT).clicked() {
                delete_now = true;
            }
            if ui.button("Copy paths").clicked() {
                ui.ctx().copy_text(p.chosen().iter().map(|&e| c.path(p.part, e)).collect::<Vec<_>>().join("\r\n"));
            }
        });
    });
    ui.label(summary);
    ui.separator();
    egui::ScrollArea::vertical().id_salt("snapshot-chosen").auto_shrink([false, false]).show(ui, |ui| {
        for path in &paths {
            ui.add(egui::Label::new(RichText::new(path).monospace().small()).truncate());
        }
        if n > paths.len() {
            ui.label(RichText::new(format!("… and {} more", text::num((n - paths.len()) as u64))).weak());
        }
    });
    if delete_now {
        p.ask = Some(DeleteAsk::new(c, p.part, &p.chosen()));
    }
}

/// "2 files and 1 folder, 12 MB in all (with 45 files inside the folders)".
fn holds(part: Part, nodes: u64, items: u64, bytes: u64, inside: u64) -> String {
    let (node_word, item_word) = place_label(part);
    let mut what: Vec<String> = Vec::new();
    if items > 0 {
        what.push(text::plural(items, item_word));
    }
    if nodes > 0 {
        what.push(text::plural(nodes, node_word));
    }
    let mut s = what.join(" and ");
    if part == Part::Files {
        s.push_str(&format!(", {} in all", text::size(bytes)));
        if inside > 0 {
            s.push_str(&format!(" (with {} inside the folders)", text::plural(inside, "file")));
        }
    } else if inside > 0 {
        s.push_str(&format!(" (with {} in the keys and below)", text::plural(inside, "value")));
    }
    s
}

impl DeleteAsk {
    /// What deleting the lines would do, as the PC is now.
    fn new(c: &Contents, part: Part, chosen: &[Entry]) -> DeleteAsk {
        use std::os::windows::fs::MetadataExt;
        let registry = part == Part::Registry;
        // HKCU in a snapshot is the account that took it
        let other_account = registry && !c.header.user.is_empty() && !c.header.user.eq_ignore_ascii_case(&win::user_name());
        let mut a = DeleteAsk {
            todo: Vec::new(),
            refused: Vec::new(),
            missing: 0,
            changed: 0,
            too_many: chosen.len().saturating_sub(MAX_DELETE),
            registry,
            what: String::new(),
        };
        let (mut nodes, mut items, mut bytes, mut inside) = (0u64, 0u64, 0u64, 0u64);
        for &e in chosen.iter().take(MAX_DELETE) {
            let target = match (part, e) {
                (Part::Files, Entry::Item(_)) => Target::File(c.path(part, e)),
                (Part::Files, Entry::Node(i)) => Target::File(c.node_path(part, i)),
                (Part::Registry, Entry::Node(i)) => Target::Key(c.node_path(part, i)),
                (Part::Registry, Entry::Item(i)) => Target::Value(c.node_path(part, c.item_node(part, i)), c.value(i).name),
            };
            let whole = match (part, e) {
                (Part::Files, Entry::Node(i)) => c.dirs[i as usize].added(),
                (Part::Registry, Entry::Node(i)) => c.keys[i as usize].added(),
                _ => false,
            };
            let why = if whole {
                Some(if registry { "A whole hive" } else { "A whole drive" })
            } else if other_account && target.text().to_ascii_uppercase().starts_with("HKCU") {
                Some("The snapshot was taken by another account: its HKCU is not this account's")
            } else {
                delete::refused(&target)
            };
            if let Some(why) = why {
                a.refused.push((target.text(), why));
                continue;
            }
            // As it is on the PC now
            let (there, changed) = match (&target, e) {
                (Target::File(path), Entry::Item(i)) => match std::fs::symlink_metadata(path) {
                    Ok(m) => {
                        let f = &c.files[i as usize];
                        (true, m.len() != f.size || (f.mtime != 0 && m.last_write_time() != f.mtime))
                    }
                    Err(_) => (false, false),
                },
                (Target::Value(k, n), Entry::Item(i)) => match delete::value_now(k, n) {
                    Some((t, d)) => {
                        let v = c.value(i);
                        (true, t != v.vtype || crate::model::RegValue::from_data(n.clone(), t, &d).hash != v.hash)
                    }
                    None => (false, false),
                },
                _ => (delete::exists(&target), false),
            };
            if !there {
                a.missing += 1;
                continue;
            }
            a.changed += changed as usize;
            match (part, e) {
                (Part::Files, Entry::Item(i)) => {
                    items += 1;
                    bytes += c.files[i as usize].size;
                }
                (Part::Files, Entry::Node(i)) => {
                    nodes += 1;
                    let t = c.folder_totals(i);
                    bytes += t.2;
                    inside += t.0;
                }
                (Part::Registry, Entry::Item(_)) => items += 1,
                (Part::Registry, Entry::Node(i)) => {
                    nodes += 1;
                    inside += c.subtree_items(part, i).len() as u64;
                }
            }
            a.todo.push((e, target));
        }
        a.what = holds(part, nodes, items, bytes, inside);
        a
    }
}

/// True when deleting it usually needs administrator rights.
fn needs_admin(t: &Target) -> bool {
    match t {
        Target::File(p) => {
            let mut roots = vec![win::windows_dir().to_string()];
            roots.extend(["ProgramFiles", "ProgramFiles(x86)", "ProgramData"].iter().filter_map(|v| std::env::var(v).ok()));
            roots.iter().any(|r| crate::model::is_under(p, r))
        }
        Target::Key(k) | Target::Value(k, _) => k.to_ascii_uppercase().starts_with("HKLM"),
    }
}

/// The question before deleting; on yes, the deletion starts on a background thread.
fn confirm_delete(ctx: &egui::Context, p: &mut Place) {
    let Some(a) = &p.ask else { return };
    let mut answer = None;
    egui::Window::new("Delete from this PC?").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
        ui.set_max_width(620.0);
        let warn = ui.visuals().warn_fg_color;
        if a.todo.is_empty() {
            ui.label(RichText::new("Nothing can be deleted.").strong());
        } else {
            ui.label(RichText::new(format!("Delete {} from this PC?", a.what)).strong());
            ui.add_space(4.0);
            for (_, t) in a.todo.iter().take(6) {
                ui.add(egui::Label::new(RichText::new(t.text()).monospace().small()).truncate());
            }
            if a.todo.len() > 6 {
                ui.label(RichText::new(format!("… and {} more", text::num(a.todo.len() as u64 - 6))).weak());
            }
            ui.add_space(6.0);
            if a.registry {
                ui.label(format!("They are first saved in a .reg file, in {}: double-click it to put them back.", delete::backup_dir().display()));
            } else {
                ui.label(
                    "They go to the Recycle Bin, where you can put them back. Should Windows be unable to keep one there (too large, or on a drive without a Recycle Bin), it asks before deleting it for good.",
                );
            }
        }
        if a.changed > 0 {
            ui.label(RichText::new(format!("⚠ {} changed since the snapshot was taken: what is on the PC now is deleted.", text::num(a.changed as u64))).color(warn));
        }
        if a.missing > 0 {
            ui.label(format!("{} no longer on this PC: nothing to delete there.", text::num(a.missing as u64)));
        }
        if !a.refused.is_empty() {
            ui.label(RichText::new(format!("{} kept:", text::num(a.refused.len() as u64))).color(warn));
            for (path, why) in a.refused.iter().take(4) {
                ui.add(egui::Label::new(format!("{} — {}", path, why)).truncate());
            }
            if a.refused.len() > 4 {
                ui.label(RichText::new(format!("… and {} more", text::num(a.refused.len() as u64 - 4))).weak());
            }
        }
        if a.too_many > 0 {
            ui.label(format!("At most {} lines are deleted at once: {} are left out.", text::num(MAX_DELETE as u64), text::num(a.too_many as u64)));
        }
        if !win::is_admin() && a.todo.iter().any(|(_, t)| needs_admin(t)) {
            ui.label(
                RichText::new("Deleting in the Windows or Program Files folders, in ProgramData or in HKLM usually needs administrator rights: run DeltaScope as administrator should Windows refuse.")
                    .weak(),
            );
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if !a.todo.is_empty() && ui.button(RichText::new("Delete").strong()).clicked() {
                answer = Some(true);
            }
            if ui.button(if a.todo.is_empty() { "Close" } else { "Cancel" }).clicked() {
                answer = Some(false);
            }
        });
    });
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        answer = Some(false);
    }
    match answer {
        Some(true) => {
            let Some(a) = p.ask.take() else { return };
            let (entries, targets): (Vec<Entry>, Vec<Target>) = a.todo.into_iter().unzip();
            let (tx, done) = mpsc::channel();
            let (ctx, work) = (ctx.clone(), targets.clone());
            std::thread::spawn(move || {
                let r = delete::delete(&work, true, &delete::backup_dir());
                let _ = tx.send(r);
                ctx.request_repaint();
            });
            p.deleting = Some(Deleting { entries, targets, done });
        }
        Some(false) => p.ask = None,
        None => {}
    }
}

/// The end of a deletion: strikes out what is gone, and says how it went.
fn deletion_done(p: &mut Place) -> Option<Result<String, String>> {
    let r = match p.deleting.as_ref()?.done.try_recv() {
        Ok(r) => r,
        Err(mpsc::TryRecvError::Empty) => return None,
        Err(mpsc::TryRecvError::Disconnected) => {
            p.deleting = None;
            return Some(Err("The deletion stopped before its end.".into()));
        }
    };
    let d = p.deleting.take()?;
    let mut failed = Vec::new();
    for (i, res) in r.results.iter().enumerate() {
        match res {
            None => {
                p.removed.insert(d.entries[i]);
            }
            Some(why) => failed.push((d.targets[i].text(), why.clone())),
        }
    }
    let done = r.deleted() as u64;
    let saved = r.backup.as_ref().map(|b| format!(" Saved first in {}.", b.display())).unwrap_or_default();
    let bin = if d.targets.iter().any(|t| matches!(t, Target::File(_))) { " (to the Recycle Bin)" } else { "" };
    Some(if failed.is_empty() {
        Ok(format!("Deleted {}{}.{}", text::plural(done, "item"), bin, saved))
    } else {
        let more = if failed.len() > 1 { format!(" (and {} more)", text::num(failed.len() as u64 - 1)) } else { String::new() };
        Err(format!(
            "Deleted {} of {}{}. Not deleted: {} — {}{}.{}",
            text::num(done),
            text::num(r.results.len() as u64),
            bin,
            failed[0].0,
            failed[0].1,
            more,
            saved
        ))
    })
}
