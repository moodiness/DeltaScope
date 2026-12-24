//! The list of changes, its filters and the details pane. Shared by comparison results and the
//! live monitor.

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};

use super::{flag_color, kind_color, open_file, open_regedit, shell_open, show_in_explorer};
use crate::model::{path_file_name, path_parent, Change, ChangeKind, SEP};
use crate::scan::memdump;
use crate::program_filter::ProgramFilter;
use crate::{compare, etw, rules, text};

// ---------------------------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
pub struct Filters {
    pub search: String,
    /// The program filter as typed (see program_filter)
    pub program: String,
    programs: ProgramFilter,
    pub hide_noise: bool,
    pub only_flagged: bool,
    /// Added, Modified, Deleted
    pub kinds: [bool; 3],
    pub category: Option<String>,
    /// Security check: every item is "present", the kind toggles are hidden
    pub audit: bool,
}

impl Filters {
    pub fn new(hide_noise: bool) -> Filters {
        Filters {
            search: String::new(),
            program: String::new(),
            programs: ProgramFilter::default(),
            hide_noise,
            only_flagged: false,
            kinds: [true; 3],
            category: None,
            audit: false,
        }
    }

    /// `needle` is the lower-case search text.
    pub fn matches(&self, c: &Change, needle: &str) -> bool {
        if self.hide_noise && c.noise {
            return false;
        }
        if self.only_flagged && !c.sensitive {
            return false;
        }
        if !self.kinds[kind_index(c.kind)] {
            return false;
        }
        if let Some(cat) = &self.category {
            if &c.category != cat {
                return false;
            }
        }
        if !self.programs.matches(c) {
            return false;
        }
        needle.is_empty() || contains_ci(&c.path, needle) || contains_ci(&c.summary, needle) || contains_ci(&c.signer, needle)
    }

    /// The program filter, read.
    pub fn programs(&self) -> &ProgramFilter {
        &self.programs
    }

    pub fn set_program(&mut self, text: String) {
        self.programs = ProgramFilter::parse(&text);
        self.program = text;
    }

    /// Shows only, or hides, a program picked in a change's menu.
    pub fn pick_program(&mut self, pick: &ProgramPick) {
        let text = match pick {
            ProgramPick::Only(p) => p.clone(),
            ProgramPick::Hide(p) => {
                let hide = format!("-{}", p);
                let now = self.program.trim().trim_end_matches([',', ';']).trim_end();
                if now.is_empty() {
                    hide
                } else if now.split([',', ';']).any(|x| x.trim().eq_ignore_ascii_case(&hide)) {
                    now.to_string()
                } else {
                    format!("{}, {}", now, hide)
                }
            }
        };
        self.set_program(text);
    }
}

/// A program picked in a change's menu.
#[derive(Clone)]
pub enum ProgramPick {
    /// Show only its changes: its name, or its process number.
    Only(String),
    /// Hide its changes.
    Hide(String),
}

/// Whether the filter bar offers the program filter.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProgramBox {
    /// No change names its program (comparisons of snapshots the background watch did not see)
    No,
    /// Without administrator rights, programs are not traced: the box says so
    NotTraced,
    Yes,
}

const PROGRAM_HELP: &str = "Shows only the changes made by these programs, separated by commas: a name (setup or \
setup.exe), a name with * and ? (*setup*), a folder (C:\\Program Files\\App) or a process number.\n\
A minus sign hides a program instead: -svchost.exe\n\
Right-click a change to show only, or hide, the program that made it.";

const PROGRAM_NOT_TRACED: &str =
    "Only administrators can see which program made each change: start DeltaScope as administrator to filter by program.";

pub fn kind_index(k: ChangeKind) -> usize {
    match k {
        ChangeKind::Added => 0,
        ChangeKind::Modified => 1,
        ChangeKind::Deleted => 2,
    }
}

/// Case-insensitive "contains"; `needle` is already lower case.
pub fn contains_ci(hay: &str, needle: &str) -> bool {
    if needle.len() > hay.len() {
        return false;
    }
    if hay.is_ascii() && needle.is_ascii() {
        let (h, n) = (hay.as_bytes(), needle.as_bytes());
        return h.windows(n.len()).any(|w| w.iter().zip(n).all(|(a, b)| a.to_ascii_lowercase() == *b));
    }
    hay.to_lowercase().contains(needle)
}

/// Per-category counts shown on the category buttons.
#[derive(Clone, Default)]
pub struct Counts {
    /// (category id, total, flagged, noise)
    pub cats: Vec<(String, u64, u64, u64)>,
    pub by_kind: [u64; 3],
    pub flagged: u64,
    pub noise: u64,
    pub total: u64,
}

impl Counts {
    pub fn add(&mut self, c: &Change) {
        self.total += 1;
        if c.noise {
            self.noise += 1;
        } else {
            self.by_kind[kind_index(c.kind)] += 1;
            if c.sensitive {
                self.flagged += 1;
            }
        }
        match self.cats.iter_mut().find(|x| x.0 == c.category) {
            Some(x) => {
                x.1 += 1;
                x.2 += (c.sensitive && !c.noise) as u64;
                x.3 += c.noise as u64;
            }
            None => {
                self.cats.push((c.category.clone(), 1, (c.sensitive && !c.noise) as u64, c.noise as u64));
                self.cats.sort_by_key(|x| rules::index_of(&x.0));
            }
        }
    }

    pub fn of<'a>(changes: impl Iterator<Item = &'a Change>) -> Counts {
        let mut c = Counts::default();
        for x in changes {
            c.add(x);
        }
        c
    }
}

/// Category buttons. Returns true when the selection changed.
pub fn category_chips(ui: &mut egui::Ui, f: &mut Filters, counts: &Counts) -> bool {
    let mut changed = false;
    ui.horizontal_wrapped(|ui| {
        let all = counts.total - if f.hide_noise { counts.noise } else { 0 };
        if ui.selectable_label(f.category.is_none(), format!("All  {}", text::num(all))).clicked() {
            f.category = None;
            changed = true;
        }
        for (id, total, flagged, noise) in &counts.cats {
            let n = total - if f.hide_noise { *noise } else { 0 };
            if n == 0 {
                continue;
            }
            let mut job = egui::text::LayoutJob::default();
            let style = ui.style().clone();
            RichText::new(format!("{}  {}", rules::label(id), text::num(n))).append_to(
                &mut job,
                &style,
                egui::FontSelection::Default,
                egui::Align::Center,
            );
            if *flagged > 0 {
                RichText::new(format!("  ⚠{}", flagged)).color(flag_color(ui)).append_to(
                    &mut job,
                    &style,
                    egui::FontSelection::Default,
                    egui::Align::Center,
                );
            }
            let sel = f.category.as_deref() == Some(id.as_str());
            if ui.selectable_label(sel, job).clicked() {
                f.category = if sel { None } else { Some(id.clone()) };
                changed = true;
            }
        }
    });
    changed
}

/// Search boxes and toggles. Returns true when a filter changed.
pub fn filter_bar(ui: &mut egui::Ui, f: &mut Filters, counts: &Counts, shown: usize, programs: ProgramBox) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        let r = ui.add(
            egui::TextEdit::singleline(&mut f.search)
                .hint_text("🔍 Filter by path, text or signer…")
                .desired_width(if programs == ProgramBox::No { 300.0 } else { 260.0 }),
        );
        if r.changed() {
            changed = true;
        }
        if !f.search.is_empty() && ui.small_button("✕").on_hover_text("Clear the filter").clicked() {
            f.search.clear();
            changed = true;
        }
        if programs != ProgramBox::No {
            // Kept usable while it filters, so that it can be cleared
            let usable = programs == ProgramBox::Yes || !f.program.is_empty();
            let r = ui.add_enabled(
                usable,
                egui::TextEdit::singleline(&mut f.program).hint_text("Filter by program…").desired_width(190.0),
            );
            let r = if !usable {
                r.on_disabled_hover_text(PROGRAM_NOT_TRACED)
            } else if r.has_focus() {
                r
            } else {
                r.on_hover_text(PROGRAM_HELP)
            };
            if r.changed() {
                f.programs = ProgramFilter::parse(&f.program);
                changed = true;
            }
            if !f.program.is_empty() && ui.small_button("✕").on_hover_text("Clear the program filter").clicked() {
                f.set_program(String::new());
                changed = true;
            }
        }
        ui.separator();
        let kinds: &[(ChangeKind, &str)] =
            if f.audit { &[] } else { &[(ChangeKind::Added, "Added"), (ChangeKind::Modified, "Modified"), (ChangeKind::Deleted, "Deleted")] };
        for (i, &(k, label)) in kinds.iter().enumerate() {
            let c = if f.kinds[i] { kind_color(ui, k) } else { ui.visuals().weak_text_color() };
            let t = RichText::new(format!("{} {}", label, text::num(counts.by_kind[i]))).color(c);
            if ui.selectable_label(f.kinds[i], t).clicked() {
                f.kinds[i] = !f.kinds[i];
                changed = true;
            }
        }
        ui.separator();
        let fc = flag_color(ui);
        if ui
            .checkbox(&mut f.only_flagged, RichText::new(format!("⚠ Points of interest only ({})", text::num(counts.flagged))).color(fc))
            .changed()
        {
            changed = true;
        }
        if ui
            .checkbox(&mut f.hide_noise, format!("Hide noise ({})", text::num(counts.noise)))
            .on_hover_text("Changes Windows and common apps make on their own: caches, logs, telemetry, indexes...")
            .changed()
        {
            changed = true;
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(RichText::new(format!("{} shown", text::num(shown as u64))).weak());
        });
    });
    changed
}

// ---------------------------------------------------------------------------------------------
// Table
// ---------------------------------------------------------------------------------------------

pub struct Row<'a> {
    pub change: &'a Change,
    /// Live events: time and action ("Renamed"...)
    pub time: Option<u64>,
    pub action: Option<&'static str>,
    pub count: u32,
}

pub enum TableAction {
    Activity(usize),
    None,
    Open(usize),
    /// Show only, or hide, a program picked in a row's menu
    Program(ProgramPick),
}

/// The list of changes. `rows` holds indices that `get` turns into rows.
#[allow(clippy::too_many_arguments)]
pub fn table<'a>(
    ui: &mut egui::Ui,
    id: &str,
    rows: &[usize],
    get: &dyn Fn(usize) -> Row<'a>,
    selected: &mut Option<usize>,
    follow: bool,
    live: bool,
    programs: bool,
) -> TableAction {
    let mut action = TableAction::None;
    // Arrow keys move the selection when no text field has the focus.
    let mut scroll_to: Option<usize> = None;
    let typing = ui.ctx().memory(|m| m.focused().is_some());
    if !typing && !rows.is_empty() {
        let (down, up, home, end, page_down, page_up, enter) = ui.input(|i| {
            (
                i.key_pressed(egui::Key::ArrowDown),
                i.key_pressed(egui::Key::ArrowUp),
                i.key_pressed(egui::Key::Home),
                i.key_pressed(egui::Key::End),
                i.key_pressed(egui::Key::PageDown),
                i.key_pressed(egui::Key::PageUp),
                i.key_pressed(egui::Key::Enter),
            )
        });
        if down || up || home || end || page_down || page_up {
            let pos = selected.and_then(|s| rows.iter().position(|&r| r == s));
            let last = rows.len() - 1;
            let new = match pos {
                None => 0,
                Some(p) if down => (p + 1).min(last),
                Some(p) if up => p.saturating_sub(1),
                Some(_) if home => 0,
                Some(_) if end => last,
                Some(p) if page_down => (p + 20).min(last),
                Some(p) => p.saturating_sub(20),
            };
            *selected = Some(rows[new]);
            scroll_to = Some(new);
        }
        if enter {
            if let Some(s) = *selected {
                action = TableAction::Open(s);
            }
        }
    }

    let dark = ui.visuals().dark_mode;
    let weak = ui.visuals().weak_text_color();
    let flag = flag_color(ui);
    ui.style_mut().interaction.selectable_labels = false;
    let mut tb = TableBuilder::new(ui)
        .id_salt(id)
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .auto_shrink([false, false])
        .stick_to_bottom(follow)
        .column(Column::exact(22.0));
    if live {
        tb = tb.column(Column::exact(92.0));
    }
    tb = tb.column(Column::exact(80.0)).column(Column::initial(160.0).at_least(80.0).clip(true));
    if programs {
        tb = tb.column(Column::initial(150.0).at_least(60.0).clip(true));
    }
    tb = tb
        .column(Column::initial(560.0).at_least(120.0).clip(true))
        .column(Column::remainder().at_least(120.0).clip(true));
    if let Some(r) = scroll_to {
        tb = tb.scroll_to_row(r, None);
    }
    tb.header(22.0, |mut h| {
        h.col(|_| {});
        if live {
            h.col(|ui| {
                ui.strong("Time");
            });
        }
        h.col(|ui| {
            ui.strong("Change");
        });
        h.col(|ui| {
            ui.strong("Category");
        });
        if programs {
            h.col(|ui| {
                ui.strong("Program");
            });
        }
        h.col(|ui| {
            ui.strong("Path");
        });
        h.col(|ui| {
            ui.strong("Details");
        });
    })
    .body(|body| {
        body.rows(21.0, rows.len(), |mut row| {
            let idx = rows[row.index()];
            let r = get(idx);
            let c = r.change;
            row.set_selected(*selected == Some(idx));
            let noise_tint = |t: RichText| if c.noise { t.color(weak) } else { t };
            row.col(|ui| {
                if c.sensitive {
                    ui.label(RichText::new("⚠").color(flag)).on_hover_text(&c.reason);
                } else if c.noise {
                    ui.label(RichText::new("·").color(weak)).on_hover_text("Noise: Windows or an app changes this on its own");
                }
            });
            if live {
                row.col(|ui| {
                    ui.label(RichText::new(r.time.map(crate::win::format_time_ms).unwrap_or_default()).monospace().color(weak));
                });
            }
            row.col(|ui| {
                let label = r.action.unwrap_or(text::kind(c.kind));
                let color = if label == "Renamed" {
                    if dark { Color32::from_rgb(200, 150, 255) } else { Color32::from_rgb(130, 60, 200) }
                } else if label == "Info" {
                    weak
                } else if label == "Present" {
                    ui.visuals().text_color()
                } else {
                    kind_color(ui, c.kind)
                };
                ui.label(RichText::new(label).color(if c.noise { weak } else { color }));
            });
            row.col(|ui| {
                ui.label(noise_tint(RichText::new(rules::label(&c.category))));
            });
            if programs {
                row.col(|ui| {
                    if let Some(p) = c.program() {
                        ui.add(egui::Label::new(noise_tint(RichText::new(crate::etw::short_names(p)))).truncate()).on_hover_text(p);
                    }
                });
            }
            row.col(|ui| {
                let mut t = c.path.clone();
                if c.is_dir {
                    t.push('\\');
                }
                if r.count > 1 {
                    t.push_str(&format!("  ×{}", r.count));
                }
                ui.add(egui::Label::new(noise_tint(RichText::new(t))).truncate()).on_hover_text(&c.path);
            });
            row.col(|ui| {
                let mut s = c.summary.clone();
                if !c.signer.is_empty() && c.category != "registry" {
                    if !s.is_empty() {
                        s.push_str("  ·  ");
                    }
                    s.push_str(&c.signer);
                }
                ui.add(egui::Label::new(RichText::new(s).color(weak)).truncate());
            });
            let resp = row.response();
            if resp.clicked() || resp.secondary_clicked() {
                *selected = Some(idx);
            }
            if resp.double_clicked() {
                action = TableAction::Open(idx);
            }
            if c.program().is_some() {
                resp.context_menu(|ui| {
                    if live && ui.button("Process Activity…").clicked() {
                        action = TableAction::Activity(idx);
                        ui.close();
                    }
                    if let Some(p) = program_menu(ui, c) {
                        action = TableAction::Program(p);
                    }
                });
            }
        });
    });
    action
}

// ---------------------------------------------------------------------------------------------
// Details
// ---------------------------------------------------------------------------------------------

pub enum DetailAction {
    None,
    Open,
    MarkNoise(String),
    /// Bring a deleted or changed file back from its copy.
    BringBack,
    /// Show only, or hide, the program that made the change.
    Program(ProgramPick),
    /// Show what it was in each saved snapshot.
    History,
    /// Show what changed in a text file, line by line.
    TextDiff,
    /// Save the code found in the memory of the processes of a "memory" change to files.
    SaveCode,
}

/// The program picked in the list's or the details' menu.
pub fn picked_program<'a>(action: &'a TableAction, detail: &'a DetailAction) -> Option<&'a ProgramPick> {
    match (action, detail) {
        (TableAction::Program(p), _) | (_, DetailAction::Program(p)) => Some(p),
        _ => None,
    }
}

/// Menu entries that show only, or hide, the programs that made a change. Returns the one clicked.
fn program_menu(ui: &mut egui::Ui, c: &Change) -> Option<ProgramPick> {
    let line = c.program()?;
    let mut names: Vec<&str> = Vec::new();
    let mut processes: Vec<(u32, &str)> = Vec::new();
    for (path, pid) in etw::programs(line) {
        let name = etw::file_name(path);
        if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            names.push(name);
        }
        if let Some(pid) = pid.filter(|p| !processes.iter().any(|x| x.0 == *p)) {
            processes.push((pid, name));
        }
    }
    let mut pick = None;
    for name in &names {
        if ui.button(format!("Show only the changes by {}", name)).clicked() {
            pick = Some(ProgramPick::Only(name.to_string()));
        }
    }
    for (pid, name) in &processes {
        if ui.button(format!("Show only the changes by process {} ({})", pid, name)).clicked() {
            pick = Some(ProgramPick::Only(pid.to_string()));
        }
    }
    ui.separator();
    for name in &names {
        if ui.button(format!("Hide the changes by {}", name)).clicked() {
            pick = Some(ProgramPick::Hide(name.to_string()));
        }
    }
    if pick.is_some() {
        ui.close();
    }
    pick
}

/// What "mark as noise" suggests for this change, if it applies.
fn noise_pattern(c: &Change) -> Option<String> {
    match c.category.as_str() {
        "files" => Some(if c.is_dir { c.path.clone() } else { path_parent(&c.path).to_string() }),
        "registry" => Some(if c.key_path.is_empty() { c.path.clone() } else { c.key_path.clone() }),
        _ => None,
    }
}

pub fn open_label(c: &Change) -> &'static str {
    match c.category.as_str() {
        "registry" => "Open in Registry Editor",
        "files" | "processes" | "modules" | "kernel" => "Show in Explorer",
        "startup" if c.path.starts_with("HK") => "Open in Registry Editor",
        "services" | "drivers" | "env" => "Open in Registry Editor",
        "policies" => "Open the Group Policy Editor",
        "secpolicy" => "Open Local Security Policy",
        _ => "Open",
    }
}

/// Opens the place a change refers to.
pub fn open_location(c: &Change) -> Result<(), String> {
    let key_of = |p: &str| p.split(SEP).next().unwrap_or(p).to_string();
    match c.category.as_str() {
        "files" => show_in_explorer(&c.path),
        "registry" => open_regedit(if c.key_path.is_empty() { &c.path } else { &c.key_path }),
        "processes" | "modules" | "kernel" => {
            let p = compare::item_program(c)
                .or_else(|| c.old_item.as_ref().and_then(|i| i.get("Path").map(|s| s.to_string())))
                .unwrap_or_else(|| c.path.clone());
            show_in_explorer(&p)
        }
        "services" | "drivers" => {
            let name = c.path.split(SEP).next().unwrap_or(&c.path);
            open_regedit(&format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", name))
        }
        "startup" => {
            if c.path.starts_with("HK") {
                open_regedit(&key_of(&c.path))
            } else {
                show_in_explorer(&key_of(&c.path))
            }
        }
        "env" => open_regedit(if c.path.to_ascii_lowercase().starts_with("system") {
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
        } else {
            r"HKCU\Environment"
        }),
        "tasks" => shell_open("open", "taskschd.msc", ""),
        "certs" => shell_open("open", "certlm.msc", ""),
        "firewall" => shell_open("open", "wf.msc", ""),
        "programs" => shell_open("open", "appwiz.cpl", ""),
        "appx" => shell_open("open", "ms-settings:appsfeatures", ""),
        "hosts" => shell_open("open", "notepad.exe", &format!(r"{}\System32\drivers\etc\hosts", crate::win::windows_dir())),
        "defender" => shell_open("open", "windowsdefender://threatsettings", ""),
        // Missing from the Home editions
        "policies" => shell_open("open", "gpedit.msc", ""),
        "secpolicy" => shell_open("open", "secpol.msc", ""),
        // Local Users and Groups is missing from the Home editions: the User Accounts window then
        "accounts" => {
            let msc = format!(r"{}\System32\lusrmgr.msc", crate::win::windows_dir());
            if std::path::Path::new(&msc).exists() {
                shell_open("open", "lusrmgr.msc", "")
            } else {
                shell_open("open", "netplwiz.exe", "")
            }
        }
        _ => Err("Nothing to open for this change".into()),
    }
}

/// `kind_label` replaces "Added", "Modified" or "Deleted" (for example "Present" in a security check).
/// `here`: the change is on this PC, so its place can be opened and its file brought back.
pub fn details(ui: &mut egui::Ui, c: &Change, header_extra: Option<String>, kind_label: Option<&str>, here: bool) -> DetailAction {
    let mut action = DetailAction::None;
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        match kind_label {
            Some(l) => ui.label(RichText::new(l).strong()),
            None => ui.label(RichText::new(text::kind(c.kind)).strong().color(kind_color(ui, c.kind))),
        };
        ui.label(RichText::new(rules::label(&c.category)).strong());
        if let Some(h) = header_extra {
            ui.label(RichText::new(h).weak());
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if let Some(p) = noise_pattern(c) {
                if ui.button("Mark as noise…").on_hover_text("Hide this kind of change from now on").clicked() {
                    action = DetailAction::MarkNoise(p);
                }
            }
            if c.program().is_some() {
                ui.menu_button("Program ⏷", |ui| {
                    if let Some(p) = program_menu(ui, c) {
                        action = DetailAction::Program(p);
                    }
                });
            }
            if ui.button("Copy details").clicked() {
                ui.ctx().copy_text(text::details(c, 100_000));
            }
            if ui.button("🕑 History").on_hover_text("What it was in each saved snapshot of this PC").clicked() {
                action = DetailAction::History;
            }
            if here && c.category == "files" && !c.is_dir && c.kind == crate::model::ChangeKind::Modified {
                let tip = "The lines that changed, against an earlier version kept by DeltaScope or Windows (kept copy, shadow copy)";
                if ui.button("≠ Show the changes").on_hover_text(tip).clicked() {
                    action = DetailAction::TextDiff;
                }
            }
            if let Some(from) = c.info.iter().find(|(k, _)| k == crate::model::RECOVERY).map(|(_, v)| v).filter(|_| here) {
                let tip = format!(
                    "From {}. A file that exists again is not replaced: the copy is put next to it, with \"(restored)\" in its name.",
                    from
                );
                if ui.button("⟲ Bring back").on_hover_text(tip).clicked() {
                    action = DetailAction::BringBack;
                }
            }
            if memdump::processes_of(c).is_some() && here {
                // Whether the processes still run is checked on click, not at each frame
                let tip = "Writes the code found in the memory of these processes, while they run (programs and DLLs loaded from memory, writable and executable memory), to files in a folder you pick, with a list of their SHA-256, to scan them or open them in a disassembler. Antivirus software may react to these files: such code is often malware.";
                let why = "Administrator rights are needed: run DeltaScope as administrator";
                if ui.add_enabled(crate::win::is_admin(), egui::Button::new("Save the code to files…")).on_hover_text(tip).on_disabled_hover_text(why).clicked() {
                    action = DetailAction::SaveCode;
                }
            }
            if ui.button("Copy path").clicked() {
                ui.ctx().copy_text(c.path.clone());
            }
            let openable = open_label(c) != "Open" || matches!(c.category.as_str(), "tasks" | "certs" | "firewall" | "programs" | "appx" | "hosts" | "defender");
            if here && openable && ui.button(open_label(c)).clicked() {
                action = DetailAction::Open;
            }
        });
    });
    ui.add(egui::Label::new(RichText::new(&c.path).monospace()).wrap());
    ui.separator();
    let body = text::details(c, 400);
    // Skip the first two lines (kind and path), already shown above.
    let body: String = body.lines().skip(2).collect::<Vec<_>>().join("\n");
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        let mut s = body.as_str();
        ui.add(
            egui::TextEdit::multiline(&mut s)
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(4, 2))),
        );
    });
    action
}

/// Saves the code found in the memory of the processes of a "memory" change that still run, each
/// in a folder of its own ("<program> <process ID>") inside a folder the user picks, and opens it
/// in Explorer when something was saved. None when no folder was picked.
pub fn save_code(c: &Change) -> Option<Result<String, String>> {
    let (program, pids) = memdump::processes_of(c)?;
    let pids: Vec<u32> = pids.into_iter().filter(|&p| memdump::runs(p, &program)).collect();
    if pids.is_empty() {
        return Some(Err("These processes are no longer running".into()));
    }
    let folder = rfd::FileDialog::new().set_title("Folder to save the code in").set_directory(crate::settings::documents_dir()).pick_folder()?;
    let name = path_file_name(&program);
    let count = pids.len();
    let (mut saved, mut failed) = (Vec::new(), Vec::new());
    for pid in pids {
        match memdump::save(pid, &folder.join(format!("{} {}", name, pid))) {
            Ok(s) => saved.push(s),
            Err(e) => failed.push(format!("process {}: {}", pid, e)),
        }
    }
    let missed: Vec<String> = saved.iter().flat_map(|s| s.missed.iter().cloned()).collect();
    saved.retain(|s| !s.files.is_empty());
    if saved.is_empty() {
        if failed.is_empty() && missed.is_empty() {
            let these = if count == 1 { "this process" } else { "these processes" };
            return Some(Ok(format!("No code to save was found in {} now", these)));
        }
        let reasons: Vec<String> = failed.into_iter().chain(missed).collect();
        return Some(Err(format!("Nothing could be saved: {}", reasons.join("; "))));
    }
    let files: usize = saved.iter().map(|s| s.files.len()).sum();
    let shown = if saved.len() == 1 { saved[0].folder.clone() } else { folder };
    let bytes: u64 = saved.iter().map(|s| s.bytes()).sum();
    let mut msg = format!(
        "{} ({}) from the memory of {} in {}",
        text::plural(files as u64, "file"),
        text::size(bytes),
        text::plural_of(saved.len() as u64, "process", "processes"),
        shown.display()
    );
    if !missed.is_empty() {
        msg.push_str(&format!("; some code could not be read or saved whole (see {})", memdump::INDEX));
    }
    if !failed.is_empty() {
        msg.push_str(&format!("; not saved: {}", failed.join("; ")));
    }
    if let Err(e) = open_file(&shown.to_string_lossy()) {
        msg.push_str(&format!("; {}", e));
    }
    Some(Ok(msg))
}

/// The "mark as noise" dialog. Returns the pattern to add when the user confirms.
pub fn noise_dialog(ctx: &egui::Context, pattern: &mut Option<String>) -> Option<String> {
    let mut result = None;
    let mut close = false;
    if let Some(p) = pattern.as_mut() {
        egui::Window::new("Mark as noise")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .fixed_size([640.0, 0.0])
            .show(ctx, |ui| {
                ui.label("Changes at this path, and below it, will be classified as noise from now on:");
                ui.add(egui::TextEdit::singleline(p).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
                ui.label(
                    RichText::new("*  any name on one level     **  any number of levels     ?  one character     ends with $  this exact path only")
                        .small()
                        .weak(),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Add rule").clicked() && !p.trim().is_empty() {
                        result = Some(p.trim().to_string());
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
    }
    if close {
        *pattern = None;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::PROGRAM;

    fn by(program: &str) -> Change {
        let mut c = Change::new("registry", ChangeKind::Modified, r"HKCU\Software\A > V");
        c.info.push((PROGRAM.to_string(), program.to_string()));
        c
    }

    #[test]
    fn programs_picked_in_a_menu() {
        let mut f = Filters::new(false);
        let reg = by(r"C:\Windows\System32\reg.exe (process 40)");
        let ps = by(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe (process 41)");
        f.pick_program(&ProgramPick::Hide("powershell.exe".into()));
        assert_eq!(f.program, "-powershell.exe");
        assert!(f.matches(&reg, "") && !f.matches(&ps, ""));
        // Hiding it again changes nothing; hiding another one adds it
        f.pick_program(&ProgramPick::Hide("POWERSHELL.EXE".into()));
        assert_eq!(f.program, "-powershell.exe");
        f.set_program("-powershell.exe, ".into());
        f.pick_program(&ProgramPick::Hide("svchost.exe".into()));
        assert_eq!(f.program, "-powershell.exe, -svchost.exe");
        // Showing only one program replaces the filter
        f.pick_program(&ProgramPick::Only("41".into()));
        assert_eq!(f.program, "41");
        assert!(!f.matches(&reg, "") && f.matches(&ps, ""));
        // The program filter and the search box both apply
        f.pick_program(&ProgramPick::Only("reg.exe".into()));
        assert!(f.matches(&reg, "software") && !f.matches(&reg, "nothing like it"));
        f.set_program(String::new());
        assert!(f.matches(&reg, "") && f.matches(&ps, ""));
    }
}
