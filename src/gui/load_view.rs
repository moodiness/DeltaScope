//! The DLLs and drivers loaded while watching, in the live tab: which process loaded which DLL,
//! and the drivers loaded into the kernel, each once per process. The ones that deserve a look
//! (a writable folder, the name of a Windows DLL elsewhere, a driver) are marked, and are in the
//! changes too.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};

use crate::loads::{Load, LoadLog};
use crate::model::path_parent;
use crate::{etw, text, win};

/// How often the view reads the list again while watching
const REFRESH: Duration = Duration::from_millis(700);

#[derive(Default)]
pub struct LoadPane {
    log: Option<Arc<LoadLog>>,
    /// Newest first
    list: Vec<Load>,
    shown: Vec<usize>,
    version: u64,
    read: Option<Instant>,
    /// (process ID, path, time)
    selected: Option<(u32, Arc<str>, u64)>,
    find: String,
    /// Only the DLLs and drivers that deserve a look
    flagged_only: bool,
    /// Also the DLLs of the Windows folder
    windows_too: bool,
    /// DLL path → what its signature says ("" while it is checked)
    signatures: Arc<Mutex<HashMap<String, String>>>,
}

impl LoadPane {
    /// Shows the loads of a new watch.
    pub fn set(&mut self, log: Option<Arc<LoadLog>>) {
        *self = LoadPane { log, signatures: self.signatures.clone(), find: std::mem::take(&mut self.find), ..Default::default() };
    }

    /// Sets the search (used by the self-test).
    pub fn find_later(&mut self, find: &str) {
        self.find = find.to_string();
    }

    /// DLLs and drivers loaded so far.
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
                let l = &self.list[i];
                (!self.flagged_only || l.reason.is_some())
                    && (self.windows_too || l.reason.is_some() || !crate::rules::is_under_windows(&l.path))
                    && (find.is_empty() || l.path.to_lowercase().contains(&find) || l.program.to_lowercase().contains(&find) || l.pid.to_string() == find)
            })
            .collect();
    }

    fn selected(&self) -> Option<&Load> {
        let (pid, path, time) = self.selected.as_ref()?;
        self.list.iter().find(|l| l.pid == *pid && l.time == *time && Arc::ptr_eq(&l.path, path))
    }
}

pub fn show(ui: &mut egui::Ui, p: &mut LoadPane, running: bool) {
    let Some(log) = p.log.clone() else {
        ui.add_space(20.0);
        ui.label(RichText::new("Run DeltaScope as administrator, then start watching, to see the DLLs each program loads and the drivers loaded into the kernel.").weak());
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
        let mut changed = ui.add(egui::TextEdit::singleline(&mut p.find).hint_text("DLL, folder, program or process ID").desired_width(300.0)).changed();
        changed |= ui.checkbox(&mut p.flagged_only, "Only the ones that deserve a look").changed();
        changed |= ui.checkbox(&mut p.windows_too, "Also the DLLs of the Windows folder").changed();
        if changed {
            p.refresh();
        }
    });
    let mut note = "Every DLL and driver loaded while watching, once per process. Marked ⚠: a driver loaded into the kernel, a DLL from a folder writable without administrator rights, a DLL with the name of a Windows DLL loaded from another folder (DLL side-loading). Those are in the changes too, with their signature checked.".to_string();
    if log.dropped() > 0 {
        note.push_str(&format!(" The oldest {} loads were forgotten.", text::num(log.dropped())));
    }
    ui.label(RichText::new(note).small().weak());
    ui.separator();

    egui::Panel::bottom("load-details").resizable(true).default_size(200.0).min_size(100.0).show(ui, |ui| match p.selected().cloned() {
        Some(l) => details(ui, p, &l),
        None => {
            ui.add_space(20.0);
            ui.label(RichText::new("Select a DLL or driver to see where it is, who loaded it and its signature.").weak());
        }
    });
    egui::CentralPanel::default().show(ui, |ui| table(ui, p));
}

fn table(ui: &mut egui::Ui, p: &mut LoadPane) {
    if p.shown.is_empty() {
        ui.add_space(12.0);
        let t = if p.list.is_empty() { "No DLL or driver loaded yet." } else { "No DLL or driver matches." };
        ui.label(RichText::new(t).weak());
        return;
    }
    let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
    let flag = if ui.visuals().dark_mode { Color32::from_rgb(255, 170, 60) } else { Color32::from_rgb(200, 110, 0) };
    let mut clicked = None;
    TableBuilder::new(ui)
        .id_salt("loads")
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .auto_shrink([false, false])
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::exact(18.0))
        .column(Column::initial(70.0))
        .column(Column::initial(170.0).clip(true))
        .column(Column::initial(60.0))
        .column(Column::initial(200.0).clip(true))
        .column(Column::remainder().at_least(120.0).clip(true))
        .header(row_h, |mut h| {
            for t in ["", "Loaded", "Program", "Process", "DLL or driver", "Folder"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(row_h, p.shown.len(), |mut row| {
                let l = &p.list[p.shown[row.index()]];
                row.set_selected(p.selected.as_ref().is_some_and(|s| s.0 == l.pid && s.2 == l.time && Arc::ptr_eq(&s.1, &l.path)));
                row.col(|ui| {
                    if let Some(r) = l.reason {
                        ui.label(RichText::new("⚠").color(flag)).on_hover_text(r);
                    }
                });
                row.col(|ui| {
                    ui.label(win::format_time(l.time));
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(etw::file_name(&l.program)).truncate()).on_hover_text(&*l.program);
                });
                row.col(|ui| {
                    ui.label(if l.driver { "kernel".to_string() } else { l.pid.to_string() });
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(etw::file_name(&l.path)).truncate()).on_hover_text(&*l.path);
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(RichText::new(path_parent(&l.path)).weak()).truncate());
                });
                if row.response().clicked() {
                    clicked = Some((l.pid, l.path.clone(), l.time));
                }
            });
        });
    if clicked.is_some() {
        p.selected = clicked;
    }
}

fn details(ui: &mut egui::Ui, p: &mut LoadPane, l: &Load) {
    let path = l.path.to_string();
    ui.horizontal(|ui| {
        ui.add(egui::Label::new(RichText::new(&path).strong()).truncate());
        if ui.small_button("Copy the path").clicked() {
            ui.ctx().copy_text(path.clone());
        }
    });
    if let Some(r) = l.reason {
        ui.label(RichText::new(format!("⚠ {}", r)).color(if ui.visuals().dark_mode { Color32::from_rgb(255, 170, 60) } else { Color32::from_rgb(200, 110, 0) }));
    }
    let who = if l.driver { "the kernel (a driver)".to_string() } else { format!("{} (process {})", l.program, l.pid) };
    ui.label(format!("Loaded by: {}", who));
    let others = p.list.iter().filter(|o| Arc::ptr_eq(&o.path, &l.path)).count().saturating_sub(1);
    let mut facts = vec![format!("loaded {}", win::format_filetime(l.time)), format!("at {:#x}, {}", l.base, text::size(l.size))];
    if others > 0 {
        facts.push(format!("also loaded by {}", text::plural(others as u64, "other process")));
    }
    ui.label(RichText::new(facts.join("  ·  ")).weak());
    if path.contains('\\') {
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
}
