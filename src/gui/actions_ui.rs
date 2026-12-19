//! The actions on a program from the live tab: end a process, block it in Windows Firewall or lift
//! that block. Each one asks first, in a window of its own.

use std::collections::HashMap;

use eframe::egui::{self, RichText};

use crate::{actions, etw};

/// An action waiting for the user's yes.
pub enum Ask {
    End { pid: u32, image: String, started: u64 },
    Block(String),
    Unblock(String),
}

/// The actions of a pane: the one asked for, the outcome of the last one, and which programs are
/// blocked.
#[derive(Default)]
pub struct Actions {
    pub ask: Option<Ask>,
    /// The outcome of the last action: (done, text)
    pub outcome: Option<(bool, String)>,
    /// Program path → blocked in the firewall by DeltaScope
    blocked: HashMap<String, bool>,
}

impl Actions {
    /// "End the process…" for a running process.
    pub fn end_button(&mut self, ui: &mut egui::Ui, pid: u32, image: &str, started: u64) {
        let why = actions::cannot_end(pid, image);
        let b = ui.add_enabled(why.is_none(), egui::Button::new("End the process…").small());
        let b = match why {
            Some(w) => b.on_disabled_hover_text(w),
            None => b.on_hover_text("Ends this process at once, as Task Manager does (asks first)"),
        };
        if b.clicked() {
            self.ask = Some(Ask::End { pid, image: image.to_string(), started });
        }
    }

    /// "Block in the firewall…", or "Remove the firewall block…" when DeltaScope blocks it.
    pub fn firewall_button(&mut self, ui: &mut egui::Ui, path: &str) {
        if !path.contains('\\') {
            return;
        }
        let blocked = *self.blocked.entry(path.to_string()).or_insert_with(|| actions::is_blocked(path));
        if blocked {
            if ui.small_button("Remove the firewall block…").on_hover_text("Removes the two rules DeltaScope added for this program (asks first)").clicked() {
                self.ask = Some(Ask::Unblock(path.to_string()));
            }
        } else if ui
            .small_button("Block in the firewall…")
            .on_hover_text("Adds two rules to Windows Firewall that block every connection of this program, in and out (asks first; needs administrator rights)")
            .clicked()
        {
            self.ask = Some(Ask::Block(path.to_string()));
        }
    }

    /// The outcome of the last action, if any.
    pub fn outcome(&self, ui: &mut egui::Ui) {
        if let Some((ok, t)) = &self.outcome {
            ui.label(if *ok { RichText::new(t).strong() } else { RichText::new(t).color(ui.visuals().error_fg_color) });
        }
    }

    /// The confirmation of the action asked for, then the action.
    pub fn confirm(&mut self, ctx: &egui::Context) {
        let Some(ask) = &self.ask else { return };
        let (title, question, yes) = match ask {
            Ask::End { pid, image, .. } => (
                "End the process?",
                format!("End {} (process {}) now?\n\nIt stops at once, without saving anything it has open, as when Task Manager ends a task.", etw::file_name(image), pid),
                "End the process",
            ),
            Ask::Block(path) => (
                "Block in the firewall?",
                format!(
                    "Block every connection of this program, in and out?\n\n{}\n\nTwo rules named \"DeltaScope: block …\" are added to Windows Firewall, in the group \"DeltaScope\". They stay until you remove them (here, or in Windows Defender Firewall with Advanced Security).",
                    path
                ),
                "Block it",
            ),
            Ask::Unblock(path) => (
                "Remove the firewall block?",
                format!("Remove the two rules DeltaScope added to block this program?\n\n{}", path),
                "Remove the block",
            ),
        };
        let mut answer = None;
        egui::Window::new(title).collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
            ui.set_max_width(520.0);
            ui.label(question);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button(yes).clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
            });
        });
        match answer {
            Some(true) => {
                let ask = self.ask.take().expect("asked");
                self.outcome = Some(match ask {
                    Ask::End { pid, image, started } => match actions::end_process(pid, &image, started) {
                        Ok(()) => (true, format!("{} (process {}) was ended.", etw::file_name(&image), pid)),
                        Err(e) => (false, format!("The process was not ended: {}.", e)),
                    },
                    Ask::Block(path) => {
                        let r = actions::block_program(&path);
                        self.blocked.remove(&path);
                        match r {
                            Ok(()) => (true, "Blocked: Windows Firewall now refuses every connection of this program.".into()),
                            Err(e) => (false, format!("Not blocked: {}.", e)),
                        }
                    }
                    Ask::Unblock(path) => {
                        let r = actions::unblock_program(&path);
                        self.blocked.remove(&path);
                        match r {
                            Ok(()) => (true, "The firewall block of this program was removed.".into()),
                            Err(e) => (false, format!("The block was not removed: {}.", e)),
                        }
                    }
                });
            }
            Some(false) => self.ask = None,
            None => {}
        }
    }
}
