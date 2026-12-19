//! Compare two folders, for example a folder and its backup, or two backups.

use eframe::egui::{self, Color32, RichText};

use super::{button_fill, card, App, JobOutput};
use crate::dircompare;

#[derive(Default)]
pub struct FoldersTab {
    a: String,
    b: String,
    content: bool,
}

fn folder_field(ui: &mut egui::Ui, label: &str, value: &mut String) {
    ui.label(RichText::new(label).strong());
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(value).desired_width(ui.available_width() - 110.0).font(egui::TextStyle::Monospace));
        if ui.button("Browse…").clicked() {
            if let Some(f) = rfd::FileDialog::new().set_title(label).pick_folder() {
                *value = f.to_string_lossy().to_string();
            }
        }
    });
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let t = &mut app.folders;
    ui.add_space(4.0);
    ui.label(RichText::new("Compare two folders").size(18.0).strong());
    ui.label(RichText::new("A folder and its backup, two backups, two versions of a program… Every file is listed: only in the first, only in the second, or different.").weak());
    ui.add_space(10.0);
    let mut go = false;
    card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width().min(900.0));
        folder_field(ui, "First folder (original, or before)", &mut t.a);
        ui.add_space(4.0);
        if ui.small_button("⇅ Swap").clicked() {
            std::mem::swap(&mut t.a, &mut t.b);
        }
        ui.add_space(4.0);
        folder_field(ui, "Second folder (copy, or after)", &mut t.b);
        ui.add_space(8.0);
        ui.checkbox(&mut t.content, "Also compare the contents, byte by byte");
        ui.label(
            RichText::new("Slower (reads every file with the same size), but finds damaged copies even when the size and date are identical. Without it, files are compared by size, date and attributes.")
                .small()
                .weak(),
        );
        ui.add_space(10.0);
        let ready = !t.a.trim().is_empty() && !t.b.trim().is_empty();
        let b = egui::Button::new(RichText::new("Compare").size(16.0).color(Color32::WHITE)).fill(button_fill(ui)).min_size(egui::vec2(180.0, 34.0));
        if ui.add_enabled(ready, b).clicked() {
            go = true;
        }
    });
    if go {
        let (a, b, content) = (t.a.trim().to_string(), t.b.trim().to_string(), t.content);
        let title = format!("{} ↔ {}", crate::model::path_file_name(a.trim_end_matches('\\')), crate::model::path_file_name(b.trim_end_matches('\\')));
        app.start_job("Comparing folders", content, move |p| JobOutput::Compare {
            result: dircompare::run(&a, &b, content, p).map(Box::new),
            folders: true,
            title: format!("Folder comparison: {}", title),
        });
    }
}
