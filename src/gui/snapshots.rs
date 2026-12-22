//! Snapshots: take one, list the saved ones, compare two of them or one with the current state.

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};

use super::{button_fill, card, open_file, App, JobOutput};
use crate::model::SnapshotHeader;
use crate::scan::{self, ScanOptions};
use crate::settings::{self, Settings};
use crate::{compare, text, win};

pub struct SnapshotsTab {
    list: Vec<SnapshotHeader>,
    /// Ticked snapshots (file paths), in the order they were ticked
    checked: Vec<String>,
    name: String,
    confirm_delete: bool,
    /// Arguments of the installer to record
    record_args: String,
}

impl SnapshotsTab {
    pub fn new(_s: &Settings) -> SnapshotsTab {
        let mut t = SnapshotsTab {
            list: Vec::new(),
            checked: Vec::new(),
            name: String::new(),
            confirm_delete: false,
            record_args: String::new(),
        };
        t.refresh();
        t
    }

    pub fn refresh(&mut self) {
        self.list = settings::list_snapshots(&settings::snapshot_dir());
        self.checked.retain(|c| self.list.iter().any(|h| &h.file_path == c));
    }

    pub fn select_only(&mut self, file: &str) {
        self.checked = vec![file.to_string()];
    }

    fn toggle(&mut self, file: &str) {
        if let Some(i) = self.checked.iter().position(|c| c == file) {
            self.checked.remove(i);
        } else {
            self.checked.push(file.to_string());
            if self.checked.len() > 2 && !self.confirm_delete {
                // Comparing uses two snapshots: keep the last two ticked.
                // (Several can still be ticked to delete them: tick them while holding Ctrl.)
            }
        }
    }

    fn header(&self, file: &str) -> Option<&SnapshotHeader> {
        self.list.iter().find(|h| h.file_path == file)
    }
}

/// Local drives: (root, label)
fn drives() -> Vec<(String, String)> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW};
    let mut out = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let root = format!("{}:\\", (b'A' + i as u8) as char);
        let w = win::wide(&root);
        let t = unsafe { GetDriveTypeW(w.as_ptr()) };
        // 2 = removable, 3 = fixed
        if t != 2 && t != 3 {
            continue;
        }
        let mut name = [0u16; 128];
        let mut fs = [0u16; 32];
        let ok = unsafe {
            GetVolumeInformationW(w.as_ptr(), name.as_mut_ptr(), 128, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), fs.as_mut_ptr(), 32)
        };
        if ok == 0 {
            continue;
        }
        let label = win::from_wide(&name);
        let fsn = win::from_wide(&fs);
        out.push((root.clone(), format!("{} {} ({})", root, if label.is_empty() { "Local disk".into() } else { label }, fsn)));
    }
    out
}

/// Moves files to the Recycle Bin.
fn recycle(files: &[String]) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::{SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FO_DELETE, SHFILEOPSTRUCTW};
    let mut from: Vec<u16> = Vec::new();
    for f in files {
        from.extend(f.encode_utf16());
        from.push(0);
    }
    from.push(0);
    let mut op: SHFILEOPSTRUCTW = unsafe { std::mem::zeroed() };
    op.wFunc = FO_DELETE;
    op.pFrom = from.as_ptr();
    op.fFlags = (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI) as _;
    let r = unsafe { SHFileOperationW(&mut op) };
    if r == 0 && op.fAnyOperationsAborted == 0 {
        Ok(())
    } else {
        Err(format!("Could not move the snapshots to the Recycle Bin (error {})", r))
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    egui::Panel::left("new-snapshot").resizable(false).exact_size(400.0).show(ui, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| new_snapshot(app, ui));
    });
    egui::CentralPanel::default().show(ui, |ui| saved(app, ui));
}

fn new_snapshot(app: &mut App, ui: &mut egui::Ui) {
    ui.add_space(4.0);
    ui.label(RichText::new("New snapshot").size(18.0).strong());
    ui.label(RichText::new("Records the state of the PC, to compare it later with another snapshot or with the live state.").weak());
    ui.add_space(8.0);
    let s = &mut app.settings;
    let t = &mut app.snaps;
    ui.label("Name");
    ui.add(egui::TextEdit::singleline(&mut t.name).hint_text(scan::default_name()).desired_width(f32::INFINITY));
    ui.add_space(8.0);

    card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new("Files and folders").strong());
        let fixed = scan::fixed_drives();
        ui.checkbox(&mut s.all_drives, format!("Every fixed drive ({})", fixed.join("  ")))
            .on_hover_text("The drives inside the PC, as they are when the snapshot is taken: a drive added later is included. Removable drives and network drives are left out.");
        if s.all_drives {
            ui.label(RichText::new("Every file is seen, hidden and system files included.").small().weak());
            return;
        }
        let mut remove = None;
        for (i, r) in s.roots.iter().enumerate() {
            ui.horizontal(|ui| {
                if ui.small_button("✕").on_hover_text("Remove").clicked() {
                    remove = Some(i);
                }
                ui.label(RichText::new(r).monospace());
            });
        }
        if let Some(i) = remove {
            s.roots.remove(i);
        }
        if s.roots.is_empty() {
            ui.label(RichText::new("No files: only the registry and system items are recorded.").weak());
        }
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("add-drive").selected_text("Add a drive").width(150.0).show_ui(ui, |ui| {
                for (root, label) in drives() {
                    if ui.selectable_label(false, label).clicked() && !s.roots.iter().any(|x| x.eq_ignore_ascii_case(&root)) {
                        s.roots.push(root);
                    }
                }
            });
            if ui.button("Add a folder…").clicked() {
                if let Some(f) = rfd::FileDialog::new().set_title("Folder to include").pick_folder() {
                    s.roots.push(f.to_string_lossy().to_string());
                }
            }
        });
        s.roots = scan::normalize_file_roots(&s.roots);
        ui.label(RichText::new("Every file is seen, hidden and system files included.").small().weak());
    });
    ui.add_space(6.0);
    card(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.checkbox(&mut s.registry, RichText::new("Registry").strong());
        ui.label(
            RichText::new(
                "The whole registry, every key and value: HKCU, all of HKLM (the boot configuration as administrator) and the other profiles of HKU. SAM and SECURITY, where passwords are kept, are never read.",
            )
            .small()
            .weak(),
        );
        ui.add_space(4.0);
        ui.checkbox(&mut s.system, RichText::new("System").strong());
        ui.label(
            RichText::new(
                "System and application identifiers (private values kept in the snapshot), services with every detail (DLL, recovery, triggers, permissions), drivers and the drivers loaded in the kernel, file system filters, scheduled tasks, autostart entries, local accounts and groups, saved credentials (never a password), Group Policy, the security policy, running processes, their DLLs and the code in their memory, open ports, firewall rules, certificates and trust providers, installed programs, apps and WSL distributions, WMI subscriptions, antivirus exclusions, hosts file, environment, programs run, network use by program, folders opened, program crashes.",
            )
            .small()
            .weak(),
        );
        ui.add_space(4.0);
        ui.add_enabled(s.system, egui::Checkbox::new(&mut s.wsl_files, "Read the files of WSL distributions (starts them)")).on_hover_text(
            "The places where Linux starts programs, in each WSL distribution of this account: cron jobs, systemd units, startup scripts, the scripts run at sign-in, ld.so.preload, sudo rules and the SSH keys allowed to sign in. Reading them starts the distributions that are not running.",
        );
    });
    ui.add_space(6.0);
    ui.checkbox(&mut s.signatures, "Check digital signatures when comparing")
        .on_hover_text("New and modified executables, DLLs and drivers: publisher, validity, version, SHA-256, where they were downloaded from.");
    if win::is_admin() {
        ui.checkbox(&mut s.prefer_mft, "Read the NTFS master file table (fastest)")
            .on_hover_text("Also records each file's permissions and how far its creation date was set back.");
        ui.checkbox(&mut s.efi, "Read the EFI system partition").on_hover_text(
            "The hidden partition, without a drive letter, where the PC finds the programs that start Windows (\\EFI\\Microsoft\\Boot\\bootmgfw.efi): bootkits write there.",
        );
        ui.checkbox(&mut s.shadow_copies, "Keep a shadow copy of the drive with each snapshot").on_hover_text(
            "Windows keeps a copy of the drive as it was (like a restore point), using free space on it. Deleted and changed files can then be brought back by the undo script, not only those in the Recycle Bin. The copy is deleted with its snapshot, or by Windows when it needs the space.",
        );
    } else {
        ui.add_space(4.0);
        ui.label(
            RichText::new("Running without administrator rights: protected folders and keys are skipped, and files are read with a folder walk. Restart as administrator for a complete and faster scan.")
                .small()
                .color(Color32::from_rgb(220, 160, 60)),
        );
    }
    ui.add_space(10.0);
    let sig = s.signatures;
    let can = !s.file_roots().is_empty() || s.registry || s.system;
    let b = egui::Button::new(RichText::new("📷  Take snapshot").size(16.0).color(Color32::WHITE)).fill(button_fill(ui)).min_size(egui::vec2(ui.available_width(), 38.0));
    if ui.add_enabled(can, b).clicked() {
        let o = ScanOptions {
            name: if t.name.trim().is_empty() { scan::default_name() } else { t.name.trim().to_string() },
            file_roots: s.file_roots(),
            exclude: vec![settings::snapshot_dir()],
            registry: s.registry,
            reg_roots: Vec::new(),
            system: s.system,
            prefer_mft: s.prefer_mft,
            output_dir: settings::snapshot_dir(),
            output_file: None,
            shadow_copy: s.shadow_copies && win::is_admin(),
            wsl_files: s.wsl_files,
        };
        t.name.clear();
        s.save();
        app.start_job("Taking a snapshot", false, move |p| JobOutput::Snapshot(scan::take_snapshot(&o, p)));
        return;
    }

    ui.add_space(10.0);
    ui.separator();
    ui.add_space(4.0);
    ui.label(RichText::new("Record an installation").size(18.0).strong());
    ui.label(
        RichText::new("Takes a snapshot, runs the installer, waits until it and the programs it started have ended, takes another snapshot and shows what the installation changed (same choices as above).")
            .weak(),
    );
    if win::is_admin() {
        ui.label(RichText::new("Each change names the program that made it; changes made meanwhile by other programs are classified as noise.").small().weak());
    } else {
        ui.label(
            RichText::new("Without administrator rights, changes made meanwhile by other programs are shown too.")
                .small()
                .color(Color32::from_rgb(220, 160, 60)),
        );
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label("Arguments");
        ui.add(egui::TextEdit::singleline(&mut t.record_args).hint_text("optional, for example /S").desired_width(f32::INFINITY));
    });
    let b = egui::Button::new(RichText::new("🎬  Record an installation…").size(15.0)).min_size(egui::vec2(ui.available_width(), 34.0));
    if ui.add_enabled(can, b).clicked() {
        let picked = rfd::FileDialog::new()
            .set_title("Program or installer to record")
            .add_filter("Programs and installers", &["exe", "msi", "msp", "bat", "cmd"])
            .add_filter("All files", &["*"])
            .pick_file();
        if let Some(f) = picked {
            let program = f.to_string_lossy().to_string();
            let name = crate::etw::file_name(&program).to_string();
            let o = crate::record::RecordOptions {
                program,
                args: t.record_args.trim().to_string(),
                scan: ScanOptions {
                    file_roots: s.file_roots(),
                    exclude: vec![settings::snapshot_dir()],
                    registry: s.registry,
                    reg_roots: Vec::new(),
                    system: s.system,
                    prefer_mft: s.prefer_mft,
                    output_dir: settings::snapshot_dir(),
                    output_file: None,
                    shadow_copy: s.shadow_copies && win::is_admin(),
                    wsl_files: s.wsl_files,
                    ..Default::default()
                },
                check_signatures: sig,
            };
            s.save();
            let rec = std::sync::Arc::new(crate::record::Recording::default());
            let r = rec.clone();
            app.start_job("Recording an installation", false, move |p| JobOutput::Compare {
                result: crate::record::run(&o, &r, p).map(|x| Box::new(x.result)),
                folders: false,
                title: format!("Installation of {}", name),
            });
            if let Some(j) = app.job.as_mut() {
                j.recording = Some(rec);
            }
            return;
        }
    }

    ui.add_space(10.0);
    ui.separator();
    ui.add_space(4.0);
    ui.label(RichText::new("Security check").size(18.0).strong());
    ui.label(
        RichText::new("Everything that starts with Windows, with what deserves a look: program hijacks, unsigned programs and drivers, disabled protections…")
            .weak(),
    )
    .on_hover_text("Autostart entries, services, drivers and the drivers loaded in the kernel, scheduled tasks, running programs and their DLLs, WMI subscriptions, antivirus exclusions, hosts file. Digital signatures are checked offline.");
    ui.add_space(4.0);
    let b = egui::Button::new(RichText::new("🛡  Check this PC now").size(15.0)).min_size(egui::vec2(ui.available_width(), 34.0));
    if ui.add(b).clicked() {
        app.start_job("Security check", false, move |p| JobOutput::Compare {
            result: scan::security_check(p, sig).map(Box::new),
            folders: false,
            title: "Security check".into(),
        });
    }
    // The list of known vulnerable drivers used, and its update: the only time DeltaScope goes online
    if super::driver_list(ui) {
        app.update_driver_list();
    }
}

fn saved(app: &mut App, ui: &mut egui::Ui) {
    let t = &mut app.snaps;
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("Saved snapshots ({})", t.list.len())).size(18.0).strong());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("⟳ Refresh").clicked() {
                t.refresh();
            }
            if ui.button("Open the folder").clicked() {
                let d = settings::snapshot_dir();
                let _ = std::fs::create_dir_all(&d);
                let _ = open_file(&d);
            }
        });
    });
    let n = t.checked.len();
    ui.label(RichText::new("Tick two snapshots to compare them, or one to compare it with the current state or to open it.").weak());
    let mut compare_two: Option<(String, String)> = None;
    let mut compare_now: Option<String> = None;
    let mut compare_files = false;
    let mut open: Option<String> = None;
    ui.horizontal(|ui| {
        if ui.add_enabled(n == 2, egui::Button::new(RichText::new("Compare the two").strong())).clicked() {
            let (a, b) = (t.checked[0].clone(), t.checked[1].clone());
            let (ta, tb) = (t.header(&a).map(|h| h.created).unwrap_or(0), t.header(&b).map(|h| h.created).unwrap_or(0));
            compare_two = Some(if ta <= tb { (a, b) } else { (b, a) });
        }
        if ui
            .add_enabled(n == 1, egui::Button::new(RichText::new("Compare with now").strong()))
            .on_hover_text("Reads the current state with the same scope as the snapshot, then compares.")
            .clicked()
        {
            compare_now = Some(t.checked[0].clone());
        }
        if ui
            .add_enabled(n == 1, egui::Button::new(RichText::new("Open").strong()))
            .on_hover_text("Shows what the snapshot holds, without comparing it: its system items and their security check, its files, its registry.")
            .clicked()
        {
            open = Some(t.checked[0].clone());
        }
        if ui.add_enabled(n >= 1, egui::Button::new("Delete…")).clicked() {
            t.confirm_delete = true;
        }
        ui.separator();
        if ui.button("Compare two snapshot files…").on_hover_text("Snapshots stored somewhere else, for example from another PC").clicked() {
            compare_files = true;
        }
        if ui.button("Open a snapshot file…").on_hover_text("A snapshot stored somewhere else, for example from another PC").clicked() {
            open = super::browse::pick_snapshot();
        }
    });
    ui.add_space(4.0);

    let list = t.list.clone();
    let mut toggle: Option<String> = None;
    if list.is_empty() {
        ui.add_space(40.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("No snapshot yet").size(18.0));
            ui.label("Take a snapshot before installing or changing something, then another one after.");
        });
    } else {
        ui.style_mut().interaction.selectable_labels = false;
        TableBuilder::new(ui)
            .id_salt("snapshots")
            .striped(true)
            .sense(egui::Sense::click())
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .auto_shrink([false, false])
            .column(Column::exact(26.0))
            .column(Column::exact(128.0))
            .column(Column::remainder().at_least(140.0).clip(true))
            .column(Column::exact(86.0))
            .column(Column::exact(92.0))
            .column(Column::exact(64.0))
            .column(Column::exact(66.0))
            .column(Column::exact(56.0))
            .column(Column::initial(150.0).clip(true))
            .header(22.0, |mut h| {
                for title in ["", "Taken", "Name", "Files", "Reg. values", "System", "Size", "Time", "Notes"] {
                    h.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(24.0, list.len(), |mut row| {
                    let h = &list[row.index()];
                    let checked = t.checked.contains(&h.file_path);
                    row.set_selected(checked);
                    row.col(|ui| {
                        let mut c = checked;
                        if ui.checkbox(&mut c, "").changed() {
                            toggle = Some(h.file_path.clone());
                        }
                    });
                    row.col(|ui| {
                        ui.label(win::format_filetime(h.created).get(..16).unwrap_or("").to_string());
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(RichText::new(&h.name).strong()).truncate()).on_hover_text(&h.file_path);
                    });
                    row.col(|ui| {
                        ui.label(if h.has_files { text::num(h.file_count) } else { "—".into() });
                    });
                    row.col(|ui| {
                        ui.label(if h.has_registry { text::num(h.value_count) } else { "—".into() });
                    });
                    row.col(|ui| {
                        ui.label(if h.has_system { text::num(h.sys_count) } else { "—".into() });
                    });
                    row.col(|ui| {
                        ui.label(text::size(h.file_size));
                    });
                    row.col(|ui| {
                        ui.label(format!("{:.1} s", h.scan_ms as f64 / 1000.0));
                    });
                    row.col(|ui| {
                        let mut notes = Vec::new();
                        notes.push(if h.admin { "administrator" } else { "standard user" }.to_string());
                        if h.has_files {
                            notes.push(h.roots_text(" "));
                        }
                        if !h.machine.eq_ignore_ascii_case(&win::computer_name()) {
                            notes.push(format!("from {}", h.machine));
                        }
                        ui.add(egui::Label::new(RichText::new(notes.join(" · ")).weak()).truncate())
                            .on_hover_text(format!("{}\n{}\n{}", h.os_version, h.file_method, h.warnings.join("\n")));
                    });
                    if row.response().clicked() {
                        toggle = Some(h.file_path.clone());
                    }
                });
            });
    }
    if let Some(f) = toggle {
        t.toggle(&f);
    }

    // Delete confirmation
    if t.confirm_delete {
        let mut close = false;
        let mut delete = false;
        egui::Window::new("Delete snapshots")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ui.ctx(), |ui| {
                ui.label(format!("Move {} to the Recycle Bin?", text::plural(t.checked.len() as u64, "snapshot")));
                for f in &t.checked {
                    ui.label(RichText::new(crate::model::path_file_name(f)).monospace().weak());
                }
                let shadows = crate::recover::snapshots_with_shadows(&t.checked);
                if shadows > 0 {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(if win::is_admin() {
                            "The shadow copies made with them are deleted too."
                        } else {
                            "The shadow copies made with them are deleted the next time DeltaScope runs as administrator."
                        })
                        .small(),
                    );
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Move to the Recycle Bin").clicked() {
                        delete = true;
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if close {
            t.confirm_delete = false;
        }
        if delete {
            let files = std::mem::take(&mut t.checked);
            let r = recycle(&files);
            if crate::recover::snapshots_with_shadows(&files) > 0 {
                std::thread::spawn(crate::recover::forget_orphan_shadows);
            }
            t.refresh();
            match r {
                Ok(()) => app.info(format!("{} moved to the Recycle Bin.", text::plural(files.len() as u64, "snapshot"))),
                Err(e) => app.error(e),
            }
        }
    }

    if let Some(f) = open {
        app.open_snapshot(f);
        return;
    }
    let sig = app.settings.signatures;
    let mft = app.settings.prefer_mft;
    let wsl_files = app.settings.wsl_files;
    if compare_files {
        let pick = |title: &str| {
            rfd::FileDialog::new()
                .set_title(title)
                .set_directory(settings::snapshot_dir())
                .add_filter("DeltaScope snapshot", &["dsnap"])
                .pick_file()
                .map(|p| p.to_string_lossy().to_string())
        };
        if let Some(a) = pick("Snapshot BEFORE") {
            if let Some(b) = pick("Snapshot AFTER") {
                compare_two = Some((a, b));
            }
        }
    }
    if let Some((a, b)) = compare_two {
        app.start_job("Comparing snapshots", false, move |p| JobOutput::Compare {
            result: compare::run(&a, &b, p, sig).map(Box::new),
            folders: false,
            title: "Snapshot comparison".into(),
        });
    } else if let Some(a) = compare_now {
        app.start_job("Comparing with the current state", false, move |p| {
            let result = (|| {
                let h = crate::snapshot::SnapshotReader::read_header(&a).map_err(|e| e.to_string())?;
                p.set_phase("Reading the current state…");
                let tmp = std::env::temp_dir().join(format!("DeltaScope-now-{}.dsnap", std::process::id()));
                let o = ScanOptions {
                    name: "Current state".into(),
                    file_roots: if h.has_files { h.file_roots.clone() } else { Vec::new() },
                    exclude: vec![settings::snapshot_dir()],
                    registry: h.has_registry,
                    reg_roots: h.reg_roots.clone(),
                    system: h.has_system,
                    prefer_mft: mft,
                    output_dir: settings::snapshot_dir(),
                    output_file: Some(tmp.to_string_lossy().to_string()),
                    shadow_copy: false,
                    wsl_files,
                };
                let now = scan::take_snapshot(&o, p)?;
                let r = compare::run(&a, &now, p, sig);
                let _ = std::fs::remove_file(&now);
                r
            })();
            JobOutput::Compare { result: result.map(Box::new), folders: false, title: "Changes since the snapshot".into() }
        });
    }
}
