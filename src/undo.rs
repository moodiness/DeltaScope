//! Undo script: a PowerShell script plus a .reg file next to it that put the PC back in its
//! "before" state as far as the snapshots allow. The script only simulates unless it is run with -Apply.
//!
//! Names, paths and values come from the scanned PC, so a hostile program controls some of them.
//! They only ever reach the script inside single-quoted strings (every quote PowerShell accepts is
//! doubled) or inside comments (line breaks removed), and the .reg file refuses names it cannot
//! write safely. Commands whose parameters take wildcards are not generated for names with wildcards.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::OnceLock;

use windows_sys::core::{GUID, PWSTR};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{
    SHGetKnownFolderPath, FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_LocalAppData, FOLDERID_Profile,
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_RoamingAppData,
    FOLDERID_StartMenu, FOLDERID_Startup, FOLDERID_System, FOLDERID_Windows,
};

use crate::model::{
    is_under, name_eq, path_file_name, path_parent, Change, ChangeKind, CompareResult, RegValue, SnapshotHeader, SysItem,
    MAX_STORED_DATA, RECOVERY, RECOVERY_COPY, SEP,
};
use crate::rules;
use crate::scan::accounts;
use crate::text;
use crate::win;

/// Lines of the "not restored automatically" list written into the script.
const MAX_MANUAL_LINES: usize = 2000;

/// Writes the .ps1 and a .reg next to it; returns the one-line summary, e.g.
/// "8 actions (including 1 registry operation in undo.reg), 12 items to check by hand".
pub fn write_undo(r: &CompareResult, changes: &[&Change], ps1_path: &str) -> io::Result<String> {
    let ps1 = Path::new(ps1_path);
    if let Some(dir) = ps1.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
    }
    let reg_path = ps1.with_extension("reg");
    let reg_file = reg_path.file_name().map(|n| n.to_string_lossy()).unwrap_or_default();

    let mut u = Undo::new();
    let registry: Vec<&Change> = changes.iter().copied().filter(|c| c.category == "registry").collect();
    u.registry(&registry, &reg_file);
    for c in changes.iter().copied().filter(|c| c.category == "files") {
        u.file(c);
    }
    for c in changes.iter().copied().filter(|c| c.category != "files" && c.category != "registry") {
        u.system_item(c);
    }

    if u.reg_ops > 0 {
        let content = format!(
            "Windows Registry Editor Version 5.00\r\n\r\n; DeltaScope undo: {} -> {}\r\n\r\n{}",
            one_line(&r.a.name),
            one_line(&r.b.name),
            u.reg
        );
        // UTF-16 LE with a byte order mark, like regedit's own exports
        let mut bytes = Vec::with_capacity(content.len() * 2 + 2);
        bytes.extend_from_slice(&[0xFF, 0xFE]);
        for unit in content.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(&reg_path, bytes)?;
    }

    let (script, steps) = u.script(r, &reg_file);
    // UTF-8 with a byte order mark, so Windows PowerShell 5.1 reads non-ASCII paths correctly
    let mut bytes = Vec::with_capacity(script.len() + 3);
    bytes.extend_from_slice(b"\xEF\xBB\xBF");
    bytes.extend_from_slice(script.as_bytes());
    fs::write(ps1, bytes)?;

    let mut summary = text::plural(steps, "action");
    if u.reg_ops > 0 {
        let _ = write!(summary, " (including {} in {})", text::plural(u.reg_ops, "registry operation"), reg_file);
    }
    let _ = write!(summary, ", {} to check by hand", text::plural(u.manual.len() as u64, "item"));
    Ok(summary)
}

struct Section {
    title: &'static str,
    lines: Vec<String>,
}

impl Section {
    fn new(title: &'static str) -> Section {
        Section { title, lines: Vec::new() }
    }
}

/// What the script and the .reg file will contain, filled change by change.
struct Undo {
    programs: Section,
    stop: Section,
    services: Section,
    tasks: Section,
    firewall: Section,
    certs: Section,
    wmi: Section,
    defender: Section,
    appx: Section,
    startup: Section,
    accounts: Section,
    secpolicy: Section,
    registry: Section,
    files: Section,
    windows_files: Section,
    attributes: Section,
    empty_folders: Section,
    /// Deleted or changed files brought back from a copy (after the moves: a file deleted from a
    /// folder that was moved too goes back into it).
    restored: Section,
    /// Renamed or moved files and folders put back, with the depth of their path (the deepest go
    /// first, so that a folder moved back still holds what was moved inside it).
    moved: Vec<(usize, String)>,
    /// What the script cannot undo, listed at its end.
    manual: Vec<String>,
    /// Body of the .reg file.
    reg: String,
    reg_ops: u64,
    /// Keys and "key\value" names the .reg file takes care of (folded to upper case).
    covered_reg: HashSet<String>,
    /// Added files and folders (folded to upper case).
    covered_files: HashSet<String>,
}

impl Undo {
    fn new() -> Undo {
        Undo {
            programs: Section::new(
                "Programs that were installed: their own uninstaller is the cleanest way to remove them (run it before this script)",
            ),
            stop: Section::new("Stop processes running from added files"),
            services: Section::new("Services and drivers that were added"),
            tasks: Section::new("Scheduled tasks that were added"),
            firewall: Section::new("Firewall rules that were added"),
            certs: Section::new("Certificates that were added"),
            wmi: Section::new("WMI subscriptions that were added"),
            defender: Section::new("Microsoft Defender exclusions that were added"),
            appx: Section::new("Store apps that were added"),
            startup: Section::new("Autostart entries that were added"),
            accounts: Section::new("Local accounts and groups: put back as they were (an added account is disabled, not deleted)"),
            secpolicy: Section::new("Security policy: password, lockout and audit settings put back as they were"),
            registry: Section::new("Registry: remove added keys and values, restore changed or deleted values"),
            files: Section::new("Files and folders that were added"),
            windows_files: Section::new(
                "Added inside the Windows folder: commented out on purpose. Uncomment a line only if you are sure, Windows updates also add files here",
            ),
            attributes: Section::new("Attributes that changed (read-only, hidden, system): put back"),
            empty_folders: Section::new("Empty folders that were deleted: created again"),
            restored: Section::new(
                "Deleted or changed files and folders brought back from a copy (Recycle Bin, shadow copy, copy kept by DeltaScope)",
            ),
            moved: Vec::new(),
            manual: Vec::new(),
            reg: String::new(),
            reg_ops: 0,
            covered_reg: HashSet::new(),
            covered_files: HashSet::new(),
        }
    }

    // ----- Registry (.reg file, imported by one step of the script) -----

    fn registry(&mut self, changes: &[&Change], reg_file: &str) {
        for c in changes.iter().filter(|c| c.is_dir && c.kind == ChangeKind::Added) {
            self.added_key(c);
        }
        for c in changes.iter().filter(|c| !c.is_dir && c.value_name.is_none()) {
            self.permissions(c, "registry key");
        }
        self.values(changes);
        for c in changes.iter().filter(|c| c.is_dir && c.kind == ChangeKind::Deleted) {
            self.deleted_key(c);
        }
        if self.reg_ops > 0 {
            self.registry.lines.push(format!(
                "Invoke-Step {} {{\r\n\
                 \x20   $p = Start-Process reg.exe -ArgumentList 'import', ('\"' + $RegFile + '\"') -Wait -PassThru -WindowStyle Hidden\r\n\
                 \x20   if ($p.ExitCode -ne 0) {{ throw \"reg.exe import failed (exit code $($p.ExitCode)). Run as administrator?\" }}\r\n\
                 }}",
                q(&format!("Import {} from {}", text::plural(self.reg_ops, "registry change"), reg_file))
            ));
        }
    }

    /// An added key is deleted whole.
    fn added_key(&mut self, c: &Change) {
        let key = group_key(c);
        if key.matches('\\').count() < 2 {
            self.manual.push(format!("Registry key {} was added but is too close to a root to delete safely.", key));
            return;
        }
        let Some(full) = reg_full(key) else {
            self.manual
                .push(format!("Registry key {} was added but cannot be written to a .reg file: delete it by hand.", key));
            return;
        };
        self.reg.push_str("[-");
        self.reg.push_str(&full);
        self.reg.push_str("]\r\n\r\n");
        self.covered_reg.insert(fold(key));
        self.reg_ops += 1;
    }

    /// Added values are deleted, changed or deleted ones put back. Grouped by key, in the order
    /// the keys first appear.
    fn values(&mut self, changes: &[&Change]) {
        let mut groups: Vec<(&str, Vec<&Change>)> = Vec::new();
        let mut group_index: HashMap<String, usize> = HashMap::new();
        for c in changes.iter().copied().filter(|c| !c.is_dir && c.value_name.is_some()) {
            let i = *group_index.entry(fold(&c.key_path)).or_insert_with(|| {
                groups.push((c.key_path.as_str(), Vec::new()));
                groups.len() - 1
            });
            groups[i].1.push(c);
        }
        for (key, list) in &groups {
            let full = reg_full(key);
            let mut lines = String::new();
            for c in list {
                let name = c
                    .value_name
                    .as_deref()
                    .or_else(|| c.new_value.as_ref().or(c.old_value.as_ref()).map(|v| v.name.as_str()));
                let (Some(name), Some(_)) = (name.filter(|n| reg_safe(n)), &full) else {
                    self.manual.push(format!(
                        "Registry value {} ({}): its key or name cannot be written to a .reg file, restore it by hand",
                        c.path,
                        kind_lower(c.kind)
                    ));
                    continue;
                };
                self.covered_reg.insert(fold(&format!("{}\\{}", key, name)));
                if c.kind == ChangeKind::Added {
                    lines.push_str(&reg_name(name));
                    lines.push_str("=-\r\n");
                    self.reg_ops += 1;
                } else if let Some(v) = c.old_value.as_ref().filter(|v| v.data.is_some()) {
                    lines.push_str(&reg_value_line(name, v));
                    lines.push_str("\r\n");
                    self.reg_ops += 1;
                } else {
                    let why = match &c.old_value {
                        Some(_) => format!("the old value was larger than {} bytes and was not stored", MAX_STORED_DATA),
                        None => "the old value is unknown".to_string(),
                    };
                    let _ = write!(lines, "; Cannot restore {}: {}.\r\n", reg_name(name), why);
                    self.manual.push(format!("Registry value {} ({}, old data not stored)", c.path, kind_lower(c.kind)));
                }
            }
            if let (false, Some(full)) = (lines.is_empty(), &full) {
                self.reg.push('[');
                self.reg.push_str(full);
                self.reg.push_str("]\r\n");
                self.reg.push_str(&lines);
                self.reg.push_str("\r\n");
            }
        }
    }

    /// A deleted key is recreated with the values the "before" snapshot stored.
    fn deleted_key(&mut self, c: &Change) {
        let mut skipped = false;
        for k in &c.subtree {
            let Some(full) = reg_full(&k.path) else {
                skipped = true;
                continue;
            };
            self.reg.push('[');
            self.reg.push_str(&full);
            self.reg.push_str("]\r\n");
            self.reg_ops += 1;
            for v in &k.values {
                if !reg_safe(&v.name) {
                    skipped = true;
                } else if v.data.is_some() {
                    self.reg.push_str(&reg_value_line(&v.name, v));
                    self.reg.push_str("\r\n");
                    self.reg_ops += 1;
                } else {
                    let _ = write!(
                        self.reg,
                        "; Cannot restore {}: data larger than {} bytes was not stored.\r\n",
                        reg_name(&v.name),
                        MAX_STORED_DATA
                    );
                }
            }
            self.reg.push_str("\r\n");
        }
        let key = group_key(c);
        if c.subtree_truncated {
            self.manual.push(format!("Deleted registry key {} is only partly restored (too many values).", key));
        } else if c.subtree.is_empty() {
            self.manual.push(format!("Deleted registry key {} is not restored (its contents were not stored).", key));
        }
        if skipped {
            self.manual.push(format!(
                "Deleted registry key {}: some names cannot be written to a .reg file and are not restored.",
                key
            ));
        }
    }

    // ----- Files -----

    /// An added file or folder is deleted, after stopping the processes running from it.
    /// The content of modified or deleted files cannot come back.
    fn file(&mut self, c: &Change) {
        self.permissions(c, if c.is_dir { "folder" } else { "file" });
        if c.props.len() == 1 && c.props[0].name == crate::compare::PERMISSIONS {
            return;
        }
        if !c.old_path.is_empty() {
            self.moved(c);
            return;
        }
        if c.kind == ChangeKind::Modified && c.props.len() == 1 && c.props[0].name == "Attributes" {
            if let Some(old) = c.old_file.as_ref().map(|f| f.attr).filter(|&a| a != 0) {
                self.attributes(c, old);
                return;
            }
        }
        if c.kind == ChangeKind::Deleted && c.is_dir && c.file_count == 0 && c.dir_count == 0 {
            // Nothing was in it: it comes back as it was
            let line = format!(
                "Invoke-Step {} {{ $null = [IO.Directory]::CreateDirectory({}) }}",
                q(&format!("Create the empty folder {} again", c.path)),
                q(&c.path)
            );
            if rules::is_under_windows(&c.path) {
                self.windows_files.lines.push(format!("# {}", line));
            } else {
                self.empty_folders.lines.push(line);
            }
            return;
        }
        if c.kind != ChangeKind::Added {
            if let Some(copy) = c.info.iter().find(|(k, _)| k == RECOVERY_COPY).map(|(_, v)| v.clone()) {
                self.restore(c, &copy);
                return;
            }
            self.manual.push(format!(
                "{}{}{}  (contents are not stored in snapshots)",
                if c.kind == ChangeKind::Deleted { "Deleted" } else { "Modified" },
                if c.is_dir { " folder: " } else { ": " },
                c.path
            ));
            return;
        }
        self.covered_files.insert(fold(&c.path));
        if is_protected(&c.path) {
            self.manual.push(format!("Added, but protected location, not deleted: {}", c.path));
            return;
        }
        let what = if c.is_dir {
            format!("Delete folder {} ({})", c.path, text::plural(c.file_count, "file"))
        } else {
            format!("Delete file {}", c.path)
        };
        let cmd = format!(
            "Invoke-Step {} {{ Remove-Item -LiteralPath {}{} -Force }}",
            q(&what),
            q(&c.path),
            if c.is_dir { " -Recurse" } else { "" }
        );
        let stop = if c.is_dir {
            // StartsWith rather than -like: folder names may contain [ ] wildcard characters
            Some(format!(
                "Invoke-Step {} {{ Get-Process | Where-Object {{ $_.Path -and $_.Path.StartsWith({}, [StringComparison]::OrdinalIgnoreCase) }} | Stop-Process -Force }}",
                q(&format!("Stop processes running from {}", c.path)),
                q(&format!("{}\\", c.path.trim_end_matches('\\')))
            ))
        } else if ends_with_ci(&c.path, ".exe") {
            Some(format!(
                "Invoke-Step {} {{ Get-Process | Where-Object {{ $_.Path -eq {} }} | Stop-Process -Force }}",
                q(&format!("Stop processes running {}", c.path)),
                q(&c.path)
            ))
        } else {
            None
        };
        if rules::is_under_windows(&c.path) {
            // Commented out with the deletion: never stop a process whose file the script keeps
            if let Some(s) = stop {
                self.windows_files.lines.push(format!("# {}", s));
            }
            self.windows_files.lines.push(format!("# {}", cmd));
        } else {
            if let Some(s) = stop {
                self.stop.lines.push(s);
            }
            self.files.lines.push(cmd);
        }
    }

    /// Permissions that changed are not put back: what they were goes to the list to check by hand.
    fn permissions(&mut self, c: &Change, what: &str) {
        if let Some(p) = c.props.iter().find(|p| p.name == crate::compare::PERMISSIONS) {
            self.manual.push(format!("Permissions of the {} {} changed; they were: {}", what, c.path, p.before));
        }
    }

    /// A deleted or changed file or folder brought back from a copy of it.
    fn restore(&mut self, c: &Change, copy: &str) {
        let from = c.info.iter().find(|(k, _)| k == RECOVERY).map(|(_, v)| v.as_str()).unwrap_or("a copy");
        let name = path_file_name(copy);
        let line = if name.starts_with("$R") && find_ci(copy, r"\$Recycle.Bin\").is_some() {
            // Out of the Recycle Bin, with what Windows knew about it ($I)
            let index = format!("{}\\$I{}", path_parent(copy), &name[2..]);
            format!(
                "Invoke-Step {} {{ $null = [IO.Directory]::CreateDirectory({}); Move-Item -LiteralPath {} -Destination {}; Remove-Item -LiteralPath {} -Force -ErrorAction SilentlyContinue }}",
                q(&format!("Bring back {} from the Recycle Bin", c.path)),
                q(path_parent(&c.path)),
                q(copy),
                q(&c.path),
                q(&index)
            )
        } else {
            format!("Invoke-Step {} {{ Restore-Copy {} {} }}", q(&format!("Bring back {} from {}", c.path, from)), q(copy), q(&c.path))
        };
        if rules::is_under_windows(&c.path) {
            self.windows_files.lines.push(format!("# {}", line));
        } else {
            self.restored.lines.push(line);
        }
    }

    /// A renamed or moved file or folder goes back where it was (after the other file steps).
    fn moved(&mut self, c: &Change) {
        let what = if c.is_dir { "Folder" } else { "File" };
        if rules::is_under_windows(&c.path) || rules::is_under_windows(&c.old_path) {
            self.manual.push(format!("{} moved inside the Windows folder, not moved back: {} -> {}", what, c.old_path, c.path));
            return;
        }
        if is_protected(&c.path) || is_protected(&c.old_path) {
            self.manual.push(format!("{} moved in a protected location, not moved back: {} -> {}", what, c.old_path, c.path));
            return;
        }
        let mut cmd = format!(
            "$null = [IO.Directory]::CreateDirectory({}); [IO.{}]::Move({}, {})",
            q(path_parent(&c.old_path)),
            if c.is_dir { "Directory" } else { "File" },
            q(&c.path),
            q(&c.old_path)
        );
        if c.props.iter().any(|p| p.name == "Attributes") {
            if let Some(f) = c.old_file.as_ref().filter(|f| f.attr != 0) {
                cmd.push_str("; ");
                cmd.push_str(&restore_attributes(&c.old_path, f.attr));
            }
        }
        let line = format!("Invoke-Step {} {{ {} }}", q(&format!("Move {} back to {}", c.path, c.old_path)), cmd);
        self.moved.push((c.path.matches('\\').count(), line));
    }

    /// Puts back the read-only, hidden and system attributes of a file or folder.
    fn attributes(&mut self, c: &Change, old: u32) {
        if is_protected(&c.path) {
            self.manual.push(format!("Attributes changed in a protected location, not restored: {}", c.path));
            return;
        }
        let line = format!(
            "Invoke-Step {} {{ {} }}",
            q(&format!("Restore the attributes of {} ({})", c.path, text::attr(old & 0x7))),
            restore_attributes(&c.path, old)
        );
        if rules::is_under_windows(&c.path) {
            self.windows_files.lines.push(format!("# {}", line));
        } else {
            self.attributes.lines.push(line);
        }
    }

    // ----- System items -----

    /// Services, tasks, firewall rules... that were added are removed.
    fn system_item(&mut self, c: &Change) {
        if c.noise && c.kind == ChangeKind::Modified {
            return; // e.g. a service that only started or stopped
        }
        let added = c.kind == ChangeKind::Added;
        let prop = |name: &str| c.new_item.as_ref().and_then(|it| it.get(name));
        match c.category.as_str() {
            "programs" if added => match prop("Uninstall command") {
                Some(cmd) => self.programs.lines.push(format!("#   {}\r\n#       {}", one_line(&c.path), one_line(cmd))),
                None => self.programs.lines.push(format!("#   {} (no uninstall command registered)", one_line(&c.path))),
            },
            "services" | "drivers" => {
                let what = if c.category == "drivers" { "driver" } else { "service" };
                if !added {
                    self.manual.push(format!(
                        "{}: {} was {} (its registry configuration is restored by the .reg file when the registry is part of the undo; restart Windows afterwards)",
                        rules::label(&c.category),
                        c.path,
                        kind_lower(c.kind)
                    ));
                } else if c.path.contains("_*") {
                    // Per-user service template: Windows recreates its instances
                } else if c.path.is_empty() || has_wildcards(&c.path) || c.path.contains('"') {
                    self.manual.push(format!(
                        "{}: {} was added, but its name contains wildcard or quote characters: delete it by hand (sc.exe delete)",
                        rules::label(&c.category),
                        c.path
                    ));
                } else {
                    self.services.lines.push(format!(
                        "Invoke-Step {} {{\r\n\
                         \x20   Stop-Service -Name {} -Force -ErrorAction SilentlyContinue\r\n\
                         \x20   $out = & sc.exe delete {}\r\n\
                         \x20   if ($LASTEXITCODE -ne 0) {{ throw \"sc.exe delete failed: $out\" }}\r\n\
                         }}",
                        q(&format!("Delete {} {}", what, c.path)),
                        q(&c.path),
                        q(&c.path)
                    ));
                }
            }
            "tasks" => {
                if !added {
                    self.manual.push(format!(
                        "Scheduled task {} was {} (task definitions are not stored)",
                        c.path,
                        kind_lower(c.kind)
                    ));
                    return;
                }
                let (folder, name) = match c.path.rfind('\\') {
                    Some(i) => (&c.path[..i + 1], &c.path[i + 1..]),
                    None => ("\\", c.path.as_str()),
                };
                if name.is_empty() || has_wildcards(&c.path) {
                    self.manual.push(format!(
                        "Scheduled task {} was added, but its name contains wildcard characters: delete it by hand",
                        c.path
                    ));
                } else {
                    self.tasks.lines.push(format!(
                        "Invoke-Step {} {{ Unregister-ScheduledTask -TaskPath {} -TaskName {} -Confirm:$false }}",
                        q(&format!("Delete scheduled task {}", c.path)),
                        q(folder),
                        q(name)
                    ));
                }
            }
            "firewall" if added => {
                if c.path.is_empty() || has_wildcards(&c.path) {
                    self.manual.push(format!(
                        "Firewall rule {} was added, but its name contains wildcard characters: delete it by hand",
                        c.path
                    ));
                } else {
                    self.firewall.lines.push(format!(
                        "Invoke-Step {} {{ Remove-NetFirewallRule -Name {} }}",
                        q(&format!("Delete firewall rule {}", prop("Name").unwrap_or(&c.path))),
                        q(&c.path)
                    ));
                }
            }
            "certs" if added => {
                if let Some(cert) = prop("Certificate path") {
                    self.certs.lines.push(format!(
                        "Invoke-Step {} {{ Remove-Item -LiteralPath {} }}",
                        q(&format!("Remove certificate {}", c.path)),
                        q(cert)
                    ));
                }
            }
            "wmi" if added => self.wmi.lines.push(wmi_removal(&c.path)),
            "defender" if added => {
                if let Some(i) = c.path.find(SEP) {
                    let (kind, value) = (&c.path[..i], &c.path[i + SEP.len()..]);
                    let param = match kind {
                        "Paths" => "ExclusionPath",
                        "Extensions" => "ExclusionExtension",
                        "Processes" => "ExclusionProcess",
                        _ => "ExclusionIpAddress",
                    };
                    self.defender.lines.push(format!(
                        "Invoke-Step {} {{ Remove-MpPreference -{} {} }}",
                        q(&format!("Remove Defender exclusion {}", value)),
                        param,
                        q(value)
                    ));
                }
            }
            "appx" if added => {
                let pkg = c.path.split(' ').next().unwrap_or_default();
                if pkg.is_empty() || has_wildcards(pkg) {
                    self.manual.push(format!("Store app {} was added, but its name is not usable: remove it by hand", c.path));
                } else {
                    self.appx.lines.push(format!(
                        "Invoke-Step {} {{ Get-AppxPackage -Name {} | Remove-AppxPackage }}",
                        q(&format!("Remove Store app {}", pkg)),
                        q(pkg)
                    ));
                }
            }
            "startup" if added => self.startup_item(c),
            "accounts" => self.account(c),
            // Protections, network settings and updates are put back by hand
            "protection" | "network" | "updates" => self.manual.extend(crate::scan::protection::undo_note(c)),
            "secpolicy" => self.security_policy(c),
            "policies" => self.manual.push(format!(
                "Group Policy: {} was {}: set it back in the Local Group Policy Editor (gpedit.msc)",
                c.path,
                kind_lower(c.kind)
            )),
            "eventlogs" | "shadows" | "extensions" => self.manual.extend(crate::scan::traces::undo_note(c)),
            "trust" => self.manual.extend(crate::scan::trust::undo_note(c)),
            "filters" => self.manual.extend(crate::scan::filters::undo_note(c)),
            "credentials" => self.manual.extend(crate::scan::credentials::undo_note(c)),
            "wsl" => self.manual.extend(crate::scan::wsl::undo_note(c)),
            _ => {}
        }
    }

    /// The password and lockout policies come back through net accounts, the audit policy through
    /// auditpol; the other settings are listed to be put back by hand.
    fn security_policy(&mut self, c: &Change) {
        let by_hand = |me: &mut Self, what: String| {
            me.manual.push(format!("Security policy: {}: set it back in Local Security Policy (secpol.msc)", what));
        };
        if c.kind != ChangeKind::Modified {
            return by_hand(self, format!("{} was {}", c.path, kind_lower(c.kind)));
        }
        let number = |s: &str| s.split_whitespace().next().and_then(|n| n.parse::<u64>().ok());
        if c.path.starts_with("Audit: ") {
            let guid = c.old_item.as_ref().and_then(|it| it.get("GUID")).unwrap_or("");
            if let (Some(p), false) = (c.props.iter().find(|p| p.name == "Setting"), guid.is_empty()) {
                let on = |part: &str| if p.before.contains(part) { "enable" } else { "disable" };
                self.secpolicy.lines.push(format!(
                    "Invoke-Step {} {{\r\n\
                     \x20   $out = & auditpol.exe /set /subcategory:{} /success:{} /failure:{}\r\n\
                     \x20   if ($LASTEXITCODE -ne 0) {{ throw \"auditpol failed: $out\" }}\r\n\
                     }}",
                    q(&format!("{}: back to {}", c.path, p.before)),
                    q(guid),
                    on("Success"),
                    on("Failure")
                ));
            }
            return;
        }
        let mut args: Vec<String> = Vec::new();
        for p in &c.props {
            // Follows "Granted to"
            if p.name == "User accounts" {
                continue;
            }
            let before = p.before.as_str();
            let arg = match (c.path.as_str(), p.name.as_str()) {
                ("Password policy", "Minimum password length") => number(before).map(|n| format!("/minpwlen:{}", n)),
                ("Password policy", "Maximum password age") if before == "never expires" => Some("/maxpwage:unlimited".to_string()),
                ("Password policy", "Maximum password age") => number(before).map(|n| format!("/maxpwage:{}", n)),
                ("Password policy", "Minimum password age") => number(before).map(|n| format!("/minpwage:{}", n)),
                ("Password policy", "Enforce password history") => number(before).map(|n| format!("/uniquepw:{}", n)),
                ("Password policy", "Force logoff when logon hours expire") => {
                    Some(format!("/forcelogoff:{}", if before == "Enabled" { "0" } else { "no" }))
                }
                ("Account lockout policy", "Account lockout threshold") => number(before).map(|n| format!("/lockoutthreshold:{}", n)),
                ("Account lockout policy", "Account lockout duration") if before.ends_with("minutes") || before.ends_with("minute") => {
                    number(before).map(|n| format!("/lockoutduration:{}", n))
                }
                ("Account lockout policy", "Reset account lockout counter after") if before.ends_with("minutes") || before.ends_with("minute") => {
                    number(before).map(|n| format!("/lockoutwindow:{}", n))
                }
                _ => None,
            };
            match arg {
                Some(a) => args.push(a),
                None => by_hand(self, format!("{}, {} was {} (now {})", c.path, p.name, before, p.after)),
            }
        }
        if !args.is_empty() {
            self.secpolicy.lines.push(format!(
                "Invoke-Step {} {{\r\n\
                 \x20   $out = & net.exe accounts {}\r\n\
                 \x20   if ($LASTEXITCODE -ne 0) {{ throw \"net accounts failed: $out\" }}\r\n\
                 }}",
                q(&format!("{}: back to {}", c.path, args.join(" "))),
                args.join(" ")
            ));
        }
    }

    /// Local accounts and groups. An added account is disabled rather than deleted (deleting it
    /// would lose its files and settings for good); group members, the enabled state and the name
    /// are put back. Accounts are named by their SID, which a rename does not change.
    fn account(&mut self, c: &Change) {
        let user = c.path.starts_with("User: ");
        let name = c.path.split_once(": ").map_or(c.path.as_str(), |x| x.1);
        let (what, cmd) = if user { ("local account", "LocalUser") } else { ("local group", "LocalGroup") };
        let sid = c.new_item.as_ref().or(c.old_item.as_ref()).and_then(|it| it.get("SID")).unwrap_or("");
        if sid.is_empty() {
            self.manual.push(format!("The {} {} was {}: change it by hand (lusrmgr.msc)", what, name, kind_lower(c.kind)));
            return;
        }
        let prop = |n: &str| c.props.iter().find(|p| p.name == n);
        match c.kind {
            ChangeKind::Added if user => self.accounts.lines.push(format!(
                "Invoke-Step {} {{ Disable-LocalUser -SID {} }}",
                q(&format!("Disable the local account {} that was added (Remove-LocalUser -SID {} would delete it)", name, sid)),
                q(sid)
            )),
            ChangeKind::Added => self
                .manual
                .push(format!("The local group {} was added: delete it by hand if it is not wanted (Remove-LocalGroup -SID {})", name, sid)),
            ChangeKind::Deleted => self.manual.push(format!(
                "The {} {} was deleted: it cannot come back with the same identity (SID {}), create a new one if needed",
                what, name, sid
            )),
            ChangeKind::Modified => {
                if let Some(p) = prop("Enabled") {
                    let verb = if p.after == "yes" { "Disable" } else { "Enable" };
                    self.accounts.lines.push(format!(
                        "Invoke-Step {} {{ {}-LocalUser -SID {} }}",
                        q(&format!("{} the local account {} again", verb, name)),
                        verb,
                        q(sid)
                    ));
                }
                if prop("Password required").is_some_and(|p| p.after.starts_with("no")) {
                    self.manual.push(format!(
                        "The local account {} no longer needs a password: to require one again, run net user \"{}\" /passwordreq:yes",
                        name, name
                    ));
                }
                if let Some(p) = prop("Members").filter(|p| !p.before.starts_with('(') && !p.after.starts_with('(')) {
                    let (before, after) = (accounts::members_of(&p.before), accounts::members_of(&p.after));
                    let missing = |list: &[&str], m: &str| !list.iter().any(|x| x.eq_ignore_ascii_case(m));
                    for m in after.iter().filter(|m| missing(&before, m)) {
                        self.accounts.lines.push(format!(
                            "Invoke-Step {} {{ Remove-LocalGroupMember -SID {} -Member {} }}",
                            q(&format!("Remove {} from the group {}", m, name)),
                            q(sid),
                            q(m)
                        ));
                    }
                    for m in before.iter().filter(|m| missing(&after, m)) {
                        self.accounts.lines.push(format!(
                            "Invoke-Step {} {{ Add-LocalGroupMember -SID {} -Member {} }}",
                            q(&format!("Put {} back in the group {}", m, name)),
                            q(sid),
                            q(m)
                        ));
                    }
                }
                // After the group members: their lists use the new name.
                if !c.old_path.is_empty() {
                    let old = c.old_path.split_once(": ").map_or(c.old_path.as_str(), |x| x.1);
                    self.accounts.lines.push(format!(
                        "Invoke-Step {} {{ Rename-{} -SID {} -NewName {} }}",
                        q(&format!("Rename the {} {} back to {}", what, name, old)),
                        cmd,
                        q(sid),
                        q(old)
                    ));
                }
            }
        }
    }

    /// An added autostart entry: a registry value (unless the .reg file already removes it) or a file.
    fn startup_item(&mut self, c: &Change) {
        if let Some(action) = c.new_item.as_ref().and_then(crate::scan::autoruns::undo_action) {
            self.autostart_action(c, action);
            return;
        }
        let Some(i) = c.path.rfind(SEP).filter(|&i| i > 0 && starts_with_ci(&c.path, "HK")) else {
            if Path::new(&c.path).is_file() && !self.covered_files.contains(&fold(&c.path)) {
                self.startup.lines.push(format!(
                    "Invoke-Step {} {{ Remove-Item -LiteralPath {} -Force }}",
                    q(&format!("Delete startup item {}", c.path)),
                    q(&c.path)
                ));
            }
            return;
        };
        let (key, value) = (&c.path[..i], &c.path[i + SEP.len()..]);
        if value == "(default)"
            || self.covered_reg.contains(&fold(&format!("{}\\{}", key, value)))
            || self.covered_reg.contains(&fold(key))
        {
            return;
        }
        match reg_full(key) {
            Some(full) if !has_wildcards(value) => self.startup.lines.push(format!(
                "Invoke-Step {} {{ Remove-ItemProperty -LiteralPath {} -Name {} }}",
                q(&format!("Remove autostart entry {}", c.path)),
                q(&format!("Registry::{}", full)),
                q(value)
            )),
            _ => self.manual.push(format!(
                "Autostart entry {} was added, but its name is not usable in a command: remove it by hand",
                c.path
            )),
        }
    }

    /// An added entry of the locations read by scan::autoruns: its value or key is removed,
    /// unless the .reg file already deletes it (or a key above it), or it is listed to do by hand.
    fn autostart_action(&mut self, c: &Change, action: crate::scan::autoruns::UndoAction) {
        use crate::scan::autoruns::UndoAction;
        let covered = |key: &str| {
            std::iter::successors(Some(key), |k| k.rfind('\\').map(|i| &k[..i])).any(|k| self.covered_reg.contains(&fold(k)))
        };
        match action {
            UndoAction::Value(key, name) => {
                if covered(&key) || self.covered_reg.contains(&fold(&format!("{}\\{}", key, name))) {
                    return;
                }
                match reg_full(&key) {
                    Some(full) if !has_wildcards(&name) => self.startup.lines.push(format!(
                        "Invoke-Step {} {{ Remove-ItemProperty -LiteralPath {} -Name {} }}",
                        q(&format!("Remove autostart entry {}", c.path)),
                        q(&format!("Registry::{}", full)),
                        q(&name)
                    )),
                    _ => self.manual.push(format!(
                        "Autostart entry {} was added, but its name is not usable in a command: remove it by hand",
                        c.path
                    )),
                }
            }
            UndoAction::Key(key) => {
                if covered(&key) {
                    return;
                }
                match reg_full(&key) {
                    Some(full) if key.matches('\\').count() >= 3 => self.startup.lines.push(format!(
                        "Invoke-Step {} {{ Remove-Item -LiteralPath {} -Recurse -Force }}",
                        q(&format!("Delete autostart entry {}", c.path)),
                        q(&format!("Registry::{}", full))
                    )),
                    _ => self.manual.push(format!("Autostart entry {} was added, but its key cannot be deleted safely: remove it by hand", c.path)),
                }
            }
            UndoAction::Manual(text) => self.manual.push(text),
        }
    }

    // ----- The script -----

    /// The script text and its number of steps.
    fn script(&self, r: &CompareResult, reg_file: &str) -> (String, u64) {
        let mut ps = String::with_capacity(16 * 1024);
        let mut ln = |s: &str| {
            ps.push_str(s);
            ps.push_str("\r\n");
        };
        ln("<#");
        ln("  DeltaScope undo script");
        ln(&format!("  Generated : {}", minutes(win::format_filetime(win::filetime_now()))));
        ln(&format!("  Before    : {}", describe(&r.a)));
        ln(&format!("  After     : {}", describe(&r.b)));
        ln("");
        ln("  What it does: removes what was ADDED between the two snapshots (files, folders, services, tasks,");
        ln("  firewall rules, certificates...), puts back registry values that were changed or deleted, and");
        ln("  moves renamed or moved files and folders back where they were.");
        ln("  Snapshots do not store file contents: deleted or modified files come back only from a copy of them,");
        ln("  in the Recycle Bin, in a shadow copy of the drive (restore point) or kept by DeltaScope's live monitor.");
        ln("");
        ln("  SAFETY");
        ln("    - Without -Apply it only SIMULATES: it lists what it would do and changes nothing.");
        ln("    - Review that list (and the .reg file next to this script), then run it again with -Apply.");
        ln("    - If PowerShell refuses to run scripts: powershell -ExecutionPolicy Bypass -File <this file> [-Apply]");
        ln("    - Run it from PowerShell opened as administrator for changes outside your user profile.");
        ln("    - A restore point first is a good idea: Checkpoint-Computer -Description 'Before DeltaScope undo'");
        ln("#>");
        ln("param([switch]$Apply)");
        ln("");
        ln("$ErrorActionPreference = 'Stop'");
        ln(&format!("$RegFile = Join-Path $PSScriptRoot {}", q(reg_file)));
        ln("$script:Failed = 0");
        ln("function Invoke-Step([string]$Description, [scriptblock]$Action) {");
        ln("    if (-not $Apply) { Write-Host \"[simulation] $Description\"; return }");
        ln("    try { & $Action; Write-Host \"[done]       $Description\" -ForegroundColor Green }");
        ln("    catch { $script:Failed++; Write-Host \"[failed]     $Description : $($_.Exception.Message)\" -ForegroundColor Red }");
        ln("}");
        ln("# Copies a file or a folder back (also from a shadow copy: \\\\?\\GLOBALROOT\\Device\\...)");
        ln("function Restore-Copy([string]$From, [string]$To) {");
        ln("    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($To))");
        ln("    if (-not [IO.Directory]::Exists($From)) { [IO.File]::Copy($From, $To, $true); return }");
        ln("    $null = [IO.Directory]::CreateDirectory($To)");
        ln("    foreach ($d in [IO.Directory]::EnumerateDirectories($From, '*', 'AllDirectories')) { $null = [IO.Directory]::CreateDirectory($To + $d.Substring($From.Length)) }");
        ln("    foreach ($f in [IO.Directory]::EnumerateFiles($From, '*', 'AllDirectories')) { [IO.File]::Copy($f, $To + $f.Substring($From.Length), $true) }");
        ln("}");
        ln("");
        let mut steps: u64 = 0;
        let mut moved = Section::new("Files and folders that were renamed or moved: put back where they were");
        let mut lines = self.moved.clone();
        lines.sort_by_key(|l| std::cmp::Reverse(l.0));
        moved.lines = lines.into_iter().map(|(_, l)| l).collect();
        let sections = [
            &self.programs, &self.stop, &self.services, &self.tasks, &self.firewall, &self.certs, &self.wmi,
            &self.defender, &self.appx, &self.startup, &self.accounts, &self.secpolicy, &self.registry, &self.files,
            &self.attributes,
            &self.empty_folders, &moved, &self.restored, &self.windows_files,
        ];
        for s in sections {
            if s.lines.is_empty() {
                continue;
            }
            ln(&format!("# ---- {} ----", s.title));
            let mut seen: HashSet<&str> = HashSet::new();
            for l in s.lines.iter().filter(|l| seen.insert(l.as_str())) {
                ln(l);
                if l.starts_with("Invoke-Step") {
                    steps += 1;
                }
            }
            ln("");
        }
        if !self.manual.is_empty() {
            ln("# ---- Not restored automatically ----");
            for l in self.manual.iter().take(MAX_MANUAL_LINES) {
                ln(&format!("#   {}", one_line(l)));
            }
            if self.manual.len() > MAX_MANUAL_LINES {
                ln(&format!("#   … and {} more", self.manual.len() - MAX_MANUAL_LINES));
            }
            ln("");
        }
        ln("Write-Host ''");
        ln("if (-not $Apply) { Write-Host 'Simulation only: nothing was changed. Run this script again with -Apply to make these changes.' -ForegroundColor Yellow }");
        ln("elseif ($script:Failed) { Write-Host \"$($script:Failed) step(s) failed.\" -ForegroundColor Red }");
        ln("else { Write-Host 'All steps completed. Changes to services and drivers take effect after a restart.' -ForegroundColor Green }");
        (ps, steps)
    }
}

/// PowerShell that sets the read-only, hidden and system attributes of a file or folder back to
/// those of `old`, leaving the others as they are.
fn restore_attributes(path: &str, old: u32) -> String {
    format!(
        "$i = Get-Item -LiteralPath {} -Force; $i.Attributes = [IO.FileAttributes](([int]$i.Attributes -band -bnot 7) -bor {})",
        q(path),
        old & 0x7
    )
}

/// Best-effort executable path from a system item's command line (port of Comparer.ExtractExe).
pub fn extract_exe(item: &SysItem) -> Option<String> {
    // The autostart locations read by scan::autoruns give the module they load, already resolved
    if let Some(file) = crate::scan::autoruns::module_file(item) {
        return file;
    }
    let cmd = ["Executable", "File", "Command", "Value", "Target", "Actions"].iter().find_map(|k| item.get(k))?;
    let mut cmd = win::expand_env(cmd.trim());
    if cmd.is_empty() {
        return None;
    }
    if let Some(rest) = cmd.strip_prefix(r"\??\") {
        cmd = rest.to_string();
    }
    if starts_with_ci(&cmd, r"\SystemRoot\") {
        cmd = format!("{}{}", win::windows_dir(), &cmd[11..]);
    } else if starts_with_ci(&cmd, r"System32\") || starts_with_ci(&cmd, r"SysWOW64\") {
        // Driver image paths are often relative to the Windows folder
        cmd = format!("{}\\{}", win::windows_dir(), cmd);
    }
    if let Some(rest) = cmd.strip_prefix('"') {
        return match rest.find('"') {
            Some(e) if e > 0 => Some(rest[..e].to_string()),
            _ => None,
        };
    }
    for ext in [".exe", ".dll", ".sys", ".scr", ".com"] {
        if let Some(i) = find_ci(&cmd, ext).filter(|&i| i > 0) {
            cmd.truncate(i + ext.len());
            return Some(cmd);
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Script helpers
// ---------------------------------------------------------------------------------------------

/// "name" (2026-12-17 13:28, PC-NAME), safe inside the script's comment block.
fn describe(h: &SnapshotHeader) -> String {
    let s = format!("\"{}\" ({}, {})", h.name, minutes(win::format_filetime(h.created)), h.machine);
    one_line(&s).replace("#>", "# >")
}

/// PowerShell single-quoted string. PowerShell also takes the typographic quotes ‘ ’ ‚ ‛ as
/// single quotes, so they are doubled like the plain one: a doubled quote stands for itself.
fn q(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => {
                out.push(ch);
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('\'');
    out
}

/// Text for a comment line: a line break would end the comment and turn the rest into code.
fn one_line(s: &str) -> String {
    s.replace(['\r', '\n', '\u{85}', '\u{2028}', '\u{2029}'], " ")
}

/// Characters that cmdlet parameters such as -Name take as wildcards.
fn has_wildcards(s: &str) -> bool {
    s.contains(['*', '?', '[', ']'])
}

fn kind_lower(k: ChangeKind) -> &'static str {
    match k {
        ChangeKind::Added => "added",
        ChangeKind::Modified => "modified",
        ChangeKind::Deleted => "deleted",
    }
}

/// "2026-12-17 13:28:02" -> "2026-12-17 13:28"
fn minutes(mut s: String) -> String {
    if s.len() > 16 && s.is_char_boundary(16) {
        s.truncate(16);
    }
    s
}

fn fold(s: &str) -> String {
    s.to_uppercase()
}

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn ends_with_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len() && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Byte position of an ASCII needle, ignoring case.
fn find_ci(hay: &str, needle: &str) -> Option<usize> {
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}

/// Folders an undo script must never delete, nor delete a folder containing them.
struct Guarded {
    folders: Vec<String>,
    /// "C:\Users": its direct children are user profiles.
    users: String,
}

fn guarded() -> &'static Guarded {
    static G: OnceLock<Guarded> = OnceLock::new();
    G.get_or_init(|| {
        let ids = [
            FOLDERID_Windows, FOLDERID_System, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_ProgramData,
            FOLDERID_Profile, FOLDERID_RoamingAppData, FOLDERID_LocalAppData, FOLDERID_Desktop, FOLDERID_Documents,
            FOLDERID_StartMenu, FOLDERID_Startup,
        ];
        let mut folders: Vec<String> = ids.iter().filter_map(known_folder).collect();
        // The environment as a fallback, should the shell not answer
        let vars = ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "USERPROFILE", "APPDATA", "LOCALAPPDATA"];
        folders.extend(vars.iter().filter_map(|v| std::env::var(v).ok()).filter(|v| !v.trim().is_empty()));
        folders.push(win::windows_dir().to_string());
        let profile = known_folder(&FOLDERID_Profile).or_else(|| std::env::var("USERPROFILE").ok()).unwrap_or_default();
        Guarded { users: path_parent(&profile).to_string(), folders }
    })
}

fn known_folder(id: &GUID) -> Option<String> {
    let mut p: PWSTR = std::ptr::null_mut();
    // SAFETY: the shell allocates the string; it is copied, then freed (also on failure, as documented).
    let s = unsafe {
        let hr = SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p);
        let s = if hr >= 0 { Some(win::from_wide_ptr(p)) } else { None };
        CoTaskMemFree(p as *const c_void);
        s
    };
    s.filter(|s| !s.is_empty())
}

pub(crate) fn is_protected(path: &str) -> bool {
    let p = path.trim_end_matches('\\');
    if p.chars().count() <= 3 {
        return true;
    }
    let g = guarded();
    // The path is, or contains, a key folder
    if g.folders.iter().any(|f| is_under(f, p)) {
        return true;
    }
    !g.users.is_empty() && name_eq(path_parent(p), &g.users)
}

/// Script lines that remove a WMI subscription item.
fn wmi_removal(key: &str) -> String {
    // Keys look like "__EventFilter: Name" or "__FilterToConsumerBinding: <filter path> -> <consumer path>"
    let Some(colon) = key.find(": ") else {
        return format!("# Could not parse WMI item {}", one_line(key));
    };
    let (cls, rest) = (&key[..colon], &key[colon + 2..]);
    if cls == "__FilterToConsumerBinding" {
        return match binding_filter_name(rest) {
            Some(name) => format!(
                "Invoke-Step {} {{ Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | Where-Object {{ $_.Filter.Name -eq {} }} | Remove-CimInstance }}",
                q(&format!("Remove WMI binding for filter {}", name)),
                q(name)
            ),
            None => format!("# Remove this binding by hand: {}", one_line(key)),
        };
    }
    format!(
        "Invoke-Step {} {{ Get-CimInstance -Namespace root/subscription -ClassName {} | Where-Object {{ $_.Name -eq {} }} | Remove-CimInstance }}",
        q(&format!("Remove WMI {} {}", cls, rest)),
        q(cls),
        q(rest)
    )
}

/// The filter name in a binding's filter path: the regular expression `Name=\\?"([^"\\]*)`.
fn binding_filter_name(s: &str) -> Option<&str> {
    let mut from = 0;
    while let Some(i) = s[from..].find("Name=") {
        let mut j = from + i + 5;
        if s[j..].starts_with('\\') {
            j += 1;
        }
        if let Some(rest) = s[j..].strip_prefix('"') {
            let end = rest.find(['"', '\\']).unwrap_or(rest.len());
            return Some(&rest[..end]);
        }
        from += i + 5;
    }
    None
}

// ---------------------------------------------------------------------------------------------
// .reg helpers
// ---------------------------------------------------------------------------------------------

/// True when the text can go into a .reg file: a line break would start a new line of
/// the file (for example a key deletion), and a NUL cannot be represented.
fn reg_safe(s: &str) -> bool {
    !s.contains(['\r', '\n', '\0'])
}

/// The key group of an added or deleted key.
fn group_key(c: &Change) -> &str {
    if c.key_path.is_empty() {
        &c.path
    } else {
        &c.key_path
    }
}

/// "HKLM\SOFTWARE\X" -> "HKEY_LOCAL_MACHINE\SOFTWARE\X", or None when the key cannot go into a .reg file.
pub(crate) fn reg_full(path: &str) -> Option<String> {
    if !reg_safe(path) {
        return None;
    }
    let (hive, rest) = match path.find('\\') {
        Some(i) => path.split_at(i),
        None => (path, ""),
    };
    let full = match hive.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => "HKEY_LOCAL_MACHINE",
        "HKCU" | "HKEY_CURRENT_USER" => "HKEY_CURRENT_USER",
        "HKU" | "HKEY_USERS" => "HKEY_USERS",
        "HKCR" | "HKEY_CLASSES_ROOT" => "HKEY_CLASSES_ROOT",
        "HKCC" | "HKEY_CURRENT_CONFIG" => "HKEY_CURRENT_CONFIG",
        _ => return None,
    };
    Some(format!("{}{}", full, rest))
}

fn reg_name(name: &str) -> String {
    if name.is_empty() {
        "@".into()
    } else {
        format!("\"{}\"", reg_esc(name))
    }
}

fn reg_esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// One value line of a .reg file: "name"="text", "name"=dword:..., or "name"=hex(t):.. for everything else.
pub(crate) fn reg_value_line(name: &str, v: &RegValue) -> String {
    let d: &[u8] = v.data.as_deref().unwrap_or_default();
    let head = format!("{}=", reg_name(name));
    if v.vtype == 1 && d.len() >= 2 && d.len().is_multiple_of(2) {
        let units: Vec<u16> = d.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        // Plain text only when it converts back exactly: one final NUL, no other NUL or line break
        if let (Some((&0, body)), Ok(s)) = (units.split_last(), String::from_utf16(&units)) {
            if !body.contains(&0) && !s.contains(['\r', '\n']) {
                return format!("{}\"{}\"", head, reg_esc(&s[..s.len() - 1]));
            }
        }
    }
    if v.vtype == 4 && d.len() == 4 {
        return format!("{}dword:{:08x}", head, u32::from_le_bytes([d[0], d[1], d[2], d[3]]));
    }
    let mut s = head;
    if v.vtype == 3 {
        s.push_str("hex:");
    } else {
        let _ = write!(s, "hex({:x}):", v.vtype);
    }
    let mut col = s.chars().count();
    s.reserve(d.len() * 3 + d.len() / 8);
    for (i, b) in d.iter().enumerate() {
        let _ = write!(s, "{:02x}", b);
        if i + 1 < d.len() {
            s.push(',');
            col += 3;
            if col > 76 {
                s.push_str("\\\r\n  ");
                col = 2;
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::PropDiff;

    fn value(vtype: u32, data: &[u8]) -> RegValue {
        RegValue::from_data(String::new(), vtype, data)
    }

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16().chain(std::iter::once(0)).flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn quoting() {
        assert_eq!(q("C:\\it's"), "'C:\\it''s'");
        assert_eq!(q("l\u{2019}été \u{2018}x\u{201A}\u{201B}"), "'l\u{2019}\u{2019}été \u{2018}\u{2018}x\u{201A}\u{201A}\u{201B}\u{201B}'");
        assert_eq!(q("a\r\nb"), "'a  b'");
        assert_eq!(q(""), "''");
        assert_eq!(one_line("x\r\nWrite-Host y\u{2028}z"), "x  Write-Host y z");
    }

    #[test]
    fn reg_lines() {
        assert_eq!(reg_value_line("", &value(1, &utf16z("a\"b\\c"))), "@=\"a\\\"b\\\\c\"");
        assert_eq!(reg_value_line("N", &value(4, &[1, 0, 0, 0])), "\"N\"=dword:00000001");
        // Line breaks, missing final NUL and lone surrogates fall back to hex(1)
        assert!(reg_value_line("N", &value(1, &utf16z("a\r\nb"))).starts_with("\"N\"=hex(1):61,00,0d,00"));
        assert_eq!(reg_value_line("N", &value(1, &[0x61, 0])), "\"N\"=hex(1):61,00");
        assert!(reg_value_line("N", &value(1, &[0x00, 0xD8, 0, 0])).starts_with("\"N\"=hex(1):"));
        assert_eq!(reg_value_line("N", &value(3, &[])), "\"N\"=hex:");
        assert_eq!(reg_value_line("N", &value(11, &[1, 2])), "\"N\"=hex(b):01,02");
        let long = reg_value_line("Binary", &value(3, &[0xab; 100]));
        assert!(long.lines().all(|l| l.len() <= 80));
        assert_eq!(long.matches("ab").count(), 100);
        assert_eq!(reg_full("HKCU\\Software\\X").as_deref(), Some("HKEY_CURRENT_USER\\Software\\X"));
        assert_eq!(reg_full("hklm").as_deref(), Some("HKEY_LOCAL_MACHINE"));
        assert_eq!(reg_full("XYZ\\a"), None);
        assert_eq!(reg_full("HKCU\\a\r\n[-HKEY_LOCAL_MACHINE\\SOFTWARE]"), None);
    }

    #[test]
    fn exe_extraction() {
        let item = |k: &str, v: &str| {
            let mut it = SysItem::new("services", "x");
            it.set(k, v);
            it
        };
        let win = win::windows_dir();
        assert_eq!(extract_exe(&item("Executable", "\"C:\\Program Files\\A\\a.exe\" -k")).as_deref(), Some("C:\\Program Files\\A\\a.exe"));
        assert_eq!(extract_exe(&item("Command", "C:\\Program Files\\A\\a.EXE -k")).as_deref(), Some("C:\\Program Files\\A\\a.EXE"));
        assert_eq!(extract_exe(&item("File", "\\SystemRoot\\System32\\drivers\\x.sys")), Some(format!("{}\\System32\\drivers\\x.sys", win)));
        assert_eq!(extract_exe(&item("File", "\\??\\C:\\x\\y.sys")).as_deref(), Some("C:\\x\\y.sys"));
        assert_eq!(extract_exe(&item("File", "system32\\DRIVERS\\z.sys")), Some(format!("{}\\system32\\DRIVERS\\z.sys", win)));
        assert_eq!(extract_exe(&item("Actions", "\"\" x")), None);
        assert_eq!(extract_exe(&item("Value", ".exe")), None);
        assert_eq!(extract_exe(&item("Name", "C:\\a.exe")), None);
        assert_eq!(extract_exe(&item("Target", "été\\a.dll,Entry")).as_deref(), Some("été\\a.dll"));
    }

    #[test]
    fn wmi_lines() {
        assert_eq!(
            binding_filter_name("\\\\.\\root\\subscription:__EventFilter.Name=\\\"Evil\\\" -> X.Name=\\\"C\\\""),
            Some("Evil")
        );
        assert_eq!(binding_filter_name("__EventFilter.Name=\"F\" -> C.Name=\"G\""), Some("F"));
        assert_eq!(binding_filter_name("no name here"), None);
        assert!(wmi_removal("garbage\r\nWrite-Host x").starts_with("# Could not parse WMI item garbage  Write-Host"));
        assert!(wmi_removal("__EventFilter: F").contains("-ClassName '__EventFilter' | Where-Object { $_.Name -eq 'F' }"));
    }

    #[test]
    fn account_lines() {
        let user = |name: &str| {
            let mut it = SysItem::new("accounts", format!("User: {}", name));
            it.set("SID", "S-1-5-21-1-2-3-1001");
            it
        };
        let mut u = Undo::new();
        let mut added = Change::new("accounts", ChangeKind::Added, "User: eve");
        added.new_item = Some(user("eve"));
        u.account(&added);
        let mut group = Change::new("accounts", ChangeKind::Modified, "Group: Administrators");
        let mut g = SysItem::new("accounts", "Group: Administrators");
        g.set("SID", "S-1-5-32-544");
        group.new_item = Some(g);
        group.props.push(PropDiff { name: "Members".into(), before: "Administrator, bob".into(), after: "Administrator, eve".into() });
        u.account(&group);
        let mut renamed = Change::new("accounts", ChangeKind::Modified, "User: robert");
        renamed.old_path = "User: bob".into();
        renamed.new_item = Some(user("robert"));
        renamed.props.push(PropDiff { name: "Enabled".into(), before: "no".into(), after: "yes".into() });
        u.account(&renamed);
        let lines = u.accounts.lines.join("\n");
        assert!(lines.contains("{ Disable-LocalUser -SID 'S-1-5-21-1-2-3-1001' }"));
        assert!(lines.contains("{ Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member 'eve' }"));
        assert!(lines.contains("{ Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'bob' }"));
        assert!(lines.ends_with("{ Rename-LocalUser -SID 'S-1-5-21-1-2-3-1001' -NewName 'bob' }"));
        assert_eq!(u.accounts.lines.len(), 5);
    }

    #[test]
    fn security_policy_lines() {
        let change = |path: &str, props: &[(&str, &str, &str)]| {
            let mut c = Change::new("secpolicy", ChangeKind::Modified, path);
            let mut it = SysItem::new("secpolicy", path);
            it.set("GUID", "{0CCE9215-69AE-11D9-BED3-505054503030}");
            c.old_item = Some(it.clone());
            c.new_item = Some(it);
            for (name, before, after) in props {
                c.props.push(PropDiff { name: (*name).into(), before: (*before).into(), after: (*after).into() });
            }
            c
        };
        let mut u = Undo::new();
        u.security_policy(&change(
            "Password policy",
            &[
                ("Minimum password length", "8 characters", "0 characters"),
                ("Maximum password age", "never expires", "42 days"),
                ("Password must meet complexity requirements", "Enabled", "Disabled"),
            ],
        ));
        u.security_policy(&change(
            "Account lockout policy",
            &[
                ("Account lockout threshold", "10 invalid logon attempts", "0 invalid logon attempts (accounts are never locked out)"),
                ("Account lockout duration", "until an administrator unlocks the account", "10 minutes"),
                ("Reset account lockout counter after", "1 minute", "10 minutes"),
            ],
        ));
        u.security_policy(&change("Audit: Logon", &[("Setting", "Success", "No Auditing")]));
        u.security_policy(&change("User right: Debug programs", &[("Granted to", "Administrators", "Administrators, bob")]));
        let lines = u.secpolicy.lines.join("\n");
        assert!(lines.contains("& net.exe accounts /minpwlen:8 /maxpwage:unlimited\r\n"), "{}", lines);
        assert!(lines.contains("& net.exe accounts /lockoutthreshold:10 /lockoutwindow:1\r\n"), "{}", lines);
        assert!(lines.contains("& auditpol.exe /set /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable /failure:disable\r\n"), "{}", lines);
        assert_eq!(u.secpolicy.lines.len(), 3);
        // Complexity, lockout duration, user right
        assert_eq!(u.manual.len(), 3, "{:?}", u.manual);
    }

    #[test]
    fn protected_paths() {
        assert!(is_protected("C:\\"));
        assert!(is_protected("C:"));
        assert!(is_protected(""));
        assert!(is_protected(win::windows_dir()));
        if let Ok(p) = std::env::var("USERPROFILE") {
            assert!(is_protected(&p));
            assert!(is_protected(path_parent(&p)));
            assert!(!is_protected(&format!("{}\\SomeNewFolder\\x", p)));
        }
    }
}
