//! Takes snapshots: files, registry and system items are scanned at the same time, each on its
//! own threads, and streamed to disk as they are read.

pub mod accounts;
pub mod amcache;
pub mod autoruns;
pub mod bits;
pub mod cfb;
pub mod crashes;
pub mod credentials;
pub mod devices;
pub mod erased;
pub mod events;
pub mod exec_traces;
pub mod executed;
pub mod files;
pub mod filters;
pub mod hidden;
pub mod identity;
pub mod important_events;
pub mod jumplist;
pub mod locked;
pub mod memdump;
pub mod memory;
pub mod mft;
pub mod policies;
pub mod protection;
pub mod recent;
pub mod registry;
pub mod secpolicy;
pub mod shellbags;
pub mod shelllink;
pub mod srum;
pub mod system;
pub mod traces;
pub mod trust;
pub mod wsl;

use std::fs;
use std::sync::atomic::Ordering;
use std::time::Instant;

use crate::model::{is_under, path_cmp, volume_root_len, ScanProgress, SecurityTable, SnapshotHeader, SysItem};
use crate::rules;
use crate::snapshot::{self, SectionWriter};
use crate::win;

pub const CANCELLED: &str = "Cancelled";

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub name: String,
    /// Folders or drives to scan. Empty: no files.
    pub file_roots: Vec<String>,
    /// Folders left out (DeltaScope's own snapshot folder is always added by the caller).
    pub exclude: Vec<String>,
    pub registry: bool,
    /// Empty: registry::default_roots().
    pub reg_roots: Vec<String>,
    pub system: bool,
    /// Read the NTFS master file table directly when running as administrator (much faster).
    pub prefer_mft: bool,
    pub output_dir: String,
    /// Exact output file, instead of a name made from the date and the snapshot name.
    pub output_file: Option<String>,
    /// Also make a shadow copy of each scanned drive (administrators only), to bring deleted and
    /// changed files back from.
    pub shadow_copy: bool,
    /// Also read the persistence files of the WSL distributions (starts them).
    pub wsl_files: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            name: default_name(),
            file_roots: fixed_drives(),
            exclude: Vec::new(),
            registry: true,
            reg_roots: Vec::new(),
            system: true,
            prefer_mft: true,
            output_dir: String::new(),
            output_file: None,
            shadow_copy: false,
            wsl_files: false,
        }
    }
}

/// The root folders of the fixed drives ("C:\", "D:\"...), or the system drive if none is found.
pub fn fixed_drives() -> Vec<String> {
    let v = win::fixed_drives();
    if v.is_empty() {
        vec![system_drive()]
    } else {
        v
    }
}

/// "C:\"
pub fn system_drive() -> String {
    let w = win::windows_dir();
    if w.len() >= 2 && w.as_bytes()[1] == b':' {
        format!("{}\\", &w[..2])
    } else {
        r"C:\".into()
    }
}

/// "Snapshot 2026-12-17 14:05"
pub fn default_name() -> String {
    let t = win::format_filetime(win::filetime_now());
    format!("Snapshot {}", t.get(..16).unwrap_or(&t))
}

/// A name usable in a file name.
pub fn safe_file_name(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| if c.is_control() || "<>:\"/\\|?*".contains(c) { '_' } else { c })
        .collect();
    out = out.trim().trim_end_matches('.').to_string();
    if out.chars().count() > 80 {
        out = out.chars().take(80).collect();
    }
    if out.is_empty() {
        "Snapshot".into()
    } else {
        out
    }
}

/// Absolute paths, drive roots as "C:\" and volume roots as "\\?\Volume{…}\", others without a
/// trailing backslash; sorted, without duplicates and without roots nested in other roots.
pub fn normalize_file_roots(roots: &[String]) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for r in roots {
        let mut s = win::expand_env(r.trim().trim_matches('"'));
        if s.is_empty() {
            continue;
        }
        // A volume without a drive letter: its root keeps the backslash that makes it a folder
        if let Some(n) = volume_root_len(&s) {
            let rest = s[n.min(s.len())..].trim_end_matches('\\');
            let mut root = s[..n - 1].to_string();
            root.push('\\');
            root.push_str(rest);
            v.push(root);
            continue;
        }
        if s.len() == 2 && s.as_bytes()[1] == b':' {
            s.push('\\');
        }
        if let Ok(abs) = std::path::absolute(&s) {
            s = abs.to_string_lossy().to_string();
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if !rest.starts_with("UNC\\") {
                s = rest.to_string();
            }
        }
        if s.len() > 3 {
            s = s.trim_end_matches('\\').to_string();
        }
        if s.len() >= 2 && s.as_bytes()[1] == b':' {
            // Upper-case drive letter
            let mut c = s.chars();
            let d = c.next().unwrap().to_ascii_uppercase();
            s = format!("{}{}", d, c.as_str());
        }
        v.push(s);
    }
    v.sort_by(|a, b| path_cmp(a, b));
    let mut out: Vec<String> = Vec::new();
    for r in v {
        if !out.iter().any(|o| is_under(&r, o)) {
            out.push(r);
        }
    }
    out
}

fn cleanup(parts: &[String]) {
    for p in parts {
        let _ = fs::remove_file(p);
    }
}

/// Takes a snapshot and returns the path of the saved file.
pub fn take_snapshot(o: &ScanOptions, p: &ScanProgress) -> Result<String, String> {
    let t0 = Instant::now();
    let created = win::filetime_now();
    let final_path = match &o.output_file {
        Some(f) => f.clone(),
        None => {
            fs::create_dir_all(&o.output_dir).map_err(|e| format!("Cannot create {}: {}", o.output_dir, e))?;
            format!(
                "{}\\{} - {}.dsnap",
                o.output_dir.trim_end_matches('\\'),
                win::format_filetime_compact(created),
                safe_file_name(&o.name)
            )
        }
    };
    if let Some(dir) = std::path::Path::new(&final_path).parent() {
        let _ = fs::create_dir_all(dir);
    }
    let parts: [String; 6] = [0, 1, 2, 3, 4, 5].map(|i| format!("{}.part{}", final_path, i));
    let file_roots = normalize_file_roots(&o.file_roots);
    let reg_roots: Vec<String> = if o.registry {
        let r: Vec<String> = if o.reg_roots.is_empty() {
            registry::default_roots()
        } else {
            o.reg_roots.clone()
        };
        registry::normalize_roots(&r)
    } else {
        Vec::new()
    };
    let mut exclude = o.exclude.clone();
    if let Some(dir) = std::path::Path::new(&final_path).parent() {
        exclude.push(dir.to_string_lossy().to_string());
    }
    let exclude = normalize_file_roots(&exclude);

    p.set_phase("Scanning…");
    struct Part {
        warnings: Vec<String>,
        count_a: u64,
        count_b: u64,
        method: String,
        journals: Vec<crate::model::VolumeJournal>,
        security: Vec<SecurityTable>,
    }
    let fail = |e: std::io::Error, p: &ScanProgress| -> String {
        p.cancel.store(true, Ordering::Relaxed);
        format!("Cannot write the snapshot: {}", e)
    };

    // The file and registry scans each open hundreds of thousands of handles: run at the same
    // time they slow each other down in the kernel (16 s instead of 1 s + 6 s for a whole PC).
    // The registry scan waits for the file scan; the light system scan runs alongside.
    let (files_done_tx, files_done_rx) = std::sync::mpsc::channel::<()>();
    let (rf, rr, rs, made) = std::thread::scope(|s| {
        // Shadow copies of the drives (optional), made while the files are read
        let hv = s.spawn(|| {
            if o.shadow_copy && !file_roots.is_empty() {
                crate::recover::create_shadows(&file_roots, p)
            } else {
                (Vec::new(), Vec::new())
            }
        });
        // Files
        let hf = s.spawn(|| -> Result<Part, String> {
            // Dropped when this scan ends, however it ends: releases the registry scan
            let _done = files_done_tx;
            let mut w = SectionWriter::create(&parts[0]).map_err(|e| fail(e, p))?;
            let (mut files, mut dirs) = (0u64, 0u64);
            let mut err: Option<std::io::Error> = None;
            let mut out = files::FileScanOutput::default();
            if !file_roots.is_empty() {
                out = files::scan_files(&file_roots, &exclude, o.prefer_mft, p, &mut |d| {
                    if err.is_some() {
                        return;
                    }
                    files += d.files.len() as u64;
                    dirs += 1;
                    if let Err(e) = w.dir(&d) {
                        err = Some(e);
                    }
                });
            }
            p.files_done.store(true, Ordering::Relaxed);
            if let Some(e) = err {
                return Err(fail(e, p));
            }
            w.finish().map_err(|e| fail(e, p))?;
            let mut wj = SectionWriter::create(&parts[3]).map_err(|e| fail(e, p))?;
            for j in &out.journal_writes {
                wj.journal(j).map_err(|e| fail(e, p))?;
            }
            wj.finish().map_err(|e| fail(e, p))?;
            Ok(Part {
                warnings: out.warnings,
                count_a: files,
                count_b: dirs,
                method: out.method,
                journals: out.journals,
                security: out.security,
            })
        });
        // Registry
        let hr = s.spawn(|| -> Result<Part, String> {
            let files_done = files_done_rx;
            let _ = files_done.recv();
            let mut w = SectionWriter::create(&parts[1]).map_err(|e| fail(e, p))?;
            let mut err: Option<std::io::Error> = None;
            let mut warnings = Vec::new();
            let mut security = Vec::new();
            if !reg_roots.is_empty() {
                let (w2, table) = registry::scan(&reg_roots, p, &mut |b| {
                    if err.is_none() {
                        if let Err(e) = w.blob(b) {
                            err = Some(e);
                        }
                    }
                });
                warnings = w2;
                security.push(table);
            }
            p.registry_done.store(true, Ordering::Relaxed);
            if let Some(e) = err {
                return Err(fail(e, p));
            }
            w.finish().map_err(|e| fail(e, p))?;
            Ok(Part {
                warnings,
                count_a: p.keys.load(Ordering::Relaxed),
                count_b: p.values.load(Ordering::Relaxed),
                method: String::new(),
                journals: Vec::new(),
                security,
            })
        });
        // System items
        let hs = s.spawn(|| -> Result<Part, String> {
            let mut w = SectionWriter::create(&parts[2]).map_err(|e| fail(e, p))?;
            let mut items: Vec<SysItem> = if o.system { wsl::with_files(o.wsl_files, || system::scan_system(p)) } else { Vec::new() };
            items.sort_by(|a, b| {
                rules::index_of(&a.category).cmp(&rules::index_of(&b.category)).then_with(|| path_cmp(&a.key, &b.key))
            });
            items.dedup_by(|a, b| a.category == b.category && a.key.eq_ignore_ascii_case(&b.key));
            for it in &items {
                w.sys(it).map_err(|e| fail(e, p))?;
            }
            w.finish().map_err(|e| fail(e, p))?;
            // The signatures, hashes and versions of their programs: the snapshot can then be
            // checked anywhere, even after the programs have changed
            let mut wp = SectionWriter::create(&parts[4]).map_err(|e| fail(e, p))?;
            if o.system {
                for f in crate::programs::record_in_background(&items, p) {
                    wp.program(&f).map_err(|e| fail(e, p))?;
                }
            }
            wp.finish().map_err(|e| fail(e, p))?;
            p.system_done.store(true, Ordering::Relaxed);
            Ok(Part {
                warnings: Vec::new(),
                count_a: items.len() as u64,
                count_b: 0,
                method: String::new(),
                journals: Vec::new(),
                security: Vec::new(),
            })
        });
        let rf = hf.join().unwrap_or_else(|_| Err("The file scan stopped unexpectedly".into()));
        let rr = hr.join().unwrap_or_else(|_| Err("The registry scan stopped unexpectedly".into()));
        let rs = hs.join().unwrap_or_else(|_| Err("The system scan stopped unexpectedly".into()));
        if !hv.is_finished() {
            p.set_phase("Waiting for the shadow copy of the drive…");
        }
        (rf, rr, rs, hv.join().unwrap_or_default())
    });
    let (shadows, shadow_warnings) = made;
    let forget_shadows = || {
        for s in &shadows {
            let _ = crate::recover::delete_shadow(&s.id);
        }
    };

    let (rf, rr, rs) = match (rf, rr, rs) {
        (Ok(a), Ok(b), Ok(c)) => (a, b, c),
        (a, b, c) => {
            cleanup(&parts);
            forget_shadows();
            for r in [a, b, c] {
                if let Err(e) = r {
                    if e != CANCELLED && !p.cancelled() || e.starts_with("Cannot write") {
                        return Err(e);
                    }
                }
            }
            return Err(CANCELLED.into());
        }
    };
    if p.cancelled() {
        cleanup(&parts);
        forget_shadows();
        return Err(CANCELLED.into());
    }

    p.set_phase("Saving…");
    let written = (|| {
        let mut w = SectionWriter::create(&parts[5])?;
        for t in rf.security.iter().chain(&rr.security) {
            w.security(t)?;
        }
        w.finish()
    })();
    if let Err(e) = written {
        cleanup(&parts);
        forget_shadows();
        return Err(format!("Cannot write the snapshot: {}", e));
    }
    let mut warnings = rf.warnings;
    warnings.extend(rr.warnings);
    warnings.extend(rs.warnings);
    warnings.extend(shadow_warnings);
    if !win::is_admin() {
        warnings.push(
            "Taken without administrator rights: some protected folders and registry keys could not be read.".into(),
        );
    }
    let h = SnapshotHeader {
        name: o.name.clone(),
        created,
        machine: win::computer_name(),
        user: win::user_name(),
        admin: win::is_admin(),
        os_version: win::os_description(),
        app_version: env!("CARGO_PKG_VERSION").into(),
        pre_release: false,
        has_files: !file_roots.is_empty(),
        has_registry: !reg_roots.is_empty(),
        has_system: o.system,
        efi_root: win::efi_partition().filter(|e| file_roots.iter().any(|r| crate::model::name_eq(r, e))).unwrap_or_default(),
        file_roots,
        reg_roots,
        file_count: rf.count_a,
        dir_count: rf.count_b,
        key_count: rr.count_a,
        value_count: rr.count_b,
        sys_count: rs.count_a,
        scan_ms: t0.elapsed().as_millis() as u64,
        file_method: rf.method,
        warnings,
        journals: rf.journals,
        shadows: shadows.clone(),
        file_path: String::new(),
        file_size: 0,
    };
    snapshot::commit(&final_path, &h, &parts).map_err(|e| {
        cleanup(&parts);
        forget_shadows();
        let _ = fs::remove_file(format!("{}.tmp", final_path));
        format!("Cannot save the snapshot: {}", e)
    })?;
    crate::recover::remember_shadows(&final_path, &shadows);
    Ok(final_path)
}

/// Security check of this PC as it is now (see compare::audit).
pub fn security_check(p: &ScanProgress, check_signatures: bool) -> Result<crate::model::CompareResult, String> {
    let t = Instant::now();
    p.set_phase("Reading system items…");
    let items = system::scan_system(p);
    if p.cancelled() {
        return Err(crate::compare::CANCELLED.into());
    }
    let header = SnapshotHeader {
        name: "Current state".into(),
        created: win::filetime_now(),
        machine: win::computer_name(),
        user: win::user_name(),
        admin: win::is_admin(),
        os_version: win::os_description(),
        app_version: env!("CARGO_PKG_VERSION").into(),
        has_system: true,
        sys_count: items.len() as u64,
        scan_ms: t.elapsed().as_millis() as u64,
        ..Default::default()
    };
    let mut r = crate::compare::audit(&items, header, p, check_signatures)?;
    r.elapsed_ms = t.elapsed().as_millis() as u64;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots() {
        let r = normalize_file_roots(&["c:".into(), r"C:\Windows\".into(), r"D:\Data\".into()]);
        assert_eq!(r, vec![r"C:\".to_string(), r"D:\Data".to_string()]);
        // Volumes without a drive letter, as their root or a folder of theirs
        let efi = r"\\?\Volume{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}\";
        let r = normalize_file_roots(&[
            efi[..efi.len() - 1].to_string(),
            format!(r"{}EFI\Microsoft\", efi),
            r"\\?\Volume{0a1b}\Data\\".into(),
            r"D:\".into(),
        ]);
        // A backslash sorts before any other character
        assert_eq!(r, vec![r"\\?\Volume{0a1b}\Data".to_string(), efi.to_string(), r"D:\".to_string()]);
        assert_eq!(normalize_file_roots(&[format!(r"{}EFI", efi)]), vec![format!(r"{}EFI", efi)]);
        assert_eq!(safe_file_name("a/b:c?"), "a_b_c_");
    }
}
