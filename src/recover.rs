//! Where a deleted or changed file can be found again: the Recycle Bin, the shadow copies of its
//! drive (restore points, and the one DeltaScope can make with a snapshot), and the copies the live
//! monitor keeps. A comparison notes it on the change; the undo script brings the file back from it.

use std::collections::HashMap;

use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesExW, GetFileExInfoStandard, WIN32_FILE_ATTRIBUTE_DATA};

use crate::model::{fold_path, path_file_name, Change, ChangeKind, CompareResult, ScanProgress, ShadowCopy, RECOVERY, RECOVERY_COPY};
use crate::scan::system::{wmi_connect, wmi_query, wmi_str, ComGuard};
use crate::{text, win};

/// Files and folders looked for in shadow copies, at most (each look is a disk access per copy).
const MAX_SHADOW_LOOKUPS: usize = 2000;

/// A file or folder in a Recycle Bin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binned {
    /// Where it was.
    pub original: String,
    /// Its contents, in the Recycle Bin ("X:\$Recycle.Bin\<user>\$R…").
    pub stored: String,
    /// What Windows knows about it ("$I…": where it was, when it was deleted).
    pub index: String,
    /// FILETIME
    pub deleted: u64,
    pub size: u64,
}

/// Where the file was, its size and when it was deleted, from a "$I" file of the Recycle Bin
/// (version 1 until Windows 8.1, version 2 since Windows 10).
pub fn parse_index(b: &[u8]) -> Option<(String, u64, u64)> {
    let u64_at = |o: usize| b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap()));
    let version = u64_at(0)?;
    let size = u64_at(8)?;
    let deleted = u64_at(16)?;
    let units = |s: &[u8]| -> String {
        let u: Vec<u16> = s.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&c| c != 0).collect();
        String::from_utf16_lossy(&u)
    };
    let path = match version {
        1 => units(b.get(24..24 + 520)?),
        2 => {
            let n = u32::from_le_bytes(b.get(24..28)?.try_into().unwrap()) as usize;
            units(b.get(28..28 + n.checked_mul(2)?)?)
        }
        _ => return None,
    };
    (!path.is_empty()).then_some((path, size, deleted))
}

/// What the Recycle Bins of the local drives hold: the current user's, and every user's when
/// DeltaScope runs as administrator.
pub fn recycle_bin() -> Vec<Binned> {
    let mut out = Vec::new();
    for root in win::fixed_drives() {
        let bin = format!(r"{}$Recycle.Bin", root);
        let Ok(users) = std::fs::read_dir(&bin) else { continue };
        for user in users.flatten() {
            let Ok(items) = std::fs::read_dir(user.path()) else { continue };
            for item in items.flatten() {
                let name = item.file_name().to_string_lossy().to_string();
                let Some(tail) = name.strip_prefix("$I") else { continue };
                let index = item.path();
                let Ok(data) = std::fs::read(&index) else { continue };
                let Some((original, size, deleted)) = parse_index(&data) else { continue };
                let stored = user.path().join(format!("$R{}", tail));
                if stored.symlink_metadata().is_err() {
                    continue;
                }
                out.push(Binned {
                    original,
                    stored: stored.to_string_lossy().to_string(),
                    index: index.to_string_lossy().to_string(),
                    deleted,
                    size,
                });
            }
        }
    }
    out
}

/// The shadow copies Windows keeps (as administrator), newest first.
pub fn shadow_copies() -> Vec<ShadowCopy> {
    if !win::is_admin() {
        return Vec::new();
    }
    let mut v: Vec<ShadowCopy> = crate::scan::traces::shadow_copies()
        .into_iter()
        .filter_map(|it| {
            Some(ShadowCopy {
                volume: it.get("Volume")?.to_string(),
                id: it.key.clone(),
                device: it.get("Device object")?.to_string(),
                created: it.get("Created").unwrap_or("").to_string(),
            })
        })
        .filter(|s| s.volume.len() == 2 && s.device.starts_with(r"\\?\GLOBALROOT\"))
        .collect();
    v.sort_by(|a, b| b.created.cmp(&a.created));
    v
}

/// What Win32_ShadowCopy.Create answers when it fails.
fn create_error(code: u32) -> &'static str {
    match code {
        1 => "access denied",
        2 => "invalid argument",
        3 => "the drive was not found",
        4 => "the drive does not support shadow copies",
        5 => "this kind of shadow copy is not supported",
        6 => "not enough space for shadow copies on the drive",
        7 => "the drive is in use",
        8 => "the drive already has as many shadow copies as Windows allows",
        9 => "another shadow copy is being made",
        10 => "the shadow copy provider refused",
        11 => "no shadow copy provider is registered",
        12 => "the shadow copy provider failed",
        _ => "unknown error",
    }
}

/// Makes a shadow copy of a drive ("C:"), as administrator. Windows keeps it until it is deleted
/// (with its snapshot) or until it needs the space for newer ones.
pub fn create_shadow(volume: &str) -> Result<ShadowCopy, String> {
    use windows::core::{w, BSTR};
    use windows::Win32::System::Variant::VARIANT;
    use windows::Win32::System::Wmi::{IWbemClassObject, IWbemContext, WBEM_FLAG_RETURN_WBEM_COMPLETE, WBEM_GENERIC_FLAG_TYPE};
    if !win::is_admin() {
        return Err("only administrators can make shadow copies".into());
    }
    let _com = ComGuard::new();
    let fail = |e: windows::core::Error| e.message().trim_end_matches(['.', '\r', '\n']).to_string();
    unsafe {
        let svc = wmi_connect(r"ROOT\CIMV2").map_err(fail)?;
        let class = BSTR::from("Win32_ShadowCopy");
        let mut def: Option<IWbemClassObject> = None;
        svc.GetObject(&class, WBEM_FLAG_RETURN_WBEM_COMPLETE, None::<&IWbemContext>, Some(&mut def), None).map_err(fail)?;
        let def = def.ok_or("WMI did not answer")?;
        let mut sig: Option<IWbemClassObject> = None;
        def.GetMethod(w!("Create"), 0, &mut sig, std::ptr::null_mut()).map_err(fail)?;
        let input = sig.ok_or("WMI did not answer")?.SpawnInstance(0).map_err(fail)?;
        let root = VARIANT::from(BSTR::from(format!("{}\\", volume.trim_end_matches('\\'))));
        input.Put(w!("Volume"), 0, &root, 0).map_err(fail)?;
        let context = VARIANT::from(BSTR::from("ClientAccessible"));
        input.Put(w!("Context"), 0, &context, 0).map_err(fail)?;
        let mut out: Option<IWbemClassObject> = None;
        svc.ExecMethod(&class, &BSTR::from("Create"), WBEM_GENERIC_FLAG_TYPE(0), None::<&IWbemContext>, &input, Some(&mut out), None)
            .map_err(fail)?;
        let out = out.ok_or("WMI did not answer")?;
        let code = wmi_str(&out, "ReturnValue").and_then(|s| s.trim().parse::<u32>().ok()).unwrap_or(13);
        if code != 0 {
            return Err(create_error(code).into());
        }
        let id = wmi_str(&out, "ShadowID").filter(|s| !s.trim().is_empty()).ok_or("WMI did not answer")?;
        let mut s = ShadowCopy { volume: volume.trim_end_matches('\\').to_uppercase(), id: id.trim().to_string(), ..Default::default() };
        let rows = wmi_query(&svc, &format!("SELECT DeviceObject, InstallDate FROM Win32_ShadowCopy WHERE ID='{}'", s.id));
        if let Some(o) = rows.first() {
            s.device = wmi_str(o, "DeviceObject").unwrap_or_default();
            s.created = wmi_str(o, "InstallDate").map(|t| cim_time(&t)).unwrap_or_default();
        }
        if s.device.is_empty() {
            return Err("the new shadow copy cannot be found".into());
        }
        Ok(s)
    }
}

/// "20261217190005.123456+060" as "2026-12-17 19:00:05".
fn cim_time(t: &str) -> String {
    let d = |r: std::ops::Range<usize>| t.get(r).unwrap_or("");
    if t.len() < 14 || !t.as_bytes()[..14].iter().all(u8::is_ascii_digit) {
        return t.to_string();
    }
    format!("{}-{}-{} {}:{}:{}", d(0..4), d(4..6), d(6..8), d(8..10), d(10..12), d(12..14))
}

/// Deletes a shadow copy made with a snapshot, as administrator. Ok when it no longer exists.
pub fn delete_shadow(id: &str) -> Result<(), String> {
    use windows::core::BSTR;
    use windows::Win32::System::Wmi::{IWbemContext, WBEM_E_NOT_FOUND, WBEM_GENERIC_FLAG_TYPE};
    if !win::is_admin() {
        return Err("only administrators can delete shadow copies".into());
    }
    if !id.starts_with('{') || !id.ends_with('}') || id.contains('\'') {
        return Err("not a shadow copy ID".into());
    }
    let _com = ComGuard::new();
    unsafe {
        let svc = wmi_connect(r"ROOT\CIMV2").map_err(|e| e.message().to_string())?;
        match svc.DeleteInstance(&BSTR::from(format!("Win32_ShadowCopy.ID='{}'", id)), WBEM_GENERIC_FLAG_TYPE(0), None::<&IWbemContext>, None) {
            Ok(()) => Ok(()),
            Err(e) if e.code().0 == WBEM_E_NOT_FOUND.0 => Ok(()),
            Err(e) => Err(e.message().trim_end_matches(['.', '\r', '\n']).to_string()),
        }
    }
}

/// The list of shadow copies made with snapshots: "ID<tab>snapshot file" lines.
fn shadow_list() -> std::path::PathBuf {
    crate::settings::data_dir().join("shadow-copies.txt")
}

fn read_shadow_list() -> Vec<(String, String)> {
    std::fs::read_to_string(shadow_list())
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(id, snap)| (id.trim().to_string(), snap.trim().to_string()))
        .filter(|(id, snap)| !id.is_empty() && !snap.is_empty())
        .collect()
}

fn write_shadow_list(list: &[(String, String)]) {
    let text: String = list.iter().map(|(id, snap)| format!("{}\t{}\r\n", id, snap)).collect();
    let _ = std::fs::write(shadow_list(), text);
}

/// How many of these snapshots have shadow copies made with them.
pub fn snapshots_with_shadows(snapshots: &[String]) -> usize {
    let list = read_shadow_list();
    snapshots.iter().filter(|s| list.iter().any(|(_, snap)| snap.eq_ignore_ascii_case(s))).count()
}

/// Notes the shadow copies made with a snapshot, so that they are deleted with it.
pub fn remember_shadows(snapshot: &str, shadows: &[ShadowCopy]) {
    if shadows.is_empty() {
        return;
    }
    let mut list = read_shadow_list();
    list.extend(shadows.iter().map(|s| (s.id.clone(), snapshot.to_string())));
    write_shadow_list(&list);
}

/// Deletes the shadow copies made with snapshots that no longer exist (as administrator; without
/// administrator rights it does nothing). Returns how many were deleted.
pub fn forget_orphan_shadows() -> usize {
    if !win::is_admin() {
        return 0;
    }
    let list = read_shadow_list();
    if list.is_empty() {
        return 0;
    }
    let (gone, kept): (Vec<_>, Vec<_>) = list.into_iter().partition(|(_, snap)| !std::path::Path::new(snap).exists());
    let mut left = kept;
    let mut deleted = 0;
    for (id, snap) in gone {
        match delete_shadow(&id) {
            Ok(()) => deleted += 1,
            Err(_) => left.push((id, snap)),
        }
    }
    write_shadow_list(&left);
    deleted
}

/// Shadow copies made with a snapshot, for the drives of these folders: local NTFS drives only.
pub fn create_shadows(roots: &[String], p: &ScanProgress) -> (Vec<ShadowCopy>, Vec<String>) {
    let mut volumes: Vec<String> = roots.iter().filter_map(|r| r.get(..2)).filter(|v| v.ends_with(':')).map(str::to_uppercase).collect();
    volumes.sort();
    volumes.dedup();
    let (mut made, mut warnings) = (Vec::new(), Vec::new());
    for v in volumes {
        let letter = v.chars().next().unwrap_or('C');
        if !crate::scan::mft::is_local_ntfs(letter) || p.cancelled() {
            continue;
        }
        match create_shadow(&v) {
            Ok(s) => made.push(s),
            Err(e) => warnings.push(format!(
                "No shadow copy of {} was made ({}): its deleted and changed files can be brought back only from the Recycle Bin or restore points.",
                v, e
            )),
        }
    }
    (made, warnings)
}

/// (size, last write FILETIME, is a folder) of a path, when it exists.
fn stat(path: &str) -> Option<(u64, u64, bool)> {
    let w = win::wide(path);
    let mut d: WIN32_FILE_ATTRIBUTE_DATA = unsafe { std::mem::zeroed() };
    if unsafe { GetFileAttributesExW(w.as_ptr(), GetFileExInfoStandard, (&mut d as *mut WIN32_FILE_ATTRIBUTE_DATA).cast()) } == 0 {
        return None;
    }
    let size = ((d.nFileSizeHigh as u64) << 32) | d.nFileSizeLow as u64;
    let mtime = ((d.ftLastWriteTime.dwHighDateTime as u64) << 32) | d.ftLastWriteTime.dwLowDateTime as u64;
    Some((size, mtime, d.dwFileAttributes & 0x10 != 0))
}

/// The same path inside a shadow copy of its drive.
pub fn in_shadow(s: &ShadowCopy, path: &str) -> Option<String> {
    let rest = path.get(2..)?;
    path.get(..2).filter(|v| v.eq_ignore_ascii_case(&s.volume))?;
    Some(format!("{}{}", s.device, rest))
}

fn note(c: &mut Change, from: String, copy: String) {
    c.info.push((RECOVERY.to_string(), from));
    c.info.push((RECOVERY_COPY.to_string(), copy));
}

/// Notes on each deleted or changed file where it can be found again. `own` are the shadow copies
/// made with the first snapshot, looked in first.
pub fn annotate(res: &mut CompareResult, own: &[ShadowCopy], p: &ScanProgress) {
    let wanted = |c: &Change| {
        c.category == "files"
            && c.old_path.is_empty()
            && (c.kind == ChangeKind::Deleted || (c.kind == ChangeKind::Modified && !c.is_dir))
            && c.info.iter().all(|(k, _)| k != RECOVERY_COPY)
    };
    if !res.changes.iter().any(wanted) {
        return;
    }
    p.set_phase("Looking for copies of deleted files…");
    let bin = recycle_bin();
    let by_path: HashMap<String, &Binned> = bin.iter().map(|b| (fold_path(&b.original), b)).collect();
    let mut found = 0u64;
    for c in res.changes.iter_mut().filter(|c| wanted(c) && c.kind == ChangeKind::Deleted) {
        let Some(b) = by_path.get(&fold_path(&c.path)) else { continue };
        if !c.is_dir && c.old_file.as_ref().is_some_and(|f| f.size != b.size) {
            continue;
        }
        note(c, format!("the Recycle Bin (deleted on {})", text::filetime(b.deleted)), b.stored.clone());
        found += 1;
    }

    // Copies kept by the live monitor: the version of the first snapshot
    let kept = crate::vault::kept();
    if !kept.is_empty() {
        for c in res.changes.iter_mut().filter(|c| wanted(c)) {
            let Some(f) = c.old_file.as_ref().filter(|_| !c.is_dir) else { continue };
            if let Some(k) = crate::vault::find_in(&kept, &c.path, Some((f.size, f.mtime))) {
                note(c, format!("a copy kept by DeltaScope's live monitor (made on {})", text::filetime(k.time)), k.copy_path());
                found += 1;
            }
        }
    }

    let mut shadows: Vec<ShadowCopy> = own.to_vec();
    shadows.extend(shadow_copies().into_iter().filter(|s| !own.iter().any(|o| o.device == s.device)));
    if !shadows.is_empty() {
        for c in res.changes.iter_mut().filter(|c| wanted(c) && !c.noise).take(MAX_SHADOW_LOOKUPS) {
            if p.cancelled() {
                break;
            }
            for s in &shadows {
                let Some(copy) = in_shadow(s, &c.path) else { continue };
                let Some((size, mtime, dir)) = stat(&copy) else { continue };
                // The version of the first snapshot: same size and date
                let same = match &c.old_file {
                    Some(f) if !c.is_dir => !dir && f.size == size && f.mtime == mtime,
                    _ => dir == c.is_dir,
                };
                if same {
                    note(c, format!("the shadow copy of {} made on {}", s.volume, s.created), copy);
                    found += 1;
                    break;
                }
            }
        }
    }
    if found > 0 {
        res.warnings.push(format!(
            "{} deleted or changed can be brought back from a copy (Recycle Bin, shadow copy): see each change, or let the undo script restore {}.",
            text::plural(found, "file or folder"),
            if found == 1 { "it" } else { "them" }
        ));
    }
}

/// An earlier version of a changed file, to show what changed in it: (path of the copy, where it
/// comes from). The copy a comparison noted (shadow copy, kept copy), else the newest copy the
/// live monitor kept of another version than the one on the disk.
pub fn earlier_version(c: &Change) -> Option<(String, String)> {
    if c.category != "files" || c.is_dir || c.kind != ChangeKind::Modified {
        return None;
    }
    let info = |k: &str| c.info.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    if let (Some(copy), Some(from)) = (info(RECOVERY_COPY), info(RECOVERY)) {
        return Some((copy, from));
    }
    use std::os::windows::fs::MetadataExt;
    let now = std::fs::metadata(&c.path).ok()?;
    let k = crate::vault::earlier_version(&c.path, (now.len(), now.last_write_time()))?;
    Some((k.copy_path(), format!("a copy kept by DeltaScope's live monitor (made on {})", text::filetime(k.time))))
}

/// Where a file comes back: its own path, or next to it with "(restored)" in its name when
/// something is there again.
fn free_target(path: &str) -> String {
    if std::path::Path::new(path).symlink_metadata().is_err() {
        return path.to_string();
    }
    let p = std::path::Path::new(path);
    let stem = p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let ext = p.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    let parent = crate::model::path_parent(path);
    (1..1000)
        .map(|i| if i == 1 { format!("{}\\{} (restored){}", parent, stem, ext) } else { format!("{}\\{} (restored {}){}", parent, stem, i, ext) })
        .find(|t| std::path::Path::new(t).symlink_metadata().is_err())
        .unwrap_or_else(|| format!("{}\\{} (restored {}){}", parent, stem, win::filetime_now(), ext))
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    if from.is_dir() {
        std::fs::create_dir_all(to)?;
        for e in std::fs::read_dir(from)? {
            let e = e?;
            copy_tree(&e.path(), &to.join(e.file_name()))?;
        }
        Ok(())
    } else {
        std::fs::copy(from, to).map(|_| ())
    }
}

/// Brings a deleted or changed file or folder back from the copy noted on the change. Never
/// replaces what is there now. Returns where it was put.
pub fn bring_back(c: &Change) -> Result<String, String> {
    let copy = c.info.iter().find(|(k, _)| k == RECOVERY_COPY).map(|(_, v)| v.clone()).ok_or("No copy of it is known.")?;
    if std::path::Path::new(&copy).symlink_metadata().is_err() {
        return Err(format!("The copy is no longer there: {}", copy));
    }
    let target = free_target(&c.path);
    std::fs::create_dir_all(crate::model::path_parent(&target)).map_err(|e| format!("Cannot create {}: {}", crate::model::path_parent(&target), e))?;
    let name = path_file_name(&copy);
    let in_bin = name.starts_with("$R") && copy.to_ascii_uppercase().contains("\\$RECYCLE.BIN\\");
    if in_bin {
        // Like Explorer's "Restore": out of the Recycle Bin, with what Windows knew about it
        std::fs::rename(&copy, &target).map_err(|e| format!("Cannot move it out of the Recycle Bin: {}", e))?;
        let index = format!("{}\\$I{}", crate::model::path_parent(&copy), &name[2..]);
        let _ = std::fs::remove_file(index);
    } else {
        copy_tree(std::path::Path::new(&copy), std::path::Path::new(&target)).map_err(|e| format!("Cannot copy it back: {}", e))?;
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn index_files() {
        // Windows 10 and later
        let mut b = Vec::new();
        b.extend_from_slice(&2u64.to_le_bytes());
        b.extend_from_slice(&1234u64.to_le_bytes());
        b.extend_from_slice(&133_000_000_000_000_000u64.to_le_bytes());
        let path = r"C:\Users\Test\Documents\été.txt";
        b.extend_from_slice(&((path.encode_utf16().count() + 1) as u32).to_le_bytes());
        b.extend_from_slice(&utf16(path));
        assert_eq!(parse_index(&b), Some((path.to_string(), 1234, 133_000_000_000_000_000)));
        // Windows 7 and 8: the path in 260 characters
        let mut b = Vec::new();
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&5u64.to_le_bytes());
        b.extend_from_slice(&7u64.to_le_bytes());
        let mut p = utf16(r"D:\a.txt");
        p.resize(520, 0);
        b.extend_from_slice(&p);
        assert_eq!(parse_index(&b), Some((r"D:\a.txt".to_string(), 5, 7)));
        // Damaged
        assert_eq!(parse_index(&b[..30]), None);
        assert_eq!(parse_index(&[3u8; 40]), None);
    }

    #[test]
    fn shadow_paths() {
        let s = ShadowCopy {
            volume: "C:".into(),
            device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3".into(),
            ..Default::default()
        };
        assert_eq!(
            in_shadow(&s, r"c:\Users\x\a.txt").as_deref(),
            Some(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Users\x\a.txt")
        );
        assert_eq!(in_shadow(&s, r"D:\a.txt"), None);
        assert_eq!(cim_time("20261217190005.123456+060"), "2026-12-17 19:00:05");
    }

    #[test]
    fn brings_back_without_replacing() {
        let dir = std::env::temp_dir().join(format!("deltascope-bring-back-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("kept")).unwrap();
        let copy = dir.join("kept").join("report.docx.kept");
        std::fs::write(&copy, b"old version").unwrap();
        let path = dir.join("docs").join("report.docx").to_string_lossy().to_string();
        let mut c = Change::new("files", ChangeKind::Deleted, &path);
        c.info.push((RECOVERY.into(), "a copy".into()));
        c.info.push((RECOVERY_COPY.into(), copy.to_string_lossy().to_string()));
        assert_eq!(bring_back(&c).unwrap(), path);
        assert_eq!(std::fs::read(&path).unwrap(), b"old version");
        // There again: put next to it
        let again = bring_back(&c).unwrap();
        assert!(again.ends_with(r"\report (restored).docx"), "{}", again);
        assert_eq!(std::fs::read(&path).unwrap(), b"old version");
        assert!(copy.exists(), "a kept copy stays");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The current user's Recycle Bin can be read.
    #[test]
    fn reads_the_recycle_bin() {
        let items = recycle_bin();
        assert!(items.iter().all(|b| b.original.len() > 2 && b.stored.contains("$R")));
        println!("{} items in the Recycle Bins", items.len());
    }
}
