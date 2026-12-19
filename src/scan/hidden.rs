//! Files hidden from Windows: on the disk, but missing from the folder listings Windows gives to
//! programs. Rootkits hide their files this way: their driver filters what Windows lists, while
//! the master file table, read straight from the disk, still has them.
//!
//! Administrator rights are needed to read the disk. Only the Windows drive is read, and in it the
//! folders where malware settles: Windows and its drivers and tasks, the programs, ProgramData,
//! and the AppData, Temp, Downloads and Startup folders of every profile.

use std::collections::{HashMap, HashSet};

use rayon::prelude::*;

use super::mft::{self, MftEntry, MftVolume};
use crate::model::{path_combine, ScanProgress, SysItem, UNREADABLE};
use crate::{text, win};

pub const REASON: &str = "Windows does not list it, yet it is on the disk: rootkits hide their files this way";

/// Folders compared at most.
const MAX_FOLDERS: usize = 50_000;
/// Hidden entries reported at most.
const MAX_HIDDEN: usize = 500;

/// Every file and folder of the watched folders of the Windows drive that the master file table
/// has and Windows does not list.
pub fn hidden_files() -> Vec<SysItem> {
    if !win::is_admin() {
        return vec![not_read("administrator rights are needed to read the disk directly")];
    }
    let Some(letter) = win::windows_dir().chars().next().filter(char::is_ascii_alphabetic) else {
        return vec![not_read("the Windows drive is unknown")];
    };
    if !mft::is_local_ntfs(letter) {
        return vec![not_read("the Windows drive is not an NTFS drive")];
    }
    let vol = match mft::read_volume(letter, &ScanProgress::default(), &|| false) {
        Ok(v) => v,
        Err(e) => return vec![not_read(&format!("its master file table could not be read: {}", e))],
    };
    let folders = folders(&vol, letter);
    let candidates: Vec<(String, u32, MftEntry)> =
        folders.par_iter().flat_map_iter(|(path, dir)| unlisted(&vol, path, *dir)).collect();
    // Created, renamed or deleted since the table was read: listed again, then the record is read
    // again through NTFS
    let mut hidden: Vec<SysItem> = candidates
        .par_iter()
        .filter(|(path, dir, e)| {
            listing(path).is_some_and(|l| !l.contains(&e.name)) && mft::still_named(&vol.volume, e.record, e.seq, *dir, &e.name) == Some(true)
        })
        .map(|(path, _, e)| item(path, e))
        .collect();
    hidden.sort_by(|a, b| a.key.cmp(&b.key));
    hidden.truncate(MAX_HIDDEN);
    hidden
}

fn not_read(why: &str) -> SysItem {
    let mut it = SysItem::new("hidden", UNREADABLE);
    it.set("Reason", why);
    it
}

/// The folders compared, with their records: the watched folders, and their subfolders down to a
/// depth that depends on the folder.
fn folders(vol: &MftVolume, letter: char) -> Vec<(String, u32)> {
    let root = format!("{}:", letter.to_ascii_uppercase());
    let w = win::windows_dir();
    let mut targets: Vec<(String, u32)> = vec![
        (format!(r"{}\", root), 1),
        (w.to_string(), 1),
        (format!(r"{w}\System32"), 1),
        (format!(r"{w}\System32\drivers"), 2),
        (format!(r"{w}\System32\Tasks"), 8),
        (format!(r"{w}\System32\wbem"), 1),
        (format!(r"{w}\System32\WindowsPowerShell\v1.0"), 2),
        (format!(r"{w}\SysWOW64"), 1),
        (format!(r"{w}\Temp"), 2),
        (format!(r"{w}\Tasks"), 2),
        (format!(r"{root}\ProgramData"), 3),
        (format!(r"{root}\Program Files"), 2),
        (format!(r"{root}\Program Files (x86)"), 2),
        (format!(r"{root}\Program Files\Common Files"), 2),
        (format!(r"{root}\Users"), 2),
    ];
    if let Some(users) = vol.folder(&format!(r"{}\Users", root)) {
        for e in vol.folder_entries(users).into_iter().filter(|e| e.dir && !e.reparse) {
            let p = format!(r"{}\Users\{}", root, e.name);
            for (sub, depth) in [
                (r"AppData\Roaming", 3),
                (r"AppData\Local", 2),
                (r"AppData\LocalLow", 2),
                (r"AppData\Local\Temp", 2),
                (r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup", 1),
                ("Downloads", 2),
                ("Desktop", 2),
                ("Documents", 1),
            ] {
                targets.push((format!(r"{}\{}", p, sub), depth));
            }
        }
    }
    // Each folder once, at the greatest depth asked for
    let mut depth_of: HashMap<u32, u32> = HashMap::new();
    let mut out = Vec::new();
    let mut stack: Vec<(String, u32, u32)> = targets.into_iter().rev().filter_map(|(p, d)| vol.folder(&p).map(|r| (p, r, d))).collect();
    while let Some((path, rec, depth)) = stack.pop() {
        match depth_of.get(&rec) {
            Some(&done) if done >= depth => continue,
            Some(_) => {}
            None => out.push((path.clone(), rec)),
        }
        depth_of.insert(rec, depth);
        if out.len() >= MAX_FOLDERS {
            break;
        }
        if depth > 1 {
            for e in vol.folder_entries(rec).into_iter().filter(|e| e.dir && !e.reparse) {
                stack.push((path_combine(&path, &e.name), e.record, depth - 1));
            }
        }
    }
    out
}

/// The names Windows lists in a folder, exactly as stored. None when it cannot be listed.
fn listing(path: &str) -> Option<HashSet<String>> {
    let dir = if path.ends_with('\\') { path.to_string() } else { format!("{}\\", path) };
    let mut names = HashSet::new();
    for e in std::fs::read_dir(dir).ok()? {
        names.insert(e.ok()?.file_name().to_string_lossy().into_owned());
    }
    Some(names)
}

/// The entries of a folder that the table has and Windows does not list.
fn unlisted(vol: &MftVolume, path: &str, dir: u32) -> Vec<(String, u32, MftEntry)> {
    let Some(listed) = listing(path) else { return Vec::new() };
    vol.folder_entries(dir).into_iter().filter(|e| !listed.contains(&e.name)).map(|e| (path.to_string(), dir, e)).collect()
}

fn item(path: &str, e: &MftEntry) -> SysItem {
    let mut it = SysItem::new("hidden", path_combine(path, &e.name));
    it.set("Type", if e.dir { "folder" } else { "file" });
    if !e.dir {
        it.set("Size", text::size(e.size));
    }
    it.set("Created", text::filetime(e.ctime));
    it.set("Modified", text::filetime(e.mtime));
    it.set("Attributes", text::attr(e.attr));
    it.set("File record", e.record.to_string());
    it
}

/// Why an entry deserves a look: all of them do.
pub fn reason(it: &SysItem) -> Option<&'static str> {
    (!it.key.ends_with(UNREADABLE)).then_some(REASON)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore]
    fn hidden_files_of_this_pc() {
        let t = std::time::Instant::now();
        let v = hidden_files();
        println!("{} hidden entries in {:.2?}", v.len(), t.elapsed());
        // Where they are, never their names: the folders below the drive (below the profile in
        // the Users folder), their type, attributes and depth
        let mut areas = std::collections::BTreeMap::<String, usize>::new();
        for it in &v {
            *areas.entry(area(&it.key)).or_default() += 1;
        }
        for (a, n) in &areas {
            println!("  {} in {}", n, a);
        }
        for it in v.iter().take(30) {
            println!(
                "  {} level {} in {}: {} {}",
                it.get("Type").unwrap_or("?"),
                it.key.matches('\\').count(),
                area(&it.key),
                it.get("Attributes").unwrap_or(""),
                it.get("Reason").unwrap_or("")
            );
        }
    }

    /// The area of a path, without its name: "Windows\System32", "Users\*\AppData\Local".
    fn area(path: &str) -> String {
        let parts: Vec<&str> = path.split('\\').filter(|p| !p.is_empty()).collect();
        let folders = &parts[..parts.len().saturating_sub(1)];
        if folders.len() >= 3 && folders[1].eq_ignore_ascii_case("Users") {
            format!(r"Users\*\{}", folders[3..].iter().take(2).copied().collect::<Vec<_>>().join("\\"))
        } else if folders.len() <= 1 {
            "the root of the drive".to_string()
        } else {
            folders[1..].iter().take(2).copied().collect::<Vec<_>>().join("\\")
        }
    }
}
