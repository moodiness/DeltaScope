//! Data shared by the scanners, the snapshot file format, the comparison and the reports.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::Mutex;

/// Registry values longer than this are stored as a hash only.
pub const MAX_STORED_DATA: usize = 1024;

/// Separator between a registry key and a value name, or between the parts of a system item key.
pub const SEP: &str = " > ";
/// Extra fact of a change: the program that made it (live monitor and recordings, administrators
/// only; comparisons from the background watch's log).
pub const PROGRAM: &str = "Program";
/// Extra fact of a change found by a comparison: when the background watch saw it last (local
/// time, "2026-12-20 00:23:07"), with its program (see watchlog.rs).
pub const CHANGED_AT: &str = "Changed at";
/// Extra facts of a deleted or changed file: where a copy of it is (the Recycle Bin, a shadow copy,
/// a copy kept by the live monitor), and the path of that copy, which the undo script restores.
pub const RECOVERY: &str = "Can be recovered from";
pub const RECOVERY_COPY: &str = "Recovery copy";

/// A path folded for case-insensitive lookups.
pub fn fold_path(p: &str) -> String {
    p.to_uppercase()
}

/// One file inside a folder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub size: u64,
    /// Last write time as a FILETIME (100 ns ticks since 1601-01-01 UTC).
    pub mtime: u64,
    /// Creation time as a FILETIME.
    pub ctime: u64,
    /// Win32 attributes (FILE_ATTRIBUTE_*).
    pub attr: u32,
    /// Alternate data streams (name, size). Only the MFT reader fills this.
    pub streams: Vec<(String, u64)>,
    /// NTFS file ID: sequence number << 48 | master file table record number. It stays the same
    /// when the file is renamed or moved on its volume, and the sequence number changes when the
    /// record is reused for another file. 0 when unknown (other file systems, older snapshots).
    pub id: u64,
    /// How many seconds the creation date shown is older than the creation of the file's name in
    /// its folder, as the NTFS master file table records it (0 otherwise, and when it is not
    /// older): a creation date set back afterwards, by an installer or a backup restoring dates,
    /// or by a program hiding a new file among old ones.
    pub backdated: u32,
    /// NTFS security ID: the number its volume gives to the file's owner and access list, which
    /// the snapshot records once per volume (see `SecurityTable`). Only the master file table
    /// reader fills it; 0 when unknown (other file systems, directory walk, older snapshots).
    pub sec: u32,
}

/// The files directly inside one folder. Subfolders are separate records.
/// Records are produced in depth-first order with children sorted by `path_cmp`,
/// which is the same order as sorting all the folder paths with `path_cmp`.
#[derive(Clone, Debug, Default)]
pub struct DirRecord {
    /// Full path without a trailing backslash, except for drive roots ("C:\") and volume roots
    /// ("\\?\Volume{…}\", a volume without a drive letter such as the EFI system partition).
    pub path: String,
    /// The folder could not be listed (access denied).
    pub denied: bool,
    /// The folder is a junction or a symbolic link: recorded but not followed.
    pub reparse: bool,
    /// Sorted with `path_cmp` on the name.
    pub files: Vec<FileEntry>,
    /// The folder's own Win32 attributes (FILE_ATTRIBUTE_DIRECTORY included); 0 when unknown
    /// (the scanned folders themselves, older snapshots).
    pub attr: u32,
    /// The folder's own creation and last write times (FILETIME); 0 when unknown.
    pub ctime: u64,
    pub mtime: u64,
    /// NTFS file ID of the folder (see `FileEntry::id`); 0 when unknown.
    pub id: u64,
    /// NTFS security ID of the folder (see `FileEntry::sec`); 0 when unknown.
    pub sec: u32,
}

/// One registry value. The data is kept when it is small, otherwise only its hash.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegValue {
    pub name: String,
    pub vtype: u32,
    pub len: u32,
    /// FNV-1a 64-bit hash of the data.
    pub hash: u64,
    /// The data, when it is at most MAX_STORED_DATA bytes long.
    pub data: Option<Vec<u8>>,
}

impl RegValue {
    pub fn from_data(name: String, vtype: u32, data: &[u8]) -> RegValue {
        RegValue {
            name,
            vtype,
            len: data.len() as u32,
            hash: fnv64(data),
            data: if data.len() <= MAX_STORED_DATA { Some(data.to_vec()) } else { None },
        }
    }
}

/// One registry key and its values. Keys are produced in the same depth-first order as folders.
#[derive(Clone, Debug, Default)]
pub struct RegKeyRecord {
    /// "HKLM\SOFTWARE\..." style path.
    pub path: String,
    pub denied: bool,
    /// Sorted by name with `path_cmp`.
    pub values: Vec<RegValue>,
    /// When the key or one of its values last changed, as a FILETIME, to the second; 0 when
    /// unknown (snapshots made before 2.4).
    pub mtime: u64,
    /// The key's owner and access list: its number in the registry's `SecurityTable` of the
    /// snapshot; 0 when unknown (snapshots made before 1.5.0, the live monitor).
    pub sec: u32,
}

/// The owners and access lists (security descriptors) a snapshot saw in one place: on a volume,
/// where NTFS numbers them (`FileEntry::sec`), or in the registry, where the scan numbers them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecurityTable {
    /// The volume ("C:"), or `REGISTRY_SECURITY` for registry keys.
    pub scope: String,
    /// (number, owner and access list in SDDL, "O:BAD:PAI(A;;FA;;;SY)…"), sorted by number.
    pub entries: Vec<(u32, String)>,
    /// The names of the accounts the descriptors give by SID, as this PC knew them:
    /// ("S-1-5-80-…", "NT SERVICE\TrustedInstaller").
    pub names: Vec<(String, String)>,
}

/// `SecurityTable::scope` of the registry keys' descriptors.
pub const REGISTRY_SECURITY: &str = "Registry";

/// What a snapshot keeps of a program that its system items start or load (services, drivers,
/// programs started with Windows, tasks, running programs and their DLLs), so that the program
/// can be checked from the snapshot alone, on another PC: its digital signature as checked when
/// the snapshot was taken, its hashes and its version.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProgramFacts {
    pub path: String,
    /// The file was there when the snapshot was taken.
    pub found: bool,
    pub signed: bool,
    pub valid: bool,
    /// Signed through a Windows catalog rather than an embedded signature.
    pub catalog: bool,
    /// Signed, but with a certificate the PC did not trust.
    pub untrusted: bool,
    pub signer: String,
    /// "Signed by Microsoft Windows", "Not signed", "INVALID signature (...)"
    pub sig_text: String,
    pub size: u64,
    pub sha256: Option<[u8; 32]>,
    /// Authenticode hash (SHA-256) of a PE image: what the list of vulnerable drivers also uses.
    pub authentihash: Option<[u8; 32]>,
    /// Version information and download origin, as (name, value).
    pub info: Vec<(String, String)>,
}

/// The value of a property that could not be read (access denied...): never compared, so that
/// a snapshot taken without administrator rights shows no change against one taken with them.
pub const UNREADABLE: &str = "(could not be read)";

/// Set to "no" by a scan run as administrator (through User Account Control) on the services,
/// drivers and scheduled tasks that the same user does not see without administrator rights: a
/// comparison with a snapshot taken without them leaves those out.
pub const VISIBLE_UNELEVATED: &str = "Visible without administrator rights";

/// Set to "yes" by a scan run as administrator on the services and drivers that Windows does not
/// list even to administrators (a way to hide one): only their registry keys show them.
pub const HIDDEN_FROM_ADMINS: &str = "Hidden from administrators";

/// A system object (service, driver, autostart entry, task, port...), identified by category + key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SysItem {
    pub category: String,
    pub key: String,
    /// Changes to this item are noise (for example a short-lived UDP port).
    pub noise: bool,
    pub props: BTreeMap<String, String>,
}

impl SysItem {
    pub fn new(category: &str, key: impl Into<String>) -> SysItem {
        SysItem { category: category.to_string(), key: key.into(), noise: false, props: BTreeMap::new() }
    }

    /// Sets a property. Empty values are not stored.
    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        let v = value.into();
        let v = v.trim();
        if !v.is_empty() {
            self.props.insert(name.to_string(), v.to_string());
        }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.props.get(name).map(|s| s.as_str())
    }
}

/// Position of a volume's NTFS change journal when a snapshot was taken.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeJournal {
    /// "C:"
    pub volume: String,
    pub journal_id: u64,
    /// Before the files were read.
    pub next_usn: i64,
    /// After the files were read (0: unknown, snapshots of versions before 2.3).
    pub end_usn: i64,
}

/// The last time a program wrote to a file and closed it, from a volume's change journal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JournalWrite {
    /// NTFS file ID (see `FileEntry::id`).
    pub id: u64,
    /// Journal position of the first write.
    pub usn: i64,
    /// FILETIME of the first write.
    pub time: u64,
    /// A program then set the file's dates or attributes.
    pub dates_set: bool,
}

/// The files a volume's change journal knew to be written when a snapshot was taken.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JournalWrites {
    /// "C:"
    pub volume: String,
    pub journal_id: u64,
    /// Oldest position the journal still held: older writes are unknown.
    pub first_usn: i64,
    /// Sorted by file ID.
    pub writes: Vec<JournalWrite>,
}

/// Description of a snapshot, stored uncompressed at the start of the file.
#[derive(Clone, Debug, Default)]
pub struct SnapshotHeader {
    pub name: String,
    /// FILETIME (UTC).
    pub created: u64,
    pub machine: String,
    pub user: String,
    pub admin: bool,
    pub os_version: String,
    pub app_version: String,
    /// Taken by one of the development versions numbered 2.0 to 2.5, before the numbers restarted
    /// at 1.0.0 (a file of format 4 or older): its `app_version` ranks below 1.0.0.
    pub pre_release: bool,
    pub has_files: bool,
    pub has_registry: bool,
    pub has_system: bool,
    pub file_roots: Vec<String>,
    pub reg_roots: Vec<String>,
    pub file_count: u64,
    pub dir_count: u64,
    pub key_count: u64,
    pub value_count: u64,
    pub sys_count: u64,
    pub scan_ms: u64,
    /// How files were read: "NTFS master file table" or "directory walk".
    pub file_method: String,
    pub warnings: Vec<String>,
    pub journals: Vec<VolumeJournal>,
    /// Shadow copies of drives made with the snapshot (since 2.3, optional): deleted and changed
    /// files can be brought back from them.
    pub shadows: Vec<ShadowCopy>,
    /// The root of `file_roots` that is the EFI system partition ("\\?\Volume{…}\"), when the
    /// snapshot read it (since 1.5.0); empty otherwise.
    pub efi_root: String,
    /// Filled when the header is read from disk.
    pub file_path: String,
    pub file_size: u64,
}

/// What the GUI, the command line and the reports call the EFI system partition.
pub const EFI_LABEL: &str = "EFI system partition";

impl SnapshotHeader {
    /// A root of `file_roots` as shown: "C:\", or "EFI system partition".
    pub fn root_label(&self, root: &str) -> String {
        if !self.efi_root.is_empty() && name_eq(root, &self.efi_root) {
            EFI_LABEL.to_string()
        } else {
            root.to_string()
        }
    }

    /// The roots of `file_roots` as shown, separated by `sep`.
    pub fn roots_text(&self, sep: &str) -> String {
        self.file_roots.iter().map(|r| self.root_label(r)).collect::<Vec<_>>().join(sep)
    }
}

/// A shadow copy of a drive: how it was when the copy was made, kept by Windows until it is deleted
/// or Windows needs the space.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShadowCopy {
    /// "C:"
    pub volume: String,
    /// "{…}"
    pub id: String,
    /// "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3"
    pub device: String,
    /// When it was made, as shown ("2026-12-17 19:00:05").
    pub created: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ChangeKind {
    Added,
    #[default]
    Modified,
    Deleted,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PropDiff {
    pub name: String,
    pub before: String,
    pub after: String,
}

/// One difference between two states of the system.
#[derive(Clone, Debug, Default)]
pub struct Change {
    /// Category id (see rules::CATEGORIES).
    pub category: String,
    pub kind: ChangeKind,
    pub path: String,
    /// Where a renamed or moved file or folder was before (empty otherwise).
    pub old_path: String,
    pub summary: String,
    pub props: Vec<PropDiff>,
    /// Classified as noise: Windows or common apps change this on their own.
    pub noise: bool,
    /// Point of interest (autostart, security setting, unsigned executable...).
    pub sensitive: bool,
    pub reason: String,
    /// Result of the digital signature check, for example "Signed by Microsoft Windows".
    pub signer: String,
    /// Extra facts: ("SHA-256", ...), ("Company", ...), ("Downloaded from", ...)...
    pub info: Vec<(String, String)>,
    /// Whole folders or registry keys added or deleted are reported once, as a group.
    pub is_dir: bool,
    pub file_count: u64,
    pub dir_count: u64,
    pub total_size: u64,
    pub children: Vec<String>,
    pub executables: Vec<String>,
    // Data used by the details view and the undo script
    pub old_file: Option<FileEntry>,
    pub new_file: Option<FileEntry>,
    pub key_path: String,
    pub value_name: Option<String>,
    pub old_value: Option<RegValue>,
    pub new_value: Option<RegValue>,
    pub subtree: Vec<RegKeyRecord>,
    pub subtree_truncated: bool,
    pub old_item: Option<SysItem>,
    pub new_item: Option<SysItem>,
}

impl Change {
    pub fn new(category: &str, kind: ChangeKind, path: impl Into<String>) -> Change {
        Change { category: category.to_string(), kind, path: path.into(), ..Default::default() }
    }

    /// The program(s) that made the change, when known (see PROGRAM).
    pub fn program(&self) -> Option<&str> {
        self.info.iter().find(|(k, _)| k == PROGRAM).map(|(_, v)| v.as_str())
    }

    pub fn add_reason(&mut self, r: &str) {
        if r.is_empty() {
            return;
        }
        self.sensitive = true;
        if self.reason.is_empty() {
            self.reason = r.to_string();
        } else if !self.reason.contains(r) {
            self.reason.push_str("; ");
            self.reason.push_str(r);
        }
    }

    pub fn info(&self, name: &str) -> Option<&str> {
        self.info.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Debug, Default)]
pub struct CompareResult {
    pub a: SnapshotHeader,
    pub b: SnapshotHeader,
    pub changes: Vec<Change>,
    pub warnings: Vec<String>,
    pub elapsed_ms: u64,
    /// Security check of the current state (no "before"): every item is present, stored as added.
    pub audit: bool,
}

/// Live progress of a scan, shared between the scanning threads and the user interface.
#[derive(Default)]
pub struct ScanProgress {
    pub files: AtomicU64,
    pub dirs: AtomicU64,
    pub keys: AtomicU64,
    pub values: AtomicU64,
    pub sys_items: AtomicU64,
    /// Comparison: records merged so far
    pub compared: AtomicU64,
    /// Comparison: files whose signature was checked
    pub signatures: AtomicU64,
    pub cancel: AtomicBool,
    pub files_done: AtomicBool,
    pub registry_done: AtomicBool,
    pub system_done: AtomicBool,
    current_dir: Mutex<String>,
    current_key: Mutex<String>,
    phase: Mutex<String>,
}

impl ScanProgress {
    pub fn new() -> ScanProgress {
        ScanProgress::default()
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(AtomicOrdering::Relaxed)
    }

    pub fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, AtomicOrdering::Relaxed);
    }

    pub fn get(counter: &AtomicU64) -> u64 {
        counter.load(AtomicOrdering::Relaxed)
    }

    /// Current folder (updated now and then: never blocks the scanning threads).
    pub fn set_dir(&self, s: &str) {
        if let Ok(mut g) = self.current_dir.try_lock() {
            g.clear();
            g.push_str(s);
        }
    }

    pub fn dir(&self) -> String {
        self.current_dir.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn set_key(&self, s: &str) {
        if let Ok(mut g) = self.current_key.try_lock() {
            g.clear();
            g.push_str(s);
        }
    }

    pub fn key(&self) -> String {
        self.current_key.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn set_phase(&self, s: &str) {
        if let Ok(mut g) = self.phase.lock() {
            g.clear();
            g.push_str(s);
        }
    }

    pub fn phase(&self) -> String {
        self.phase.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------------------------

#[inline]
fn fold(c: char) -> u32 {
    if c == '\\' {
        return 0;
    }
    if c.is_ascii() {
        return c.to_ascii_uppercase() as u32;
    }
    let mut up = c.to_uppercase();
    match (up.next(), up.next()) {
        (Some(u), None) => u as u32,
        _ => c as u32,
    }
}

/// Compares paths (or names) case-insensitively, with '\' sorting before every other character,
/// so that a folder's contents come right after the folder in depth-first order.
pub fn path_cmp(a: &str, b: &str) -> Ordering {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    let n = ab.len().min(bb.len());
    let mut i = 0;
    while i < n {
        let (x, y) = (ab[i], bb[i]);
        if x >= 0x80 || y >= 0x80 {
            break;
        }
        let kx = if x == b'\\' { 0 } else { x.to_ascii_uppercase() };
        let ky = if y == b'\\' { 0 } else { y.to_ascii_uppercase() };
        if kx != ky {
            return kx.cmp(&ky);
        }
        i += 1;
    }
    if i == n {
        return ab.len().cmp(&bb.len());
    }
    // Slow path for non-ASCII text (i is on a character boundary: everything before was ASCII)
    let mut ca = a[i..].chars();
    let mut cb = b[i..].chars();
    loop {
        match (ca.next(), cb.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let (kx, ky) = (fold(x), fold(y));
                if kx != ky {
                    return kx.cmp(&ky);
                }
            }
        }
    }
}

/// Case-insensitive equality of names or paths.
pub fn name_eq(a: &str, b: &str) -> bool {
    path_cmp(a, b) == Ordering::Equal
}

/// True when `path` is `root` or lies below it.
pub fn is_under(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches('\\');
    let mut p = path.chars();
    for rc in root.chars() {
        match p.next() {
            Some(pc) if fold(pc) == fold(rc) => {}
            _ => return false,
        }
    }
    matches!(p.next(), None | Some('\\'))
}

pub fn path_combine(dir: &str, name: &str) -> String {
    let mut s = String::with_capacity(dir.len() + name.len() + 1);
    s.push_str(dir);
    if !dir.ends_with('\\') {
        s.push('\\');
    }
    s.push_str(name);
    s
}

/// Parent folder ("C:\Windows" -> "C:\", "C:\" -> ""). Works on any length. A volume root
/// ("\\?\Volume{…}\") is the parent of its top folders and has none.
pub fn path_parent(path: &str) -> &str {
    let t = path.trim_end_matches('\\');
    if let Some(n) = volume_root_len(path) {
        if t.len() < n {
            return "";
        }
        let i = t.rfind('\\').unwrap_or(0);
        return if i < n { &path[..n] } else { &t[..i] };
    }
    match t.rfind('\\') {
        None => "",
        Some(i) => {
            if i == 2 && t.as_bytes().get(1) == Some(&b':') {
                &path[..3]
            } else {
                &t[..i]
            }
        }
    }
}

/// Length of the volume root a path starts with, its last backslash included: a volume without a
/// drive letter, named by its GUID ("\\?\Volume{c12a7328-…}\EFI" -> 49). None for other paths.
pub fn volume_root_len(path: &str) -> Option<usize> {
    const PREFIX: &str = r"\\?\Volume{";
    let head = path.get(..PREFIX.len())?;
    if !head.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let close = PREFIX.len() + path[PREFIX.len()..].find('}')?;
    match path.as_bytes().get(close + 1) {
        None | Some(b'\\') => Some(close + 2),
        _ => None,
    }
}

pub fn path_file_name(path: &str) -> &str {
    match path.rfind('\\') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// Extension including the dot (".exe"), or "".
pub fn path_extension(path: &str) -> &str {
    let name = path_file_name(path);
    match name.rfind('.') {
        Some(i) => &name[i..],
        None => "",
    }
}

// ---------------------------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------------------------

/// 64-bit FNV-1a.
pub fn fnv64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_puts_children_right_after_parent() {
        let mut v = vec!["C:\\A B", "C:\\A\\x", "C:\\A", "C:\\a\\Y", "C:\\B"];
        v.sort_by(|a, b| path_cmp(a, b));
        assert_eq!(v, vec!["C:\\A", "C:\\A\\x", "C:\\a\\Y", "C:\\A B", "C:\\B"]);
    }

    #[test]
    fn under_and_parent() {
        assert!(is_under("C:\\Windows\\System32", "C:\\"));
        assert!(is_under("C:\\windows", "C:\\Windows"));
        assert!(!is_under("C:\\Windows2", "C:\\Windows"));
        assert_eq!(path_parent("C:\\Windows"), "C:\\");
        assert_eq!(path_parent("C:\\Windows\\a.txt"), "C:\\Windows");
        assert_eq!(path_parent("C:\\"), "");
        assert_eq!(path_extension("C:\\x.y\\file.EXE"), ".EXE");
        assert_eq!(path_extension("C:\\x.y\\file"), "");
    }

    #[test]
    fn volume_roots() {
        let root = r"\\?\Volume{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}\";
        assert_eq!(volume_root_len(root), Some(root.len()));
        assert_eq!(volume_root_len(&root[..root.len() - 1]), Some(root.len()));
        assert_eq!(volume_root_len(r"\\?\volume{x}\EFI\Boot"), Some(14));
        assert_eq!(volume_root_len(r"\\?\Volume{x}y"), None);
        assert_eq!(volume_root_len(r"C:\Volume{x}\"), None);
        let efi = format!(r"{}EFI", root);
        let boot = format!(r"{}EFI\Microsoft\Boot", root);
        assert_eq!(path_parent(&boot), format!(r"{}EFI\Microsoft", root));
        assert_eq!(path_parent(&efi), root);
        assert_eq!(path_parent(&format!(r"{}\", efi)), root);
        assert_eq!(path_parent(root), "");
        assert_eq!(path_parent(&root[..root.len() - 1]), "");
        assert_eq!(path_combine(root, "EFI"), efi);
        assert!(is_under(&boot, root));
        assert!(!is_under(r"\\?\Volume{c12a7328-f81f-11d2-ba4b-00a0c93ec93c}\EFI", root));
        assert_eq!(path_file_name(&efi), "EFI");
    }
}
