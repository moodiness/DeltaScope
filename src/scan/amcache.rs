//! Amcache.hve, the inventory of programs that Windows keeps for its compatibility checks
//! (`%SystemRoot%\AppCompat\Programs\Amcache.hve`, a registry hive of its own). Its
//! `Root\InventoryApplicationFile` key has one subkey per executable Windows found on the PC, with
//! its path, SHA-1, product, publisher, version, size and link date; the last write time of the
//! subkey tells when Windows recorded it. Being listed proves that the program was on the PC, not
//! that it ran.
//!
//! Recent versions of Windows 11 (25H2) keep only the IDs of the programs in the hive, and the
//! rest in an SQLite database next to it, `InventoryApplicationFile.db` (table
//! `InventoryApplicationFile_0`, the same values, the time of the record as a FILETIME): it is
//! read with the SQLite of Windows (winsqlite3.dll).
//!
//! The hive belongs to administrators, and Windows keeps it open while it updates it: it is
//! copied with its logs (.LOG1, .LOG2, which hold what was not written to the hive yet) into a
//! temporary folder (see `locked`), loaded from there with `RegLoadAppKeyW`, read, unloaded, and
//! the folder deleted; the database is copied there too. The result is kept until these files
//! change (and at least a minute), so that the live monitor does not copy them again every time
//! it looks at the programs run. Paths are kept in lower case, as Amcache records them.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use windows_sys::Win32::System::Registry::{RegLoadAppKeyW, HKEY, KEY_READ, REG_PROCESS_APPKEY};

use super::locked::{copy_file, TempFolder};
use crate::win::{self, RegKey, REG_DWORD, REG_EXPAND_SZ, REG_QWORD, REG_SZ};

/// The properties Amcache gives a program run.
pub const SHA1: &str = "SHA-1";
pub const PRODUCT: &str = "Product";
pub const PUBLISHER: &str = "Publisher";
pub const VERSION: &str = "Version";
pub const SIZE: &str = "Size";
pub const LINK_DATE: &str = "Link date";
pub const RECORDED: &str = "Recorded by Amcache";
/// All of them.
pub const PROPS: &[&str] = &[SHA1, PRODUCT, PUBLISHER, VERSION, SIZE, LINK_DATE, RECORDED];

/// Programs kept at most (Windows lists a few thousand).
const MAX_FILES: usize = 50_000;
/// A result this recent is used again even when Windows changed the inventory since (it
/// updates it for minutes when it takes stock of the programs).
const REREAD_AFTER: Duration = Duration::from_secs(60);

/// One executable the inventory lists.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AmcacheFile {
    /// Full path, in lower case as Amcache records it (the drive letter in upper case).
    pub path: String,
    /// SHA-1 of the file, lower-case hex; empty when not recorded.
    pub sha1: String,
    pub product: String,
    pub publisher: String,
    pub version: String,
    /// Size in bytes, 0 when not recorded.
    pub size: u64,
    /// When the program was built (its link date), "YYYY-MM-DD"; empty when not recorded.
    pub link_date: String,
    /// When Windows recorded it (FILETIME of the subkey's last write).
    pub recorded: u64,
}

impl AmcacheFile {
    /// The properties of a program run that this entry gives.
    pub fn facts(&self) -> Vec<(&'static str, String)> {
        let mut v = Vec::new();
        for (name, value) in [(SHA1, &self.sha1), (PRODUCT, &self.product), (PUBLISHER, &self.publisher), (VERSION, &self.version), (LINK_DATE, &self.link_date)] {
            if !value.is_empty() {
                v.push((name, value.clone()));
            }
        }
        if self.size > 0 {
            v.push((SIZE, format!("{} bytes", crate::text::num(self.size))));
        }
        if self.recorded > 0 {
            v.push((RECORDED, win::format_filetime(self.recorded)));
        }
        v
    }
}

/// What the files of the hive looked like when it was last read: (path, size, modified).
type Stamp = Vec<(PathBuf, u64, Option<SystemTime>)>;

/// The last result, the state of the files it was read from, and when.
static CACHE: Mutex<Option<(Stamp, Instant, Vec<AmcacheFile>)>> = Mutex::new(None);

/// Amcache.hve and its logs (the hive last).
fn hive_files() -> Vec<PathBuf> {
    let hive = programs_folder().join("Amcache.hve");
    vec![hive.with_extension("hve.LOG1"), hive.with_extension("hve.LOG2"), hive]
}

/// `%SystemRoot%\AppCompat\Programs`.
fn programs_folder() -> PathBuf {
    let windir = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    windir.join(r"AppCompat\Programs")
}

/// The inventory database of recent Windows 11, and its write-ahead log when there is one.
fn database_files() -> Vec<PathBuf> {
    let db = programs_folder().join("InventoryApplicationFile.db");
    vec![db.with_extension("db-wal"), db]
}

fn stamp(files: &[PathBuf]) -> Stamp {
    files
        .iter()
        .map(|f| match std::fs::metadata(f) {
            Ok(m) => (f.clone(), m.len(), m.modified().ok()),
            Err(_) => (f.clone(), 0, None),
        })
        .collect()
}

/// The executables Amcache.hve lists. Needs administrator rights.
pub fn read() -> Result<Vec<AmcacheFile>, String> {
    let files: Vec<PathBuf> = hive_files().into_iter().chain(database_files()).collect();
    if !programs_folder().join("Amcache.hve").exists() {
        return Err("Amcache.hve not found on this PC".into());
    }
    let now = stamp(&files);
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((was, when, list)) = cache.as_ref() {
        if *was == now || when.elapsed() < REREAD_AFTER {
            return Ok(list.clone());
        }
    }
    let mut list = load(&files)?;
    for f in &mut list {
        f.path = upper_drive(&f.path);
    }
    *cache = Some((now, Instant::now(), list.clone()));
    Ok(list)
}

/// "c:\..." -> "C:\...". The rest keeps the case Amcache gives (finding the real case of
/// thousands of paths on the disk takes seconds).
fn upper_drive(path: &str) -> String {
    let b = path.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_lowercase() && b[1] == b':' {
        format!("{}{}", b[0].to_ascii_uppercase() as char, &path[1..])
    } else {
        path.to_string()
    }
}

/// Copies the hive, the database and their logs, and reads the copies. The database, newer,
/// wins over the hive for a program both list.
fn load(files: &[PathBuf]) -> Result<Vec<AmcacheFile>, String> {
    let dir = TempFolder::new("Amcache")?;
    for f in files.iter().filter(|f| f.exists()) {
        let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        match copy_file(f, &dir.file(&name)) {
            Ok(_) => {}
            // The logs may go away in the meantime
            Err(_) if !name.eq_ignore_ascii_case("Amcache.hve") && !name.eq_ignore_ascii_case("InventoryApplicationFile.db") => {}
            Err(e) => return Err(e),
        }
    }
    let db = dir.file("InventoryApplicationFile.db");
    let from_db = if db.exists() { Some(read_database(&db)) } else { None };
    let from_hive = read_hive(&dir.file("Amcache.hve"));
    match (from_hive, from_db) {
        (Ok(mut hive), Some(Ok(db))) => {
            let known: std::collections::HashSet<String> = db.iter().map(|f| f.path.to_lowercase()).collect();
            hive.retain(|f| !known.contains(&f.path.to_lowercase()));
            hive.extend(db);
            Ok(hive)
        }
        // The hive of recent Windows 11 has no paths: the database has them
        (Err(_), Some(Ok(db))) => Ok(db),
        (Ok(hive), None) => Ok(hive),
        (Ok(hive), Some(Err(_))) if !hive.is_empty() => Ok(hive),
        (_, Some(Err(e))) => Err(e),
        (Err(e), None) => Err(e),
    }
}

// ---------------------------------------------------------------------------------------------
// The inventory database (SQLite, through winsqlite3.dll, part of Windows since Windows 10)
// ---------------------------------------------------------------------------------------------

type Handle = *mut std::ffi::c_void;

/// The functions of winsqlite3.dll used, found when it is first needed.
struct Api {
    open_v2: unsafe extern "system" fn(*const u8, *mut Handle, i32, *const u8) -> i32,
    close: unsafe extern "system" fn(Handle) -> i32,
    prepare_v2: unsafe extern "system" fn(Handle, *const u8, i32, *mut Handle, *mut *const u8) -> i32,
    step: unsafe extern "system" fn(Handle) -> i32,
    finalize: unsafe extern "system" fn(Handle) -> i32,
    column_text: unsafe extern "system" fn(Handle, i32) -> *const u8,
    column_bytes: unsafe extern "system" fn(Handle, i32) -> i32,
    column_int64: unsafe extern "system" fn(Handle, i32) -> i64,
    errmsg: unsafe extern "system" fn(Handle) -> *const u8,
}

/// winsqlite3.dll, from System32 only; None when it cannot be loaded.
static SQLITE: std::sync::LazyLock<Option<Api>> = std::sync::LazyLock::new(load_sqlite);

fn sqlite() -> Result<&'static Api, String> {
    SQLITE.as_ref().ok_or_else(|| "the SQLite of Windows (winsqlite3.dll) could not be loaded".to_string())
}

// Each function pointer is cast to the type of the field it is stored in
#[allow(clippy::missing_transmute_annotations)]
fn load_sqlite() -> Option<Api> {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    unsafe {
        let name = win::wide("winsqlite3.dll");
        let module = LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if module.is_null() {
            return None;
        }
        macro_rules! function {
            ($name:literal) => {
                std::mem::transmute(GetProcAddress(module, concat!($name, "\0").as_ptr())?)
            };
        }
        Some(Api {
            open_v2: function!("sqlite3_open_v2"),
            close: function!("sqlite3_close"),
            prepare_v2: function!("sqlite3_prepare_v2"),
            step: function!("sqlite3_step"),
            finalize: function!("sqlite3_finalize"),
            column_text: function!("sqlite3_column_text"),
            column_bytes: function!("sqlite3_column_bytes"),
            column_int64: function!("sqlite3_column_int64"),
            errmsg: function!("sqlite3_errmsg"),
        })
    }
}

/// SQLITE_OPEN_READWRITE (the copy only: SQLite may apply its write-ahead log), SQLITE_ROW.
const SQLITE_OPEN_READWRITE: i32 = 0x02;
const SQLITE_ROW: i32 = 100;

/// An open database, closed on drop.
struct Sqlite(&'static Api, Handle);

impl Drop for Sqlite {
    fn drop(&mut self) {
        unsafe { (self.0.close)(self.1) };
    }
}

impl Sqlite {
    fn error(&self) -> String {
        let p = unsafe { (self.0.errmsg)(self.1) };
        if p.is_null() {
            return String::new();
        }
        unsafe { std::ffi::CStr::from_ptr(p as *const std::ffi::c_char) }.to_string_lossy().into_owned()
    }

    /// Runs a query; `row` gets each row.
    fn query(&self, sql: &str, mut row: impl FnMut(&Row)) -> Result<(), String> {
        let sql = format!("{}\0", sql);
        let mut stmt = std::ptr::null_mut();
        if unsafe { (self.0.prepare_v2)(self.1, sql.as_ptr(), -1, &mut stmt, std::ptr::null_mut()) } != 0 {
            return Err(format!("the inventory database could not be read: {}", self.error()));
        }
        let r = Row(self.0, stmt);
        while unsafe { (self.0.step)(stmt) } == SQLITE_ROW {
            row(&r);
        }
        unsafe { (self.0.finalize)(stmt) };
        Ok(())
    }
}

struct Row(&'static Api, Handle);

impl Row {
    fn text(&self, column: i32) -> String {
        unsafe {
            let p = (self.0.column_text)(self.1, column);
            let n = (self.0.column_bytes)(self.1, column);
            if p.is_null() || n <= 0 {
                return String::new();
            }
            String::from_utf8_lossy(std::slice::from_raw_parts(p, n as usize)).trim().to_string()
        }
    }

    fn int(&self, column: i32) -> i64 {
        unsafe { (self.0.column_int64)(self.1, column) }
    }
}

/// The executables of the inventory database (a copy).
fn read_database(path: &Path) -> Result<Vec<AmcacheFile>, String> {
    let api = sqlite()?;
    let name = format!("{}\0", path.to_string_lossy());
    let mut db = std::ptr::null_mut();
    let rc = unsafe { (api.open_v2)(name.as_ptr(), &mut db, SQLITE_OPEN_READWRITE, std::ptr::null()) };
    let db = Sqlite(api, db);
    if rc != 0 {
        return Err(format!("the copy of the inventory database could not be opened: {}", db.error()));
    }
    let mut tables = Vec::new();
    db.query("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'InventoryApplicationFile%'", |r| tables.push(r.text(0)))?;
    let mut out = Vec::new();
    for t in tables.iter().filter(|t| t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')) {
        let sql = format!(
            "SELECT LowerCaseLongPath, FileId, ProductName, Publisher, Version, BinFileVersion, Size, LinkDate, LastModified FROM \"{}\"",
            t
        );
        db.query(&sql, |r| {
            if out.len() >= MAX_FILES {
                return;
            }
            let path = r.text(0);
            if path.is_empty() {
                return;
            }
            let version = Some(r.text(4)).filter(|v| !v.is_empty()).unwrap_or_else(|| r.text(5));
            out.push(AmcacheFile {
                path,
                sha1: sha1_of(&r.text(1)),
                product: r.text(2),
                publisher: r.text(3),
                version,
                size: r.int(6).max(0) as u64,
                link_date: link_date(&r.text(7)),
                recorded: r.int(8).max(0) as u64,
            });
        })?;
    }
    if tables.is_empty() {
        return Err("the inventory database has no table of executables".into());
    }
    Ok(out)
}

/// Loads a hive file with RegLoadAppKeyW (Windows applies its logs, in the copy) and reads its
/// inventory of executables. The hive is unloaded when its key is closed.
fn read_hive(path: &Path) -> Result<Vec<AmcacheFile>, String> {
    let w = win::wide(&path.to_string_lossy());
    let mut h: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegLoadAppKeyW(w.as_ptr(), &mut h, KEY_READ, REG_PROCESS_APPKEY, 0) };
    if rc != 0 {
        return Err(format!("the copy of Amcache.hve could not be loaded: {}", win::error_message(rc)));
    }
    let root = RegKey(h);
    let Some(inventory) = root.open_sub(r"Root\InventoryApplicationFile") else {
        // Windows 8 and early Windows 10 kept another layout, not read
        return Err("Amcache.hve has no inventory of executables (InventoryApplicationFile)".into());
    };
    let mut out = Vec::new();
    let names = inventory.subkeys();
    let mut layout: Option<Vec<String>> = None;
    for (i, name) in names.iter().enumerate() {
        // The hive of recent Windows 11 lists IDs only: no need to read thousands of them
        if out.len() >= MAX_FILES || (i >= 100 && out.is_empty()) {
            break;
        }
        let Some(k) = inventory.open_sub(name) else { continue };
        let recorded = k.info().map(|i| i.last_write).unwrap_or(0);
        let values = k.values();
        match file_of(&values, recorded) {
            Some(f) => out.push(f),
            None if layout.is_none() => layout = Some(values.into_iter().map(|(n, _, _)| n).collect()),
            None => {}
        }
    }
    if out.is_empty() && !names.is_empty() {
        // Entries Windows wrote in another layout: say which, rather than nothing
        return Err(format!(
            "the {} entries of the inventory of Amcache.hve have an unknown layout (values: {})",
            names.len(),
            layout.unwrap_or_default().join(", ")
        ));
    }
    Ok(out)
}

/// One inventory entry from the values of its subkey: (name, type, data).
fn file_of(values: &[(String, u32, Vec<u8>)], recorded: u64) -> Option<AmcacheFile> {
    let get = |name: &str| values.iter().find(|(n, _, _)| n.eq_ignore_ascii_case(name)).map(|(_, t, d)| (*t, d.as_slice()));
    let text = |name: &str| match get(name) {
        Some((REG_SZ | REG_EXPAND_SZ, d)) => win::utf16_bytes(d).trim().to_string(),
        _ => String::new(),
    };
    let path = text("LowerCaseLongPath");
    if path.is_empty() {
        return None;
    }
    let version = Some(text("Version")).filter(|v| !v.is_empty()).unwrap_or_else(|| text("BinFileVersion"));
    Some(AmcacheFile {
        path,
        sha1: sha1_of(&text("FileId")),
        product: text("ProductName"),
        publisher: text("Publisher"),
        version,
        size: get("Size").map(|(t, d)| number(t, d)).unwrap_or(0),
        link_date: link_date(&text("LinkDate")),
        recorded,
    })
}

/// The SHA-1 in a FileId ("0000" followed by the 40 hex digits of the hash).
fn sha1_of(file_id: &str) -> String {
    let id = file_id.trim();
    let hex = if id.len() == 44 && id.starts_with("0000") { &id[4..] } else { id };
    if hex.len() == 40 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex.to_ascii_lowercase()
    } else {
        String::new()
    }
}

/// "MM/DD/YYYY HH:MM:SS" (UTC) -> "YYYY-MM-DD".
fn link_date(text: &str) -> String {
    let date = text.split_whitespace().next().unwrap_or("");
    let parts: Vec<&str> = date.split('/').collect();
    match parts.as_slice() {
        [m, d, y] if y.len() == 4 && m.len() <= 2 && d.len() <= 2 && [m, d, y].iter().all(|p| p.bytes().all(|b| b.is_ascii_digit())) && *y != "1970" => {
            format!("{}-{:0>2}-{:0>2}", y, m, d)
        }
        _ => String::new(),
    }
}

/// A number stored as a QWORD, a DWORD or text ("0x1a2b" or decimal).
fn number(kind: u32, data: &[u8]) -> u64 {
    match kind {
        REG_QWORD if data.len() >= 8 => u64::from_le_bytes(data[..8].try_into().unwrap_or_default()),
        REG_DWORD if data.len() >= 4 => u32::from_le_bytes(data[..4].try_into().unwrap_or_default()) as u64,
        REG_SZ => {
            let t = win::utf16_bytes(data);
            let t = t.trim();
            match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                Some(h) => u64::from_str_radix(h, 16).unwrap_or(0),
                None => t.parse().unwrap_or(0),
            }
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sz(name: &str, text: &str) -> (String, u32, Vec<u8>) {
        (name.into(), REG_SZ, text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect())
    }

    #[test]
    fn inventory_entries_are_decoded() {
        let values = vec![
            sz("LowerCaseLongPath", r"c:\users\bob\downloads\tool.exe"),
            sz("FileId", "0000A94A8FE5CCB19BA61C4C0873D391E987982FBBD3"),
            sz("ProductName", "Tool"),
            sz("Publisher", "Vendor"),
            sz("BinFileVersion", "1.2.3.4"),
            ("Size".into(), REG_QWORD, 123_456u64.to_le_bytes().to_vec()),
            sz("LinkDate", "07/04/2021 09:30:00"),
        ];
        let f = file_of(&values, 133_000_000_000_000_000).unwrap();
        assert_eq!(f.path, r"c:\users\bob\downloads\tool.exe");
        assert_eq!(f.sha1, "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3");
        assert_eq!((f.product.as_str(), f.publisher.as_str(), f.version.as_str()), ("Tool", "Vendor", "1.2.3.4"));
        assert_eq!(f.size, 123_456);
        assert_eq!(f.link_date, "2021-07-04");
        let facts = f.facts();
        assert!(facts.contains(&(SIZE, "123,456 bytes".to_string())));
        assert!(facts.iter().all(|(k, _)| PROPS.contains(k)));
        // Without a path, nothing to show
        assert!(file_of(&values[1..], 0).is_none());
    }

    #[test]
    fn odd_values() {
        assert_eq!(sha1_of("0000"), "");
        assert_eq!(sha1_of("A94A8FE5CCB19BA61C4C0873D391E987982FBBD3"), "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3");
        assert_eq!(sha1_of("0000zz4a8fe5ccb19ba61c4c0873d391e987982fbbd3"), "");
        assert_eq!(link_date("1/2/2020 00:00:00"), "2020-01-02");
        assert_eq!(link_date("01/01/1970 00:00:00"), "");
        assert_eq!(link_date("garbage"), "");
        assert_eq!(number(REG_SZ, &sz("", "0x10").2), 16);
        assert_eq!(number(REG_DWORD, &7u32.to_le_bytes()), 7);
        assert_eq!(number(REG_QWORD, &[1, 2]), 0);
        assert_eq!(upper_drive(r"c:\windows\x.exe"), r"C:\windows\x.exe");
        assert_eq!(upper_drive(r"\\server\x.exe"), r"\\server\x.exe");
        let f = AmcacheFile { path: "x".into(), ..Default::default() };
        assert!(f.facts().is_empty());
    }

    #[test]
    fn amcache_of_this_pc() {
        let started = std::time::Instant::now();
        match read() {
            Ok(files) => {
                let elapsed = started.elapsed();
                let again = std::time::Instant::now();
                let cached = read().map(|v| v.len()).unwrap_or(0);
                let again = again.elapsed();
                println!(
                    "Amcache: {} executables in {:?} ({} with a SHA-1, {} with a publisher, {} still there); read again in {:?}",
                    files.len(),
                    elapsed,
                    files.iter().filter(|f| !f.sha1.is_empty()).count(),
                    files.iter().filter(|f| !f.publisher.is_empty()).count(),
                    files.iter().filter(|f| Path::new(&f.path).exists()).count(),
                    again
                );
                assert_eq!(cached, files.len());
                assert!(!files.is_empty());
            }
            Err(e) => {
                println!("Amcache not read: {}", e);
                assert!(!crate::win::is_admin() || e.contains("not found"), "{}", e);
            }
        }
    }
}
