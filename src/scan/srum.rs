//! Network use by program, from the System Resource Usage Monitor (SRUM): every hour Windows
//! writes down how many bytes each program sent and received, for which account, and through
//! which network interface, in `%SystemRoot%\System32\sru\SRUDB.dat` (an ESE database, kept for
//! about a month). One system item ("srum") per program and day, so that a new day shows as added
//! rather than as totals that changed.
//!
//! The Diagnostic Policy Service keeps the database open: it is copied with its transaction logs
//! (SRU*.log, SRU.chk) into a temporary folder (see `locked`), the copy brought up to date from
//! the logs and opened read-only with the ESE functions of Windows, then everything is closed and
//! the folder deleted. The database belongs to administrators: without them, one item keyed
//! "(could not be read)" says so, and comparisons leave the category out when only one of the two
//! snapshots could read it. Too slow for the live monitor, which does not watch it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use windows_sys::Win32::Storage::Jet::{
    JetAttachDatabase2W, JetBeginSessionW, JetCloseDatabase, JetCloseTable, JetCreateInstance2W, JetDetachDatabaseW,
    JetEndSession, JetGetDatabaseFileInfoW, JetGetTableColumnInfoW, JetInit3W, JetMove, JetOpenDatabaseW, JetOpenTableW,
    JetRetrieveColumn, JetSetSystemParameterW, JetTerm2, JET_COLUMNDEF, JET_INSTANCE, JET_SESID, JET_bitDbReadOnly,
    JET_bitTableReadOnly, JET_bitTermComplete, JET_coltypDateTime, JET_paramAlternateDatabaseRecoveryPath,
    JET_paramBaseName, JET_paramDatabasePageSize, JET_paramLogFilePath, JET_paramLogFileSize, JET_paramNoInformationEvent,
    JET_paramSystemPath, JET_paramTempPath, JET_wrnBufferTruncated, JET_wrnColumnNull, JET_DbInfoPageSize,
};
use windows_sys::Win32::Storage::StructuredStorage::JET_TABLEID;

use super::locked::{copy_file, TempFolder};
use crate::model::{Change, ChangeKind, SysItem, SEP, UNREADABLE};
use crate::win::{self, RegKey};

pub const PROGRAM: &str = "Program";
pub const DAY: &str = "Day";
pub const SENT: &str = "Sent";
pub const RECEIVED: &str = "Received";
pub const ACCOUNTS: &str = "Accounts";
pub const NETWORKS: &str = "Networks";
pub const WIFI: &str = "Wi-Fi networks";
pub const LAST_USED: &str = "Last used";
pub const STILL_THERE: &str = "Still there";

/// Days of network use kept, counted back from today.
const DAYS: u64 = 30;
/// Items kept at most (program-days), the most recent.
const MAX_ITEMS: usize = 10_000;
/// Rows read at most from the table of network use.
const MAX_ROWS: usize = 2_000_000;
/// A program gone from a folder writable without administrator rights that sent this much in a
/// day deserves a look.
const GONE_SENT: u64 = 10 << 20;
/// A program in a temporary or download folder that sent this much in a day deserves a look.
const TEMP_SENT: u64 = 100 << 20;

/// The table of network use per program, and the table of program and account names.
const NETWORK_TABLE: &str = "{973F5D5C-1D90-4944-BE8E-24B94231A174}";
const ID_TABLE: &str = "SruDbIdMapTable";
/// SruDbIdMapTable.IdType of accounts (the blob is a SID); the others are UTF-16 names.
const ID_SID: u8 = 3;

/// 100 ns intervals in a day, and FILETIME of 1899-12-30 (day 0 of OLE dates).
const DAY_100NS: f64 = 864_000_000_000.0;
const OLE_EPOCH_DAYS: f64 = 109_205.0;

/// JetMove: to the first row, to the next one. JetGetTableColumnInfo: JET_COLUMNDEF.
const MOVE_FIRST: i32 = i32::MIN;
const MOVE_NEXT: i32 = 1;
const COL_INFO: u32 = 0;
/// JET_errObjectNotFound: SRUM creates the table of network use the first time it saves some.
const OBJECT_NOT_FOUND: i32 = -1305;

/// One row of network use: an hour of one program, account and interface.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Usage {
    /// End of the hour (FILETIME, UTC).
    pub time: u64,
    pub app: i32,
    pub user: i32,
    pub interface: u64,
    pub profile: u32,
    pub sent: u64,
    pub received: u64,
}

/// A name of SruDbIdMapTable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdName {
    /// A program: a path ("\Device\HarddiskVolume3\..."), a service or an app name.
    Name(String),
    /// An account.
    Sid(String),
}

/// The network use of the last DAYS days, one item per program and day.
pub fn items() -> Vec<SysItem> {
    if !win::is_admin() {
        return vec![unread("administrator rights are needed")];
    }
    match read_database() {
        Ok((ids, rows)) => {
            let devices = super::exec_traces::dos_device_map();
            let wifi = wifi_networks();
            let mut cased = HashMap::new();
            let mut names: HashMap<i32, String> = HashMap::new();
            let mut accounts: HashMap<i32, String> = HashMap::new();
            for (id, name) in ids {
                match name {
                    IdName::Name(n) => {
                        let shown = program_name(&n, &devices);
                        names.insert(id, super::exec_traces::true_case_path(&shown, &mut cased));
                    }
                    IdName::Sid(s) => {
                        accounts.insert(id, super::policies::account_name(&s).unwrap_or(s));
                    }
                }
            }
            let since = win::filetime_now().saturating_sub(DAYS * DAY_100NS as u64);
            let rows: Vec<Usage> = rows.into_iter().filter(|r| r.time >= since).collect();
            let mut exists: HashMap<String, bool> = HashMap::new();
            let mut still = |p: &str| {
                local_file(p).then(|| *exists.entry(p.to_lowercase()).or_insert_with(|| Path::new(p).exists()))
            };
            group(&rows, &names, &accounts, &wifi, &|t| win::format_filetime(t), &mut still)
        }
        Err(e) => vec![unread(&e)],
    }
}

fn unread(why: &str) -> SysItem {
    let mut it = SysItem::new("srum", UNREADABLE);
    it.set("Reason", why);
    it
}

/// "C:\..." (network paths are not checked: it can block for long).
fn local_file(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// Rows grouped by program and local day. `format` turns a FILETIME into local
/// "YYYY-MM-DD HH:MM:SS"; `exists` tells whether a local program is still there.
fn group(
    rows: &[Usage],
    names: &HashMap<i32, String>,
    accounts: &HashMap<i32, String>,
    wifi: &HashMap<u32, String>,
    format: &dyn Fn(u64) -> String,
    exists: &mut dyn FnMut(&str) -> Option<bool>,
) -> Vec<SysItem> {
    #[derive(Default)]
    struct Day {
        sent: u64,
        received: u64,
        last: u64,
        accounts: BTreeSet<String>,
        networks: BTreeSet<&'static str>,
        wifi: BTreeSet<String>,
    }
    let mut days: BTreeMap<(String, String), Day> = BTreeMap::new();
    let mut last = String::new();
    let mut last_time = u64::MAX;
    for r in rows {
        if r.sent == 0 && r.received == 0 {
            continue;
        }
        let program = names.get(&r.app).cloned().unwrap_or_else(|| format!("(program #{})", r.app));
        if r.time != last_time {
            last_time = r.time;
            last = format(r.time);
        }
        let day = last.get(..10).unwrap_or("?").to_string();
        let d = days.entry((program, day)).or_default();
        d.sent = d.sent.saturating_add(r.sent);
        d.received = d.received.saturating_add(r.received);
        d.last = d.last.max(r.time);
        if let Some(a) = accounts.get(&r.user) {
            d.accounts.insert(a.clone());
        }
        if let Some(k) = interface_kind(r.interface) {
            d.networks.insert(k);
        }
        if let Some(w) = wifi.get(&r.profile).filter(|_| r.profile != 0) {
            d.wifi.insert(w.clone());
        }
    }
    let mut out: Vec<SysItem> = days
        .into_iter()
        .map(|((program, day), d)| {
            let mut it = SysItem::new("srum", format!("{}{}{}", program, SEP, day));
            it.set(PROGRAM, program.as_str());
            it.set(DAY, day);
            it.set(SENT, crate::text::size(d.sent));
            it.set(RECEIVED, crate::text::size(d.received));
            it.set(LAST_USED, format(d.last));
            it.set(ACCOUNTS, d.accounts.into_iter().collect::<Vec<_>>().join(", "));
            it.set(NETWORKS, d.networks.into_iter().collect::<Vec<_>>().join(", "));
            it.set(WIFI, d.wifi.into_iter().collect::<Vec<_>>().join(", "));
            if exists(&program) == Some(false) {
                it.set(STILL_THERE, "no");
            }
            it
        })
        .collect();
    if out.len() > MAX_ITEMS {
        out.sort_by(|a, b| b.get(DAY).cmp(&a.get(DAY)));
        out.truncate(MAX_ITEMS);
    }
    out
}

/// A program as SRUM names it, readable: device paths become drive paths, and
/// "!!program.exe!2019/12/07:09:09:56!..." (a program known by its name and link date) its name.
fn program_name(raw: &str, devices: &[(String, String)]) -> String {
    let raw = raw.trim_end_matches('\0').trim();
    if let Some(rest) = raw.strip_prefix("!!") {
        return rest.split('!').next().unwrap_or(rest).to_string();
    }
    if raw.len() > 8 && raw[..8].eq_ignore_ascii_case(r"\device\") {
        if let Some(p) = super::exec_traces::device_path_to_win32(raw, devices) {
            return p;
        }
    }
    raw.to_string()
}

/// What a name of SruDbIdMapTable holds.
fn id_name(id_type: u8, blob: &[u8]) -> Option<IdName> {
    if id_type == ID_SID {
        return sid_text(blob).map(IdName::Sid);
    }
    let s = win::utf16_bytes(blob);
    let s = s.trim_end_matches('\0').trim();
    (!s.is_empty()).then(|| IdName::Name(s.to_string()))
}

/// "S-1-5-21-..." from a binary SID.
fn sid_text(b: &[u8]) -> Option<String> {
    let (&rev, &count) = (b.first()?, b.get(1)?);
    let auth = b.get(2..8)?.iter().fold(0u64, |a, &x| a << 8 | x as u64);
    let mut s = format!("S-{}-{}", rev, auth);
    for i in 0..count as usize {
        let o = 8 + 4 * i;
        s += &format!("-{}", u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?));
    }
    Some(s)
}

/// The kind of network interface, from the interface type in the top 16 bits of its LUID.
fn interface_kind(luid: u64) -> Option<&'static str> {
    match luid >> 48 {
        6 => Some("Ethernet"),
        71 => Some("Wi-Fi"),
        243 | 244 => Some("Mobile broadband"),
        23 | 131 => Some("VPN or tunnel"),
        24 => Some("Loopback"),
        0 => None,
        _ => Some("Other"),
    }
}

/// An OLE Automation date (days since 1899-12-30) as a FILETIME.
fn ole_to_filetime(days: f64) -> Option<u64> {
    let t = (days + OLE_EPOCH_DAYS) * DAY_100NS;
    (t.is_finite() && t > 0.0 && t < u64::MAX as f64).then_some(t as u64)
}

/// The names of saved Wi-Fi networks by profile number (L2ProfileId), from the WLAN service's
/// profiles: each holds its number (ProfileIndex) and, in MetaData\Channel Hints, the network name.
fn wifi_networks() -> HashMap<u32, String> {
    let mut v = HashMap::new();
    let Some(ifs) = RegKey::open_path(r"HKLM\SOFTWARE\Microsoft\WlanSvc\Interfaces") else { return v };
    for i in ifs.subkeys() {
        let Some(profiles) = ifs.open_sub(&format!(r"{}\Profiles", i)) else { continue };
        for p in profiles.subkeys() {
            let Some(k) = profiles.open_sub(&p) else { continue };
            let Some(index) = k.dword("ProfileIndex") else { continue };
            if let Some(name) = k.open_sub("MetaData").and_then(|m| m.raw("Channel Hints")).and_then(|(_, d)| ssid_of_hints(&d)) {
                v.insert(index, name);
            }
        }
    }
    v
}

/// The network name in a Channel Hints value: its length (4 bytes), then up to 32 bytes.
fn ssid_of_hints(d: &[u8]) -> Option<String> {
    let n = u32::from_le_bytes(d.get(..4)?.try_into().ok()?) as usize;
    let name = d.get(4..4 + n).filter(|_| (1..=32).contains(&n))?;
    let s = String::from_utf8_lossy(name).to_string();
    s.chars().all(|c| !c.is_control()).then_some(s)
}

// ---------------------------------------------------------------------------------------------
// Database
// ---------------------------------------------------------------------------------------------

/// One reader at a time: the page size of ESE is set for the whole process.
static LOCK: Mutex<()> = Mutex::new(());

/// What is read from the database: the names by id, and the rows of network use.
type Contents = (Vec<(i32, IdName)>, Vec<Usage>);

/// The names and the network use of the database, read from a copy.
fn read_database() -> Result<Contents, String> {
    let _one = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let windir = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let folder = windir.join(r"System32\sru");
    let db = folder.join("SRUDB.dat");
    if !db.exists() {
        return Err("SRUDB.dat not found on this PC".into());
    }
    let dir = TempFolder::new("SRUM")?;
    // The database first, then the logs that bring it up to date
    copy_file(&db, &dir.file("SRUDB.dat"))?;
    let mut logs: Vec<PathBuf> = std::fs::read_dir(&folder)
        .map_err(|e| format!("{}: {}", folder.display(), e))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let n = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            n.starts_with("sru") && (n.ends_with(".log") || n.ends_with(".jrs") || n == "sru.chk")
        })
        .collect();
    logs.sort();
    for l in &logs {
        let name = l.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        copy_file(l, &dir.file(&name))?;
    }
    let log_kb = std::fs::metadata(dir.file("SRU.log")).map(|m| m.len() / 1024).unwrap_or(0);
    open_and_read(dir.path(), log_kb)
}

fn check(rc: i32, what: &str) -> Result<(), String> {
    if rc < 0 {
        Err(format!("{} (database error {})", what, rc))
    } else {
        Ok(())
    }
}

/// Text for the ESE functions: NUL-terminated UTF-16.
fn wide(s: &str) -> Vec<u16> {
    win::wide(s)
}

struct Instance(JET_INSTANCE);
impl Drop for Instance {
    fn drop(&mut self) {
        unsafe { JetTerm2(self.0, JET_bitTermComplete) };
    }
}

struct Session(JET_SESID);
impl Drop for Session {
    fn drop(&mut self) {
        unsafe { JetEndSession(self.0, 0) };
    }
}

struct Attached<'a>(&'a Session, Vec<u16>);
impl Drop for Attached<'_> {
    fn drop(&mut self) {
        unsafe { JetDetachDatabaseW(self.0 .0, self.1.as_ptr()) };
    }
}

struct Database<'a>(&'a Session, u32);
impl Drop for Database<'_> {
    fn drop(&mut self) {
        unsafe { JetCloseDatabase(self.0 .0, self.1, 0) };
    }
}

struct Table<'a>(&'a Session, JET_TABLEID);
impl Drop for Table<'_> {
    fn drop(&mut self) {
        unsafe { JetCloseTable(self.0 .0, self.1) };
    }
}

impl Table<'_> {
    /// Column id and type.
    fn column(&self, name: &str) -> Option<(u32, u32)> {
        let mut def: JET_COLUMNDEF = unsafe { std::mem::zeroed() };
        def.cbStruct = std::mem::size_of::<JET_COLUMNDEF>() as u32;
        let n = wide(name);
        let rc = unsafe {
            JetGetTableColumnInfoW(self.0 .0, self.1, n.as_ptr(), &mut def as *mut _ as *mut _, def.cbStruct, COL_INFO)
        };
        (rc >= 0).then_some((def.columnid, def.coltyp))
    }

    /// The value of a column in the current row; None when it is null.
    fn value<'b>(&self, column: u32, buf: &'b mut Vec<u8>) -> Option<&'b [u8]> {
        loop {
            let mut got = 0u32;
            let rc = unsafe {
                JetRetrieveColumn(self.0 .0, self.1, column, buf.as_mut_ptr() as *mut _, buf.len() as u32, &mut got, 0, std::ptr::null_mut())
            };
            if rc == JET_wrnBufferTruncated as i32 && (got as usize) > buf.len() && got < 1 << 20 {
                buf.resize(got as usize, 0);
                continue;
            }
            if rc < 0 || rc == JET_wrnColumnNull as i32 {
                return None;
            }
            return Some(&buf[..(got as usize).min(buf.len())]);
        }
    }

    /// An integer column (1, 2, 4 or 8 bytes).
    fn int(&self, column: u32, buf: &mut Vec<u8>) -> Option<i64> {
        let v = self.value(column, buf)?;
        Some(match v.len() {
            1 => v[0] as i64,
            2 => i16::from_le_bytes([v[0], v[1]]) as i64,
            4 => i32::from_le_bytes(v.try_into().ok()?) as i64,
            8 => i64::from_le_bytes(v.try_into().ok()?),
            _ => return None,
        })
    }

    /// Calls `row` on every row, up to `max`.
    fn each(&self, max: usize, mut row: impl FnMut(&Self)) {
        let mut rc = unsafe { JetMove(self.0 .0, self.1, MOVE_FIRST, 0) };
        let mut n = 0;
        while rc >= 0 && n < max {
            row(self);
            n += 1;
            rc = unsafe { JetMove(self.0 .0, self.1, MOVE_NEXT, 0) };
        }
    }
}

/// Opens a table; Ok(None) when the database does not have it.
fn open_table<'a>(session: &'a Session, dbid: u32, name: &str) -> Result<Option<Table<'a>>, String> {
    let n = wide(name);
    let mut t: JET_TABLEID = 0;
    let rc = unsafe { JetOpenTableW(session.0, dbid, n.as_ptr(), std::ptr::null(), 0, JET_bitTableReadOnly, &mut t) };
    if rc == OBJECT_NOT_FOUND {
        return Ok(None);
    }
    check(rc, &format!("the table {} of SRUDB.dat could not be opened", name))?;
    Ok(Some(Table(session, t)))
}

/// Recovers the copy in `dir` from its logs and reads it.
fn open_and_read(dir: &Path, log_kb: u64) -> Result<Contents, String> {
    let folder = format!("{}\\", dir.display());
    let db_path = wide(&dir.join("SRUDB.dat").to_string_lossy());
    let mut page = 0u32;
    check(
        unsafe { JetGetDatabaseFileInfoW(db_path.as_ptr(), &mut page as *mut u32 as *mut _, 4, JET_DbInfoPageSize) },
        "the copy of SRUDB.dat could not be read",
    )?;
    unsafe {
        // For the whole process, before the instance is created
        JetSetSystemParameterW(std::ptr::null_mut(), 0, JET_paramDatabasePageSize, page as usize, std::ptr::null());
    }
    let mut raw: JET_INSTANCE = 0;
    let (name, display) = (wide("DeltaScope-SRUM"), wide("DeltaScope"));
    check(unsafe { JetCreateInstance2W(&mut raw, name.as_ptr(), display.as_ptr(), 0) }, "the database engine could not start")?;
    let mut instance = Instance(raw);
    let set_text = |inst: &mut Instance, param: u32, value: &str| {
        let w = wide(value);
        unsafe { JetSetSystemParameterW(&mut inst.0, 0, param, 0, w.as_ptr()) }
    };
    let set_num = |inst: &mut Instance, param: u32, value: usize| unsafe {
        JetSetSystemParameterW(&mut inst.0, 0, param, value, std::ptr::null())
    };
    for p in [JET_paramSystemPath, JET_paramLogFilePath, JET_paramTempPath, JET_paramAlternateDatabaseRecoveryPath] {
        check(set_text(&mut instance, p, &folder), "the database engine could not be set up")?;
    }
    check(set_text(&mut instance, JET_paramBaseName, "SRU"), "the database engine could not be set up")?;
    set_num(&mut instance, JET_paramNoInformationEvent, 1);
    if log_kb > 0 {
        set_num(&mut instance, JET_paramLogFileSize, log_kb as usize);
    }
    // Soft recovery: the transactions of the logs not yet in the database are applied to the copy
    check(unsafe { JetInit3W(&mut instance.0, std::ptr::null(), 0) }, "the copy of SRUDB.dat could not be brought up to date from its logs")?;
    let mut ses: JET_SESID = 0;
    let empty = wide("");
    check(unsafe { JetBeginSessionW(instance.0, &mut ses, empty.as_ptr(), empty.as_ptr()) }, "the database engine could not start")?;
    let session = Session(ses);
    check(unsafe { JetAttachDatabase2W(ses, db_path.as_ptr(), 0, JET_bitDbReadOnly) }, "the copy of SRUDB.dat could not be opened")?;
    let _attached = Attached(&session, db_path.clone());
    let mut dbid = 0u32;
    check(
        unsafe { JetOpenDatabaseW(ses, db_path.as_ptr(), std::ptr::null(), &mut dbid, JET_bitDbReadOnly) },
        "the copy of SRUDB.dat could not be opened",
    )?;
    let database = Database(&session, dbid);
    let open = |name: &str| open_table(&session, database.1, name);
    let mut buf = vec![0u8; 512];
    let mut ids = Vec::new();
    let mut rows = Vec::new();
    // A database without the table of network use: SRUM has not saved any yet
    let Some(network) = open(NETWORK_TABLE)? else {
        return Ok((ids, rows));
    };
    {
        let t = open(ID_TABLE)?.ok_or_else(|| "SRUDB.dat has no table SruDbIdMapTable".to_string())?;
        let (Some((ty, _)), Some((index, _)), Some((blob, _))) = (t.column("IdType"), t.column("IdIndex"), t.column("IdBlob")) else {
            return Err("SRUDB.dat has an unknown layout (SruDbIdMapTable)".into());
        };
        t.each(MAX_ROWS, |t| {
            let (Some(id_type), Some(id)) = (t.int(ty, &mut buf), t.int(index, &mut buf)) else { return };
            if let Some(name) = t.value(blob, &mut buf).and_then(|b| id_name(id_type as u8, b)) {
                ids.push((id as i32, name));
            }
        });
    }
    {
        let t = network;
        let col = |n: &str| t.column(n).ok_or_else(|| format!("SRUDB.dat has an unknown layout ({})", n));
        let (time, time_type) = col("TimeStamp")?;
        let (app, user, interface, sent, received) = (col("AppId")?.0, col("UserId")?.0, col("InterfaceLuid")?.0, col("BytesSent")?.0, col("BytesRecvd")?.0);
        let profile = t.column("L2ProfileId").map(|c| c.0);
        t.each(MAX_ROWS, |t| {
            let when = if time_type == JET_coltypDateTime {
                t.value(time, &mut buf).and_then(|v| v.try_into().ok()).map(f64::from_le_bytes).and_then(ole_to_filetime)
            } else {
                t.int(time, &mut buf).map(|v| v as u64)
            };
            let Some(when) = when else { return };
            rows.push(Usage {
                time: when,
                app: t.int(app, &mut buf).unwrap_or(0) as i32,
                user: t.int(user, &mut buf).unwrap_or(0) as i32,
                interface: t.int(interface, &mut buf).unwrap_or(0) as u64,
                profile: profile.and_then(|c| t.int(c, &mut buf)).unwrap_or(0) as u32,
                sent: t.int(sent, &mut buf).unwrap_or(0).max(0) as u64,
                received: t.int(received, &mut buf).unwrap_or(0).max(0) as u64,
            });
        });
    }
    drop(database);
    drop(_attached);
    drop(session);
    drop(instance);
    Ok((ids, rows))
}

// ---------------------------------------------------------------------------------------------
// Points of interest
// ---------------------------------------------------------------------------------------------

const GONE_REASON: &str =
    "A program that no longer exists, from a folder writable without administrator rights, sent much data over the network (10 MB or more in one day)";
const TEMP_REASON: &str = "A program in a temporary or download folder sent much data over the network (100 MB or more in one day)";

/// Folders programs are not installed in, where malware often runs from (`p` is lower case).
fn temporary_folder(p: &str) -> bool {
    [r"\appdata\local\temp\", r"\windows\temp\", r"\downloads\", r"\users\public\", r"\$recycle.bin\", r"\perflogs\"]
        .iter()
        .any(|f| p.contains(f))
}

/// "12.3 MB" (as text::size writes it) -> bytes, roughly.
fn parse_size(s: &str) -> Option<u64> {
    let (n, unit) = s.trim().split_once(' ')?;
    let n: f64 = n.parse().ok()?;
    let mult = match unit {
        "B" => 1u64,
        "KB" => 1 << 10,
        "MB" => 1 << 20,
        "GB" => 1 << 30,
        "TB" => 1 << 40,
        _ => return None,
    };
    Some((n * mult as f64) as u64)
}

/// Why a program's network use in a day deserves a look.
pub fn reason(it: &SysItem) -> Option<&'static str> {
    if it.key == UNREADABLE {
        return None;
    }
    let program = it.get(PROGRAM)?;
    let sent = it.get(SENT).and_then(parse_size).unwrap_or(0);
    let lower = program.to_lowercase();
    if it.get(STILL_THERE) == Some("no") && sent >= GONE_SENT && crate::rules::in_user_writable(program) {
        Some(GONE_REASON)
    } else if sent >= TEMP_SENT && local_file(program) && temporary_folder(&lower) {
        Some(TEMP_REASON)
    } else {
        None
    }
}

/// In a comparison: a new program-day is shown, and can deserve a look; the totals of a day grow
/// as the day goes on, and old days age out of the database.
pub fn classify(c: &mut Change) {
    let now = c.new_item.as_ref().and_then(reason);
    let before = c.old_item.as_ref().and_then(reason);
    match (c.kind, now) {
        (ChangeKind::Added, _) => {
            c.noise = false;
            if let Some(r) = now {
                c.add_reason(r);
            }
        }
        (ChangeKind::Modified, Some(r)) if before.is_none() => {
            c.noise = false;
            c.add_reason(r);
        }
        _ => c.noise = true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 36_000_000_000;

    fn names() -> (HashMap<i32, String>, HashMap<i32, String>) {
        let mut n = HashMap::new();
        n.insert(1, r"C:\Program Files\App\app.exe".to_string());
        n.insert(2, r"C:\Users\Bob\AppData\Local\Temp\x.exe".to_string());
        let mut a = HashMap::new();
        a.insert(9, "PC\\bob".to_string());
        (n, a)
    }

    /// Times shown in UTC, days of 24 hours.
    fn format(t: u64) -> String {
        let day = t / (24 * HOUR);
        format!("2026-12-{:02} {:02}:00:00", day % 28 + 1, (t / HOUR) % 24)
    }

    #[test]
    fn rows_are_grouped_per_program_and_day() {
        let (n, a) = names();
        let mut wifi = HashMap::new();
        wifi.insert(7, "Home".to_string());
        let wifi_luid = 71u64 << 48 | 5;
        let t0 = 100 * 24 * HOUR;
        let rows = vec![
            Usage { time: t0 + HOUR, app: 1, user: 9, interface: wifi_luid, profile: 7, sent: 1000, received: 5000 },
            Usage { time: t0 + 2 * HOUR, app: 1, user: 9, interface: 6 << 48, profile: 0, sent: 24, received: 0 },
            Usage { time: t0 + 25 * HOUR, app: 1, user: 9, interface: wifi_luid, profile: 7, sent: 1, received: 1 },
            Usage { time: t0 + 3 * HOUR, app: 2, user: 4, interface: 0, profile: 0, sent: 200 << 20, received: 0 },
            Usage { time: t0 + 4 * HOUR, app: 3, user: 9, interface: 0, profile: 0, sent: 0, received: 0 },
        ];
        let mut asked = Vec::new();
        let mut exists = |p: &str| {
            asked.push(p.to_string());
            Some(!p.contains("Temp"))
        };
        let items = group(&rows, &n, &a, &wifi, &format, &mut exists);
        assert_eq!(items.len(), 3);
        let first = &items[0];
        assert_eq!(first.key, format!(r"C:\Program Files\App\app.exe{}{}", SEP, &format(t0)[..10]));
        assert_eq!(first.get(SENT), Some("1.0 KB"));
        assert_eq!(first.get(RECEIVED), Some("4.9 KB"));
        assert_eq!(first.get(NETWORKS), Some("Ethernet, Wi-Fi"));
        assert_eq!(first.get(WIFI), Some("Home"));
        assert_eq!(first.get(ACCOUNTS), Some("PC\\bob"));
        assert_eq!(first.get(STILL_THERE), None);
        assert!(reason(first).is_none());
        let temp = items.iter().find(|i| i.get(PROGRAM).is_some_and(|p| p.contains("Temp"))).unwrap();
        assert_eq!(temp.get(STILL_THERE), Some("no"));
        assert_eq!(temp.get(SENT), Some("200 MB"));
        assert_eq!(reason(temp), Some(GONE_REASON));
        // Rows without traffic make no item
        assert!(!asked.iter().any(|p| p.contains("#3")));
    }

    #[test]
    fn what_deserves_a_look() {
        let item = |program: &str, sent: &str, gone: bool| {
            let mut it = SysItem::new("srum", format!("{}{}2026-12-01", program, SEP));
            it.set(PROGRAM, program);
            it.set(SENT, sent);
            if gone {
                it.set(STILL_THERE, "no");
            }
            it
        };
        assert_eq!(reason(&item(r"C:\Users\Bob\Downloads\tool.exe", "150 MB", false)), Some(TEMP_REASON));
        assert_eq!(reason(&item(r"C:\Users\Bob\Downloads\tool.exe", "50 MB", false)), None);
        assert_eq!(reason(&item(r"C:\Users\Bob\AppData\Roaming\x\y.exe", "12 MB", true)), Some(GONE_REASON));
        assert_eq!(reason(&item(r"C:\Users\Bob\AppData\Roaming\x\y.exe", "12 MB", false)), None);
        assert_eq!(reason(&item(r"C:\Program Files\Old\old.exe", "2.0 GB", true)), None);
        assert_eq!(reason(&item("Microsoft.WindowsStore_8wekyb3d8bbwe", "2.0 GB", false)), None);
        assert_eq!(reason(&SysItem::new("srum", UNREADABLE)), None);
        let mut c = compare_change(item(r"C:\Program Files\App\app.exe", "1.0 KB", false));
        classify(&mut c);
        assert!(!c.noise && !c.sensitive);
    }

    fn compare_change(it: SysItem) -> Change {
        crate::compare::sys_change(&it, ChangeKind::Added)
    }

    #[test]
    fn names_and_values_are_decoded() {
        let utf16 = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        assert_eq!(id_name(0, &utf16(r"\Device\HarddiskVolume3\Windows\x.exe")), Some(IdName::Name(r"\Device\HarddiskVolume3\Windows\x.exe".into())));
        assert_eq!(id_name(1, &utf16("")), None);
        let sid = [1u8, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3, 0, 0];
        assert_eq!(id_name(3, &sid), Some(IdName::Sid("S-1-5-21-1-2-3-1001".into())));
        assert_eq!(id_name(3, &sid[..10]), None);
        let devices = vec![(r"\Device\HarddiskVolume3".to_string(), "C:".to_string())];
        assert_eq!(program_name(r"\device\harddiskvolume3\windows\x.exe", &devices), r"C:\windows\x.exe");
        assert_eq!(program_name("!!SystemSettings.exe!2019/12/07:09:09:56!0![ext]", &devices), "SystemSettings.exe");
        assert_eq!(program_name("Microsoft.WindowsStore_8wekyb3d8bbwe", &devices), "Microsoft.WindowsStore_8wekyb3d8bbwe");
        assert_eq!(interface_kind(71 << 48 | 3), Some("Wi-Fi"));
        assert_eq!(interface_kind(244 << 48), Some("Mobile broadband"));
        assert_eq!(interface_kind(0), None);
        // 2000-01-01 00:00 UTC is OLE day 36526
        assert_eq!(ole_to_filetime(36526.0), Some(125_911_584_000_000_000));
        assert_eq!(ole_to_filetime(f64::NAN), None);
        assert_eq!(ssid_of_hints(&[4, 0, 0, 0, b'H', b'o', b'm', b'e', 0, 0]), Some("Home".into()));
        assert_eq!(ssid_of_hints(&[40, 0, 0, 0]), None);
        assert_eq!(parse_size("1.5 GB"), Some(1_610_612_736));
        assert_eq!(parse_size("12 B"), Some(12));
        assert_eq!(parse_size("x"), None);
    }

    #[test]
    fn network_use_of_this_pc() {
        let started = std::time::Instant::now();
        let items = items();
        let unread: Vec<&SysItem> = items.iter().filter(|i| i.key == UNREADABLE).collect();
        println!(
            "SRUM: {} program-days in {:?} ({} programs, {} with a point of interest)",
            items.len() - unread.len(),
            started.elapsed(),
            items.iter().filter_map(|i| i.get(PROGRAM)).collect::<BTreeSet<_>>().len(),
            items.iter().filter(|i| reason(i).is_some()).count()
        );
        for u in &unread {
            println!("SRUM not read: {}", u.get("Reason").unwrap_or(""));
        }
        // A PC that was just set up may have no network use saved yet (SRUM saves it every hour)
        if win::is_admin() {
            assert!(unread.is_empty(), "{:?}", unread.first().and_then(|u| u.get("Reason")));
        }
    }
}
