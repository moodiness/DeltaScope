//! Traces of program execution that Windows keeps on its own: Prefetch, BAM/DAM, UserAssist,
//! ShimCache (AppCompatCache), Amcache and the Program Compatibility Assistant (PCA).
//!
//! [`read_traces`] reads every source the current process is allowed to read. A source that
//! cannot be read is listed in [`TraceScan::problems`] with a short reason; the others still work.
//! Everything is strictly read-only: registry keys are opened with query/enumerate rights only,
//! files are opened for reading, and no system setting is changed.
//!
//! | Source     | Location                                                                    | Readable by |
//! |------------|-----------------------------------------------------------------------------|-------------|
//! | Prefetch   | `%SystemRoot%\Prefetch\*.pf`                                                | administrators |
//! | BAM/DAM    | `HKLM\SYSTEM\CurrentControlSet\Services\{bam,dam}\State\UserSettings\<SID>` | administrators |
//! | UserAssist | `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count` in `HKCU` and the user hives loaded under `HKU` | the user; other users' hives: administrators |
//! | ShimCache  | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`      | users |
//! | Amcache    | `%SystemRoot%\AppCompat\Programs\Amcache.hve`, `Root\InventoryApplicationFile`, and `InventoryApplicationFile.db` next to it on recent Windows 11 | administrators |
//! | PCA        | `%SystemRoot%\appcompat\pca\PcaAppLaunchDic.txt`, `PcaGeneralDb0.txt`, `PcaGeneralDb1.txt` (Windows 11 22H2 and later) | administrators |
//!
//! What each source means:
//! - **Prefetch**: one `.pf` file per program (per command line for hosts such as `svchost.exe`
//!   or `rundll32.exe`), updated about ten seconds after each start: up to 8 last run times and
//!   the run count. The program's path is found among the files it loaded while starting.
//!   Prefetching can be turned off, in which case the folder is empty.
//! - **BAM/DAM** (Background/Desktop Activity Moderator, Windows 10 1709 and later): the last run
//!   time of each program, per account. Only recent runs are kept.
//! - **UserAssist**: programs and shortcuts started from the Explorer shell (Start menu, taskbar,
//!   desktop, Explorer windows), per account, with a run count and the last run time. Nothing is
//!   recorded while the "Let Windows track app launches" privacy setting is off
//!   (`Start_TrackProgs` = 0), which is reported as a problem.
//! - **ShimCache**: executables the application compatibility engine looked at, most recent
//!   first, with the file's last modification time. On Windows 10/11 an entry does not prove
//!   that the program ran. The cache is saved to the registry at shutdown only, so programs first
//!   seen since the last restart are missing.
//! - **Amcache**: the inventory of executables Windows keeps for its compatibility checks, with
//!   their SHA-1, product, publisher, version, size and link date, and when Windows recorded
//!   them. Like ShimCache, an entry proves that the program was on the PC, not that it ran. The
//!   hive is copied first (see the `amcache` module).
//! - **PCA** (Program Compatibility Assistant, Windows 11 22H2 and later): the PCA service
//!   (PcaSvc) watches the programs started and keeps two kinds of text files. `PcaAppLaunchDic.txt`
//!   lists the programs launched from Explorer, one line each with its last launch
//!   (`<path>|<YYYY-MM-DD HH:MM:SS.mmm>`, UTC, UTF-8 or the ANSI code page). `PcaGeneralDb0.txt`
//!   and `PcaGeneralDb1.txt` (UTF-16LE without a byte order mark) hold what PCA noticed about
//!   programs it watched, such as an installer that failed or a driver a program tried to load:
//!   `<time UTC>|<status>|<path>|<product>|<publisher>|<version>|<program ID>|<message>`, the
//!   product and publisher in lower case, the path with environment variables such as
//!   `%USERPROFILE%` or `%programfiles%`. These are expanded with the environment of the account
//!   DeltaScope runs as, because a line does not tell which account ran the program: a program
//!   run from another account's profile shows under this account's profile. The status numbers
//!   (0, 2, 3...) are not documented by Microsoft and are not shown; the message is. Only the
//!   newest line about each program is kept. Both kinds of files prove that the program ran, and
//!   they outlive what clears the event logs and a disabled Prefetch. They are missing on older
//!   Windows and when the service never wrote them: then PCA lists nothing, and nothing is
//!   reported.
//!
//! The parsers ([`decompress_mam`], [`parse_prefetch`], [`parse_shimcache`],
//! [`parse_userassist`], [`parse_pca_launches`], [`parse_pca_general`]) work on raw bytes, so they
//! also accept files and values copied from another machine (UserAssist folder GUIDs are always
//! translated with this PC's folders, PCA paths expanded with this PC's environment).
//!
//! `windows-sys` 0.52 features used: `Wdk_Storage_FileSystem`, `Win32_Foundation`,
//! `Win32_Security`, `Win32_Security_Authorization`, `Win32_Storage_FileSystem`,
//! `Win32_System_Com`, `Win32_System_Diagnostics_Debug`, `Win32_System_Environment`,
//! `Win32_System_Registry`, `Win32_System_SystemInformation`, `Win32_System_Threading`,
//! `Win32_System_WindowsProgramming`, `Win32_UI_Shell`.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, OsString};
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::core::{GUID, PWSTR};
use windows_sys::Wdk::Storage::FileSystem::{
    RtlDecompressBufferEx, RtlGetCompressionWorkSpaceSize,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA,
    ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
    WIN32_ERROR,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::Storage::FileSystem::{
    FindClose, FindFirstFileW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    QueryDosDeviceW, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Diagnostics::Debug::{
    GetThreadErrorMode, SetThreadErrorMode, SEM_FAILCRITICALERRORS,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_ENUMERATE_SUB_KEYS,
    KEY_QUERY_VALUE, KEY_WOW64_64KEY, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::WindowsProgramming::{
    DRIVE_NO_ROOT_DIR, DRIVE_REMOTE, DRIVE_UNKNOWN,
};
use windows_sys::Win32::UI::Shell::{SHGetKnownFolderPath, KF_FLAG_DONT_VERIFY};

use crate::model::fold_path;

// =================================================================================================
// Public types
// =================================================================================================

/// Where a trace comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TraceSource {
    /// `%SystemRoot%\Prefetch\*.pf` files.
    Prefetch,
    /// Background / Desktop Activity Moderator registry entries.
    Bam,
    /// Explorer's UserAssist registry entries.
    UserAssist,
    /// The application compatibility cache (AppCompatCache).
    ShimCache,
    /// The inventory of programs in Amcache.hve.
    Amcache,
    /// The text files of the Program Compatibility Assistant.
    Pca,
}

impl TraceSource {
    /// Every source, in the order [`read_traces`] reads them.
    pub const ALL: [TraceSource; 6] = [
        TraceSource::Prefetch,
        TraceSource::Bam,
        TraceSource::UserAssist,
        TraceSource::ShimCache,
        TraceSource::Amcache,
        TraceSource::Pca,
    ];

    /// Short display name.
    pub fn label(self) -> &'static str {
        match self {
            TraceSource::Prefetch => "Prefetch",
            TraceSource::Bam => "BAM/DAM",
            TraceSource::UserAssist => "UserAssist",
            TraceSource::ShimCache => "ShimCache",
            TraceSource::Amcache => "Amcache",
            TraceSource::Pca => "PCA",
        }
    }

    /// Whether a trace of this source proves that the program ran (ShimCache and Amcache only
    /// prove that it was on the PC).
    pub fn proves_run(self) -> bool {
        !matches!(self, TraceSource::ShimCache | TraceSource::Amcache)
    }
}

/// One program known to have run (or, for ShimCache, to have been seen).
#[derive(Clone, Debug)]
pub struct Trace {
    pub source: TraceSource,
    /// Win32 path ("C:\\Windows\\System32\\cmd.exe") when it can be resolved; otherwise the best
    /// name available (the executable name from Prefetch, a Store app ID from BAM or UserAssist...).
    pub path: String,
    /// FILETIMEs (UTC, 100 ns since 1601) of the runs known, newest first: up to 8 for Prefetch,
    /// 1 for BAM/DAM, UserAssist and the PCA launch list, none for ShimCache, Amcache and the
    /// other PCA files.
    pub runs: Vec<u64>,
    /// Number of runs (Prefetch, UserAssist); 0 when unknown.
    pub run_count: u32,
    /// BAM/DAM and UserAssist: SID string of the account; empty otherwise.
    pub sid: String,
    /// ShimCache: last modification time of the file as the cache recorded it; 0 otherwise.
    pub file_time: u64,
    /// ShimCache: position in the cache (0 = most recent); 0 otherwise.
    pub position: u32,
    /// Prefetch: the .pf file name; BAM: "bam" or "dam"; UserAssist: the GUID of the Count key;
    /// Amcache: the SHA-1; PCA: the name of the file.
    pub detail: String,
    /// Properties of the program this source gives (Amcache: SHA-1, product, publisher...; PCA:
    /// its message, product, publisher, version).
    pub facts: Vec<(&'static str, String)>,
}

impl Trace {
    fn new(source: TraceSource, path: String) -> Trace {
        Trace {
            source,
            path,
            runs: Vec::new(),
            run_count: 0,
            sid: String::new(),
            file_time: 0,
            position: 0,
            detail: String::new(),
            facts: Vec::new(),
        }
    }

    /// The most recent run time known, if any.
    pub fn last_run(&self) -> Option<u64> {
        self.runs.first().copied()
    }
}

/// Result of [`read_traces`].
#[derive(Clone, Debug, Default)]
pub struct TraceScan {
    pub traces: Vec<Trace>,
    /// What could not be read, e.g. (Prefetch, "access denied: administrator rights are needed").
    pub problems: Vec<(TraceSource, String)>,
}

/// Content of a prefetch file, as read by [`parse_prefetch`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrefetchInfo {
    /// Format version: 17 (XP), 23 (Vista, 7), 26 (8.x), 30 (10, 11), 31 (recent Windows 11).
    pub version: u32,
    /// Executable name as recorded, usually in upper case ("CMD.EXE"), cut to 29 characters.
    pub exe_name: String,
    /// Last run times (FILETIMEs), newest first, without the empty slots.
    pub runs: Vec<u64>,
    /// Number of runs; 0 when the layout is unknown or the value is not plausible.
    pub run_count: u32,
    /// Files loaded while the program started ("\VOLUME{...}\WINDOWS\SYSTEM32\NTDLL.DLL").
    pub files: Vec<String>,
    /// Device path of each volume ("\VOLUME{01d8...-...}") and its serial number.
    pub volumes: Vec<(String, u32)>,
}

// =================================================================================================
// Scan
// =================================================================================================

/// Reads every trace of program execution this process is allowed to read.
///
/// Never fails: what cannot be read is reported in [`TraceScan::problems`]. Within each source
/// the traces are sorted newest run first (ShimCache: in cache order).
pub fn read_traces() -> TraceScan {
    let mut scan = TraceScan::default();
    let devices = dos_device_map();
    read_prefetch(&mut scan);
    read_bam(&mut scan, &devices);
    read_userassist(&mut scan);
    read_shimcache(&mut scan, &devices);
    read_amcache(&mut scan);
    read_pca(&mut scan);
    scan
}

const ACCESS_DENIED_ADMIN: &str = "access denied: administrator rights are needed";

/// Short English reason for a registry error.
fn describe_registry_error(code: WIN32_ERROR) -> String {
    match code {
        ERROR_ACCESS_DENIED => ACCESS_DENIED_ADMIN.to_string(),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => {
            "registry key or value not found".to_string()
        }
        _ => format!("registry read failed (Windows error {code})"),
    }
}

/// Sorts traces by most recent run, newest first; traces without a run go last.
fn sort_newest_first(traces: &mut [Trace]) {
    traces.sort_by_key(|trace| Reverse(trace.last_run()));
}

// =================================================================================================
// Prefetch
// =================================================================================================

/// Reads `%SystemRoot%\Prefetch\*.pf`.
fn read_prefetch(scan: &mut TraceScan) {
    let source = TraceSource::Prefetch;
    let folder = windows_directory().join("Prefetch");
    let entries = match std::fs::read_dir(&folder) {
        Ok(entries) => entries,
        Err(error) => {
            let reason = match error.kind() {
                ErrorKind::PermissionDenied => ACCESS_DENIED_ADMIN.to_string(),
                ErrorKind::NotFound => {
                    "the Prefetch folder does not exist (prefetching may be disabled)".to_string()
                }
                _ => format!(
                    "cannot list the Prefetch folder (Windows error {})",
                    error.raw_os_error().unwrap_or(0)
                ),
            };
            scan.problems.push((source, reason));
            return;
        }
    };

    let mut traces = Vec::new();
    let (mut found, mut denied, mut unreadable, mut invalid) = (0usize, 0usize, 0usize, 0usize);
    // Volume serial numbers of the drives, looked up once and only when needed.
    let mut drives: Option<Vec<(u32, String)>> = None;
    let mut case_cache = HashMap::new();

    for entry in entries {
        let Ok(entry) = entry else {
            unreadable += 1;
            continue;
        };
        let path = entry.path();
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pf"))
        {
            continue;
        }
        found += 1;
        let raw = match std::fs::read(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                denied += 1;
                continue;
            }
            Err(_) => {
                unreadable += 1;
                continue;
            }
        };
        let Some(info) = decompress_mam(&raw).as_deref().and_then(parse_prefetch) else {
            invalid += 1;
            continue;
        };
        let drives = drives.get_or_insert_with(volume_serials);
        let program = match resolve_prefetch_path(&info, drives) {
            Some(resolved) => true_case_path(&resolved, &mut case_cache),
            None => info.exe_name.clone(),
        };
        let mut trace = Trace::new(source, program);
        trace.runs = info.runs;
        trace.run_count = info.run_count;
        trace.detail = entry.file_name().to_string_lossy().into_owned();
        traces.push(trace);
    }

    if found == 0 && unreadable == 0 {
        scan.problems.push((source, prefetch_off_reason()));
    }
    if denied > 0 {
        let reason = if denied == found {
            ACCESS_DENIED_ADMIN.to_string()
        } else {
            format!("{denied} of {found} files: {ACCESS_DENIED_ADMIN}")
        };
        scan.problems.push((source, reason));
    }
    if unreadable > 0 {
        scan.problems
            .push((source, format!("{unreadable} files could not be read")));
    }
    if invalid > 0 {
        scan.problems.push((
            source,
            format!("{invalid} files are damaged or in an unknown format"),
        ));
    }
    sort_newest_first(&mut traces);
    scan.traces.extend(traces);
}

/// Largest decompressed prefetch file accepted (real ones are well under 10 MiB).
const MAX_DECOMPRESSED_SIZE: usize = 64 << 20;

/// Decompresses a Windows 10/11 prefetch file.
///
/// Compressed layout ("MAM" header, 8 bytes, then the compressed stream):
///
/// | Offset | Size | Content |
/// |--------|------|---------|
/// | 0      | 3    | "MAM" |
/// | 3      | 1    | low nibble: compression format (4 = XPRESS Huffman, the one Windows uses; 2 LZNT1 and 3 XPRESS are accepted too); high nibble set: a CRC32 follows (never seen in prefetch files) |
/// | 4      | 4    | total uncompressed size |
/// | 8      | 4    | CRC32, only when flagged (skipped, not verified) |
/// | 8/12   | ...  | compressed data |
///
/// Decompression is done by ntdll (`RtlDecompressBufferEx`). Data that already starts with the
/// uncompressed layout (version, then "SCCA" at offset 4) is returned as is. Returns `None` for
/// anything else or when the data cannot be decompressed.
pub fn decompress_mam(data: &[u8]) -> Option<Vec<u8>> {
    if data.get(4..8) == Some(b"SCCA".as_slice()) {
        return Some(data.to_vec());
    }
    if data.get(0..3)? != b"MAM" {
        return None;
    }
    let flags = *data.get(3)?;
    let format = u16::from(flags & 0x0F);
    if !(2..=4).contains(&format) {
        return None;
    }
    let size = read_u32(data, 4)? as usize;
    if size == 0 || size > MAX_DECOMPRESSED_SIZE {
        return None;
    }
    let payload = data.get(if flags & 0xF0 != 0 { 12 } else { 8 }..)?;
    if payload.is_empty() {
        return None;
    }
    let payload_size = u32::try_from(payload.len()).ok()?;

    let (mut buffer_workspace, mut fragment_workspace) = (0u32, 0u32);
    // SAFETY: both pointers are valid for writes of a u32.
    let status = unsafe {
        RtlGetCompressionWorkSpaceSize(format, &mut buffer_workspace, &mut fragment_workspace)
    };
    if status < 0 {
        return None;
    }
    // RtlDecompressBufferEx needs the "fragment" work space size.
    let mut workspace = vec![0u8; fragment_workspace.max(1) as usize];
    let mut output = vec![0u8; size];
    let mut final_size = 0u32;
    // SAFETY: `output` is writable for `size` bytes, `payload` readable for `payload_size` bytes,
    // and `workspace` has the size ntdll asked for.
    let status = unsafe {
        RtlDecompressBufferEx(
            format,
            output.as_mut_ptr(),
            size as u32,
            payload.as_ptr(),
            payload_size,
            &mut final_size,
            workspace.as_mut_ptr().cast::<c_void>(),
        )
    };
    if status < 0 || final_size == 0 || final_size as usize > size {
        return None;
    }
    output.truncate(final_size as usize);
    Some(output)
}

/// Where the run information of a prefetch format version lives (see [`parse_prefetch`]).
/// Offsets are from the start of the decompressed file; the file information block starts at
/// 0x54, right after the 84-byte header, and ends where the file metrics array starts.
struct PrefetchLayout {
    /// First last-run FILETIME.
    run_times: usize,
    /// Number of last-run FILETIMEs.
    run_time_slots: usize,
    /// Run count (versions 30/31: see [`prefetch_run_count_offset`]).
    run_count: usize,
    /// Size of one volume information entry.
    volume_entry: usize,
}

/// Layout of a format version (table in [`parse_prefetch`]), `None` for unknown versions.
fn prefetch_layout(version: u32) -> Option<PrefetchLayout> {
    let (run_times, run_time_slots, run_count, volume_entry) = match version {
        17 => (0x78, 1, 0x90, 40),
        23 => (0x80, 1, 0x98, 104),
        26 => (0x80, 8, 0xD0, 104),
        30 | 31 => (0x80, 8, 0xD0, 96),
        _ => return None,
    };
    Some(PrefetchLayout {
        run_times,
        run_time_slots,
        run_count,
        volume_entry,
    })
}

/// Offset of the run count, or `None` when the layout is not a known one.
///
/// Versions 30 and 31 come in two layouts (libscca's "variant 1", 220 bytes of file
/// information, and "variant 2", 212 bytes; version 31 is like variant 2) that put the run
/// count 8 bytes apart. The file metrics array starts right after the file information, so its
/// offset tells them apart: 0x130 means the run count is at 0xD0, 0x128 means it is at 0xC8.
/// (PECmd tests the u32 at 0xCC instead, which is non-zero in variant 2 only; both agree on real
/// files.) Any other offset is an unknown layout and no run count is read.
fn prefetch_run_count_offset(
    version: u32,
    layout: &PrefetchLayout,
    metrics: usize,
) -> Option<usize> {
    let offset = match version {
        30 | 31 => match metrics {
            0x130 => 0xD0,
            0x128 => 0xC8,
            _ => return None,
        },
        _ => layout.run_count,
    };
    // The field must lie inside the file information block.
    (offset + 4 <= metrics).then_some(offset)
}

/// Parses a decompressed prefetch file (versions 17, 23, 26, 30 and 31).
///
/// Header (84 bytes) and the start of the file information block, common to all versions:
///
/// | Offset | Size | Content |
/// |--------|------|---------|
/// | 0x00   | 4    | format version |
/// | 0x04   | 4    | "SCCA" |
/// | 0x0C   | 4    | file size |
/// | 0x10   | 60   | executable name, UTF-16LE, NUL-terminated (29 characters at most) |
/// | 0x4C   | 4    | prefetch hash (the hex number in the file name) |
/// | 0x54   | 4    | file metrics array offset |
/// | 0x64   | 4    | filename strings offset (NUL-terminated UTF-16LE strings) |
/// | 0x68   | 4    | filename strings size in bytes |
/// | 0x6C   | 4    | volumes information offset |
/// | 0x70   | 4    | number of volumes |
/// | 0x74   | 4    | volumes information size in bytes |
///
/// Then, by version (from libscca's "Windows Prefetch File (PF) format" and PECmd):
///
/// | Version | Last run FILETIMEs | Run count | File metrics array | Volume entry |
/// |---------|--------------------|-----------|--------------------|--------------|
/// | 17      | 1 at 0x78          | 0x90      | 0x98               | 40 bytes     |
/// | 23      | 1 at 0x80          | 0x98      | 0xF0               | 104 bytes    |
/// | 26      | 8 at 0x80          | 0xD0      | 0x130              | 104 bytes    |
/// | 30, 31  | 8 at 0x80          | 0xD0      | 0x130 ("variant 1") | 96 bytes    |
/// | 30, 31  | 8 at 0x80          | 0xC8      | 0x128 ("variant 2") | 96 bytes    |
///
/// For versions 30 and 31 the file metrics array offset (at 0x54) tells the two layouts apart;
/// with any other offset the run count is unknown (0). Each volume information entry starts with
/// the device path offset (relative to the volumes information) and length in characters, the
/// volume creation time (at +8) and the volume serial number (at +16).
///
/// Empty run time slots are skipped; a run count smaller than the number of run times recorded
/// is not plausible and reported as 0. Returns `None` when the data is not a prefetch file of a
/// known version.
pub fn parse_prefetch(data: &[u8]) -> Option<PrefetchInfo> {
    let version = read_u32(data, 0)?;
    if data.get(4..8)? != b"SCCA" {
        return None;
    }
    let layout = prefetch_layout(version)?;
    let exe_name = utf16_until_nul(data.get(0x10..0x4C)?);
    let metrics = read_u32(data, 0x54)? as usize;
    let strings_offset = read_u32(data, 0x64)? as usize;
    let strings_size = read_u32(data, 0x68)? as usize;
    let volumes_offset = read_u32(data, 0x6C)? as usize;
    let volume_count = read_u32(data, 0x70)? as usize;
    let volumes_size = read_u32(data, 0x74)? as usize;

    // A file information block too small to hold the run times is not a layout we know.
    if metrics < layout.run_times + 8 * layout.run_time_slots {
        return None;
    }
    let mut runs = Vec::with_capacity(layout.run_time_slots);
    for slot in 0..layout.run_time_slots {
        let time = read_u64(data, layout.run_times + 8 * slot)?;
        if is_valid_filetime(time) {
            runs.push(time);
        }
    }
    runs.sort_unstable_by(|a, b| b.cmp(a));

    let mut run_count = prefetch_run_count_offset(version, &layout, metrics)
        .and_then(|offset| read_u32(data, offset))
        .unwrap_or(0);
    // Every run time recorded is a run: a smaller count is not the run count.
    if (run_count as usize) < runs.len() {
        run_count = 0;
    }

    Some(PrefetchInfo {
        version,
        exe_name,
        runs,
        run_count,
        files: prefetch_strings(data, strings_offset, strings_size),
        volumes: prefetch_volumes(
            data,
            volumes_offset,
            volumes_size,
            volume_count,
            layout.volume_entry,
        ),
    })
}

/// The NUL-separated UTF-16LE strings of the filename strings section (empty if out of range).
fn prefetch_strings(data: &[u8], offset: usize, size: usize) -> Vec<String> {
    let Some(bytes) = offset
        .checked_add(size)
        .and_then(|end| data.get(offset..end))
    else {
        return Vec::new();
    };
    utf16_units(bytes)
        .split(|&unit| unit == 0)
        .filter(|units| !units.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

/// Device path and serial number of each volume information entry. The entries and the device
/// paths they point to must lie inside the volumes information block (empty if out of range).
fn prefetch_volumes(
    data: &[u8],
    offset: usize,
    size: usize,
    count: usize,
    entry_size: usize,
) -> Vec<(String, u32)> {
    let Some(block) = offset
        .checked_add(size)
        .and_then(|end| data.get(offset..end))
    else {
        return Vec::new();
    };
    block
        .chunks_exact(entry_size)
        .take(count)
        .filter_map(|entry| {
            let path_offset = read_u32(entry, 0)? as usize;
            let path_bytes = (read_u32(entry, 4)? as usize).checked_mul(2)?;
            let serial = read_u32(entry, 16)?;
            let device =
                utf16_until_nul(block.get(path_offset..path_offset.checked_add(path_bytes)?)?);
            (!device.is_empty()).then_some((device, serial))
        })
        .collect()
}

/// Full Win32 path of the program a prefetch file describes, if it can be resolved.
///
/// The program is the first filename string whose last component is the executable name. The
/// name in the header is cut to 29 characters, so a longer name only has to start with it, and
/// an ".EXE" is then preferred to a DLL or resource file whose name starts the same way. Its
/// volume device path prefix ("\VOLUME{...}" or "\DEVICE\HARDDISKVOLUME1") is replaced by the
/// drive whose serial number matches the volume's; `drives` maps serial numbers to drives ("C:").
fn resolve_prefetch_path(info: &PrefetchInfo, drives: &[(u32, String)]) -> Option<String> {
    let exe = info.exe_name.to_uppercase();
    if exe.is_empty() {
        return None;
    }
    let maybe_cut = info.exe_name.encode_utf16().count() >= 29;
    let (mut program, mut fallback) = (None, None);
    for file in &info.files {
        let upper = file.to_uppercase();
        let Some((_, name)) = upper.rsplit_once('\\') else {
            continue;
        };
        if name == exe || (maybe_cut && name.starts_with(&exe) && name.ends_with(".EXE")) {
            program = Some(file);
            break;
        }
        if maybe_cut && name.starts_with(&exe) {
            fallback.get_or_insert(file);
        }
    }
    let program = program.or(fallback)?;
    info.volumes.iter().find_map(|(device, serial)| {
        let rest = strip_prefix_ignore_case(program, device)?;
        if !rest.starts_with('\\') {
            return None;
        }
        let (_, drive) = drives
            .iter()
            .find(|(drive_serial, _)| drive_serial == serial)?;
        Some(format!("{drive}{rest}"))
    })
}

/// Serial number → drive ("C:") of every local drive with a readable volume.
fn volume_serials() -> Vec<(u32, String)> {
    // An empty card reader or DVD drive must fail quietly rather than show a dialog.
    let _quiet = CriticalErrorsSilenced::new();
    drive_letters()
        .filter_map(|drive| {
            let root = wide(&format!("{drive}\\"));
            // SAFETY: `root` is a NUL-terminated UTF-16 string.
            let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
            // Network drives can hang for a long time and hold no prefetched volume.
            if matches!(kind, DRIVE_UNKNOWN | DRIVE_NO_ROOT_DIR | DRIVE_REMOTE) {
                return None;
            }
            let mut serial = 0u32;
            // SAFETY: `root` is NUL-terminated, `serial` is writable, the other buffers are
            // null with zero sizes, which the API allows.
            let ok = unsafe {
                GetVolumeInformationW(
                    root.as_ptr(),
                    null_mut(),
                    0,
                    &mut serial,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    0,
                )
            };
            (ok != 0).then_some((serial, drive))
        })
        .collect()
}

/// Rebuilds a drive path recorded in upper case ("C:\WINDOWS\SYSTEM32\CMD.EXE") with the case the
/// file system stores ("C:\Windows\System32\cmd.exe"), one component at a time, as far as the
/// folders can be listed; the rest is kept as recorded. `cache` keeps the folders and files
/// already looked up (key: upper-case path).
pub(crate) fn true_case_path(path: &str, cache: &mut HashMap<String, Option<String>>) -> String {
    let bytes = path.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return path.to_string();
    }
    let mut current = path[..2].to_ascii_uppercase();
    let mut components = path[3..].split('\\');
    while let Some(component) = components.next() {
        let candidate = format!("{current}\\{component}");
        let plain_name = !component.is_empty() && !component.contains(['*', '?']);
        let found = if plain_name {
            cache
                .entry(candidate.to_uppercase())
                .or_insert_with(|| {
                    find_file_name(&candidate).map(|name| format!("{current}\\{name}"))
                })
                .clone()
        } else {
            None
        };
        match found {
            Some(real) => current = real,
            None => {
                // Not found (or not listable): keep the remaining components as recorded.
                let mut rest = candidate;
                for component in components {
                    rest.push('\\');
                    rest.push_str(component);
                }
                return rest;
            }
        }
    }
    current
}

/// Name of a file or folder as the file system stores it, or `None` if it cannot be found.
fn find_file_name(path: &str) -> Option<String> {
    let path = wide(path);
    // SAFETY: WIN32_FIND_DATAW is plain data, valid when zeroed.
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is NUL-terminated and `data` is writable.
    let handle = unsafe { FindFirstFileW(path.as_ptr(), &mut data) };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: `handle` is a valid search handle, closed once.
    unsafe { FindClose(handle) };
    let name = utf16_units_until_nul(&data.cFileName);
    (!name.is_empty()).then_some(name)
}

// =================================================================================================
// BAM / DAM
// =================================================================================================

/// BAM/DAM keys, with the label stored in [`Trace::detail`].
const BAM_KEYS: [(&str, &str); 3] = [
    (
        "bam",
        r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
    ),
    (
        "dam",
        r"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings",
    ),
    // Windows 10 before version 1809.
    ("bam", r"SYSTEM\CurrentControlSet\Services\bam\UserSettings"),
];

/// Reads the BAM/DAM entries of every account: `<key>\<SID>`, one value per program, named
/// after the program's NT device path (or a Store app ID).
fn read_bam(scan: &mut TraceScan, devices: &[(String, String)]) {
    let source = TraceSource::Bam;
    let hklm = RegKey::root(HKEY_LOCAL_MACHINE);
    let mut traces = Vec::new();
    let (mut opened, mut denied_keys, mut accounts, mut denied_accounts) = (0, 0, 0, 0);
    let mut errors = Vec::new();

    for (label, path) in BAM_KEYS {
        let root = match hklm.open(path) {
            Ok(key) => key,
            Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => continue,
            Err(ERROR_ACCESS_DENIED) => {
                denied_keys += 1;
                continue;
            }
            Err(code) => {
                errors.push(code);
                continue;
            }
        };
        opened += 1;
        let sids = match root.subkey_names() {
            Ok(sids) => sids,
            Err(code) => {
                errors.push(code);
                continue;
            }
        };
        for sid in sids {
            accounts += 1;
            let values = match root.open(&sid).and_then(|key| key.values()) {
                Ok(values) => values,
                Err(ERROR_ACCESS_DENIED) => {
                    denied_accounts += 1;
                    continue;
                }
                Err(code) => {
                    errors.push(code);
                    continue;
                }
            };
            for value in values.into_iter().filter(|value| value.kind == REG_BINARY) {
                let Some(last_run) = parse_bam_value(&value.name, &value.data) else {
                    continue;
                };
                let program = device_path_to_win32(&value.name, devices).unwrap_or(value.name);
                let mut trace = Trace::new(source, program);
                trace.runs.push(last_run);
                trace.sid = sid.clone();
                trace.detail = label.to_string();
                traces.push(trace);
            }
        }
    }

    if opened == 0 {
        let reason = if denied_keys > 0 {
            ACCESS_DENIED_ADMIN.to_string()
        } else if let Some(code) = errors.first() {
            describe_registry_error(*code)
        } else {
            "registry key not found: BAM is not available on this system".to_string()
        };
        scan.problems.push((source, reason));
    } else {
        if denied_keys > 0 {
            scan.problems
                .push((source, format!("some keys: {ACCESS_DENIED_ADMIN}")));
        }
        if denied_accounts > 0 {
            scan.problems.push((
                source,
                format!("{denied_accounts} of {accounts} accounts: {ACCESS_DENIED_ADMIN}"),
            ));
        }
        if let Some(code) = errors.first() {
            scan.problems.push((
                source,
                format!("some entries: {}", describe_registry_error(*code)),
            ));
        }
    }
    sort_newest_first(&mut traces);
    scan.traces.extend(traces);
}

/// Last run time recorded in a BAM/DAM value: the first 8 bytes of the data are a FILETIME
/// (the data is 24 bytes long; the rest is not used here). Returns `None` for the bookkeeping
/// values ("Version", "SequenceNumber", which are DWORDs) and for empty times.
fn parse_bam_value(name: &str, data: &[u8]) -> Option<u64> {
    if name.is_empty()
        || name.eq_ignore_ascii_case("Version")
        || name.eq_ignore_ascii_case("SequenceNumber")
    {
        return None;
    }
    let time = read_u64(data, 0)?;
    is_valid_filetime(time).then_some(time)
}

/// NT device path → drive of every drive letter ("\Device\HarddiskVolume3" → "C:"), from
/// `QueryDosDeviceW`. Drives that are not plain devices (SUBST drives) are left out.
pub(crate) fn dos_device_map() -> Vec<(String, String)> {
    let mut map = Vec::new();
    let mut buffer = vec![0u16; 1024];
    for drive in drive_letters() {
        let name = wide(&drive);
        // SAFETY: `name` is NUL-terminated and `buffer` is writable for its length.
        let len =
            unsafe { QueryDosDeviceW(name.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
        if len == 0 {
            continue;
        }
        // A list of NUL-terminated strings; the first one is the current target.
        let target = utf16_units_until_nul(&buffer[..len as usize]);
        if strip_prefix_ignore_case(&target, r"\Device\").is_some() {
            map.push((target, drive));
        }
    }
    map
}

/// Converts an NT device path ("\Device\HarddiskVolume3\Windows\System32\cmd.exe") to a Win32
/// path ("C:\Windows\System32\cmd.exe") with a device → drive mapping such as
/// [`dos_device_map`] returns. Network paths ("\Device\Mup\server\share\...") become UNC paths.
/// Returns `None` when no device matches (an app ID, a volume without a drive letter...).
pub(crate) fn device_path_to_win32(path: &str, devices: &[(String, String)]) -> Option<String> {
    if let Some(rest) = strip_prefix_ignore_case(path, r"\Device\Mup\") {
        return Some(format!(r"\\{rest}"));
    }
    devices.iter().find_map(|(device, drive)| {
        let rest = strip_prefix_ignore_case(path, device)?;
        // "\Device\HarddiskVolume1" must not match "\Device\HarddiskVolume10\...".
        (rest.is_empty() || rest.starts_with('\\')).then(|| format!("{drive}{rest}"))
    })
}

// =================================================================================================
// UserAssist
// =================================================================================================

const USERASSIST_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";

/// Size of a UserAssist entry since Windows 7.
const USERASSIST_ENTRY_SIZE: usize = 72;

/// Reads UserAssist from the current user's hive and from every other user hive loaded under
/// `HKEY_USERS` (other users' hives need administrator rights).
fn read_userassist(scan: &mut TraceScan) {
    let source = TraceSource::UserAssist;
    let current_sid = current_user_sid().unwrap_or_default();
    let mut folders = KnownFolders::new(&current_sid);
    let mut traces = Vec::new();
    // Other users' hives (or their UserAssist keys) this process may not read.
    let mut denied_hives = 0;

    // HKCU is the current user's hive (first in the list): it is not read a second time through
    // HKU\<SID>.
    let mut hives = vec![(RegKey::root(HKEY_CURRENT_USER), current_sid.clone())];
    let users = RegKey::root(HKEY_USERS);
    match users.subkey_names() {
        Ok(names) => {
            for sid in names {
                if !is_user_hive_name(&sid) || sid.eq_ignore_ascii_case(&current_sid) {
                    continue;
                }
                match users.open(&sid) {
                    Ok(hive) => hives.push((hive, sid)),
                    Err(ERROR_ACCESS_DENIED) => denied_hives += 1,
                    // Unloaded in the meantime.
                    Err(_) => {}
                }
            }
        }
        Err(code) => scan.problems.push((
            source,
            format!(
                "cannot list the loaded user profiles: {}",
                describe_registry_error(code)
            ),
        )),
    }

    let (mut found_key, mut not_tracked) = (false, 0);
    for (index, (hive, sid)) in hives.iter().enumerate() {
        if !tracks_app_launches(hive) {
            not_tracked += 1;
        }
        let root = match hive.open(USERASSIST_KEY) {
            Ok(root) => root,
            Err(ERROR_ACCESS_DENIED) if index > 0 => {
                denied_hives += 1;
                continue;
            }
            Err(ERROR_ACCESS_DENIED) => {
                scan.problems
                    .push((source, format!("current user: {ACCESS_DENIED_ADMIN}")));
                continue;
            }
            Err(_) => continue,
        };
        found_key = true;
        let Ok(guids) = root.subkey_names() else {
            continue;
        };
        for guid in guids {
            let Ok(values) = root
                .open(&format!(r"{guid}\Count"))
                .and_then(|key| key.values())
            else {
                continue;
            };
            for value in values.iter().filter(|value| value.kind == REG_BINARY) {
                let mut resolve = |id: &str| folders.resolve(id, sid);
                let Some((program, run_count, last_run)) =
                    parse_userassist_with(&value.name, &value.data, &mut resolve)
                else {
                    continue;
                };
                let mut trace = Trace::new(source, program);
                trace.runs.push(last_run);
                trace.run_count = run_count;
                trace.sid = sid.clone();
                trace.detail = guid.clone();
                traces.push(trace);
            }
        }
    }

    if not_tracked > 0 {
        let whose = if hives.len() == 1 {
            String::new()
        } else {
            format!(" for {not_tracked} of {} user profiles", hives.len())
        };
        scan.problems.push((
            source,
            format!(
                "app launch tracking is turned off{whose} (Start_TrackProgs = 0, Settings > \
                 Privacy > General): Windows records no new entries"
            ),
        ));
    }
    if denied_hives > 0 {
        let profiles = if denied_hives == 1 {
            "profile"
        } else {
            "profiles"
        };
        scan.problems.push((
            source,
            format!("{denied_hives} other user {profiles}: {ACCESS_DENIED_ADMIN}"),
        ));
    }
    if !found_key && denied_hives == 0 {
        scan.problems.push((
            source,
            "registry key not found in the loaded user profiles".to_string(),
        ));
    }
    sort_newest_first(&mut traces);
    scan.traces.extend(traces);
}

/// Why the Prefetch folder holds no files: the SysMain service, which writes them, is disabled
/// (often done on SSDs), or prefetching is turned off.
fn prefetch_off_reason() -> String {
    let hklm = RegKey::root(HKEY_LOCAL_MACHINE);
    let dword = |path: &str, name: &str| match hklm.open(path).and_then(|key| key.value(name)) {
        Ok((REG_DWORD, data)) => read_u32(&data, 0),
        _ => None,
    };
    if dword(r"SYSTEM\CurrentControlSet\Services\SysMain", "Start") == Some(4) {
        "no prefetch files: the SysMain service, which writes them, is disabled".to_string()
    } else if dword(
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters",
        "EnablePrefetcher",
    ) == Some(0)
    {
        "no prefetch files: prefetching is turned off (EnablePrefetcher = 0)".to_string()
    } else {
        "no prefetch files found (prefetching may be disabled)".to_string()
    }
}

/// Whether Explorer records program launches for the account of `hive`: the "Let Windows track
/// app launches" privacy setting, on unless `Start_TrackProgs` is 0. When it is off, UserAssist
/// gets no entries.
fn tracks_app_launches(hive: &RegKey) -> bool {
    let setting = hive
        .open(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced")
        .and_then(|key| key.value("Start_TrackProgs"));
    match setting {
        Ok((REG_DWORD, data)) => read_u32(&data, 0) != Some(0),
        _ => true,
    }
}

/// Whether an `HKEY_USERS` subkey is a user's hive: a local or domain account (S-1-5-21-...) or
/// a Microsoft Entra ID account (S-1-12-1-...), but not its `*_Classes` hive.
pub(crate) fn is_user_hive_name(name: &str) -> bool {
    (name.starts_with("S-1-5-21-") || name.starts_with("S-1-12-1-"))
        && !name.to_ascii_lowercase().ends_with("_classes")
}

/// Parses one UserAssist value (from a `UserAssist\{GUID}\Count` key) into (program, run count,
/// last run time).
///
/// The value name is ROT13-encoded; once decoded it is a path, a path starting with a known
/// folder GUID ("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\cmd.exe", translated with this PC's
/// folder locations), or an app ID ("Microsoft.Windows.Explorer").
///
/// Data, Windows 7 and later (72 bytes):
///
/// | Offset | Size | Content |
/// |--------|------|---------|
/// | 0      | 4    | session ID |
/// | 4      | 4    | run count |
/// | 8      | 4    | focus count |
/// | 12     | 4    | focus time (ms) |
/// | 16     | 44   | usage statistics |
/// | 60     | 8    | last run FILETIME |
/// | 68     | 4    | unknown |
///
/// Returns `None` for bookkeeping entries (UEME_CTLSESSION, UEME_CTLCUACount:ctor...), entries
/// without a last run time, and older formats.
#[cfg_attr(not(test), allow(dead_code))] // The reader decodes the values in place
pub fn parse_userassist(value_name: &str, data: &[u8]) -> Option<(String, u32, u64)> {
    parse_userassist_with(value_name, data, &mut known_folder_path)
}

/// [`parse_userassist`] with the known folder lookup given (GUID text "{...}" → folder path).
fn parse_userassist_with(
    value_name: &str,
    data: &[u8],
    resolve: &mut dyn FnMut(&str) -> Option<String>,
) -> Option<(String, u32, u64)> {
    let name = rot13(value_name);
    if name.is_empty() || name.starts_with("UEME_") || data.len() < USERASSIST_ENTRY_SIZE {
        return None;
    }
    let run_count = read_u32(data, 4)?;
    let last_run = read_u64(data, 60)?;
    if !is_valid_filetime(last_run) {
        return None;
    }
    Some((translate_known_folder(&name, resolve), run_count, last_run))
}

/// Decodes (or encodes) ROT13: ASCII letters are rotated by 13, everything else is unchanged.
fn rot13(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => (c as u8 + 13) as char,
            'n'..='z' | 'N'..='Z' => (c as u8 - 13) as char,
            _ => c,
        })
        .collect()
}

/// Replaces a leading known folder GUID ("{F38BF404-1D43-42F2-9305-67DE0B28FC23}\regedit.exe")
/// with the folder's path ("C:\Windows\regedit.exe"). Unknown GUIDs (virtual folders such as
/// the Control Panel) are kept as they are.
fn translate_known_folder(name: &str, resolve: &mut dyn FnMut(&str) -> Option<String>) -> String {
    const GUID_TEXT_LEN: usize = 38; // "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}"
    let (Some(guid), Some(rest)) = (name.get(..GUID_TEXT_LEN), name.get(GUID_TEXT_LEN..)) else {
        return name.to_string();
    };
    if !(rest.is_empty() || rest.starts_with('\\')) || parse_guid(guid).is_none() {
        return name.to_string();
    }
    match resolve(guid) {
        Some(folder) => format!("{}{rest}", folder.trim_end_matches('\\')),
        None => name.to_string(),
    }
}

/// Parses "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}".
fn parse_guid(text: &str) -> Option<GUID> {
    let inner = text.strip_prefix('{')?.strip_suffix('}')?;
    let groups: Vec<&str> = inner.split('-').collect();
    if groups.iter().map(|group| group.len()).ne([8, 4, 4, 4, 12]) {
        return None;
    }
    let hex = groups.concat();
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(&hex, 16).ok().map(GUID::from_u128)
}

/// Path of a known folder ("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}" → "C:\Windows\system32") for
/// the current user, or `None` for unknown GUIDs and virtual folders.
fn known_folder_path(guid_text: &str) -> Option<String> {
    let guid = parse_guid(guid_text)?;
    let mut raw: PWSTR = null_mut();
    // SAFETY: `guid` and `raw` are valid; a null token means the current user.
    let result = unsafe { SHGetKnownFolderPath(&guid, KF_FLAG_DONT_VERIFY as u32, std::ptr::null_mut(), &mut raw) };
    let path = if result >= 0 && !raw.is_null() {
        // SAFETY: on success `raw` is a NUL-terminated string.
        Some(unsafe { wide_ptr_to_string(raw) })
    } else {
        None
    };
    if !raw.is_null() {
        // SAFETY: the string is allocated by the shell, which asks for CoTaskMemFree, even on
        // failure.
        unsafe { CoTaskMemFree(raw as *const c_void) };
    }
    path.filter(|path| !path.is_empty())
}

/// Known folder lookups for UserAssist and ShellBags, cached, with the per-user folders of other
/// accounts moved to their own profile.
pub(crate) struct KnownFolders {
    current_sid: String,
    /// The current user's profile folder (`C:\Users\<name>`).
    current_profile: Option<String>,
    /// GUID (upper case) → folder for the current user.
    paths: HashMap<String, Option<String>>,
    /// SID → profile folder.
    profiles: HashMap<String, Option<String>>,
}

impl KnownFolders {
    pub(crate) fn new(current_sid: &str) -> KnownFolders {
        KnownFolders {
            current_sid: current_sid.to_string(),
            // FOLDERID_Profile.
            current_profile: known_folder_path("{5E6C858F-0E22-4760-9AFE-EA3317B67173}"),
            paths: HashMap::new(),
            profiles: HashMap::new(),
        }
    }

    /// Folder of `guid` for the account `sid`. The shell only gives the current user's folders:
    /// for another account, a folder inside the current user's profile is moved to the same
    /// place in that account's profile; `None` if that profile is unknown.
    pub(crate) fn resolve(&mut self, guid: &str, sid: &str) -> Option<String> {
        let path = self
            .paths
            .entry(guid.to_ascii_uppercase())
            .or_insert_with(|| known_folder_path(guid))
            .clone()?;
        if sid.is_empty() || sid.eq_ignore_ascii_case(&self.current_sid) {
            return Some(path);
        }
        let Some(profile) = self.current_profile.as_deref() else {
            return Some(path);
        };
        let Some(rest) = strip_prefix_ignore_case(&path, profile)
            .filter(|rest| rest.is_empty() || rest.starts_with('\\'))
        else {
            return Some(path);
        };
        let other = self
            .profiles
            .entry(sid.to_string())
            .or_insert_with(|| profile_folder(sid))
            .clone()?;
        Some(format!("{other}{rest}"))
    }
}

/// Profile folder of an account, from the ProfileList key.
fn profile_folder(sid: &str) -> Option<String> {
    let key = RegKey::root(HKEY_LOCAL_MACHINE)
        .open(&format!(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
        ))
        .ok()?;
    let (kind, data) = key.value("ProfileImagePath").ok()?;
    if kind != REG_SZ && kind != REG_EXPAND_SZ {
        return None;
    }
    let path = expand_environment(&utf16_until_nul(&data));
    (!path.is_empty()).then_some(path)
}

/// SID string of the account this process runs as.
pub(crate) fn current_user_sid() -> Option<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo handle of the current process is always valid; `token` is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let token = OwnedHandle(token);
    let mut size = 0u32;
    // SAFETY: a size query with no buffer.
    unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut size) };
    if size == 0 {
        return None;
    }
    // TOKEN_USER holds a pointer: use a buffer aligned for it.
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    // SAFETY: `buffer` is writable for at least `size` bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID points into the buffer.
    let user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
    let mut text: PWSTR = null_mut();
    // SAFETY: the SID is valid while `buffer` lives; `text` is writable.
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } == 0 || text.is_null() {
        return None;
    }
    // SAFETY: `text` is a NUL-terminated string allocated by the system with LocalAlloc; it is
    // read, then freed once.
    let sid = unsafe {
        let sid = wide_ptr_to_string(text);
        LocalFree(text.cast());
        sid
    };
    Some(sid)
}

// =================================================================================================
// Amcache
// =================================================================================================

/// Reads the executables Amcache.hve lists (administrators only: its file belongs to them).
fn read_amcache(scan: &mut TraceScan) {
    let source = TraceSource::Amcache;
    if !crate::win::is_admin() {
        scan.problems.push((source, ACCESS_DENIED_ADMIN.to_string()));
        return;
    }
    match super::amcache::read() {
        Ok(files) => scan.traces.extend(files.into_iter().map(|f| {
            let mut trace = Trace::new(source, f.path.clone());
            trace.facts = f.facts();
            trace.detail = f.sha1;
            trace
        })),
        Err(why) => scan.problems.push((source, why)),
    }
}

// =================================================================================================
// PCA (Program Compatibility Assistant)
// =================================================================================================

/// The property of a program run that tells its last launch from Explorer, as PCA recorded it.
pub const PCA_LAUNCHED: &str = "Launched (PCA)";
/// The property that tells when PCA last noticed something about a program.
pub const PCA_RECORDED: &str = "Recorded by PCA";
/// The property that holds what PCA last noticed about a program ("Installer failed"...).
pub const PCA_MESSAGE: &str = "PCA message";
/// The properties only PCA gives a program run (it also gives the product, publisher and
/// version, which Amcache gives too).
pub const PCA_PROPS: &[&str] = &[PCA_LAUNCHED, PCA_RECORDED, PCA_MESSAGE];

/// The folder of the PCA files, under the Windows folder.
const PCA_FOLDER: &str = r"appcompat\pca";
/// The programs launched from Explorer, with their last launch.
const PCA_LAUNCH_FILE: &str = "PcaAppLaunchDic.txt";
/// What PCA noticed about the programs it watched, in two files.
const PCA_GENERAL_FILES: [&str; 2] = ["PcaGeneralDb0.txt", "PcaGeneralDb1.txt"];
/// Most lines read from each PCA file, the last ones of the file first (a general file grows to
/// about 2 MB, some ten thousand lines, before PCA writes to the other one).
const MAX_PCA_LINES: usize = 50_000;
/// Most bytes read from each PCA file, at its end (real ones hold a few megabytes at most).
const MAX_PCA_FILE_SIZE: u64 = 16 << 20;

/// One line of `PcaGeneralDb0.txt` or `PcaGeneralDb1.txt`, as read by [`parse_pca_general`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PcaRecord {
    /// When PCA wrote the line (FILETIME, UTC).
    pub time: u64,
    /// Path of the program, its environment variables expanded.
    pub path: String,
    /// Product and publisher, in lower case as PCA records them ("®" becomes "r").
    pub product: String,
    pub publisher: String,
    pub version: String,
    /// What PCA noticed ("Installer failed", "PCA resolve is called, resolver name: ...").
    pub message: String,
}

impl PcaRecord {
    /// The properties of a program run that this line gives.
    fn facts(&self) -> Vec<(&'static str, String)> {
        let mut v = vec![(PCA_RECORDED, crate::win::format_filetime(self.time))];
        for (name, value) in [
            (PCA_MESSAGE, &self.message),
            (super::amcache::PRODUCT, &self.product),
            (super::amcache::PUBLISHER, &self.publisher),
            (super::amcache::VERSION, &self.version),
        ] {
            if !value.is_empty() {
                v.push((name, value.clone()));
            }
        }
        v
    }
}

/// Reads the PCA files of `%SystemRoot%\appcompat\pca`. Missing files are not a problem (older
/// Windows, or the PCA service never wrote them); one that exists but cannot be read is.
fn read_pca(scan: &mut TraceScan) {
    let folder = windows_directory().join(PCA_FOLDER);
    let mut reasons: Vec<String> = Vec::new();
    let mut read = |name: &str| match read_pca_file(&folder.join(name)) {
        Ok(data) => data,
        Err(why) => {
            if !reasons.contains(&why) {
                reasons.push(why);
            }
            None
        }
    };
    let launches = read(PCA_LAUNCH_FILE).map(|data| parse_pca_launches(&data)).unwrap_or_default();
    let mut records = Vec::new();
    for name in PCA_GENERAL_FILES {
        if let Some(data) = read(name) {
            records.extend(parse_pca_general(&data, &crate::win::expand_env).into_iter().map(|r| (r, name)));
        }
    }
    scan.traces.extend(pca_traces(launches, records));
    if !reasons.is_empty() {
        scan.problems.push((TraceSource::Pca, reasons.join("; ")));
    }
}

/// The traces of the PCA files: one per launch (newest first), then one per program the general
/// files name, from the newest line about it (`records`: each line with the name of its file).
fn pca_traces(launches: Vec<(String, u64)>, mut records: Vec<(PcaRecord, &str)>) -> Vec<Trace> {
    let mut traces: Vec<Trace> = launches
        .into_iter()
        .map(|(path, time)| {
            let mut trace = Trace::new(TraceSource::Pca, path);
            trace.runs.push(time);
            trace.detail = PCA_LAUNCH_FILE.to_string();
            trace
        })
        .collect();
    sort_newest_first(&mut traces);
    records.sort_by_key(|(record, _)| Reverse(record.time));
    let mut named = HashSet::new();
    for (record, file) in records {
        if named.insert(fold_path(&record.path)) {
            let facts = record.facts();
            let mut trace = Trace::new(TraceSource::Pca, record.path);
            trace.facts = facts;
            trace.detail = file.to_string();
            traces.push(trace);
        }
    }
    traces
}

/// Reads a PCA file, only its last [`MAX_PCA_FILE_SIZE`] bytes when it is larger. `Ok(None)`
/// when it does not exist.
fn read_pca_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let describe = |error: std::io::Error| match error.kind() {
        ErrorKind::PermissionDenied => ACCESS_DENIED_ADMIN.to_string(),
        _ => format!("cannot read {} (Windows error {})", name, error.raw_os_error().unwrap_or(0)),
    };
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(describe(error)),
    };
    let size = file.metadata().map_err(describe)?.len();
    if size > MAX_PCA_FILE_SIZE {
        // An even offset keeps the UTF-16 characters whole
        file.seek(SeekFrom::Start((size - MAX_PCA_FILE_SIZE) & !1)).map_err(describe)?;
    }
    let mut data = Vec::new();
    file.take(MAX_PCA_FILE_SIZE).read_to_end(&mut data).map_err(describe)?;
    Ok(Some(data))
}

/// Text of a PCA file: UTF-16LE with or without a byte order mark (the general files have none:
/// the first character, a digit, then has a NUL high byte), otherwise UTF-8, or the ANSI code page
/// when it is not valid UTF-8.
fn pca_text(data: &[u8]) -> Cow<'_, str> {
    if let Some(rest) = data.strip_prefix(&[0xFF, 0xFE]) {
        return Cow::Owned(utf16_to_string(rest));
    }
    if data.get(1) == Some(&0) {
        return Cow::Owned(utf16_to_string(data));
    }
    let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    match std::str::from_utf8(data) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => Cow::Owned(ansi_to_string(data)),
    }
}

/// The lines of a PCA file worth parsing, the last ones first, at most [`MAX_PCA_LINES`].
fn pca_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .rev()
        .take(MAX_PCA_LINES)
        .map(|line| line.trim_matches(|c: char| c == '\0' || c.is_whitespace()))
        .filter(|line| !line.is_empty())
}

/// Parses a PCA time, "2026-12-20 00:46:08.690" (UTC), into a FILETIME.
fn parse_pca_time(text: &str) -> Option<u64> {
    let (date, time) = text.trim().split_once(' ')?;
    super::important_events::parse_system_time(&format!("{date}T{time}")).filter(|&t| is_valid_filetime(t))
}

/// Parses `PcaAppLaunchDic.txt` into (path, last launch FILETIME) pairs, the last lines of the
/// file first:
///
/// ```text
/// C:\Program Files\BraveSoftware\Brave-Origin\Application\brave.exe|2026-12-20 00:46:08.690
/// ```
///
/// The time is UTC. Lines without exactly two fields, a path and a valid time are skipped.
pub fn parse_pca_launches(data: &[u8]) -> Vec<(String, u64)> {
    pca_lines(&pca_text(data))
        .filter_map(|line| {
            let mut fields = line.split('|');
            let (Some(path), Some(time), None) = (fields.next(), fields.next(), fields.next()) else {
                return None;
            };
            let path = path.trim();
            let time = parse_pca_time(time)?;
            (!path.is_empty()).then(|| (path.to_string(), time))
        })
        .collect()
}

/// Parses `PcaGeneralDb0.txt` or `PcaGeneralDb1.txt`, the last lines of the file first. Each
/// line has 8 fields separated by "|":
///
/// ```text
/// 2026-11-25 14:07:06.674|0|%USERPROFILE%\Downloads\dxwebsetup.exe|microsoftr windowsr operating system|microsoft corporation|9.29.1974.0|0006ee59cd3464771292b3042f902583bd4100000904|Installer failed
/// time (UTC)             |status|path                             |product                             |publisher            |version    |program ID                                |message
/// ```
///
/// `expand` expands the environment variables of the path. The status must be a number (its
/// meaning is not documented, so it is not kept); the message is the rest of the line. Lines
/// without a valid time, a status or a path, or with fewer fields, are skipped.
pub fn parse_pca_general(data: &[u8], expand: &dyn Fn(&str) -> String) -> Vec<PcaRecord> {
    pca_lines(&pca_text(data))
        .filter_map(|line| {
            let mut fields = line.splitn(8, '|');
            let mut field = || fields.next().map(str::trim);
            let time = parse_pca_time(field()?)?;
            let status = field()?;
            let path = field()?;
            if status.is_empty() || !status.bytes().all(|b| b.is_ascii_digit()) || path.is_empty() {
                return None;
            }
            let path = expand(path);
            let (product, publisher, version) = (field()?.to_string(), field()?.to_string(), field()?.to_string());
            let _program_id = field()?;
            let message = field()?.to_string();
            Some(PcaRecord { time, path, product, publisher, version, message })
        })
        .collect()
}

windows_targets::link!("kernel32.dll" "system" fn MultiByteToWideChar(codepage: u32, flags: u32, src: *const u8, src_len: i32, dst: *mut u16, dst_len: i32) -> i32);

/// Text in the ANSI code page.
fn ansi_to_string(bytes: &[u8]) -> String {
    let Ok(len) = i32::try_from(bytes.len()) else {
        return String::from_utf8_lossy(bytes).into_owned();
    };
    // SAFETY: `bytes` is readable for `len` bytes; a null output asks for the size needed.
    let needed = unsafe { MultiByteToWideChar(0, 0, bytes.as_ptr(), len, null_mut(), 0) };
    if needed <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut units = vec![0u16; needed as usize];
    // SAFETY: `units` is writable for `needed` code units.
    let written = unsafe { MultiByteToWideChar(0, 0, bytes.as_ptr(), len, units.as_mut_ptr(), needed) };
    String::from_utf16_lossy(&units[..written.max(0) as usize])
}

// =================================================================================================
// ShimCache
// =================================================================================================

const SHIMCACHE_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache";

/// Reads the AppCompatCache value saved at the last shutdown.
fn read_shimcache(scan: &mut TraceScan, devices: &[(String, String)]) {
    let source = TraceSource::ShimCache;
    let data = match RegKey::root(HKEY_LOCAL_MACHINE)
        .open(SHIMCACHE_KEY)
        .and_then(|key| key.value("AppCompatCache"))
    {
        Ok((_, data)) => data,
        Err(code) => {
            scan.problems.push((source, describe_registry_error(code)));
            return;
        }
    };
    let entries = parse_shimcache(&data);
    if entries.is_empty() {
        let reason = if data.len() <= 0x34 {
            "the cache is empty".to_string()
        } else {
            format!(
                "unsupported cache format (header 0x{:X}): only the Windows 10/11 layout is read",
                read_u32(&data, 0).unwrap_or(0)
            )
        };
        scan.problems.push((source, reason));
        return;
    }
    for (position, (path, file_time)) in entries.into_iter().enumerate() {
        if path.is_empty() {
            continue;
        }
        let path = device_path_to_win32(&path, devices).unwrap_or(path);
        let mut trace = Trace::new(source, path);
        trace.file_time = file_time;
        trace.position = position as u32;
        scan.traces.push(trace);
    }
}

/// Parses an AppCompatCache value in the Windows 10/11 format into (path, last modification
/// time) pairs, most recent first (the index is the position in the cache).
///
/// | Offset | Size | Content |
/// |--------|------|---------|
/// | 0      | 4    | header size: 0x30 (Windows 10 before 1703) or 0x34 (later, Windows 11) |
/// | header | ...  | entries |
///
/// Entry:
///
/// | Offset | Size | Content |
/// |--------|------|---------|
/// | 0      | 4    | "10ts" |
/// | 4      | 4    | unknown (CRC) |
/// | 8      | 4    | entry data size (what follows this field) |
/// | 12     | 2    | path size in bytes |
/// | 14     | n    | path, UTF-16LE, no NUL |
/// | 14 + n | 8    | last modification FILETIME of the file |
/// | 22 + n | 4    | data size |
/// | 26 + n | ...  | data |
///
/// A leading "\??\" is removed from paths ("\??\UNC\server\..." becomes "\\server\...").
/// Packaged (Store) apps are recorded as tab-separated fields instead of a path; they are
/// reported by package family name ("Microsoft.WindowsStore_8wekyb3d8bbwe"). Programs started from
/// removable media appear as `SIGN.MEDIA=<hash> <file name>` and are kept as they are. Older
/// formats give an empty list; a damaged entry ends the list.
pub fn parse_shimcache(data: &[u8]) -> Vec<(String, u64)> {
    let mut entries = Vec::new();
    let Some(header_size @ (0x30 | 0x34)) = read_u32(data, 0) else {
        return entries;
    };
    let mut offset = header_size as usize;
    while data.get(offset..offset + 4) == Some(b"10ts".as_slice()) {
        let Some(size) = read_u32(data, offset + 8) else {
            break;
        };
        let start = offset + 12;
        let Some(body) = start
            .checked_add(size as usize)
            .and_then(|end| data.get(start..end))
        else {
            break;
        };
        let Some(path_size) = read_u16(body, 0) else {
            break;
        };
        let path_end = 2 + path_size as usize;
        let (Some(path), Some(file_time)) = (body.get(2..path_end), read_u64(body, path_end))
        else {
            break;
        };
        entries.push((clean_shimcache_path(&utf16_to_string(path)), file_time));
        offset = start + size as usize;
    }
    entries
}

/// Removes the "\??\" prefix of NT paths and names packaged apps by package family name.
fn clean_shimcache_path(path: &str) -> String {
    if let Some(family_name) = packaged_app_family_name(path) {
        return family_name;
    }
    match path.strip_prefix(r"\??\") {
        Some(rest) => match strip_prefix_ignore_case(rest, r"UNC\") {
            Some(unc) => format!(r"\\{unc}"),
            None => rest.to_string(),
        },
        None => path.to_string(),
    }
}

/// Package family name ("Microsoft.WindowsStore_8wekyb3d8bbwe", the form BAM uses for app IDs)
/// of a ShimCache entry recorded for a packaged app. Such entries hold tab-separated fields:
///
/// ```text
/// 00000009  5852057900120000  000a000065f40000  8664  Microsoft.WindowsStore  8wekyb3d8bbwe  [neutral]
/// flags     package version   Windows version   arch  package name            publisher ID   resource ID
/// ```
///
/// (versions are four 16-bit hex numbers: 22610.1401.18.0 and 10.0.26100.0 here). Returns `None`
/// for anything else.
fn packaged_app_family_name(entry: &str) -> Option<String> {
    let fields: Vec<&str> = entry.split('\t').collect();
    let (flags, name, publisher) = (fields[0], *fields.get(4)?, *fields.get(5)?);
    let is_hex = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit());
    // Publisher IDs are 13 base-32 characters.
    let is_publisher_id =
        publisher.len() == 13 && publisher.bytes().all(|b| b.is_ascii_alphanumeric());
    let is_package_name = !name.is_empty() && !name.contains(['\\', '/', ':']);
    (is_hex(flags) && is_publisher_id && is_package_name).then(|| format!("{name}_{publisher}"))
}

// =================================================================================================
// Registry access (read-only)
// =================================================================================================

/// An open registry key, closed on drop. Root keys (HKEY_LOCAL_MACHINE...) are not owned.
struct RegKey {
    handle: HKEY,
    owned: bool,
}

/// One registry value.
struct RegValue {
    name: String,
    /// Value type (REG_BINARY, REG_DWORD...).
    kind: u32,
    data: Vec<u8>,
}

impl RegKey {
    fn root(handle: HKEY) -> RegKey {
        RegKey {
            handle,
            owned: false,
        }
    }

    /// Opens a subkey for reading (query values, enumerate subkeys), in the 64-bit view.
    fn open(&self, path: &str) -> Result<RegKey, WIN32_ERROR> {
        let path = wide(path);
        let mut handle: HKEY = std::ptr::null_mut();
        // SAFETY: `path` is NUL-terminated and `handle` is writable.
        let status = unsafe {
            RegOpenKeyExW(
                self.handle,
                path.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY,
                &mut handle,
            )
        };
        if status == ERROR_SUCCESS {
            Ok(RegKey {
                handle,
                owned: true,
            })
        } else {
            Err(status)
        }
    }

    /// Names of the subkeys.
    fn subkey_names(&self) -> Result<Vec<String>, WIN32_ERROR> {
        let mut names = Vec::new();
        // Key names have at most 255 characters.
        let mut buffer = vec![0u16; 256];
        let mut index = 0;
        loop {
            let mut len = buffer.len() as u32;
            // SAFETY: `buffer` is writable for `len` characters; the optional outputs are null.
            let status = unsafe {
                RegEnumKeyExW(
                    self.handle,
                    index,
                    buffer.as_mut_ptr(),
                    &mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            match status {
                ERROR_SUCCESS => {
                    names.push(String::from_utf16_lossy(&buffer[..len as usize]));
                    index += 1;
                }
                ERROR_NO_MORE_ITEMS => return Ok(names),
                ERROR_MORE_DATA if buffer.len() < 32_768 => buffer.resize(buffer.len() * 2, 0),
                error => return Err(error),
            }
        }
    }

    /// Every value of the key.
    fn values(&self) -> Result<Vec<RegValue>, WIN32_ERROR> {
        let (mut max_name, mut max_data) = (0u32, 0u32);
        // SAFETY: only the two requested outputs are written; the others are null.
        let status = unsafe {
            RegQueryInfoKeyW(
                self.handle,
                null_mut(),
                null_mut(),
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut max_name,
                &mut max_data,
                null_mut(),
                null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status);
        }
        let mut name = vec![0u16; max_name as usize + 1];
        let mut data = vec![0u8; (max_data as usize).max(1)];
        let mut values = Vec::new();
        let (mut index, mut retries) = (0, 0);
        loop {
            let (mut name_len, mut data_len, mut kind) =
                (name.len() as u32, data.len() as u32, 0u32);
            // SAFETY: both buffers are writable for the lengths given; `kind` is writable.
            let status = unsafe {
                RegEnumValueW(
                    self.handle,
                    index,
                    name.as_mut_ptr(),
                    &mut name_len,
                    null(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut data_len,
                )
            };
            match status {
                ERROR_SUCCESS => {
                    values.push(RegValue {
                        name: String::from_utf16_lossy(&name[..name_len as usize]),
                        kind,
                        data: data[..data_len as usize].to_vec(),
                    });
                    index += 1;
                    retries = 0;
                }
                ERROR_NO_MORE_ITEMS => return Ok(values),
                // A value was added or grew since the sizes were queried: make room and retry.
                ERROR_MORE_DATA if retries < 4 => {
                    retries += 1;
                    name.resize((name.len() * 2).min(32_768), 0);
                    data.resize((data_len as usize).max(data.len() * 2), 0);
                }
                error => return Err(error),
            }
        }
    }

    /// Type and data of one value.
    fn value(&self, name: &str) -> Result<(u32, Vec<u8>), WIN32_ERROR> {
        let name = wide(name);
        let (mut kind, mut size) = (0u32, 0u32);
        // SAFETY: a size query: no data buffer.
        let status = unsafe {
            RegQueryValueExW(
                self.handle,
                name.as_ptr(),
                null(),
                &mut kind,
                null_mut(),
                &mut size,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status);
        }
        // The value may grow between the calls.
        for _ in 0..4 {
            let mut data = vec![0u8; size as usize];
            let mut len = size;
            // SAFETY: `data` is writable for `len` bytes.
            let status = unsafe {
                RegQueryValueExW(
                    self.handle,
                    name.as_ptr(),
                    null(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut len,
                )
            };
            match status {
                ERROR_SUCCESS => {
                    data.truncate(len as usize);
                    return Ok((kind, data));
                }
                ERROR_MORE_DATA => size = len,
                error => return Err(error),
            }
        }
        Err(ERROR_MORE_DATA)
    }
}

impl Drop for RegKey {
    fn drop(&mut self) {
        if self.owned {
            // SAFETY: the handle was opened by RegOpenKeyExW and is closed once.
            unsafe { RegCloseKey(self.handle) };
        }
    }
}

// =================================================================================================
// System helpers
// =================================================================================================

/// A kernel handle closed on drop.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Makes the current thread fail quietly instead of showing "There is no disk in the drive"
/// dialogs, until dropped. This only changes the calling thread's error mode.
struct CriticalErrorsSilenced(u32);

impl CriticalErrorsSilenced {
    fn new() -> CriticalErrorsSilenced {
        // SAFETY: plain calls on the current thread's error mode.
        let previous = unsafe { GetThreadErrorMode() };
        unsafe { SetThreadErrorMode(previous | SEM_FAILCRITICALERRORS, null_mut()) };
        CriticalErrorsSilenced(previous)
    }
}

impl Drop for CriticalErrorsSilenced {
    fn drop(&mut self) {
        // SAFETY: restores the mode saved by `new`.
        unsafe { SetThreadErrorMode(self.0, null_mut()) };
    }
}

/// Drives that exist ("C:", "D:"...).
fn drive_letters() -> impl Iterator<Item = String> {
    // SAFETY: no arguments.
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(move |index| mask & (1 << index) != 0)
        .map(|index| format!("{}:", (b'A' + index) as char))
}

/// The Windows folder ("C:\Windows").
fn windows_directory() -> PathBuf {
    let mut buffer = [0u16; 260];
    // SAFETY: `buffer` is writable for its length.
    let len =
        unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len > 0 && len < buffer.len() {
        PathBuf::from(OsString::from_wide(&buffer[..len]))
    } else {
        std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
    }
}

/// Expands "%SystemDrive%\Users\..." with this process's environment.
fn expand_environment(text: &str) -> String {
    if !text.contains('%') {
        return text.to_string();
    }
    let source = wide(text);
    let mut buffer = vec![0u16; 512];
    for _ in 0..4 {
        // SAFETY: `source` is NUL-terminated and `buffer` is writable for its length.
        let needed = unsafe {
            ExpandEnvironmentStringsW(source.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32)
        } as usize;
        if needed == 0 {
            break;
        }
        if needed <= buffer.len() {
            return utf16_units_until_nul(&buffer[..needed]);
        }
        buffer.resize(needed, 0);
    }
    text.to_string()
}

// =================================================================================================
// Byte and string helpers
// =================================================================================================

/// Whether a FILETIME is set and fits in the signed range Windows uses.
fn is_valid_filetime(time: u64) -> bool {
    time != 0 && time <= i64::MAX as u64
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

/// Little-endian UTF-16 code units (an odd trailing byte is ignored).
fn utf16_units(bytes: &[u8]) -> Vec<u16> {
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs.iter().map(|&pair| u16::from_le_bytes(pair)).collect()
}

/// Little-endian UTF-16 bytes to a string.
fn utf16_to_string(bytes: &[u8]) -> String {
    String::from_utf16_lossy(&utf16_units(bytes))
}

/// Little-endian UTF-16 bytes to a string, up to the first NUL.
fn utf16_until_nul(bytes: &[u8]) -> String {
    utf16_units_until_nul(&utf16_units(bytes))
}

/// UTF-16 code units to a string, up to the first NUL.
fn utf16_units_until_nul(units: &[u16]) -> String {
    let end = units
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// NUL-terminated UTF-16 copy of `text`, for Windows APIs.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
/// `ptr` must point to a readable, NUL-terminated UTF-16 string.
unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    let mut len = 0;
    // SAFETY: guaranteed by the caller.
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// `text` without `prefix`, compared without regard to ASCII case.
fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

// =================================================================================================
// Tests
// =================================================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Wdk::Storage::FileSystem::RtlCompressBuffer;
    use windows_sys::Win32::Storage::FileSystem::COMPRESSION_FORMAT_XPRESS_HUFF;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    // Plausible FILETIMEs (2024-2026), unsorted on purpose.
    const T1: u64 = 133_500_000_000_000_000;
    const T2: u64 = 133_900_000_000_000_000;
    const T3: u64 = 134_100_000_000_000_000;
    const T4: u64 = 134_000_000_000_000_000;

    // ---------------------------------------------------------------------------------------------
    // Byte builders
    // ---------------------------------------------------------------------------------------------

    fn put(buffer: &mut Vec<u8>, offset: usize, bytes: &[u8]) {
        if buffer.len() < offset + bytes.len() {
            buffer.resize(offset + bytes.len(), 0);
        }
        buffer[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    fn put_u32(buffer: &mut Vec<u8>, offset: usize, value: u32) {
        put(buffer, offset, &value.to_le_bytes());
    }

    fn put_u64(buffer: &mut Vec<u8>, offset: usize, value: u64) {
        put(buffer, offset, &value.to_le_bytes());
    }

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// What to put in a synthetic prefetch file.
    struct PfSpec<'a> {
        version: u32,
        metrics_offset: u32,
        exe: &'a str,
        /// Offset of the first run time (0x78 for version 17, 0x80 otherwise).
        run_times_at: usize,
        runs: &'a [u64],
        run_count_at: usize,
        run_count: u32,
        /// Other u32 fields to set: a decoy run count at the other variant's offset, the
        /// "unknown" values real files have...
        extra: &'a [(usize, u32)],
        files: &'a [&'a str],
        volumes: &'a [(&'a str, u32)],
        volume_entry: usize,
    }

    /// Builds an uncompressed prefetch file. Layout (offsets from the start of the file):
    ///
    /// ```text
    /// 0x00  u32   format version
    /// 0x04  [4]   "SCCA"
    /// 0x08  u32   0x11 (unknown)
    /// 0x0C  u32   file size
    /// 0x10  [60]  executable name, UTF-16LE, NUL-terminated (29 characters at most)
    /// 0x4C  u32   prefetch hash
    /// 0x54  u32   file metrics array offset (file information block starts here)
    /// 0x58  u32   number of file metrics entries (0: none written)
    /// 0x5C  u32   trace chains offset, 0x60 u32 count (0)
    /// 0x64  u32   filename strings offset, 0x68 u32 size in bytes
    /// 0x6C  u32   volumes information offset, 0x70 u32 count, 0x74 u32 size
    /// spec.run_times_at   u64 run times; spec.run_count_at   u32 run count
    /// 0x200 filename strings: NUL-terminated UTF-16LE strings
    /// then  volumes information (8-aligned): `volume_entry` bytes per volume
    ///         +0 u32 device path offset (relative to the volumes information)
    ///         +4 u32 device path length in characters
    ///         +8 u64 volume creation time, +16 u32 serial number
    ///       followed by the device paths (UTF-16LE, NUL-terminated)
    /// ```
    fn build_prefetch(spec: &PfSpec) -> Vec<u8> {
        let mut data = vec![0u8; 0x200];
        put_u32(&mut data, 0x00, spec.version);
        put(&mut data, 0x04, b"SCCA");
        put_u32(&mut data, 0x08, 0x11);
        assert!(spec.exe.encode_utf16().count() <= 29);
        put(&mut data, 0x10, &utf16le(spec.exe));
        put_u32(&mut data, 0x4C, 0x0BD3_0981);
        put_u32(&mut data, 0x54, spec.metrics_offset);
        for (slot, time) in spec.runs.iter().enumerate() {
            put_u64(&mut data, spec.run_times_at + 8 * slot, *time);
        }
        put_u32(&mut data, spec.run_count_at, spec.run_count);
        for &(offset, value) in spec.extra {
            put_u32(&mut data, offset, value);
        }

        let strings_offset = data.len();
        for file in spec.files {
            data.extend(utf16le(file));
            data.extend([0, 0]);
        }
        let strings_size = data.len() - strings_offset;
        put_u32(&mut data, 0x64, strings_offset as u32);
        put_u32(&mut data, 0x68, strings_size as u32);

        data.resize(data.len().next_multiple_of(8), 0);
        let volumes_offset = data.len();
        let mut block = vec![0u8; spec.volume_entry * spec.volumes.len()];
        for (index, (device, serial)) in spec.volumes.iter().enumerate() {
            let entry = index * spec.volume_entry;
            let path_offset = block.len() as u32;
            put_u32(&mut block, entry, path_offset);
            put_u32(&mut block, entry + 4, device.encode_utf16().count() as u32);
            put_u64(&mut block, entry + 8, T1);
            put_u32(&mut block, entry + 16, *serial);
            block.extend(utf16le(device));
            block.extend([0, 0]);
        }
        data.extend(&block);
        put_u32(&mut data, 0x6C, volumes_offset as u32);
        put_u32(&mut data, 0x70, spec.volumes.len() as u32);
        put_u32(&mut data, 0x74, block.len() as u32);
        let size = data.len() as u32;
        put_u32(&mut data, 0x0C, size);
        data
    }

    const VOLUME_C: &str = r"\VOLUME{01d8a2b3c4d5e6f7-1234abcd}";
    const VOLUME_D: &str = r"\VOLUME{01d9f0e1d2c3b4a5-9876fedc}";

    fn files_cmd() -> Vec<&'static str> {
        vec![
            r"\VOLUME{01d8a2b3c4d5e6f7-1234abcd}\WINDOWS\SYSTEM32\NTDLL.DLL",
            r"\VOLUME{01d8a2b3c4d5e6f7-1234abcd}\WINDOWS\SYSTEM32\CMD.EXE",
            r"\VOLUME{01d8a2b3c4d5e6f7-1234abcd}\WINDOWS\SYSTEM32\KERNEL32.DLL",
        ]
    }

    /// A version 30/31 file with 8 run time slots (some empty), the run count at `run_count_at`
    /// and a decoy at the other variant's offset.
    fn build_v30(
        version: u32,
        metrics_offset: u32,
        run_count_at: usize,
        decoy_at: usize,
    ) -> Vec<u8> {
        let files = files_cmd();
        build_prefetch(&PfSpec {
            version,
            metrics_offset,
            exe: "CMD.EXE",
            run_times_at: 0x80,
            runs: &[T2, 0, T1, T3, 0, 0, T4, 0],
            run_count_at,
            run_count: 42,
            extra: &[(decoy_at, 7)],
            files: &files,
            volumes: &[(VOLUME_C, 0x1234_ABCD), (VOLUME_D, 0x9876_FEDC)],
            volume_entry: 96,
        })
    }

    // ---------------------------------------------------------------------------------------------
    // Prefetch
    // ---------------------------------------------------------------------------------------------

    #[test]
    fn prefetch_v30_variant1() {
        // Metrics array at 0x130: run count at 0xD0 (0xC8 holds an unrelated value).
        let info = parse_prefetch(&build_v30(30, 0x130, 0xD0, 0xC8)).unwrap();
        assert_eq!(info.version, 30);
        assert_eq!(info.exe_name, "CMD.EXE");
        assert_eq!(info.runs, vec![T3, T4, T2, T1]);
        assert_eq!(info.run_count, 42);
        assert_eq!(info.files, files_cmd());
        assert_eq!(
            info.volumes,
            vec![
                (VOLUME_C.to_string(), 0x1234_ABCD),
                (VOLUME_D.to_string(), 0x9876_FEDC)
            ]
        );
    }

    #[test]
    fn prefetch_v30_variant2() {
        // Metrics array at 0x128: run count at 0xC8, and 0xCC is non-zero as in real files.
        let mut data = build_v30(30, 0x128, 0xC8, 0xD0);
        put_u32(&mut data, 0xCC, 1);
        let info = parse_prefetch(&data).unwrap();
        assert_eq!(info.run_count, 42);
        assert_eq!(info.runs, vec![T3, T4, T2, T1]);
        assert_eq!(info.files.len(), 3);
        assert_eq!(info.volumes.len(), 2);
    }

    #[test]
    fn prefetch_v31() {
        // Version 31 (Windows 11 24H2+) uses the version 30 "variant 2" layout.
        let info = parse_prefetch(&build_v30(31, 0x128, 0xC8, 0xD0)).unwrap();
        assert_eq!(info.version, 31);
        assert_eq!(info.run_count, 42);
        assert_eq!(info.runs, vec![T3, T4, T2, T1]);
        // The variant 1 layout is accepted for version 31 too.
        let info = parse_prefetch(&build_v30(31, 0x130, 0xD0, 0xC8)).unwrap();
        assert_eq!(info.run_count, 42);
    }

    #[test]
    fn prefetch_v30_unknown_layout_has_no_run_count() {
        // A metrics array offset that is neither 0x128 nor 0x130: the run times are still read
        // (they are at 0x80 in every known layout) but the run count is unknown.
        let info = parse_prefetch(&build_v30(30, 0x140, 0xD0, 0xC8)).unwrap();
        assert_eq!(info.run_count, 0);
        assert_eq!(info.runs.len(), 4);
        // A block too small to hold the run times is rejected.
        assert!(parse_prefetch(&build_v30(30, 0xA0, 0xD0, 0xC8)).is_none());
    }

    #[test]
    fn prefetch_implausible_run_count_is_dropped() {
        // 4 run times recorded but a run count of 2: not the run count.
        let mut data = build_v30(30, 0x130, 0xD0, 0xC8);
        put_u32(&mut data, 0xD0, 2);
        assert_eq!(parse_prefetch(&data).unwrap().run_count, 0);
    }

    #[test]
    fn prefetch_v26() {
        let files = files_cmd();
        let data = build_prefetch(&PfSpec {
            version: 26,
            metrics_offset: 0x130,
            exe: "CMD.EXE",
            run_times_at: 0x80,
            runs: &[T3, T1],
            run_count_at: 0xD0,
            run_count: 5,
            extra: &[],
            files: &files,
            volumes: &[(VOLUME_C, 0x1234_ABCD)],
            volume_entry: 104,
        });
        let info = parse_prefetch(&data).unwrap();
        assert_eq!((info.version, info.run_count), (26, 5));
        assert_eq!(info.runs, vec![T3, T1]);
        assert_eq!(info.volumes, vec![(VOLUME_C.to_string(), 0x1234_ABCD)]);
    }

    #[test]
    fn prefetch_v23() {
        // Windows Vista/7: one run time at 0x80, run count at 0x98, metrics array at 0xF0,
        // volume entries of 104 bytes, device paths like "\DEVICE\HARDDISKVOLUME2".
        let files = [r"\DEVICE\HARDDISKVOLUME2\WINDOWS\NOTEPAD.EXE"];
        let data = build_prefetch(&PfSpec {
            version: 23,
            metrics_offset: 0xF0,
            exe: "NOTEPAD.EXE",
            run_times_at: 0x80,
            runs: &[T2],
            run_count_at: 0x98,
            run_count: 17,
            extra: &[],
            files: &files,
            volumes: &[
                (r"\DEVICE\HARDDISKVOLUME2", 0x5566_7788),
                (r"\DEVICE\HARDDISKVOLUME3", 1),
            ],
            volume_entry: 104,
        });
        let info = parse_prefetch(&data).unwrap();
        assert_eq!(info.version, 23);
        assert_eq!(info.exe_name, "NOTEPAD.EXE");
        assert_eq!(info.runs, vec![T2]);
        assert_eq!(info.run_count, 17);
        assert_eq!(info.files, files);
        assert_eq!(
            info.volumes,
            vec![
                (r"\DEVICE\HARDDISKVOLUME2".to_string(), 0x5566_7788),
                (r"\DEVICE\HARDDISKVOLUME3".to_string(), 1)
            ]
        );
    }

    #[test]
    fn prefetch_v17() {
        // Windows XP: one run time at 0x78, run count at 0x90, metrics array at 0x98,
        // volume entries of 40 bytes.
        let files = [r"\DEVICE\HARDDISKVOLUME1\WINDOWS\SYSTEM32\CALC.EXE"];
        let data = build_prefetch(&PfSpec {
            version: 17,
            metrics_offset: 0x98,
            exe: "CALC.EXE",
            run_times_at: 0x78,
            runs: &[T1],
            run_count_at: 0x90,
            run_count: 3,
            extra: &[],
            files: &files,
            volumes: &[(r"\DEVICE\HARDDISKVOLUME1", 0xCAFE_F00D)],
            volume_entry: 40,
        });
        let info = parse_prefetch(&data).unwrap();
        assert_eq!(
            (info.version, info.runs.clone(), info.run_count),
            (17, vec![T1], 3)
        );
        assert_eq!(
            info.volumes,
            vec![(r"\DEVICE\HARDDISKVOLUME1".to_string(), 0xCAFE_F00D)]
        );
    }

    #[test]
    fn prefetch_rejects_other_data() {
        let mut data = build_v30(30, 0x130, 0xD0, 0xC8);
        assert!(parse_prefetch(&data[..0x60]).is_none(), "truncated header");
        put_u32(&mut data, 0, 29);
        assert!(parse_prefetch(&data).is_none(), "unknown version");
        put_u32(&mut data, 0, 30);
        put(&mut data, 4, b"SCCB");
        assert!(parse_prefetch(&data).is_none(), "bad signature");
        assert!(parse_prefetch(&[]).is_none());
    }

    #[test]
    fn prefetch_sections_out_of_range_are_empty() {
        let mut data = build_v30(30, 0x130, 0xD0, 0xC8);
        put_u32(&mut data, 0x70, 1_000_000); // number of volumes
        let info = parse_prefetch(&data).unwrap();
        assert_eq!(
            info.volumes.len(),
            2,
            "only the entries inside the volumes block are read"
        );
        put_u32(&mut data, 0x64, 0xFFFF_FFF0); // filename strings offset
        put_u32(&mut data, 0x74, 0x7FFF_FFFF); // volumes information size
        let info = parse_prefetch(&data).unwrap();
        assert!(info.files.is_empty());
        assert!(info.volumes.is_empty());
        assert_eq!(info.run_count, 42, "the run information is still read");
    }

    #[test]
    fn prefetch_path_resolution() {
        let info = parse_prefetch(&build_v30(30, 0x130, 0xD0, 0xC8)).unwrap();
        let drives = vec![
            (0x9876_FEDC, "D:".to_string()),
            (0x1234_ABCD, "C:".to_string()),
        ];
        assert_eq!(
            resolve_prefetch_path(&info, &drives).as_deref(),
            Some(r"C:\WINDOWS\SYSTEM32\CMD.EXE")
        );
        // The volume is not mounted: no Win32 path.
        assert_eq!(resolve_prefetch_path(&info, &drives[..1]), None);

        // The executable name in the header is cut to 29 characters.
        let long = PrefetchInfo {
            exe_name: "VERYLONGPROGRAMNAMEFORTESTING".to_string(),
            files: vec![
                format!(r"{VOLUME_D}\TOOLS\VERYLONGPROGRAMNAMEFORTESTINGPURPOSES.DLL.MUI"),
                format!(r"{VOLUME_D}\TOOLS\VERYLONGPROGRAMNAMEFORTESTINGPURPOSES.EXE"),
            ],
            volumes: vec![(VOLUME_D.to_string(), 0x9876_FEDC)],
            ..PrefetchInfo::default()
        };
        assert_eq!(long.exe_name.len(), 29);
        assert_eq!(
            resolve_prefetch_path(&long, &drives).as_deref(),
            Some(r"D:\TOOLS\VERYLONGPROGRAMNAMEFORTESTINGPURPOSES.EXE"),
            "an .EXE is preferred to other files starting with the cut name"
        );
        let only_mui = PrefetchInfo {
            files: long.files[..1].to_vec(),
            ..long.clone()
        };
        assert_eq!(
            resolve_prefetch_path(&only_mui, &drives).as_deref(),
            Some(r"D:\TOOLS\VERYLONGPROGRAMNAMEFORTESTINGPURPOSES.DLL.MUI")
        );

        // A short name must match the whole last component.
        let short = PrefetchInfo {
            exe_name: "APP.EXE".to_string(),
            files: vec![
                format!(r"{VOLUME_D}\X\MYAPP.EXE"),
                format!(r"{VOLUME_D}\Y\APP.EXE"),
            ],
            volumes: vec![(VOLUME_D.to_string(), 0x9876_FEDC)],
            ..PrefetchInfo::default()
        };
        assert_eq!(
            resolve_prefetch_path(&short, &drives).as_deref(),
            Some(r"D:\Y\APP.EXE")
        );

        // No file string for the executable.
        let missing = PrefetchInfo {
            exe_name: "OTHER.EXE".to_string(),
            ..short
        };
        assert_eq!(resolve_prefetch_path(&missing, &drives), None);
    }

    #[test]
    fn true_case_path_uses_the_file_system_case() {
        let system = system_directory();
        let mut cache = HashMap::new();
        let upper = format!(r"{}\CMD.EXE", system.to_uppercase());
        let real = true_case_path(&upper, &mut cache);
        assert!(real.eq_ignore_ascii_case(&upper));
        assert!(real.ends_with(r"\cmd.exe"), "{real}");
        // A missing file keeps the rest of the path as recorded.
        let missing = format!(r"{}\NO SUCH FOLDER\X.EXE", system.to_uppercase());
        assert!(true_case_path(&missing, &mut cache).ends_with(r"\NO SUCH FOLDER\X.EXE"));
        // Anything else is returned unchanged.
        assert_eq!(true_case_path("CMD.EXE", &mut cache), "CMD.EXE");
    }

    // ---------------------------------------------------------------------------------------------
    // MAM decompression
    // ---------------------------------------------------------------------------------------------

    /// Compresses with ntdll's XPRESS Huffman, as Windows does for prefetch files.
    fn xpress_huffman_compress(input: &[u8]) -> Vec<u8> {
        let format = COMPRESSION_FORMAT_XPRESS_HUFF;
        let (mut buffer_workspace, mut fragment_workspace) = (0u32, 0u32);
        let status = unsafe {
            RtlGetCompressionWorkSpaceSize(format, &mut buffer_workspace, &mut fragment_workspace)
        };
        assert!(status >= 0);
        let mut workspace = vec![0u8; buffer_workspace as usize];
        let mut output = vec![0u8; input.len() + input.len() / 2 + 4096];
        let mut final_size = 0u32;
        let status = unsafe {
            RtlCompressBuffer(
                format,
                input.as_ptr(),
                input.len() as u32,
                output.as_mut_ptr(),
                output.len() as u32,
                4096,
                &mut final_size,
                workspace.as_mut_ptr().cast::<c_void>(),
            )
        };
        assert!(status >= 0, "RtlCompressBuffer failed: 0x{status:08X}");
        output.truncate(final_size as usize);
        output
    }

    /// "MAM" header: "MAM", flags byte, u32 uncompressed size; then the compressed stream.
    fn mam_file(flags: u8, uncompressed: &[u8], compressed: &[u8], crc: Option<u32>) -> Vec<u8> {
        let mut file = b"MAM".to_vec();
        file.push(flags);
        file.extend((uncompressed.len() as u32).to_le_bytes());
        if let Some(crc) = crc {
            file.extend(crc.to_le_bytes());
        }
        file.extend(compressed);
        file
    }

    /// A version 31 prefetch file padded past several 64 KiB compression chunks.
    fn large_prefetch() -> Vec<u8> {
        let mut data = build_v30(31, 0x128, 0xC8, 0xD0);
        let pattern: Vec<u8> = (0..200_000u32)
            .map(|i| (i % 251) as u8 ^ (i / 1000) as u8)
            .collect();
        data.extend(pattern);
        let size = data.len() as u32;
        put_u32(&mut data, 0x0C, size);
        data
    }

    #[test]
    fn decompress_mam_round_trip() {
        let original = large_prefetch();
        let compressed = xpress_huffman_compress(&original);
        assert!(compressed.len() < original.len());
        let file = mam_file(0x04, &original, &compressed, None);
        let decompressed = decompress_mam(&file).expect("decompression");
        assert_eq!(decompressed, original);
        let info = parse_prefetch(&decompressed).unwrap();
        assert_eq!(
            (info.version, info.run_count, info.exe_name.as_str()),
            (31, 42, "CMD.EXE")
        );

        // Flags with the checksum bit: a CRC32 sits between the header and the data.
        let file = mam_file(0x84, &original, &compressed, Some(0xDEAD_BEEF));
        assert_eq!(decompress_mam(&file).as_deref(), Some(original.as_slice()));
    }

    #[test]
    fn decompress_mam_passes_uncompressed_files_through() {
        let original = build_v30(30, 0x130, 0xD0, 0xC8);
        assert_eq!(
            decompress_mam(&original).as_deref(),
            Some(original.as_slice())
        );
    }

    #[test]
    fn decompress_mam_rejects_bad_headers() {
        let original = build_v30(30, 0x130, 0xD0, 0xC8);
        let compressed = xpress_huffman_compress(&original);
        assert!(decompress_mam(&[]).is_none());
        assert!(decompress_mam(b"MAM\x04").is_none(), "no size");
        assert!(
            decompress_mam(&mam_file(0x04, &original, &[], None)).is_none(),
            "no data"
        );
        assert!(
            decompress_mam(&mam_file(0x07, &original, &compressed, None)).is_none(),
            "format"
        );
        let mut file = mam_file(0x04, &original, &compressed, None);
        put_u32(&mut file, 4, 0);
        assert!(decompress_mam(&file).is_none(), "zero size");
        put_u32(&mut file, 4, u32::MAX);
        assert!(decompress_mam(&file).is_none(), "huge size");
        assert!(
            decompress_mam(b"XYZ\x04\x10\x00\x00\x00abcdefgh").is_none(),
            "signature"
        );
    }

    // ---------------------------------------------------------------------------------------------
    // ShimCache
    // ---------------------------------------------------------------------------------------------

    /// Builds an AppCompatCache value in the Windows 10/11 format:
    ///
    /// ```text
    /// 0x00    u32  header size (0x30 or 0x34); the rest of the header is zero
    /// header  entries:
    ///         +0   "10ts"
    ///         +4   u32 unknown (CRC)
    ///         +8   u32 entry data size (everything after this field)
    ///         +12  u16 path size in bytes, then the UTF-16LE path (no NUL)
    ///         ...  u64 last modification FILETIME, u32 data size, data
    /// ```
    fn build_shimcache(header_size: u32, entries: &[(&str, u64, &[u8])]) -> Vec<u8> {
        let mut data = vec![0u8; header_size as usize];
        put_u32(&mut data, 0, header_size);
        for (path, file_time, extra) in entries {
            let path = utf16le(path);
            let mut body = (path.len() as u16).to_le_bytes().to_vec();
            body.extend(&path);
            body.extend(file_time.to_le_bytes());
            body.extend((extra.len() as u32).to_le_bytes());
            body.extend(*extra);
            data.extend(b"10ts");
            data.extend(0x1234_5678u32.to_le_bytes());
            data.extend((body.len() as u32).to_le_bytes());
            data.extend(body);
        }
        data
    }

    #[test]
    fn shimcache_windows_10_and_11() {
        let entries: [(&str, u64, &[u8]); 7] = [
            (r"C:\Windows\system32\cmd.exe", T3, &[1, 2, 3, 4, 5]),
            (r"\??\C:\Program Files\App\app.exe", T2, &[]),
            (r"\??\UNC\server\share\tool.exe", T1, &[9; 12]),
            ("", 0, &[]),
            // Packaged app, as recorded on Windows 11.
            (
                "00000009\t5852057900120000\t000a000065f40000\t8664\tMicrosoft.WindowsStore\t8wekyb3d8bbwe\t",
                0,
                &[0; 20],
            ),
            (
                "0000000b\t000a000065f40001\t000a000000000000\t8664\tMicrosoft.Windows.ContentDeliveryManager\tcw5n1h2txyewy\tneutral",
                0,
                &[],
            ),
            // Program started from removable media.
            ("SIGN.MEDIA=D0856012 setup.exe", T4, &[]),
        ];
        for header in [0x30, 0x34] {
            let parsed = parse_shimcache(&build_shimcache(header, &entries));
            assert_eq!(
                parsed,
                vec![
                    (r"C:\Windows\system32\cmd.exe".to_string(), T3),
                    (r"C:\Program Files\App\app.exe".to_string(), T2),
                    (r"\\server\share\tool.exe".to_string(), T1),
                    (String::new(), 0),
                    ("Microsoft.WindowsStore_8wekyb3d8bbwe".to_string(), 0),
                    (
                        "Microsoft.Windows.ContentDeliveryManager_cw5n1h2txyewy".to_string(),
                        0
                    ),
                    ("SIGN.MEDIA=D0856012 setup.exe".to_string(), T4),
                ]
            );
        }
    }

    #[test]
    fn shimcache_packaged_app_names() {
        assert_eq!(packaged_app_family_name(r"C:\a.exe"), None);
        assert_eq!(
            packaged_app_family_name("a\tb\tc\td\tName"),
            None,
            "no publisher ID"
        );
        assert_eq!(
            packaged_app_family_name("zz\tb\tc\td\tName\t8wekyb3d8bbwe"),
            None,
            "flags"
        );
        assert_eq!(
            packaged_app_family_name("09\tb\tc\td\tName\tshort"),
            None,
            "publisher ID"
        );
        assert_eq!(
            packaged_app_family_name("09\tb\tc\td\tC:\\x\t8wekyb3d8bbwe"),
            None,
            "name"
        );
        assert_eq!(
            packaged_app_family_name("09\tb\tc\td\tName\t8wekyb3d8bbwe").as_deref(),
            Some("Name_8wekyb3d8bbwe")
        );
    }

    #[test]
    fn shimcache_stops_at_damaged_entries_and_ignores_other_formats() {
        let entries: [(&str, u64, &[u8]); 2] =
            [(r"C:\a.exe", T1, &[0; 8]), (r"C:\b.exe", T2, &[0; 8])];
        let data = build_shimcache(0x34, &entries);
        // Cut in the middle of the second entry: the first one is kept.
        assert_eq!(
            parse_shimcache(&data[..data.len() - 4]),
            vec![(r"C:\a.exe".to_string(), T1)]
        );
        // Older formats (Windows 8: header 0x80) and garbage give nothing.
        let mut older = data.clone();
        put_u32(&mut older, 0, 0x80);
        assert!(parse_shimcache(&older).is_empty());
        let mut bad_magic = data;
        put(&mut bad_magic, 0x34, b"00ts");
        assert!(parse_shimcache(&bad_magic).is_empty());
        assert!(parse_shimcache(&[]).is_empty());
    }

    // ---------------------------------------------------------------------------------------------
    // UserAssist
    // ---------------------------------------------------------------------------------------------

    /// A Windows 7+ UserAssist entry (72 bytes): +0 u32 session ID, +4 u32 run count,
    /// +8 u32 focus count, +12 u32 focus time (ms), +16..+60 statistics, +60 u64 last run
    /// FILETIME, +68 u32 unknown.
    fn userassist_data(run_count: u32, last_run: u64) -> Vec<u8> {
        let mut data = vec![0u8; 72];
        put_u32(&mut data, 0, 1);
        put_u32(&mut data, 4, run_count);
        put_u32(&mut data, 8, 3);
        put_u32(&mut data, 12, 60_000);
        put(&mut data, 16, &[0xBF; 44]);
        put_u64(&mut data, 60, last_run);
        data
    }

    #[test]
    fn rot13_round_trip() {
        assert_eq!(rot13("HRZR_PGYFRFFVBA"), "UEME_CTLSESSION");
        assert_eq!(rot13(r"P:\Hfref\K\fpevcg.rkr"), r"C:\Users\X\script.exe");
        let name = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\cmd.exe";
        assert_eq!(
            rot13(name),
            r"{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\pzq.rkr"
        );
        assert_eq!(rot13(&rot13(name)), name);
    }

    #[test]
    fn userassist_entries() {
        let mut no_folders = |_: &str| None;
        // A plain path.
        let name = rot13(r"C:\Tools\app.exe");
        assert_eq!(
            parse_userassist_with(&name, &userassist_data(12, T2), &mut no_folders),
            Some((r"C:\Tools\app.exe".to_string(), 12, T2))
        );
        // An app ID.
        let name = rot13("Microsoft.Windows.Explorer");
        assert_eq!(
            parse_userassist_with(&name, &userassist_data(3, T1), &mut no_folders),
            Some(("Microsoft.Windows.Explorer".to_string(), 3, T1))
        );
        // Bookkeeping entries, entries never run, old or damaged data.
        let session = rot13("UEME_CTLSESSION");
        assert_eq!(
            parse_userassist_with(&session, &[0; 1612], &mut no_folders),
            None
        );
        let counter = rot13("UEME_CTLCUACount:ctor");
        assert_eq!(
            parse_userassist_with(&counter, &userassist_data(1, T1), &mut no_folders),
            None
        );
        let app = rot13(r"C:\Tools\app.exe");
        assert_eq!(
            parse_userassist_with(&app, &userassist_data(0, 0), &mut no_folders),
            None
        );
        assert_eq!(parse_userassist_with(&app, &[0; 16], &mut no_folders), None);
        assert_eq!(
            parse_userassist_with("", &userassist_data(1, T1), &mut no_folders),
            None
        );
    }

    #[test]
    fn userassist_known_folder_translation() {
        let mut folders = |guid: &str| match guid {
            "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}" => Some(r"X:\Win\System32".to_string()),
            "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}" => {
                Some(r"X:\Data\Start Menu\Programs\".to_string())
            }
            _ => None,
        };
        let data = userassist_data(5, T3);
        let cases = [
            (
                r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\cmd.exe",
                r"X:\Win\System32\cmd.exe",
            ),
            (
                r"{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}\Accessories\Paint.lnk",
                r"X:\Data\Start Menu\Programs\Accessories\Paint.lnk",
            ),
            // Unknown or virtual folder: kept.
            (
                r"{9E3995AB-1F9C-4F13-B827-48B24B6C7174}\TaskBar\App.lnk",
                r"{9E3995AB-1F9C-4F13-B827-48B24B6C7174}\TaskBar\App.lnk",
            ),
            // Not a GUID prefix.
            (
                r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}cmd.exe",
                r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}cmd.exe",
            ),
            (r"{NOT-A-GUID}\x.exe", r"{NOT-A-GUID}\x.exe"),
        ];
        for (decoded, expected) in cases {
            let (path, run_count, last_run) =
                parse_userassist_with(&rot13(decoded), &data, &mut folders).unwrap();
            assert_eq!((path.as_str(), run_count, last_run), (expected, 5, T3));
        }
    }

    #[test]
    fn userassist_uses_this_pc_folders() {
        let data = userassist_data(1, T1);
        let windows = windows_directory().to_string_lossy().into_owned();
        let env = |name: &str| std::env::var(name).unwrap();
        let cases = [
            ("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", system_directory()),
            ("{F38BF404-1D43-42F2-9305-67DE0B28FC23}", windows.clone()),
            (
                "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}",
                format!(r"{windows}\SysWOW64"),
            ),
            (
                "{6D809377-6AF0-444B-8957-A3773F02200E}",
                env("ProgramW6432"),
            ),
            (
                "{905E63B6-C1BF-494E-B29C-65B732D3D21A}",
                env("ProgramFiles"),
            ),
            (
                "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}",
                env("ProgramFiles(x86)"),
            ),
            ("{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}", env("ProgramData")),
            ("{5E6C858F-0E22-4760-9AFE-EA3317B67173}", env("USERPROFILE")),
        ];
        for (guid, folder) in cases {
            let name = rot13(&format!(r"{guid}\Sub\tool.exe"));
            let (path, _, _) = parse_userassist(&name, &data).unwrap();
            assert!(
                path.eq_ignore_ascii_case(&format!(r"{folder}\Sub\tool.exe")),
                "{guid}: {path} is not in {folder}"
            );
        }
    }

    #[test]
    fn guid_parsing() {
        let guid = parse_guid("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}").unwrap();
        assert_eq!(
            (guid.data1, guid.data2, guid.data3),
            (0x1AC1_4E77, 0x02E7, 0x4E5D)
        );
        assert_eq!(guid.data4, [0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7]);
        assert!(parse_guid("{1ac14e77-02e7-4e5d-b744-2eb1ae5198b7}").is_some());
        assert!(parse_guid("1AC14E77-02E7-4E5D-B744-2EB1AE5198B7").is_none());
        assert!(parse_guid("{1AC14E77-02E7-4E5D-B744-2EB1AE5198BZ}").is_none());
        assert!(parse_guid("{1AC14E7-702E7-4E5D-B744-2EB1AE5198B7}").is_none());
        assert!(parse_guid("{+AC14E77-02E7-4E5D-B744-2EB1AE5198B7}").is_none());
    }

    #[test]
    fn user_hive_names() {
        assert!(is_user_hive_name(
            "S-1-5-21-1111111111-2222222222-3333333333-1001"
        ));
        assert!(is_user_hive_name(
            "S-1-12-1-1111111111-2222222222-3333333333-4444444444"
        ));
        assert!(!is_user_hive_name(
            "S-1-5-21-1111111111-2222222222-3333333333-1001_Classes"
        ));
        assert!(!is_user_hive_name("S-1-5-18"));
        assert!(!is_user_hive_name(".DEFAULT"));
    }

    // ---------------------------------------------------------------------------------------------
    // BAM
    // ---------------------------------------------------------------------------------------------

    /// BAM value data: u64 last run FILETIME, then 16 bytes (zero in practice).
    fn bam_data(last_run: u64) -> Vec<u8> {
        let mut data = last_run.to_le_bytes().to_vec();
        data.extend([0u8; 16]);
        data
    }

    #[test]
    fn bam_values() {
        let program = r"\Device\HarddiskVolume3\Windows\System32\cmd.exe";
        assert_eq!(parse_bam_value(program, &bam_data(T2)), Some(T2));
        assert_eq!(
            parse_bam_value("Microsoft.WindowsTerminal_8wekyb3d8bbwe", &bam_data(T1)),
            Some(T1)
        );
        assert_eq!(parse_bam_value("Version", &1u32.to_le_bytes()), None);
        assert_eq!(parse_bam_value("SequenceNumber", &bam_data(T1)), None);
        assert_eq!(parse_bam_value(program, &bam_data(0)), None);
        assert_eq!(parse_bam_value(program, &[1, 2, 3]), None);
        assert_eq!(parse_bam_value("", &bam_data(T1)), None);
    }

    #[test]
    fn device_paths_to_drive_letters() {
        let devices = vec![
            (r"\Device\HarddiskVolume1".to_string(), "D:".to_string()),
            (r"\Device\HarddiskVolume3".to_string(), "C:".to_string()),
        ];
        let convert = |path: &str| device_path_to_win32(path, &devices);
        assert_eq!(
            convert(r"\Device\HarddiskVolume3\Windows\System32\cmd.exe").as_deref(),
            Some(r"C:\Windows\System32\cmd.exe")
        );
        assert_eq!(
            convert(r"\DEVICE\HARDDISKVOLUME1\Tools\a.exe").as_deref(),
            Some(r"D:\Tools\a.exe")
        );
        assert_eq!(
            convert(r"\Device\HarddiskVolume10\x.exe"),
            None,
            "Volume1 is not Volume10"
        );
        assert_eq!(
            convert(r"\Device\Mup\server\share\x.exe").as_deref(),
            Some(r"\\server\share\x.exe")
        );
        assert_eq!(convert("Microsoft.WindowsTerminal_8wekyb3d8bbwe"), None);
        assert_eq!(convert(r"\Device\HarddiskVolume3").as_deref(), Some("C:"));
    }

    // ---------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------

    fn system_directory() -> String {
        let mut buffer = [0u16; 260];
        let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
        String::from_utf16_lossy(&buffer[..len])
    }

    #[test]
    fn current_sid_looks_like_a_sid() {
        let sid = current_user_sid().unwrap();
        assert!(sid.starts_with("S-1-"));
    }

    #[test]
    fn registry_reading() {
        // Keys every Windows installation has, readable by every user.
        let hklm = RegKey::root(HKEY_LOCAL_MACHINE);
        let version = hklm
            .open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            .unwrap();
        let values = version.values().unwrap();
        let build = values
            .iter()
            .find(|value| value.name == "CurrentBuild")
            .unwrap();
        assert_eq!(build.kind, REG_SZ);
        let (kind, data) = version.value("CurrentBuild").unwrap();
        assert_eq!((kind, &data), (REG_SZ, &build.data));
        assert!(utf16_until_nul(&data).parse::<u32>().unwrap() >= 7600);
        let microsoft = hklm
            .open(r"SOFTWARE\Microsoft")
            .unwrap()
            .subkey_names()
            .unwrap();
        assert!(microsoft.iter().any(|name| name == "Windows"));
        assert_eq!(
            hklm.open(r"SOFTWARE\No Such Key 7f3a").err(),
            Some(ERROR_FILE_NOT_FOUND)
        );
        assert_eq!(
            version.value("No Such Value 7f3a").err(),
            Some(ERROR_FILE_NOT_FOUND)
        );
    }

    #[test]
    fn system_drive_mappings() {
        let windows = windows_directory().to_string_lossy().into_owned();
        let system_drive = windows[..2].to_ascii_uppercase();
        let devices = dos_device_map();
        let (device, _) = devices
            .iter()
            .find(|(_, drive)| *drive == system_drive)
            .unwrap();
        assert!(device.starts_with(r"\Device\"), "{device}");
        assert_eq!(
            device_path_to_win32(&format!(r"{device}\Windows\x.exe"), &devices),
            Some(format!(r"{system_drive}\Windows\x.exe"))
        );
        assert!(volume_serials()
            .iter()
            .any(|(_, drive)| *drive == system_drive));
    }

    // ---------------------------------------------------------------------------------------------
    // Live test (this PC's traces); output is redacted.
    // ---------------------------------------------------------------------------------------------

    /// "2026-12-17 10:20:30 UTC".
    fn format_filetime(filetime: u64) -> String {
        let seconds = (filetime / 10_000_000) as i64 - 11_644_473_600;
        let (days, secs) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
        // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        format!(
            "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
            secs / 3600,
            secs % 3600 / 60,
            secs % 60
        )
    }

    #[test]
    fn filetime_formatting() {
        assert_eq!(
            format_filetime(116_444_736_000_000_000),
            "1970-01-01 00:00:00 UTC"
        );
        assert_eq!(
            format_filetime(133_485_408_000_000_000),
            "2024-01-01 00:00:00 UTC"
        );
        assert_eq!(
            format_filetime(133_542_431_990_000_000),
            "2024-03-06 23:59:59 UTC"
        );
    }

    /// Replaces every SID ("S-1-5-21-...") with "<SID>".
    fn redact_sids(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(index) = rest.find("S-1-") {
            out.push_str(&rest[..index]);
            let after = &rest[index + 4..];
            let len = after
                .find(|c: char| !(c.is_ascii_digit() || c == '-'))
                .unwrap_or(after.len());
            out.push_str("<SID>");
            rest = &after[len..];
        }
        out.push_str(rest);
        out
    }

    /// Replaces the profile folder name in "...\Users\<name>..." with "<user>".
    fn redact_profile_names(text: &str) -> String {
        const MARKER: &str = r"\users\";
        let lower = text.to_ascii_lowercase(); // same byte offsets as `text`
        let (mut out, mut copied, mut search) = (String::new(), 0, 0);
        while let Some(found) = lower[search..].find(MARKER) {
            let start = search + found + MARKER.len();
            let end = text[start..]
                .find('\\')
                .map_or(text.len(), |index| start + index);
            let name = &text[start..end];
            out.push_str(&text[copied..start]);
            let shared = ["public", "default", "default user", "all users", ""];
            if shared.contains(&name.to_ascii_lowercase().as_str()) {
                out.push_str(name);
            } else {
                out.push_str("<user>");
            }
            copied = end;
            search = end;
        }
        out.push_str(&text[copied..]);
        out
    }

    /// Replaces the whole-word occurrences of `word` (ASCII case ignored) with `replacement`.
    fn replace_word(text: &str, word: &str, replacement: &str) -> String {
        let (lower, word) = (text.to_ascii_lowercase(), word.to_ascii_lowercase());
        let is_word_char = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        let (mut out, mut copied) = (String::new(), 0);
        for (index, _) in lower.match_indices(&word) {
            let end = index + word.len();
            if is_word_char(text[..index].chars().next_back())
                || is_word_char(text[end..].chars().next())
            {
                continue;
            }
            out.push_str(&text[copied..index]);
            out.push_str(replacement);
            copied = end;
        }
        out.push_str(&text[copied..]);
        out
    }

    /// Hides what identifies this PC or its users: SIDs, profile folder names, the user name,
    /// the computer name.
    fn redact(text: &str) -> String {
        let mut out = redact_profile_names(&redact_sids(text));
        for (variable, tag) in [("USERNAME", "<user>"), ("COMPUTERNAME", "<computer>")] {
            let value = std::env::var(variable).unwrap_or_default();
            if value.len() >= 2 {
                out = replace_word(&out, &value, tag);
            }
        }
        out
    }

    #[test]
    fn redaction() {
        assert_eq!(redact_sids("a S-1-5-21-1-2-3-1001 b"), "a <SID> b");
        assert_eq!(
            redact_profile_names(r"C:\Users\Someone\x.exe"),
            r"C:\Users\<user>\x.exe"
        );
        assert_eq!(
            redact_profile_names(r"C:\Users\Public\x.exe"),
            r"C:\Users\Public\x.exe"
        );
        assert_eq!(redact_profile_names(r"D:\USERS\abc"), r"D:\USERS\<user>");
        assert_eq!(
            replace_word(r"\\Box\share Boxes box", "box", "<computer>"),
            r"\\<computer>\share Boxes <computer>"
        );
    }

    // ---------------------------------------------------------------------------------------------
    // PCA
    // ---------------------------------------------------------------------------------------------

    #[test]
    fn pca_launch_list() {
        let text = "C:\\Program Files\\BraveSoftware\\Brave-Origin\\Application\\brave.exe|2026-12-20 00:46:08.690\r\n\
            D:\\Spotify.exe|2026-12-19 23:23:03.958\r\n\
            C:\\Users\\José\\x.exe|2026-12-19 23:23:03\r\n\
            no time\r\n\
            |2026-12-19 23:23:03.958\r\n\
            C:\\a.exe|2026-02-30 10:00:00.000\r\n\
            C:\\b.exe|x|2026-12-19 23:23:03.958\r\n\
            C:\\c.exe|2026-12-19T23:23:03.958\r\n\
            \r\n";
        let expected = vec![
            (r"C:\Users\José\x.exe".to_string(), 134_421_961_830_000_000),
            (r"D:\Spotify.exe".to_string(), 134_421_961_839_580_000),
            (r"C:\Program Files\BraveSoftware\Brave-Origin\Application\brave.exe".to_string(), 134_422_011_686_900_000),
        ];
        assert_eq!(parse_pca_launches(text.as_bytes()), expected);
        // The same list with a byte order mark, in UTF-8 or UTF-16
        assert_eq!(parse_pca_launches(&[&[0xEF, 0xBB, 0xBF][..], text.as_bytes()].concat()), expected);
        assert_eq!(parse_pca_launches(&[&[0xFF, 0xFE][..], &utf16le(text)[..]].concat()), expected);
        assert!(parse_pca_launches(b"").is_empty());
    }

    #[test]
    fn pca_general_files() {
        let text = "2026-11-25 14:07:06.674|0|%USERPROFILE%\\Downloads\\dxwebsetup.exe|microsoftr windowsr operating system|microsoft corporation|9.29.1974.0|0006ee59cd3464771292b3042f902583bd4100000904|Installer failed\r\n\
            2026-11-25 14:10:38.708|3|%USERPROFILE%\\Downloads\\SpotifySetup.exe|spotify|spotify ltd|1.3.10.2586.g81a118a22460|0006129ab4d120069384fd452f4890da441a00000000|PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0\r\n\
            2026-11-25 14:10:38.708|x|C:\\bad status.exe|a|b|c|d|e\r\n\
            2026-11-25 14:10:38.708|2|C:\\too few fields.exe|a|b|c|d\r\n\
            not a time|2|C:\\x.exe|a|b|c|d|e\r\n\
            2026-11-25 14:10:38.708|2||a|b|c|d|e\r\n";
        let expand = |path: &str| path.replace("%USERPROFILE%", r"C:\Users\Bob");
        // UTF-16LE without a byte order mark, as Windows writes these files
        let records = parse_pca_general(&utf16le(text), &expand);
        assert_eq!(
            records,
            vec![
                PcaRecord {
                    time: 134_400_894_387_080_000,
                    path: r"C:\Users\Bob\Downloads\SpotifySetup.exe".into(),
                    product: "spotify".into(),
                    publisher: "spotify ltd".into(),
                    version: "1.3.10.2586.g81a118a22460".into(),
                    message: "PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0".into(),
                },
                PcaRecord {
                    time: 134_400_892_266_740_000,
                    path: r"C:\Users\Bob\Downloads\dxwebsetup.exe".into(),
                    product: "microsoftr windowsr operating system".into(),
                    publisher: "microsoft corporation".into(),
                    version: "9.29.1974.0".into(),
                    message: "Installer failed".into(),
                },
            ]
        );
    }

    #[test]
    fn pca_keeps_the_newest_line_about_each_program() {
        let record = |time, path: &str, message: &str| PcaRecord { time, path: path.into(), message: message.into(), ..Default::default() };
        let traces = pca_traces(
            vec![(r"D:\Spotify.exe".into(), T1), (r"C:\x.exe".into(), T3)],
            vec![(record(T1, r"C:\Setup.exe", "older"), "PcaGeneralDb0.txt"), (record(T2, r"C:\SETUP.EXE", "newer"), "PcaGeneralDb1.txt")],
        );
        assert!(traces.iter().all(|t| t.source == TraceSource::Pca));
        let launches: Vec<(&str, &[u64])> = traces.iter().take(2).map(|t| (t.path.as_str(), t.runs.as_slice())).collect();
        assert_eq!(launches, vec![(r"C:\x.exe", &[T3][..]), (r"D:\Spotify.exe", &[T1][..])]);
        assert_eq!(traces.len(), 3);
        let setup = &traces[2];
        assert!(setup.runs.is_empty());
        assert_eq!(setup.detail, "PcaGeneralDb1.txt");
        assert!(setup.facts.contains(&(PCA_MESSAGE, "newer".to_string())));
    }

    #[test]
    fn pca_of_this_pc() {
        let folder = windows_directory().join(PCA_FOLDER);
        if !folder.is_dir() {
            println!("PCA: no folder of its own on this PC (Windows before 11 22H2)");
            return;
        }
        let mut launches = Vec::new();
        let mut records = Vec::new();
        for name in std::iter::once(PCA_LAUNCH_FILE).chain(PCA_GENERAL_FILES) {
            match read_pca_file(&folder.join(name)) {
                Ok(None) => println!("PCA: no {name}"),
                Ok(Some(data)) if name == PCA_LAUNCH_FILE => launches = parse_pca_launches(&data),
                Ok(Some(data)) => records.extend(parse_pca_general(&data, &crate::win::expand_env)),
                Err(why) => {
                    println!("PCA not read: {why}");
                    return;
                }
            }
        }
        let programs = pca_traces(launches.clone(), records.iter().cloned().map(|r| (r, "")).collect()).len();
        println!(
            "PCA: {} launches, {} lines of the general files ({} with a message, {} paths with a variable left), {} traces",
            launches.len(),
            records.len(),
            records.iter().filter(|r| !r.message.is_empty()).count(),
            records.iter().filter(|r| r.path.contains('%')).count(),
            programs
        );
        // The times are UTC: none can be later than now
        let now = crate::win::filetime_now() + 60 * 10_000_000;
        assert!(launches.iter().map(|l| l.1).chain(records.iter().map(|r| r.time)).all(|t| t <= now));
    }

    fn describe(trace: &Trace) -> String {
        let mut text = redact(&trace.path);
        if let Some(last) = trace.last_run() {
            text += &format!(" | last run {}", format_filetime(last));
        }
        if trace.runs.len() > 1 {
            text += &format!(" ({} run times)", trace.runs.len());
        }
        if trace.run_count > 0 {
            text += &format!(" | {} runs", trace.run_count);
        }
        if !trace.sid.is_empty() {
            text += " | <SID>";
        }
        if trace.file_time != 0 {
            text += &format!(" | file time {}", format_filetime(trace.file_time));
        }
        if trace.source == TraceSource::ShimCache {
            text += &format!(" | position {}", trace.position);
        }
        if !trace.detail.is_empty() {
            text += &format!(" | {}", redact(&trace.detail));
        }
        text
    }

    #[test]
    #[ignore = "reads this PC's traces: cargo test -- --ignored --nocapture live_counts"]
    fn live_counts() {
        let started = std::time::Instant::now();
        let scan = read_traces();
        println!("read_traces: {:?}", started.elapsed());
        let is_win32 =
            |trace: &&&Trace| trace.path.get(1..3) == Some(r":\") || trace.path.starts_with(r"\\");
        for source in TraceSource::ALL {
            let traces: Vec<&Trace> = scan.traces.iter().filter(|t| t.source == source).collect();
            let win32 = traces.iter().filter(is_win32).count();
            println!(
                "{}: {} traces ({} with a Win32 path)",
                source.label(),
                traces.len(),
                win32
            );
            for trace in traces.iter().take(3) {
                println!("    {}", describe(trace));
            }
            for trace in traces.iter().filter(|t| !is_win32(t)).take(3) {
                println!("    other: {}", describe(trace));
            }
        }
        println!("problems: {}", scan.problems.len());
        for (source, reason) in &scan.problems {
            println!("    {}: {}", source.label(), redact(reason));
        }
        // With administrator rights: which prefetch layouts this Windows writes, to check the
        // version 30/31 run count rule on real files.
        if let Ok(entries) = std::fs::read_dir(windows_directory().join("Prefetch")) {
            let mut layouts = std::collections::BTreeMap::<(u32, u32), (usize, usize)>::new();
            for entry in entries.flatten() {
                let Some(data) = std::fs::read(entry.path())
                    .ok()
                    .and_then(|raw| decompress_mam(&raw))
                else {
                    continue;
                };
                if let Some(info) = parse_prefetch(&data) {
                    let layout = layouts
                        .entry((info.version, read_u32(&data, 0x54).unwrap_or(0)))
                        .or_default();
                    layout.0 += 1;
                    layout.1 += usize::from(info.run_count == 0);
                }
            }
            for ((version, metrics), (files, no_count)) in layouts {
                println!(
                    "prefetch layout: version {version}, metrics array at 0x{metrics:X}: {files} files, {no_count} without a run count"
                );
            }
        }
    }
}
