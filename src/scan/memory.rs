//! Code in memory: processes whose memory holds code that no file on the disk explains, the way
//! malware hides inside a legitimate process (MITRE ATT&CK T1055, T1620).
//!
//! As administrator, every process DeltaScope can open (not the protected ones, nor DeltaScope
//! itself) is looked at with VirtualQueryEx, region by region:
//! - Code loaded from memory: executable memory that is not mapped from a file and starts with a
//!   program's header ("MZ" ... "PE"): a DLL or program copied into memory rather than loaded by
//!   Windows (reflective loading).
//! - Program replaced in memory: the memory at the process's image base (read from its PEB) is
//!   not the program it was started from (process hollowing).
//! - Writable and executable memory: private memory both writable and executable, in a process
//!   that does not compile code while it runs (.NET, Java, browsers and Electron apps do, and so
//!   does the emulator that runs x64 and x86 programs on an ARM64 PC: they are left out).
//!
//! Shown as expected rather than as points of interest: a program that loads DLLs of its own from
//! memory by design (WireGuard) and carries the signature of its publisher, 64 KB or less of
//! writable and executable memory in a signed program (programs that hook their own functions do
//! this; injected payloads are larger, and DLLs loaded from memory are found by their header), and
//! 1 MB or less of it in a program that draws with an OpenGL driver that compiles code into such
//! memory (NVIDIA's and AMD's do).
//!
//! A program whose folder was renamed after Windows first ran it keeps, in memory, the old name of
//! its file: it is the same program when the headers in memory are those of its file.
//!
//! Only the first kilobyte of a region is ever read (to recognize a program's header): memory is
//! never copied nor kept. The code itself is saved to files only when the user asks for it, one
//! process at a time (`memdump`). Without administrator rights, one item says "(could not be read)".
//! Items are keyed by program and finding, so that they stay the same from one scan to the next;
//! process IDs, sizes and addresses change at each start and are not compared.

use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::os::windows::io::AsRawHandle;
use std::time::{Duration, Instant};

use rayon::prelude::*;
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows_sys::Win32::Foundation::{HANDLE, HMODULE};
use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
};
use windows_sys::Win32::System::ProcessStatus::{EnumProcessModulesEx, GetMappedFileNameW, GetModuleBaseNameW, LIST_MODULES_ALL};
use windows_sys::Win32::System::SystemInformation::IMAGE_FILE_MACHINE_ARM64;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, IsWow64Process2, OpenProcess, QueryFullProcessImageNameW,
    PROCESS_BASIC_INFORMATION, PROCESS_NAME_NATIVE, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

use super::system::DeviceMap;
use crate::model::{Change, ChangeKind, SysItem, SEP, UNREADABLE};
use crate::win::{self, Handle};

/// Time budget for the whole scan: processes not reached by then are not looked at.
const TIME_CAP: Duration = Duration::from_secs(20);
/// Regions looked at per process at most (a browser has tens of thousands).
const MAX_REGIONS: usize = 500_000;
/// Bytes read at the start of a region to recognize a program's header.
const HEADER_SIZE: usize = 1024;
/// Addresses listed per item.
const MAX_ADDRESSES: usize = 8;

/// The DLLs of programs that compile code while they run: writable and executable memory is
/// normal in them.
const JIT_MODULES: &[&str] = &[
    "clr.dll",
    "coreclr.dll",
    "clrjit.dll",
    "mscorwks.dll",
    "jvm.dll",
    "libcef.dll",
    "jscript9.dll",
    "chakra.dll",
    "mono-2.0-bdwgc.dll",
    "mono-2.0-sgen.dll",
    "mono.dll",
];
/// Programs that compile code while they run (browsers, Node.js).
const JIT_PROGRAMS: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "msedgewebview2.exe",
    "node.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "iexplore.exe",
];
/// Files next to a Chromium-based program (Electron and CEF apps, which compile JavaScript).
const CHROMIUM_FILES: &[&str] = &["resources.pak", "chrome_100_percent.pak", "v8_context_snapshot.bin", "snapshot_blob.bin"];
/// Graphics drivers that compile code into writable and executable memory of the programs that
/// draw with OpenGL, and what to call them.
const GPU_COMPILERS: &[(&str, &str)] = &[
    ("nvoglv64.dll", "NVIDIA OpenGL driver"),
    ("nvoglv32.dll", "NVIDIA OpenGL driver"),
    ("atio6axx.dll", "AMD OpenGL driver"),
    ("atioglxx.dll", "AMD OpenGL driver"),
];
/// Writable and executable memory expected at most in a program that draws with one of them.
const GPU_WRITABLE: u64 = 1024 * 1024;
/// Programs that load DLLs embedded in them from memory by design, with the publisher whose valid
/// signature they must carry (a copy under the same name signed by anyone else stays a point of
/// interest).
const OWN_MEMORY_LOADERS: &[(&str, &str)] = &[("wireguard.exe", "WireGuard LLC")];
/// Writable and executable memory a signed program may hold without it being a point of interest.
const SMALL_WRITABLE: u64 = 64 * 1024;

pub const PROGRAM: &str = "Program";
pub const FINDING: &str = "Finding";
pub const PROCESS_IDS: &str = "Process IDs";
pub const REGIONS: &str = "Regions";
pub const SIZE: &str = "Size";
pub const ADDRESSES: &str = "Addresses";
/// What the code loaded from memory is ("DLL of 120 KB"), or what is mapped at the image base.
pub const DETAIL: &str = "Details";
/// Why a finding is expected (a program that loads its own DLLs from memory).
pub const EXPECTED: &str = "Expected";

/// What was found in a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    FromMemory,
    Replaced,
    Writable,
}

impl Kind {
    /// The end of an item's key.
    pub fn name(self) -> &'static str {
        match self {
            Kind::FromMemory => "Code loaded from memory",
            Kind::Replaced => "Program replaced in memory",
            Kind::Writable => "Writable and executable memory",
        }
    }

    /// The point of interest.
    pub fn reason(self) -> &'static str {
        match self {
            Kind::FromMemory => "A process runs a program or DLL copied into its memory rather than loaded from a file (reflective loading, used to hide malware)",
            Kind::Replaced => "The memory of a process no longer holds the program it was started from (process hollowing: malware hiding behind a legitimate program)",
            Kind::Writable => "A process that does not compile code holds memory that is both writable and executable (often code injected into it)",
        }
    }

    fn from_name(name: &str) -> Option<Kind> {
        [Kind::FromMemory, Kind::Replaced, Kind::Writable].into_iter().find(|k| k.name() == name)
    }
}

/// One finding in one process.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub kind: Kind,
    pub regions: u64,
    pub bytes: u64,
    pub addresses: Vec<u64>,
    pub detail: Option<String>,
}

impl Finding {
    fn new(kind: Kind) -> Finding {
        Finding { kind, regions: 0, bytes: 0, addresses: Vec::new(), detail: None }
    }

    fn add(&mut self, address: u64, size: u64) {
        self.regions += 1;
        self.bytes += size;
        if self.addresses.len() < MAX_ADDRESSES {
            self.addresses.push(address);
        }
    }
}

/// What one process holds.
#[derive(Clone, Debug)]
pub struct ProcessFindings {
    pub pid: u32,
    /// Win32 path of its program
    pub program: String,
    pub findings: Vec<Finding>,
    /// Regions of its address space looked at (to measure the scan)
    #[cfg_attr(not(test), allow(dead_code))]
    pub walked: usize,
    /// The graphics driver loaded in it that compiles code into writable and executable memory
    /// (see GPU_COMPILERS), when it has such memory.
    pub gpu: Option<&'static str>,
}

/// The processes of this PC with code that no file explains (administrators only).
pub fn items() -> Vec<SysItem> {
    if !win::is_admin() {
        let mut it = SysItem::new("memory", UNREADABLE);
        it.set("Reason", "administrator rights are needed");
        return vec![it];
    }
    let me = unsafe { GetCurrentProcessId() };
    let pids: Vec<u32> = super::system::process_list().into_iter().map(|p| p.0).filter(|&p| p > 4 && p != me).collect();
    let deadline = Instant::now() + TIME_CAP;
    let dev = DeviceMap::new();
    let found: Vec<ProcessFindings> = pids
        .par_iter()
        .filter_map(|&pid| if Instant::now() > deadline { None } else { scan_process(pid, &dev) })
        .filter(|p| !p.findings.is_empty())
        .collect();
    // Writable and executable bytes per program, all its processes together, and the graphics
    // driver that compiles code in all of them
    let mut writable: HashMap<String, (u64, Option<&'static str>)> = HashMap::new();
    for p in &found {
        for f in p.findings.iter().filter(|f| f.kind == Kind::Writable) {
            let e = writable.entry(p.program.to_uppercase()).or_insert((0, p.gpu));
            e.0 += f.bytes;
            if p.gpu.is_none() {
                e.1 = None;
            }
        }
    }
    let mut items = group(&found);
    for it in &mut items {
        let program = it.get(PROGRAM).unwrap_or_default().to_string();
        let Some(kind) = it.key.rsplit_once(SEP).and_then(|(_, k)| Kind::from_name(k)) else { continue };
        let (bytes, gpu) = writable.get(&program.to_uppercase()).copied().unwrap_or((0, None));
        if let Some(why) = expected(kind, &program, bytes, gpu, crate::signature::check) {
            it.set(EXPECTED, why);
            it.noise = true;
        }
    }
    items
}

/// Why a finding is expected, if it is (`check` gives the signature of a file, `writable` the
/// writable and executable bytes of the program, `gpu` the graphics driver that compiles code in
/// all its processes): a program that loads DLLs of its own from memory by design and carries a
/// valid signature of its publisher, some writable and executable memory in a program that draws
/// with a driver that compiles code into it, or little of it in a program with a valid signature.
fn expected(kind: Kind, program: &str, writable: u64, gpu: Option<&str>, check: impl Fn(&str) -> crate::signature::SigInfo) -> Option<String> {
    match kind {
        Kind::FromMemory => {
            let name = crate::model::path_file_name(program);
            let (_, publisher) = OWN_MEMORY_LOADERS.iter().find(|(n, _)| n.eq_ignore_ascii_case(name))?;
            let sig = check(program);
            (sig.valid && sig.signer.eq_ignore_ascii_case(publisher))
                .then(|| format!("{} loads DLLs of its own from memory, and this program carries its signature", publisher))
        }
        Kind::Writable if writable > 0 && writable <= GPU_WRITABLE && gpu.is_some() => {
            let dll = gpu?;
            let (_, what) = GPU_COMPILERS.iter().find(|(d, _)| d.eq_ignore_ascii_case(dll))?;
            Some(format!("{} or less, in a program that draws with the {} ({}), which compiles code into such memory", crate::text::size(GPU_WRITABLE), what, dll))
        }
        Kind::Writable if writable > 0 && writable <= SMALL_WRITABLE => {
            let sig = check(program);
            let who = if sig.signer.is_empty() { "a trusted publisher" } else { sig.signer.as_str() };
            sig.valid.then(|| format!("{} or less in a program signed by {}: programs that hook their own functions do this", crate::text::size(SMALL_WRITABLE), who))
        }
        _ => None,
    }
}

/// One item per program and kind of finding, with the processes and regions of all its
/// instances.
pub fn group(found: &[ProcessFindings]) -> Vec<SysItem> {
    // (program in upper case, kind) -> (spelling, pids, regions, bytes, addresses, details)
    type Acc = (String, Vec<u32>, u64, u64, Vec<u64>, Vec<String>);
    let mut map: BTreeMap<(String, Kind), Acc> = BTreeMap::new();
    for p in found {
        for f in &p.findings {
            let e = map.entry((p.program.to_uppercase(), f.kind)).or_insert_with(|| (p.program.clone(), Vec::new(), 0, 0, Vec::new(), Vec::new()));
            if !e.1.contains(&p.pid) {
                e.1.push(p.pid);
            }
            e.2 += f.regions;
            e.3 += f.bytes;
            for a in &f.addresses {
                if e.4.len() < MAX_ADDRESSES {
                    e.4.push(*a);
                }
            }
            if let Some(d) = &f.detail {
                if !e.5.contains(d) {
                    e.5.push(d.clone());
                }
            }
        }
    }
    map.into_iter()
        .map(|((_, kind), (program, mut pids, regions, bytes, addresses, details))| {
            pids.sort_unstable();
            let mut it = SysItem::new("memory", format!("{}{}{}", program, SEP, kind.name()));
            it.set(PROGRAM, program.as_str());
            it.set(FINDING, kind.reason());
            it.set(PROCESS_IDS, pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "));
            if kind != Kind::Replaced {
                it.set(REGIONS, regions.to_string());
                it.set(SIZE, crate::text::size(bytes));
            }
            it.set(ADDRESSES, addresses.iter().map(|a| format!("0x{:X}", a)).collect::<Vec<_>>().join(", "));
            it.set(DETAIL, details.join("; "));
            it
        })
        .collect()
}

/// Executable memory (PAGE_EXECUTE*), not a guard page.
pub fn is_executable(protect: u32) -> bool {
    protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY) != 0 && protect & PAGE_GUARD == 0
}

/// Memory both writable and executable.
pub fn is_writable_executable(protect: u32) -> bool {
    protect & (PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY) != 0 && protect & PAGE_GUARD == 0
}

/// What a program's header says: a DLL or a program, and its size in memory. None when the
/// bytes do not start with one ("MZ", then "PE\0\0" where e_lfanew points).
pub fn pe_header(b: &[u8]) -> Option<String> {
    if b.get(..2)? != b"MZ" {
        return None;
    }
    let e = u32::from_le_bytes(b.get(0x3C..0x40)?.try_into().ok()?) as usize;
    if b.get(e..e.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let characteristics = b.get(e + 22..e + 24).map(|c| u16::from_le_bytes([c[0], c[1]]));
    let image_size = b.get(e + 80..e + 84).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
    let what = if characteristics.is_some_and(|c| c & 0x2000 != 0) { "DLL" } else { "program" };
    Some(match image_size {
        Some(n) if n > 0 => format!("{} of {}", what, crate::text::size(n as u64)),
        _ => what.to_string(),
    })
}

/// The processor a program's header is made for (IMAGE_FILE_HEADER.Machine).
pub fn pe_machine(b: &[u8]) -> Option<u16> {
    pe_header(b)?;
    let e = u32::from_le_bytes(b.get(0x3C..0x40)?.try_into().ok()?) as usize;
    Some(u16::from_le_bytes(b.get(e + 4..e + 6)?.try_into().ok()?))
}

/// This PC has an ARM64 processor (whatever the processor DeltaScope itself was made for).
static ARM64_PC: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
    let (mut process, mut native) = (0u16, 0u16);
    // SAFETY: the pseudo handle of the current process is always valid; both outputs are writable.
    unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut native) != 0 && native == IMAGE_FILE_MACHINE_ARM64 }
});

/// A program that compiles code while it runs, from its file name, its DLLs and the files next
/// to it.
pub fn compiles_code(program: &str, modules: &[String]) -> bool {
    let name = program.rsplit('\\').next().unwrap_or(program);
    JIT_PROGRAMS.iter().any(|p| p.eq_ignore_ascii_case(name))
        || modules.iter().any(|m| JIT_MODULES.iter().any(|j| j.eq_ignore_ascii_case(m)))
        || program.rsplit_once('\\').is_some_and(|(dir, _)| CHROMIUM_FILES.iter().any(|f| std::path::Path::new(dir).join(f).is_file()))
}

/// Path of a process's program: Win32 (flags 0) or native ("\Device\HarddiskVolume3\...").
pub(super) fn image_name(h: HANDLE, flags: u32) -> Option<String> {
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    // SAFETY: the buffer is writable for `len` characters.
    if unsafe { QueryFullProcessImageNameW(h, flags, buf.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
    Some(s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s))
}

/// The image base of a process, as its PEB says (where Windows mapped its program).
fn image_base(h: HANDLE) -> Option<usize> {
    // SAFETY: `pbi` is a writable PROCESS_BASIC_INFORMATION; ReadProcessMemory writes at most 8
    // bytes into `base`.
    unsafe {
        let mut pbi: PROCESS_BASIC_INFORMATION = zeroed();
        let mut ret = 0u32;
        let st = NtQueryInformationProcess(h, ProcessBasicInformation, &mut pbi as *mut _ as *mut c_void, size_of::<PROCESS_BASIC_INFORMATION>() as u32, &mut ret);
        if st < 0 || pbi.PebBaseAddress.is_null() {
            return None;
        }
        // PEB64: InheritedAddressSpace..Mutant, then ImageBaseAddress at 0x10
        let mut base = 0u64;
        let mut got = 0usize;
        let at = (pbi.PebBaseAddress as usize + 0x10) as *const c_void;
        if ReadProcessMemory(h, at, &mut base as *mut u64 as *mut c_void, 8, &mut got) == 0 || got != 8 || base == 0 {
            return None;
        }
        Some(base as usize)
    }
}

/// The native path of the file mapped at an address, if any.
fn mapped_name(h: HANDLE, address: usize) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    // SAFETY: the buffer is writable for its length.
    let n = unsafe { GetMappedFileNameW(h, address as *const c_void, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (n > 0).then(|| String::from_utf16_lossy(&buf[..n.min(buf.len())]))
}

/// The first bytes of memory at an address.
pub(super) fn read_header(h: HANDLE, address: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; HEADER_SIZE];
    let mut got = 0usize;
    // SAFETY: the buffer is writable for HEADER_SIZE bytes.
    let ok = unsafe { ReadProcessMemory(h, address as *const c_void, b.as_mut_ptr() as *mut c_void, b.len(), &mut got) };
    if ok == 0 || got < 0x40 {
        return None;
    }
    b.truncate(got);
    Some(b)
}

/// The file names of the DLLs of a process (empty when its module list is not ready yet).
fn module_names(h: HANDLE) -> Vec<String> {
    let mut mods: Vec<HMODULE> = vec![std::ptr::null_mut(); 1024];
    let mut needed = 0u32;
    // SAFETY: the arrays are writable for their lengths.
    unsafe {
        let cb = (mods.len() * size_of::<HMODULE>()) as u32;
        if EnumProcessModulesEx(h, mods.as_mut_ptr(), cb, &mut needed, LIST_MODULES_ALL) == 0 {
            return Vec::new();
        }
        let n = (needed as usize / size_of::<HMODULE>()).min(mods.len());
        let mut buf = [0u16; 260];
        mods[..n]
            .iter()
            .filter_map(|&m| {
                let len = GetModuleBaseNameW(h, m, buf.as_mut_ptr(), buf.len() as u32) as usize;
                (len > 0).then(|| String::from_utf16_lossy(&buf[..len]))
            })
            .collect()
    }
}

/// (volume serial number, file index) of a file: the same file whatever its name.
fn file_id(path: &str) -> Option<(u32, u64)> {
    let f = std::fs::File::open(path).ok()?;
    // SAFETY: `info` is a writable BY_HANDLE_FILE_INFORMATION; the handle stays open meanwhile.
    unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = zeroed();
        if GetFileInformationByHandle(f.as_raw_handle() as HANDLE, &mut info) == 0 {
            return None;
        }
        Some((info.dwVolumeSerialNumber, (info.nFileIndexHigh as u64) << 32 | info.nFileIndexLow as u64))
    }
}

/// The first bytes of a file (as many as `read_header` reads in memory).
fn file_start(path: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut b = Vec::with_capacity(HEADER_SIZE);
    std::fs::File::open(path).ok()?.take(HEADER_SIZE as u64).read_to_end(&mut b).ok()?;
    Some(b)
}

/// The headers of a program in memory are those of a file: its first SizeOfHeaders bytes (within
/// what was read of both, the PE header at least) are the same, but for ImageBase, where Windows
/// writes the address it loaded the program at.
fn same_headers(memory: &[u8], file: &[u8]) -> bool {
    if pe_header(memory).is_none() {
        return false;
    }
    let at = |b: &[u8], i: usize| b.get(i..i + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize);
    let Some(e) = at(memory, 0x3C) else { return false };
    let optional = e + 24;
    // SizeOfHeaders, at the same place in the optional headers of 32-bit and 64-bit programs
    let Some(headers) = at(memory, optional + 60) else { return false };
    // ImageBase: 8 bytes in the optional header of a 64-bit program (magic 0x20B), 4 otherwise
    let image_base = match memory.get(optional..optional + 2) {
        Some([0x0B, 0x02]) => optional + 24..optional + 32,
        _ => optional + 28..optional + 32,
    };
    let n = headers.min(memory.len()).min(file.len());
    n > optional && (0..n).all(|i| image_base.contains(&i) || memory[i] == file[i])
}

/// Whether the memory at the image base is the process's own program.
fn replaced(h: HANDLE, base: usize, native: Option<&str>, program: &str, dev: &DeviceMap) -> Option<Finding> {
    let mut f = Finding::new(Kind::Replaced);
    f.addresses.push(base as u64);
    // SAFETY: `mbi` is a writable MEMORY_BASIC_INFORMATION.
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
    if unsafe { VirtualQueryEx(h, base as *const c_void, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>()) } == 0 {
        return None;
    }
    if mbi.Type != MEM_IMAGE || mbi.State != MEM_COMMIT {
        f.detail = Some("The memory at its image base is not mapped from a program file".into());
        return Some(f);
    }
    let Some(mapped) = mapped_name(h, base) else {
        f.detail = Some("The program mapped at its image base has no file".into());
        return Some(f);
    };
    let native = native?;
    if mapped.eq_ignore_ascii_case(native) {
        return None;
    }
    // Another name: the same file renamed since the process started is fine
    let mapped32 = dev.to_win32(&mapped);
    match (file_id(program), file_id(&mapped32)) {
        (Some(a), Some(b)) if a == b => None,
        // Windows keeps the name the file had when it first mapped it: a program whose folder was
        // renamed since, started again from its new name, still shows the old one
        (Some(_), None) if read_header(h, base).zip(file_start(program)).is_some_and(|(m, f)| same_headers(&m, &f)) => None,
        (Some(_), _) => {
            f.detail = Some(format!("Mapped at its image base: {}", mapped32));
            Some(f)
        }
        // Its own file was renamed or deleted since it started
        (None, _) => None,
    }
}

/// The image base of a process when the memory there is not the program it was started from
/// (process hollowing), as a finding whose only address is that image base.
pub(super) fn hollowed(h: HANDLE, program: &str, dev: &DeviceMap) -> Option<Finding> {
    let native = image_name(h, PROCESS_NAME_NATIVE);
    image_base(h).and_then(|base| replaced(h, base, native.as_deref(), program, dev))
}

/// Writable and executable memory is a finding in this process: its program does not compile
/// code while it runs, nor is it run by the emulator of an ARM64 PC (which translates the code of
/// x64 and x86 programs into such memory).
pub(super) fn flags_writable(h: HANDLE, program: &str) -> bool {
    flags_writable_with(h, program, &module_names(h))
}

/// `flags_writable` with the DLLs of the process (`module_names`).
fn flags_writable_with(h: HANDLE, program: &str, modules: &[String]) -> bool {
    let emulated = || *ARM64_PC && image_base(h).and_then(|b| read_header(h, b)).and_then(|b| pe_machine(&b)).is_some_and(|m| m != IMAGE_FILE_MACHINE_ARM64);
    !compiles_code(program, modules) && !emulated()
}

/// The graphics driver among the DLLs of a process that compiles code into writable and
/// executable memory (see GPU_COMPILERS).
fn gpu_compiler(modules: &[String]) -> Option<&'static str> {
    GPU_COMPILERS.iter().map(|(d, _)| *d).find(|d| modules.iter().any(|m| m.eq_ignore_ascii_case(d)))
}

/// A region of a process's memory that a finding is about.
pub(super) struct Region<'a> {
    /// Code loaded from memory, or writable and executable memory.
    pub kind: Kind,
    pub start: usize,
    pub size: usize,
    /// Where the allocation it belongs to starts: where the program's header is, for code loaded
    /// from memory.
    pub alloc: usize,
    /// What that header says ("DLL of 120 KB"), for code loaded from memory.
    pub what: &'a str,
}

/// Walks the address space of a process (opened with PROCESS_QUERY_INFORMATION and
/// PROCESS_VM_READ) and calls `found` for each executable region of code loaded from memory and
/// each private writable and executable region. A region can be both. Whether writable and
/// executable memory is a finding depends on the program (`flags_writable`). Returns the number
/// of regions looked at.
pub(super) fn walk(h: HANDLE, mut found: impl FnMut(Region)) -> usize {
    // Allocation base -> what its header says (None: not a program's header)
    let mut headers: HashMap<usize, Option<String>> = HashMap::new();
    let mut address = 0usize;
    let mut walked = 0usize;
    while walked < MAX_REGIONS {
        walked += 1;
        // SAFETY: `mbi` is a writable MEMORY_BASIC_INFORMATION.
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        if unsafe { VirtualQueryEx(h, address as *const c_void, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>()) } == 0 {
            break;
        }
        let (start, size) = (mbi.BaseAddress as usize, mbi.RegionSize);
        if mbi.State == MEM_COMMIT && mbi.Type != MEM_IMAGE && is_executable(mbi.Protect) {
            let alloc = mbi.AllocationBase as usize;
            if mbi.Type == MEM_PRIVATE && is_writable_executable(mbi.Protect) {
                found(Region { kind: Kind::Writable, start, size, alloc, what: "" });
            }
            let header = headers.entry(alloc).or_insert_with(|| {
                // Memory mapped from a file is explained by that file
                let from_file = mbi.Type == MEM_MAPPED && mapped_name(h, alloc).is_some();
                if from_file {
                    None
                } else {
                    read_header(h, alloc).and_then(|b| pe_header(&b))
                }
            });
            if let Some(what) = header.as_deref() {
                found(Region { kind: Kind::FromMemory, start, size, alloc, what });
            }
        }
        match start.checked_add(size) {
            Some(next) if next > address => address = next,
            _ => break,
        }
    }
    walked
}

/// Looks at the memory of one process. None when it cannot be opened (protected processes) or
/// has no program file (minimal processes such as Registry or Memory Compression).
fn scan_process(pid: u32, dev: &DeviceMap) -> Option<ProcessFindings> {
    // SAFETY: plain call; the handle is closed by Handle.
    let h = Handle(unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) });
    if !h.is_valid() {
        return None;
    }
    let program = image_name(h.0, 0)?;
    let mut from_memory = Finding::new(Kind::FromMemory);
    let mut writable = Finding::new(Kind::Writable);
    let walked = walk(h.0, |r| {
        if r.kind == Kind::Writable {
            writable.add(r.start as u64, r.size as u64);
            return;
        }
        if !from_memory.addresses.contains(&(r.alloc as u64)) && from_memory.addresses.len() < MAX_ADDRESSES {
            from_memory.addresses.push(r.alloc as u64);
        }
        from_memory.regions += 1;
        from_memory.bytes += r.size as u64;
        if from_memory.detail.is_none() {
            from_memory.detail = Some(r.what.to_string());
        }
    });
    let mut findings = Vec::new();
    if from_memory.regions > 0 {
        findings.push(from_memory);
    }
    if let Some(f) = hollowed(h.0, &program, dev) {
        findings.push(f);
    }
    let mut gpu = None;
    if writable.regions > 0 {
        let modules = module_names(h.0);
        if flags_writable_with(h.0, &program, &modules) {
            findings.push(writable);
            gpu = gpu_compiler(&modules);
        }
    }
    Some(ProcessFindings { pid, program, findings, walked, gpu })
}

/// Why an item deserves a look: every finding does, in a comparison (when it appears) and in a
/// security check.
pub fn reason(it: &SysItem) -> Option<&'static str> {
    if it.key == UNREADABLE || it.get(EXPECTED).is_some() {
        return None;
    }
    let kind = it.key.rsplit_once(SEP).and_then(|(_, k)| Kind::from_name(k))?;
    Some(kind.reason())
}

/// A finding that appears is a point of interest; one that stays (with other processes or
/// regions) or goes is not.
pub fn change_reason(c: &Change) -> Option<&'static str> {
    (c.kind == ChangeKind::Added).then(|| c.new_item.as_ref().and_then(reason)).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win::wide;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
    use windows_sys::Win32::System::Memory::{VirtualAllocEx, VirtualProtectEx, MEM_RESERVE, PAGE_READWRITE};
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, TerminateProcess, CREATE_NO_WINDOW, CREATE_SUSPENDED, PROCESS_INFORMATION, STARTUPINFOW,
    };

    /// The first bytes of a DLL as a linker writes them.
    fn dll_header() -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[..2].copy_from_slice(b"MZ");
        b[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x80 + 22..0x80 + 24].copy_from_slice(&0x2022u16.to_le_bytes());
        b[0x80 + 80..0x80 + 84].copy_from_slice(&0x1E000u32.to_le_bytes());
        b
    }

    #[test]
    fn expected_findings() {
        use crate::signature::SigInfo;
        let signed_by = |who: &'static str| move |_: &str| SigInfo { valid: true, signed: true, signer: who.into(), ..Default::default() };
        let unsigned = |_: &str| SigInfo::default();
        let program = r"C:\Program Files\WireGuard\wireguard.exe";
        assert!(expected(Kind::FromMemory, program, 0, None, signed_by("WireGuard LLC")).is_some());
        // Another publisher, an invalid signature, another program: still a point of interest
        assert!(expected(Kind::FromMemory, program, 0, None, signed_by("Someone Else")).is_none());
        assert!(expected(Kind::FromMemory, program, 0, None, |_: &str| SigInfo { signed: true, signer: "WireGuard LLC".into(), ..Default::default() }).is_none());
        assert!(expected(Kind::FromMemory, r"C:\Users\Bob\AppData\Local\Temp\tool.exe", 0, None, signed_by("WireGuard LLC")).is_none());
        // A little writable and executable memory in a signed program; more, or unsigned: a point of interest
        let tg = r"C:\Users\Bob\AppData\Roaming\Telegram Desktop\Telegram.exe";
        assert!(expected(Kind::Writable, tg, 64 * 1024, None, signed_by("Telegram FZ-LLC")).is_some_and(|w| w.contains("Telegram FZ-LLC")));
        assert!(expected(Kind::Writable, tg, 64 * 1024 + 4096, None, signed_by("Telegram FZ-LLC")).is_none());
        assert!(expected(Kind::Writable, tg, 4096, None, unsigned).is_none());
        assert!(expected(Kind::Replaced, tg, 0, None, signed_by("Telegram FZ-LLC")).is_none());
        // Up to 1 MB in a program that draws with an OpenGL driver that compiles code, signed or not
        let app = r"C:\Tools\viewer.exe";
        assert!(expected(Kind::Writable, app, 128 * 1024, Some("nvoglv64.dll"), unsigned).is_some_and(|w| w.contains("NVIDIA OpenGL driver (nvoglv64.dll)")));
        assert!(expected(Kind::Writable, app, 1024 * 1024 + 4096, Some("nvoglv64.dll"), unsigned).is_none());
        assert!(expected(Kind::Writable, app, 128 * 1024, None, unsigned).is_none());
        assert!(expected(Kind::FromMemory, app, 128 * 1024, Some("nvoglv64.dll"), unsigned).is_none());
        assert_eq!(gpu_compiler(&["KERNEL32.DLL".into(), "NVOGLV64.DLL".into()]), Some("nvoglv64.dll"));
        assert_eq!(gpu_compiler(&["KERNEL32.DLL".into(), "opengl32.dll".into()]), None);
        let mut it = group(&[ProcessFindings {
            pid: 10,
            program: program.into(),
            findings: vec![Finding { kind: Kind::FromMemory, regions: 2, bytes: 4096, addresses: vec![0x1000], detail: None }],
            walked: 1,
            gpu: None,
        }])
        .remove(0);
        assert!(reason(&it).is_some());
        it.set(EXPECTED, "WireGuard LLC loads DLLs of its own from memory");
        assert!(reason(&it).is_none());
    }

    #[test]
    fn headers_and_protections() {
        assert_eq!(pe_header(&dll_header()).as_deref(), Some("DLL of 120 KB"));
        let mut x64 = dll_header();
        x64[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        assert_eq!(pe_machine(&x64), Some(0x8664));
        let mut exe = dll_header();
        exe[0x80 + 22..0x80 + 24].copy_from_slice(&0x0022u16.to_le_bytes());
        assert_eq!(pe_header(&exe).as_deref(), Some("program of 120 KB"));
        let mut not_pe = dll_header();
        not_pe[0x80] = b'X';
        assert!(pe_header(&not_pe).is_none());
        let mut far = dll_header();
        far[0x3C..0x40].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        assert!(pe_header(&far).is_none());
        assert!(pe_header(b"MZ").is_none() && pe_header(b"").is_none());
        assert!(is_executable(PAGE_EXECUTE_READ) && is_executable(PAGE_EXECUTE_READWRITE));
        assert!(!is_executable(PAGE_READWRITE) && !is_executable(PAGE_EXECUTE_READ | PAGE_GUARD));
        assert!(is_writable_executable(PAGE_EXECUTE_READWRITE) && !is_writable_executable(PAGE_EXECUTE_READ));
        assert!(compiles_code(r"C:\Program Files\Google\Chrome\Application\chrome.exe", &[]));
        assert!(compiles_code(r"C:\Tools\app.exe", &["KERNEL32.DLL".into(), "CoreCLR.dll".into()]));
        assert!(!compiles_code(r"C:\Windows\System32\notepad.exe", &["KERNEL32.DLL".into()]));
    }

    #[test]
    fn headers_of_a_renamed_program() {
        // SizeOfHeaders 0x100: what follows the headers differs between memory and file
        let mut memory = dll_header();
        memory[0x80 + 24 + 60..0x80 + 24 + 64].copy_from_slice(&0x100u32.to_le_bytes());
        let mut file = memory.clone();
        file[0x150] = 0xCC;
        assert!(same_headers(&memory, &file));
        // Another program: its headers differ (TimeDateStamp)
        let mut other = memory.clone();
        other[0x80 + 8] ^= 1;
        assert!(!same_headers(&memory, &other));
        // Loaded elsewhere than the address in its file: Windows wrote it into ImageBase (64-bit)
        let mut loaded = memory.clone();
        loaded[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
        let mut file64 = loaded.clone();
        loaded[0x98 + 24..0x98 + 32].copy_from_slice(&0x7FF7_EA65_0000u64.to_le_bytes());
        file64[0x98 + 24..0x98 + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        assert!(same_headers(&loaded, &file64));
        // ...but only there: the field after it differs
        file64[0x98 + 32] ^= 1;
        assert!(!same_headers(&loaded, &file64));
        // A file too short to hold the PE header, or memory without a program header
        assert!(!same_headers(&memory, &file[..0x90]));
        let mut not_pe = memory.clone();
        not_pe[0x80] = b'X';
        assert!(!same_headers(&not_pe, &not_pe));
    }

    #[test]
    fn findings_become_items() {
        let program = r"C:\Windows\System32\svchost.exe".to_string();
        let mut f = Finding::new(Kind::FromMemory);
        f.add(0x1F0000, 0x1000);
        f.add(0x1F1000, 0x3000);
        f.detail = Some("DLL of 120 KB".into());
        let mut w = Finding::new(Kind::Writable);
        w.add(0x300000, 0x2000);
        let found = vec![
            ProcessFindings { pid: 1200, program: program.clone(), findings: vec![f.clone(), w], walked: 300, gpu: None },
            ProcessFindings { pid: 800, program: program.to_uppercase(), findings: vec![f], walked: 200, gpu: None },
        ];
        let items = group(&found);
        assert_eq!(items.len(), 2);
        let it = items.iter().find(|i| i.key.ends_with("Code loaded from memory")).unwrap();
        assert!(it.key.eq_ignore_ascii_case(&format!("{} > Code loaded from memory", program)));
        assert_eq!(it.get(PROCESS_IDS), Some("800, 1200"));
        assert_eq!(it.get(REGIONS), Some("4"));
        assert_eq!(it.get(SIZE), Some("32 KB"));
        assert_eq!(it.get(DETAIL), Some("DLL of 120 KB"));
        assert!(it.get(ADDRESSES).is_some_and(|a| a.starts_with("0x1F0000")));
        // Every finding is a point of interest; process IDs, sizes and addresses are not compared
        for it in &items {
            assert!(crate::rules::audit_reason(&crate::compare::sys_change(it, ChangeKind::Added)).is_some());
            assert!(change_reason(&crate::compare::sys_change(it, ChangeKind::Added)).is_some());
            for p in [PROCESS_IDS, REGIONS, SIZE, ADDRESSES] {
                assert!(crate::rules::is_volatile("memory", p));
            }
        }
        let mut v = vec![crate::compare::sys_change(&items[0], ChangeKind::Deleted)];
        crate::compare::classify(&mut v);
        assert!(!v[0].sensitive);
        let unread = SysItem::new("memory", UNREADABLE);
        assert!(reason(&unread).is_none());
    }

    /// A process started suspended and ended at the end of the test.
    struct Child(PROCESS_INFORMATION);

    impl Drop for Child {
        fn drop(&mut self) {
            unsafe {
                TerminateProcess(self.0.hProcess, 1);
                CloseHandle(self.0.hThread);
                CloseHandle(self.0.hProcess);
            }
        }
    }

    fn suspended(program: &str) -> Child {
        unsafe {
            let mut si: STARTUPINFOW = zeroed();
            si.cb = size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = zeroed();
            let mut cmd = wide(&format!("\"{}\"", program));
            let ok = CreateProcessW(
                std::ptr::null(),
                cmd.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                CREATE_SUSPENDED | CREATE_NO_WINDOW,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            );
            assert!(ok != 0, "could not start {}: {}", program, win::last_error());
            Child(pi)
        }
    }

    /// A child process given a DLL copied into its memory and a writable and executable region:
    /// both are found, and an ordinary process of the same program gives nothing.
    #[test]
    fn code_in_memory_of_this_pc() {
        let program = format!(r"{}\System32\cmd.exe", win::windows_dir());
        let dev = DeviceMap::new();
        let plain = suspended(&program);
        let tampered = suspended(&program);
        unsafe {
            let h = tampered.0.hProcess;
            let header = dll_header();
            let dll = VirtualAllocEx(h, std::ptr::null(), 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            assert!(!dll.is_null());
            let mut written = 0usize;
            assert!(WriteProcessMemory(h, dll, header.as_ptr() as *const c_void, header.len(), &mut written) != 0);
            let mut old = 0u32;
            assert!(VirtualProtectEx(h, dll, 0x4000, PAGE_EXECUTE_READ, &mut old) != 0);
            let rwx = VirtualAllocEx(h, std::ptr::null(), 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            assert!(!rwx.is_null());
        }
        if !win::is_admin() {
            println!("not administrator: only the child processes are looked at");
        }
        let t = Instant::now();
        let clean = scan_process(plain.0.dwProcessId, &dev).expect("the child process can be opened");
        assert!(clean.findings.is_empty(), "{:?}", clean.findings);
        let found = scan_process(tampered.0.dwProcessId, &dev).expect("the child process can be opened");
        let kinds: Vec<Kind> = found.findings.iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&Kind::FromMemory), "{:?}", found.findings);
        assert!(kinds.contains(&Kind::Writable), "{:?}", found.findings);
        assert!(!kinds.contains(&Kind::Replaced), "{:?}", found.findings);
        println!("child processes looked at in {:.2?}", t.elapsed());
        if !win::is_admin() {
            return;
        }
        let t = Instant::now();
        let items = items();
        let took = t.elapsed();
        // What the scan covers: the processes it could open and the regions it looked at
        let me = unsafe { GetCurrentProcessId() };
        let pids: Vec<u32> = super::super::system::process_list().into_iter().map(|p| p.0).filter(|&p| p > 4 && p != me).collect();
        let opened: Vec<ProcessFindings> = pids.par_iter().filter_map(|&p| scan_process(p, &dev)).collect();
        println!(
            "{} processes, {} opened, {} regions looked at",
            pids.len(),
            opened.len(),
            opened.iter().map(|p| p.walked).sum::<usize>()
        );
        let count = |k: Kind| items.iter().filter(|i| i.key.ends_with(k.name())).count();
        println!(
            "whole PC in {:.2?}: {} items ({} code loaded from memory, {} replaced, {} writable and executable)",
            took,
            items.len(),
            count(Kind::FromMemory),
            count(Kind::Replaced),
            count(Kind::Writable)
        );
        // The tampered child is among them, the plain one is not
        let pid = tampered.0.dwProcessId.to_string();
        let mine: Vec<&SysItem> = items.iter().filter(|i| i.get(PROCESS_IDS).is_some_and(|p| p.split(", ").any(|x| x == pid))).collect();
        assert_eq!(mine.len(), 2, "{:?}", mine);
        let plain_pid = plain.0.dwProcessId.to_string();
        assert!(!items.iter().any(|i| i.get(PROCESS_IDS).is_some_and(|p| p.split(", ").any(|x| x == plain_pid))));
        // Names stay out of the output: the programs flagged, by file name length only
        for it in items.iter().filter(|i| !i.get(PROCESS_IDS).is_some_and(|p| p.split(", ").any(|x| x == pid))) {
            println!("  flagged: {} ({} regions, {})", it.key.rsplit_once(SEP).map_or("", |x| x.1), it.get(REGIONS).unwrap_or("-"), it.get(SIZE).unwrap_or("-"));
        }
        assert!(took < Duration::from_secs(20));
    }
}
