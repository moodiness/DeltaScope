//! Saving the code found in the memory of a process to files, so that it can be hashed, sent to
//! an antivirus service or opened in a disassembler. Code received over an encrypted connection
//! cannot be read off the network, but once received it is in clear in the memory of the process
//! that runs it, where the memory scan (`memory`) flags it.
//!
//! Administrators only, one process at a time. Its address space is walked the way the memory
//! scan walks it, and what the scan flags is written to a folder:
//! - Each program or DLL loaded from memory, whole (its size in memory comes from its header):
//!   as it is in memory ("<program>-<pid>-0x<address>.mem.dll" or ".mem.exe"), and, when its
//!   section table makes sense, rebuilt the way a file lays it out ("...-0x<address>.dll" or
//!   ".exe"), which antivirus engines and program analysis tools read like the original file. It
//!   is not byte for byte the original: its code was adjusted to the address it was loaded at,
//!   and its import table holds the addresses of the functions it uses.
//! - The program at the image base of a process whose own program was replaced in memory
//!   (process hollowing), the same way.
//! - Each region of writable and executable memory, when the scan flags it in this process (not
//!   in programs that compile code while they run), as it is ("...-0x<address>.bin"). A region
//!   inside a program already saved is not saved twice.
//!
//! "Saved code.txt" lists each file: what it is, the process, the address, the size and the
//! SHA-256 of the file. Memory is read once, written and dropped: nothing is kept. Pages that
//! cannot be read are written as zeros. Code saved this way is often malware: antivirus software
//! may delete the files as soon as they are written.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE, STILL_ACTIVE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_FREE, PAGE_GUARD, PAGE_NOACCESS};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

use super::memory::{self, Kind};
use super::system::DeviceMap;
use crate::model::{path_file_name, Change};
use crate::text;
use crate::win::{self, Handle};

/// Bytes saved per program or region at most (larger ones are cut there).
const MAX_REGION_BYTES: usize = 256 << 20;
/// Bytes read from the memory of one process at most.
const MAX_PROCESS_BYTES: u64 = 1 << 30;
/// Files written per process at most (the index aside).
const MAX_FILES: usize = 200;
/// Memory is read page by page when a whole region cannot be read at once.
const PAGE: usize = 4096;
/// Sections a program can have at most (the limit of the Windows loader).
const MAX_SECTIONS: usize = 96;
/// Regions of one allocation looked at, at most, to find where it ends.
const MAX_ALLOCATION_REGIONS: usize = 100_000;
/// The list of the files saved, in each process's folder.
pub const INDEX: &str = "Saved code.txt";

/// One file written.
#[derive(Clone, Debug)]
pub struct SavedFile {
    pub name: String,
    /// The finding, and how it was saved ("Code loaded from memory, as it is in memory").
    pub what: String,
    pub address: u64,
    pub size: u64,
    pub sha256: String,
}

/// What was saved from one process.
#[derive(Clone, Debug)]
pub struct Saved {
    pub pid: u32,
    /// Win32 path of its program
    pub program: String,
    pub folder: PathBuf,
    pub files: Vec<SavedFile>,
    /// What could not be read or saved, in words.
    pub missed: Vec<String>,
}

impl Saved {
    /// Bytes written, the index aside.
    pub fn bytes(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
}

/// Opens a process to read its memory.
fn open(pid: u32) -> Result<Handle, String> {
    // SAFETY: plain call; the handle is closed by Handle.
    let h = Handle(unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) });
    if !h.is_valid() {
        return Err(match win::last_error() {
            ERROR_ACCESS_DENIED => "Windows does not let the memory of this process be read (a protected process)".into(),
            _ => "the process is no longer running".into(),
        });
    }
    if !alive(&h) {
        return Err("the process is no longer running".into());
    }
    Ok(h)
}

/// The process has not ended (a process that ended stays open as long as a handle to it does).
fn alive(h: &Handle) -> bool {
    let mut code = 0u32;
    // SAFETY: `code` is writable.
    unsafe { GetExitCodeProcess(h.0, &mut code) != 0 && code == STILL_ACTIVE as u32 }
}

/// The process still runs `program` (a Win32 path): it did not end, and its ID was not given to
/// another program since.
pub fn runs(pid: u32, program: &str) -> bool {
    // SAFETY: plain call; the handle is closed by Handle.
    let h = Handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
    h.is_valid() && alive(&h) && memory::image_name(h.0, 0).is_some_and(|p| p.eq_ignore_ascii_case(program))
}

/// The program of a "memory" change, and its processes listed in it ("Process IDs").
pub fn processes_of(c: &Change) -> Option<(String, Vec<u32>)> {
    if c.category != "memory" {
        return None;
    }
    let it = c.new_item.as_ref().or(c.old_item.as_ref())?;
    let program = it.get(memory::PROGRAM)?.to_string();
    let pids: Vec<u32> = it.get(memory::PROCESS_IDS)?.split(',').filter_map(|p| p.trim().parse().ok()).collect();
    (!pids.is_empty()).then_some((program, pids))
}

/// "svchost.exe-1234-0x1F0000.mem.dll": the program's file name, the process ID, the address.
fn file_name(program_name: &str, pid: u32, address: u64, extension: &str) -> String {
    format!("{}-{}-0x{:X}.{}", program_name, pid, address, extension)
}

/// "dll" or "exe", from the characteristics of a program's header; None when the bytes do not
/// start with one.
fn pe_extension(b: &[u8]) -> Option<&'static str> {
    memory::pe_header(b)?;
    let e = u32_at(b, 0x3C)? as usize;
    // IMAGE_FILE_HEADER.Characteristics: IMAGE_FILE_DLL
    Some(if u16_at(b, e.checked_add(22)?)? & 0x2000 != 0 { "dll" } else { "exe" })
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// SizeOfImage of a program's header: its size in memory (0 when the header does not say).
fn size_of_image(b: &[u8]) -> u32 {
    memory::pe_header(b).and_then(|_| u32_at(b, 0x3C)).and_then(|e| u32_at(b, (e as usize).checked_add(80)?)).unwrap_or(0)
}

/// How many bytes of a program to save: its size in memory, within the memory reserved for it
/// (a loader can decommit the parts it no longer needs, such as the relocations: they are saved
/// as zeros, so that the sections stay where the header says), and the limit per file. Without a
/// size in its header, the memory committed for it.
fn image_length(size_of_image: u32, committed: usize, reserved: usize) -> usize {
    let wanted = if size_of_image == 0 { committed } else { (size_of_image as usize).min(reserved) };
    wanted.min(MAX_REGION_BYTES)
}

/// A program as it is laid out in its file, from the program as Windows or a loader laid it out
/// in memory: the headers (SizeOfHeaders bytes), then each section's bytes copied from where they
/// are in memory (VirtualAddress) to where the file has them (PointerToRawData), SizeOfRawData
/// long. None when the section table does not make sense: no or too many sections, a table or
/// section outside the image, the bytes of two sections or of a section and the headers at the
/// same place in the file, or a file larger than the limit per file.
pub fn file_layout(image: &[u8]) -> Option<Vec<u8>> {
    memory::pe_header(image)?;
    let e = u32_at(image, 0x3C)? as usize;
    let sections = u16_at(image, e + 6)? as usize;
    let optional_size = u16_at(image, e + 20)? as usize;
    let optional = e + 24;
    // SizeOfHeaders is at the same place in the optional headers of 32-bit and 64-bit programs
    let headers = u32_at(image, optional + 60)? as usize;
    let table = optional + optional_size;
    if sections == 0 || sections > MAX_SECTIONS || headers == 0 || headers > image.len() || table + sections * 40 > headers {
        return None;
    }
    // (where in the file, where in memory, how many bytes)
    let mut raw: Vec<(usize, usize, usize)> = Vec::with_capacity(sections);
    for i in 0..sections {
        let s = table + i * 40;
        let (address, size, pointer) = (u32_at(image, s + 12)? as usize, u32_at(image, s + 16)? as usize, u32_at(image, s + 20)? as usize);
        if size == 0 {
            // Data that exists only in memory (zeros at the start, .bss)
            continue;
        }
        if pointer < headers || address.checked_add(size)? > image.len() || pointer.checked_add(size)? > MAX_REGION_BYTES {
            return None;
        }
        raw.push((pointer, address, size));
    }
    raw.sort_unstable();
    if raw.windows(2).any(|w| w[0].0 + w[0].2 > w[1].0) {
        return None;
    }
    let len = raw.last().map_or(headers, |r| (r.0 + r.2).max(headers));
    let mut out = vec![0u8; len];
    out[..headers].copy_from_slice(&image[..headers]);
    for (pointer, address, size) in raw {
        out[pointer..pointer + size].copy_from_slice(&image[address..address + size]);
    }
    Some(out)
}

/// Why one more file of `len` bytes cannot be saved, when `read` bytes were read and `files`
/// files written for this process so far (`new_files` is how many files it makes).
fn over_limit(read: u64, len: usize, files: usize, new_files: usize) -> Option<String> {
    if read + len as u64 > MAX_PROCESS_BYTES {
        Some(format!("not saved: over the limit of {} per process", text::size(MAX_PROCESS_BYTES)))
    } else if files + new_files > MAX_FILES {
        Some(format!("not saved: over the limit of {} per process", text::plural(MAX_FILES as u64, "file")))
    } else {
        None
    }
}

/// The region of memory that contains an address.
fn query(h: HANDLE, address: usize) -> Option<MEMORY_BASIC_INFORMATION> {
    // SAFETY: `mbi` is a writable MEMORY_BASIC_INFORMATION.
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
    (unsafe { VirtualQueryEx(h, address as *const c_void, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>()) } != 0).then_some(mbi)
}

/// How many bytes of the allocation that starts at `base` are committed (up to the end of its last
/// committed region) and reserved (all its regions).
fn allocation_sizes(h: HANDLE, base: usize) -> (usize, usize) {
    let (mut at, mut committed, mut reserved) = (base, base, base);
    for _ in 0..MAX_ALLOCATION_REGIONS {
        let Some(mbi) = query(h, at) else { break };
        if mbi.AllocationBase as usize != base || mbi.State == MEM_FREE {
            break;
        }
        let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
        reserved = next;
        if mbi.State == MEM_COMMIT {
            committed = next;
        }
        if next <= at || next - base >= MAX_REGION_BYTES {
            break;
        }
        at = next;
    }
    (committed - base, reserved - base)
}

/// Copies process memory into `dst`, all of it or nothing.
fn read_into(h: HANDLE, address: usize, dst: &mut [u8]) -> bool {
    let mut got = 0usize;
    // SAFETY: `dst` is writable for its length.
    let ok = unsafe { ReadProcessMemory(h, address as *const c_void, dst.as_mut_ptr() as *mut c_void, dst.len(), &mut got) };
    ok != 0 && got == dst.len()
}

/// `len` bytes of the memory of a process from `address`, region by region, and how many of
/// them could not be read. Memory that is not committed is zeros; committed memory that cannot
/// be read (no access, guard pages, which reading would trigger, pages freed meanwhile) is
/// written as zeros and counted.
fn read_memory(h: HANDLE, address: usize, len: usize) -> (Vec<u8>, usize) {
    let mut buf = vec![0u8; len];
    let mut unread = 0usize;
    let end = address + len;
    let mut at = address;
    while at < end {
        let Some(mbi) = query(h, at) else {
            unread += end - at;
            break;
        };
        let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize).min(end);
        if next <= at {
            unread += end - at;
            break;
        }
        if mbi.State == MEM_COMMIT {
            if mbi.Protect == 0 || mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD) != 0 {
                unread += next - at;
            } else if !read_into(h, at, &mut buf[at - address..next - address]) {
                // Some pages of the region can be read: one by one
                let mut page = at;
                while page < next {
                    let page_end = (page - page % PAGE + PAGE).min(next);
                    if !read_into(h, page, &mut buf[page - address..page_end - address]) {
                        buf[page - address..page_end - address].fill(0);
                        unread += page_end - page;
                    }
                    page = page_end;
                }
            }
        }
        at = next;
    }
    (buf, unread)
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{:02x}", x)).collect()
}

/// Saves into a folder, one file after another.
struct Writer<'a> {
    saved: &'a mut Saved,
    program_name: String,
}

impl Writer<'_> {
    fn write(&mut self, extension: &str, what: String, address: usize, bytes: &[u8]) {
        let name = file_name(&self.program_name, self.saved.pid, address as u64, extension);
        let path = self.saved.folder.join(&name);
        match std::fs::write(&path, bytes) {
            Ok(()) => self.saved.files.push(SavedFile { name, what, address: address as u64, size: bytes.len() as u64, sha256: sha256_hex(bytes) }),
            Err(e) => self.saved.missed.push(format!("{}: could not be written ({})", name, e)),
        }
    }
}

/// The text of the index: where the files come from, then what each one is.
fn index_text(s: &Saved, when: &str) -> String {
    let mut t = format!("Code saved by DeltaScope from the memory of process {} ({}) on {}\r\n", s.pid, s.program, when);
    for f in &s.files {
        t.push_str(&format!(
            "\r\n{}\r\n    {}\r\n    Process: {} ({})\r\n    Address: 0x{:X}\r\n    Size: {} ({} bytes)\r\n    SHA-256: {}\r\n",
            f.name,
            f.what,
            s.pid,
            s.program,
            f.address,
            text::size(f.size),
            text::num(f.size),
            f.sha256
        ));
    }
    if !s.missed.is_empty() {
        t.push_str("\r\nNot saved, or not whole:\r\n");
        for m in &s.missed {
            t.push_str(&format!("    {}\r\n", m));
        }
    }
    t
}

/// Saves the code that the memory scan flags in a process into `folder` (created when there is
/// something to save), with its index. Administrators only. Ok with no file when there is
/// nothing to save in this process now.
pub fn save(pid: u32, folder: &Path) -> Result<Saved, String> {
    if !win::is_admin() {
        return Err("administrator rights are needed".into());
    }
    let h = open(pid)?;
    let program = memory::image_name(h.0, 0).ok_or("this process has no program file")?;
    // What the scan flags: the allocation bases of the programs loaded from memory, and the
    // writable and executable regions when they are a finding in this program
    let writable_flagged = memory::flags_writable(h.0, &program);
    let mut images: Vec<(Kind, usize)> = Vec::new();
    let mut writable: Vec<(usize, usize)> = Vec::new();
    memory::walk(h.0, |r| match r.kind {
        Kind::FromMemory if !images.iter().any(|i| i.1 == r.alloc) => images.push((Kind::FromMemory, r.alloc)),
        Kind::Writable if writable_flagged => writable.push((r.start, r.size)),
        _ => {}
    });
    // Private memory with a program's header at the image base is already among them
    if let Some(base) = memory::hollowed(h.0, &program, &DeviceMap::new()).and_then(|f| f.addresses.first().map(|&a| a as usize)) {
        if !images.iter().any(|i| i.1 == base) {
            images.push((Kind::Replaced, base));
        }
    }
    let mut saved = Saved { pid, program: program.clone(), folder: folder.to_path_buf(), files: Vec::new(), missed: Vec::new() };
    if images.is_empty() && writable.is_empty() {
        return Ok(saved);
    }
    std::fs::create_dir_all(folder).map_err(|e| format!("cannot create {}: {}", folder.display(), e))?;
    let mut w = Writer { saved: &mut saved, program_name: path_file_name(&program).to_string() };
    let mut read = 0u64;
    // Programs saved: (start, end) in memory
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (kind, base) in images {
        let Some(header) = memory::read_header(h.0, base) else {
            w.saved.missed.push(format!("{} at 0x{:X}: could not be read", kind.name(), base));
            continue;
        };
        let (committed, reserved) = allocation_sizes(h.0, base);
        let extension = pe_extension(&header);
        let len = image_length(size_of_image(&header), committed, reserved);
        if let Some(why) = over_limit(read, len, w.saved.files.len(), if extension.is_some() { 2 } else { 1 }) {
            w.saved.missed.push(format!("{} at 0x{:X} ({}): {}", kind.name(), base, text::size(len as u64), why));
            continue;
        }
        if (size_of_image(&header) as usize).min(reserved) > MAX_REGION_BYTES {
            w.saved.missed.push(format!("{} at 0x{:X}: only its first {} were saved", kind.name(), base, text::size(MAX_REGION_BYTES as u64)));
        }
        let (bytes, unread) = read_memory(h.0, base, len);
        read += len as u64;
        if unread > 0 {
            w.saved.missed.push(format!("{} at 0x{:X}: {} could not be read, written as zeros", kind.name(), base, text::size(unread as u64)));
        }
        match extension {
            Some(ext) => {
                w.write(&format!("mem.{}", ext), format!("{}, as it is in memory", kind.name()), base, &bytes);
                match file_layout(&bytes) {
                    Some(file) => w.write(ext, format!("{}, rebuilt as it is laid out in a file", kind.name()), base, &file),
                    None => w.saved.missed.push(format!("{} at 0x{:X}: its section table does not make sense, so it was not rebuilt as a file", kind.name(), base)),
                }
            }
            // Not a program's header (the memory at a hollowed image base): the bytes as they are
            None => w.write("bin", format!("{}, as it is in memory (no program header)", kind.name()), base, &bytes),
        }
        ranges.push((base, base + len));
    }
    for (start, size) in writable {
        if ranges.iter().any(|&(a, b)| start >= a && start + size <= b) {
            continue;
        }
        let len = size.min(MAX_REGION_BYTES);
        if let Some(why) = over_limit(read, len, w.saved.files.len(), 1) {
            w.saved.missed.push(format!("{} at 0x{:X} ({}): {}", Kind::Writable.name(), start, text::size(size as u64), why));
            continue;
        }
        if len < size {
            w.saved.missed.push(format!("{} at 0x{:X}: only its first {} were saved", Kind::Writable.name(), start, text::size(len as u64)));
        }
        let (bytes, unread) = read_memory(h.0, start, len);
        read += len as u64;
        if unread > 0 {
            w.saved.missed.push(format!("{} at 0x{:X}: {} could not be read, written as zeros", Kind::Writable.name(), start, text::size(unread as u64)));
        }
        w.write("bin", Kind::Writable.name().to_string(), start, &bytes);
    }
    let index = index_text(&saved, &win::format_filetime(win::filetime_now()));
    std::fs::write(folder.join(INDEX), index).map_err(|e| format!("cannot write {}: {}", folder.join(INDEX).display(), e))?;
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Memory::{VirtualAlloc, VirtualFree, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE};
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    /// A 64-bit DLL as Windows lays it out in memory: headers of 0x400 bytes, ".text" at 0x1000
    /// and ".data" at 0x2000, each with 0x200 bytes in the file, 0x3000 bytes in all.
    fn image() -> Vec<u8> {
        let mut b = vec![0u8; 0x3000];
        b[..2].copy_from_slice(b"MZ");
        b[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        // IMAGE_FILE_HEADER: machine, sections, size of the optional header, characteristics (DLL)
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        b[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        b[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        b[0x96..0x98].copy_from_slice(&0x2022u16.to_le_bytes());
        // IMAGE_OPTIONAL_HEADER64: magic, alignments, SizeOfImage, SizeOfHeaders
        let o = 0x98;
        b[o..o + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        b[o + 32..o + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        b[o + 36..o + 40].copy_from_slice(&0x200u32.to_le_bytes());
        b[o + 56..o + 60].copy_from_slice(&0x3000u32.to_le_bytes());
        b[o + 60..o + 64].copy_from_slice(&0x400u32.to_le_bytes());
        for (i, (name, address, pointer)) in [(b".text\0\0\0", 0x1000u32, 0x400u32), (b".data\0\0\0", 0x2000, 0x600)].into_iter().enumerate() {
            let s = o + 0xF0 + i * 40;
            b[s..s + 8].copy_from_slice(name);
            b[s + 8..s + 12].copy_from_slice(&0x180u32.to_le_bytes());
            b[s + 12..s + 16].copy_from_slice(&address.to_le_bytes());
            b[s + 16..s + 20].copy_from_slice(&0x200u32.to_le_bytes());
            b[s + 20..s + 24].copy_from_slice(&pointer.to_le_bytes());
        }
        for i in 0..0x200 {
            b[0x1000 + i] = i as u8;
            b[0x2000 + i] = 0xFF - i as u8;
        }
        b
    }

    /// Changes a 32-bit field of the section table: `section` 0 or 1, `field` its offset in the
    /// entry (12: VirtualAddress, 16: SizeOfRawData, 20: PointerToRawData).
    fn with_section(section: usize, field: usize, value: u32) -> Vec<u8> {
        let mut b = image();
        let at = 0x98 + 0xF0 + section * 40 + field;
        b[at..at + 4].copy_from_slice(&value.to_le_bytes());
        b
    }

    #[test]
    fn rebuilds_the_file_layout() {
        let image = image();
        let file = file_layout(&image).expect("a sane section table");
        assert_eq!(file.len(), 0x800);
        assert_eq!(&file[..0x400], &image[..0x400]);
        assert_eq!(&file[0x400..0x600], &image[0x1000..0x1200]);
        assert_eq!(&file[0x600..0x800], &image[0x2000..0x2200]);
        assert_eq!(file[0x400 + 5], 5);
        assert_eq!(file[0x600 + 5], 0xFA);
        // A section with no bytes in the file is skipped
        let bss = with_section(1, 16, 0);
        assert_eq!(file_layout(&bss).map(|f| f.len()), Some(0x600));
        // Two sections at the same place in the file, a section over the headers, a section
        // beyond the image, a file larger than the limit: rejected
        assert!(file_layout(&with_section(1, 20, 0x500)).is_none());
        assert!(file_layout(&with_section(0, 20, 0x200)).is_none());
        assert!(file_layout(&with_section(1, 12, 0x2F00)).is_none());
        assert!(file_layout(&with_section(1, 20, 0xFFFF_0000)).is_none());
        // No sections, too many, a section table beyond the headers, not a program
        let mut none = image.clone();
        none[0x86..0x88].copy_from_slice(&0u16.to_le_bytes());
        assert!(file_layout(&none).is_none());
        let mut many = image.clone();
        many[0x86..0x88].copy_from_slice(&200u16.to_le_bytes());
        assert!(file_layout(&many).is_none());
        let mut short = image.clone();
        short[0x98 + 60..0x98 + 64].copy_from_slice(&0x100u32.to_le_bytes());
        assert!(file_layout(&short).is_none());
        assert!(file_layout(&image[..0x200]).is_none());
        assert!(file_layout(&[0u8; 0x400]).is_none());
    }

    #[test]
    fn names_and_limits() {
        let dll = image();
        assert_eq!(pe_extension(&dll), Some("dll"));
        let mut exe = dll.clone();
        exe[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
        assert_eq!(pe_extension(&exe), Some("exe"));
        assert_eq!(pe_extension(b"not a program"), None);
        assert_eq!(file_name("svchost.exe", 1234, 0x1F0000, "mem.dll"), "svchost.exe-1234-0x1F0000.mem.dll");
        assert_eq!(file_name("a.exe", 7, 0x7FF6_0000_0000, "bin"), "a.exe-7-0x7FF600000000.bin");
        assert_eq!(size_of_image(&dll), 0x3000);
        assert_eq!(size_of_image(b"MZ"), 0);
        // Its size in memory, decommitted pages (relocations freed by a loader) included, within
        // what is reserved and the limit per file; without a size, what is committed
        assert_eq!(image_length(0x3000, 0x2000, 0x3000), 0x3000);
        assert_eq!(image_length(0x30000, 0x10000, 0x10000), 0x10000);
        assert_eq!(image_length(0, 0x10000, 0x40000), 0x10000);
        assert_eq!(image_length(u32::MAX, usize::MAX, usize::MAX), MAX_REGION_BYTES);
        // The limits per process: bytes read, files written
        assert!(over_limit(0, MAX_REGION_BYTES, 0, 2).is_none());
        assert!(over_limit(MAX_PROCESS_BYTES - 10, 11, 0, 1).is_some_and(|w| w.contains("1.0 GB")));
        assert!(over_limit(0, 10, MAX_FILES - 1, 1).is_none());
        assert!(over_limit(0, 10, MAX_FILES - 1, 2).is_some_and(|w| w.contains("200 files")));
    }

    /// The processes of a finding, as the button that saves their code reads them from a change.
    #[test]
    fn processes_of_a_finding() {
        let program = r"C:\Windows\System32\svchost.exe";
        let finding = memory::Finding { kind: Kind::FromMemory, regions: 1, bytes: 4096, addresses: vec![0x1F0000], detail: None };
        let found: Vec<memory::ProcessFindings> = [1200, 800]
            .into_iter()
            .map(|pid| memory::ProcessFindings { pid, program: program.into(), findings: vec![finding.clone()], walked: 1, gpu: None })
            .collect();
        let it = memory::group(&found).remove(0);
        let added = crate::compare::sys_change(&it, crate::model::ChangeKind::Added);
        assert_eq!(processes_of(&added), Some((program.to_string(), vec![800, 1200])));
        // Gone: the processes were those of the earlier scan
        let gone = crate::compare::sys_change(&it, crate::model::ChangeKind::Deleted);
        assert_eq!(processes_of(&gone).map(|p| p.1), Some(vec![800, 1200]));
        let mut other = added.clone();
        other.category = "processes".into();
        assert_eq!(processes_of(&other), None);
        let unread = crate::compare::sys_change(&crate::model::SysItem::new("memory", crate::model::UNREADABLE), crate::model::ChangeKind::Added);
        assert_eq!(processes_of(&unread), None);
    }

    /// Frees memory allocated in the test, whatever happens.
    struct Allocation(*mut c_void);

    impl Drop for Allocation {
        fn drop(&mut self) {
            // SAFETY: the allocation was made by VirtualAlloc and is not used afterwards.
            unsafe { VirtualFree(self.0, 0, MEM_RELEASE) };
        }
    }

    /// A DLL copied into writable and executable memory of this process: it is saved as it is
    /// and rebuilt as a file, listed in the index with the SHA-256 of each file, and not saved a
    /// second time as writable and executable memory.
    #[test]
    fn saves_code_of_this_process() {
        if !win::is_admin() {
            println!("Not run: administrator rights are needed");
            return;
        }
        let image = image();
        // SAFETY: a new allocation, written within its size, freed by Allocation.
        let region = unsafe {
            let p = VirtualAlloc(std::ptr::null(), image.len(), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            assert!(!p.is_null(), "VirtualAlloc: {}", win::last_error());
            std::ptr::copy_nonoverlapping(image.as_ptr(), p as *mut u8, image.len());
            Allocation(p)
        };
        let address = region.0 as u64;
        let dir = crate::scan::locked::TempFolder::new("memdump-test").unwrap();
        let pid = unsafe { GetCurrentProcessId() };
        let saved = save(pid, dir.path()).expect("this process can be read");
        let program_name = path_file_name(&saved.program).to_string();
        let ours: Vec<&SavedFile> = saved.files.iter().filter(|f| f.address == address).collect();
        assert_eq!(ours.len(), 2, "{:?}", saved.files);
        let in_memory = file_name(&program_name, pid, address, "mem.dll");
        let as_file = file_name(&program_name, pid, address, "dll");
        assert_eq!(std::fs::read(dir.file(&in_memory)).unwrap(), image);
        assert_eq!(std::fs::read(dir.file(&as_file)).unwrap(), file_layout(&image).unwrap());
        let index = std::fs::read_to_string(dir.file(INDEX)).unwrap();
        assert!(index.starts_with(&format!("Code saved by DeltaScope from the memory of process {}", pid)));
        for name in [&in_memory, &as_file] {
            let sha = crate::signature::sha256(&dir.file(name).to_string_lossy()).unwrap();
            let entry = index.split("\r\n\r\n").find(|e| e.starts_with(name.as_str())).expect("listed in the index");
            assert!(entry.contains(&format!("SHA-256: {}", sha)), "{}", entry);
            assert!(entry.contains(&format!("Address: 0x{:X}", address)));
            assert!(entry.contains(Kind::FromMemory.name()));
        }
        println!("{} saved from this process, {} not saved", text::plural(saved.files.len() as u64, "file"), saved.missed.len());
        drop(region);
    }
}
