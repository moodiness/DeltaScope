//! Reads the folders of a local NTFS volume straight from its master file table (MFT): one
//! sequential pass over the table instead of one directory listing per folder. Needs
//! administrator rights (the volume is opened for reading).
//!
//! On-disk layout in short: every file has a base file record (usually 1 KB) holding its
//! attributes ($STANDARD_INFORMATION, one $FILE_NAME per hard link, $DATA streams...). Attributes
//! that do not fit are moved to extension records that point back to the base record. Each record
//! is protected by an update sequence: the last two bytes of every 512-byte stride hold a check
//! value and the real bytes are kept in the update sequence array near the start of the record.
//! The table itself is the unnamed $DATA of record 0 ($MFT), described by a run list.
//!
//! Every offset read from the disk is bounds-checked: damaged or torn records are skipped.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Mutex, MutexGuard};

use windows_sys::Win32::Foundation::{GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDriveTypeW, GetVolumeInformationW, QueryDosDeviceW, ReadFile, FILE_FLAG_NO_BUFFERING,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceSeekPenaltyProperty, DEVICE_SEEK_PENALTY_DESCRIPTOR,
    FSCTL_GET_NTFS_FILE_RECORD, FSCTL_GET_NTFS_VOLUME_DATA, IOCTL_STORAGE_QUERY_PROPERTY,
    NTFS_FILE_RECORD_INPUT_BUFFER, NTFS_VOLUME_DATA_BUFFER, STORAGE_PROPERTY_QUERY,
};
use windows_sys::Win32::System::WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOVABLE};
use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};

use super::files::{is_excluded, name_order};
use crate::model::{name_eq, path_combine, DirRecord, FileEntry, ScanProgress};
use crate::win::{self, Handle};

const AT_STANDARD_INFORMATION: u32 = 0x10;
const AT_ATTRIBUTE_LIST: u32 = 0x20;
const AT_FILE_NAME: u32 = 0x30;
const AT_DATA: u32 = 0x80;
const AT_REPARSE_POINT: u32 = 0xC0;
const AT_END: u32 = 0xFFFF_FFFF;

/// File record header flags.
const FRH_IN_USE: u16 = 0x0001;
const FRH_DIRECTORY: u16 = 0x0002;

/// $FILE_NAME namespace of 8.3 names that duplicate a long name.
const NS_DOS: u8 = 2;

/// Record number part of a file reference (the top 16 bits are the sequence number).
const REF_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
const ROOT: u32 = 5;
/// Records below this one are NTFS metadata ($MFT, $LogFile, $Extend...), hidden like Windows does.
const FIRST_USER_RECORD: u32 = 16;

const ATTR_DIRECTORY: u32 = 0x10;
const ATTR_NORMAL: u32 = 0x80;
const ATTR_REPARSE_POINT: u32 = 0x400;
const ATTR_SPARSE_FILE: u32 = 0x200;
/// Reparse tag of files compressed by the Windows Overlay Filter ("compact /exe", CompactOS).
/// Windows hides that reparse point and the sparse flag in directory listings.
const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
const WOF_HIDDEN_ATTRS: u32 = ATTR_REPARSE_POINT | ATTR_SPARSE_FILE;
/// Stream holding the compressed data of a WOF file, hidden by Windows too.
const WOF_STREAM: &str = "WofCompressedData";
/// NTFS-internal "has $I30 index" / "has view index" bits, never shown by Windows.
const ATTR_DUP_INDEX_BITS: u32 = 0x1000_0000 | 0x2000_0000;

/// Update sequence stride.
const STRIDE: usize = 512;
/// Bytes read at once.
const CHUNK: usize = 4 << 20;

// Flags of `Rec`
const R_IN_USE: u8 = 1;
const R_BASE: u8 = 2;
const R_DIR: u8 = 4;
const R_STREAMS: u8 = 8;
/// Compressed by WOF.
const R_WOF: u8 = 16;

/// What is kept of one file record (40 bytes, one per record of the volume).
#[derive(Clone, Copy, Default, Debug)]
struct Rec {
    /// Size of the unnamed $DATA stream.
    size: u64,
    mtime: u64,
    ctime: u64,
    /// $STANDARD_INFORMATION file attributes.
    attr: u32,
    /// $STANDARD_INFORMATION security ID (NTFS 3.0 and later; 0 before).
    sec: u32,
    seq: u16,
    flags: u8,
}

impl Rec {
    #[inline]
    fn is_base(&self) -> bool {
        self.flags & (R_IN_USE | R_BASE) == (R_IN_USE | R_BASE)
    }
    #[inline]
    fn is_dir(&self) -> bool {
        self.is_base() && self.flags & R_DIR != 0
    }
    #[inline]
    fn is_reparse(&self) -> bool {
        self.attr & ATTR_REPARSE_POINT != 0
    }
}

/// One name of a file in a folder (a $FILE_NAME attribute).
#[derive(Clone, Copy, Debug)]
struct Link {
    parent: u32,
    child: u32,
    name_off: u32,
    name_len: u16,
    parent_seq: u16,
    child_seq: u16,
    /// Seconds by which the creation date of $STANDARD_INFORMATION (the one Windows shows) is
    /// older than the creation of this name: NTFS sets the latter itself, programs can change the
    /// former.
    backdated: u32,
}

/// A named $DATA stream (alternate data stream).
#[derive(Clone, Copy, Debug)]
struct Stream {
    rec: u32,
    seq: u16,
    name_len: u16,
    name_off: u32,
    size: u64,
}

/// What the records of one chunk contribute besides their `Rec`.
#[derive(Default)]
struct ChunkOut {
    names: String,
    links: Vec<Link>,
    streams: Vec<Stream>,
    /// Unnamed $DATA sizes found in extension records: (base record, sequence, size).
    ext_sizes: Vec<(u32, u16, u64)>,
    /// WOF reparse points found in extension records: (base record, sequence).
    ext_wof: Vec<(u32, u16)>,
    /// Records with a valid "FILE" signature.
    signed: u64,
    /// Records whose stored record number is not their position (the table was mapped wrong).
    misplaced: u64,
    torn: u64,
    /// Records skipped because they were torn (read again at the end).
    torn_recs: Vec<u32>,
}

// ---------------------------------------------------------------------------------------------
// Little-endian readers (None when out of bounds)
// ---------------------------------------------------------------------------------------------

#[inline]
fn le16(b: &[u8], o: usize) -> Option<u16> {
    let s = b.get(o..o.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn le32(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn le64(b: &[u8], o: usize) -> Option<u64> {
    let s = b.get(o..o.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Appends UTF-16LE text (invalid sequences replaced) and returns its range in `dst`.
fn push_utf16le(dst: &mut String, src: &[u8]) -> (u32, u16) {
    let start = dst.len();
    let (pairs, _) = src.as_chunks::<2>();
    if pairs.iter().all(|c| c[1] == 0 && c[0] < 0x80) {
        dst.extend(pairs.iter().map(|c| c[0] as char));
    } else {
        let units = pairs.iter().map(|c| u16::from_le_bytes(*c));
        dst.extend(char::decode_utf16(units).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)));
    }
    let len = (dst.len() - start).min(u16::MAX as usize);
    (start as u32, len as u16)
}

// ---------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------

/// Applies the update sequence array of a record read from disk. False when the record is torn
/// (one of its sectors was not written with the others) or its header is damaged.
pub(crate) fn apply_fixups(b: &mut [u8]) -> bool {
    let (Some(usa_off), Some(usa_cnt)) = (le16(b, 4), le16(b, 6)) else {
        return false;
    };
    let (usa_off, usa_cnt) = (usa_off as usize, usa_cnt as usize);
    let mut usa = [0u16; 129];
    if usa_cnt < 2 || usa_cnt > usa.len() || usa_cnt - 1 > b.len() / STRIDE || usa_off + 2 * usa_cnt > b.len() {
        return false;
    }
    for (i, u) in usa.iter_mut().enumerate().take(usa_cnt) {
        let o = usa_off + 2 * i;
        *u = u16::from_le_bytes([b[o], b[o + 1]]);
    }
    for (i, &fix) in usa.iter().enumerate().take(usa_cnt).skip(1) {
        let end = i * STRIDE - 2;
        if u16::from_le_bytes([b[end], b[end + 1]]) != usa[0] {
            return false;
        }
        b[end..end + 2].copy_from_slice(&fix.to_le_bytes());
    }
    true
}

/// Value of a resident attribute.
fn resident_value(a: &[u8]) -> Option<&[u8]> {
    if *a.get(8)? != 0 {
        return None;
    }
    let len = le32(a, 0x10)? as usize;
    let off = le16(a, 0x14)? as usize;
    a.get(off..off.checked_add(len)?)
}

/// Name of an attribute (UTF-16LE bytes, empty for the unnamed stream).
fn attr_name(a: &[u8]) -> Option<&[u8]> {
    let n = *a.get(9)? as usize;
    if n == 0 {
        return Some(&[]);
    }
    let off = le16(a, 0x0A)? as usize;
    a.get(off..off + 2 * n)
}

/// Size of a $DATA attribute when this is the first (or only) piece of the stream.
fn data_size(a: &[u8]) -> Option<u64> {
    if *a.get(8)? == 0 {
        Some(le32(a, 0x10)? as u64)
    } else if le64(a, 0x10)? == 0 {
        le64(a, 0x30)
    } else {
        None // later piece of a fragmented stream: sizes are only valid in the first one
    }
}

/// Iterates over the attributes of a record (fixups applied): (type, whole attribute).
fn attributes(b: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
    let first = le16(b, 0x14).unwrap_or(0) as usize;
    let used = (le32(b, 0x18).unwrap_or(0) as usize).min(b.len());
    let mut off = if first >= 0x18 { first } else { usize::MAX };
    std::iter::from_fn(move || {
        if off >= used || used - off < 16 {
            return None;
        }
        let ty = le32(b, off)?;
        let len = le32(b, off + 4)? as usize;
        if ty == AT_END || len < 16 || len > used - off {
            return None;
        }
        let a = &b[off..off + len];
        off += len;
        Some((ty, a))
    })
}

/// Decodes one record (fixups applied in place) into `rec` and `out`.
fn parse_record(b: &mut [u8], recno: u32, rec: &mut Rec, out: &mut ChunkOut) {
    *rec = Rec::default();
    if b.len() < 0x30 || &b[..4] != b"FILE" {
        return;
    }
    out.signed += 1;
    if le16(b, 4).unwrap_or(0) >= 0x30 && le32(b, 0x2C) != Some(recno) {
        out.misplaced += 1;
    }
    let flags = le16(b, 0x16).unwrap_or(0);
    if flags & FRH_IN_USE == 0 {
        return;
    }
    if !apply_fixups(b) {
        out.torn += 1;
        out.torn_recs.push(recno);
        return;
    }
    let seq = le16(b, 0x10).unwrap_or(0);
    let base_ref = le64(b, 0x20).unwrap_or(0);
    // The base reference of $MFT's own extension records is record 0 with sequence 1: test all 64 bits
    let is_base = base_ref == 0;
    let (owner, owner_seq) = if is_base {
        (recno, seq)
    } else if base_ref & REF_MASK <= u32::MAX as u64 {
        ((base_ref & REF_MASK) as u32, (base_ref >> 48) as u16)
    } else {
        return;
    };
    rec.seq = seq;
    rec.flags = R_IN_USE;
    if is_base {
        rec.flags |= R_BASE;
        if flags & FRH_DIRECTORY != 0 {
            rec.flags |= R_DIR;
        }
    }
    for (ty, a) in attributes(b) {
        match ty {
            AT_STANDARD_INFORMATION if is_base => {
                if let Some(v) = resident_value(a).filter(|v| v.len() >= 0x24) {
                    rec.ctime = le64(v, 0).unwrap_or(0);
                    rec.mtime = le64(v, 8).unwrap_or(0);
                    rec.attr = le32(v, 0x20).unwrap_or(0);
                    // The NTFS 1.2 attribute ends at 0x30, before the owner and security IDs
                    rec.sec = if v.len() >= 0x38 { le32(v, 0x34).unwrap_or(0) } else { 0 };
                }
            }
            AT_FILE_NAME => {
                let Some(v) = resident_value(a).filter(|v| v.len() >= 0x42) else { continue };
                let (n, ns) = (v[0x40] as usize, v[0x41]);
                if ns == NS_DOS || n == 0 {
                    continue;
                }
                let (Some(name), Some(parent_ref)) = (v.get(0x42..0x42 + 2 * n), le64(v, 0)) else { continue };
                if parent_ref & REF_MASK > u32::MAX as u64 {
                    continue;
                }
                let (name_off, name_len) = push_utf16le(&mut out.names, name);
                // $STANDARD_INFORMATION comes first in a base record: its creation date is known
                let named = le64(v, 8).unwrap_or(0);
                let backdated = if is_base && rec.ctime != 0 && named > rec.ctime {
                    ((named - rec.ctime) / 10_000_000).min(u32::MAX as u64) as u32
                } else {
                    0
                };
                out.links.push(Link {
                    backdated,
                    parent: (parent_ref & REF_MASK) as u32,
                    child: owner,
                    name_off,
                    name_len,
                    parent_seq: (parent_ref >> 48) as u16,
                    child_seq: owner_seq,
                });
            }
            AT_DATA => {
                let (Some(size), Some(name)) = (data_size(a), attr_name(a)) else { continue };
                if name.is_empty() {
                    if is_base {
                        rec.size = size;
                    } else {
                        out.ext_sizes.push((owner, owner_seq, size));
                    }
                } else {
                    let (name_off, name_len) = push_utf16le(&mut out.names, name);
                    out.streams.push(Stream { rec: owner, seq: owner_seq, name_len, name_off, size });
                }
            }
            AT_REPARSE_POINT if resident_value(a).and_then(|v| le32(v, 0)) == Some(IO_REPARSE_TAG_WOF) => {
                if is_base {
                    rec.flags |= R_WOF;
                } else {
                    out.ext_wof.push((owner, owner_seq));
                }
            }
            _ => {}
        }
    }
    if rec.flags & R_WOF != 0 {
        rec.attr &= !WOF_HIDDEN_ATTRS;
    }
}

// ---------------------------------------------------------------------------------------------
// Run lists
// ---------------------------------------------------------------------------------------------

/// A run of clusters of a non-resident attribute. `lcn` is None for sparse runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Run {
    pub vcn: u64,
    pub lcn: Option<u64>,
    pub len: u64,
}

fn le_uint(b: &[u8]) -> u64 {
    b.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64)
}

fn le_int(b: &[u8]) -> i64 {
    let v = le_uint(b);
    let bits = b.len() * 8;
    if bits == 0 || bits >= 64 {
        v as i64
    } else {
        ((v << (64 - bits)) as i64) >> (64 - bits)
    }
}

/// Decodes the mapping pairs of a non-resident attribute whose first cluster is `start_vcn`.
/// None when they are malformed.
pub(crate) fn decode_runlist(data: &[u8], start_vcn: u64) -> Option<Vec<Run>> {
    let mut runs = Vec::new();
    let (mut i, mut vcn, mut lcn) = (0usize, start_vcn, 0i64);
    while let Some(&h) = data.get(i) {
        if h == 0 {
            break;
        }
        let (ls, os) = ((h & 0x0F) as usize, (h >> 4) as usize);
        if ls == 0 || ls > 8 || os > 8 {
            return None;
        }
        let bytes = data.get(i + 1..i + 1 + ls + os)?;
        let len = le_uint(&bytes[..ls]);
        if len == 0 || len > i64::MAX as u64 {
            return None;
        }
        let run_lcn = if os == 0 {
            None
        } else {
            lcn = lcn.checked_add(le_int(&bytes[ls..]))?;
            if lcn < 0 {
                return None;
            }
            Some(lcn as u64)
        };
        runs.push(Run { vcn, lcn: run_lcn, len });
        vcn = vcn.checked_add(len)?;
        i += 1 + ls + os;
    }
    Some(runs)
}

/// Runs of a non-resident attribute.
fn attr_runs(a: &[u8]) -> Option<Vec<Run>> {
    if *a.get(8)? == 0 {
        return None;
    }
    let start = le64(a, 0x10)?;
    let off = le16(a, 0x20)? as usize;
    decode_runlist(a.get(off..)?, start)
}

/// Disk pieces (byte offset, length) holding bytes [start, start + len) of a stream.
/// `runs` are sorted by VCN. None when part of the range is not mapped or sparse.
fn map_range(runs: &[Run], bpc: u64, start: u64, len: u64) -> Option<Vec<(u64, usize)>> {
    let mut pieces = Vec::new();
    let end = start.checked_add(len)?;
    let mut pos = start;
    while pos < end {
        let vcn = pos / bpc;
        let i = runs.partition_point(|r| r.vcn.saturating_add(r.len) <= vcn);
        let r = runs.get(i)?;
        if r.vcn > vcn {
            return None;
        }
        let run_end = r.vcn.checked_add(r.len)?.checked_mul(bpc)?;
        let n = (run_end - pos).min(end - pos);
        let disk = r.lcn?.checked_add(vcn - r.vcn)?.checked_mul(bpc)?.checked_add(pos % bpc)?;
        pieces.push((disk, n as usize));
        pos += n;
    }
    Some(pieces)
}

// ---------------------------------------------------------------------------------------------
// Disk access
// ---------------------------------------------------------------------------------------------

/// Where the volume's bytes come from: the volume itself, or an image in tests.
pub(crate) trait DiskSource: Sync {
    /// Opens a reader; each reading thread has its own.
    fn open(&self) -> Result<Box<dyn DiskReader + '_>, String>;
}

pub(crate) trait DiskReader {
    /// Reads `buf.len()` bytes at `offset`. Offset and length are multiples of the sector size and
    /// `buf` is page aligned.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String>;
}

/// A volume ("\\.\C:") or a file, read without the file cache.
pub(crate) struct PathSource {
    path: Vec<u16>,
}

impl PathSource {
    pub(crate) fn new(path: &str) -> PathSource {
        PathSource { path: win::wide(path) }
    }

    fn open_handle(&self) -> Result<Handle, String> {
        let h = unsafe {
            CreateFileW(
                self.path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_NO_BUFFERING,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(win::error_message(win::last_error()));
        }
        Ok(Handle(h))
    }
}

impl DiskSource for PathSource {
    fn open(&self) -> Result<Box<dyn DiskReader + '_>, String> {
        Ok(Box::new(HandleReader(self.open_handle()?)))
    }
}

struct HandleReader(Handle);

impl DiskReader for HandleReader {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let mut done = 0usize;
        while done < buf.len() {
            let want = (buf.len() - done).min(1 << 30) as u32;
            let pos = offset + done as u64;
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.Anonymous.Anonymous.Offset = pos as u32;
            ov.Anonymous.Anonymous.OffsetHigh = (pos >> 32) as u32;
            let mut n = 0u32;
            let ok = unsafe { ReadFile(self.0 .0, buf[done..].as_mut_ptr(), want, &mut n, &mut ov) };
            if ok == 0 {
                return Err(win::error_message(win::last_error()));
            }
            if n == 0 {
                return Err("read past the end of the volume".into());
            }
            done += n as usize;
        }
        Ok(())
    }
}

/// Page-aligned buffer, as unbuffered reads require.
struct AlignedBuf {
    raw: Vec<u8>,
    off: usize,
    len: usize,
}

impl AlignedBuf {
    fn new(len: usize) -> AlignedBuf {
        let raw = vec![0u8; len + 4096];
        let off = (4096 - raw.as_ptr() as usize % 4096) % 4096;
        AlignedBuf { raw, off, len }
    }

    fn bytes(&mut self) -> &mut [u8] {
        &mut self.raw[self.off..self.off + self.len]
    }
}

/// Reads bytes [start, start + buf.len()) of a stream described by `runs`.
fn read_mapped(rd: &mut dyn DiskReader, runs: &[Run], bpc: u64, start: u64, buf: &mut [u8]) -> Result<(), String> {
    let pieces = map_range(runs, bpc, start, buf.len() as u64)
        .ok_or_else(|| "the master file table has unmapped clusters".to_string())?;
    let mut at = 0usize;
    for (disk, n) in pieces {
        rd.read_at(disk, &mut buf[at..at + n])?;
        at += n;
    }
    Ok(())
}

/// Volume layout, from FSCTL_GET_NTFS_VOLUME_DATA.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Geometry {
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u32,
    pub record_size: u32,
    pub mft_start_lcn: u64,
    pub mft_valid_length: u64,
}

impl Geometry {
    fn check(&self) -> Result<(), String> {
        let pow2 = |v: u32, lo: u32, hi: u32| v.is_power_of_two() && v >= lo && v <= hi;
        if !pow2(self.bytes_per_sector, 512, 65536)
            || !pow2(self.bytes_per_cluster, self.bytes_per_sector, 1 << 21)
            || !pow2(self.record_size, self.bytes_per_sector.max(512), 65536)
            || self.mft_valid_length < self.record_size as u64 * FIRST_USER_RECORD as u64
        {
            return Err(format!("unexpected volume layout {:?}", self));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Volume
// ---------------------------------------------------------------------------------------------

/// "C:\..." -> 'C'.
pub(crate) fn drive_letter(path: &str) -> Option<char> {
    let b = path.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b.len() == 2 || b[2] == b'\\') {
        Some(b[0].to_ascii_uppercase() as char)
    } else {
        None
    }
}

/// True for a local (fixed or removable) NTFS volume with a real drive letter (not SUBST).
pub(crate) fn is_local_ntfs(letter: char) -> bool {
    unsafe {
        let root = win::wide(&format!("{}:\\", letter));
        let t = GetDriveTypeW(root.as_ptr());
        if t != DRIVE_FIXED && t != DRIVE_REMOVABLE {
            return false;
        }
        let mut fs = [0u16; 64];
        let ok = GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs.as_mut_ptr(),
            fs.len() as u32,
        );
        if ok == 0 || !win::from_wide(&fs).eq_ignore_ascii_case("NTFS") {
            return false;
        }
        let dev = win::wide(&format!("{}:", letter));
        let mut target = [0u16; 512];
        let n = QueryDosDeviceW(dev.as_ptr(), target.as_mut_ptr(), target.len() as u32);
        n != 0 && win::from_wide(&target).starts_with(r"\Device\")
    }
}

fn ioctl<T: Copy>(h: HANDLE, code: u32, input: Option<&[u8]>, out: &mut T) -> bool {
    let mut n = 0u32;
    let (ip, il) = match input {
        Some(i) => (i.as_ptr() as *const c_void, i.len() as u32),
        None => (std::ptr::null(), 0),
    };
    unsafe {
        DeviceIoControl(h, code, ip, il, out as *mut T as *mut c_void, std::mem::size_of::<T>() as u32, &mut n, std::ptr::null_mut())
            != 0
    }
}

fn volume_data(h: HANDLE) -> Result<NTFS_VOLUME_DATA_BUFFER, String> {
    // Room for the extended data that follows on recent Windows versions
    let mut buf = [0u64; 64];
    if !ioctl(h, FSCTL_GET_NTFS_VOLUME_DATA, None, &mut buf) {
        return Err(win::error_message(win::last_error()));
    }
    Ok(unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const NTFS_VOLUME_DATA_BUFFER) })
}

fn incurs_seek_penalty(h: HANDLE) -> Option<bool> {
    let q = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let qb = unsafe {
        std::slice::from_raw_parts(&q as *const STORAGE_PROPERTY_QUERY as *const u8, std::mem::size_of_val(&q))
    };
    let mut d: DEVICE_SEEK_PENALTY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    if !ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, Some(qb), &mut d) || (d.Size as usize) < std::mem::size_of_val(&d) {
        return None;
    }
    Some(d.IncursSeekPenalty != 0)
}

/// Reads the master file table of a local NTFS volume ('C').
pub(crate) fn read_volume(
    letter: char,
    progress: &ScanProgress,
    stop: &(dyn Fn() -> bool + Sync),
) -> Result<MftVolume, String> {
    let volume = format!("{}:", letter.to_ascii_uppercase());
    let src = PathSource::new(&format!(r"\\.\{}", volume));
    let h = src.open_handle()?;
    let vd = volume_data(h.0)?;
    // Several reads in flight suit SSDs; a hard disk is best read in one sequential stream
    let readers = if incurs_seek_penalty(h.0).unwrap_or(true) { 1 } else { 4 };
    drop(h);
    let geo = Geometry {
        bytes_per_sector: vd.BytesPerSector,
        bytes_per_cluster: vd.BytesPerCluster,
        record_size: vd.BytesPerFileRecordSegment,
        mft_start_lcn: u64::try_from(vd.MftStartLcn).map_err(|_| "invalid MFT position".to_string())?,
        mft_valid_length: u64::try_from(vd.MftValidDataLength).map_err(|_| "invalid MFT size".to_string())?,
    };
    let report = |done: u64, total: u64| {
        progress.set_dir(&format!("{}\\ (master file table, {} %)", volume, done * 100 / total.max(1)));
    };
    let mut vol = load(&src, &geo, readers, stop, &report)?;
    vol.volume = volume;
    Ok(vol)
}

/// Runs of $MFT's unnamed $DATA, sorted, from record 0 and the extension records named by its
/// $ATTRIBUTE_LIST when the table is very fragmented.
fn mft_runs(rd: &mut dyn DiskReader, geo: &Geometry, rec0: &[u8]) -> Result<Vec<Run>, String> {
    let bpc = geo.bytes_per_cluster as u64;
    let rs = geo.record_size as usize;
    let bad = |what: &str| format!("record 0 of the master file table is damaged ({})", what);
    let mut runs: Vec<Run> = Vec::new();
    let mut pending: Vec<u64> = Vec::new();
    for (ty, a) in attributes(rec0) {
        match ty {
            AT_DATA if attr_name(a).is_some_and(|n| n.is_empty()) => {
                runs.extend(attr_runs(a).ok_or_else(|| bad("run list"))?);
            }
            AT_ATTRIBUTE_LIST => {
                let list = match resident_value(a) {
                    Some(v) => v.to_vec(),
                    None => {
                        // Stored in clusters of its own
                        let lruns = attr_runs(a).ok_or_else(|| bad("attribute list"))?;
                        let size = le64(a, 0x30).ok_or_else(|| bad("attribute list"))?;
                        if size > 16 << 20 {
                            return Err(bad("attribute list size"));
                        }
                        let sector = geo.bytes_per_sector as u64;
                        let mut buf = AlignedBuf::new(size.div_ceil(sector) as usize * sector as usize);
                        read_mapped(rd, &lruns, bpc, 0, buf.bytes())?;
                        buf.bytes()[..size as usize].to_vec()
                    }
                };
                let mut off = 0usize;
                while off + 0x1A <= list.len() {
                    let (ty, len) = (le32(&list, off).unwrap_or(0), le16(&list, off + 4).unwrap_or(0) as usize);
                    if len < 0x1A || off + len > list.len() {
                        break;
                    }
                    let rec = le64(&list, off + 0x10).unwrap_or(0) & REF_MASK;
                    if ty == AT_DATA && list[off + 6] == 0 && rec != 0 && !pending.contains(&rec) {
                        pending.push(rec);
                    }
                    off += len;
                }
            }
            _ => {}
        }
    }
    runs.sort_by_key(|r| r.vcn);
    // Extension records are inside the table: read those already mapped until all are found
    let mut buf = AlignedBuf::new(rs);
    while !pending.is_empty() {
        let before = pending.len();
        let mut i = 0;
        while i < pending.len() {
            let start = pending[i].checked_mul(rs as u64).ok_or_else(|| bad("attribute list"))?;
            if map_range(&runs, bpc, start, rs as u64).is_none() {
                i += 1;
                continue;
            }
            read_mapped(rd, &runs, bpc, start, buf.bytes())?;
            let b = buf.bytes();
            if &b[..4] != b"FILE" || !apply_fixups(b) || le64(b, 0x20).unwrap_or(0) & REF_MASK != 0 {
                return Err(bad("extension record"));
            }
            for (ty, a) in attributes(b) {
                if ty == AT_DATA && attr_name(a).is_some_and(|n| n.is_empty()) {
                    runs.extend(attr_runs(a).ok_or_else(|| bad("run list"))?);
                }
            }
            runs.sort_by_key(|r| r.vcn);
            pending.swap_remove(i);
        }
        if pending.len() == before {
            return Err(bad("unreachable extension record"));
        }
    }
    // The runs must cover the table from cluster 0 without holes
    let mut next = 0u64;
    for r in &runs {
        if r.vcn != next || r.lcn.is_none() {
            return Err(bad("run list has holes"));
        }
        next = r.vcn + r.len;
    }
    if runs.is_empty() {
        return Err(bad("no $DATA"));
    }
    Ok(runs)
}

/// Reads and decodes a whole master file table.
pub(crate) fn load(
    src: &dyn DiskSource,
    geo: &Geometry,
    readers: usize,
    stop: &(dyn Fn() -> bool + Sync),
    on_progress: &(dyn Fn(u64, u64) + Sync),
) -> Result<MftVolume, String> {
    geo.check()?;
    let bpc = geo.bytes_per_cluster as u64;
    let rs = geo.record_size as usize;

    let mut rd = src.open()?;
    let mut rec0 = AlignedBuf::new(rs);
    let mft_offset = geo.mft_start_lcn.checked_mul(bpc).ok_or("invalid MFT position")?;
    rd.read_at(mft_offset, rec0.bytes())?;
    let rec0 = rec0.bytes();
    if &rec0[..4] != b"FILE" || !apply_fixups(rec0) {
        return Err("record 0 of the master file table is damaged".into());
    }
    let runs = mft_runs(&mut *rd, geo, rec0)?;
    drop(rd);

    let mapped = runs.iter().map(|r| r.len).sum::<u64>().saturating_mul(bpc);
    let total = geo.mft_valid_length.min(mapped) / rs as u64 * rs as u64;
    let n_records = total / rs as u64;
    if n_records > u32::MAX as u64 {
        return Err("too many file records".into());
    }
    let n_records = n_records as usize;
    let per_chunk = CHUNK / rs;
    let n_chunks = n_records.div_ceil(per_chunk);

    let mut recs = vec![Rec::default(); n_records];
    let slots: Vec<Mutex<Option<&mut [Rec]>>> = recs.chunks_mut(per_chunk).map(|c| Mutex::new(Some(c))).collect();
    let outs: Vec<Mutex<Option<ChunkOut>>> = (0..n_chunks).map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    let done = AtomicU64::new(0);
    let failure: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|ts| {
        for _ in 0..readers.clamp(1, n_chunks.max(1)) {
            ts.spawn(|| {
                let fail = |e: String| {
                    lock(&failure).get_or_insert(e);
                };
                let mut rd = match src.open() {
                    Ok(r) => r,
                    Err(e) => return fail(e),
                };
                let mut buf = AlignedBuf::new(CHUNK);
                loop {
                    if stop() || lock(&failure).is_some() {
                        return;
                    }
                    let i = next.fetch_add(1, AtomicOrdering::Relaxed);
                    if i >= n_chunks {
                        return;
                    }
                    let first = i * per_chunk;
                    let len = (n_records - first).min(per_chunk) * rs;
                    let data = &mut buf.bytes()[..len];
                    if let Err(e) = read_mapped(&mut *rd, &runs, bpc, (first * rs) as u64, data) {
                        return fail(e);
                    }
                    let Some(slice) = lock(&slots[i]).take() else { return };
                    let mut out = ChunkOut::default();
                    for (k, (rec, bytes)) in slice.iter_mut().zip(data.chunks_exact_mut(rs)).enumerate() {
                        parse_record(bytes, (first + k) as u32, rec, &mut out);
                    }
                    *lock(&outs[i]) = Some(out);
                    let d = done.fetch_add(len as u64, AtomicOrdering::Relaxed) + len as u64;
                    on_progress(d, total);
                }
            });
        }
    });
    drop(slots);
    if let Some(e) = lock(&failure).take() {
        return Err(e);
    }
    if stop() {
        return Err("cancelled".into());
    }
    let mut outs: Vec<ChunkOut> =
        outs.into_iter().map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()).unwrap_or_default()).collect();

    // A record caught while NTFS was writing it reads as torn: read those once more
    let torn: Vec<u32> = outs.iter().flat_map(|o| o.torn_recs.iter().copied()).collect();
    let mut still_torn = torn.len() as u64;
    if !torn.is_empty() && torn.len() <= 100_000 {
        let mut rd = src.open()?;
        let mut buf = AlignedBuf::new(rs);
        let mut again = ChunkOut::default();
        for &r in &torn {
            for attempt in 0..3 {
                if attempt > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                if read_mapped(&mut *rd, &runs, bpc, r as u64 * rs as u64, buf.bytes()).is_err() {
                    break;
                }
                let before = again.torn;
                parse_record(buf.bytes(), r, &mut recs[r as usize], &mut again);
                if again.torn == before {
                    still_torn -= 1;
                    break;
                }
            }
        }
        // Only the names and sizes count: the records were already counted by the first pass
        again.signed = 0;
        again.misplaced = 0;
        outs.push(again);
    }
    MftVolume::build(recs, outs, still_torn)
}

/// How a root was handled by `MftVolume::emit_root`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RootOutcome {
    Emitted,
    /// The root is (or lies below) a junction, symbolic link or other reparse point: the master
    /// file table cannot follow it, the directory walk can.
    NeedsWalk,
}

enum Resolved {
    Dir(u32),
    Missing,
    NotDir,
    Reparse,
}

/// An entry of a folder, as the master file table names it.
#[derive(Clone, Debug, Default)]
pub(crate) struct MftEntry {
    pub name: String,
    pub record: u32,
    pub seq: u16,
    pub dir: bool,
    pub reparse: bool,
    pub size: u64,
    pub ctime: u64,
    pub mtime: u64,
    pub attr: u32,
}

/// Reads one file record again, through NTFS rather than from the disk: whether record `record`
/// is still in use with sequence number `seq`, under the name `name` in the folder of record
/// `parent`. None when the record cannot be read.
pub(crate) fn still_named(volume: &str, record: u32, seq: u16, parent: u32, name: &str) -> Option<bool> {
    let h = PathSource::new(&format!(r"\\.\{}", volume)).open_handle().ok()?;
    let input = NTFS_FILE_RECORD_INPUT_BUFFER { FileReferenceNumber: record as i64 };
    // FileReferenceNumber (8 bytes), FileRecordLength (4), then the record
    let mut out = vec![0u8; 12 + 64 * 1024];
    let mut got = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h.0,
            FSCTL_GET_NTFS_FILE_RECORD,
            &input as *const _ as *const c_void,
            std::mem::size_of::<NTFS_FILE_RECORD_INPUT_BUFFER>() as u32,
            out.as_mut_ptr() as *mut c_void,
            out.len() as u32,
            &mut got,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || (got as usize) < 12 {
        return None;
    }
    // NTFS answers with the nearest record in use below the one asked for when it is free
    if le64(&out, 0)? & REF_MASK != record as u64 {
        return Some(false);
    }
    let len = (le32(&out, 8)? as usize).min(got as usize - 12);
    let mut b = out[12..12 + len].to_vec();
    if b.get(..4) != Some(b"FILE") {
        return None;
    }
    // The record comes as NTFS keeps it in memory: its update sequence is usually applied already
    let mut fixed = b.clone();
    if apply_fixups(&mut fixed) {
        b = fixed;
    }
    let flags = le16(&b, 22)?;
    if flags & FRH_IN_USE == 0 || le16(&b, 16)? != seq {
        return Some(false);
    }
    let named = attributes(&b).filter(|(ty, _)| *ty == AT_FILE_NAME).filter_map(|(_, a)| resident_value(a)).any(|v| {
        let (Some(p), Some(&n), Some(&ns)) = (le64(v, 0), v.get(64), v.get(65)) else { return false };
        let mut s = String::new();
        let bytes = v.get(66..66 + 2 * n as usize).unwrap_or(&[]);
        push_utf16le(&mut s, bytes);
        ns != NS_DOS && (p & REF_MASK) as u32 == parent && name_eq(&s, name)
    });
    Some(named)
}

/// The decoded master file table of a volume: every record, and the names of every folder's entries.
pub(crate) struct MftVolume {
    /// "C:"
    pub volume: String,
    /// Damaged (torn) records that were skipped, even after reading them again.
    pub torn: u64,
    recs: Vec<Rec>,
    names: String,
    links: Vec<Link>,
    /// links[child_links[first[r]..first[r + 1]]] are the entries of folder r.
    first: Vec<u32>,
    child_links: Vec<u32>,
    /// Sorted by record, then name.
    streams: Vec<Stream>,
}

impl MftVolume {
    fn build(mut recs: Vec<Rec>, outs: Vec<ChunkOut>, torn: u64) -> Result<MftVolume, String> {
        let n = recs.len();
        let signed: u64 = outs.iter().map(|o| o.signed).sum();
        let misplaced: u64 = outs.iter().map(|o| o.misplaced).sum();
        // Guards against reading the wrong clusters: records know their own number
        if signed < n as u64 / 2 || misplaced > (n as u64 / 1000).max(16) {
            return Err(format!(
                "unexpected content ({} of {} records signed, {} out of place)",
                signed, n, misplaced
            ));
        }
        let total_names: usize = outs.iter().map(|o| o.names.len()).sum();
        let total_links: usize = outs.iter().map(|o| o.links.len()).sum();
        if total_names > u32::MAX as usize || total_links > u32::MAX as usize {
            return Err("too many names".into());
        }
        let mut names = String::with_capacity(total_names);
        let mut links = Vec::with_capacity(total_links);
        let mut streams = Vec::new();
        for o in outs {
            let base = names.len() as u32;
            names.push_str(&o.names);
            links.extend(o.links.into_iter().map(|mut l| {
                l.name_off += base;
                l
            }));
            streams.extend(o.streams.into_iter().map(|mut s| {
                s.name_off += base;
                s
            }));
            for (r, seq, size) in o.ext_sizes {
                if let Some(rec) = recs.get_mut(r as usize) {
                    if rec.is_base() && rec.seq == seq {
                        rec.size = size;
                    }
                }
            }
            for (r, seq) in o.ext_wof {
                if let Some(rec) = recs.get_mut(r as usize) {
                    if rec.is_base() && rec.seq == seq {
                        rec.flags |= R_WOF;
                        rec.attr &= !WOF_HIDDEN_ATTRS;
                    }
                }
            }
        }
        match recs.get(ROOT as usize) {
            Some(r) if r.is_dir() => {}
            _ => return Err("the root folder record is damaged".into()),
        }

        // Keep the names whose folder and file are what the references say (a reused record has a
        // new sequence number), hiding the metadata files and everything inside $Extend
        links.retain(|l| {
            let (p, c) = (l.parent as usize, l.child as usize);
            if c == p || l.child < FIRST_USER_RECORD || (l.parent < FIRST_USER_RECORD && l.parent != ROOT) {
                return false;
            }
            match (recs.get(p), recs.get(c)) {
                (Some(pr), Some(cr)) => {
                    pr.is_dir() && pr.seq == l.parent_seq && cr.is_base() && cr.seq == l.child_seq
                }
                _ => false,
            }
        });
        let mut first = vec![0u32; n + 1];
        for l in &links {
            first[l.parent as usize + 1] += 1;
        }
        for i in 0..n {
            first[i + 1] += first[i];
        }
        let mut fill = first.clone();
        let mut child_links = vec![0u32; links.len()];
        for (i, l) in links.iter().enumerate() {
            let slot = &mut fill[l.parent as usize];
            child_links[*slot as usize] = i as u32;
            *slot += 1;
        }
        drop(fill);

        let stream_name = |s: &Stream| &names[s.name_off as usize..s.name_off as usize + s.name_len as usize];
        streams.retain(|s| {
            recs.get(s.rec as usize).is_some_and(|r| {
                r.is_base() && r.seq == s.seq && !(r.flags & R_WOF != 0 && stream_name(s) == WOF_STREAM)
            })
        });
        streams.sort_by(|a, b| a.rec.cmp(&b.rec).then_with(|| name_order(stream_name(a), stream_name(b))));
        for s in &streams {
            recs[s.rec as usize].flags |= R_STREAMS;
        }

        Ok(MftVolume {
            volume: String::new(),
            torn,
            recs,
            names,
            links,
            first,
            child_links,
            streams,
        })
    }

    #[inline]
    fn name(&self, l: &Link) -> &str {
        &self.names[l.name_off as usize..l.name_off as usize + l.name_len as usize]
    }

    #[inline]
    fn entries(&self, dir: u32) -> &[u32] {
        let d = dir as usize;
        match (self.first.get(d), self.first.get(d + 1)) {
            (Some(&a), Some(&b)) => &self.child_links[a as usize..b as usize],
            _ => &[],
        }
    }

    /// The record of a folder of this volume ("C:\Windows"), when it is a folder.
    pub(crate) fn folder(&self, path: &str) -> Option<u32> {
        match self.resolve(path) {
            Resolved::Dir(r) => Some(r),
            _ => None,
        }
    }

    /// The entries of a folder as the table names them (no 8.3 names, no metadata files).
    pub(crate) fn folder_entries(&self, dir: u32) -> Vec<MftEntry> {
        self.entries(dir)
            .iter()
            .filter_map(|&li| {
                let l = &self.links[li as usize];
                let rec = self.recs.get(l.child as usize)?;
                (l.child >= FIRST_USER_RECORD).then(|| MftEntry {
                    name: self.name(l).to_string(),
                    record: l.child,
                    seq: rec.seq,
                    dir: rec.is_dir(),
                    reparse: rec.is_reparse(),
                    size: rec.size,
                    ctime: rec.ctime,
                    mtime: rec.mtime,
                    attr: win_attributes(rec.attr),
                })
            })
            .collect()
    }

    fn streams_of(&self, rec: u32) -> Vec<(String, u64)> {
        if self.recs[rec as usize].flags & R_STREAMS == 0 {
            return Vec::new();
        }
        let i = self.streams.partition_point(|s| s.rec < rec);
        self.streams[i..]
            .iter()
            .take_while(|s| s.rec == rec)
            .map(|s| {
                let name = &self.names[s.name_off as usize..s.name_off as usize + s.name_len as usize];
                (name.to_string(), s.size)
            })
            .collect()
    }

    /// Finds the record of a folder from its path, like opening it would.
    fn resolve(&self, root: &str) -> Resolved {
        let rest = root.get(3..).unwrap_or("");
        let mut cur = ROOT;
        let mut comps = rest.split('\\').filter(|c| !c.is_empty()).peekable();
        while let Some(comp) = comps.next() {
            let mut found: Option<u32> = None;
            for &li in self.entries(cur) {
                let l = &self.links[li as usize];
                let name = self.name(l);
                if name_eq(name, comp) {
                    if name == comp || found.is_none() {
                        found = Some(l.child);
                    }
                    if name == comp {
                        break;
                    }
                }
            }
            let Some(c) = found else { return Resolved::Missing };
            let r = &self.recs[c as usize];
            if !r.is_dir() {
                return if comps.peek().is_none() { Resolved::NotDir } else { Resolved::Missing };
            }
            if r.is_reparse() {
                return Resolved::Reparse;
            }
            cur = c;
        }
        Resolved::Dir(cur)
    }

    /// Sends the folders below `root` (a folder of this volume) to the sink, in the same order and
    /// with the same content rules as the directory walk.
    pub(crate) fn emit_root(
        &self,
        root: &str,
        exclude: &[String],
        progress: &ScanProgress,
        stop: &dyn Fn() -> bool,
        sink: &mut dyn FnMut(DirRecord),
    ) -> RootOutcome {
        let single = |rec: DirRecord, sink: &mut dyn FnMut(DirRecord)| {
            ScanProgress::add(&progress.dirs, 1);
            sink(rec);
        };
        match self.resolve(root) {
            Resolved::Reparse => RootOutcome::NeedsWalk,
            // Like the walk: a missing folder is empty, a file is unreadable as a folder
            Resolved::Missing => {
                single(DirRecord { path: root.to_string(), ..Default::default() }, sink);
                RootOutcome::Emitted
            }
            Resolved::NotDir => {
                single(DirRecord { path: root.to_string(), denied: true, ..Default::default() }, sink);
                RootOutcome::Emitted
            }
            Resolved::Dir(r) => {
                self.emit_tree(r, root.to_string(), exclude, progress, stop, sink);
                RootOutcome::Emitted
            }
        }
    }

    fn emit_tree(
        &self,
        root: u32,
        root_path: String,
        exclude: &[String],
        progress: &ScanProgress,
        stop: &dyn Fn() -> bool,
        sink: &mut dyn FnMut(DirRecord),
    ) {
        // Damaged tables could link a folder twice or in a loop: every folder is visited once
        let mut visited = vec![0u64; self.recs.len() / 64 + 1];
        let mut visit = |r: u32| -> bool {
            let (w, bit) = (r as usize / 64, 1u64 << (r % 64));
            let fresh = visited[w] & bit == 0;
            visited[w] |= bit;
            fresh
        };
        visit(root);
        let mut stack: Vec<(u32, String)> = vec![(root, root_path)];
        let mut files: Vec<u32> = Vec::new();
        let mut dirs: Vec<u32> = Vec::new();
        let mut count = 0u64;
        while let Some((r, path)) = stack.pop() {
            if stop() {
                return;
            }
            count += 1;
            if count % 64 == 1 {
                progress.set_dir(&path);
            }
            ScanProgress::add(&progress.dirs, 1);
            let own = &self.recs[r as usize];
            let (attr, ctime, mtime, id, sec) = (dir_attributes(own.attr), own.ctime, own.mtime, file_id(r, own.seq), own.sec);
            if r != root && own.is_reparse() {
                sink(DirRecord { path, reparse: true, attr, ctime, mtime, id, sec, ..Default::default() });
                continue;
            }
            files.clear();
            dirs.clear();
            for &li in self.entries(r) {
                let child = self.links[li as usize].child;
                if self.recs[child as usize].is_dir() {
                    dirs.push(li);
                } else {
                    files.push(li);
                }
            }
            let by_name = |a: &u32, b: &u32| name_order(self.name(&self.links[*a as usize]), self.name(&self.links[*b as usize]));
            files.sort_unstable_by(by_name);
            dirs.sort_unstable_by(by_name);
            for &li in dirs.iter().rev() {
                let l = &self.links[li as usize];
                let child_path = path_combine(&path, self.name(l));
                if is_excluded(&child_path, exclude) || !visit(l.child) {
                    continue;
                }
                stack.push((l.child, child_path));
            }
            let entries: Vec<FileEntry> = files
                .iter()
                .map(|&li| {
                    let l = &self.links[li as usize];
                    let rec = &self.recs[l.child as usize];
                    FileEntry {
                        name: self.name(l).to_string(),
                        size: rec.size,
                        mtime: rec.mtime,
                        ctime: rec.ctime,
                        attr: win_attributes(rec.attr),
                        streams: self.streams_of(l.child),
                        id: file_id(l.child, rec.seq),
                        backdated: l.backdated,
                        sec: rec.sec,
                    }
                })
                .collect();
            ScanProgress::add(&progress.files, entries.len() as u64);
            sink(DirRecord { path, denied: false, reparse: false, files: entries, attr, ctime, mtime, id, sec });
        }
    }
}

/// The file ID Windows reports for a record: sequence number << 48 | record number.
#[inline]
fn file_id(record: u32, seq: u16) -> u64 {
    ((seq as u64) << 48) | record as u64
}

/// A folder's attributes as Windows reports them in a directory listing.
fn dir_attributes(si: u32) -> u32 {
    (si & !(ATTR_DUP_INDEX_BITS | ATTR_NORMAL)) | ATTR_DIRECTORY
}

/// File attributes as Windows reports them in a directory listing.
fn win_attributes(si: u32) -> u32 {
    let a = si & !(ATTR_DUP_INDEX_BITS | ATTR_DIRECTORY);
    if a == 0 {
        ATTR_NORMAL
    } else {
        a
    }
}

// ---------------------------------------------------------------------------------------------
// Raw read of one file
// ---------------------------------------------------------------------------------------------

/// Largest file `copy_locked_file` copies.
const MAX_RAW_FILE: u64 = 4 << 30;
/// Bytes read from the volume at once when copying a file.
const RAW_CHUNK: u64 = 1 << 20;
/// $DATA attribute flags: compressed by NTFS (the compression unit bits), encrypted (EFS).
const DATA_COMPRESSED: u16 = 0x00FF;
const DATA_ENCRYPTED: u16 = 0x4000;

/// Copies the contents of a file that Windows keeps open without sharing it (a registry hive, a
/// database), read from the clusters of its volume rather than through the file. For files on a
/// local NTFS drive, with administrator rights (the volume is opened for reading). Sparse parts
/// and the part past the valid data length are copied as zeros; files compressed by NTFS or by
/// Windows (WOF) and encrypted files are refused. The copy is what the disk holds: what Windows
/// keeps in its cache and has not written yet is missing. Returns the number of bytes copied.
pub(crate) fn copy_locked_file(path: &str, out: &mut dyn std::io::Write) -> Result<u64, String> {
    let letter = drive_letter(path).ok_or_else(|| format!("{}: not on a drive with a letter", path))?;
    if !is_local_ntfs(letter) {
        return Err(format!("{}: not on a local NTFS drive", path));
    }
    let (record, seq) = raw_file_reference(path)?;
    let volume = PathSource::new(&format!(r"\\.\{}:", letter));
    let h = volume.open_handle()?;
    let bpc = volume_data(h.0)?.BytesPerCluster as u64;
    if !bpc.is_power_of_two() || !(512..=1 << 21).contains(&bpc) {
        return Err(format!("unexpected cluster size {}", bpc));
    }
    let mut rd = volume.open()?;
    let base = raw_record(h.0, record)?;
    if le16(&base, 16) != Some(seq) || le16(&base, 22).unwrap_or(0) & FRH_IN_USE == 0 {
        return Err(format!("{}: the file changed while it was read", path));
    }
    let mut pieces: Vec<Vec<u8>> = Vec::new();
    let mut others: Vec<u64> = Vec::new();
    for (ty, a) in attributes(&base) {
        match ty {
            AT_DATA if attr_name(a).is_some_and(|n| n.is_empty()) => pieces.push(a.to_vec()),
            AT_REPARSE_POINT if resident_value(a).and_then(|v| le32(v, 0)) == Some(IO_REPARSE_TAG_WOF) => {
                return Err(format!("{}: the file is compressed by Windows", path));
            }
            AT_ATTRIBUTE_LIST => {
                let list = match resident_value(a) {
                    Some(v) => v.to_vec(),
                    None => {
                        let mut v = Vec::new();
                        raw_copy_stream(rd.as_mut(), &raw_stream(&[a])?, bpc, &mut v)?;
                        v
                    }
                };
                others = raw_data_records(&list, record);
            }
            _ => {}
        }
    }
    for r in others {
        let b = raw_record(h.0, r)?;
        if le64(&b, 0x20).unwrap_or(0) & REF_MASK != record {
            return Err(format!("{}: the file changed while it was read", path));
        }
        pieces.extend(attributes(&b).filter(|(ty, a)| *ty == AT_DATA && attr_name(a).is_some_and(|n| n.is_empty())).map(|(_, a)| a.to_vec()));
    }
    let refs: Vec<&[u8]> = pieces.iter().map(Vec::as_slice).collect();
    let stream = raw_stream(&refs).map_err(|e| format!("{}: {}", path, e))?;
    raw_copy_stream(rd.as_mut(), &stream, bpc, out).map_err(|e| format!("{}: {}", path, e))
}

/// The unnamed $DATA stream of a file, gathered from its records.
#[derive(Debug, PartialEq)]
enum RawStream {
    /// Small files: the contents are in the file record.
    Resident(Vec<u8>),
    /// The clusters of the stream (sorted, from cluster 0, `lcn` None where sparse), its size
    /// and how much of it holds valid data.
    Clusters { runs: Vec<Run>, size: u64, valid: u64 },
}

/// Record number and sequence number of a file, read from a handle that only reads attributes
/// (Windows allows it even when another program keeps the file open without sharing it).
fn raw_file_reference(path: &str) -> Result<(u64, u16), String> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
    };
    let w = win::long_path(path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(format!("{}: {}", path, win::error_message(win::last_error())));
    }
    let h = Handle(h);
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(h.0, &mut info) } == 0 {
        return Err(format!("{}: {}", path, win::error_message(win::last_error())));
    }
    let id = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
    Ok((id & REF_MASK, (id >> 48) as u16))
}

/// One file record, read through NTFS (FSCTL_GET_NTFS_FILE_RECORD), its update sequence applied.
fn raw_record(volume: HANDLE, record: u64) -> Result<Vec<u8>, String> {
    let input = NTFS_FILE_RECORD_INPUT_BUFFER { FileReferenceNumber: record as i64 };
    // FileReferenceNumber (8 bytes), FileRecordLength (4), then the record
    let mut out = vec![0u8; 12 + 64 * 1024];
    let mut got = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            volume,
            FSCTL_GET_NTFS_FILE_RECORD,
            &input as *const _ as *const c_void,
            std::mem::size_of::<NTFS_FILE_RECORD_INPUT_BUFFER>() as u32,
            out.as_mut_ptr() as *mut c_void,
            out.len() as u32,
            &mut got,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(win::error_message(win::last_error()));
    }
    // NTFS answers with the nearest record in use below the one asked for when it is free
    let len = le32(&out, 8).unwrap_or(0) as usize;
    if (got as usize) < 12 || le64(&out, 0).unwrap_or(0) & REF_MASK != record || len > got as usize - 12 {
        return Err(format!("file record {} could not be read", record));
    }
    let mut b = out[12..12 + len].to_vec();
    if b.get(..4) != Some(b"FILE") {
        return Err(format!("file record {} is damaged", record));
    }
    // The record comes as NTFS keeps it in memory: its update sequence is usually applied already
    let mut fixed = b.clone();
    if apply_fixups(&mut fixed) {
        b = fixed;
    }
    Ok(b)
}

/// The other records that hold pieces of the unnamed $DATA, from an attribute list.
fn raw_data_records(list: &[u8], base: u64) -> Vec<u64> {
    let mut v = Vec::new();
    let mut off = 0usize;
    while off + 0x1A <= list.len() {
        let (ty, len) = (le32(list, off).unwrap_or(0), le16(list, off + 4).unwrap_or(0) as usize);
        if len < 0x1A || off + len > list.len() {
            break;
        }
        let rec = le64(list, off + 0x10).unwrap_or(0) & REF_MASK;
        if ty == AT_DATA && list[off + 6] == 0 && rec != base && !v.contains(&rec) {
            v.push(rec);
        }
        off += len;
    }
    v
}

/// The stream that the pieces of an attribute describe.
fn raw_stream(pieces: &[&[u8]]) -> Result<RawStream, String> {
    let first = pieces
        .iter()
        .find(|a| a.get(8) == Some(&0) || le64(a, 0x10) == Some(0))
        .ok_or_else(|| "the file has no data".to_string())?;
    if first[8] == 0 {
        let v = resident_value(first).ok_or_else(|| "damaged file record".to_string())?;
        return Ok(RawStream::Resident(v.to_vec()));
    }
    let (size, valid) = match (le64(first, 0x30), le64(first, 0x38)) {
        (Some(s), Some(v)) => (s, v.min(s)),
        _ => return Err("damaged file record".into()),
    };
    if size > MAX_RAW_FILE {
        return Err(format!("the file is too large ({} bytes)", size));
    }
    let mut runs = Vec::new();
    for a in pieces {
        let flags = le16(a, 0x0C).unwrap_or(0);
        if flags & DATA_ENCRYPTED != 0 {
            return Err("the file is encrypted".into());
        }
        if flags & DATA_COMPRESSED != 0 {
            return Err("the file is compressed by NTFS".into());
        }
        runs.extend(attr_runs(a).ok_or_else(|| "damaged run list".to_string())?);
    }
    runs.sort_by_key(|r| r.vcn);
    let mut next = 0u64;
    for r in &runs {
        if r.vcn != next {
            return Err("the run list has holes".into());
        }
        next = r.vcn + r.len;
    }
    Ok(RawStream::Clusters { runs, size, valid })
}

/// Writes a stream to `out`, its clusters read from the volume. Returns its size.
fn raw_copy_stream(rd: &mut dyn DiskReader, s: &RawStream, bpc: u64, out: &mut dyn std::io::Write) -> Result<u64, String> {
    let (runs, size, valid) = match s {
        RawStream::Resident(v) => {
            out.write_all(v).map_err(|e| e.to_string())?;
            return Ok(v.len() as u64);
        }
        RawStream::Clusters { runs, size, valid } => (runs, *size, *valid),
    };
    let per_read = (RAW_CHUNK / bpc).max(1);
    let mut buf = AlignedBuf::new((per_read * bpc) as usize);
    let mut pos = 0u64;
    for r in runs {
        let mut done = 0u64;
        while done < r.len && pos < size {
            let n = (r.len - done).min(per_read);
            let bytes = (n * bpc) as usize;
            let take = (n * bpc).min(size - pos) as usize;
            let b = &mut buf.bytes()[..bytes];
            match r.lcn {
                Some(lcn) if pos < valid => rd.read_at((lcn + done) * bpc, b)?,
                _ => b.fill(0),
            }
            if pos + take as u64 > valid {
                b[valid.saturating_sub(pos) as usize..take].fill(0);
            }
            out.write_all(&b[..take]).map_err(|e| e.to_string())?;
            pos += take as u64;
            done += n;
        }
    }
    if pos < size {
        return Err("the run list is shorter than the file".into());
    }
    Ok(pos)
}

#[cfg(test)]
mod raw_read_tests {
    use super::tests::{encode_runs, nonresident, resident};
    use super::*;

    struct Image(Vec<u8>);

    impl DiskReader for Image {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
            let o = offset as usize;
            buf.copy_from_slice(self.0.get(o..o + buf.len()).ok_or("read out of range")?);
            Ok(())
        }
    }

    fn copy(s: &RawStream, image: &[u8], bpc: u64) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        raw_copy_stream(&mut Image(image.to_vec()), s, bpc, &mut out)?;
        Ok(out)
    }

    #[test]
    fn small_files_are_in_their_record() {
        let a = resident(AT_DATA, "", b"hello");
        let s = raw_stream(&[&a]).unwrap();
        assert_eq!(s, RawStream::Resident(b"hello".to_vec()));
        assert_eq!(copy(&s, &[], 512).unwrap(), b"hello");
    }

    #[test]
    fn clusters_sparse_runs_and_valid_length() {
        let bpc = 512u64;
        // A volume of 16 clusters, each filled with its number
        let image: Vec<u8> = (0..16u8).flat_map(|c| std::iter::repeat_n(c + 1, bpc as usize)).collect();
        // Clusters 3-4, two sparse ones, then cluster 9, in two pieces (the second from an
        // extension record)
        let first = nonresident(AT_DATA, "", 0, 3, &encode_runs(&[(2, Some(3)), (2, None)]), 5 * bpc - 100);
        let second = nonresident(AT_DATA, "", 4, 4, &encode_runs(&[(1, Some(9))]), 0);
        let s = raw_stream(&[&second, &first]).unwrap();
        let out = copy(&s, &image, bpc).unwrap();
        assert_eq!(out.len() as u64, 5 * bpc - 100);
        assert!(out[..bpc as usize].iter().all(|&b| b == 4));
        assert!(out[bpc as usize..2 * bpc as usize].iter().all(|&b| b == 5));
        assert!(out[2 * bpc as usize..4 * bpc as usize].iter().all(|&b| b == 0));
        assert!(out[4 * bpc as usize..].iter().all(|&b| b == 10));
        // Past the valid data length, the clusters hold anything: zeros are copied
        let mut short = first.clone();
        short[0x38..0x40].copy_from_slice(&(bpc + 10).to_le_bytes());
        let out = copy(&raw_stream(&[&short, &second]).unwrap(), &image, bpc).unwrap();
        assert!(out[..bpc as usize + 10].iter().all(|&b| b != 0));
        assert!(out[bpc as usize + 10..].iter().all(|&b| b == 0 || b == 10));
        assert!(out[bpc as usize + 10..4 * bpc as usize].iter().all(|&b| b == 0));
    }

    #[test]
    fn compressed_encrypted_and_damaged_streams_are_refused() {
        let mut a = nonresident(AT_DATA, "", 0, 0, &encode_runs(&[(1, Some(3))]), 100);
        a[0x0C] = 0x01;
        assert!(raw_stream(&[&a]).unwrap_err().contains("compressed"));
        a[0x0C] = 0;
        a[0x0D] = 0x40;
        assert!(raw_stream(&[&a]).unwrap_err().contains("encrypted"));
        // The second piece starts after a gap
        let first = nonresident(AT_DATA, "", 0, 0, &encode_runs(&[(1, Some(3))]), 3 * 512);
        let later = nonresident(AT_DATA, "", 2, 2, &encode_runs(&[(1, Some(5))]), 0);
        assert!(raw_stream(&[&first, &later]).unwrap_err().contains("holes"));
        assert!(raw_stream(&[&later]).is_err());
        // Runs that end before the file does
        let s = raw_stream(&[&first]).unwrap();
        assert!(copy(&s, &vec![0u8; 8 * 512], 512).is_err());
    }

    #[test]
    fn attribute_lists_name_the_other_records() {
        let entry = |ty: u32, name_len: u8, rec: u64| {
            let mut e = vec![0u8; 0x20];
            e[..4].copy_from_slice(&ty.to_le_bytes());
            e[4..6].copy_from_slice(&0x20u16.to_le_bytes());
            e[6] = name_len;
            e[0x10..0x18].copy_from_slice(&(rec | 3 << 48).to_le_bytes());
            e
        };
        let list = [entry(AT_STANDARD_INFORMATION, 0, 40), entry(AT_DATA, 0, 40), entry(AT_DATA, 0, 77), entry(AT_DATA, 4, 78), entry(AT_DATA, 0, 77)].concat();
        assert_eq!(raw_data_records(&list, 40), vec![77]);
        assert!(raw_data_records(&list[..0x10], 40).is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Encoders for synthetic records ----------------------------------------------------

    fn align8(v: usize) -> usize {
        (v + 7) & !7
    }

    fn put16(b: &mut [u8], o: usize, v: u16) {
        b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }

    pub(super) fn mref(rec: u64, seq: u16) -> u64 {
        rec | (seq as u64) << 48
    }

    fn utf16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
    }

    pub(super) fn resident(ty: u32, name: &str, value: &[u8]) -> Vec<u8> {
        let name = utf16le(name);
        let voff = align8(0x18 + name.len());
        let len = align8(voff + value.len());
        let mut a = vec![0u8; len];
        put32(&mut a, 0, ty);
        put32(&mut a, 4, len as u32);
        a[9] = (name.len() / 2) as u8;
        put16(&mut a, 0x0A, 0x18);
        put32(&mut a, 0x10, value.len() as u32);
        put16(&mut a, 0x14, voff as u16);
        a[0x18..0x18 + name.len()].copy_from_slice(&name);
        a[voff..voff + value.len()].copy_from_slice(value);
        a
    }

    pub(super) fn nonresident(ty: u32, name: &str, start_vcn: u64, last_vcn: u64, runlist: &[u8], real: u64) -> Vec<u8> {
        let name = utf16le(name);
        let rl = align8(0x40 + name.len());
        let len = align8(rl + runlist.len() + 1);
        let mut a = vec![0u8; len];
        put32(&mut a, 0, ty);
        put32(&mut a, 4, len as u32);
        a[8] = 1;
        a[9] = (name.len() / 2) as u8;
        put16(&mut a, 0x0A, 0x40);
        put64(&mut a, 0x10, start_vcn);
        put64(&mut a, 0x18, last_vcn);
        put16(&mut a, 0x20, rl as u16);
        put64(&mut a, 0x28, real.div_ceil(4096) * 4096);
        put64(&mut a, 0x30, real);
        put64(&mut a, 0x38, real);
        a[0x40..0x40 + name.len()].copy_from_slice(&name);
        a[rl..rl + runlist.len()].copy_from_slice(runlist);
        a
    }

    pub(super) fn std_info(ctime: u64, mtime: u64, attr: u32) -> Vec<u8> {
        std_info_sec(ctime, mtime, attr, 0)
    }

    /// $STANDARD_INFORMATION of NTFS 3.0 and later (72 bytes) with a security ID.
    pub(super) fn std_info_sec(ctime: u64, mtime: u64, attr: u32, sec: u32) -> Vec<u8> {
        let mut v = vec![0u8; 72];
        put64(&mut v, 0, ctime);
        put64(&mut v, 8, mtime);
        put64(&mut v, 0x10, mtime);
        put64(&mut v, 0x18, mtime);
        put32(&mut v, 0x20, attr);
        put32(&mut v, 0x34, sec);
        resident(AT_STANDARD_INFORMATION, "", &v)
    }

    pub(super) fn file_name(parent: u64, name: &str, ns: u8) -> Vec<u8> {
        let n = utf16le(name);
        let mut v = vec![0u8; 0x42 + n.len()];
        put64(&mut v, 0, parent);
        v[0x40] = (n.len() / 2) as u8;
        v[0x41] = ns;
        v[0x42..].copy_from_slice(&n);
        resident(AT_FILE_NAME, "", &v)
    }

    /// Mapping pairs for (length, lcn) runs (None = sparse).
    pub(super) fn encode_runs(runs: &[(u64, Option<u64>)]) -> Vec<u8> {
        fn sbytes(v: i64) -> Vec<u8> {
            let mut out = Vec::new();
            for i in 0..8 {
                out.push((v >> (8 * i)) as u8);
                let rest = v >> (8 * i + 7);
                if rest == 0 || rest == -1 {
                    break;
                }
            }
            out
        }
        let mut out = Vec::new();
        let mut prev = 0i64;
        for &(len, lcn) in runs {
            let lb: Vec<u8> = len.to_le_bytes().iter().copied().take((64 - len.leading_zeros()).div_ceil(8).max(1) as usize).collect();
            let ob = match lcn {
                Some(l) => {
                    let d = sbytes(l as i64 - prev);
                    prev = l as i64;
                    d
                }
                None => Vec::new(),
            };
            out.push((ob.len() as u8) << 4 | lb.len() as u8);
            out.extend(lb);
            out.extend(ob);
        }
        out.push(0);
        out
    }

    /// A protected file record: header, attributes, end marker and update sequence.
    pub(super) fn record(recno: u32, seq: u16, flags: u16, base: u64, attrs: &[Vec<u8>], rs: usize) -> Vec<u8> {
        let mut b = vec![0u8; rs];
        let usa_cnt = rs / STRIDE + 1;
        b[..4].copy_from_slice(b"FILE");
        put16(&mut b, 4, 0x30);
        put16(&mut b, 6, usa_cnt as u16);
        put16(&mut b, 0x10, seq);
        put16(&mut b, 0x12, 1);
        let first = align8(0x30 + 2 * usa_cnt);
        put16(&mut b, 0x14, first as u16);
        put16(&mut b, 0x16, flags);
        let mut off = first;
        for a in attrs {
            b[off..off + a.len()].copy_from_slice(a);
            off += a.len();
        }
        put32(&mut b, off, AT_END);
        off += 8;
        assert!(off <= rs, "attributes do not fit");
        put32(&mut b, 0x18, off as u32);
        put32(&mut b, 0x1C, rs as u32);
        put64(&mut b, 0x20, base);
        put32(&mut b, 0x2C, recno);
        let usn = (recno as u16).wrapping_mul(7).wrapping_add(1) | 1;
        put16(&mut b, 0x30, usn);
        for i in 1..usa_cnt {
            let end = i * STRIDE - 2;
            let (x, y) = (b[end], b[end + 1]);
            b[0x30 + 2 * i] = x;
            b[0x30 + 2 * i + 1] = y;
            put16(&mut b, end, usn);
        }
        b
    }

    struct MemSource(Vec<u8>);
    struct MemReader<'a>(&'a [u8]);

    impl DiskSource for MemSource {
        fn open(&self) -> Result<Box<dyn DiskReader + '_>, String> {
            Ok(Box::new(MemReader(&self.0)))
        }
    }

    impl DiskReader for MemReader<'_> {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
            let o = offset as usize;
            let s = self.0.get(o..o + buf.len()).ok_or("read out of range")?;
            buf.copy_from_slice(s);
            Ok(())
        }
    }

    // ---- Unit tests ------------------------------------------------------------------------

    #[test]
    fn runlist_decoding() {
        // 0x10 clusters at 0x100, 5 at 0x100 - 0x10, 3 sparse, 2 at 0xF0 + 0x1234
        let data = [0x21, 0x10, 0x00, 0x01, 0x11, 0x05, 0xF0, 0x01, 0x03, 0x21, 0x02, 0x34, 0x12, 0x00];
        let runs = decode_runlist(&data, 7).unwrap();
        assert_eq!(
            runs,
            vec![
                Run { vcn: 7, lcn: Some(0x100), len: 0x10 },
                Run { vcn: 0x17, lcn: Some(0xF0), len: 5 },
                Run { vcn: 0x1C, lcn: None, len: 3 },
                Run { vcn: 0x1F, lcn: Some(0xF0 + 0x1234), len: 2 },
            ]
        );
        // Truncated pair, zero length, negative cluster: rejected without panicking
        assert!(decode_runlist(&[0x21, 0x10, 0x00], 0).is_none());
        assert!(decode_runlist(&[0x11, 0x00, 0x05, 0x00], 0).is_none());
        assert!(decode_runlist(&[0x11, 0x01, 0xF0, 0x00], 0).is_none());
        assert!(decode_runlist(&[0x19, 0x01, 0x00], 0).is_none());
        assert_eq!(decode_runlist(&[], 0), Some(vec![]));
        // Encoder round trip
        let want = [(3u64, Some(1000u64)), (70000, Some(10)), (1, None), (2, Some(5_000_000_000))];
        let runs = decode_runlist(&encode_runs(&want), 0).unwrap();
        let got: Vec<(u64, Option<u64>)> = runs.iter().map(|r| (r.len, r.lcn)).collect();
        assert_eq!(got, want.to_vec());
        // Mapping across runs
        let runs = decode_runlist(&encode_runs(&[(2, Some(10)), (1, Some(4))]), 0).unwrap();
        assert_eq!(map_range(&runs, 4096, 1024, 8192), Some(vec![(10 * 4096 + 1024, 7168), (4 * 4096, 1024)]));
        assert_eq!(map_range(&runs, 4096, 0, 4 * 4096), None);
    }

    #[test]
    fn record_parsing_with_fixups() {
        let rs = 1024;
        let runlist = encode_runs(&[(0x10, Some(0x100)), (5, Some(0xF0)), (3, None)]);
        let attrs = vec![
            std_info_sec(111, 222, 0x20, 0x1F3),
            file_name(mref(5, 5), "B~1.TXT", NS_DOS),
            file_name(mref(5, 5), "Bericht über 2026.txt", 1),
            file_name(mref(40, 3), "hardlink.txt", 0),
            nonresident(AT_DATA, "", 0, 0x17, &runlist, 70_000),
            resident(AT_DATA, "Zone.Identifier", &[b'x'; 26]),
            // A later piece of a fragmented named stream: no size
            nonresident(AT_DATA, "big", 8, 9, &encode_runs(&[(2, Some(7))]), 0),
        ];
        let mut b = record(42, 9, FRH_IN_USE, 0, &attrs, rs);
        // The protected sector ends now hold the check value, not the data
        assert_eq!(le16(&b, 510), le16(&b, 0x30));
        let mut rec = Rec::default();
        let mut out = ChunkOut::default();
        parse_record(&mut b, 42, &mut rec, &mut out);
        assert_eq!(out.torn, 0);
        assert_eq!(out.misplaced, 0);
        assert!(rec.is_base() && !rec.is_dir());
        assert_eq!((rec.ctime, rec.mtime, rec.attr, rec.seq, rec.size, rec.sec), (111, 222, 0x20, 9, 70_000, 0x1F3));
        // NTFS 1.2 volumes: a 48-byte $STANDARD_INFORMATION, no security ID
        let mut short = vec![0u8; 0x30];
        short[..8].copy_from_slice(&5u64.to_le_bytes());
        let mut b12 = record(46, 1, FRH_IN_USE, 0, &[resident(AT_STANDARD_INFORMATION, "", &short), file_name(mref(5, 5), "old.txt", 1)], rs);
        let mut old = Rec::default();
        parse_record(&mut b12, 46, &mut old, &mut ChunkOut::default());
        assert_eq!((old.ctime, old.sec), (5, 0));
        let names: Vec<(&str, u32, u16)> = out
            .links
            .iter()
            .map(|l| (&out.names[l.name_off as usize..l.name_off as usize + l.name_len as usize], l.parent, l.parent_seq))
            .collect();
        assert_eq!(names, vec![("Bericht über 2026.txt", 5, 5), ("hardlink.txt", 40, 3)]);
        assert_eq!(out.streams.len(), 1);
        let s = out.streams[0];
        assert_eq!((&out.names[s.name_off as usize..][..s.name_len as usize], s.size, s.rec), ("Zone.Identifier", 26, 42));
        // The attribute holding the run list is intact after the fixups
        let (_, data) = attributes(&b).find(|(t, a)| *t == AT_DATA && a[8] == 1).unwrap();
        let runs = attr_runs(data).unwrap();
        assert_eq!(runs[1], Run { vcn: 0x10, lcn: Some(0xF0), len: 5 });
        assert_eq!(runs[2].lcn, None);

        // Extension record: names and sizes go to the base record
        let mut e = record(43, 2, FRH_IN_USE, mref(42, 9), &[file_name(mref(5, 5), "ext.bin", 1), resident(AT_DATA, "", &[0; 33])], rs);
        let mut rec = Rec::default();
        let mut out = ChunkOut::default();
        parse_record(&mut e, 43, &mut rec, &mut out);
        assert!(!rec.is_base());
        assert_eq!((out.links[0].child, out.links[0].child_seq), (42, 9));
        assert_eq!(out.ext_sizes, vec![(42, 9, 33)]);

        // Torn record: one sector from another write
        let mut t = record(44, 1, FRH_IN_USE, 0, &[file_name(mref(5, 5), "torn.txt", 1)], rs);
        t[1022] ^= 0xFF;
        let mut out = ChunkOut::default();
        parse_record(&mut t, 44, &mut rec, &mut out);
        assert_eq!((out.torn, out.links.len(), rec.flags), (1, 0, 0));

        // Garbage everywhere: no panic
        let mut seed = 0x1234_5678u32;
        for i in 0..2000 {
            let mut g = record(45, 1, FRH_IN_USE, 0, &attrs, rs);
            for _ in 0..(i % 40) {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let pos = (seed >> 8) as usize % rs;
                g[pos] = (seed >> 24) as u8;
            }
            let mut out = ChunkOut::default();
            parse_record(&mut g, 45, &mut rec, &mut out);
            let _ = attributes(&g).count();
        }
    }

    /// A small volume: fragmented MFT (optionally continued through an attribute list), a few
    /// folders, hard links, an extension record, stale and torn records, hidden metadata.
    fn small_volume(with_attribute_list: bool) -> (MemSource, Geometry) {
        let (rs, bpc) = (1024usize, 4096u64);
        let per_cluster = bpc as usize / rs;
        let n_records = 64usize;
        let clusters = (n_records / per_cluster) as u64; // 16
        let (lcn_a, len_a, lcn_b) = (100u64, 6u64, 40u64);
        let len_b = clusters - len_a;
        let dir = FRH_IN_USE | FRH_DIRECTORY;
        let mut recs: Vec<Vec<u8>> = (0..n_records).map(|i| record(i as u32, 1, 0, 0, &[], rs)).collect();
        let full = encode_runs(&[(len_a, Some(lcn_a)), (len_b, Some(lcn_b))]);
        recs[0] = if with_attribute_list {
            // Record 0 maps the first run only; record 17 maps the second
            let mut list = Vec::new();
            for (vcn, rec) in [(0u64, 0u64), (len_a, 17)] {
                let mut e = vec![0u8; 0x20];
                put32(&mut e, 0, AT_DATA);
                put16(&mut e, 4, 0x20);
                e[7] = 0x1A;
                put64(&mut e, 8, vcn);
                put64(&mut e, 0x10, mref(rec, 1));
                list.extend(e);
            }
            let first = encode_runs(&[(len_a, Some(lcn_a))]);
            record(0, 1, FRH_IN_USE, 0, &[
                std_info(1, 1, 6),
                resident(AT_ATTRIBUTE_LIST, "", &list),
                file_name(mref(5, 5), "$MFT", 3),
                nonresident(AT_DATA, "", 0, len_a - 1, &first, clusters * bpc),
            ], rs)
        } else {
            record(0, 1, FRH_IN_USE, 0, &[
                std_info(1, 1, 6),
                file_name(mref(5, 5), "$MFT", 3),
                nonresident(AT_DATA, "", 0, clusters - 1, &full, clusters * bpc),
            ], rs)
        };
        recs[5] = record(5, 5, dir, 0, &[std_info(1, 1, 6), file_name(mref(5, 5), ".", 3)], rs);
        recs[11] = record(11, 11, dir, 0, &[std_info(1, 1, 6), file_name(mref(5, 5), "$Extend", 3)], rs);
        recs[16] = record(16, 1, dir, 0, &[std_info_sec(1, 1, 0x10, 0x113), file_name(mref(5, 5), "Windows", 1)], rs);
        if with_attribute_list {
            let second = encode_runs(&[(len_b, Some(lcn_b))]);
            recs[17] = record(17, 1, FRH_IN_USE, mref(0, 1), &[nonresident(AT_DATA, "", len_a, clusters - 1, &second, 0)], rs);
        }
        recs[18] = record(18, 2, FRH_IN_USE, 0, &[
            std_info_sec(100, 200, 0x20, 0x2A7),
            file_name(mref(5, 5), "B~1.TXT", NS_DOS),
            file_name(mref(5, 5), "b.txt", 1),
            resident(AT_DATA, "", &[1; 10]),
        ], rs);
        recs[19] = record(19, 1, FRH_IN_USE, 0, &[
            std_info(300, 400, 0),
            file_name(mref(5, 5), "A.txt", 3),
            nonresident(AT_DATA, "", 0, 30, &encode_runs(&[(31, Some(5000))]), 123_456),
            resident(AT_DATA, "Zone.Identifier", &[b'z'; 26]),
        ], rs);
        recs[20] = record(20, 1, dir, 0, &[std_info(1, 1, 0x10 | ATTR_REPARSE_POINT), file_name(mref(5, 5), "Junction", 1)], rs);
        recs[21] = record(21, 4, dir, 0, &[std_info(1, 1, 0x10), file_name(mref(16, 1), "system32", 1)], rs);
        recs[22] = record(22, 1, FRH_IN_USE, 0, &[
            std_info(500, 600, 0x20),
            file_name(mref(21, 4), "kernel32.dll", 1),
            file_name(mref(16, 1), "k32.dll", 1),
            resident(AT_DATA, "", &[0; 100]),
        ], rs);
        recs[23] = record(23, 1, FRH_IN_USE, mref(24, 6), &[file_name(mref(16, 1), "big.bin", 1), nonresident(AT_DATA, "", 0, 0, &encode_runs(&[(1, Some(77))]), 999)], rs);
        recs[24] = record(24, 6, FRH_IN_USE, 0, &[std_info(700, 800, 0x20)], rs);
        recs[25] = record(25, 1, 0, 0, &[std_info(1, 1, 0x20), file_name(mref(5, 5), "deleted.txt", 1)], rs);
        recs[26] = record(26, 1, FRH_IN_USE, 0, &[std_info(1, 1, 0x20), file_name(mref(5, 5), "torn.txt", 1)], rs);
        recs[26][510] ^= 0x55;
        recs[27] = record(27, 1, FRH_IN_USE, 0, &[std_info(1, 1, 0x20), file_name(mref(16, 9), "stale.txt", 1)], rs);
        recs[28] = record(28, 1, FRH_IN_USE, 0, &[std_info(1, 1, 0x20), file_name(mref(11, 11), "$UsnJrnl", 1)], rs);
        recs[29] = record(29, 1, dir, 0, &[std_info(1, 1, 0x10), file_name(mref(5, 5), "Empty", 1)], rs);
        recs[30] = record(30, 1, dir, 0, &[std_info(1, 1, 0x10), file_name(mref(5, 5), "excluded", 1)], rs);
        recs[31] = record(31, 1, FRH_IN_USE, 0, &[std_info(1, 1, 0x20), file_name(mref(30, 1), "inside.txt", 1)], rs);
        recs[32] = record(32, 1, FRH_IN_USE, 0, &[std_info(1, 1, 0x20), file_name(mref(5, 5), "été.txt", 1)], rs);
        recs[33] = record(33, 1, FRH_IN_USE, 0, &[std_info(1, 1, 0x20), file_name(mref(5, 5), "Z.txt", 1)], rs);
        // Garbage that is not a record
        recs[34] = vec![0xAB; rs];
        let reparse = |tag: u32| {
            let mut v = vec![0u8; 16];
            v[..4].copy_from_slice(&tag.to_le_bytes());
            resident(AT_REPARSE_POINT, "", &v)
        };
        let wof_attr = 0x20 | ATTR_SPARSE_FILE | ATTR_REPARSE_POINT;
        recs[35] = record(35, 1, FRH_IN_USE, 0, &[
            std_info(1, 1, wof_attr),
            file_name(mref(5, 5), "packed.pak", 1),
            resident(AT_DATA, "", &[0; 8]),
            resident(AT_DATA, WOF_STREAM, &[1; 5]),
            reparse(IO_REPARSE_TAG_WOF),
        ], rs);
        recs[36] = record(36, 1, FRH_IN_USE, 0, &[std_info(1, 1, wof_attr), file_name(mref(5, 5), "split.pak", 1)], rs);
        recs[37] = record(37, 1, FRH_IN_USE, mref(36, 1), &[resident(AT_DATA, WOF_STREAM, &[1; 5]), reparse(IO_REPARSE_TAG_WOF)], rs);
        recs[38] = record(38, 1, FRH_IN_USE, 0, &[
            std_info(1, 1, 0x20 | ATTR_REPARSE_POINT),
            file_name(mref(5, 5), "link.txt", 1),
            resident(AT_DATA, WOF_STREAM, &[1; 5]),
            reparse(0xA000_000C),
        ], rs);

        let mut image = vec![0u8; ((lcn_a + len_a).max(lcn_b + len_b) * bpc) as usize];
        for (i, r) in recs.iter().enumerate() {
            let vcn = (i / per_cluster) as u64;
            let lcn = if vcn < len_a { lcn_a + vcn } else { lcn_b + vcn - len_a };
            let at = (lcn * bpc) as usize + (i % per_cluster) * rs;
            image[at..at + rs].copy_from_slice(r);
        }
        let geo = Geometry {
            bytes_per_sector: 512,
            bytes_per_cluster: bpc as u32,
            record_size: rs as u32,
            mft_start_lcn: lcn_a,
            mft_valid_length: (n_records * rs) as u64,
        };
        (MemSource(image), geo)
    }

    fn collect(vol: &MftVolume, root: &str, exclude: &[String]) -> (RootOutcome, Vec<DirRecord>) {
        let progress = ScanProgress::new();
        let mut out = Vec::new();
        let r = vol.emit_root(root, exclude, &progress, &|| false, &mut |d| out.push(d));
        (r, out)
    }

    #[test]
    fn small_volume_end_to_end() {
        for with_list in [false, true] {
            let (src, geo) = small_volume(with_list);
            let vol = load(&src, &geo, 3, &|| false, &|_, _| {}).unwrap();
            assert_eq!(vol.recs.len(), 64);
            assert_eq!(vol.torn, 1);
            let (outcome, recs) = collect(&vol, "X:\\", &["X:\\excluded".to_string()]);
            assert_eq!(outcome, RootOutcome::Emitted);
            let paths: Vec<&str> = recs.iter().map(|r| r.path.as_str()).collect();
            assert_eq!(paths, vec!["X:\\", "X:\\Empty", "X:\\Junction", "X:\\Windows", "X:\\Windows\\system32"]);
            let files = |i: usize| recs[i].files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>();
            // 'é' folds to 'É' (U+00C9), after 'Z'
            assert_eq!(files(0), vec!["A.txt", "b.txt", "link.txt", "packed.pak", "split.pak", "Z.txt", "été.txt"]);
            let root_file = |n: &str| recs[0].files.iter().find(|f| f.name == n).unwrap();
            // WOF files look like plain files, without their compressed-data stream
            for n in ["packed.pak", "split.pak"] {
                assert_eq!((root_file(n).attr, root_file(n).streams.len()), (0x20, 0), "{n}");
            }
            // Other reparse points keep their attribute, and a stream of that name is shown
            assert_eq!(root_file("link.txt").attr, 0x20 | ATTR_REPARSE_POINT);
            assert_eq!(root_file("link.txt").streams, vec![(WOF_STREAM.to_string(), 5)]);
            assert_eq!(files(1), Vec::<&str>::new());
            assert!(recs[2].reparse && recs[2].files.is_empty());
            assert_eq!(files(3), vec!["big.bin", "k32.dll"]);
            assert_eq!(files(4), vec!["kernel32.dll"]);
            let a = &recs[0].files[0];
            assert_eq!((a.size, a.ctime, a.mtime, a.attr), (123_456, 300, 400, ATTR_NORMAL));
            assert_eq!(a.streams, vec![("Zone.Identifier".to_string(), 26)]);
            assert_eq!((recs[0].files[1].size, recs[0].files[1].attr, recs[0].files[1].sec), (10, 0x20, 0x2A7));
            assert_eq!((recs[0].files[0].sec, recs[3].sec), (0, 0x113));
            assert_eq!((recs[3].files[0].size, recs[3].files[0].mtime), (999, 800));
            assert_eq!(recs[3].files[1].mtime, recs[4].files[0].mtime);

            // Subfolder roots, missing roots, files, reparse points on the way
            let (_, sub) = collect(&vol, "X:\\windows", &[]);
            assert_eq!(sub.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(), vec!["X:\\windows", "X:\\windows\\system32"]);
            let (_, missing) = collect(&vol, "X:\\Nothing\\here", &[]);
            assert!(missing.len() == 1 && !missing[0].denied && missing[0].files.is_empty());
            let (_, file) = collect(&vol, "X:\\b.txt", &[]);
            assert!(file.len() == 1 && file[0].denied);
            assert_eq!(collect(&vol, "X:\\Junction\\x", &[]).0, RootOutcome::NeedsWalk);
            assert_eq!(collect(&vol, "X:\\Junction", &[]).0, RootOutcome::NeedsWalk);
        }
    }

    #[test]
    fn damaged_tables_are_rejected() {
        let (mut src, geo) = small_volume(false);
        // Wrong start: the records found do not know themselves
        let shifted = Geometry { mft_start_lcn: geo.mft_start_lcn + 1, ..geo };
        assert!(load(&src, &shifted, 1, &|| false, &|_, _| {}).is_err());
        // Damaged record 0
        let at = (geo.mft_start_lcn * geo.bytes_per_cluster as u64) as usize;
        src.0[at + 1022] ^= 1;
        assert!(load(&src, &geo, 1, &|| false, &|_, _| {}).is_err());
        // Odd geometry
        let odd = Geometry { record_size: 1000, ..geo };
        assert!(load(&src, &odd, 1, &|| false, &|_, _| {}).is_err());
    }

    /// Encodes a real directory walk as an NTFS master file table image (split in three
    /// fragments), reads it back through the unbuffered file path and checks that the folders come
    /// out exactly as the walk produced them. Run with:
    /// cargo test --release -- --ignored --nocapture   (DS_SYNTH_ROOT=C:\ for the whole drive)
    #[test]
    #[ignore]
    fn synthetic_mft_matches_walk() {
        use std::io::Write;
        use std::time::Instant;
        let root = std::env::var("DS_SYNTH_ROOT").unwrap_or_else(|_| r"C:\Windows".to_string());
        let scratch = std::env::var("DS_SYNTH_DIR").unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().into_owned());

        // 1. Walk, excluding the third subfolder of the root to exercise exclusions
        let progress = ScanProgress::new();
        let mut walk: Vec<DirRecord> = Vec::new();
        let t = Instant::now();
        super::super::files::scan_files_with(std::slice::from_ref(&root), &[], false, 16, &progress, &mut |d| walk.push(d));
        let walk_time = t.elapsed();
        let exclude: Vec<String> = walk
            .iter()
            .filter(|d| crate::model::path_parent(&d.path) == root.trim_end_matches('\\') || crate::model::path_parent(&d.path) == root)
            .nth(2)
            .map(|d| vec![d.path.clone()])
            .unwrap_or_default();
        let expected: Vec<&DirRecord> = walk
            .iter()
            .filter(|d| !exclude.iter().any(|e| crate::model::is_under(&d.path, e)))
            .collect();

        // 2. Record numbers
        let sector = {
            let w = win::wide(&scratch[..3]);
            let (mut spc, mut bps, mut fc, mut tc) = (0u32, 0u32, 0u32, 0u32);
            unsafe { windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceW(w.as_ptr(), &mut spc, &mut bps, &mut fc, &mut tc) };
            bps.max(512)
        };
        let rs: usize = if sector <= 1024 { 1024 } else { sector as usize };
        let bpc: u64 = 4096.max(rs as u64);
        let mut dir_rec: std::collections::HashMap<String, (u64, u16)> = std::collections::HashMap::new();
        enum Item<'a> {
            Dir { parent: (u64, u16), name: &'a str, reparse: bool, seq: u16 },
            File { parent: (u64, u16), f: &'a FileEntry, seq: u16, n: usize },
            Ghost,
        }
        fn alloc<'a>(items: &mut Vec<Item<'a>>, it: Item<'a>) -> (u64, u16) {
            // Every 300th slot is an unused record (a deleted file)
            if (16 + items.len()).is_multiple_of(300) {
                items.push(Item::Ghost);
            }
            let seq = match &it {
                Item::Dir { seq, .. } | Item::File { seq, .. } => *seq,
                Item::Ghost => 0,
            };
            items.push(it);
            ((16 + items.len() - 1) as u64, seq)
        }
        let mut items: Vec<Item> = Vec::new();
        // The root and its ancestors
        let mut parent = (5u64, 5u16);
        for comp in root[3..].split('\\').filter(|c| !c.is_empty()) {
            parent = alloc(&mut items, Item::Dir { parent, name: comp, reparse: false, seq: 1 });
        }
        dir_rec.insert(root.to_uppercase(), parent);
        // Folders in walk order (parents first), then files
        for d in walk.iter().skip(1) {
            let p = *dir_rec.get(&crate::model::path_parent(&d.path).to_uppercase()).expect("parent before child");
            let name = crate::model::path_file_name(&d.path);
            let seq = (d.path.len() % 5 + 1) as u16;
            let r = alloc(&mut items, Item::Dir { parent: p, name, reparse: d.reparse, seq });
            dir_rec.insert(d.path.to_uppercase(), r);
        }
        let mut file_count = 0usize;
        for d in &walk {
            let p = dir_rec[&d.path.to_uppercase()];
            for f in &d.files {
                file_count += 1;
                alloc(&mut items, Item::File { parent: p, f, seq: (file_count % 7 + 1) as u16, n: file_count });
            }
        }
        let n_records = (16 + items.len() + 200).div_ceil(bpc as usize / rs * 3) * (bpc as usize / rs * 3);
        println!("walk: {} folders, {} files in {:.2?}; image: {} records of {} bytes", walk.len(), file_count, walk_time, n_records, rs);

        // 3. Encode
        let t = Instant::now();
        let mut mft = vec![0u8; n_records * rs];
        let clusters = (n_records * rs) as u64 / bpc;
        let third = clusters / 3;
        let runs = [(third, 64u64), (third, 64 + third + 37), (clusters - 2 * third, 64 + 2 * third + 100)];
        let put = |mft: &mut Vec<u8>, r: usize, b: Vec<u8>| mft[r * rs..(r + 1) * rs].copy_from_slice(&b);
        let runlist = encode_runs(&runs.iter().map(|&(l, c)| (l, Some(c))).collect::<Vec<_>>());
        put(&mut mft, 0, record(0, 1, FRH_IN_USE, 0, &[std_info(1, 1, 6), file_name(mref(5, 5), "$MFT", 3), nonresident(AT_DATA, "", 0, clusters - 1, &runlist, (n_records * rs) as u64)], rs));
        put(&mut mft, 5, record(5, 5, FRH_IN_USE | FRH_DIRECTORY, 0, &[std_info(1, 1, 6), file_name(mref(5, 5), ".", 3)], rs));
        put(&mut mft, 11, record(11, 11, FRH_IN_USE | FRH_DIRECTORY, 0, &[std_info(1, 1, 6), file_name(mref(5, 5), "$Extend", 3)], rs));
        for r in (1..16).filter(|r| *r != 5 && *r != 11) {
            put(&mut mft, r, record(r as u32, r as u16, FRH_IN_USE, 0, &[std_info(1, 1, 6), file_name(mref(5, 5), &format!("$Meta{}", r), 3)], rs));
        }
        let mut streams_expected = 0usize;
        let mut ext_slot = n_records - 200;
        for (r, it) in (16usize..).zip(&items) {
            let rec = match it {
                Item::Ghost => record(r as u32, 3, 0, 0, &[std_info(1, 1, 0x20), file_name(mref(5, 5), "ghost.txt", 1)], rs),
                Item::Dir { parent, name, reparse, seq } => {
                    let attr = if *reparse { 0x10 | ATTR_REPARSE_POINT } else { 0x10 };
                    record(r as u32, *seq, FRH_IN_USE | FRH_DIRECTORY, 0, &[std_info(1, 1, attr), file_name(mref(parent.0, parent.1), name, 1)], rs)
                }
                Item::File { parent, f, seq, n } => {
                    let attr = if f.attr == ATTR_NORMAL { 0 } else { f.attr };
                    let si = std_info(f.ctime, f.mtime, attr);
                    let fname = file_name(mref(parent.0, parent.1), &f.name, if n % 3 == 0 { 3 } else { 1 });
                    let data = if f.size <= 200 {
                        resident(AT_DATA, "", &vec![0u8; f.size as usize])
                    } else {
                        nonresident(AT_DATA, "", 0, f.size.div_ceil(4096).max(1) - 1, &encode_runs(&[(f.size.div_ceil(4096).max(1), Some(1000))]), f.size)
                    };
                    let mut attrs = vec![si];
                    if n % 1000 == 1 && ext_slot < n_records {
                        // Name in an extension record
                        put(&mut mft, ext_slot, record(ext_slot as u32, 1, FRH_IN_USE, mref(r as u64, *seq), std::slice::from_ref(&fname), rs));
                        ext_slot += 1;
                    } else {
                        attrs.push(fname);
                    }
                    if n % 7 == 0 && f.name.chars().count() > 12 {
                        attrs.push(file_name(mref(parent.0, parent.1), "LONGNA~1.TXT", NS_DOS));
                    }
                    if n % 997 == 5 && ext_slot < n_records {
                        // Data size in an extension record
                        put(&mut mft, ext_slot, record(ext_slot as u32, 1, FRH_IN_USE, mref(r as u64, *seq), std::slice::from_ref(&data), rs));
                        ext_slot += 1;
                    } else {
                        attrs.push(data);
                    }
                    if n % 500 == 0 {
                        attrs.push(resident(AT_DATA, "Zone.Identifier", &[b'z'; 26]));
                        streams_expected += 1;
                    }
                    record(r as u32, *seq, FRH_IN_USE, 0, &attrs, rs)
                }
            };
            put(&mut mft, r, rec);
        }
        // 4. Image file: zeros, then the three fragments at their clusters
        let image = format!("{}\\deltascope-mft-test-{}.bin", scratch.trim_end_matches('\\'), std::process::id());
        {
            let mut w = std::io::BufWriter::with_capacity(8 << 20, std::fs::File::create(&image).unwrap());
            let mut pos = 0u64;
            let mut vcn = 0u64;
            for &(len, lcn) in &runs {
                let zeros = vec![0u8; ((lcn - pos) * bpc) as usize];
                w.write_all(&zeros).unwrap();
                let a = (vcn * bpc) as usize;
                w.write_all(&mft[a..a + (len * bpc) as usize]).unwrap();
                pos = lcn + len;
                vcn += len;
            }
            w.write_all(&vec![0u8; 8 << 20]).unwrap();
        }
        drop(mft);
        println!("encode + write: {:.2?}", t.elapsed());

        // 5. Read back with the real unbuffered reader and compare
        let geo = Geometry {
            bytes_per_sector: sector,
            bytes_per_cluster: bpc as u32,
            record_size: rs as u32,
            mft_start_lcn: 64,
            mft_valid_length: (n_records * rs) as u64,
        };
        // Optional: time other reader counts first (DS_SYNTH_READERS=1,4,8,16)
        if let Ok(list) = std::env::var("DS_SYNTH_READERS") {
            for n in list.split(',').filter_map(|s| s.trim().parse::<usize>().ok()) {
                let t = Instant::now();
                let v = load(&PathSource::new(&image), &geo, n, &|| false, &|_, _| {});
                println!("load with {n} readers: {:.2?} ({} records)", t.elapsed(), v.map(|v| v.recs.len()).unwrap_or(0));
            }
        }
        let t = Instant::now();
        let vol = load(&PathSource::new(&image), &geo, 4, &|| false, &|_, _| {});
        let load_time = t.elapsed();
        let _ = std::fs::remove_file(&image);
        let vol = vol.unwrap();
        let t = Instant::now();
        let mut got: Vec<DirRecord> = Vec::new();
        let progress = ScanProgress::new();
        let outcome = vol.emit_root(&root, &exclude, &progress, &|| false, &mut |d| got.push(d));
        let emit_time = t.elapsed();
        println!("load (read + decode {} records): {:.2?}, emit: {:.2?}, torn: {}", vol.recs.len(), load_time, emit_time, vol.torn);
        assert_eq!(outcome, RootOutcome::Emitted);
        assert_eq!(got.len(), expected.len(), "folder count");
        let mut streams = 0usize;
        for (g, e) in got.iter().zip(&expected) {
            assert_eq!(g.path, e.path);
            assert_eq!(g.reparse, e.reparse, "{}", e.path);
            if e.denied {
                // Nothing of it was seen by the walk, so the image holds no entries for it either
                assert!(g.files.is_empty(), "{}", e.path);
                continue;
            }
            assert_eq!(g.files.len(), e.files.len(), "files of {}", e.path);
            for (a, b) in g.files.iter().zip(&e.files) {
                assert_eq!((&a.name, a.size, a.mtime, a.ctime, a.attr), (&b.name, b.size, b.mtime, b.ctime, b.attr), "in {}", e.path);
                streams += a.streams.len();
            }
        }
        assert_eq!(streams, streams_expected);
        println!("OK: {} folders and {} files identical ({} excluded: {:?})", got.len(), got.iter().map(|d| d.files.len()).sum::<usize>(), walk.len() - expected.len(), exclude);
    }

    /// Run as administrator. The file IDs and folder attributes read from the master file table
    /// must be the ones a directory walk reads, so that snapshots taken either way recognize the
    /// same files and folders. DS_IDS_ROOT picks the folder (default: the Windows folder).
    #[test]
    #[ignore]
    fn admin_ids_match_walk() {
        use std::collections::HashMap;
        let root = std::env::var("DS_IDS_ROOT").unwrap_or_else(|_| win::windows_dir().to_string());
        let progress = ScanProgress::new();
        let t = std::time::Instant::now();
        let mut walk: Vec<DirRecord> = Vec::new();
        super::super::files::scan_files_with(std::slice::from_ref(&root), &[], false, 16, &progress, &mut |d| walk.push(d));
        let walk_time = t.elapsed();
        let t = std::time::Instant::now();
        let letter = root.chars().next().unwrap();
        let vol = read_volume(letter, &progress, &|| false).expect("reading the master file table needs administrator rights");
        let mut table: Vec<DirRecord> = Vec::new();
        assert_eq!(vol.emit_root(&root, &[], &progress, &|| false, &mut |d| table.push(d)), RootOutcome::Emitted);
        println!("{}: walk {:.2?}, master file table {:.2?}", root, walk_time, t.elapsed());
        let by_path: HashMap<String, &DirRecord> = table.iter().map(|d| (d.path.to_uppercase(), d)).collect();
        let (mut dirs, mut files, mut no_id) = (0usize, 0usize, 0usize);
        let (mut bad_dir_ids, mut bad_attrs, mut bad_dates, mut bad_files) = (0usize, 0usize, 0usize, 0usize);
        for (i, w) in walk.iter().enumerate().filter(|(_, w)| !w.denied) {
            let Some(m) = by_path.get(&w.path.to_uppercase()).filter(|m| !m.denied) else { continue };
            // The walk does not read the root folder's own ID, attributes and dates (left unknown).
            if i > 0 {
                dirs += 1;
                no_id += (w.id == 0) as usize;
                if w.id != m.id {
                    bad_dir_ids += 1;
                    if bad_dir_ids <= 5 {
                        println!("folder ID {}: walk {:#x}, table {:#x}", w.path, w.id, m.id);
                    }
                }
                if w.attr & 7 != m.attr & 7 {
                    bad_attrs += 1;
                    if bad_attrs <= 5 {
                        println!("folder attributes {}: walk {:#x}, table {:#x}", w.path, w.attr, m.attr);
                    }
                }
                bad_dates += ((w.ctime, w.mtime) != (m.ctime, m.mtime)) as usize;
            }
            let in_table: HashMap<String, &FileEntry> = m.files.iter().map(|f| (f.name.to_uppercase(), f)).collect();
            for f in &w.files {
                let Some(g) = in_table.get(&f.name.to_uppercase()) else { continue };
                files += 1;
                no_id += (f.id == 0) as usize;
                if f.id != g.id {
                    bad_files += 1;
                    if bad_files <= 5 {
                        println!("file ID {}\\{}: walk {:#x}, table {:#x}", w.path, f.name, f.id, g.id);
                    }
                }
            }
        }
        println!(
            "compared {} folders and {} files. Different: {} folder IDs, {} folder attributes, {} file IDs. \
             Folder dates differ for {} (the walk reads them from the parent's listing). Without an ID: {}",
            dirs, files, bad_dir_ids, bad_attrs, bad_files, bad_dates, no_id
        );
        assert!(files > 1000, "too few files compared");
        assert_eq!(no_id, 0, "the walk read no ID for some entries");
        // A file replaced between the two reads gets a new ID: a handful is allowed.
        assert!(bad_files * 1000 <= files && bad_dir_ids * 1000 <= dirs.max(1000), "IDs differ");
        assert!(bad_attrs * 1000 <= dirs.max(1000), "folder attributes differ");
    }

    /// What can be checked on the real C: volume without administrator rights.
    #[test]
    #[ignore]
    fn volume_queries() {
        println!("C: local NTFS: {}", is_local_ntfs('C'));
        let progress = ScanProgress::new();
        match read_volume('C', &progress, &|| false) {
            Ok(v) => println!("read_volume: {} records, torn {}", v.recs.len(), v.torn),
            Err(e) => println!("read_volume error: {}", e),
        }
        // A volume handle without read access still answers some queries
        let path = win::wide(r"\\.\C:");
        let h = unsafe {
            CreateFileW(path.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut())
        };
        assert!(h != INVALID_HANDLE_VALUE, "{}", win::error_message(win::last_error()));
        let h = Handle(h);
        match volume_data(h.0) {
            Ok(vd) => println!(
                "volume data: sector {} cluster {} record {} mft lcn {} valid {}",
                vd.BytesPerSector, vd.BytesPerCluster, vd.BytesPerFileRecordSegment, vd.MftStartLcn, vd.MftValidDataLength
            ),
            Err(e) => println!("volume data error: {}", e),
        }
        println!("journal: {:?}", crate::usn::position('C'));
        println!("seek penalty: {:?}", incurs_seek_penalty(h.0));

        // Timings: the whole read, the table alone with other reader counts, the folder tree
        let t = std::time::Instant::now();
        let vol = read_volume('C', &progress, &|| false);
        println!("read_volume again: {:.2?}", t.elapsed());
        let src = PathSource::new(r"\\.\C:");
        match src.open_handle().and_then(|h| volume_data(h.0)) {
            Ok(vd) => {
                let geo = Geometry {
                    bytes_per_sector: vd.BytesPerSector,
                    bytes_per_cluster: vd.BytesPerCluster,
                    record_size: vd.BytesPerFileRecordSegment,
                    mft_start_lcn: vd.MftStartLcn as u64,
                    mft_valid_length: vd.MftValidDataLength as u64,
                };
                // Fragments of the table: each one splits the reads
                let mut rd = src.open().unwrap();
                let mut rec0 = AlignedBuf::new(geo.record_size as usize);
                rd.read_at(geo.mft_start_lcn * geo.bytes_per_cluster as u64, rec0.bytes()).unwrap();
                assert!(apply_fixups(rec0.bytes()));
                let runs = mft_runs(&mut *rd, &geo, rec0.bytes()).unwrap();
                drop(rd);
                let mut lens: Vec<u64> = runs.iter().map(|r| r.len * geo.bytes_per_cluster as u64).collect();
                lens.sort_unstable();
                println!(
                    "table: {} MB in {} fragments, smallest {} KB, median {} KB, largest {} MB",
                    lens.iter().sum::<u64>() >> 20,
                    lens.len(),
                    lens[0] >> 10,
                    lens[lens.len() / 2] >> 10,
                    lens[lens.len() - 1] >> 20
                );
                for n in [1, 2, 4, 8, 16, 32, 4] {
                    let t = std::time::Instant::now();
                    let r = load(&src, &geo, n, &|| false, &|_, _| {});
                    println!("load with {n} readers: {:.2?} ({} records)", t.elapsed(), r.map(|v| v.recs.len()).unwrap_or(0));
                }
            }
            Err(e) => println!("volume data error: {}", e),
        }
        if let Ok(v) = vol {
            let t = std::time::Instant::now();
            let mut files = 0usize;
            v.emit_root("C:\\", &[], &progress, &|| false, &mut |d| files += d.files.len());
            println!("emit C:\\: {} files in {:.2?}", files, t.elapsed());
        }
    }

    #[test]
    fn attributes_as_windows_shows_them() {
        assert_eq!(win_attributes(0), ATTR_NORMAL);
        assert_eq!(win_attributes(0x1000_0000), ATTR_NORMAL);
        assert_eq!(win_attributes(0x21), 0x21);
        assert_eq!(win_attributes(0x420), 0x420);
        assert_eq!(drive_letter("c:\\x"), Some('C'));
        assert_eq!(drive_letter("C:"), Some('C'));
        assert_eq!(drive_letter("\\\\srv\\c$"), None);
    }
}
