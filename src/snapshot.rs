//! Snapshot file format (.dsnap, version 6; versions 2 to 5 are still read).
//!
//! Layout:
//!   "DSNAP" + version byte
//!   u32 header length + header (uncompressed)
//!   three sections (0 = folders and files, 1 = registry keys, 2 = system items), each:
//!     u64 byte length + chunks; chunk = u32 raw length + u32 compressed length + LZ4 block;
//!     a chunk with raw length 0 ends the section.
//!   since 2.3, a fourth section: the files each volume's change journal knew to be written
//!     (older versions ignore it, as they ignore the end of the header they do not know);
//!   since 2.4, a fifth section: the signatures, hashes and versions of the programs that the
//!     system items start or load;
//!   since 1.5.0 (version 6), a sixth section: the owners and access lists (security descriptors)
//!     the snapshot saw, once per volume and once for the registry, in SDDL, with the names of the
//!     accounts they give by SID.
//! Records: tag byte (1 = record, 0 = end), LEB128 integers, length-prefixed UTF-8 strings.
//! Paths are prefix-compressed against the previous path of the same section; an encoder that
//! starts empty always writes a full path, so independently encoded blobs can be concatenated.
//! Version 3 adds each folder's own attributes, times and file ID, and the file ID of every file
//! (as a difference from the previous ID of the folder: IDs of one folder are often close).
//! Version 4 adds how far each file's creation date was set back (master file table only) and
//! the time each registry key last changed, in seconds.
//! Version 5 has the layout of version 4: DeltaScope writes it since 1.0.0. Versions 2 to 4 come
//! from the development versions numbered 2.0 to 2.5 that came before, whose numbers rank below
//! 1.0.0 (`SnapshotHeader::pre_release`).
//! Version 6 (1.5.0) adds the NTFS security ID of each folder and file (master file table only,
//! each file's as a difference from the previous one of its folder), the number of each registry
//! key's security descriptor in the sixth section, and, at the end of the header, which root is
//! the EFI system partition. DeltaScope 1.4 and older refuse version 6 files.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};

use crate::model::{
    fnv64, DirRecord, FileEntry, JournalWrite, JournalWrites, ProgramFacts, RegKeyRecord, RegValue, SecurityTable, ShadowCopy,
    SnapshotHeader, SysItem, VolumeJournal,
};

/// FILETIME ticks per second.
const TICKS: u64 = 10_000_000;

const MAGIC: &[u8; 5] = b"DSNAP";
pub const VERSION: u8 = 6;
/// Oldest version still read.
const MIN_VERSION: u8 = 2;
/// First version written since 1.0.0: older files come from the development versions.
const RELEASE_VERSION: u8 = 5;
const CHUNK_RAW: usize = 1 << 20;
const TAG_END: u8 = 0;
const TAG_RECORD: u8 = 1;

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("damaged snapshot file ({})", what))
}

const ID_INDEX: u64 = (1 << 48) - 1;

/// File ID -> (master file table record number, sequence number).
#[inline]
fn split_id(id: u64) -> (u64, u64) {
    (id & ID_INDEX, id >> 48)
}

#[inline]
fn join_id(index: u64, seq: u64) -> u64 {
    (seq << 48) | (index & ID_INDEX)
}

#[inline]
fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
fn unzigzag(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

fn common_prefix(a: &str, b: &str) -> usize {
    let mut n = a.as_bytes().iter().zip(b.as_bytes()).take_while(|(x, y)| x == y).count();
    while n > 0 && !b.is_char_boundary(n) {
        n -= 1;
    }
    n
}

// ---------------------------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------------------------

/// Record encoder. `buf` holds the encoded bytes.
#[derive(Default)]
pub struct Enc {
    pub buf: Vec<u8>,
    prev: String,
}

impl Enc {
    pub fn new() -> Enc {
        Enc { buf: Vec::with_capacity(64 << 10), prev: String::new() }
    }

    #[inline]
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    #[inline]
    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.buf.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }

    #[inline]
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    fn str(&mut self, s: &str) {
        self.varint(s.len() as u64);
        self.buf.extend_from_slice(s.as_bytes());
    }

    fn path(&mut self, p: &str) {
        let common = common_prefix(&self.prev, p);
        self.varint(common as u64);
        self.str(&p[common..]);
        self.prev.clear();
        self.prev.push_str(p);
    }

    pub fn dir(&mut self, d: &DirRecord) {
        self.u8(TAG_RECORD);
        self.path(&d.path);
        self.u8((d.denied as u8) | ((d.reparse as u8) << 1));
        self.varint(d.attr as u64);
        self.u64(d.ctime);
        self.u64(d.mtime);
        let (mut prev, seq) = split_id(d.id);
        self.varint(prev);
        self.varint(seq);
        self.varint(d.sec as u64);
        self.varint(d.files.len() as u64);
        let mut prev_sec = d.sec;
        for f in &d.files {
            self.str(&f.name);
            self.varint(f.size);
            self.u64(f.mtime);
            self.u64(f.ctime);
            self.varint(f.attr as u64);
            self.varint(f.backdated as u64);
            self.varint(f.streams.len() as u64);
            for (n, s) in &f.streams {
                self.str(n);
                self.varint(*s);
            }
            let (index, seq) = split_id(f.id);
            self.varint(zigzag(index as i64 - prev as i64));
            self.varint(seq);
            prev = index;
            self.varint(zigzag(f.sec as i64 - prev_sec as i64));
            prev_sec = f.sec;
        }
    }

    pub fn key(&mut self, k: &RegKeyRecord) {
        self.u8(TAG_RECORD);
        self.path(&k.path);
        self.u8(k.denied as u8);
        self.varint(k.mtime / TICKS);
        self.varint(k.sec as u64);
        self.varint(k.values.len() as u64);
        for v in &k.values {
            self.str(&v.name);
            self.varint(v.vtype as u64);
            self.varint(v.len as u64);
            match &v.data {
                Some(d) => {
                    self.u8(1);
                    self.varint(d.len() as u64);
                    self.buf.extend_from_slice(d);
                }
                None => {
                    self.u8(0);
                    self.u64(v.hash);
                }
            }
        }
    }

    pub fn sys(&mut self, it: &SysItem) {
        self.u8(TAG_RECORD);
        self.str(&it.category);
        self.str(&it.key);
        self.u8(it.noise as u8);
        self.varint(it.props.len() as u64);
        for (k, v) in &it.props {
            self.str(k);
            self.str(v);
        }
    }

    pub fn program(&mut self, f: &ProgramFacts) {
        self.u8(TAG_RECORD);
        self.str(&f.path);
        let flags = f.found as u8
            | (f.signed as u8) << 1
            | (f.valid as u8) << 2
            | (f.catalog as u8) << 3
            | (f.untrusted as u8) << 4
            | (f.sha256.is_some() as u8) << 5
            | (f.authentihash.is_some() as u8) << 6;
        self.u8(flags);
        self.str(&f.signer);
        self.str(&f.sig_text);
        self.varint(f.size);
        for h in [&f.sha256, &f.authentihash].into_iter().flatten() {
            self.buf.extend_from_slice(h);
        }
        self.varint(f.info.len() as u64);
        for (k, v) in &f.info {
            self.str(k);
            self.str(v);
        }
    }

    pub fn security(&mut self, t: &SecurityTable) {
        self.u8(TAG_RECORD);
        self.str(&t.scope);
        self.varint(t.entries.len() as u64);
        let mut prev = 0u32;
        for (id, sddl) in &t.entries {
            self.varint(zigzag(*id as i64 - prev as i64));
            self.str(sddl);
            prev = *id;
        }
        self.varint(t.names.len() as u64);
        for (sid, name) in &t.names {
            self.str(sid);
            self.str(name);
        }
    }

    pub fn journal(&mut self, j: &JournalWrites) {
        self.u8(TAG_RECORD);
        self.str(&j.volume);
        self.u64(j.journal_id);
        self.u64(j.first_usn as u64);
        self.varint(j.writes.len() as u64);
        // Sorted by ID: each value as a difference from the previous one
        let (mut id, mut usn, mut time) = (0u64, j.first_usn, 0u64);
        for w in &j.writes {
            self.varint(w.id.wrapping_sub(id));
            self.varint(zigzag(w.usn.wrapping_sub(usn)));
            self.varint(zigzag((w.time as i64).wrapping_sub(time as i64)));
            self.u8(w.dates_set as u8);
            (id, usn, time) = (w.id, w.usn, w.time);
        }
    }

    /// Takes the encoded bytes. The next record is encoded without reference to the previous one.
    pub fn take(&mut self) -> Vec<u8> {
        self.prev.clear();
        std::mem::take(&mut self.buf)
    }
}

/// Writes one section to its own file, compressing it in chunks.
pub struct SectionWriter {
    out: BufWriter<File>,
    enc: Enc,
}

impl SectionWriter {
    pub fn create(path: &str) -> io::Result<SectionWriter> {
        Ok(SectionWriter { out: BufWriter::with_capacity(1 << 20, File::create(path)?), enc: Enc::new() })
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.enc.buf.is_empty() {
            return Ok(());
        }
        let comp = lz4_flex::block::compress(&self.enc.buf);
        self.out.write_all(&(self.enc.buf.len() as u32).to_le_bytes())?;
        self.out.write_all(&(comp.len() as u32).to_le_bytes())?;
        self.out.write_all(&comp)?;
        self.enc.buf.clear();
        Ok(())
    }

    #[inline]
    fn maybe_flush(&mut self) -> io::Result<()> {
        if self.enc.buf.len() >= CHUNK_RAW {
            self.flush_chunk()?;
        }
        Ok(())
    }

    pub fn dir(&mut self, d: &DirRecord) -> io::Result<()> {
        self.enc.dir(d);
        self.maybe_flush()
    }

    /// Only the tests write keys one at a time: the registry scan encodes its own.
    #[cfg(test)]
    pub fn key(&mut self, k: &RegKeyRecord) -> io::Result<()> {
        self.enc.key(k);
        self.maybe_flush()
    }

    pub fn sys(&mut self, it: &SysItem) -> io::Result<()> {
        self.enc.sys(it);
        self.maybe_flush()
    }

    pub fn journal(&mut self, j: &JournalWrites) -> io::Result<()> {
        self.enc.journal(j);
        self.maybe_flush()
    }

    pub fn program(&mut self, f: &ProgramFacts) -> io::Result<()> {
        self.enc.program(f);
        self.maybe_flush()
    }

    pub fn security(&mut self, t: &SecurityTable) -> io::Result<()> {
        self.enc.security(t);
        self.maybe_flush()
    }

    /// Appends records encoded elsewhere (by an encoder that started empty).
    pub fn blob(&mut self, b: &[u8]) -> io::Result<()> {
        self.enc.buf.extend_from_slice(b);
        self.enc.prev.clear();
        self.maybe_flush()
    }

    pub fn finish(mut self) -> io::Result<()> {
        self.enc.u8(TAG_END);
        self.flush_chunk()?;
        self.out.write_all(&[0u8; 8])?;
        self.out.flush()
    }
}

// ---------------------------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------------------------

/// Record decoder over one section, or over raw (uncompressed) records held in memory.
pub struct Dec {
    src: Option<BufReader<File>>,
    buf: Vec<u8>,
    pos: usize,
    prev: String,
    finished: bool,
    /// Format version of the records.
    version: u8,
}

impl Dec {
    fn new(src: BufReader<File>, version: u8) -> Dec {
        Dec { src: Some(src), buf: Vec::new(), pos: 0, prev: String::new(), finished: false, version }
    }

    /// Decodes records produced by `Enc` (no chunks, no compression).
    pub fn from_raw(raw: Vec<u8>) -> Dec {
        Dec { src: None, buf: raw, pos: 0, prev: String::new(), finished: true, version: VERSION }
    }

    /// True when an in-memory decoder has used all its bytes.
    pub fn at_end(&self) -> bool {
        self.src.is_none() && self.pos >= self.buf.len()
    }

    fn next_chunk(&mut self) -> io::Result<bool> {
        if self.finished {
            return Ok(false);
        }
        let Some(src) = self.src.as_mut() else {
            return Ok(false);
        };
        let mut h = [0u8; 8];
        src.read_exact(&mut h)?;
        let raw = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize;
        let comp = u32::from_le_bytes([h[4], h[5], h[6], h[7]]) as usize;
        if raw == 0 {
            self.finished = true;
            return Ok(false);
        }
        if raw > (1 << 31) || comp > (1 << 31) {
            return Err(bad("chunk size"));
        }
        let mut c = vec![0u8; comp];
        src.read_exact(&mut c)?;
        let d = lz4_flex::block::decompress(&c, raw).map_err(|_| bad("compressed data"))?;
        self.buf.drain(..self.pos);
        self.pos = 0;
        self.buf.extend_from_slice(&d);
        Ok(true)
    }

    #[inline]
    fn ensure(&mut self, n: usize) -> io::Result<()> {
        while self.buf.len() - self.pos < n {
            if !self.next_chunk()? {
                return Err(bad("unexpected end"));
            }
        }
        Ok(())
    }

    #[inline]
    fn u8(&mut self) -> io::Result<u8> {
        self.ensure(1)?;
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn varint(&mut self) -> io::Result<u64> {
        let mut v = 0u64;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
            shift += 7;
            if shift > 63 {
                return Err(bad("number"));
            }
        }
    }

    fn u64(&mut self) -> io::Result<u64> {
        self.ensure(8)?;
        let v = u64::from_le_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }

    fn bytes(&mut self, n: usize) -> io::Result<Vec<u8>> {
        if n > (256 << 20) {
            return Err(bad("data length"));
        }
        self.ensure(n)?;
        let v = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(v)
    }

    fn str(&mut self) -> io::Result<String> {
        let n = self.varint()? as usize;
        if n > (64 << 20) {
            return Err(bad("text length"));
        }
        self.ensure(n)?;
        let s = std::str::from_utf8(&self.buf[self.pos..self.pos + n]).map_err(|_| bad("text"))?.to_string();
        self.pos += n;
        Ok(s)
    }

    fn path(&mut self) -> io::Result<String> {
        let common = self.varint()? as usize;
        let suffix = self.str()?;
        if common > self.prev.len() || !self.prev.is_char_boundary(common) {
            return Err(bad("path"));
        }
        let mut p = String::with_capacity(common + suffix.len());
        p.push_str(&self.prev[..common]);
        p.push_str(&suffix);
        self.prev.clear();
        self.prev.push_str(&p);
        Ok(p)
    }

    fn tag(&mut self) -> io::Result<bool> {
        match self.u8()? {
            TAG_END => Ok(false),
            TAG_RECORD => Ok(true),
            _ => Err(bad("record")),
        }
    }

    pub fn next_dir(&mut self) -> io::Result<Option<DirRecord>> {
        if !self.tag()? {
            return Ok(None);
        }
        let path = self.path()?;
        let flags = self.u8()?;
        let mut d = DirRecord { path, denied: flags & 1 != 0, reparse: flags & 2 != 0, ..Default::default() };
        let ids = self.version >= 3;
        let mut prev = 0u64;
        if ids {
            d.attr = self.varint()? as u32;
            d.ctime = self.u64()?;
            d.mtime = self.u64()?;
            prev = self.varint()? & ID_INDEX;
            d.id = join_id(prev, self.varint()?);
        }
        let secs = self.version >= 6;
        if secs {
            d.sec = self.varint()? as u32;
        }
        let mut prev_sec = d.sec;
        let n = self.varint()? as usize;
        if n > 50_000_000 {
            return Err(bad("file count"));
        }
        let mut files = Vec::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            let name = self.str()?;
            let size = self.varint()?;
            let mtime = self.u64()?;
            let ctime = self.u64()?;
            let attr = self.varint()? as u32;
            let backdated = if self.version >= 4 { self.varint()?.min(u32::MAX as u64) as u32 } else { 0 };
            let ns = self.varint()? as usize;
            let mut streams = Vec::with_capacity(ns.min(64));
            for _ in 0..ns {
                let sn = self.str()?;
                let ss = self.varint()?;
                streams.push((sn, ss));
            }
            let mut id = 0;
            if ids {
                let index = (prev as i64).wrapping_add(unzigzag(self.varint()?)) as u64 & ID_INDEX;
                id = join_id(index, self.varint()?);
                prev = index;
            }
            let mut sec = 0;
            if secs {
                sec = (prev_sec as i64).wrapping_add(unzigzag(self.varint()?)) as u32;
                prev_sec = sec;
            }
            files.push(FileEntry { name, size, mtime, ctime, attr, streams, id, backdated, sec });
        }
        d.files = files;
        Ok(Some(d))
    }

    pub fn next_key(&mut self) -> io::Result<Option<RegKeyRecord>> {
        if !self.tag()? {
            return Ok(None);
        }
        let path = self.path()?;
        let denied = self.u8()? != 0;
        let mtime = if self.version >= 4 { self.varint()?.saturating_mul(TICKS) } else { 0 };
        let sec = if self.version >= 6 { self.varint()? as u32 } else { 0 };
        let n = self.varint()? as usize;
        if n > 10_000_000 {
            return Err(bad("value count"));
        }
        let mut values = Vec::with_capacity(n.min(1 << 12));
        for _ in 0..n {
            let name = self.str()?;
            let vtype = self.varint()? as u32;
            let len = self.varint()? as u32;
            let (hash, data) = if self.u8()? != 0 {
                let dl = self.varint()? as usize;
                let d = self.bytes(dl)?;
                (fnv64(&d), Some(d))
            } else {
                (self.u64()?, None)
            };
            values.push(RegValue { name, vtype, len, hash, data });
        }
        Ok(Some(RegKeyRecord { path, denied, values, mtime, sec }))
    }

    pub fn next_program(&mut self) -> io::Result<Option<ProgramFacts>> {
        if !self.tag()? {
            return Ok(None);
        }
        let path = self.str()?;
        let flags = self.u8()?;
        let mut f = ProgramFacts {
            path,
            found: flags & 1 != 0,
            signed: flags & 2 != 0,
            valid: flags & 4 != 0,
            catalog: flags & 8 != 0,
            untrusted: flags & 16 != 0,
            signer: self.str()?,
            sig_text: self.str()?,
            size: self.varint()?,
            ..Default::default()
        };
        let hash = |dec: &mut Dec| -> io::Result<[u8; 32]> {
            let b = dec.bytes(32)?;
            let mut h = [0u8; 32];
            h.copy_from_slice(&b);
            Ok(h)
        };
        if flags & 32 != 0 {
            f.sha256 = Some(hash(self)?);
        }
        if flags & 64 != 0 {
            f.authentihash = Some(hash(self)?);
        }
        let n = self.varint()? as usize;
        if n > 1000 {
            return Err(bad("program facts"));
        }
        for _ in 0..n {
            let k = self.str()?;
            let v = self.str()?;
            f.info.push((k, v));
        }
        Ok(Some(f))
    }

    pub fn next_sys(&mut self) -> io::Result<Option<SysItem>> {
        if !self.tag()? {
            return Ok(None);
        }
        let category = self.str()?;
        let key = self.str()?;
        let noise = self.u8()? != 0;
        let n = self.varint()? as usize;
        let mut it = SysItem { category, key, noise, props: Default::default() };
        for _ in 0..n {
            let k = self.str()?;
            let v = self.str()?;
            it.props.insert(k, v);
        }
        Ok(Some(it))
    }

    pub fn next_security(&mut self) -> io::Result<Option<SecurityTable>> {
        if !self.tag()? {
            return Ok(None);
        }
        let scope = self.str()?;
        let n = self.varint()? as usize;
        if n > 50_000_000 {
            return Err(bad("security descriptor count"));
        }
        let mut entries = Vec::with_capacity(n.min(1 << 16));
        let mut prev = 0u32;
        for _ in 0..n {
            let id = (prev as i64).wrapping_add(unzigzag(self.varint()?)) as u32;
            entries.push((id, self.str()?));
            prev = id;
        }
        let n = self.varint()? as usize;
        if n > 1_000_000 {
            return Err(bad("account count"));
        }
        let mut names = Vec::with_capacity(n.min(1 << 12));
        for _ in 0..n {
            let sid = self.str()?;
            names.push((sid, self.str()?));
        }
        Ok(Some(SecurityTable { scope, entries, names }))
    }

    pub fn next_journal(&mut self) -> io::Result<Option<JournalWrites>> {
        if !self.tag()? {
            return Ok(None);
        }
        let volume = self.str()?;
        let journal_id = self.u64()?;
        let first_usn = self.u64()? as i64;
        let n = self.varint()? as usize;
        let mut writes = Vec::with_capacity(n.min(1 << 20));
        let (mut id, mut usn, mut time) = (0u64, first_usn, 0u64);
        for _ in 0..n {
            id = id.wrapping_add(self.varint()?);
            usn = usn.wrapping_add(unzigzag(self.varint()?));
            time = (time as i64).wrapping_add(unzigzag(self.varint()?)) as u64;
            let dates_set = self.u8()? != 0;
            writes.push(JournalWrite { id, usn, time, dates_set });
        }
        Ok(Some(JournalWrites { volume, journal_id, first_usn, writes }))
    }
}

/// Registry keys packed in memory: encoded, then LZ4-compressed (about 10 times smaller).
pub fn pack_keys(keys: &[RegKeyRecord]) -> Vec<u8> {
    let mut e = Enc::new();
    for k in keys {
        e.key(k);
    }
    lz4_flex::compress_prepend_size(&e.take())
}

pub fn unpack_keys(packed: &[u8]) -> io::Result<Vec<RegKeyRecord>> {
    let raw = lz4_flex::decompress_size_prepended(packed).map_err(|_| bad("compressed data"))?;
    let mut d = Dec::from_raw(raw);
    let mut out = Vec::new();
    while !d.at_end() {
        match d.next_key()? {
            Some(k) => out.push(k),
            None => break,
        }
    }
    Ok(out)
}

/// Iterates over folder records; a read error ends the iteration and is kept in `error`.
pub struct DirIter {
    dec: Dec,
    pub error: Option<String>,
    done: bool,
}

impl Iterator for DirIter {
    type Item = DirRecord;
    fn next(&mut self) -> Option<DirRecord> {
        if self.done {
            return None;
        }
        match self.dec.next_dir() {
            Ok(Some(d)) => Some(d),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.error = Some(e.to_string());
                self.done = true;
                None
            }
        }
    }
}

pub struct KeyIter {
    dec: Dec,
    pub error: Option<String>,
    done: bool,
}

impl Iterator for KeyIter {
    type Item = RegKeyRecord;
    fn next(&mut self) -> Option<RegKeyRecord> {
        if self.done {
            return None;
        }
        match self.dec.next_key() {
            Ok(Some(k)) => Some(k),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.error = Some(e.to_string());
                self.done = true;
                None
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------------------------

fn encode_header(h: &SnapshotHeader) -> Vec<u8> {
    let mut e = Enc::new();
    e.str(&h.name);
    e.u64(h.created);
    e.str(&h.machine);
    e.str(&h.user);
    e.u8(h.admin as u8);
    e.str(&h.os_version);
    e.str(&h.app_version);
    e.u8(h.has_files as u8);
    e.u8(h.has_registry as u8);
    e.u8(h.has_system as u8);
    e.varint(h.file_roots.len() as u64);
    for r in &h.file_roots {
        e.str(r);
    }
    e.varint(h.reg_roots.len() as u64);
    for r in &h.reg_roots {
        e.str(r);
    }
    for v in [h.file_count, h.dir_count, h.key_count, h.value_count, h.sys_count, h.scan_ms] {
        e.varint(v);
    }
    e.str(&h.file_method);
    e.varint(h.warnings.len() as u64);
    for w in &h.warnings {
        e.str(w);
    }
    e.varint(h.journals.len() as u64);
    for j in &h.journals {
        e.str(&j.volume);
        e.u64(j.journal_id);
        e.u64(j.next_usn as u64);
    }
    // Since 2.3: where each journal stood once the files were read
    e.varint(h.journals.len() as u64);
    for j in &h.journals {
        e.str(&j.volume);
        e.u64(j.end_usn as u64);
    }
    // Since 2.3: shadow copies made with the snapshot
    e.varint(h.shadows.len() as u64);
    for s in &h.shadows {
        e.str(&s.volume);
        e.str(&s.id);
        e.str(&s.device);
        e.str(&s.created);
    }
    // Since 1.5.0: the root that is the EFI system partition
    e.str(&h.efi_root);
    e.buf
}

struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    fn u8(&mut self) -> io::Result<u8> {
        let v = *self.b.get(self.p).ok_or_else(|| bad("header"))?;
        self.p += 1;
        Ok(v)
    }
    fn varint(&mut self) -> io::Result<u64> {
        let mut v = 0u64;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
            shift += 7;
            if shift > 63 {
                return Err(bad("header"));
            }
        }
    }
    fn u64(&mut self) -> io::Result<u64> {
        let s = self.b.get(self.p..self.p + 8).ok_or_else(|| bad("header"))?;
        self.p += 8;
        Ok(u64::from_le_bytes(s.try_into().unwrap()))
    }
    fn str(&mut self) -> io::Result<String> {
        let n = self.varint()? as usize;
        let s = self.b.get(self.p..self.p.saturating_add(n)).ok_or_else(|| bad("header"))?;
        self.p += n;
        String::from_utf8(s.to_vec()).map_err(|_| bad("header"))
    }
    fn strs(&mut self) -> io::Result<Vec<String>> {
        let n = self.varint()? as usize;
        (0..n.min(100_000)).map(|_| self.str()).collect()
    }
}

fn decode_header(b: &[u8]) -> io::Result<SnapshotHeader> {
    let mut c = Cur { b, p: 0 };
    let mut h = SnapshotHeader {
        name: c.str()?,
        created: c.u64()?,
        machine: c.str()?,
        user: c.str()?,
        admin: c.u8()? != 0,
        os_version: c.str()?,
        app_version: c.str()?,
        has_files: c.u8()? != 0,
        has_registry: c.u8()? != 0,
        has_system: c.u8()? != 0,
        ..Default::default()
    };
    h.file_roots = c.strs()?;
    h.reg_roots = c.strs()?;
    h.file_count = c.varint()?;
    h.dir_count = c.varint()?;
    h.key_count = c.varint()?;
    h.value_count = c.varint()?;
    h.sys_count = c.varint()?;
    h.scan_ms = c.varint()?;
    h.file_method = c.str()?;
    h.warnings = c.strs()?;
    let n = c.varint()? as usize;
    for _ in 0..n.min(64) {
        let volume = c.str()?;
        let journal_id = c.u64()?;
        let next_usn = c.u64()? as i64;
        h.journals.push(VolumeJournal { volume, journal_id, next_usn, end_usn: 0 });
    }
    if c.p < b.len() {
        let n = c.varint()? as usize;
        for _ in 0..n.min(64) {
            let volume = c.str()?;
            let end_usn = c.u64()? as i64;
            if let Some(j) = h.journals.iter_mut().find(|j| j.volume == volume) {
                j.end_usn = end_usn;
            }
        }
    }
    if c.p < b.len() {
        let n = c.varint()? as usize;
        for _ in 0..n.min(64) {
            h.shadows.push(ShadowCopy { volume: c.str()?, id: c.str()?, device: c.str()?, created: c.str()? });
        }
    }
    if c.p < b.len() {
        h.efi_root = c.str()?;
    }
    Ok(h)
}

// ---------------------------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------------------------

/// Assembles the final snapshot from the header and the section files, then deletes them.
pub fn commit(final_path: &str, h: &SnapshotHeader, parts: &[String]) -> io::Result<u64> {
    let tmp = format!("{}.tmp", final_path);
    {
        let mut out = BufWriter::with_capacity(1 << 20, File::create(&tmp)?);
        out.write_all(MAGIC)?;
        out.write_all(&[VERSION])?;
        let hb = encode_header(h);
        out.write_all(&(hb.len() as u32).to_le_bytes())?;
        out.write_all(&hb)?;
        for p in parts {
            let len = fs::metadata(p)?.len();
            out.write_all(&len.to_le_bytes())?;
            let mut f = BufReader::with_capacity(1 << 20, File::open(p)?);
            io::copy(&mut f, &mut out)?;
        }
        out.flush()?;
    }
    for p in parts {
        let _ = fs::remove_file(p);
    }
    fs::rename(&tmp, final_path)?;
    Ok(fs::metadata(final_path)?.len())
}

pub struct SnapshotReader {
    pub header: SnapshotHeader,
    path: String,
    /// Where each section starts: 3, 4 with the change journals (since 2.3), 5 with the programs
    /// (since 2.4), 6 with the security descriptors (since 1.5.0).
    offsets: Vec<u64>,
    /// Format version of the file.
    version: u8,
}

impl SnapshotReader {
    pub fn open(path: &str) -> io::Result<SnapshotReader> {
        let mut f = File::open(path)?;
        let size = f.metadata()?.len();
        let mut m = [0u8; 6];
        f.read_exact(&mut m).map_err(|_| bad("too short"))?;
        if &m[..5] != MAGIC {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "not a DeltaScope snapshot"));
        }
        if !(MIN_VERSION..=VERSION).contains(&m[5]) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                if m[5] < MIN_VERSION {
                    "snapshot made by the first version of DeltaScope: take a new snapshot with this version"
                } else {
                    "snapshot made by a newer version of DeltaScope"
                },
            ));
        }
        let mut l = [0u8; 4];
        f.read_exact(&mut l)?;
        let hl = u32::from_le_bytes(l) as usize;
        if hl > (64 << 20) {
            return Err(bad("header length"));
        }
        let mut hb = vec![0u8; hl];
        f.read_exact(&mut hb)?;
        let mut header = decode_header(&hb)?;
        header.file_path = path.to_string();
        header.file_size = size;
        header.pre_release = m[5] < RELEASE_VERSION;
        let mut offsets = Vec::with_capacity(6);
        let mut pos = 10 + hl as u64;
        for i in 0..6 {
            if i >= 3 && pos.saturating_add(8) > size {
                break;
            }
            f.seek(SeekFrom::Start(pos))?;
            let mut lb = [0u8; 8];
            f.read_exact(&mut lb).map_err(|_| bad("section"))?;
            let len = u64::from_le_bytes(lb);
            offsets.push(pos + 8);
            pos = pos.saturating_add(8).saturating_add(len);
            if pos > size {
                return Err(bad("section length"));
            }
        }
        Ok(SnapshotReader { header, path: path.to_string(), offsets, version: m[5] })
    }

    pub fn read_header(path: &str) -> io::Result<SnapshotHeader> {
        Ok(SnapshotReader::open(path)?.header)
    }

    fn dec(&self, i: usize) -> io::Result<Dec> {
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(self.offsets[i]))?;
        Ok(Dec::new(BufReader::with_capacity(1 << 20, f), self.version))
    }

    pub fn dirs(&self) -> io::Result<DirIter> {
        Ok(DirIter { dec: self.dec(0)?, error: None, done: false })
    }

    pub fn keys(&self) -> io::Result<KeyIter> {
        Ok(KeyIter { dec: self.dec(1)?, error: None, done: false })
    }

    pub fn system(&self) -> io::Result<Vec<SysItem>> {
        let mut d = self.dec(2)?;
        let mut v = Vec::new();
        while let Some(it) = d.next_sys()? {
            v.push(it);
        }
        Ok(v)
    }

    /// The signatures, hashes and versions of the programs of the system items (none before 2.4).
    pub fn programs(&self) -> io::Result<Vec<ProgramFacts>> {
        if self.offsets.len() < 5 {
            return Ok(Vec::new());
        }
        let mut d = self.dec(4)?;
        let mut v = Vec::new();
        while let Some(f) = d.next_program()? {
            v.push(f);
        }
        Ok(v)
    }

    /// The owners and access lists the snapshot saw, per volume and for the registry (none before
    /// 1.5.0).
    pub fn security(&self) -> io::Result<Vec<SecurityTable>> {
        if self.offsets.len() < 6 {
            return Ok(Vec::new());
        }
        let mut d = self.dec(5)?;
        let mut v = Vec::new();
        while let Some(t) = d.next_security()? {
            v.push(t);
        }
        Ok(v)
    }

    /// The files each volume's change journal knew to be written (none before 2.3).
    pub fn journal_writes(&self) -> io::Result<Vec<JournalWrites>> {
        if self.offsets.len() < 4 {
            return Ok(Vec::new());
        }
        let mut d = self.dec(3)?;
        let mut v = Vec::new();
        while let Some(j) = d.next_journal()? {
            v.push(j);
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let dir = std::env::temp_dir().join(format!("dsnap-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let parts: [String; 6] = [0, 1, 2, 3, 4, 5].map(|i| dir.join(format!("p{}", i)).to_string_lossy().to_string());
        let d1 = DirRecord {
            path: "C:\\A".into(),
            files: vec![
                FileEntry {
                    name: "x.txt".into(),
                    size: 5,
                    mtime: 1,
                    ctime: 2,
                    attr: 32,
                    streams: vec![("Zone.Identifier".into(), 26)],
                    id: (3 << 48) | 90,
                    backdated: 86_400 * 400,
                    sec: 0x105,
                },
                FileEntry { name: "y.txt".into(), id: (1 << 48) | 0xFFFF_FFFF_FFFF, sec: 7, ..Default::default() },
                FileEntry { name: "z.txt".into(), id: (7 << 48) | 2, sec: u32::MAX, ..Default::default() },
                FileEntry { name: "zz.txt".into(), ..Default::default() },
            ],
            attr: 0x12,
            ctime: 11,
            mtime: 12,
            id: (2 << 48) | 100,
            sec: 0x100,
            ..Default::default()
        };
        let d2 = DirRecord { path: "C:\\A\\é".into(), denied: true, ..Default::default() };
        let mut w = SectionWriter::create(&parts[0]).unwrap();
        w.dir(&d1).unwrap();
        // a blob encoded elsewhere
        let mut e = Enc::new();
        e.dir(&d2);
        w.blob(&e.take()).unwrap();
        w.finish().unwrap();
        let k = RegKeyRecord {
            path: "HKCU\\X".into(),
            denied: false,
            values: vec![RegValue::from_data("a".into(), 1, b"h\0i\0"), RegValue::from_data("big".into(), 3, &vec![7u8; 5000])],
            mtime: 133_000_000_420_000_000,
            sec: 3,
        };
        let mut w = SectionWriter::create(&parts[1]).unwrap();
        w.key(&k).unwrap();
        w.finish().unwrap();
        let mut it = SysItem::new("services", "Foo");
        it.set("State", "Running");
        let mut w = SectionWriter::create(&parts[2]).unwrap();
        w.sys(&it).unwrap();
        w.finish().unwrap();
        let journal = JournalWrites {
            volume: "C:".into(),
            journal_id: 0x01D9_0000_1234,
            first_usn: 5_000_000,
            writes: vec![
                JournalWrite { id: (1 << 48) | 7, usn: 5_000_100, time: 133_000_000_000_000_000, dates_set: false },
                JournalWrite { id: (1 << 48) | 9, usn: 5_000_050, time: 132_000_000_000_000_000, dates_set: true },
                JournalWrite { id: (4 << 48) | 2, usn: 6_000_000, time: 134_000_000_000_000_000, dates_set: false },
            ],
        };
        let mut w = SectionWriter::create(&parts[3]).unwrap();
        w.journal(&journal).unwrap();
        w.finish().unwrap();
        SectionWriter::create(&parts[4]).unwrap().finish().unwrap();
        let tables = vec![
            SecurityTable {
                scope: "C:".into(),
                entries: vec![(7, "O:BAD:PAI(A;OICI;FA;;;SY)".into()), (0x100, "O:SYD:AI(A;ID;0x1200a9;;;BU)".into()), (u32::MAX, "O:S-1-5-21-1-2-3-1001D:".into())],
                names: vec![("S-1-5-21-1-2-3-1001".into(), r"PC\Bob".into())],
            },
            SecurityTable { scope: "Registry".into(), entries: vec![(3, "O:BAD:P(A;CI;KA;;;SY)".into())], names: Vec::new() },
        ];
        let mut w = SectionWriter::create(&parts[5]).unwrap();
        for t in &tables {
            w.security(t).unwrap();
        }
        w.finish().unwrap();
        let fin = dir.join("s.dsnap").to_string_lossy().to_string();
        let jpos = VolumeJournal { volume: "C:".into(), journal_id: 0x01D9_0000_1234, next_usn: 6_100_000, end_usn: 6_200_000 };
        let h = SnapshotHeader {
            name: "t".into(),
            file_roots: vec!["C:\\".into(), r"\\?\Volume{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}\".into()],
            efi_root: r"\\?\Volume{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}\".into(),
            journals: vec![jpos.clone()],
            shadows: vec![ShadowCopy {
                volume: "C:".into(),
                id: "{0d2b5ec6-1a49-4f8e-9e6c-3b8a51b0a6f1}".into(),
                device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3".into(),
                created: "2026-12-17 19:00:05".into(),
            }],
            ..Default::default()
        };
        commit(&fin, &h, &parts).unwrap();
        let r = SnapshotReader::open(&fin).unwrap();
        assert_eq!(r.header.name, "t");
        assert!(!r.header.pre_release);
        assert_eq!(r.header.journals, vec![jpos.clone()]);
        assert_eq!(r.header.shadows, h.shadows);
        assert_eq!(r.header.efi_root, h.efi_root);
        assert_eq!(r.header.roots_text(", "), r"C:\, EFI system partition");
        assert_eq!(r.journal_writes().unwrap(), vec![journal]);
        assert_eq!(r.security().unwrap(), tables);
        let dirs: Vec<_> = r.dirs().unwrap().collect();
        assert_eq!(dirs.len(), 2);
        assert_eq!(dirs[0].files, d1.files);
        assert_eq!((dirs[0].attr, dirs[0].ctime, dirs[0].mtime, dirs[0].id, dirs[0].sec), (0x12, 11, 12, (2 << 48) | 100, 0x100));
        assert_eq!(dirs[1].path, "C:\\A\\é");
        assert!(dirs[1].denied);
        let keys: Vec<_> = r.keys().unwrap().collect();
        assert_eq!(keys[0].values, k.values);
        assert_eq!(keys[0].sec, 3);
        assert_eq!(r.system().unwrap(), vec![it]);
        drop(r);

        // Written by 2.2: three sections, no journal end in the header
        let old = dir.join("old.dsnap").to_string_lossy().to_string();
        for (i, p) in parts.iter().enumerate().take(3) {
            let mut w = SectionWriter::create(p).unwrap();
            if i == 2 {
                w.sys(&SysItem::new("services", "Bar")).unwrap();
            }
            w.finish().unwrap();
        }
        let mut hb = encode_header(&SnapshotHeader { shadows: Vec::new(), efi_root: String::new(), ..h.clone() });
        // Drop what 2.2 did not write: the journal end positions (count, then "C:" and 8 bytes), the
        // shadow copies (count) and the EFI system partition (empty)
        hb.truncate(hb.len() - (1 + 1 + 2 + 8 + 1 + 1));
        let mut f = Vec::new();
        f.extend_from_slice(MAGIC);
        f.push(4);
        f.extend_from_slice(&(hb.len() as u32).to_le_bytes());
        f.extend_from_slice(&hb);
        for p in parts.iter().take(3) {
            let b = fs::read(p).unwrap();
            f.extend_from_slice(&(b.len() as u64).to_le_bytes());
            f.extend_from_slice(&b);
        }
        fs::write(&old, f).unwrap();
        let r = SnapshotReader::open(&old).unwrap();
        assert!(r.header.pre_release);
        assert_eq!(r.header.journals, vec![VolumeJournal { end_usn: 0, ..jpos }]);
        assert!(r.journal_writes().unwrap().is_empty());
        assert!(r.security().unwrap().is_empty());
        assert!(r.header.efi_root.is_empty());
        assert_eq!(r.system().unwrap().len(), 1);
        drop(r);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Folder records of version 2 files: no folder attributes, times or file IDs.
    #[test]
    fn reads_version_2() {
        let mut e = Enc::new();
        e.u8(TAG_RECORD);
        e.path("C:\\A");
        e.u8(0);
        e.varint(1);
        e.str("x.txt");
        e.varint(5);
        e.u64(1);
        e.u64(2);
        e.varint(32);
        e.varint(0);
        e.u8(TAG_END);
        let mut d = Dec::from_raw(e.take());
        d.version = 2;
        let r = d.next_dir().unwrap().unwrap();
        assert_eq!(r.path, "C:\\A");
        assert_eq!(r.files, vec![FileEntry { name: "x.txt".into(), size: 5, mtime: 1, ctime: 2, attr: 32, ..Default::default() }]);
        assert_eq!((r.attr, r.id), (0, 0));
        assert!(d.next_dir().unwrap().is_none());
    }

    /// Records of version 5 files (1.0.0 to 1.4.0): no security IDs, no key descriptors.
    #[test]
    fn reads_version_5() {
        let mut e = Enc::new();
        e.u8(TAG_RECORD);
        e.path("C:\\A");
        e.u8(0);
        e.varint(0x10);
        e.u64(11);
        e.u64(12);
        e.varint(100);
        e.varint(2);
        e.varint(2);
        for (name, index) in [("x.exe", 90u64), ("y.txt", 91)] {
            e.str(name);
            e.varint(5);
            e.u64(1);
            e.u64(2);
            e.varint(32);
            e.varint(3600);
            e.varint(0);
            e.varint(zigzag(index as i64 - if name == "x.exe" { 100 } else { 90 }));
            e.varint(1);
        }
        e.u8(TAG_RECORD);
        e.path("HKLM\\X");
        e.u8(0);
        e.varint(13_300_000_000);
        e.varint(1);
        e.str("v");
        e.varint(4);
        e.varint(4);
        e.u8(1);
        e.varint(4);
        e.buf.extend_from_slice(&7u32.to_le_bytes());
        let mut d = Dec::from_raw(e.take());
        d.version = 5;
        let r = d.next_dir().unwrap().unwrap();
        assert_eq!((r.path.as_str(), r.attr, r.ctime, r.mtime, r.id, r.sec), ("C:\\A", 0x10, 11, 12, (2 << 48) | 100, 0));
        let f = &r.files;
        assert_eq!((f[0].name.as_str(), f[0].id, f[0].backdated, f[0].sec), ("x.exe", (1 << 48) | 90, 3600, 0));
        assert_eq!((f[1].name.as_str(), f[1].id, f[1].sec), ("y.txt", (1 << 48) | 91, 0));
        let k = d.next_key().unwrap().unwrap();
        assert_eq!((k.path.as_str(), k.mtime, k.sec), ("HKLM\\X", 13_300_000_000 * TICKS, 0));
        assert_eq!(k.values, vec![RegValue::from_data("v".into(), 4, &7u32.to_le_bytes())]);
        assert!(d.at_end());
    }
}
