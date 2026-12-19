//! Known vulnerable and malicious Windows drivers, from the LOLDrivers project
//! (https://www.loldrivers.io, data under the Apache License 2.0).
//!
//! Attackers bring a legitimately signed but vulnerable driver to get into the kernel, mostly to
//! switch off security software; other drivers are plain malware. LOLDrivers lists both, with the
//! hashes of their known samples.
//! - A compact copy of the list is built in (assets/loldrivers.txt, made from drivers.json). The
//!   user can download the latest list into the data folder (`update`): DeltaScope contacts
//!   www.loldrivers.io then, and never on its own. The newer of the two lists is used.
//! - A file matches by its SHA-256, or by its Authenticode hash: the SHA-256 of the PE image
//!   without its signature, the "Authentihash" LOLDrivers publishes and the hash Windows looks up
//!   in its catalogs. The same driver signed with another certificate keeps it.
//! - Each file is hashed once: the hashes are cached by path, size and time.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::model::{path_file_name, Change, ChangeKind, ScanProgress};
use crate::{settings, text};

/// The list built into DeltaScope (format: see `write_list`).
const BUILT_IN: &[u8] = include_bytes!("../assets/loldrivers.txt");
/// The downloaded list, in the data folder. Same format: it can replace the built-in one.
const FILE_NAME: &str = "loldrivers.txt";
const FORMAT: u32 = 1;
const FEED_HOST: &str = "www.loldrivers.io";
const FEED_PATH: &str = "/api/drivers.json";
/// drivers.json is about 36 MB (5 MB compressed on the way): anything much larger is not it.
const MAX_FEED: usize = 256 << 20;
/// A list with fewer drivers or hashes is not plausible (709 drivers and 4,374 hashes in December 2026).
const MIN_DRIVERS: usize = 100;
const MIN_HASHES: usize = 500;
const MAX_NAME: usize = 100;
/// A list not updated for longer is pointed out in the window.
pub const STALE_DAYS: u64 = 30;
/// FILETIME ticks per day.
const DAY_TICKS: u64 = 86_400 * 10_000_000;
/// Files larger than this are not hashed (driver samples are far smaller).
const MAX_FILE: u64 = 256 << 20;
/// Files up to this size are read at once; larger ones are read in parts, by one thread per hash.
const READ_AT_ONCE: u64 = 16 << 20;
/// Files compared with the list per call, at most.
const MAX_FILES: usize = 5000;
const CACHE_MAX: usize = 50_000;
/// Bidirectional controls could make a name read differently from what it is: they are dropped.
const BIDI: &[u32] = &[0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069];

/// First lines of a list file.
const HEADER: &str = concat!(
    "# Known vulnerable and malicious Windows drivers, used by DeltaScope to flag them.\n",
    "# Source: the LOLDrivers project, https://www.loldrivers.io (https://github.com/magicsword-io/LOLDrivers),\n",
    "# licensed under the Apache License, Version 2.0 (https://www.apache.org/licenses/LICENSE-2.0).\n",
    "# Converted from https://www.loldrivers.io/api/drivers.json: only the ids, categories and names of the\n",
    "# drivers and the SHA-256 hashes of their samples (of the file, and Authenticode) are kept.\n",
    "# Each driver: a line \"vulnerable|malicious <id> [<name>]\", then its hashes, one per line.\n",
);

// ---------------------------------------------------------------------------------------------
// The list
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownDriver {
    /// LOLDrivers id (a UUID): https://www.loldrivers.io/drivers/<id>/
    pub id: String,
    /// Usually the file name of the driver; may be empty.
    pub name: String,
    /// Malware, rather than a legitimate driver with a vulnerability.
    pub malicious: bool,
}

impl KnownDriver {
    fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }

    /// Why a file that matches deserves a look.
    pub fn reason(&self) -> String {
        if self.malicious {
            format!("Known malicious driver (LOLDrivers: {}): malware that runs in the kernel", self.label())
        } else {
            format!("Known vulnerable driver (LOLDrivers: {}): attackers load it to disable security software", self.label())
        }
    }
}

#[derive(Debug, Default)]
pub struct DriverList {
    /// When LOLDrivers published it: "2026-12-14 18:22:38 UTC" (sorts by time).
    pub date: String,
    /// Downloaded into the data folder, rather than built in.
    pub downloaded: bool,
    /// When this PC last got the list from LOLDrivers (FILETIME, UTC; 0: never): when the
    /// downloaded file was saved, even when the built-in list, newer, stays in use.
    pub fetched: u64,
    pub drivers: Vec<KnownDriver>,
    /// Hash lines of the file (a hash shared by several drivers is listed under each).
    pub hash_lines: usize,
    hashes: HashMap<[u8; 32], u32>,
}

impl DriverList {
    /// Reads a list file. Anything unexpected makes the whole file invalid: the counts in the
    /// header also catch a file cut short.
    pub fn parse(text: &str) -> Result<DriverList, String> {
        let mut l = DriverList::default();
        let (mut format, mut drivers, mut hashes) = (None, None, None);
        let mut current: Option<u32> = None;
        for (n, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(h) = parse_hash(line) {
                let d = current.ok_or_else(|| format!("line {}: a hash before any driver", n + 1))?;
                l.add_hash(h, d);
                l.hash_lines += 1;
            } else if let Some((cat, rest)) = line.split_once(' ').filter(|(c, _)| *c == "vulnerable" || *c == "malicious") {
                let (id, name) = rest.split_once(' ').unwrap_or((rest, ""));
                if !is_uuid(id) {
                    return Err(format!("line {}: invalid driver id", n + 1));
                }
                l.drivers.push(KnownDriver { id: id.to_string(), name: clean_name(name), malicious: cat == "malicious" });
                current = Some((l.drivers.len() - 1) as u32);
            } else if let Some((k, v)) = line.split_once(": ").filter(|_| l.drivers.is_empty()) {
                match k {
                    "format" => format = v.parse::<u32>().ok(),
                    "date" => l.date = v.to_string(),
                    "drivers" => drivers = v.parse::<usize>().ok(),
                    "hashes" => hashes = v.parse::<usize>().ok(),
                    _ => {}
                }
            } else {
                return Err(format!("line {}: not understood", n + 1));
            }
        }
        if format != Some(FORMAT) {
            return Err("unknown format".into());
        }
        if !is_date(&l.date) {
            return Err("invalid date".into());
        }
        if drivers != Some(l.drivers.len()) || hashes != Some(l.hash_lines) {
            return Err("incomplete list (the counts do not match)".into());
        }
        Ok(l)
    }

    /// A hash shared by several drivers points to the first one, or to a malicious one.
    fn add_hash(&mut self, h: [u8; 32], d: u32) {
        let malicious = self.drivers[d as usize].malicious;
        let e = self.hashes.entry(h).or_insert(d);
        if malicious && !self.drivers[*e as usize].malicious {
            *e = d;
        }
    }

    /// The driver a file is, and whether it matched by its Authenticode hash (rather than the
    /// SHA-256 of the whole file).
    pub fn find(&self, h: &FileHashes) -> Option<(&KnownDriver, bool)> {
        if let Some(&i) = self.hashes.get(&h.sha256) {
            return Some((&self.drivers[i as usize], false));
        }
        let a = h.authentihash?;
        self.hashes.get(&a).map(|&i| (&self.drivers[i as usize], true))
    }

    /// "LOLDrivers list of 2026-12-14 (709 drivers, built in)"
    pub fn describe(&self) -> String {
        if self.drivers.is_empty() {
            return "no list (the built-in list is damaged)".into();
        }
        format!(
            "LOLDrivers list of {} ({} drivers, {})",
            self.date.get(..10).unwrap_or(&self.date),
            text::num(self.drivers.len() as u64),
            if self.downloaded { "downloaded" } else { "built in" }
        )
    }

    /// Days since the list was last known to be the latest: since LOLDrivers published it, or
    /// since this PC last downloaded it, whichever is later. None when its date cannot be read.
    pub fn age_days(&self) -> Option<u64> {
        // The fields of a UTC date give UTC ticks
        let published = crate::timeline::parse_local(self.date.get(..19)?)?;
        Some(crate::win::filetime_now().saturating_sub(published.max(self.fetched)) / DAY_TICKS)
    }

    /// Enough drivers and hashes to be a real list, and not far fewer than `reference`.
    fn plausible(&self, reference: &DriverList) -> Result<(), String> {
        if self.drivers.len() < MIN_DRIVERS || self.hash_lines < MIN_HASHES {
            return Err(format!("only {} drivers and {} hashes", self.drivers.len(), self.hash_lines));
        }
        if self.drivers.len() * 2 < reference.drivers.len() {
            return Err(format!("{} drivers, far fewer than the {} of the built-in list", self.drivers.len(), reference.drivers.len()));
        }
        Ok(())
    }
}

fn parse_hash(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 || !b.iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c)) {
        return None;
    }
    let mut h = [0u8; 32];
    for (i, v) in h.iter_mut().enumerate() {
        *v = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(h)
}

/// A lowercase UUID: "00561455-9da1-4f0c-8564-e4c99b716a74".
fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_digit() || (b'a'..=b'f').contains(&c) })
}

/// "2026-12-14 18:22:38 UTC"
fn is_date(s: &str) -> bool {
    let pattern = b"0000-00-00 00:00:00 UTC";
    s.len() == pattern.len() && s.bytes().zip(pattern.iter()).all(|(c, p)| if *p == b'0' { c.is_ascii_digit() } else { c == *p })
}

/// Names come from the Internet and are shown as text: no control characters, no direction
/// overrides, at most MAX_NAME characters.
fn clean_name(s: &str) -> String {
    let s: String = s
        .chars()
        .filter(|c| !BIDI.contains(&(*c as u32)))
        .map(|c| if (c as u32) < 0x20 || (0x7F..=0x9F).contains(&(c as u32)) { ' ' } else { c })
        .collect();
    let s: String = s.trim_matches(' ').chars().take(MAX_NAME).collect();
    s.trim_end_matches(' ').to_string()
}

static LIST: RwLock<Option<Arc<DriverList>>> = RwLock::new(None);

/// The list in use: the newer of the built-in and the downloaded ones (loaded once).
pub fn current() -> Arc<DriverList> {
    if let Some(l) = LIST.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
        return l.clone();
    }
    let loaded = Arc::new(load());
    LIST.write().unwrap_or_else(|e| e.into_inner()).get_or_insert(loaded).clone()
}

fn builtin() -> DriverList {
    match std::str::from_utf8(BUILT_IN).map_err(|e| e.to_string()).and_then(DriverList::parse) {
        Ok(l) => l,
        Err(e) => {
            settings::log(&format!("The built-in list of vulnerable drivers is damaged: {}", e));
            DriverList::default()
        }
    }
}

fn list_file() -> std::path::PathBuf {
    settings::data_dir().join(FILE_NAME)
}

fn load() -> DriverList {
    let builtin = builtin();
    let path = list_file();
    let Ok(bytes) = fs::read(&path) else { return builtin };
    // When the file was saved: when this PC last got the list from LOLDrivers
    let fetched = fs::metadata(&path).and_then(|m| m.modified()).ok().and_then(system_time_ticks).unwrap_or(0);
    let read = std::str::from_utf8(&bytes)
        .map_err(|e| e.to_string())
        .and_then(DriverList::parse)
        .and_then(|l| l.plausible(&builtin).map(|_| l));
    match read {
        Ok(mut l) if l.date >= builtin.date => {
            l.downloaded = true;
            l.fetched = fetched;
            l
        }
        Ok(_) => DriverList { fetched, ..builtin },
        Err(e) => {
            settings::log(&format!("{} is not usable, the built-in list of vulnerable drivers is used instead: {}", path.display(), e));
            builtin
        }
    }
}

// ---------------------------------------------------------------------------------------------
// drivers.json
// ---------------------------------------------------------------------------------------------

/// A small pull parser: it reads the few fields needed and skips the rest (most of the 36 MB)
/// without building it. Skipping is iterative, so deep nesting cannot overflow the stack.
struct Json<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
}

type JsonResult<T> = Result<T, String>;

impl<'a> Json<'a> {
    fn new(s: &'a str) -> Json<'a> {
        let s = s.strip_prefix('\u{feff}').unwrap_or(s);
        Json { s, b: s.as_bytes(), i: 0 }
    }

    fn err<T>(&self, what: &str) -> JsonResult<T> {
        Err(format!("drivers.json is not valid: {} at byte {}", what, self.i))
    }

    fn peek(&mut self) -> Option<u8> {
        while let Some(c) = self.b.get(self.i) {
            if !matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
                return Some(*c);
            }
            self.i += 1;
        }
        None
    }

    fn eat(&mut self, c: u8) -> JsonResult<()> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            self.err(&format!("'{}' expected", c as char))
        }
    }

    fn hex4(&mut self) -> JsonResult<u32> {
        let v = self.s.get(self.i..self.i + 4).filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit())).and_then(|h| u32::from_str_radix(h, 16).ok());
        match v {
            Some(v) => {
                self.i += 4;
                Ok(v)
            }
            None => self.err("invalid \\u escape"),
        }
    }

    fn string(&mut self) -> JsonResult<String> {
        self.eat(b'"')?;
        let mut out = String::new();
        let mut start = self.i;
        loop {
            match self.b.get(self.i) {
                None => return self.err("unterminated string"),
                Some(b'"') => {
                    out.push_str(&self.s[start..self.i]);
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    out.push_str(&self.s[start..self.i]);
                    let Some(&e) = self.b.get(self.i + 1) else { return self.err("unterminated string") };
                    self.i += 2;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) && self.s[self.i..].starts_with("\\u") {
                                let back = self.i;
                                self.i += 2;
                                let low = self.hex4()?;
                                if (0xDC00..0xE000).contains(&low) {
                                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                                } else {
                                    self.i = back;
                                }
                            }
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        }
                        _ => return self.err("invalid escape"),
                    }
                    start = self.i;
                }
                Some(c) if *c < 0x20 => return self.err("control character in a string"),
                Some(_) => self.i += 1,
            }
        }
    }

    /// Skips one value of any kind.
    fn skip(&mut self) -> JsonResult<()> {
        let mut open: Vec<u8> = Vec::new();
        loop {
            match self.peek() {
                None => return self.err("unexpected end"),
                Some(b'"') => {
                    self.i += 1;
                    loop {
                        match self.b.get(self.i) {
                            None => return self.err("unterminated string"),
                            Some(b'"') => break,
                            Some(b'\\') => self.i += 2,
                            Some(_) => self.i += 1,
                        }
                    }
                    self.i += 1;
                }
                Some(b'{') => {
                    open.push(b'}');
                    self.i += 1;
                    continue;
                }
                Some(b'[') => {
                    open.push(b']');
                    self.i += 1;
                    continue;
                }
                Some(c @ (b'}' | b']')) => {
                    if open.pop() != Some(c) {
                        return self.err("unbalanced brackets");
                    }
                    self.i += 1;
                }
                Some(b',' | b':') if !open.is_empty() => {
                    self.i += 1;
                    continue;
                }
                Some(c) if c == b'-' || c.is_ascii_alphanumeric() => {
                    while self.b.get(self.i).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'+' | b'.')) {
                        self.i += 1;
                    }
                }
                Some(_) => return self.err("unexpected character"),
            }
            if open.is_empty() {
                return Ok(());
            }
        }
    }

    /// The value if it is a string; any other value is skipped.
    fn opt_string(&mut self) -> JsonResult<Option<String>> {
        if self.peek() == Some(b'"') {
            self.string().map(Some)
        } else {
            self.skip().map(|_| None)
        }
    }

    /// Calls `f` for each element of an array (`f` consumes it). False, and the value skipped,
    /// when it is not an array.
    fn array(&mut self, mut f: impl FnMut(&mut Self) -> JsonResult<()>) -> JsonResult<bool> {
        if self.peek() != Some(b'[') {
            return self.skip().map(|_| false);
        }
        self.i += 1;
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(true);
        }
        loop {
            f(self)?;
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(true);
                }
                _ => return self.err("',' or ']' expected"),
            }
        }
    }

    /// Calls `f` for each member of an object, with its key (`f` consumes the value). False,
    /// and the value skipped, when it is not an object.
    fn object(&mut self, mut f: impl FnMut(&mut Self, &str) -> JsonResult<()>) -> JsonResult<bool> {
        if self.peek() != Some(b'{') {
            return self.skip().map(|_| false);
        }
        self.i += 1;
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(true);
        }
        loop {
            if self.peek() != Some(b'"') {
                return self.err("key expected");
            }
            let key = self.string()?;
            self.eat(b':')?;
            f(self, &key)?;
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(true);
                }
                _ => return self.err("',' or '}' expected"),
            }
        }
    }
}

/// The fields of drivers.json that are used. A repeated key replaces the earlier value.
#[derive(Default)]
struct RawDriver {
    id: String,
    category: String,
    tags: Vec<String>,
    samples: Vec<RawSample>,
}

#[derive(Default)]
struct RawSample {
    sha256: String,
    authentihash: String,
    original_name: String,
    file_name: String,
}

fn read_sample(p: &mut Json, key: &str, s: &mut RawSample) -> JsonResult<()> {
    match key {
        "SHA256" => s.sha256 = p.opt_string()?.unwrap_or_default(),
        "Authentihash" => {
            s.authentihash.clear();
            p.object(|p, k| {
                if k == "SHA256" {
                    s.authentihash = p.opt_string()?.unwrap_or_default();
                    Ok(())
                } else {
                    p.skip()
                }
            })?;
        }
        "ResearchEvidence" => {
            s.original_name.clear();
            s.file_name.clear();
            p.object(|p, k| match k {
                "OriginalFilename" => p.opt_string().map(|v| s.original_name = v.unwrap_or_default()),
                "Filename" => p.opt_string().map(|v| s.file_name = v.unwrap_or_default()),
                _ => p.skip(),
            })?;
        }
        _ => p.skip()?,
    }
    Ok(())
}

fn read_feed(text: &str) -> JsonResult<Vec<RawDriver>> {
    let mut p = Json::new(text);
    let mut out = Vec::new();
    let is_list = p.array(|p| {
        let mut d = RawDriver::default();
        let is_object = p.object(|p, key| {
            match key {
                "Id" => d.id = p.opt_string()?.unwrap_or_default(),
                "Category" => d.category = p.opt_string()?.unwrap_or_default(),
                "Tags" => {
                    let mut tags = Vec::new();
                    p.array(|p| {
                        tags.extend(p.opt_string()?);
                        Ok(())
                    })?;
                    d.tags = tags;
                }
                "KnownVulnerableSamples" => {
                    let mut samples = Vec::new();
                    p.array(|p| {
                        let mut s = RawSample::default();
                        if p.object(|p, k| read_sample(p, k, &mut s))? {
                            samples.push(s);
                        }
                        Ok(())
                    })?;
                    d.samples = samples;
                }
                _ => p.skip()?,
            }
            Ok(())
        })?;
        if is_object {
            out.push(d);
        }
        Ok(())
    })?;
    if !is_list {
        return Err("drivers.json is not a list of drivers".into());
    }
    if p.peek().is_some() {
        return p.err("unexpected data after the list");
    }
    Ok(out)
}

/// A driver of the list, as written to the file.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    id: String,
    malicious: bool,
    name: String,
    hashes: BTreeSet<String>,
}

fn trim_ascii_ws(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
}

fn is_hash_like(s: &str) -> bool {
    matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// The drivers of the list: valid id and category, at least one SHA-256. Sorted by id.
fn entries(raw: Vec<RawDriver>) -> Vec<Entry> {
    let mut out = Vec::new();
    for d in raw {
        let id = trim_ascii_ws(&d.id).to_ascii_lowercase();
        let malicious = match trim_ascii_ws(&d.category).to_lowercase().as_str() {
            "vulnerable driver" => false,
            "malicious" => true,
            _ => continue,
        };
        if !is_uuid(&id) {
            continue;
        }
        // The first tag; without one, the original file name of a sample, else its file name
        // (unless it is a hash)
        let mut name = d.tags.iter().map(|t| clean_name(t)).find(|t| !t.is_empty()).unwrap_or_default();
        let (mut original, mut file_name) = (String::new(), String::new());
        let mut hashes = BTreeSet::new();
        for s in &d.samples {
            for h in [&s.sha256, &s.authentihash] {
                let h = trim_ascii_ws(h).to_ascii_lowercase();
                if parse_hash(&h).is_some() {
                    hashes.insert(h);
                }
            }
            if original.is_empty() {
                original = clean_name(&s.original_name);
            }
            let f = clean_name(&s.file_name);
            if file_name.is_empty() && !is_hash_like(&f) {
                file_name = f;
            }
        }
        if name.is_empty() {
            name = if original.is_empty() { file_name } else { original };
        }
        if !hashes.is_empty() {
            out.push(Entry { id, malicious, name, hashes });
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// The list file: comments, a header ("format", "date", "drivers", "hashes"), then each driver
/// on a line "vulnerable|malicious <id> [<name>]" followed by its hashes, one per line.
fn write_list(entries: &[Entry], date: &str) -> String {
    let hashes: usize = entries.iter().map(|e| e.hashes.len()).sum();
    let mut s = String::with_capacity(HEADER.len() + hashes * 65 + entries.len() * 64);
    s.push_str(HEADER);
    s.push_str(&format!("format: {}\ndate: {}\ndrivers: {}\nhashes: {}\n", FORMAT, date, entries.len(), hashes));
    for e in entries {
        s.push_str(if e.malicious { "malicious " } else { "vulnerable " });
        s.push_str(&e.id);
        if !e.name.is_empty() {
            s.push(' ');
            s.push_str(&e.name);
        }
        s.push('\n');
        for h in &e.hashes {
            s.push_str(h);
            s.push('\n');
        }
    }
    s
}

/// drivers.json converted to a list file.
fn convert(feed: &[u8], date: &str) -> Result<String, String> {
    let text = std::str::from_utf8(feed).map_err(|_| "drivers.json is not valid UTF-8 text".to_string())?;
    Ok(write_list(&entries(read_feed(text)?), date))
}

// ---------------------------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------------------------

/// "2026-12-14 18:22:38 UTC"
fn utc_text(t: &windows_sys::Win32::Foundation::SYSTEMTIME) -> String {
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
}

fn filetime_utc_text(ft: u64) -> Option<String> {
    use windows_sys::Win32::System::Time::FileTimeToSystemTime;
    let f = crate::win::u64_to_ft(ft);
    let mut st = unsafe { std::mem::zeroed() };
    (unsafe { FileTimeToSystemTime(&f, &mut st) } != 0).then(|| utc_text(&st))
}

/// A time of the file system as FILETIME ticks (UTC).
fn system_time_ticks(t: SystemTime) -> Option<u64> {
    let d = t.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    Some(d.as_secs() * 10_000_000 + u64::from(d.subsec_nanos() / 100) + 116_444_736_000_000_000)
}

fn system_time_utc_text(t: SystemTime) -> Option<String> {
    filetime_utc_text(system_time_ticks(t)?)
}

/// Downloads the latest list from www.loldrivers.io, or reads a drivers.json downloaded
/// beforehand (`from`), checks it and saves it in the data folder. The only place where
/// DeltaScope connects to loldrivers.io. Returns what was done, for the user.
pub fn update(from: Option<&str>, p: &ScanProgress) -> Result<String, String> {
    let (feed, date) = match from {
        Some(f) => {
            p.set_phase("Reading drivers.json…");
            let m = fs::metadata(f).map_err(|e| format!("{}: {}", f, e))?;
            if m.len() > MAX_FEED as u64 {
                return Err(format!("{}: too large for a list of drivers", f));
            }
            let feed = fs::read(f).map_err(|e| format!("{}: {}", f, e))?;
            (feed, m.modified().ok().and_then(system_time_utc_text))
        }
        None => download(p)?,
    };
    let date = date.or_else(|| filetime_utc_text(crate::win::filetime_now())).unwrap_or_default();
    p.set_phase("Checking the list…");
    let text = convert(&feed, &date)?;
    drop(feed);
    let builtin = builtin();
    let list = DriverList::parse(&text)
        .and_then(|l| l.plausible(&builtin).map(|_| l))
        .map_err(|e| format!("The list received does not look right ({}): the current list is kept.", e))?;
    let path = list_file();
    let tmp = path.with_extension("txt.tmp");
    let saved = fs::write(&tmp, &text).and_then(|_| fs::rename(&tmp, &path));
    if let Err(e) = saved {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Cannot save {}: {}", path.display(), e));
    }
    let malicious = list.drivers.iter().filter(|d| d.malicious).count() as u64;
    let hashes = list.hash_lines as u64;
    let now = crate::win::filetime_now();
    let list = DriverList { downloaded: true, fetched: now, ..list };
    let mut msg = format!(
        "List of known vulnerable and malicious drivers updated: {}, {} of them malicious, {} hashes. Saved in {}.",
        list.describe(),
        text::num(malicious),
        text::num(hashes),
        path.display()
    );
    let used = if list.date >= builtin.date {
        Arc::new(list)
    } else {
        msg.push_str(&format!(" The built-in list is newer ({}): it stays in use.", builtin.describe()));
        Arc::new(DriverList { fetched: now, ..builtin })
    };
    *LIST.write().unwrap_or_else(|e| e.into_inner()) = Some(used);
    Ok(msg)
}

/// WinHTTP, declared here (the windows-sys features of the project do not include it).
mod winhttp {
    use std::ffi::c_void;
    windows_targets::link!("winhttp.dll" "system" fn WinHttpOpen(agent: *const u16, access_type: u32, proxy: *const u16, bypass: *const u16, flags: u32) -> *mut c_void);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpConnect(session: *mut c_void, server: *const u16, port: u16, reserved: u32) -> *mut c_void);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpOpenRequest(connect: *mut c_void, verb: *const u16, object: *const u16, version: *const u16, referrer: *const u16, accept_types: *const *const u16, flags: u32) -> *mut c_void);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpSetOption(handle: *mut c_void, option: u32, buffer: *const c_void, length: u32) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpSetTimeouts(handle: *mut c_void, resolve: i32, connect: i32, send: i32, receive: i32) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpSendRequest(request: *mut c_void, headers: *const u16, headers_length: u32, optional: *const c_void, optional_length: u32, total_length: u32, context: usize) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpReceiveResponse(request: *mut c_void, reserved: *mut c_void) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpQueryHeaders(request: *mut c_void, info_level: u32, name: *const u16, buffer: *mut c_void, length: *mut u32, index: *mut u32) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpQueryDataAvailable(request: *mut c_void, available: *mut u32) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpReadData(request: *mut c_void, buffer: *mut c_void, to_read: u32, read: *mut u32) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpCloseHandle(handle: *mut c_void) -> i32);

    pub const ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
    pub const ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
    pub const FLAG_SECURE: u32 = 0x0080_0000;
    pub const OPTION_REDIRECT_POLICY: u32 = 88;
    pub const REDIRECT_POLICY_NEVER: u32 = 0;
    pub const OPTION_DECOMPRESSION: u32 = 118;
    pub const DECOMPRESSION_GZIP_DEFLATE: u32 = 1 | 2;
    pub const QUERY_STATUS_CODE: u32 = 19;
    pub const QUERY_LAST_MODIFIED: u32 = 11;
    pub const QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
    pub const QUERY_FLAG_SYSTEMTIME: u32 = 0x4000_0000;
}

/// A WinHTTP handle, closed when dropped.
struct Internet(*mut c_void);

impl Drop for Internet {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                winhttp::WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn http_error(what: &str) -> String {
    let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
    let why = match code {
        12002 => "the server did not answer in time".to_string(),
        12007 => "the server name could not be resolved: is the PC connected to the Internet?".to_string(),
        12029 => "the connection to the server failed".to_string(),
        12030 => "the connection was closed".to_string(),
        12037 | 12038 | 12044 | 12045 | 12169 | 12175 => "the secure connection could not be established (certificate or TLS problem)".to_string(),
        _ => format!("WinHTTP error {}", code),
    };
    format!("Cannot download the list from {}: {} ({}).", FEED_HOST, why, what)
}

fn set_option(h: *mut c_void, option: u32, value: u32) -> bool {
    unsafe { winhttp::WinHttpSetOption(h, option, &value as *const u32 as *const c_void, 4) != 0 }
}

/// Downloads drivers.json over HTTPS (WinHTTP: the system proxy settings apply, the server
/// certificate is checked, redirections are refused). Returns it with the date it was published.
fn download(p: &ScanProgress) -> Result<(Vec<u8>, Option<String>), String> {
    use winhttp::*;
    p.set_phase(&format!("Downloading the list from {}…", FEED_HOST));
    let agent = crate::win::wide(&format!("DeltaScope/{}", env!("CARGO_PKG_VERSION")));
    let host = crate::win::wide(FEED_HOST);
    let path = crate::win::wide(FEED_PATH);
    let verb = crate::win::wide("GET");
    let none = std::ptr::null::<u16>;
    unsafe {
        let mut session = Internet(WinHttpOpen(agent.as_ptr(), ACCESS_TYPE_AUTOMATIC_PROXY, none(), none(), 0));
        if session.0.is_null() {
            // Before Windows 8.1
            session = Internet(WinHttpOpen(agent.as_ptr(), ACCESS_TYPE_DEFAULT_PROXY, none(), none(), 0));
        }
        if session.0.is_null() {
            return Err(http_error("open"));
        }
        WinHttpSetTimeouts(session.0, 30_000, 30_000, 30_000, 60_000);
        set_option(session.0, OPTION_DECOMPRESSION, DECOMPRESSION_GZIP_DEFLATE);
        let connection = Internet(WinHttpConnect(session.0, host.as_ptr(), 443, 0));
        if connection.0.is_null() {
            return Err(http_error("connect"));
        }
        let request = Internet(WinHttpOpenRequest(connection.0, verb.as_ptr(), path.as_ptr(), none(), none(), std::ptr::null(), FLAG_SECURE));
        if request.0.is_null() {
            return Err(http_error("request"));
        }
        // Only www.loldrivers.io: a redirection elsewhere is an error
        set_option(request.0, OPTION_REDIRECT_POLICY, REDIRECT_POLICY_NEVER);
        if WinHttpSendRequest(request.0, none(), 0, std::ptr::null(), 0, 0, 0) == 0 || WinHttpReceiveResponse(request.0, std::ptr::null_mut()) == 0 {
            return Err(http_error("send"));
        }
        let mut status = 0u32;
        let mut len = 4u32;
        let ok = WinHttpQueryHeaders(request.0, QUERY_STATUS_CODE | QUERY_FLAG_NUMBER, none(), &mut status as *mut u32 as *mut c_void, &mut len, std::ptr::null_mut());
        if ok == 0 || status != 200 {
            return Err(format!("Cannot download the list: {} answered with HTTP status {}.", FEED_HOST, status));
        }
        let mut st: windows_sys::Win32::Foundation::SYSTEMTIME = std::mem::zeroed();
        let mut len = std::mem::size_of_val(&st) as u32;
        let ok = WinHttpQueryHeaders(request.0, QUERY_LAST_MODIFIED | QUERY_FLAG_SYSTEMTIME, none(), &mut st as *mut _ as *mut c_void, &mut len, std::ptr::null_mut());
        let date = (ok != 0 && st.wYear >= 2000).then(|| utc_text(&st));
        let mut data: Vec<u8> = Vec::new();
        let mut shown = 0usize;
        loop {
            if p.cancelled() {
                return Err(crate::compare::CANCELLED.into());
            }
            let mut available = 0u32;
            if WinHttpQueryDataAvailable(request.0, &mut available) == 0 {
                return Err(http_error("receive"));
            }
            if available == 0 {
                break;
            }
            let start = data.len();
            if start + available as usize > MAX_FEED {
                return Err(format!("Cannot download the list: {} sent more data than a list of drivers.", FEED_HOST));
            }
            data.resize(start + available as usize, 0);
            let mut read = 0u32;
            if WinHttpReadData(request.0, data[start..].as_mut_ptr() as *mut c_void, available, &mut read) == 0 {
                return Err(http_error("receive"));
            }
            data.truncate(start + read as usize);
            if read == 0 {
                break;
            }
            if data.len() >= shown + (1 << 20) {
                shown = data.len();
                p.set_phase(&format!("Downloading the list from {}… {}", FEED_HOST, text::size(shown as u64)));
            }
        }
        Ok((data, date))
    }
}

// ---------------------------------------------------------------------------------------------
// Hashes
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileHashes {
    /// SHA-256 of the whole file.
    pub sha256: [u8; 32],
    /// Authenticode hash (SHA-256); None for a file that is not a well-formed PE image.
    pub authentihash: Option<[u8; 32]>,
}

/// Parts of a PE file covered by its Authenticode hash, in the order they are hashed (the
/// Authenticode specification, "Calculating the PE Image Hash"): the headers without the checksum
/// and the certificate table entry, the sections in file order, then the data after them, up to
/// the certificate table. None when `head` (the start of the file) is not a PE image.
fn authenticode_ranges(head: &[u8], len: u64) -> Option<Vec<(u64, u64)>> {
    let u16_at = |o: usize| head.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |o: usize| head.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    if head.get(..2)? != b"MZ" {
        return None;
    }
    let pe = u32_at(0x3C)? as usize;
    if head.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe + 4;
    let sections = u16_at(coff + 2)? as usize;
    let optional_size = u16_at(coff + 16)? as usize;
    let opt = coff + 20;
    // Where the data directories and their count are: PE32 or PE32+
    let (dirs, count) = match u16_at(opt)? {
        0x10B => (opt + 96, u32_at(opt + 92)?),
        0x20B => (opt + 112, u32_at(opt + 108)?),
        _ => return None,
    };
    let checksum = opt + 64;
    let cert_entry = dirs + 4 * 8;
    let headers_size = u64::from(u32_at(opt + 60)?);
    let table = opt + optional_size;
    let table_end = table + sections * 40;
    if count < 5 || cert_entry + 8 > table || table_end > head.len() || (table_end as u64) > headers_size || headers_size > len {
        return None;
    }
    let cert_size = u64::from(u32_at(cert_entry + 4)?);
    let mut ranges = vec![(0, checksum as u64), (checksum as u64 + 4, cert_entry as u64), (cert_entry as u64 + 8, headers_size)];
    let mut raw: Vec<(u64, u64)> = (0..sections)
        .filter_map(|i| {
            let s = table + i * 40;
            Some((u64::from(u32_at(s + 20)?), u64::from(u32_at(s + 16)?)))
        })
        .filter(|(_, size)| *size > 0)
        .collect();
    raw.sort_unstable();
    let mut hashed = headers_size;
    for (start, size) in raw {
        if start + size > len {
            return None;
        }
        ranges.push((start, start + size));
        hashed += size;
    }
    // Data after the sections (debug data, padding), the certificate table excluded
    if len > hashed + cert_size {
        ranges.push((hashed, len - cert_size));
    }
    Some(ranges)
}

/// Authenticode hash of a PE image in memory.
fn authentihash_of(data: &[u8]) -> Option<[u8; 32]> {
    let mut h = Sha256::new();
    for (start, end) in authenticode_ranges(data, data.len() as u64)? {
        h.update(&data[start as usize..end as usize]);
    }
    Some(h.finalize().into())
}

/// SHA-256 of a whole file, read from the start.
fn sha256_stream(r: &mut impl Read) -> std::io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            return Ok(h.finalize().into());
        }
        h.update(&buf[..n]);
    }
}

/// Authenticode hash of a file too large to be read at once (`len` bytes).
fn authentihash_stream<R: Read + Seek>(r: &mut R, len: u64) -> std::io::Result<Option<[u8; 32]>> {
    let mut head = vec![0u8; (64 << 10).min(len as usize)];
    r.read_exact(&mut head)?;
    let Some(ranges) = authenticode_ranges(&head, len) else { return Ok(None) };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    for (start, end) in ranges {
        r.seek(SeekFrom::Start(start))?;
        let mut left = end - start;
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            r.read_exact(&mut buf[..n])?;
            h.update(&buf[..n]);
            left -= n as u64;
        }
    }
    Ok(Some(h.finalize().into()))
}

/// SHA-256 and Authenticode hash of a file.
pub fn hash_file(path: &str) -> std::io::Result<FileHashes> {
    let mut f = fs::File::open(path)?;
    let len = f.metadata()?.len();
    if len <= READ_AT_ONCE {
        let mut data = Vec::with_capacity(len as usize);
        f.read_to_end(&mut data)?;
        return Ok(FileHashes { sha256: Sha256::digest(&data).into(), authentihash: authentihash_of(&data) });
    }
    // A graphics driver can weigh 100 MB: both hashes at the same time, each reading the file
    let (sha256, authentihash) = rayon::join(|| sha256_stream(&mut f), || fs::File::open(path).and_then(|mut g| authentihash_stream(&mut g, len)));
    Ok(FileHashes { sha256: sha256?, authentihash: authentihash? })
}

struct Cached {
    size: u64,
    time: Option<SystemTime>,
    hashes: Option<FileHashes>,
}

static CACHE: Mutex<Option<HashMap<String, Cached>>> = Mutex::new(None);

/// Hashes of a file, computed once per path, size and time. None when it cannot be read.
pub fn file_hashes(path: &str) -> Option<FileHashes> {
    let m = fs::metadata(path).ok()?;
    if !m.is_file() || m.len() > MAX_FILE {
        return None;
    }
    let (size, time) = (m.len(), m.modified().ok());
    let key = path.to_lowercase();
    if let Some(c) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|c| c.get(&key)) {
        if c.size == size && c.time == time {
            return c.hashes;
        }
    }
    let hashes = hash_file(path).ok();
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let cache = cache.get_or_insert_with(HashMap::new);
    if cache.len() >= CACHE_MAX {
        cache.clear();
    }
    cache.insert(key, Cached { size, time, hashes });
    hashes
}

// ---------------------------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------------------------

fn is_sys(path: &str) -> bool {
    path.len() > 4 && path.is_char_boundary(path.len() - 4) && path[path.len() - 4..].eq_ignore_ascii_case(".sys")
}

/// The driver files behind a change: the driver of a service or of a loaded kernel module, a
/// .sys file, or the .sys files of a new folder.
fn driver_files(c: &Change) -> Vec<String> {
    if c.kind == ChangeKind::Deleted {
        return Vec::new();
    }
    match c.category.as_str() {
        "files" if c.is_dir => c.executables.iter().filter(|f| is_sys(f)).cloned().collect(),
        "files" if is_sys(&c.path) => vec![c.path.clone()],
        "drivers" | "kernel" => crate::compare::item_program(c).into_iter().collect(),
        "services" => crate::compare::item_program(c).filter(|f| is_sys(f)).into_iter().collect(),
        _ => Vec::new(),
    }
}

/// A change to compare with the list even in a place classified as noise: vulnerable drivers
/// are often dropped in a temporary folder before they are loaded.
pub fn concerns_drivers(c: &Change) -> bool {
    !driver_files(c).is_empty()
}

/// Compares the driver files of new or changed drivers, loaded kernel modules and .sys files
/// with the list. A match becomes a point of interest, even in a place classified as noise.
pub fn flag_changes(changes: &mut [Change], p: &ScanProgress, src: &crate::programs::Source) -> Result<(), String> {
    flag_with(&current(), changes, p, src)
}

fn flag_with(list: &DriverList, changes: &mut [Change], p: &ScanProgress, src: &crate::programs::Source) -> Result<(), String> {
    if list.drivers.is_empty() {
        return Ok(());
    }
    let targets: Vec<(usize, String)> = changes.iter().enumerate().flat_map(|(i, c)| driver_files(c).into_iter().map(move |f| (i, f))).collect();
    let mut seen = HashSet::new();
    let files: Vec<&String> = targets.iter().map(|(_, f)| f).filter(|f| seen.insert(f.to_lowercase())).take(MAX_FILES).collect();
    let found: HashMap<String, (KnownDriver, bool)> = files
        .par_iter()
        .filter_map(|f| {
            if p.cancelled() {
                return None;
            }
            let h = src.hashes(f)?;
            list.find(&h).map(|(d, by_code)| (f.to_lowercase(), (d.clone(), by_code)))
        })
        .collect();
    if p.cancelled() {
        return Err(crate::compare::CANCELLED.into());
    }
    for (i, f) in targets {
        let Some((d, by_code)) = found.get(&f.to_lowercase()) else { continue };
        let c = &mut changes[i];
        c.noise = false;
        c.add_reason(&d.reason());
        let fact = format!(
            "{}{} driver{}, {}: https://www.loldrivers.io/drivers/{}/",
            if c.is_dir { format!("{}: ", path_file_name(&f)) } else { String::new() },
            if d.malicious { "Malicious" } else { "Vulnerable" },
            if d.name.is_empty() { String::new() } else { format!(" {}", d.name) },
            if *by_code { "the same code as a listed sample, signed differently (same Authenticode hash)" } else { "this very file (same SHA-256)" },
            d.id
        );
        if !c.info.iter().any(|(k, v)| k == "LOLDrivers" && *v == fact) {
            c.info.push(("LOLDrivers".into(), fact));
        }
    }
    Ok(())
}

/// The note of a security check about the list used.
pub fn check_note(checked: bool) -> String {
    if checked {
        format!("Drivers were compared with the list of known vulnerable and malicious drivers: {}.", current().describe())
    } else {
        "Drivers were not compared with the list of known vulnerable and malicious drivers: it is done with the signature check.".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SysItem;

    const TEST_ID: &str = "11111111-2222-3333-4444-555555555555";

    fn hex(h: &[u8]) -> String {
        h.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn drivers_dir() -> String {
        format!(r"{}\System32\drivers", crate::win::windows_dir())
    }

    /// .sys files of C:\Windows\System32\drivers, sorted by name.
    fn system_drivers() -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(drivers_dir())
            .unwrap()
            .flatten()
            .map(|e| e.path().to_string_lossy().to_string())
            .filter(|p| is_sys(p) && fs::metadata(p).is_ok_and(|m| m.is_file()))
            .collect();
        v.sort();
        v
    }

    /// The hash Windows computes to look a file up in its catalogs (SHA-256).
    fn windows_catalog_hash(path: &str) -> Option<[u8; 32]> {
        use windows_sys::Win32::Foundation::GENERIC_READ;
        use windows_sys::Win32::Security::Cryptography::Catalog::{
            CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminReleaseContext,
        };
        use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
        let w = crate::win::wide(path);
        let alg = crate::win::wide("SHA256");
        unsafe {
            let f = crate::win::Handle(CreateFileW(w.as_ptr(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()));
            if !f.is_valid() {
                return None;
            }
            let mut admin = 0isize;
            if CryptCATAdminAcquireContext2(&mut admin, std::ptr::null(), alg.as_ptr(), std::ptr::null(), 0) == 0 {
                return None;
            }
            let mut h = [0u8; 32];
            let mut size = 32u32;
            let ok = CryptCATAdminCalcHashFromFileHandle2(admin, f.0, &mut size, h.as_mut_ptr(), 0) != 0 && size == 32;
            CryptCATAdminReleaseContext(admin, 0);
            ok.then_some(h)
        }
    }

    fn crafted_list(entries: &[(&str, bool, &str, &[[u8; 32]])]) -> DriverList {
        let mut t = String::from("# test\nformat: 1\ndate: 2030-01-02 03:04:05 UTC\n");
        t.push_str(&format!("drivers: {}\nhashes: {}\n", entries.len(), entries.iter().map(|e| e.3.len()).sum::<usize>()));
        for (id, malicious, name, hashes) in entries {
            t.push_str(&format!("{} {} {}\n", if *malicious { "malicious" } else { "vulnerable" }, id, name));
            for h in *hashes {
                t.push_str(&hex(h));
                t.push('\n');
            }
        }
        DriverList::parse(&t).unwrap()
    }

    /// A list counts as the latest from its download on, even when LOLDrivers published it long
    /// before: updating clears the warning about an old list.
    #[test]
    fn list_age_counts_from_the_last_download() {
        let now = crate::win::filetime_now();
        let mut l = crafted_list(&[(TEST_ID, false, "first.sys", &[[1u8; 32]])]);
        l.date = filetime_utc_text(now - 45 * DAY_TICKS).unwrap();
        assert_eq!(l.age_days(), Some(45));
        l.fetched = now - 2 * DAY_TICKS;
        assert_eq!(l.age_days(), Some(2));
        l.date = "not a date".into();
        assert_eq!(l.age_days(), None);
    }

    #[test]
    fn built_in_list() {
        let l = builtin();
        assert!(l.drivers.len() >= MIN_DRIVERS && l.hash_lines >= MIN_HASHES, "{}", l.describe());
        assert!(is_date(&l.date));
        assert!(l.drivers.iter().any(|d| d.malicious) && l.drivers.iter().any(|d| !d.malicious));
        assert!(l.describe().starts_with("LOLDrivers list of 20") && l.describe().ends_with("drivers, built in)"));
        // SmSerl64.sys, a modem driver of Windows itself (still in WinSxS on Windows 11 24H2):
        // by the SHA-256 of the file, and by its Authenticode hash
        let file = parse_hash("e599200c44eca5eb06475f90f67a58723b30c3c2887bd12ed7c31ff1042382ea").unwrap();
        let code = parse_hash("c9b2be7c9a161967aa5028fa9ea400bb3bb8e70919bf69f6629c62dbe187d4c9").unwrap();
        let (d, by_code) = l.find(&FileHashes { sha256: file, authentihash: None }).unwrap();
        assert_eq!((d.name.as_str(), d.id.as_str(), d.malicious, by_code), ("smserl64.sys", "09c46890-5aa1-4122-962e-7ed94754e710", false, false));
        let (d, by_code) = l.find(&FileHashes { sha256: [0; 32], authentihash: Some(code) }).unwrap();
        assert_eq!((d.name.as_str(), by_code), ("smserl64.sys", true));
        assert!(d.reason().starts_with("Known vulnerable driver (LOLDrivers: smserl64.sys): attackers load it"));
        // The SHA-256 of an empty file is not in it
        let empty: [u8; 32] = Sha256::digest(b"").into();
        assert!(l.find(&FileHashes { sha256: empty, authentihash: None }).is_none());
    }

    #[test]
    fn list_files() {
        let a = [0xABu8; 32];
        let b = [2u8; 32];
        let l = crafted_list(&[(TEST_ID, false, "first.sys", &[a, b]), ("aaaaaaaa-2222-3333-4444-555555555555", true, "", &[b])]);
        assert_eq!((l.drivers.len(), l.hash_lines, l.date.as_str()), (2, 3, "2030-01-02 03:04:05 UTC"));
        // A hash shared by two drivers points to the malicious one
        assert!(l.find(&FileHashes { sha256: b, authentihash: None }).unwrap().0.malicious);
        assert_eq!(l.find(&FileHashes { sha256: [3; 32], authentihash: Some(a) }).unwrap().0.name, "first.sys");
        assert!(l.find(&FileHashes { sha256: [3; 32], authentihash: Some([4; 32]) }).is_none());
        // Without a name, the id is shown
        let m = &l.drivers[1];
        assert_eq!(m.reason(), "Known malicious driver (LOLDrivers: aaaaaaaa-2222-3333-4444-555555555555): malware that runs in the kernel");

        let good = format!("format: 1\r\ndate: 2030-01-02 03:04:05 UTC\r\ndrivers: 1\r\nhashes: 1\r\nvulnerable {} x.sys\r\n{}\r\n", TEST_ID, hex(&a));
        assert!(DriverList::parse(&good).is_ok());
        let bad = [
            good.replace("hashes: 1", "hashes: 2"),                // cut short
            good.replace("format: 1", "format: 2"),                // unknown format
            good.replace("2030-01-02 03:04:05 UTC", "2030-01-02"), // date
            good.replace(TEST_ID, "not-an-id"),                    // id
            good.replace(&hex(&a), &hex(&a).to_uppercase()),       // hash in upper case
            good.replace(&hex(&a), &hex(&a)[..62]),                // short hash
            good.replace("vulnerable ", "harmless "),              // category
            format!("{}garbage\r\n", good),
        ];
        for t in &bad {
            assert!(DriverList::parse(t).is_err(), "{}", t);
        }
        assert_eq!(clean_name(" a\u{202E}b\tc\u{85}d  "), "ab c d");
        assert_eq!(clean_name(&"x".repeat(150)).len(), MAX_NAME);
    }

    #[test]
    fn feed_conversion() {
        let h = |c: char| c.to_string().repeat(64);
        let feed = format!(
            r#"{bom}[
  {{"Id": "{id}", "Verified": "TRUE", "Category": "vulnerable driver", "Tags": ["", "first\u0007.sys"],
    "Commands": {{"Command": "sc.exe create \"x\" binPath=C:\\windows\\temp\\x.sys", "Nested": [[[[{{}}]]], -1.5e3, true, null]}},
    "KnownVulnerableSamples": [
      {{"MD5": "x", "SHA256": "{a}", "Authentihash": {{"MD5": "y", "SHA256": " {upper} "}}, "ResearchEvidence": {{"Filename": "f.sys"}}}},
      {{"SHA256": "", "Authentihash": {{"SHA1": "z"}}}},
      "not an object",
      {{"SHA256": "{a}", "Authentihash": null}}
    ]}},
  {{"Id": "AAAAAAAA-2222-3333-4444-555555555555", "Category": "Malicious", "Tags": [],
    "KnownVulnerableSamples": [{{"SHA256": "{c}", "ResearchEvidence": {{"Filename": "{c}", "OriginalFilename": "orig\ud83d\ude00.sys"}}}}]}},
  {{"Id": "bbbbbbbb-2222-3333-4444-555555555555", "Category": "malicious", "Tags": 5,
    "KnownVulnerableSamples": [{{"SHA256": "{d}", "ResearchEvidence": {{"Filename": "{d}"}}}}]}},
  {{"Id": "cccccccc-2222-3333-4444-555555555555", "Category": "something else", "KnownVulnerableSamples": [{{"SHA256": "{e}"}}]}},
  {{"Id": "dddddddd", "Category": "malicious", "KnownVulnerableSamples": [{{"SHA256": "{e}"}}]}},
  {{"Id": "eeeeeeee-2222-3333-4444-555555555555", "Category": "malicious", "KnownVulnerableSamples": [{{"SHA1": "{e}"}}]}},
  "not an object"
]
"#,
            bom = '\u{feff}',
            id = TEST_ID,
            a = h('a'),
            upper = h('B'),
            c = h('c'),
            d = h('d'),
            e = h('e'),
        );
        let text = convert(feed.as_bytes(), "2030-01-02 03:04:05 UTC").unwrap();
        let expected = format!(
            "{}format: 1\ndate: 2030-01-02 03:04:05 UTC\ndrivers: 3\nhashes: 4\nvulnerable {} first .sys\n{}\n{}\n\
             malicious aaaaaaaa-2222-3333-4444-555555555555 orig\u{1F600}.sys\n{}\nmalicious bbbbbbbb-2222-3333-4444-555555555555\n{}\n",
            HEADER,
            TEST_ID,
            h('a'),
            h('b'),
            h('c'),
            h('d')
        );
        assert_eq!(text, expected);
        assert_eq!(DriverList::parse(&text).unwrap().drivers.len(), 3);

        // Deep nesting where it is skipped; not a list, cut short, broken, trailing data
        let deep = format!(
            r#"[{{"Id": "{}", "Category": "malicious", "X": {}{}, "KnownVulnerableSamples": [{{"SHA256": "{}"}}]}}]"#,
            TEST_ID,
            "[".repeat(100_000),
            "]".repeat(100_000),
            h('a')
        );
        assert_eq!(entries(read_feed(&deep).unwrap()).len(), 1);
        let bad = ["{}", "", "[", r#"[{"Id": "x"]"#, r#"[{"Id" "x"}]"#, r#"[{"Id": "a\qb"}]"#, "[1] 2", "[{\"Id\": \"\u{1}\"}]", "[[}]", r#"[{"Id": "\ud800"}]x"#];
        for b in bad {
            assert!(read_feed(b).is_err(), "{:?}", b);
        }
        assert!(convert(b"[\xff]", "2030-01-02 03:04:05 UTC").is_err());
        // A lone surrogate becomes a replacement character
        assert_eq!(Json::new(r#""\ud800x""#).string().unwrap(), "\u{FFFD}x");
    }

    #[test]
    fn authentihash_is_the_hash_windows_computes() {
        // Signed drivers of Windows (embedded or catalog signatures), and 32-bit (PE32) programs
        let mut files: Vec<String> = system_drivers().into_iter().take(150).collect();
        let wow = format!(r"{}\SysWOW64", crate::win::windows_dir());
        for f in ["kernel32.dll", "ntdll.dll", "user32.dll", "shell32.dll", "notepad.exe"] {
            files.push(format!(r"{}\{}", wow, f));
        }
        files.push(std::env::current_exe().unwrap().to_string_lossy().to_string());
        let mut compared = 0;
        for f in &files {
            let Some(windows) = windows_catalog_hash(f) else { continue };
            let ours = hash_file(f).unwrap();
            assert_eq!(ours.authentihash.map(|h| hex(&h)), Some(hex(&windows)), "{}", f);
            compared += 1;
        }
        assert!(compared >= 50, "only {} files compared", compared);
        // Not a PE image: no Authenticode hash
        assert_eq!(authentihash_of(b"MZ not a PE file"), None);
    }

    #[test]
    fn large_files_are_streamed() {
        // The largest DLL of System32, if one is too large to be read at once
        let dir = format!(r"{}\System32", crate::win::windows_dir());
        let largest = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().to_lowercase().ends_with(".dll"))
            .filter_map(|e| Some((e.metadata().ok()?.len(), e.path().to_string_lossy().to_string())))
            .max();
        let Some((len, f)) = largest.filter(|(len, _)| *len > READ_AT_ONCE) else { return };
        let streamed = hash_file(&f).unwrap();
        let data = fs::read(&f).unwrap();
        assert_eq!(data.len() as u64, len);
        assert_eq!(streamed, FileHashes { sha256: Sha256::digest(&data).into(), authentihash: authentihash_of(&data) });
        assert_eq!(windows_catalog_hash(&f).map(|h| hex(&h)), streamed.authentihash.map(|h| hex(&h)), "{}", f);
        // The streamed and in-memory ways agree on a small file too
        let sys = system_drivers().into_iter().next().unwrap();
        let data = fs::read(&sys).unwrap();
        let streamed = authentihash_stream(&mut std::io::Cursor::new(&data), data.len() as u64).unwrap();
        assert!(streamed.is_some() && streamed == authentihash_of(&data));
        assert_eq!(sha256_stream(&mut &data[..]).unwrap(), <[u8; 32]>::from(Sha256::digest(&data)));
    }

    #[test]
    fn known_sample_of_this_pc() {
        // A Windows component that LOLDrivers lists as vulnerable, present on some PCs only
        let Ok(dirs) = fs::read_dir(format!(r"{}\WinSxS", crate::win::windows_dir())) else { return };
        let Some(dir) = dirs.flatten().find(|e| e.file_name().to_string_lossy().starts_with("amd64_dual_mdmmot64.inf_")) else { return };
        let f = dir.path().join("SmSerl64.sys").to_string_lossy().to_string();
        let Ok(h) = hash_file(&f) else { return };
        let l = builtin();
        let Some((d, by_code)) = l.find(&h) else { return };
        assert_eq!((d.name.as_str(), by_code), ("smserl64.sys", false));
        // The Authenticode hash alone finds it too, and Windows computes the same
        assert_eq!(l.find(&FileHashes { sha256: [0; 32], ..h }).unwrap().0.name, "smserl64.sys");
        assert_eq!(windows_catalog_hash(&f), h.authentihash);
    }

    #[test]
    fn matching_a_crafted_entry() {
        // A harmless driver of this PC, put in a test list
        let sys = system_drivers().into_iter().next().unwrap();
        let h = file_hashes(&sys).unwrap();
        let code = h.authentihash.unwrap();
        let list = crafted_list(&[(TEST_ID, false, "harmless-test.sys", &[code])]);
        assert!(list.find(&h).unwrap().1);

        let item = |cat: &str, prop: &str| {
            let mut it = SysItem::new(cat, "Harmless");
            it.set(prop, sys.clone());
            it
        };
        let mut changes = vec![
            Change::new("files", ChangeKind::Added, sys.clone()),
            Change { new_item: Some(item("drivers", "File")), ..Change::new("drivers", ChangeKind::Added, "Harmless") },
            Change { new_item: Some(item("kernel", "Path")), ..Change::new("kernel", ChangeKind::Added, sys.clone()) },
            Change { is_dir: true, executables: vec![sys.clone()], noise: true, ..Change::new("files", ChangeKind::Added, drivers_dir()) },
            Change::new("files", ChangeKind::Deleted, sys.clone()),
            Change::new("files", ChangeKind::Added, format!(r"{}\notepad.exe", crate::win::windows_dir())),
        ];
        // The monitor checks these even in a noisy place
        let concerned: Vec<bool> = changes.iter().map(concerns_drivers).collect();
        assert_eq!(concerned, [true, true, true, true, false, false]);
        let p = ScanProgress::new();
        flag_with(&list, &mut changes, &p, &crate::programs::Source::DISK).unwrap();
        let reason = "Known vulnerable driver (LOLDrivers: harmless-test.sys): attackers load it to disable security software";
        for c in &changes[..4] {
            assert!(c.sensitive && c.reason == reason && !c.noise, "{:?}", c.category);
            let fact = c.info("LOLDrivers").unwrap();
            assert!(fact.contains("Vulnerable driver harmless-test.sys, the same code as a listed sample") && fact.ends_with(&format!("/drivers/{}/", TEST_ID)), "{}", fact);
        }
        assert!(changes[3].info("LOLDrivers").unwrap().starts_with(&format!("{}: ", path_file_name(&sys))));
        assert!(changes[4..].iter().all(|c| !c.sensitive && c.info.is_empty()));
        // Checked again: nothing added twice
        flag_with(&list, &mut changes, &p, &crate::programs::Source::DISK).unwrap();
        assert_eq!(changes[0].info.len(), 1);
        assert_eq!(changes[0].reason, reason);
    }

    #[test]
    fn hashes_are_cached_by_path_size_and_time() {
        let exe = std::env::current_exe().unwrap().to_string_lossy().to_string();
        let real = file_hashes(&exe).unwrap();
        assert_eq!(real, hash_file(&exe).unwrap());
        let m = fs::metadata(&exe).unwrap();
        let fake = FileHashes { sha256: [7; 32], authentihash: None };
        let put = |size: u64| {
            let mut c = CACHE.lock().unwrap();
            c.get_or_insert_with(HashMap::new).insert(exe.to_lowercase(), Cached { size, time: m.modified().ok(), hashes: Some(fake) });
        };
        // Same path, size and time: the cached hashes are used
        put(m.len());
        assert_eq!(file_hashes(&exe.to_uppercase()), Some(fake));
        // Another size: hashed again
        put(m.len() + 1);
        assert_eq!(file_hashes(&exe), Some(real));
    }
}
