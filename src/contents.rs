//! A snapshot opened on its own: every folder, file, registry key and value it lists, kept compact
//! in memory to browse and search them, and its system items.
//!
//! Folders and keys come in the snapshot's depth-first order, so the descendants of a node are the
//! nodes that follow it, up to its `end`, and their files or values follow one another too.

use std::collections::HashSet;
use std::time::Instant;

use rayon::prelude::*;

use crate::model::{
    fold_path, is_under, name_eq, path_combine, path_parent, Change, RegValue, ScanProgress, SnapshotHeader, SysItem,
};
use crate::snapshot::SnapshotReader;

/// No parent: a node at the top (a scanned folder or registry root).
pub const TOP: u32 = u32::MAX;
const DENIED: u8 = 1;
const REPARSE: u8 = 2;
/// Added above the scanned roots that share a drive or hive ("HKLM" above "HKLM\SOFTWARE" and
/// "HKLM\SYSTEM"): the snapshot holds no record of it.
const ADDED: u8 = 4;
/// Registry data longer than `MAX_STORED_DATA`: the snapshot keeps its hash only.
const NOT_STORED: u32 = u32::MAX;

/// A text kept in one of the arenas of `Contents`.
#[derive(Clone, Copy, Default)]
struct Span {
    at: u32,
    len: u32,
}

/// A folder or a registry key.
#[derive(Clone, Copy, Default)]
pub struct Node {
    /// Its name; the whole path for a node at the top
    name: Span,
    pub parent: u32,
    /// Index after its last descendant
    pub end: u32,
    /// Its files or values: `items..items + item_count`
    pub items: u32,
    pub item_count: u32,
    flags: u8,
    /// Folders only
    pub attr: u32,
    pub ctime: u64,
    pub mtime: u64,
}

impl Node {
    /// The folder or key could not be read (access denied).
    pub fn denied(&self) -> bool {
        self.flags & DENIED != 0
    }

    /// A link to another place (junction or symbolic link), not followed.
    pub fn reparse(&self) -> bool {
        self.flags & REPARSE != 0
    }

    /// A drive or hive above the scanned roots, not scanned itself.
    pub fn added(&self) -> bool {
        self.flags & ADDED != 0
    }
}

/// The drive ("C:\") or hive ("HKLM") a root lies on, when it is not that drive or hive itself.
fn base_of(path: &str) -> Option<&str> {
    let b = path.as_bytes();
    let base = if b.len() > 3 && b[1] == b':' && b[2] == b'\\' {
        &path[..3]
    } else if b.len() > 2 && b[..2].eq_ignore_ascii_case(b"HK") {
        &path[..path.find('\\')?]
    } else {
        return None;
    };
    (!name_eq(base.trim_end_matches('\\'), path.trim_end_matches('\\'))).then_some(base)
}

#[derive(Clone, Copy, Default)]
pub struct FileRow {
    name: Span,
    pub size: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub attr: u32,
    /// Index in `Contents::streams`, or `TOP` when the file has no alternate data stream
    streams: u32,
    /// See FileEntry::backdated
    pub backdated: u32,
}

#[derive(Clone, Copy, Default)]
pub struct ValueRow {
    name: Span,
    pub vtype: u32,
    /// Size of the data in bytes
    pub len: u32,
    /// In `Contents::data`; `len` is `NOT_STORED` when the snapshot kept only a hash
    data: Span,
}

/// Folders and files, or registry keys and values.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part {
    Files,
    Registry,
}

/// A folder or key (`Node`), or a file or value (`Item`), by index.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Entry {
    Node(u32),
    Item(u32),
}

/// How a list is sorted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sort {
    /// The snapshot's order: by name, folders first
    Name,
    /// Largest first
    Size,
    /// Most recent first
    Modified,
    Created,
}

/// What a search looks for: part of a name, or a whole name with * and ? as wildcards. Case is
/// ignored. With `in_data`, the text of registry values is searched too.
pub struct Needle {
    lower: String,
    pattern: Option<Vec<char>>,
    pub in_data: bool,
}

impl Needle {
    pub fn new(text: &str, in_data: bool) -> Option<Needle> {
        let t = text.trim();
        if t.is_empty() {
            return None;
        }
        let lower = t.to_lowercase();
        let pattern = t.contains(['*', '?']).then(|| lower.chars().collect());
        Some(Needle { lower, pattern, in_data })
    }

    pub fn matches(&self, name: &str) -> bool {
        match &self.pattern {
            Some(p) => crate::program_filter::wildcard(p, &name.to_lowercase()),
            None => contains_ci(name, &self.lower),
        }
    }

    /// Text found in the data of a value: always a part, wildcards are taken literally there.
    fn in_text(&self, text: &str) -> bool {
        contains_ci(text, &self.lower)
    }
}

/// A registry path written the way snapshots write it ("HKEY_LOCAL_MACHINE\SOFTWARE" becomes
/// "HKLM\SOFTWARE"; Registry Editor's "Computer\" is dropped), or None for a folder.
pub fn registry_path(text: &str) -> Option<String> {
    let t = text.trim().trim_matches('"').trim_end_matches('\\');
    let mut parts: Vec<&str> = t.split('\\').collect();
    let hk = |s: &str| s.len() >= 3 && s[..2].eq_ignore_ascii_case("HK") && s.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_');
    // "Computer" in the language of Windows
    if parts.len() > 1 && !hk(parts[0]) && parts[0].chars().all(char::is_alphabetic) && hk(parts[1]) {
        parts.remove(0);
    }
    let rest = &parts[1..];
    let root = match parts[0].to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => "HKLM",
        "HKCU" | "HKEY_CURRENT_USER" => "HKCU",
        "HKU" | "HKEY_USERS" => "HKU",
        // Merged views: their main part
        "HKCR" | "HKEY_CLASSES_ROOT" => r"HKLM\SOFTWARE\Classes",
        "HKCC" | "HKEY_CURRENT_CONFIG" => r"HKLM\SYSTEM\CurrentControlSet\Hardware Profiles\Current",
        _ => return None,
    };
    Some(std::iter::once(root).chain(rest.iter().copied()).collect::<Vec<_>>().join("\\"))
}

/// Whether `hay` contains `needle` (lower case), ignoring case.
pub fn contains_ci(hay: &str, needle: &str) -> bool {
    if needle.len() > hay.len() {
        return false;
    }
    if hay.is_ascii() && needle.is_ascii() {
        let (h, n) = (hay.as_bytes(), needle.as_bytes());
        return h.windows(n.len()).any(|w| w.iter().zip(n).all(|(a, b)| a.to_ascii_lowercase() == *b));
    }
    hay.to_lowercase().contains(needle)
}

pub struct Contents {
    pub header: SnapshotHeader,
    /// Names of folders, files, keys and values
    text: String,
    /// Registry data
    data: Vec<u8>,
    pub dirs: Vec<Node>,
    pub files: Vec<FileRow>,
    /// Alternate data streams: (name, size)
    streams: Vec<Vec<(String, u64)>>,
    pub keys: Vec<Node>,
    pub values: Vec<ValueRow>,
    pub system: Vec<SysItem>,
    /// What the snapshot recorded of the programs of its system items (since 2.4)
    pub programs: crate::programs::Recorded,
    /// Files that deserve a look whatever changed (see suspicious::concerns)
    pub concerns: Vec<Change>,
    /// What could not be read, when the snapshot file is damaged
    pub warnings: Vec<String>,
    pub load_ms: u64,
}

/// Builds the nodes of one part, record after record.
struct Builder {
    nodes: Vec<Node>,
    /// The ancestors of the next record: (index, path)
    stack: Vec<(u32, String)>,
}

impl Builder {
    fn new() -> Builder {
        Builder { nodes: Vec::new(), stack: Vec::new() }
    }

    /// Adds the node of the next record.
    fn push(&mut self, path: &str, mut node: Node, text: &mut String) -> Result<(), String> {
        let i = self.nodes.len() as u32;
        while let Some((top, p)) = self.stack.last() {
            if is_under(path, p) && !name_eq(path, p) {
                break;
            }
            self.nodes[*top as usize].end = i;
            self.stack.pop();
        }
        // A root below a drive or hive: that drive or hive is added above it, once for all its roots
        if self.stack.is_empty() {
            if let Some(base) = base_of(path) {
                // No items of its own, but its place in their order
                let added = Node { flags: ADDED, parent: TOP, name: add_text(text, base)?, items: node.items, ..Default::default() };
                self.nodes.push(added);
                self.stack.push((i, base.to_string()));
                return self.push(path, node, text);
            }
        }
        node.parent = self.stack.last().map_or(TOP, |(t, _)| *t);
        // The name is the path from the parent: one folder, or several when the snapshot did not
        // record the ones between
        let name = match self.stack.last() {
            None => path,
            Some((_, p)) => after(path, p),
        };
        node.name = add_text(text, name)?;
        self.nodes.push(node);
        self.stack.push((i, path.to_string()));
        Ok(())
    }

    fn finish(mut self) -> Vec<Node> {
        let n = self.nodes.len() as u32;
        for (i, _) in self.stack.drain(..) {
            self.nodes[i as usize].end = n;
        }
        self.nodes
    }
}

/// What follows `prefix` in `path` (which `is_under` it), without the separator.
fn after<'a>(path: &'a str, prefix: &str) -> &'a str {
    let skip = prefix.trim_end_matches('\\').chars().count();
    path.char_indices().nth(skip).map_or("", |(b, _)| &path[b..]).trim_start_matches('\\')
}

fn add_text(text: &mut String, s: &str) -> Result<Span, String> {
    let at = text.len();
    text.push_str(s);
    if text.len() > u32::MAX as usize {
        return Err(TOO_LARGE.into());
    }
    Ok(Span { at: at as u32, len: s.len() as u32 })
}

const TOO_LARGE: &str = "This snapshot is too large to open on its own";

fn check(p: &ScanProgress) -> Result<(), String> {
    if p.cancelled() {
        Err(crate::compare::CANCELLED.into())
    } else {
        Ok(())
    }
}

struct FilesPart {
    text: String,
    nodes: Vec<Node>,
    files: Vec<FileRow>,
    streams: Vec<Vec<(String, u64)>>,
    concerns: Vec<Change>,
    error: Option<String>,
}

struct RegistryPart {
    text: String,
    data: Vec<u8>,
    nodes: Vec<Node>,
    values: Vec<ValueRow>,
    error: Option<String>,
}

fn load_files(r: &SnapshotReader, p: &ScanProgress) -> Result<FilesPart, String> {
    let mut out =
        FilesPart { text: String::new(), nodes: Vec::new(), files: Vec::new(), streams: Vec::new(), concerns: Vec::new(), error: None };
    if !r.header.has_files {
        return Ok(out);
    }
    let mut it = r.dirs().map_err(|e| e.to_string())?;
    let mut b = Builder::new();
    for (n, d) in (&mut it).enumerate() {
        let node = Node {
            items: out.files.len() as u32,
            item_count: d.files.len() as u32,
            flags: if d.denied { DENIED } else { 0 } | if d.reparse { REPARSE } else { 0 },
            attr: d.attr,
            ctime: d.ctime,
            mtime: d.mtime,
            ..Default::default()
        };
        b.push(&d.path, node, &mut out.text)?;
        if out.concerns.len() < crate::suspicious::MAX_FLAGGED {
            crate::suspicious::flag_dir(&d, &mut out.concerns);
        }
        for f in d.files {
            let streams = if f.streams.is_empty() {
                TOP
            } else {
                out.streams.push(f.streams);
                out.streams.len() as u32 - 1
            };
            let name = add_text(&mut out.text, &f.name)?;
            out.files.push(FileRow { name, size: f.size, mtime: f.mtime, ctime: f.ctime, attr: f.attr, streams, backdated: f.backdated });
        }
        if out.files.len() >= u32::MAX as usize - 1 {
            return Err(TOO_LARGE.into());
        }
        if n & 1023 == 0 {
            p.dirs.store(n as u64, std::sync::atomic::Ordering::Relaxed);
            p.files.store(out.files.len() as u64, std::sync::atomic::Ordering::Relaxed);
            check(p)?;
        }
    }
    out.error = it.error.take();
    out.nodes = b.finish();
    p.dirs.store(out.nodes.len() as u64, std::sync::atomic::Ordering::Relaxed);
    p.files.store(out.files.len() as u64, std::sync::atomic::Ordering::Relaxed);
    Ok(out)
}

fn load_registry(r: &SnapshotReader, p: &ScanProgress) -> Result<RegistryPart, String> {
    let mut out = RegistryPart { text: String::new(), data: Vec::new(), nodes: Vec::new(), values: Vec::new(), error: None };
    if !r.header.has_registry {
        return Ok(out);
    }
    let mut it = r.keys().map_err(|e| e.to_string())?;
    let mut b = Builder::new();
    for (n, k) in (&mut it).enumerate() {
        let node = Node {
            items: out.values.len() as u32,
            item_count: k.values.len() as u32,
            flags: if k.denied { DENIED } else { 0 },
            mtime: k.mtime,
            ..Default::default()
        };
        b.push(&k.path, node, &mut out.text)?;
        for v in k.values {
            let name = add_text(&mut out.text, &v.name)?;
            let data = match &v.data {
                Some(d) => {
                    let at = out.data.len();
                    out.data.extend_from_slice(d);
                    if out.data.len() > u32::MAX as usize {
                        return Err(TOO_LARGE.into());
                    }
                    Span { at: at as u32, len: d.len() as u32 }
                }
                None => Span { at: 0, len: NOT_STORED },
            };
            out.values.push(ValueRow { name, vtype: v.vtype, len: v.len, data });
        }
        if out.values.len() >= u32::MAX as usize - 1 {
            return Err(TOO_LARGE.into());
        }
        if n & 1023 == 0 {
            p.keys.store(n as u64, std::sync::atomic::Ordering::Relaxed);
            p.values.store(out.values.len() as u64, std::sync::atomic::Ordering::Relaxed);
            check(p)?;
        }
    }
    out.error = it.error.take();
    out.nodes = b.finish();
    p.keys.store(out.nodes.len() as u64, std::sync::atomic::Ordering::Relaxed);
    p.values.store(out.values.len() as u64, std::sync::atomic::Ordering::Relaxed);
    Ok(out)
}

impl Contents {
    /// Reads a whole snapshot file. Its three parts are read at the same time.
    pub fn load(path: &str, p: &ScanProgress) -> Result<Contents, String> {
        let t = Instant::now();
        let r = SnapshotReader::open(path).map_err(|e| format!("{}: {}", path, e))?;
        p.set_phase("Reading the snapshot…");
        let ((files, registry), system) = rayon::join(
            || rayon::join(|| load_files(&r, p), || load_registry(&r, p)),
            || if r.header.has_system { r.system().map_err(|e| e.to_string()) } else { Ok(Vec::new()) },
        );
        let (files, registry) = (files?, registry?);
        let mut warnings = Vec::new();
        if let Some(e) = &files.error {
            warnings.push(format!("The snapshot file is damaged: the folders and files after this point could not be read ({}).", e));
        }
        if let Some(e) = &registry.error {
            warnings.push(format!("The snapshot file is damaged: the registry keys after this point could not be read ({}).", e));
        }
        let system = match system {
            Ok(s) => s,
            Err(e) => {
                warnings.push(format!("The snapshot file is damaged: its system items could not be read ({}).", e));
                Vec::new()
            }
        };
        p.sys_items.store(system.len() as u64, std::sync::atomic::Ordering::Relaxed);
        let programs = match r.programs() {
            Ok(v) => crate::programs::Recorded::new(v),
            Err(e) => {
                warnings.push(format!("The snapshot file is damaged: the signatures of its programs could not be read ({}).", e));
                crate::programs::Recorded::default()
            }
        };
        // One arena for the names of both parts: the registry's come after the files'
        let shift = files.text.len() as u64;
        if shift + registry.text.len() as u64 > u32::MAX as u64 {
            return Err(TOO_LARGE.into());
        }
        let mut text = files.text;
        text.push_str(&registry.text);
        let mut keys = registry.nodes;
        let mut values = registry.values;
        for k in &mut keys {
            k.name.at += shift as u32;
        }
        for v in &mut values {
            v.name.at += shift as u32;
        }
        Ok(Contents {
            header: r.header.clone(),
            text,
            data: registry.data,
            dirs: files.nodes,
            files: files.files,
            streams: files.streams,
            keys,
            values,
            system,
            programs,
            concerns: files.concerns,
            warnings,
            load_ms: t.elapsed().as_millis() as u64,
        })
    }

    fn str(&self, s: Span) -> &str {
        self.text.get(s.at as usize..(s.at + s.len) as usize).unwrap_or("")
    }

    pub fn nodes(&self, part: Part) -> &[Node] {
        match part {
            Part::Files => &self.dirs,
            Part::Registry => &self.keys,
        }
    }

    /// The name of a folder or key; the whole path for one at the top.
    pub fn node_name(&self, part: Part, i: u32) -> &str {
        self.str(self.nodes(part)[i as usize].name)
    }

    pub fn item_name(&self, part: Part, i: u32) -> &str {
        match part {
            Part::Files => self.str(self.files[i as usize].name),
            Part::Registry => self.str(self.values[i as usize].name),
        }
    }

    pub fn name(&self, part: Part, e: Entry) -> &str {
        match e {
            Entry::Node(i) => self.node_name(part, i),
            Entry::Item(i) => self.item_name(part, i),
        }
    }

    /// The whole path of a folder or key.
    pub fn node_path(&self, part: Part, i: u32) -> String {
        let nodes = self.nodes(part);
        let mut chain = vec![i];
        let mut n = i;
        while nodes[n as usize].parent != TOP && chain.len() < 4096 {
            n = nodes[n as usize].parent;
            chain.push(n);
        }
        let mut path = String::new();
        for &c in chain.iter().rev() {
            let name = self.node_name(part, c);
            path = if path.is_empty() { name.to_string() } else { path_combine(&path, name) };
        }
        path
    }

    /// The folder or key that holds a file or value (by binary search: items follow node order).
    pub fn item_node(&self, part: Part, item: u32) -> u32 {
        let nodes = self.nodes(part);
        // The last node whose items start at or before `item` and that has items
        let i = nodes.partition_point(|n| n.items <= item);
        let mut i = i.saturating_sub(1);
        while i > 0 && nodes[i].item_count == 0 {
            i -= 1;
        }
        i as u32
    }

    /// Where an entry is: its folder or key for a file or value, its parent for a folder or key.
    pub fn location(&self, part: Part, e: Entry) -> String {
        match e {
            Entry::Item(i) => self.node_path(part, self.item_node(part, i)),
            Entry::Node(i) => {
                let parent = self.nodes(part)[i as usize].parent;
                if parent == TOP {
                    String::new()
                } else {
                    self.node_path(part, parent)
                }
            }
        }
    }

    pub fn path(&self, part: Part, e: Entry) -> String {
        match e {
            Entry::Node(i) => self.node_path(part, i),
            Entry::Item(i) => {
                let key = self.node_path(part, self.item_node(part, i));
                match part {
                    Part::Files => path_combine(&key, self.item_name(part, i)),
                    // A value is shown as "key > name", as in comparisons
                    Part::Registry => format!("{}{}{}", key, crate::model::SEP, crate::text::value_name(self.item_name(part, i))),
                }
            }
        }
    }

    /// The nodes at the top, or the children of a node.
    pub fn children(&self, part: Part, of: Option<u32>) -> Vec<u32> {
        let nodes = self.nodes(part);
        let (mut j, end) = match of {
            None => (0, nodes.len() as u32),
            Some(i) => (i + 1, nodes[i as usize].end),
        };
        let mut out = Vec::new();
        while j < end {
            out.push(j);
            j = nodes[j as usize].end.max(j + 1);
        }
        out
    }

    /// The folders or keys, then the files or values, of a node (or the nodes at the top).
    pub fn list(&self, part: Part, of: Option<u32>) -> Vec<Entry> {
        let mut v: Vec<Entry> = self.children(part, of).into_iter().map(Entry::Node).collect();
        if let Some(i) = of {
            let n = self.nodes(part)[i as usize];
            v.extend((n.items..n.items + n.item_count).map(Entry::Item));
        }
        v
    }

    /// The folder or key at this path (case ignored), if the snapshot lists it.
    pub fn find(&self, part: Part, path: &str) -> Option<u32> {
        let path = path.trim().trim_end_matches('\\');
        let tops = self.children(part, None);
        // The deepest top node that holds the path ("HKLM\SOFTWARE" rather than "HKLM")
        let top = tops
            .into_iter()
            .filter(|&t| is_under(path, self.node_name(part, t)) || name_eq(path, self.node_name(part, t).trim_end_matches('\\')))
            .max_by_key(|&t| self.node_name(part, t).len())?;
        let mut rest = after(path, self.node_name(part, top));
        let mut at = top;
        while !rest.is_empty() {
            // A child's name can hold several folders (see Builder::push)
            at = self.children(part, Some(at)).into_iter().find(|&c| is_under(rest, self.node_name(part, c)))?;
            rest = after(rest, self.node_name(part, at));
        }
        Some(at)
    }

    /// A file or value by its folder or key and its name.
    #[cfg(test)]
    pub fn find_item(&self, part: Part, node: u32, name: &str) -> Option<u32> {
        let n = self.nodes(part)[node as usize];
        (n.items..n.items + n.item_count).find(|&i| name_eq(self.item_name(part, i), name))
    }

    /// The range of files or values held by a node and its descendants.
    pub fn subtree_items(&self, part: Part, i: u32) -> std::ops::Range<u32> {
        let nodes = self.nodes(part);
        let n = nodes[i as usize];
        let last = nodes[(n.end.max(i + 1) - 1) as usize];
        n.items..(last.items + last.item_count).max(n.items)
    }

    /// Files, folders and bytes below a folder: (files, folders, bytes).
    pub fn folder_totals(&self, i: u32) -> (u64, u64, u64) {
        let r = self.subtree_items(Part::Files, i);
        let bytes = self.files[r.start as usize..r.end as usize].iter().map(|f| f.size).sum();
        let folders = (self.dirs[i as usize].end.max(i + 1) - i - 1) as u64;
        ((r.end - r.start) as u64, folders, bytes)
    }

    pub fn streams(&self, file: u32) -> &[(String, u64)] {
        match self.files[file as usize].streams {
            TOP => &[],
            s => self.streams.get(s as usize).map(|v| v.as_slice()).unwrap_or(&[]),
        }
    }

    /// A registry value as the comparison stores it (its data, when the snapshot kept it).
    pub fn value(&self, i: u32) -> RegValue {
        let v = self.values[i as usize];
        let data = (v.data.len != NOT_STORED)
            .then(|| self.data.get(v.data.at as usize..(v.data.at as usize + v.data.len as usize)).map(|d| d.to_vec()))
            .flatten();
        RegValue { name: self.str(v.name).to_string(), vtype: v.vtype, len: v.len, hash: 0, data }
    }

    /// The text of a string value (REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ, REG_LINK), when stored.
    fn value_text(&self, v: &ValueRow) -> Option<String> {
        if v.data.len == NOT_STORED || !matches!(v.vtype, 1 | 2 | 6 | 7) {
            return None;
        }
        let d = self.data.get(v.data.at as usize..(v.data.at as usize + v.data.len as usize))?;
        Some(crate::win::utf16_bytes(d))
    }

    /// The folders and files (or keys and values) below a node, or everywhere, that match.
    pub fn search(&self, part: Part, under: Option<u32>, needle: &Needle) -> Vec<Entry> {
        let nodes = self.nodes(part);
        let range = match under {
            None => 0..nodes.len() as u32,
            Some(i) => i..nodes[i as usize].end.max(i + 1),
        };
        range
            .into_par_iter()
            .flat_map_iter(|j| {
                let n = nodes[j as usize];
                let mut hits = Vec::new();
                // The node searched in is not one of its own results; its files are
                if Some(j) != under && !n.added() && needle.matches(self.node_name(part, j)) {
                    hits.push(Entry::Node(j));
                }
                for i in n.items..n.items + n.item_count {
                    let hit = needle.matches(self.item_name(part, i))
                        || (needle.in_data && part == Part::Registry && self.value_text(&self.values[i as usize]).is_some_and(|t| needle.in_text(&t)));
                    if hit {
                        hits.push(Entry::Item(i));
                    }
                }
                hits
            })
            .collect()
    }

    /// Sorts a list. Folders and keys stay first.
    pub fn sort(&self, part: Part, list: &mut [Entry], by: Sort) {
        if by == Sort::Name || part == Part::Registry {
            return;
        }
        let key = |e: &Entry| -> (bool, std::cmp::Reverse<u64>) {
            match *e {
                Entry::Node(i) => {
                    let n = &self.dirs[i as usize];
                    (false, std::cmp::Reverse(match by {
                        Sort::Modified => n.mtime,
                        Sort::Created => n.ctime,
                        _ => 0,
                    }))
                }
                Entry::Item(i) => {
                    let f = &self.files[i as usize];
                    (true, std::cmp::Reverse(match by {
                        Sort::Size => f.size,
                        Sort::Modified => f.mtime,
                        Sort::Created => f.ctime,
                        Sort::Name => 0,
                    }))
                }
            }
        };
        list.par_sort_by_key(key);
    }
}

/// The programs a snapshot lists, to tell whether one that an item starts still existed.
pub struct Listed {
    roots: Vec<String>,
    denied: Vec<String>,
    /// Folded paths of executable files
    exes: HashSet<String>,
    /// Files that deserve a look whatever changed; None when the snapshot has no files
    pub concerns: Option<Vec<Change>>,
}

impl Listed {
    pub fn of(c: &Contents) -> Listed {
        let mut l = Listed {
            roots: c.header.file_roots.clone(),
            denied: Vec::new(),
            exes: HashSet::new(),
            concerns: c.header.has_files.then(|| c.concerns.clone()),
        };
        if !c.header.has_files {
            l.roots.clear();
        }
        for (i, n) in c.dirs.iter().enumerate() {
            if n.denied() || n.reparse() {
                l.denied.push(c.node_path(Part::Files, i as u32));
            }
            let mut dir: Option<String> = None;
            for f in n.items..n.items + n.item_count {
                let name = c.item_name(Part::Files, f);
                if crate::rules::is_executable(name) {
                    let d = dir.get_or_insert_with(|| c.node_path(Part::Files, i as u32));
                    l.exes.insert(fold_path(&path_combine(d, name)));
                }
            }
        }
        l
    }

    /// Reads only the executable files of a snapshot, for a security check without browsing.
    pub fn read(r: &SnapshotReader, p: &ScanProgress) -> Result<Listed, String> {
        let mut l = Listed { roots: Vec::new(), denied: Vec::new(), exes: HashSet::new(), concerns: None };
        if !r.header.has_files {
            return Ok(l);
        }
        let mut concerns = Vec::new();
        let mut it = r.dirs().map_err(|e| e.to_string())?;
        for (n, d) in (&mut it).enumerate() {
            if d.denied || d.reparse {
                l.denied.push(d.path.clone());
            }
            if concerns.len() < crate::suspicious::MAX_FLAGGED {
                crate::suspicious::flag_dir(&d, &mut concerns);
            }
            for f in &d.files {
                if crate::rules::is_executable(&f.name) {
                    l.exes.insert(fold_path(&path_combine(&d.path, &f.name)));
                }
            }
            if n & 4095 == 0 {
                check(p)?;
            }
        }
        // A damaged file lists only part of the folders: nothing can be said to be missing then
        if it.error.is_none() {
            l.roots = r.header.file_roots.clone();
        }
        l.concerns = Some(concerns);
        Ok(l)
    }

    #[cfg(test)]
    pub fn for_tests(roots: &[&str], exes: &[&str]) -> Listed {
        Listed {
            roots: roots.iter().map(|s| s.to_string()).collect(),
            denied: Vec::new(),
            exes: exes.iter().map(|s| fold_path(s)).collect(),
            concerns: None,
        }
    }

    /// Whether the snapshot lists this file: None when it did not look in its folder, or does not
    /// keep track of this kind of file.
    pub fn exists(&self, file: &str) -> Option<bool> {
        if !crate::rules::is_executable(file) || !self.roots.iter().any(|r| is_under(file, r)) {
            return None;
        }
        let folder = path_parent(file);
        if self.denied.iter().any(|d| is_under(folder, d)) {
            return None;
        }
        Some(self.exes.contains(&fold_path(file)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DirRecord, FileEntry, RegKeyRecord};

/// Builds `Contents` from records.
fn from_records(header: SnapshotHeader, dirs: Vec<DirRecord>, keys: Vec<RegKeyRecord>) -> Contents {
    let mut text = String::new();
    let mut files = Vec::new();
    let mut streams = Vec::new();
    let mut b = Builder::new();
    for d in dirs {
        let node = Node {
            items: files.len() as u32,
            item_count: d.files.len() as u32,
            flags: if d.denied { DENIED } else { 0 },
            ..Default::default()
        };
        b.push(&d.path, node, &mut text).unwrap();
        for f in d.files {
            let s = if f.streams.is_empty() {
                TOP
            } else {
                streams.push(f.streams);
                streams.len() as u32 - 1
            };
            let name = add_text(&mut text, &f.name).unwrap();
            files.push(FileRow { name, size: f.size, mtime: f.mtime, ctime: f.ctime, attr: f.attr, streams: s, backdated: f.backdated });
        }
    }
    let dir_nodes = b.finish();
    let mut data = Vec::new();
    let mut values = Vec::new();
    let mut b = Builder::new();
    for k in keys {
        let node = Node { items: values.len() as u32, item_count: k.values.len() as u32, ..Default::default() };
        b.push(&k.path, node, &mut text).unwrap();
        for v in k.values {
            let name = add_text(&mut text, &v.name).unwrap();
            let span = match &v.data {
                Some(d) => {
                    let at = data.len() as u32;
                    data.extend_from_slice(d);
                    Span { at, len: d.len() as u32 }
                }
                None => Span { at: 0, len: NOT_STORED },
            };
            values.push(ValueRow { name, vtype: v.vtype, len: v.len, data: span });
        }
    }
    Contents {
        header,
        text,
        data,
        dirs: dir_nodes,
        files,
        streams,
        keys: b.finish(),
        values,
        system: Vec::new(),
        programs: Default::default(),
        concerns: Vec::new(),
        warnings: Vec::new(),
        load_ms: 0,
    }
}

    fn dir(path: &str, files: &[(&str, u64, u64)]) -> DirRecord {
        DirRecord {
            path: path.into(),
            files: files.iter().map(|(n, s, t)| FileEntry { name: n.to_string(), size: *s, mtime: *t, ..Default::default() }).collect(),
            ..Default::default()
        }
    }

    fn sample() -> Contents {
        let h = SnapshotHeader { has_files: true, has_registry: true, file_roots: vec![r"C:\".into()], ..Default::default() };
        let dirs = vec![
            dir(r"C:\", &[("pagefile.sys", 100, 1)]),
            dir(r"C:\Program Files", &[]),
            dir(r"C:\Program Files\App", &[("app.exe", 50, 5), ("readme.txt", 10, 9)]),
            dir(r"C:\Program Files\App\Plugins", &[("x.dll", 7, 3)]),
            dir(r"C:\Program Files (x86)", &[("setup.exe", 70, 2)]),
            DirRecord { path: r"C:\Secret".into(), denied: true, ..Default::default() },
            dir(r"C:\Users", &[]),
        ];
        let keys = vec![
            RegKeyRecord { path: r"HKLM\SOFTWARE".into(), ..Default::default() },
            RegKeyRecord {
                path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
                values: vec![
                    RegValue::from_data("Updater".into(), 1, &utf16(r"C:\Users\Bob\AppData\Roaming\upd.exe /quiet")),
                    RegValue::from_data("Count".into(), 4, &7u32.to_le_bytes()),
                    RegValue::from_data("Big".into(), 3, &[0u8; 4000]),
                ],
                denied: false,
                mtime: 0,
            },
            RegKeyRecord { path: r"HKLM\SYSTEM".into(), ..Default::default() },
        ];
        from_records(h, dirs, keys)
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect()
    }

    fn names(c: &Contents, part: Part, list: &[Entry]) -> Vec<String> {
        list.iter().map(|&e| c.name(part, e).to_string()).collect()
    }

    #[test]
    fn tree_of_folders() {
        let c = sample();
        let f = Part::Files;
        assert_eq!(names(&c, f, &c.list(f, None)), vec![r"C:\"]);
        let root = c.find(f, r"c:\").unwrap();
        assert_eq!(
            names(&c, f, &c.list(f, Some(root))),
            vec!["Program Files", "Program Files (x86)", "Secret", "Users", "pagefile.sys"]
        );
        let app = c.find(f, r"C:\PROGRAM FILES\app\").unwrap();
        assert_eq!(c.node_path(f, app), r"C:\Program Files\App");
        assert_eq!(names(&c, f, &c.list(f, Some(app))), vec!["Plugins", "app.exe", "readme.txt"]);
        assert_eq!(c.find(f, r"C:\Program Files\Nothing"), None);
        assert_eq!(c.find(f, r"D:\"), None);
        // Totals below a folder, and where a file is
        let pf = c.find(f, r"C:\Program Files").unwrap();
        assert_eq!(c.folder_totals(pf), (3, 2, 67));
        assert_eq!(c.folder_totals(root), (5, 6, 237));
        let exe = c.find_item(f, app, "APP.EXE").unwrap();
        assert_eq!(c.path(f, Entry::Item(exe)), r"C:\Program Files\App\app.exe");
        assert_eq!(c.location(f, Entry::Item(exe)), r"C:\Program Files\App");
        assert_eq!(c.location(f, Entry::Node(app)), r"C:\Program Files");
        assert_eq!(c.item_node(f, c.find_item(f, root, "pagefile.sys").unwrap()), root);
        assert!(c.dirs[c.find(f, r"C:\Secret").unwrap() as usize].denied());
    }

    #[test]
    fn registry_keys_and_values() {
        let c = sample();
        let r = Part::Registry;
        // The hive is added above the roots read in it
        assert_eq!(names(&c, r, &c.list(r, None)), vec!["HKLM"]);
        let hklm = c.find(r, "hklm").unwrap();
        assert!(c.keys[hklm as usize].added());
        assert_eq!(names(&c, r, &c.list(r, Some(hklm))), vec!["SOFTWARE", "SYSTEM"]);
        assert_eq!(c.node_path(r, c.find(r, r"HKLM\SYSTEM").unwrap()), r"HKLM\SYSTEM");
        // A key whose parents were not recorded hangs from the deepest one that was
        let run = c.find(r, r"hklm\software\microsoft\windows\currentversion\run").unwrap();
        assert_eq!(c.keys[run as usize].parent, c.find(r, r"HKLM\SOFTWARE").unwrap());
        assert_eq!(c.node_name(r, run), r"Microsoft\Windows\CurrentVersion\Run");
        assert_eq!(c.node_path(r, run), r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
        assert_eq!(names(&c, r, &c.list(r, Some(run))), vec!["Updater", "Count", "Big"]);
        let upd = c.find_item(r, run, "updater").unwrap();
        assert_eq!(c.path(r, Entry::Item(upd)), r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run > Updater");
        assert_eq!(crate::text::reg_value_text(&c.value(upd), 200), r"C:\Users\Bob\AppData\Roaming\upd.exe /quiet");
        assert_eq!(crate::text::reg_value_text(&c.value(upd + 1), 200), "0x00000007 (7)");
        // Data over 1 KB is not stored
        assert_eq!(c.value(upd + 2).data, None);
        assert_eq!(c.value(upd + 2).len, 4000);
    }

    #[test]
    fn find_paths_below_deep_roots() {
        let c = sample();
        let r = Part::Registry;
        // The path of a key whose parents were not recorded
        assert_eq!(c.find(r, r"HKLM\SOFTWARE\Microsoft"), None);
        assert!(c.find(r, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\").is_some());
        assert_eq!(c.find(r, r"HKCU"), None);
    }

    #[test]
    fn drives_above_folder_roots() {
        let h = SnapshotHeader { has_files: true, file_roots: vec![r"C:\Users".into(), r"D:\Data".into()], ..Default::default() };
        let c = from_records(
            h,
            vec![dir(r"C:\Users", &[("a.txt", 1, 1)]), dir(r"C:\Users\Bob", &[("b.txt", 2, 2)]), dir(r"D:\Data", &[("c.txt", 3, 3)])],
            Vec::new(),
        );
        let f = Part::Files;
        assert_eq!(names(&c, f, &c.list(f, None)), vec![r"C:\", r"D:\"]);
        let bob = c.find(f, r"C:\Users\Bob").unwrap();
        assert_eq!(c.node_path(f, bob), r"C:\Users\Bob");
        let b = c.find_item(f, bob, "b.txt").unwrap();
        assert_eq!(c.path(f, Entry::Item(b)), r"C:\Users\Bob\b.txt");
        let d = c.find_item(f, c.find(f, r"D:\Data").unwrap(), "c.txt").unwrap();
        assert_eq!(c.path(f, Entry::Item(d)), r"D:\Data\c.txt");
        // Searching does not find the drives added
        assert_eq!(names(&c, f, &c.search(f, None, &Needle::new("*", false).unwrap())).len(), 6);
        assert_eq!(c.folder_totals(c.find(f, r"C:\").unwrap()), (2, 2, 3));
    }

    #[test]
    fn search_names_and_data() {
        let c = sample();
        let f = Part::Files;
        let n = |t: &str| Needle::new(t, false).unwrap();
        assert_eq!(names(&c, f, &c.search(f, None, &n("app"))), vec!["App", "app.exe"]);
        assert_eq!(names(&c, f, &c.search(f, None, &n("*.EXE"))), vec!["app.exe", "setup.exe"]);
        assert_eq!(names(&c, f, &c.search(f, None, &n("program files*"))), vec!["Program Files", "Program Files (x86)"]);
        let app = c.find(f, r"C:\Program Files\App").unwrap();
        // Below a folder: its files and what its subfolders hold
        assert_eq!(names(&c, f, &c.search(f, Some(app), &n("x"))), vec!["app.exe", "readme.txt", "x.dll"]);
        assert_eq!(names(&c, f, &c.search(f, Some(app), &n("app"))), vec!["app.exe"]);
        assert!(Needle::new("  ", false).is_none());
        // Registry data, only when asked
        let r = Part::Registry;
        assert!(c.search(r, None, &n("roaming")).is_empty());
        let hits = c.search(r, None, &Needle::new("ROAMING\\upd", true).unwrap());
        assert_eq!(names(&c, r, &hits), vec!["Updater"]);
        assert_eq!(names(&c, r, &c.search(r, None, &n("run"))), vec![r"Microsoft\Windows\CurrentVersion\Run"]);
    }

    #[test]
    fn sorting_keeps_folders_first() {
        let c = sample();
        let f = Part::Files;
        let mut all = c.search(f, None, &Needle::new("*", false).unwrap());
        c.sort(f, &mut all, Sort::Size);
        assert_eq!(
            names(&c, f, &all),
            vec![
                r"C:\", "Program Files", "App", "Plugins", "Program Files (x86)", "Secret", "Users", "pagefile.sys", "setup.exe",
                "app.exe", "readme.txt", "x.dll"
            ]
        );
        c.sort(f, &mut all, Sort::Modified);
        let files: Vec<String> = all.iter().filter(|e| matches!(e, Entry::Item(_))).map(|&e| c.name(f, e).to_string()).collect();
        assert_eq!(files, vec!["readme.txt", "app.exe", "x.dll", "setup.exe", "pagefile.sys"]);
    }

    #[test]
    fn registry_paths() {
        assert_eq!(registry_path(r"HKEY_LOCAL_MACHINE\SOFTWARE\x\"), Some(r"HKLM\SOFTWARE\x".into()));
        assert_eq!(registry_path(r"Ordinateur\HKEY_CURRENT_USER\Software"), Some(r"HKCU\Software".into()));
        assert_eq!(registry_path(r"hkcr\.exe"), Some(r"HKLM\SOFTWARE\Classes\.exe".into()));
        assert_eq!(registry_path("HKU"), Some("HKU".into()));
        assert_eq!(registry_path(r"C:\Windows"), None);
        assert_eq!(registry_path(r"C:\HKLM"), None);
        assert_eq!(registry_path(r"\\server\share"), None);
    }

    #[test]
    fn listed_programs() {
        let c = sample();
        let l = Listed::of(&c);
        assert_eq!(l.exists(r"C:\Program Files\App\APP.exe"), Some(true));
        assert_eq!(l.exists(r"C:\Program Files\App\gone.exe"), Some(false));
        // Only programs and scripts are tracked
        assert_eq!(l.exists(r"C:\Program Files\App\readme.txt"), None);
        // Not looked at: another drive, a folder that could not be read
        assert_eq!(l.exists(r"D:\Tools\x.exe"), None);
        assert_eq!(l.exists(r"C:\Secret\x.exe"), None);
        assert_eq!(l.exists(r"C:\Secret\Deeper\x.exe"), None);
    }
}
