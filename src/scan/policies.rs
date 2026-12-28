//! Local Group Policy (category "policies"): every setting that the Local Group Policy Editor
//! (gpedit.msc) keeps in its files, so that a comparison shows exactly which policy changed.
//! - Registry-based settings (the Administrative Templates, and the other settings stored the same
//!   way) come from the Registry.pol files. Each one is named after its policy in the
//!   Administrative Templates (%SystemRoot%\PolicyDefinitions).
//! - Startup, shutdown, logon and logoff scripts come from scripts.ini and psscripts.ini.
//! - The advanced audit policy set in the editor comes from audit.csv.
//!
//! There is one policy object for the computer and one for all users, and there can be one for
//! Administrators, one for Non-administrators and one for each user. They are read straight from
//! %SystemRoot%\System32\GroupPolicy and GroupPolicyUsers, which users can read without
//! administrator rights. The editor's other Security Settings live in the local security database
//! rather than in these files: they are the "secpolicy" category (secpolicy.rs). Policies that
//! come from a domain are not covered.

use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};

use crate::model::{fnv64, SysItem};
use crate::win::{
    self, from_wide, utf16_bytes, utf16_multi, wide, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD,
    REG_SZ,
};

windows_targets::link!("kernel32.dll" "system" fn GetUserPreferredUILanguages(flags: u32, count: *mut u32, buffer: *mut u16, size: *mut u32) -> i32);
windows_targets::link!("kernel32.dll" "system" fn MultiByteToWideChar(codepage: u32, flags: u32, src: *const u8, src_len: i32, dst: *mut u16, dst_len: i32) -> i32);

const CATEGORY: &str = "policies";
const REG_NONE: u32 = 0;
const MUI_LANGUAGE_NAME: u32 = 0x8;
const CP_ACP: u32 = 0;
/// Binary data longer than this is cut in "Value".
const MAX_HEX_BYTES: usize = 64;
/// Classes of a policy in the Administrative Templates (class "Both" has both bits).
const MACHINE: u8 = 1;
const USER: u8 = 2;
/// The per-user policy objects that are not for a single user, by the SID that names their folder.
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
const USERS_SID: &str = "S-1-5-32-545";

// ---------------------------------------------------------------------------------------------
// Policy objects
// ---------------------------------------------------------------------------------------------

/// One policy object of this PC.
struct Scope {
    /// "Computer", "All users", "Administrators", "Non-administrators" or "User <name>".
    name: String,
    /// Computer settings (policies of class Machine, startup and shutdown scripts) rather than
    /// user settings.
    machine: bool,
    /// The folder that holds its Registry.pol file and its Scripts folder.
    dir: PathBuf,
}

/// The policy objects this PC may have: the computer's, all users', then the per-user ones.
fn scopes() -> Vec<Scope> {
    let system = Path::new(win::windows_dir()).join("System32");
    let gp = system.join("GroupPolicy");
    let mut out = vec![
        Scope { name: "Computer".into(), machine: true, dir: gp.join("Machine") },
        Scope { name: "All users".into(), machine: false, dir: gp.join("User") },
    ];
    let users = system.join("GroupPolicyUsers");
    if let Ok(dir) = fs::read_dir(&users) {
        let mut sids: Vec<String> = dir
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        sids.sort_by_key(|s| s.to_uppercase());
        for sid in sids {
            out.push(Scope { name: user_scope(&sid), machine: false, dir: users.join(&sid).join("User") });
        }
    }
    out
}

/// The name of a per-user policy object, from the SID that names its folder.
fn user_scope(sid: &str) -> String {
    if sid.eq_ignore_ascii_case(ADMINISTRATORS_SID) {
        "Administrators".into()
    } else if sid.eq_ignore_ascii_case(USERS_SID) {
        "Non-administrators".into()
    } else {
        format!("User {}", account_name(sid).unwrap_or_else(|| sid.to_string()))
    }
}

/// The account of a SID: "alice" for an account of this PC, "DOMAIN\bob" for others.
pub(crate) fn account_name(sid: &str) -> Option<String> {
    let w = wide(sid);
    let mut psid: PSID = null_mut();
    if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut psid) } == 0 || psid.is_null() {
        return None;
    }
    let (mut name, mut domain) = ([0u16; 512], [0u16; 512]);
    let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
    let mut usage: SID_NAME_USE = 0;
    let ok = unsafe {
        LookupAccountSidW(
            null(),
            psid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut usage,
        )
    };
    unsafe { LocalFree(psid) };
    let (name, domain) = (from_wide(&name), from_wide(&domain));
    if ok == 0 || name.is_empty() {
        return None;
    }
    Some(if domain.is_empty() || domain.eq_ignore_ascii_case(&win::computer_name()) {
        name
    } else {
        format!(r"{}\{}", domain, name)
    })
}

/// The items found so far, by key: case-insensitive, as the snapshot compares them.
#[derive(Default)]
struct Items {
    list: Vec<SysItem>,
    index: HashMap<String, usize>,
}

impl Items {
    /// Adds an item; it replaces an earlier one with the same key.
    fn put(&mut self, it: SysItem) {
        match self.index.entry(it.key.to_uppercase()) {
            Entry::Occupied(e) => self.list[*e.get()] = it,
            Entry::Vacant(e) => {
                e.insert(self.list.len());
                self.list.push(it);
            }
        }
    }

    /// Adds an item next to an earlier one with the same key: this one gets " (2)", " (3)"...
    fn add(&mut self, mut it: SysItem) {
        let base = it.key.clone();
        let mut n = 1;
        while self.index.contains_key(&it.key.to_uppercase()) {
            n += 1;
            it.key = format!("{} ({})", base, n);
        }
        self.put(it);
    }
}

// ---------------------------------------------------------------------------------------------
// Registry.pol files
// ---------------------------------------------------------------------------------------------

/// One entry of a Registry.pol file: a registry value that the policy object sets, or a special
/// value name that says what to delete.
#[derive(Clone, Debug, PartialEq)]
struct PolEntry {
    key: String,
    value: String,
    vtype: u32,
    data: Vec<u8>,
}

/// The entries of a Registry.pol file, in file order: the "PReg" signature and version 1, then
/// `[key;value;type;size;data]` entries whose brackets, semicolons and strings are UTF-16LE.
/// A file with another header gives nothing; reading stops at a truncated or malformed entry.
fn parse_pol(b: &[u8]) -> Vec<PolEntry> {
    let mut out = Vec::new();
    if !b.starts_with(b"PReg") || b.get(4..8) != Some(&[1, 0, 0, 0][..]) {
        return out;
    }
    let mut r = PolReader { b, pos: 8 };
    while r.pos < b.len() {
        match r.entry() {
            Some(e) => out.push(e),
            None => break,
        }
    }
    out
}

/// Reads the fields of Registry.pol entries.
struct PolReader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl PolReader<'_> {
    fn unit(&mut self) -> Option<u16> {
        let c = self.b.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_le_bytes([c[0], c[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let c = self.b.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
    }

    /// A NUL-terminated string.
    fn string(&mut self) -> Option<String> {
        let mut units = Vec::new();
        loop {
            match self.unit()? {
                0 => return Some(String::from_utf16_lossy(&units)),
                u => units.push(u),
            }
        }
    }

    /// After a field: true at the ']' that ends the entry, false at the ';' before another field.
    fn end(&mut self) -> Option<bool> {
        match self.unit()? {
            0x5D => Some(true),
            0x3B => Some(false),
            _ => None,
        }
    }

    /// The next entry; None when it is truncated or malformed.
    fn entry(&mut self) -> Option<PolEntry> {
        if self.unit()? != 0x5B {
            return None;
        }
        let mut e = PolEntry { key: self.string()?, value: String::new(), vtype: REG_NONE, data: Vec::new() };
        // The fields after the key may be left out: "[key]" only creates the key
        if self.end()? {
            return Some(e);
        }
        e.value = self.string()?;
        if self.end()? {
            return Some(e);
        }
        e.vtype = self.u32()?;
        if self.end()? {
            return Some(e);
        }
        let size = self.u32()? as usize;
        if self.end()? {
            return Some(e);
        }
        e.data = self.b.get(self.pos..self.pos.checked_add(size)?)?.to_vec();
        self.pos += size;
        self.end()?.then_some(e)
    }
}

/// The item of a Registry.pol entry, named after its policy in `names` when there is one.
fn pol_item(scope: &Scope, e: &PolEntry, names: &Templates) -> SysItem {
    /// Where to look for the policy of an entry.
    enum Find<'a> {
        Value(&'a str),
        List,
        Nothing,
    }
    let name = e.value.as_str();
    // Special value names (see "Registry Policy File Format" on Microsoft Learn)
    let special = if name.starts_with("**") { name.trim_end().to_ascii_lowercase() } else { String::new() };
    let (path, value, find) = match special.as_str() {
        "" => {
            let value = if name.is_empty() && e.vtype == REG_NONE && e.data.is_empty() {
                "(key created by the policy)".to_string()
            } else {
                data_text(e.vtype, &e.data)
            };
            (value_path(&e.key, name), value, Find::Value(name))
        }
        "**delvals." | "**delvals" => {
            (format!(r"{}\*", e.key), "(every value deleted by the policy)".to_string(), Find::List)
        }
        "**deletevalues" => {
            (format!(r"{}\*", e.key), format!("(deleted by the policy: {})", name_list(&e.data)), Find::List)
        }
        "**deletekeys" => (
            format!(r"{}\* (subkeys)", e.key),
            format!("(subkeys deleted by the policy: {})", name_list(&e.data)),
            Find::Nothing,
        ),
        "**securekey" => {
            let secure = number(e.vtype, &e.data).is_some_and(|n| n != 0);
            (format!(r"{}\(secure key)", e.key), if secure { "yes" } else { "no" }.to_string(), Find::Nothing)
        }
        s if s.starts_with("**del.") => {
            let v = &name[6..];
            (value_path(&e.key, v), "(deleted by the policy)".to_string(), Find::Value(v))
        }
        s if s.starts_with("**soft.") => {
            let v = &name[7..];
            let value = format!("{} (only when not already set)", data_text(e.vtype, &e.data));
            (value_path(&e.key, v), value, Find::Value(v))
        }
        _ => (value_path(&e.key, name), data_text(e.vtype, &e.data), Find::Value(name)),
    };
    let policy = match find {
        Find::Value(v) => names.value_policy(scope.machine, &e.key, v),
        Find::List => names.list_policy(scope.machine, &e.key),
        Find::Nothing => None,
    };
    let mut it = SysItem::new(CATEGORY, format!("{}: {}", scope.name, path));
    it.set("Value", value);
    it.set("Type", type_name(e.vtype));
    it.set("Policy", policy.unwrap_or_default());
    it
}

/// "<key>\<value name>", with "(default)" for the unnamed value.
fn value_path(key: &str, value: &str) -> String {
    format!(r"{}\{}", key, if value.is_empty() { "(default)" } else { value })
}

/// "REG_SZ", "REG_DWORD"..., or "type <n>" for the rarer types.
fn type_name(vtype: u32) -> String {
    let name = match vtype {
        REG_NONE => "REG_NONE",
        REG_SZ => "REG_SZ",
        REG_EXPAND_SZ => "REG_EXPAND_SZ",
        REG_BINARY => "REG_BINARY",
        REG_DWORD => "REG_DWORD",
        REG_MULTI_SZ => "REG_MULTI_SZ",
        REG_QWORD => "REG_QWORD",
        _ => return format!("type {}", vtype),
    };
    name.to_string()
}

/// A REG_DWORD or REG_QWORD of the right size as a number.
fn number(vtype: u32, d: &[u8]) -> Option<u64> {
    match vtype {
        REG_DWORD => <[u8; 4]>::try_from(d).ok().map(|b| u32::from_le_bytes(b).into()),
        REG_QWORD => <[u8; 8]>::try_from(d).ok().map(u64::from_le_bytes),
        _ => None,
    }
}

/// Registry data as text: strings without their trailing NUL, multi-strings joined with " | ",
/// numbers in decimal, anything else in hex.
fn data_text(vtype: u32, d: &[u8]) -> String {
    if let Some(n) = number(vtype, d) {
        return n.to_string();
    }
    match vtype {
        REG_SZ | REG_EXPAND_SZ => utf16_bytes(d),
        REG_MULTI_SZ => utf16_multi(d).join(" | "),
        _ => hex(d),
    }
}

/// Lowercase hex bytes separated by spaces. Longer data is cut after MAX_HEX_BYTES bytes, with its
/// size and a checksum, so that a change further on still shows.
fn hex(d: &[u8]) -> String {
    let mut s = d.iter().take(MAX_HEX_BYTES).map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
    if d.len() > MAX_HEX_BYTES {
        s.push_str(&format!(" … ({} bytes, checksum {:016x})", d.len(), fnv64(d)));
    }
    s
}

/// The names listed by "**DeleteValues" and "**DeleteKeys": "a, b", or "none".
fn name_list(data: &[u8]) -> String {
    let names: Vec<String> = utf16_multi(data)
        .iter()
        .flat_map(|s| s.split(';'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if names.is_empty() {
        "none".into()
    } else {
        names.join(", ")
    }
}

// ---------------------------------------------------------------------------------------------
// Scripts
// ---------------------------------------------------------------------------------------------

/// A script of a scripts.ini or psscripts.ini file.
#[derive(Debug, PartialEq)]
struct Script {
    section: &'static str,
    order: u32,
    cmd: String,
    params: String,
}

/// The (section, key, value) lines of an INI file, in file order, trimmed.
fn ini_lines(text: &str) -> Vec<(&str, &str, &str)> {
    let mut out = Vec::new();
    let mut section = "";
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix('[') {
            section = rest.find(']').map_or(rest, |i| &rest[..i]).trim();
        } else if !line.starts_with(';') {
            if let Some((key, value)) = line.split_once('=') {
                out.push((section, key.trim(), value.trim()));
            }
        }
    }
    out
}

/// The scripts of two sections ("<n>CmdLine=" and "<n>Parameters=" lines; section and key names
/// in any case), by section then order.
fn scripts(text: &str, sections: [&'static str; 2]) -> Vec<Script> {
    let mut found: BTreeMap<(usize, u32), (String, String)> = BTreeMap::new();
    for (section, key, value) in ini_lines(text) {
        let Some(s) = sections.iter().position(|n| n.eq_ignore_ascii_case(section)) else {
            continue;
        };
        let digits = key.bytes().take_while(u8::is_ascii_digit).count();
        let Ok(order) = key[..digits].parse::<u32>() else {
            continue;
        };
        let what = &key[digits..];
        if what.eq_ignore_ascii_case("CmdLine") {
            found.entry((s, order)).or_default().0 = value.to_string();
        } else if what.eq_ignore_ascii_case("Parameters") {
            found.entry((s, order)).or_default().1 = value.to_string();
        }
    }
    found
        .into_iter()
        .filter(|(_, (cmd, _))| !cmd.is_empty())
        .map(|((s, order), (cmd, params))| Script { section: sections[s], order, cmd, params })
        .collect()
}

/// The items of a scripts.ini file, or of a psscripts.ini file when `powershell` is set.
fn script_file_items(scope: &Scope, powershell: bool, text: &str, out: &mut Items) {
    let sections = if scope.machine { ["Startup", "Shutdown"] } else { ["Logon", "Logoff"] };
    for s in scripts(text, sections) {
        let mut it = SysItem::new(CATEGORY, format!("{}: {} script: {}", scope.name, s.section, s.cmd));
        it.set("Parameters", s.params);
        it.set("Kind", if powershell { "PowerShell" } else { "Command" });
        it.set("Order", s.order.to_string());
        out.add(it);
    }
    if !powershell {
        return;
    }
    // Whether the Windows PowerShell scripts run before or after the others (the editor's "run
    // scripts in the following order"; see [MS-GPSCR])
    for (section, key, value) in ini_lines(text) {
        if !section.eq_ignore_ascii_case("ScriptsConfig") {
            continue;
        }
        let which = if key.eq_ignore_ascii_case("StartExecutePSFirst") {
            sections[0]
        } else if key.eq_ignore_ascii_case("EndExecutePSFirst") {
            sections[1]
        } else {
            continue;
        };
        let mut it = SysItem::new(CATEGORY, format!("{}: {} script order", scope.name, which));
        it.set(
            "Value",
            if value.eq_ignore_ascii_case("true") {
                "Windows PowerShell scripts first"
            } else if value.eq_ignore_ascii_case("false") {
                "Windows PowerShell scripts last"
            } else {
                value
            },
        );
        out.put(it);
    }
}

/// The scripts of a policy object.
fn script_items(scope: &Scope, out: &mut Items) {
    let dir = scope.dir.join("Scripts");
    for (file, powershell) in [("scripts.ini", false), ("psscripts.ini", true)] {
        if let Ok(bytes) = fs::read(dir.join(file)) {
            script_file_items(scope, powershell, &decode(bytes), out);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Advanced audit policy
// ---------------------------------------------------------------------------------------------

/// The fields of a CSV line, trimmed; a field may be in double quotes ("" inside stands for one).
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut field).trim().to_string()),
            _ => field.push(c),
        }
    }
    out.push(field.trim().to_string());
    out
}

/// The advanced audit policy of a policy object (Security Settings > Advanced Audit Policy
/// Configuration), which the editor keeps in audit.csv: "Machine Name, Policy Target,
/// Subcategory, Subcategory GUID, Inclusion Setting, Exclusion Setting, Setting Value", where the
/// setting of a subcategory is 0 (no auditing) to 3 (success and failure).
fn audit_items(scope: &Scope, text: &str, out: &mut Items) {
    for line in text.lines() {
        let f = csv_fields(line);
        if f.len() < 7 || f[2].is_empty() || f[2].eq_ignore_ascii_case("Subcategory") {
            continue;
        }
        let setting = match (f[3].is_empty(), f[6].as_str()) {
            (false, "0") => "No Auditing".to_string(),
            (false, "1") => "Success".to_string(),
            (false, "2") => "Failure".to_string(),
            (false, "3") => "Success and Failure".to_string(),
            _ if !f[4].is_empty() => f[4].clone(),
            _ => f[6].clone(),
        };
        let mut it = SysItem::new(CATEGORY, format!("{}: Audit: {}", scope.name, f[2]));
        it.set("Setting", setting);
        it.set("GUID", f[3].to_uppercase());
        out.put(it);
    }
}

// ---------------------------------------------------------------------------------------------
// Policy names from the Administrative Templates
// ---------------------------------------------------------------------------------------------

/// A policy of an ADMX file and the registry values it sets.
#[derive(Debug, Default)]
struct Policy {
    /// The displayName attribute ("$(string.ID)") while the ADMX file is read, then the display
    /// name (the internal name when there is none).
    display: String,
    /// The internal name.
    name: String,
    /// MACHINE, USER or both.
    classes: u8,
    key: String,
    /// (key, value name) of the values it sets itself or through its elements.
    values: Vec<(String, String)>,
    /// (key, value name) of the values set by the items of its item lists (see `ITEM_LISTS`).
    item_values: Vec<(String, String)>,
    /// Keys of its list elements: every value under them belongs to the policy.
    lists: Vec<String>,
}

impl Policy {
    /// A policy from the attributes of its `<policy>` tag.
    fn from_tag(attrs: &str) -> Policy {
        let get = |name: &str| attr(attrs, name).map(Cow::into_owned).unwrap_or_default();
        let classes = match get("class").trim().to_ascii_lowercase().as_str() {
            "machine" => MACHINE,
            "user" => USER,
            _ => MACHINE | USER,
        };
        let mut p =
            Policy { display: get("displayName"), name: get("name"), classes, key: get("key"), ..Default::default() };
        if let Some(v) = attr(attrs, "valueName") {
            p.values.push((p.key.clone(), v.into_owned()));
        }
        p
    }
}

/// Item lists inside a policy, whose items use the list's defaultKey when they have no key.
const ITEM_LISTS: &[&str] = &["enabledList", "disabledList", "trueList", "falseList", "valueList"];

/// The policies of an ADMX file. Values are found on the policy itself, on the items of its
/// enabledList and disabledList, and on its elements (boolean, decimal, text, enum...) and their
/// item lists; a `<list>` element names a key whose values all belong to the policy. A key left
/// out is the list's defaultKey for items, the policy's key otherwise.
fn parse_admx(text: &str) -> Vec<Policy> {
    let mut out = Vec::new();
    let mut current: Option<Policy> = None;
    // defaultKey of the item lists the reader is in, innermost last
    let mut default_keys: Vec<Option<String>> = Vec::new();
    for node in Xml::new(text) {
        match node {
            Node::Open(name, attrs, empty) => {
                if name.eq_ignore_ascii_case("policy") && current.is_none() {
                    let p = Policy::from_tag(attrs);
                    if empty {
                        out.push(p);
                    } else {
                        current = Some(p);
                        default_keys.clear();
                    }
                    continue;
                }
                let Some(p) = current.as_mut() else {
                    continue;
                };
                if ITEM_LISTS.iter().any(|l| l.eq_ignore_ascii_case(name)) {
                    if !empty {
                        default_keys.push(attr(attrs, "defaultKey").map(Cow::into_owned));
                    }
                    continue;
                }
                let key = attr(attrs, "key")
                    .map(Cow::into_owned)
                    .or_else(|| default_keys.last().cloned().flatten())
                    .unwrap_or_else(|| p.key.clone());
                if name.eq_ignore_ascii_case("list") {
                    p.lists.push(key);
                } else if let Some(v) = attr(attrs, "valueName") {
                    let values = if default_keys.is_empty() { &mut p.values } else { &mut p.item_values };
                    values.push((key, v.into_owned()));
                }
            }
            Node::Close(name) => {
                if name.eq_ignore_ascii_case("policy") {
                    out.extend(current.take());
                } else if current.is_some() && ITEM_LISTS.iter().any(|l| l.eq_ignore_ascii_case(name)) {
                    default_keys.pop();
                }
            }
            _ => {}
        }
    }
    // A truncated file: keep what was read of the last policy
    out.extend(current);
    out
}

/// The strings of an ADML file's string table (`<string id="ID">text</string>`) whose id is in
/// `wanted`, on one line.
fn parse_adml(text: &str, wanted: &HashSet<&str>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut xml = Xml::new(text);
    while let Some(node) = xml.next() {
        let Node::Open(name, attrs, empty) = node else {
            continue;
        };
        if !name.eq_ignore_ascii_case("string") {
            continue;
        }
        let Some(id) = attr(attrs, "id").filter(|id| wanted.contains(id.as_ref())) else {
            continue;
        };
        let mut s = String::new();
        if !empty {
            for inner in xml.by_ref() {
                match inner {
                    Node::Text(t) => s.push_str(&unescape(t)),
                    Node::CData(t) => s.push_str(t),
                    Node::Close(_) => break,
                    Node::Open(..) => {}
                }
            }
        }
        out.insert(id.into_owned(), s.split_whitespace().collect::<Vec<_>>().join(" "));
    }
    out
}

/// "ID" in "$(string.ID)".
fn string_ref(s: &str) -> Option<&str> {
    s.trim().strip_prefix("$(string.")?.strip_suffix(')')
}

/// The policies of an ADMX file with their display names, taken from its ADML file.
fn read_template(admx: &str, adml: Option<&str>) -> Vec<Policy> {
    let mut policies = parse_admx(admx);
    let strings = match adml {
        Some(adml) => parse_adml(adml, &policies.iter().filter_map(|p| string_ref(&p.display)).collect()),
        None => HashMap::new(),
    };
    for p in &mut policies {
        let display = match string_ref(&p.display) {
            Some(id) => strings.get(id).cloned().unwrap_or_default(),
            None => p.display.trim().to_string(),
        };
        p.display = if display.is_empty() { p.name.clone() } else { display };
    }
    policies
}

/// Policy names from the Administrative Templates, found by the registry values the policies set.
#[derive(Default)]
struct Templates {
    names: Vec<String>,
    /// "key\0value name" in lower case: the policies that set this value.
    values: HashMap<String, Vec<Def>>,
    /// Key in lower case: the policies with a list of values under this key.
    lists: HashMap<String, Vec<Def>>,
}

/// A policy in `Templates`: its classes, the index of its name, and whether it sets the value
/// itself or through one of its elements rather than as an item of an item list.
#[derive(Clone, Copy, Debug)]
struct Def {
    classes: u8,
    name: u32,
    direct: bool,
}

fn key_id(key: &str) -> String {
    key.trim_matches('\\').to_lowercase()
}

fn value_id(key: &str, value: &str) -> String {
    format!("{}\0{}", key_id(key), value.to_lowercase())
}

impl Templates {
    /// Adds the policies of an ADMX file (see `read_template`).
    fn add(&mut self, policies: Vec<Policy>) {
        fn push(map: &mut HashMap<String, Vec<Def>>, id: String, def: Def) {
            let defs = map.entry(id).or_default();
            match defs.iter_mut().find(|d| d.name == def.name) {
                Some(d) => d.direct |= def.direct,
                None => defs.push(def),
            }
        }
        for p in policies {
            let def = Def { classes: p.classes, name: self.names.len() as u32, direct: true };
            for (key, value) in &p.values {
                push(&mut self.values, value_id(key, value), def);
            }
            for (key, value) in &p.item_values {
                push(&mut self.values, value_id(key, value), Def { direct: false, ..def });
            }
            for key in &p.lists {
                push(&mut self.lists, key_id(key), def);
            }
            self.names.push(p.display);
        }
    }

    /// The names of the `defs` that apply to computer settings (`machine`) or to user settings,
    /// joined with " / ". Policies that set the value themselves come before those that set it as
    /// an item of a list, and hide them ("Restrict Internet communication" turns off many
    /// settings that each have their own policy).
    fn pick(&self, defs: Option<&Vec<Def>>, machine: bool) -> Option<String> {
        let class = if machine { MACHINE } else { USER };
        let defs: Vec<&Def> = defs?.iter().filter(|d| d.classes & class != 0).collect();
        let direct = defs.iter().any(|d| d.direct);
        let mut names: Vec<&str> = Vec::new();
        for d in defs.iter().filter(|d| d.direct || !direct) {
            if let Some(name) = self.names.get(d.name as usize) {
                if !names.contains(&name.as_str()) {
                    names.push(name);
                }
            }
        }
        (!names.is_empty()).then(|| names.join(" / "))
    }

    /// The policy that sets a value, or else the one with a list of values under its key.
    fn value_policy(&self, machine: bool, key: &str, value: &str) -> Option<String> {
        self.pick(self.values.get(&value_id(key, value)), machine).or_else(|| self.list_policy(machine, key))
    }

    /// The policy with a list of values under a key.
    fn list_policy(&self, machine: bool, key: &str) -> Option<String> {
        self.pick(self.lists.get(&key_id(key)), machine)
    }
}

/// The Administrative Templates of this PC, read the first time they are needed.
fn templates() -> &'static Templates {
    static TEMPLATES: OnceLock<Templates> = OnceLock::new();
    TEMPLATES.get_or_init(load_templates)
}

/// Reads every ADMX file of %SystemRoot%\PolicyDefinitions with the ADML file of the same name
/// from the best language folder (see `language_order`).
fn load_templates() -> Templates {
    let dir = Path::new(win::windows_dir()).join("PolicyDefinitions");
    let mut admx: Vec<PathBuf> = Vec::new();
    // Language folders: (name, names of their files in lower case)
    let mut folders: Vec<(String, HashSet<String>)> = Vec::new();
    for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        match e.file_type() {
            Ok(t) if t.is_dir() => {
                let files = fs::read_dir(e.path())
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|f| f.file_name().to_string_lossy().to_lowercase())
                    .collect();
                folders.push((name, files));
            }
            Ok(_) if name.to_lowercase().ends_with(".admx") => admx.push(e.path()),
            _ => {}
        }
    }
    admx.sort();
    let names: Vec<&str> = folders.iter().map(|f| f.0.as_str()).collect();
    let order = language_order(&names, &ui_languages());
    let parsed = parallel_map(&admx, |path| {
        let Ok(bytes) = fs::read(path) else {
            return Vec::new();
        };
        let stem = path.file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
        let adml_name = format!("{}.adml", stem);
        let adml = order
            .iter()
            .map(|&i| &folders[i])
            .find(|(_, files)| files.contains(&adml_name))
            .and_then(|(lang, _)| fs::read(dir.join(lang).join(&adml_name)).ok())
            .map(decode);
        read_template(&decode(bytes), adml.as_deref())
    });
    let mut t = Templates::default();
    for policies in parsed {
        t.add(policies);
    }
    t
}

/// The user's display languages, best first ("fr-FR", "en-US").
pub(super) fn ui_languages() -> Vec<String> {
    let (mut count, mut size) = (0u32, 0u32);
    if unsafe { GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, null_mut(), &mut size) } == 0 || size == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u16; size as usize];
    if unsafe { GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, buf.as_mut_ptr(), &mut size) } == 0 {
        return Vec::new();
    }
    buf.split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
}

/// Indexes of the language `folders` in the order to look for an ADML file in: the `preferred`
/// languages, other variants of the same languages, en-US, then the others by name.
fn language_order(folders: &[&str], preferred: &[String]) -> Vec<usize> {
    let primary = |s: &str| s.split('-').next().unwrap_or_default().to_ascii_lowercase();
    let rank = |f: &str| {
        if let Some(i) = preferred.iter().position(|p| p.eq_ignore_ascii_case(f)) {
            i
        } else if let Some(i) = preferred.iter().position(|p| primary(p) == primary(f)) {
            preferred.len() + i
        } else if f.eq_ignore_ascii_case("en-US") {
            2 * preferred.len()
        } else {
            2 * preferred.len() + 1
        }
    };
    let mut order: Vec<usize> = (0..folders.len()).collect();
    order.sort_by_key(|&i| (rank(folders[i]), folders[i].to_ascii_lowercase()));
    order
}

/// `f` on every element, on a few threads; the results in the order of the elements.
fn parallel_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).clamp(1, 8).min(items.len());
    if threads <= 1 {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(i) else {
                    break;
                };
                let r = f(item);
                done.lock().unwrap_or_else(|e| e.into_inner()).push((i, r));
            });
        }
    });
    let mut done = done.into_inner().unwrap_or_else(|e| e.into_inner());
    done.sort_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, r)| r).collect()
}

// ---------------------------------------------------------------------------------------------
// XML and text
// ---------------------------------------------------------------------------------------------

/// One piece of an XML document.
#[derive(Debug, PartialEq)]
enum Node<'a> {
    /// A start tag: its name without a namespace prefix, its attributes as written (see `attr`),
    /// and whether it closes itself (`<name/>`).
    Open(&'a str, &'a str, bool),
    /// An end tag and its name.
    Close(&'a str),
    /// Text between tags, with its entities (see `unescape`).
    Text(&'a str),
    /// The contents of a CDATA section, taken as they are.
    CData(&'a str),
}

/// A small, tolerant XML reader. Comments, the XML declaration, processing instructions and
/// DOCTYPE are skipped, a '<' that starts no tag is text, and a truncated document just ends.
struct Xml<'a> {
    s: &'a str,
    pos: usize,
}

impl<'a> Xml<'a> {
    fn new(s: &'a str) -> Xml<'a> {
        Xml { s: s.strip_prefix('\u{feff}').unwrap_or(s), pos: 0 }
    }
}

impl<'a> Iterator for Xml<'a> {
    type Item = Node<'a>;

    fn next(&mut self) -> Option<Node<'a>> {
        loop {
            let rest = self.s.get(self.pos..).filter(|r| !r.is_empty())?;
            if !rest.starts_with('<') {
                let end = rest.find('<').unwrap_or(rest.len());
                self.pos += end;
                return Some(Node::Text(&rest[..end]));
            }
            if let Some(body) = rest.strip_prefix("<!--") {
                self.pos = body.find("-->").map_or(self.s.len(), |i| self.pos + 4 + i + 3);
                continue;
            }
            if let Some(body) = rest.strip_prefix("<![CDATA[") {
                let Some(i) = body.find("]]>") else {
                    self.pos = self.s.len();
                    return Some(Node::CData(body));
                };
                self.pos += 9 + i + 3;
                return Some(Node::CData(&body[..i]));
            }
            if let Some(body) = rest.strip_prefix("<?") {
                self.pos = body.find("?>").map_or(self.s.len(), |i| self.pos + 2 + i + 2);
                continue;
            }
            if rest.starts_with("<!") {
                // DOCTYPE and other declarations, with any [internal subset]
                let mut depth = 0i32;
                let end = rest.bytes().position(|c| {
                    match c {
                        b'[' => depth += 1,
                        b']' => depth -= 1,
                        b'>' => return depth <= 0,
                        _ => {}
                    }
                    false
                });
                self.pos = end.map_or(self.s.len(), |i| self.pos + i + 1);
                continue;
            }
            if !rest[1..].starts_with(|c: char| c == '/' || c == '_' || c == ':' || c.is_alphabetic()) {
                // A '<' that starts no tag
                let end = rest[1..].find('<').map_or(rest.len(), |i| i + 1);
                self.pos += end;
                return Some(Node::Text(&rest[..end]));
            }
            let Some(end) = tag_end(rest) else {
                self.pos = self.s.len();
                return None;
            };
            self.pos += end + 1;
            let inner = &rest[1..end];
            if let Some(name) = inner.strip_prefix('/') {
                return Some(Node::Close(local_name(name.trim())));
            }
            let (inner, empty) = match inner.strip_suffix('/') {
                Some(inner) => (inner, true),
                None => (inner, false),
            };
            let name_end = inner.find(char::is_whitespace).unwrap_or(inner.len());
            return Some(Node::Open(local_name(&inner[..name_end]), &inner[name_end..], empty));
        }
    }
}

/// The position of the '>' that ends the tag at the start of `s`, outside quoted values.
fn tag_end(s: &str) -> Option<usize> {
    let mut quote = 0u8;
    for (i, c) in s.bytes().enumerate() {
        if quote != 0 {
            if c == quote {
                quote = 0;
            }
        } else if c == b'"' || c == b'\'' {
            quote = c;
        } else if c == b'>' {
            return Some(i);
        }
    }
    // A quote that never closes: the first '>' then
    if quote != 0 {
        s.find('>')
    } else {
        None
    }
}

/// A name without its namespace prefix.
fn local_name(name: &str) -> &str {
    name.rfind(':').map_or(name, |i| &name[i + 1..])
}

/// The value of an attribute (name without namespace prefix, in any case) in the attributes of a
/// tag, with its entities decoded. Values may be in double or single quotes.
fn attr<'a>(attrs: &'a str, name: &str) -> Option<Cow<'a, str>> {
    let mut s = attrs;
    loop {
        s = s.trim_start();
        if s.is_empty() {
            return None;
        }
        let n = s.find(|c: char| c == '=' || c.is_whitespace()).unwrap_or(s.len());
        let key = &s[..n];
        s = s[n..].trim_start();
        let mut value = "";
        if let Some(rest) = s.strip_prefix('=') {
            let rest = rest.trim_start();
            match rest.chars().next() {
                Some(q @ ('"' | '\'')) => {
                    let body = &rest[1..];
                    let end = body.find(q).unwrap_or(body.len());
                    value = &body[..end];
                    s = body.get(end + 1..).unwrap_or_default();
                }
                _ => {
                    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                    value = &rest[..end];
                    s = &rest[end..];
                }
            }
        }
        if local_name(key).eq_ignore_ascii_case(name) {
            return Some(unescape(value));
        }
    }
}

/// Decodes the entities &amp; &lt; &gt; &quot; &apos; &#n; and &#xh;. Anything else that starts
/// with '&' is kept as it is.
fn unescape(s: &str) -> Cow<'_, str> {
    if !s.contains('&') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        // The longest entity is "#x10FFFF"
        let entity = rest.bytes().skip(1).take(10).position(|b| b == b';').and_then(|n| {
            let c = match &rest[1..n + 1] {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                e => e
                    .strip_prefix('#')
                    .and_then(|num| match num.strip_prefix(['x', 'X']) {
                        Some(h) => u32::from_str_radix(h, 16).ok(),
                        None => num.parse().ok(),
                    })
                    .and_then(char::from_u32),
            };
            c.map(|c| (c, n + 2))
        });
        match entity {
            Some((c, len)) => {
                out.push(c);
                rest = &rest[len..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// The text of a file: UTF-16 with a byte order mark (or little-endian UTF-16 without one), or
/// UTF-8 with or without a byte order mark. Bytes that are not UTF-8 are read in the ANSI code page.
fn decode(mut b: Vec<u8>) -> String {
    let utf16 = |b: &[u8], big_endian: bool| {
        let units: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| if big_endian { u16::from_be_bytes(c) } else { u16::from_le_bytes(c) })
            .collect();
        String::from_utf16_lossy(&units)
    };
    match b.as_slice() {
        [0xFF, 0xFE, rest @ ..] => return utf16(rest, false),
        [0xFE, 0xFF, rest @ ..] => return utf16(rest, true),
        [c, 0, ..] if *c != 0 => return utf16(&b, false),
        [0, c, ..] if *c != 0 => return utf16(&b, true),
        [0xEF, 0xBB, 0xBF, ..] => {
            b.drain(..3);
        }
        _ => {}
    }
    String::from_utf8(b).unwrap_or_else(|e| ansi(e.as_bytes()))
}

/// Text in the ANSI code page.
fn ansi(b: &[u8]) -> String {
    let Ok(len) = i32::try_from(b.len()) else {
        return String::from_utf8_lossy(b).into_owned();
    };
    let n = unsafe { MultiByteToWideChar(CP_ACP, 0, b.as_ptr(), len, null_mut(), 0) };
    if n <= 0 {
        return String::from_utf8_lossy(b).into_owned();
    }
    let mut w = vec![0u16; n as usize];
    let n = unsafe { MultiByteToWideChar(CP_ACP, 0, b.as_ptr(), len, w.as_mut_ptr(), n) };
    w.truncate(n.max(0) as usize);
    String::from_utf16_lossy(&w)
}

// ---------------------------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------------------------

/// Every setting of the local policy objects. The scope at the start of each key is "Computer",
/// "All users", "Administrators", "Non-administrators" or "User <name>".
/// - "<scope>: <registry key>\<value name>" ("(default)" for the unnamed value): a Registry.pol
///   entry, with "Value", "Type" (REG_SZ...) and "Policy" (the policy's display name in the
///   Administrative Templates, when there is one). Entries that delete values show what they
///   delete in "Value", under "<registry key>\*", "<registry key>\* (subkeys)" or the value's
///   own name; an entry that only creates its key shows "(key created by the policy)". A later
///   entry with the same key replaces an earlier one, as Group Policy applies them in order.
/// - "<scope>: <section> script: <command line>": a startup, shutdown, logon or logoff script,
///   with "Parameters", "Kind" (Command or PowerShell) and "Order". The same command line twice
///   in a section gives a second item, with " (2)" after its key.
/// - "<scope>: <section> script order": whether Windows PowerShell scripts run first or last.
/// - "Computer: Audit: <subcategory>": the advanced audit policy, with "Setting" ("Success and
///   Failure", "Success", "Failure" or "No Auditing") and "GUID".
pub fn items() -> Vec<SysItem> {
    let scopes = scopes();
    let mut out = Items::default();
    let pols: Vec<Vec<PolEntry>> = scopes
        .iter()
        .map(|s| fs::read(s.dir.join("Registry.pol")).map(|b| parse_pol(&b)).unwrap_or_default())
        .collect();
    if pols.iter().any(|entries| !entries.is_empty()) {
        let names = templates();
        for (scope, entries) in scopes.iter().zip(&pols) {
            for e in entries {
                out.put(pol_item(scope, e, names));
            }
        }
    }
    for scope in &scopes {
        script_items(scope, &mut out);
    }
    for scope in scopes.iter().filter(|s| s.machine) {
        if let Ok(bytes) = fs::read(scope.dir.join(r"Microsoft\Windows NT\Audit\audit.csv")) {
            audit_items(scope, &decode(bytes), &mut out);
        }
    }
    out.list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_csv() {
        assert_eq!(csv_fields(r#" a ,"b, ""c"" x",,d"#), vec!["a", r#"b, "c" x"#, "", "d"]);
        let text = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n\
            ,System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3\r\n\
            ,System,Audit Process Creation,{0cce922b-69ae-11d9-bed3-505054503030},No Auditing,,0\r\n\
            ,System,Option:CrashOnAuditFail,,Enabled,,1\r\n\
            broken line\r\n";
        let scope = Scope { name: "Computer".into(), machine: true, dir: PathBuf::new() };
        let mut out = Items::default();
        audit_items(&scope, text, &mut out);
        let get = |key: &str, prop: &str| {
            out.list.iter().find(|i| i.key == key).and_then(|i| i.get(prop)).map(str::to_string)
        };
        assert_eq!(out.list.len(), 3);
        assert_eq!(get("Computer: Audit: Audit Logon", "Setting").as_deref(), Some("Success and Failure"));
        assert_eq!(get("Computer: Audit: Audit Logon", "GUID").as_deref(), Some("{0CCE9215-69AE-11D9-BED3-505054503030}"));
        assert_eq!(get("Computer: Audit: Audit Process Creation", "Setting").as_deref(), Some("No Auditing"));
        assert_eq!(get("Computer: Audit: Option:CrashOnAuditFail", "Setting").as_deref(), Some("Enabled"));
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A REG_SZ value with its NUL.
    fn sz(s: &str) -> Vec<u8> {
        utf16(&format!("{}\0", s))
    }

    /// A Registry.pol file with these entries: (key, value name, type, data).
    fn pol_file(entries: &[(&str, &str, u32, Vec<u8>)]) -> Vec<u8> {
        let mut b = b"PReg\x01\x00\x00\x00".to_vec();
        for (key, value, vtype, data) in entries {
            b.extend(utf16(&format!("[{}\0;{}\0;", key, value)));
            b.extend(vtype.to_le_bytes());
            b.extend(utf16(";"));
            b.extend((data.len() as u32).to_le_bytes());
            b.extend(utf16(";"));
            b.extend(data);
            b.extend(utf16("]"));
        }
        b
    }

    fn scope(machine: bool) -> Scope {
        Scope { name: if machine { "Computer" } else { "All users" }.into(), machine, dir: PathBuf::new() }
    }

    fn find<'a>(items: &'a [SysItem], key: &str) -> &'a SysItem {
        items.iter().find(|i| i.key == key).unwrap_or_else(|| panic!("no item {}", key))
    }

    #[test]
    fn registry_pol() {
        const K: &str = r"Software\Policies\Test";
        let entries = vec![
            (K, "Text", REG_SZ, sz("hello")),
            (K, "Path", REG_EXPAND_SZ, sz(r"%SystemRoot%\x")),
            (K, "Bytes", REG_BINARY, vec![0x01, 0xab, 0xff]),
            (K, "Long", REG_BINARY, (0..100).collect()),
            (K, "Number", REG_DWORD, 42u32.to_le_bytes().to_vec()),
            (K, "List", REG_MULTI_SZ, utf16("a\0b c\0\0")),
            (K, "Big", REG_QWORD, (1u64 << 40).to_le_bytes().to_vec()),
            (K, "Nothing", REG_NONE, vec![]),
            (K, "Odd", 5, vec![0, 0, 0, 7]),
            (K, "Short", REG_DWORD, vec![1, 2]),
            (K, "", REG_SZ, sz("default")),
            (r"Software\Policies\Empty", "", REG_NONE, vec![]),
            (K, "**del.Gone", REG_SZ, sz(" ")),
            (r"Software\Policies\Test\All", "**delvals.", REG_SZ, sz(" ")),
            (r"Software\Policies\Test\Few", "**DeleteValues", REG_SZ, sz("a; b;")),
            (K, "**DeleteKeys ", REG_SZ, sz("Sub1;Sub2")),
            (K, "**SecureKey", REG_DWORD, 1u32.to_le_bytes().to_vec()),
            (K, "**soft.Gentle", REG_DWORD, 3u32.to_le_bytes().to_vec()),
            (K, "**Comment:x", REG_SZ, sz("note")),
            // The same value again, in another case: the later entry wins
            (K, "NUMBER", REG_DWORD, 43u32.to_le_bytes().to_vec()),
        ];
        let mut file = pol_file(&entries);
        // A short "[key]" entry, then a truncated one
        file.extend(utf16("[Software\\Policies\\Short\0]"));
        file.extend(&pol_file(&[(K, "Cut", REG_SZ, sz("lost"))])[8..40]);
        let parsed = parse_pol(&file);
        assert_eq!(parsed.len(), entries.len() + 1);
        assert_eq!(
            parsed[4],
            PolEntry { key: K.into(), value: "Number".into(), vtype: REG_DWORD, data: vec![42, 0, 0, 0] }
        );
        assert_eq!(
            parsed.last().map(|e| (e.key.as_str(), e.value.as_str(), e.vtype)),
            Some((r"Software\Policies\Short", "", REG_NONE))
        );
        assert!(parse_pol(&file[..7]).is_empty());
        assert!(parse_pol(b"PReg\x02\x00\x00\x00").is_empty());
        assert!(parse_pol(&utf16("[a\0;b\0;")).is_empty());

        let mut out = Items::default();
        for e in &parsed {
            out.put(pol_item(&scope(true), e, &Templates::default()));
        }
        let items = out.list;
        for it in &items {
            println!("{} {:?}", it.key, it.props);
        }
        // Every entry but the replaced one
        assert_eq!(items.len(), parsed.len() - 1);
        let check = |key: &str, value: Option<&str>, vtype: &str| {
            let it = find(&items, &format!("Computer: {}", key));
            assert_eq!((it.get("Value"), it.get("Type")), (value, Some(vtype)), "{}", key);
            assert_eq!(it.get("Policy"), None);
        };
        check(r"Software\Policies\Test\Text", Some("hello"), "REG_SZ");
        check(r"Software\Policies\Test\Path", Some(r"%SystemRoot%\x"), "REG_EXPAND_SZ");
        check(r"Software\Policies\Test\Bytes", Some("01 ab ff"), "REG_BINARY");
        check(r"Software\Policies\Test\NUMBER", Some("43"), "REG_DWORD");
        check(r"Software\Policies\Test\List", Some("a | b c"), "REG_MULTI_SZ");
        check(r"Software\Policies\Test\Big", Some("1099511627776"), "REG_QWORD");
        check(r"Software\Policies\Test\Nothing", None, "REG_NONE");
        check(r"Software\Policies\Test\Odd", Some("00 00 00 07"), "type 5");
        check(r"Software\Policies\Test\Short", Some("01 02"), "REG_DWORD");
        check(r"Software\Policies\Test\(default)", Some("default"), "REG_SZ");
        check(r"Software\Policies\Empty\(default)", Some("(key created by the policy)"), "REG_NONE");
        check(r"Software\Policies\Short\(default)", Some("(key created by the policy)"), "REG_NONE");
        check(r"Software\Policies\Test\Gone", Some("(deleted by the policy)"), "REG_SZ");
        check(r"Software\Policies\Test\All\*", Some("(every value deleted by the policy)"), "REG_SZ");
        check(r"Software\Policies\Test\Few\*", Some("(deleted by the policy: a, b)"), "REG_SZ");
        check(r"Software\Policies\Test\* (subkeys)", Some("(subkeys deleted by the policy: Sub1, Sub2)"), "REG_SZ");
        check(r"Software\Policies\Test\(secure key)", Some("yes"), "REG_DWORD");
        check(r"Software\Policies\Test\Gentle", Some("3 (only when not already set)"), "REG_DWORD");
        check(r"Software\Policies\Test\**Comment:x", Some("note"), "REG_SZ");
        let long_text = find(&items, r"Computer: Software\Policies\Test\Long").get("Value").unwrap_or_default();
        assert!(long_text.starts_with("00 01 02 03"), "{}", long_text);
        assert!(long_text.contains(" 3f … (100 bytes, checksum "), "{}", long_text);
        assert_eq!(long_text.split(' ').take_while(|b| b.len() == 2).count(), 64);
    }

    #[test]
    fn scripts_ini() {
        let text = "[Startup]\r\n0CmdLine=C:\\Scripts\\start.cmd\r\n0Parameters=/quiet\r\n1cmdline=net.exe\r\n\
                    1Parameters=\r\n; 2CmdLine=commented.cmd\r\n[shutdown]\r\n0CmdLine=stop.cmd\r\n\
                    0Parameters= /a /b \r\n[Logon]\r\n0CmdLine=not-for-the-computer.cmd\r\n";
        let mut file = vec![0xFF, 0xFE];
        file.extend(utf16(text));
        let decoded = decode(file);
        assert_eq!(decoded, text);
        let mut out = Items::default();
        script_file_items(&scope(true), false, &decoded, &mut out);
        // PowerShell scripts for users, in UTF-8 with a byte order mark
        let ps = "\u{feff}[ScriptsConfig]\nStartExecutePSFirst=true\nEndExecutePSFirst=FALSE\n[Logon]\n\
                  0CmdLine=logon.ps1\n0Parameters=-NoProfile\n2CmdLine=logon.ps1\n[Startup]\n0CmdLine=no.ps1\n";
        script_file_items(&scope(false), true, &decode(ps.as_bytes().to_vec()), &mut out);
        let items = out.list;
        for it in &items {
            println!("{} {:?}", it.key, it.props);
        }
        assert_eq!(items.len(), 7);
        let check = |key: &str, params: Option<&str>, kind: &str, order: &str| {
            let it = find(&items, key);
            assert_eq!(
                (it.get("Parameters"), it.get("Kind"), it.get("Order")),
                (params, Some(kind), Some(order)),
                "{}",
                key
            );
        };
        check(r"Computer: Startup script: C:\Scripts\start.cmd", Some("/quiet"), "Command", "0");
        check("Computer: Startup script: net.exe", None, "Command", "1");
        check("Computer: Shutdown script: stop.cmd", Some("/a /b"), "Command", "0");
        check("All users: Logon script: logon.ps1", Some("-NoProfile"), "PowerShell", "0");
        check("All users: Logon script: logon.ps1 (2)", None, "PowerShell", "2");
        assert_eq!(
            find(&items, "All users: Logon script order").get("Value"),
            Some("Windows PowerShell scripts first")
        );
        assert_eq!(
            find(&items, "All users: Logoff script order").get("Value"),
            Some("Windows PowerShell scripts last")
        );

        // Other encodings
        assert_eq!(decode(utf16("[Logon]")), "[Logon]");
        assert_eq!(decode(b"\xEF\xBB\xBFcaf\xC3\xA9".to_vec()), "café");
        assert!(decode(b"[Logon]\r\n0CmdLine=caf\xE9.cmd".to_vec()).starts_with("[Logon]\r\n0CmdLine=caf"));
        assert_eq!(decode(Vec::new()), "");
    }

    #[test]
    fn xml_reader() {
        let doc = "\u{feff}<?xml version='1.0'?>\n<!-- a <comment> --><!DOCTYPE x [<!ENTITY e 'v'>]>\
                   <p:a k = 'x &amp; y' n=\"&#65;&#x42;&bad; &amp\" p:q=\"1 > 0\"><b/>t &lt; u<![CDATA[<raw>]]> 1 < 2 </p:a>\
                   <d y=\"open><c x=\"1\"";
        let nodes: Vec<Node> = Xml::new(doc).collect();
        let attrs = " k = 'x &amp; y' n=\"&#65;&#x42;&bad; &amp\" p:q=\"1 > 0\"";
        assert_eq!(
            nodes,
            vec![
                Node::Text("\n"),
                Node::Open("a", attrs, false),
                Node::Open("b", "", true),
                Node::Text("t &lt; u"),
                Node::CData("<raw>"),
                Node::Text(" 1 "),
                Node::Text("< 2 "),
                Node::Close("a"),
                // A quote that never closes ends at the first '>'; a tag cut short is dropped
                Node::Open("d", " y=\"open", false),
            ]
        );
        assert_eq!(attr(" y=\"open", "y").as_deref(), Some("open"));
        assert_eq!(attr(attrs, "k").as_deref(), Some("x & y"));
        assert_eq!(attr(attrs, "N").as_deref(), Some("AB&bad; &amp"));
        assert_eq!(attr(attrs, "q").as_deref(), Some("1 > 0"));
        assert_eq!(attr(attrs, "z"), None);
        assert_eq!(attr(" a=1 b c='2", "b").as_deref(), Some(""));
        assert_eq!(attr(" a=1 b c='2", "c").as_deref(), Some("2"));
        assert_eq!(unescape("&lt;&#x1F600;&#0065;&amp;amp;"), "<😀A&amp;");
        assert_eq!(Xml::new("<a").count(), 0);
        assert_eq!(Xml::new("<!-- open").count(), 0);
        assert_eq!(Xml::new("x<![CDATA[open").collect::<Vec<_>>(), vec![Node::Text("x"), Node::CData("open")]);
    }

    const ADMX: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<!-- A test template -->
<policyDefinitions xmlns:xsd="http://www.w3.org/2001/XMLSchema" revision="1.0" schemaVersion="1.0" xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions">
  <policyNamespaces><target prefix="test" namespace="Test.Policies" /></policyNamespaces>
  <resources minRequiredRevision="1.0" />
  <policies>
    <policy name="Plain" class="Machine" displayName="$(string.Plain)" explainText="$(string.Plain_Help)"
            key="Software\Policies\Test" valueName="Switch">
      <enabledValue><decimal value="1" /></enabledValue>
      <disabledValue><decimal value="0" /></disabledValue>
    </policy>
    <policy name="Elements" class="User" displayName="$(string.Elements)" key="Software\Policies\Test">
      <elements>
        <boolean id="B" key="Software\Policies\Test\Other" valueName="Flag">
          <trueList><item valueName="Extra"><value><decimal value="1" /></value></item></trueList>
        </boolean>
        <decimal id="D" valueName="Size" />
        <enum id="E" valueName="Mode">
          <item displayName="$(string.One)"><value><decimal value="1" /></value>
            <valueList defaultKey="Software\Policies\Test\Side"><item valueName="Detail"><value><string>x</string></value></item></valueList>
          </item>
        </enum>
      </elements>
    </policy>
    <policy name='Listed' class='Both' displayName='$(string.Listed)' key='Software\Policies\Test\Lists'>
      <enabledList defaultKey="Software\Policies\Test\On">
        <item valueName="A"><value><decimal value="1"/></value></item>
        <item key="Software\Policies\Test\Elsewhere" valueName="B"><value><delete/></value></item>
      </enabledList>
      <elements><list id="L" key="Software\Policies\Test\Allowed" valuePrefix="" /></elements>
    </policy>
    <policy name="Unnamed" class="User" displayName="$(string.Missing)" key="Software\Policies\Test" valueName="Quiet" />
    <policy name="Amp" class="Machine" displayName="$(string.Amp)" key="Software\Policies\R&amp;D" valueName="X" />
    <policy name="Umbrella" class="Machine" displayName="$(string.Umbrella)" key="Software\Policies\Test">
      <enabledList>
        <item valueName="Switch"><value><decimal value="1"/></value></item>
        <item valueName="Lonely"><value><decimal value="1"/></value></item>
      </enabledList>
    </policy>
    <policy name="TwinA" class="Machine" displayName="$(string.TwinA)" key="Software\Policies\Test" valueName="Shared" />
    <policy name="TwinB" class="Both" displayName="$(string.TwinB)" key="Software\Policies\Test" valueName="Shared" />
  </policies>
</policyDefinitions>"#;

    const ADML: &str = r#"<policyDefinitionResources revision="1.0" schemaVersion="1.0">
  <displayName>Test</displayName>
  <resources>
    <stringTable>
      <string id="Plain">Turn on the switch</string>
      <string id="Plain_Help">Long help
text.</string>
      <string id="Elements">Configure
        &quot;elements&quot;</string>
      <string id="Listed"><![CDATA[Allowed <items>]]></string>
      <string id="Amp">R&amp;D &#x2013; settings</string>
      <string id="Umbrella">Restrict everything</string>
      <string id="TwinA">Twin one</string>
      <string id="TwinB">Twin two</string>
    </stringTable>
    <presentationTable><presentation id="Plain"><text>Not a string</text></presentation></presentationTable>
  </resources>
</policyDefinitionResources>"#;

    #[test]
    fn template_names() {
        let mut t = Templates::default();
        t.add(read_template(ADMX, Some(ADML)));
        assert_eq!(
            t.names,
            [
                "Turn on the switch",
                "Configure \"elements\"",
                "Allowed <items>",
                "Unnamed",
                "R&D – settings",
                "Restrict everything",
                "Twin one",
                "Twin two"
            ]
        );
        let (pc, user) = (true, false);
        let name = |machine: bool, key: &str, value: &str| t.value_policy(machine, key, value);
        let plain = Some("Turn on the switch");
        let elements = Some("Configure \"elements\"");
        let listed = Some("Allowed <items>");
        // The policy's own value, in any case, for its class only
        assert_eq!(name(pc, r"Software\Policies\Test", "Switch").as_deref(), plain);
        assert_eq!(name(pc, r"SOFTWARE\policies\test\", "SWITCH").as_deref(), plain);
        assert_eq!(name(user, r"Software\Policies\Test", "Switch"), None);
        // Elements: their own key, or the policy's; items of item lists: their own key, the
        // list's defaultKey, or the policy's
        assert_eq!(name(user, r"Software\Policies\Test\Other", "Flag").as_deref(), elements);
        assert_eq!(name(user, r"Software\Policies\Test", "Extra").as_deref(), elements);
        assert_eq!(name(user, r"Software\Policies\Test", "Size").as_deref(), elements);
        assert_eq!(name(user, r"Software\Policies\Test", "Mode").as_deref(), elements);
        assert_eq!(name(user, r"Software\Policies\Test\Side", "Detail").as_deref(), elements);
        assert_eq!(name(pc, r"Software\Policies\Test", "Size"), None);
        // Class Both: computer and users
        assert_eq!(name(pc, r"Software\Policies\Test\On", "A").as_deref(), listed);
        assert_eq!(name(user, r"Software\Policies\Test\Elsewhere", "B").as_deref(), listed);
        // A list key: any value under it
        assert_eq!(t.list_policy(pc, r"Software\Policies\Test\Allowed").as_deref(), listed);
        assert_eq!(name(user, r"Software\Policies\Test\Allowed", "1").as_deref(), listed);
        assert_eq!(name(user, r"Software\Policies\Test\Allowed\Sub", "1"), None);
        // No string: the internal name; entities in keys and names
        assert_eq!(name(user, r"Software\Policies\Test", "Quiet").as_deref(), Some("Unnamed"));
        assert_eq!(name(pc, r"Software\Policies\R&D", "X").as_deref(), Some("R&D – settings"));
        // A policy that sets the value itself hides one that sets it as a list item; two that
        // set it themselves are both named
        assert_eq!(name(pc, r"Software\Policies\Test", "Lonely").as_deref(), Some("Restrict everything"));
        assert_eq!(name(pc, r"Software\Policies\Test", "Shared").as_deref(), Some("Twin one / Twin two"));
        assert_eq!(name(user, r"Software\Policies\Test", "Shared").as_deref(), Some("Twin two"));

        // Registry.pol entries named after their policies, special names included
        let file = pol_file(&[
            (r"Software\Policies\Test", "**del.Switch", REG_SZ, sz(" ")),
            (r"Software\Policies\Test\Allowed", "**delvals.", REG_SZ, sz(" ")),
            (r"Software\Policies\Test\Allowed", "1", REG_SZ, sz("contoso.com")),
            (r"Software\Policies\Test\Allowed", "**DeleteValues", REG_SZ, sz("2;3")),
            (r"Software\Policies\Test\Other", "**soft.Flag", REG_DWORD, 1u32.to_le_bytes().to_vec()),
            (r"Software\Policies\Test", "**DeleteKeys", REG_SZ, sz("Allowed")),
        ]);
        let entries = parse_pol(&file);
        let named = |machine: bool| -> Vec<Option<String>> {
            let s = scope(machine);
            entries.iter().map(|e| pol_item(&s, e, &t).get("Policy").map(String::from)).collect()
        };
        let own = |v: &[Option<&str>]| v.iter().map(|s| s.map(String::from)).collect::<Vec<_>>();
        assert_eq!(named(pc), own(&[plain, listed, listed, listed, None, None]));
        assert_eq!(named(user), own(&[None, listed, listed, listed, elements, None]));
        assert_eq!(read_template(ADMX, None)[0].display, "Plain");
        assert!(read_template("<policies><policy name='Cut' key='K' valueName='V'><elements><list ", None)
            .iter()
            .any(|p| p.name == "Cut" && p.values == [("K".to_string(), "V".to_string())]));
    }

    #[test]
    fn bad_input() {
        // Every cut of valid files, from the start and from the end: no panic
        let pol = pol_file(&[
            (r"Software\Policies\Test", "**DeleteValues", REG_SZ, sz("a;b")),
            ("K", "**soft.V", REG_QWORD, vec![1; 8]),
        ]);
        for n in 0..=pol.len() {
            for e in parse_pol(&pol[..n]).iter().chain(&parse_pol(&pol[n..])) {
                pol_item(&scope(true), e, &Templates::default());
            }
        }
        for (n, _) in ADMX.char_indices() {
            read_template(&ADMX[..n], ADML.get(..n));
            read_template(&ADMX[n..], ADML.get(n..));
        }
        // Random bytes made of the characters these formats care about
        let alphabet = b"<>/='\"&#;x![]-?CDATA \r\n09afPReg\x00\x01\xff\xfe\xef\xbb\xbf\xc3";
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for len in 0..2000 {
            let bytes: Vec<u8> = (0..len % 300).map(|_| alphabet[next() as usize % alphabet.len()]).collect();
            let mut pol = b"PReg\x01\x00\x00\x00".to_vec();
            pol.extend(bytes.iter().flat_map(|&b| [b, if next() % 4 == 0 { b } else { 0 }]));
            for e in &parse_pol(&pol) {
                pol_item(&scope(false), e, &Templates::default());
            }
            let text = decode(bytes);
            read_template(&text, Some(&text));
            attr(&text, "a");
            unescape(&text);
            let mut out = Items::default();
            script_file_items(&scope(false), true, &text, &mut out);
        }
    }

    #[test]
    fn scope_names() {
        assert_eq!(user_scope("S-1-5-32-544"), "Administrators");
        assert_eq!(user_scope("s-1-5-32-545"), "Non-administrators");
        assert_eq!(user_scope("not a SID"), "User not a SID");
        // The local system account has a name, in the language of Windows
        let system = user_scope("S-1-5-18");
        println!("S-1-5-18: {}", system);
        assert!(system.starts_with("User ") && !system.contains("S-1-5-18"), "{}", system);
    }

    #[test]
    fn languages() {
        let folders = ["de-DE", "en-GB", "en-US", "fr-CA", "fr-FR"];
        let order = |preferred: &[&str]| -> Vec<&str> {
            let preferred: Vec<String> = preferred.iter().map(|s| s.to_string()).collect();
            language_order(&folders, &preferred).into_iter().map(|i| folders[i]).collect()
        };
        assert_eq!(order(&["fr-BE"]), ["fr-CA", "fr-FR", "en-US", "de-DE", "en-GB"]);
        assert_eq!(order(&["en-GB", "fr-FR"]), ["en-GB", "fr-FR", "en-US", "fr-CA", "de-DE"]);
        assert_eq!(order(&[]), ["en-US", "de-DE", "en-GB", "fr-CA", "fr-FR"]);
    }

    #[test]
    fn reads_this_pc() {
        let t = std::time::Instant::now();
        let items = items();
        let first = t.elapsed();
        let t = std::time::Instant::now();
        let again = super::items();
        let second = t.elapsed();
        for it in &items {
            println!("{} {:?}", it.key, it.props);
        }
        println!(
            "{} items ({} the second time); first call {:.1} ms (Administrative Templates read if needed), second call {:.1} ms",
            items.len(),
            again.len(),
            first.as_secs_f64() * 1000.0,
            second.as_secs_f64() * 1000.0
        );
        assert!(first.as_secs_f64() < 2.0);
    }

    #[test]
    #[ignore = "times the reading of this PC's Administrative Templates: cargo test -- --ignored --nocapture templates_of_this_pc"]
    fn templates_of_this_pc() {
        let t = std::time::Instant::now();
        let templates = load_templates();
        println!(
            "Administrative Templates: {} policies, {} values, {} list keys, languages {:?}, read in {:.1} ms",
            templates.names.len(),
            templates.values.len(),
            templates.lists.len(),
            ui_languages(),
            t.elapsed().as_secs_f64() * 1000.0
        );
        assert!(t.elapsed().as_secs_f64() < 2.0);
    }
}
