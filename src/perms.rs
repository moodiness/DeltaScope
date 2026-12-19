//! Permissions of files, folders and registry keys: the owner and access list (DACL) of their
//! security descriptors, which snapshots record in SDDL ("O:BAD:PAI(A;OICI;FA;;;SY)…"), made
//! readable ("Owner: Administrators · Full control: SYSTEM, Administrators · Read and run:
//! Users"), compared, and checked for write access opened to every user.
//!
//! Snapshots read the descriptors of files once per NTFS security ID of each volume, from a file
//! that has it (the IDs come from the master file table: administrators only, with the backup
//! privilege, which opens any file), and the descriptors of registry keys with the keys.

use std::collections::{HashMap, HashSet};
use std::ptr::{null, null_mut};

use rayon::prelude::*;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    LookupAccountSidW, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SID_NAME_USE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
};

use crate::model::{is_under, SecurityTable};
use crate::win;

/// What a descriptor protects: the same access bits mean other things for files and for keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Key,
}

/// Paths of a file per security ID tried at most, when the first ones cannot be opened.
pub const MAX_TRIES: usize = 3;

// ---------------------------------------------------------------------------------------------
// SDDL
// ---------------------------------------------------------------------------------------------

/// One entry of an access list.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Ace {
    allow: bool,
    /// Applies to what the folder or key will hold, not to itself ("IO").
    contents_only: bool,
    /// Comes from the parent folder or key ("ID").
    inherited: bool,
    /// Access rights, generic rights mapped to the specific ones of `Kind`.
    mask: u32,
    /// "BA", "S-1-5-21-…"
    trustee: String,
}

/// The owner and access list of an SDDL descriptor.
#[derive(Debug, Default, PartialEq, Eq)]
struct Descriptor {
    owner: String,
    /// Does not inherit from its parent ("P").
    protected: bool,
    /// None: no access list at all, everyone has full control.
    dacl: Option<Vec<Ace>>,
}

const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
/// FILE_ALL_ACCESS and KEY_ALL_ACCESS.
const FILE_ALL: u32 = 0x001F_01FF;
const KEY_ALL: u32 = 0x000F_003F;
/// Read, write, run and delete: what Explorer calls Modify.
const FILE_MODIFY: u32 = 0x0013_01BF;

/// Generic rights as the specific rights of files or keys.
fn map_generic(mask: u32, kind: Kind) -> u32 {
    let (all, read, write, exec) = match kind {
        Kind::File => (FILE_ALL, 0x0012_0089, 0x0012_0116, 0x0012_00A0),
        Kind::Key => (KEY_ALL, 0x0002_0019, 0x0002_0006, 0x0002_0019),
    };
    let mut m = mask & 0x0FFF_FFFF;
    for (g, v) in [(GENERIC_ALL, all), (GENERIC_READ, read), (GENERIC_WRITE, write), (GENERIC_EXECUTE, exec)] {
        if mask & g != 0 {
            m |= v;
        }
    }
    m
}

/// Access rights in SDDL ("FA", "CCDCLCSWRPSDRC", "0x1301bf"), as a mask.
fn rights(s: &str, kind: Kind) -> u32 {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return map_generic(u32::from_str_radix(hex, 16).unwrap_or(0), kind);
    }
    let mask = s
        .as_bytes()
        .chunks(2)
        .map(|code| match code {
            b"GA" => GENERIC_ALL,
            b"GR" => GENERIC_READ,
            b"GW" => GENERIC_WRITE,
            b"GX" => GENERIC_EXECUTE,
            b"SD" => DELETE,
            b"RC" => 0x0002_0000,
            b"WD" => WRITE_DAC,
            b"WO" => WRITE_OWNER,
            b"CC" => 0x1,
            b"DC" => 0x2,
            b"LC" => 0x4,
            b"SW" => 0x8,
            b"RP" => 0x10,
            b"WP" => 0x20,
            b"DT" => 0x40,
            b"LO" => 0x80,
            b"CR" => 0x100,
            b"FA" => FILE_ALL,
            b"FR" => 0x0012_0089,
            b"FW" => 0x0012_0116,
            b"FX" => 0x0012_00A0,
            b"KA" => KEY_ALL,
            b"KR" | b"KX" => 0x0002_0019,
            b"KW" => 0x0002_0006,
            _ => 0,
        })
        .fold(0, |m, r| m | r);
    map_generic(mask, kind)
}

/// The parts of an SDDL text: ('O', "BA"), ('D', "PAI(A;;FA;;;SY)")... A part starts with its
/// letter and a colon, outside the parentheses of the entries (tokens never hold a colon).
fn parts(sddl: &str) -> Vec<(u8, &str)> {
    let b = sddl.as_bytes();
    let mut starts: Vec<(u8, usize)> = Vec::new();
    let mut depth = 0u32;
    for i in 0..b.len() {
        match b[i] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b'O' | b'G' | b'D' | b'S' if depth == 0 && b.get(i + 1) == Some(&b':') => starts.push((b[i], i)),
            _ => {}
        }
    }
    starts
        .iter()
        .enumerate()
        .map(|(k, &(letter, at))| (letter, &sddl[at + 2..starts.get(k + 1).map_or(sddl.len(), |s| s.1)]))
        .collect()
}

fn parse(sddl: &str, kind: Kind) -> Descriptor {
    let mut d = Descriptor::default();
    for (letter, text) in parts(sddl) {
        match letter {
            b'O' => d.owner = text.to_string(),
            b'D' => {
                let flags = &text[..text.find('(').unwrap_or(text.len())];
                d.protected = flags.contains('P');
                if flags.contains("NO_ACCESS_CONTROL") {
                    continue;
                }
                let mut aces = Vec::new();
                for entry in text.split('(').skip(1) {
                    let f: Vec<&str> = entry.split(')').next().unwrap_or("").split(';').collect();
                    if f.len() < 6 {
                        continue;
                    }
                    let allow = match f[0].to_ascii_uppercase().as_str() {
                        "A" | "OA" | "XA" | "ZA" => true,
                        "D" | "OD" | "XD" => false,
                        _ => continue,
                    };
                    let fl = f[1].to_ascii_uppercase();
                    let has = |code: &str| fl.as_bytes().chunks(2).any(|c| c == code.as_bytes());
                    aces.push(Ace {
                        allow,
                        contents_only: has("IO"),
                        inherited: has("ID"),
                        mask: rights(f[2], kind),
                        trustee: f[5].to_string(),
                    });
                }
                d.dacl = Some(aces);
            }
            _ => {}
        }
    }
    d
}

/// The well-known accounts and groups SDDL names with two letters, or by SID.
const WELL_KNOWN: &[(&str, &str, &str)] = &[
    ("SY", "S-1-5-18", "SYSTEM"),
    ("BA", "S-1-5-32-544", "Administrators"),
    ("BU", "S-1-5-32-545", "Users"),
    ("BG", "S-1-5-32-546", "Guests"),
    ("PU", "S-1-5-32-547", "Power Users"),
    ("BO", "S-1-5-32-551", "Backup Operators"),
    ("RD", "S-1-5-32-555", "Remote Desktop Users"),
    ("NO", "S-1-5-32-556", "Network Configuration Operators"),
    ("MU", "S-1-5-32-558", "Performance Monitor Users"),
    ("LU", "S-1-5-32-559", "Performance Log Users"),
    ("ER", "S-1-5-32-573", "Event Log Readers"),
    ("RM", "S-1-5-32-580", "Remote Management Users"),
    ("WD", "S-1-1-0", "Everyone"),
    ("AU", "S-1-5-11", "Authenticated Users"),
    ("IU", "S-1-5-4", "Interactive"),
    ("AN", "S-1-5-7", "Anonymous"),
    ("NU", "S-1-5-2", "Network"),
    ("SU", "S-1-5-6", "Service"),
    ("RC", "S-1-5-12", "Restricted"),
    ("PS", "S-1-5-10", "Self"),
    ("LS", "S-1-5-19", "Local Service"),
    ("NS", "S-1-5-20", "Network Service"),
    ("CO", "S-1-3-0", "Creator Owner"),
    ("CG", "S-1-3-1", "Creator Group"),
    ("OW", "S-1-3-4", "Owner Rights"),
    ("AC", "S-1-15-2-1", "All app packages"),
    ("", "S-1-15-2-2", "All restricted app packages"),
    ("", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", "TrustedInstaller"),
    ("LA", "", "the built-in Administrator"),
    ("LG", "", "the built-in Guest"),
    ("DA", "", "Domain Admins"),
    ("DU", "", "Domain Users"),
    ("EA", "", "Enterprise Admins"),
];

/// The groups every user, or anyone, belongs to: write access granted to one of them lets any
/// account change what it protects.
const EVERY_USER: &[(&str, &str)] = &[
    ("WD", "S-1-1-0"),
    ("BU", "S-1-5-32-545"),
    ("AU", "S-1-5-11"),
    ("IU", "S-1-5-4"),
    ("BG", "S-1-5-32-546"),
    ("AN", "S-1-5-7"),
];

/// A trustee as shown: a well-known name, the name the snapshot recorded for its SID, or the SID.
fn trustee_name(t: &str, names: &HashMap<String, String>) -> String {
    let up = t.to_ascii_uppercase();
    if let Some((_, _, n)) = WELL_KNOWN.iter().find(|(abbr, sid, _)| (!abbr.is_empty() && *abbr == up) || (!sid.is_empty() && *sid == up)) {
        return n.to_string();
    }
    names.get(&up).cloned().unwrap_or_else(|| t.to_string())
}

/// Rights as words: "full control", "modify", "read and run", "write, delete"...
fn rights_text(mask: u32, kind: Kind) -> String {
    let (all, read, write, run) = match kind {
        Kind::File => (FILE_ALL, 0x1, 0x2 | 0x4, 0x20),
        Kind::Key => (KEY_ALL, 0x1 | 0x8, 0x2 | 0x4 | 0x20, 0),
    };
    if mask & all == all {
        return "full control".into();
    }
    if kind == Kind::File && mask & FILE_MODIFY == FILE_MODIFY && mask & (WRITE_DAC | WRITE_OWNER) == 0 {
        return "modify".into();
    }
    let mut words: Vec<&str> = Vec::new();
    for (bits, word) in [
        (read, "read"),
        (run, "run"),
        (write, "write"),
        (DELETE, "delete"),
        (WRITE_DAC, "change permissions"),
        (WRITE_OWNER, "take ownership"),
    ] {
        if bits != 0 && mask & bits != 0 {
            words.push(word);
        }
    }
    match words.len() {
        0 => format!("special access ({:#x})", mask),
        1 => words[0].to_string(),
        n => format!("{} and {}", words[..n - 1].join(", "), words[n - 1]),
    }
}

/// One line of a readable descriptor: "Read and run", allowed or denied, for the item or for
/// its contents only.
fn group_label(a: &Ace, kind: Kind) -> String {
    let r = rights_text(a.mask, kind);
    let mut s = if a.allow {
        let mut c = r.chars();
        c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
    } else {
        format!("Denied {}", r)
    };
    if a.contents_only {
        s.push_str(" (what it holds)");
    }
    s
}

/// A descriptor as text: "Owner: Administrators · Full control: SYSTEM, Administrators · Read and
/// run: Users". `names` gives the accounts of SIDs the well-known names do not cover.
pub fn readable(sddl: &str, kind: Kind, names: &HashMap<String, String>) -> String {
    let d = parse(sddl, kind);
    let mut out: Vec<String> = Vec::new();
    if !d.owner.is_empty() {
        out.push(format!("Owner: {}", trustee_name(&d.owner, names)));
    }
    match &d.dacl {
        None => out.push("No access list: everyone has full control".into()),
        Some(aces) if aces.is_empty() => out.push("Nobody has access".into()),
        Some(aces) => {
            let mut groups: Vec<(String, Vec<String>)> = Vec::new();
            for a in aces {
                let label = group_label(a, kind);
                let who = trustee_name(&a.trustee, names);
                match groups.iter_mut().find(|g| g.0 == label) {
                    Some(g) => {
                        if !g.1.contains(&who) {
                            g.1.push(who);
                        }
                    }
                    None => groups.push((label, vec![who])),
                }
            }
            out.extend(groups.into_iter().map(|(label, who)| format!("{}: {}", label, who.join(", "))));
        }
    }
    if d.protected {
        out.push("Does not inherit from its parent".into());
    }
    out.join(" · ")
}

/// True when two descriptors differ in what was set on the item itself: its owner, whether it
/// inherits, or its own entries. Entries inherited from the parent are left out: a change made on
/// a folder or key shows there once, not again on everything below it.
pub fn differs(a: &str, b: &str, kind: Kind) -> bool {
    let (da, db) = (parse(a, kind), parse(b, kind));
    let own = |d: &Descriptor| -> Option<Vec<Ace>> { d.dacl.as_ref().map(|v| v.iter().filter(|e| !e.inherited).cloned().collect()) };
    !da.owner.eq_ignore_ascii_case(&db.owner) || da.protected != db.protected || own(&da) != own(&db)
}

/// What changed between two descriptors, in a few words: "Granted to Users: write · Removed from
/// Guests: read · Owner: Administrators → Bob".
pub fn change_summary(a: &str, b: &str, kind: Kind, names_a: &HashMap<String, String>, names_b: &HashMap<String, String>) -> String {
    let (da, db) = (parse(a, kind), parse(b, kind));
    let entries = |d: &Descriptor, names: &HashMap<String, String>| -> Vec<(bool, String, String)> {
        let mut v: Vec<(bool, String, String)> = Vec::new();
        for e in d.dacl.iter().flatten() {
            let x = (e.allow, trustee_name(&e.trustee, names), group_label(e, kind));
            if !v.contains(&x) {
                v.push(x);
            }
        }
        v
    };
    let (ea, eb) = (entries(&da, names_a), entries(&db, names_b));
    let mut out: Vec<String> = Vec::new();
    let (owner_a, owner_b) = (trustee_name(&da.owner, names_a), trustee_name(&db.owner, names_b));
    if owner_a != owner_b {
        out.push(format!("Owner: {} → {}", owner_a, owner_b));
    }
    for (allow, who, label) in eb.iter().filter(|x| !ea.contains(x)) {
        let (verb, what) = if *allow { ("Granted to", label.to_lowercase()) } else { ("Denied to", label.trim_start_matches("Denied ").to_string()) };
        out.push(format!("{} {}: {}", verb, who, what));
    }
    for (allow, who, label) in ea.iter().filter(|x| !eb.contains(x)) {
        let (verb, what) = if *allow { ("Removed from", label.to_lowercase()) } else { ("No longer denied to", label.trim_start_matches("Denied ").to_string()) };
        out.push(format!("{} {}: {}", verb, who, what));
    }
    match (da.dacl.is_some(), db.dacl.is_some()) {
        (true, false) => out.push("Access list removed: everyone has full control".into()),
        (false, true) => out.push("Access list added".into()),
        _ => {}
    }
    if da.protected != db.protected {
        out.push(if db.protected { "No longer inherits from its parent" } else { "Inherits from its parent again" }.into());
    }
    if out.is_empty() {
        "Permissions changed".into()
    } else {
        out.join(" · ")
    }
}

/// The groups of every user (Everyone, Users, Authenticated Users, Interactive, Guests, Anonymous)
/// that a descriptor lets write, modify, take ownership or change the permissions (full control
/// included); for a folder or key, write means adding files or subkeys. Deny entries are not
/// weighed. No access list at all counts as Everyone.
pub fn every_user_may_write(sddl: &str, kind: Kind) -> Vec<&'static str> {
    let write = match kind {
        Kind::File => 0x2 | 0x4 | WRITE_DAC | WRITE_OWNER,
        Kind::Key => 0x2 | 0x4 | 0x20 | WRITE_DAC | WRITE_OWNER,
    };
    let d = parse(sddl, kind);
    let Some(aces) = &d.dacl else { return vec!["Everyone"] };
    let mut out: Vec<&'static str> = Vec::new();
    for a in aces.iter().filter(|a| a.allow && a.mask & write != 0) {
        let up = a.trustee.to_ascii_uppercase();
        if let Some(&(abbr, _)) = EVERY_USER.iter().find(|(abbr, sid)| *abbr == up || *sid == up) {
            let name = WELL_KNOWN.iter().find(|w| w.0 == abbr).map_or(abbr, |w| w.2);
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out
}

/// The groups of every user that the new descriptor lets write and the old one did not.
pub fn newly_writable(before: &str, after: &str, kind: Kind) -> Vec<&'static str> {
    let old = every_user_may_write(before, kind);
    every_user_may_write(after, kind).into_iter().filter(|g| !old.contains(g)).collect()
}

/// A folder of Windows or of installed programs ("C:\Windows\...", "C:\Program Files\...",
/// "C:\Program Files (x86)\...", "C:\Program Files (Arm)\..."), on any drive.
pub fn in_system_or_programs(path: &str) -> bool {
    if is_under(path, win::windows_dir()) {
        return true;
    }
    let b = path.as_bytes();
    if b.len() < 4 || b[1] != b':' || b[2] != b'\\' {
        return false;
    }
    let top = path[3..].split('\\').next().unwrap_or("");
    top.eq_ignore_ascii_case("Windows") || top.get(..13).is_some_and(|p| p.eq_ignore_ascii_case("Program Files"))
}

// ---------------------------------------------------------------------------------------------
// Reading descriptors
// ---------------------------------------------------------------------------------------------

/// A security descriptor's owner and access list in SDDL.
///
/// # Safety
/// `sd` must point to a valid security descriptor.
pub unsafe fn sddl_of(sd: PSECURITY_DESCRIPTOR) -> Option<String> {
    let mut s: *mut u16 = null_mut();
    let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
        sd,
        SDDL_REVISION_1,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &mut s,
        null_mut(),
    );
    if ok == 0 || s.is_null() {
        return None;
    }
    let text = win::from_wide_ptr(s);
    LocalFree(s.cast());
    Some(text)
}

/// The owner and access list of a file or folder, in SDDL. Opened with backup semantics: with
/// the backup privilege enabled, any file can be read.
pub fn file_sddl(path: &str) -> Option<String> {
    let w = win::long_path(path);
    unsafe {
        let h = CreateFileW(
            w.as_ptr(),
            READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let rc = GetSecurityInfo(
            h,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        );
        CloseHandle(h);
        if rc != 0 || sd.is_null() {
            return None;
        }
        let text = sddl_of(sd);
        LocalFree(sd);
        text
    }
}

/// The names of the accounts that descriptors give by SID and that have no well-known name, as
/// this PC knows them ("S-1-5-21-…-1001" -> "PC\Bob"). SIDs it does not know are left out.
pub fn account_names<'a>(sddls: impl Iterator<Item = &'a str>) -> Vec<(String, String)> {
    let mut sids: HashSet<String> = HashSet::new();
    for s in sddls {
        let d = parse(s, Kind::File);
        sids.insert(d.owner.to_ascii_uppercase());
        for a in d.dacl.iter().flatten() {
            sids.insert(a.trustee.to_ascii_uppercase());
        }
    }
    let mut out: Vec<(String, String)> = sids
        .into_iter()
        .filter(|s| s.starts_with("S-1-") && !WELL_KNOWN.iter().any(|w| w.1 == s.as_str()))
        .filter_map(|s| lookup_sid(&s).map(|n| (s, n)))
        .collect();
    out.sort();
    out
}

/// "DOMAIN\name" of a SID, or None when this PC does not know it.
fn lookup_sid(sid: &str) -> Option<String> {
    unsafe {
        let mut psid = null_mut();
        if ConvertStringSidToSidW(win::wide(sid).as_ptr(), &mut psid) == 0 {
            return None;
        }
        let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
        let (mut nl, mut dl) = (name.len() as u32, domain.len() as u32);
        let mut use_: SID_NAME_USE = 0;
        let ok = LookupAccountSidW(null(), psid, name.as_mut_ptr(), &mut nl, domain.as_mut_ptr(), &mut dl, &mut use_);
        LocalFree(psid);
        if ok == 0 {
            return None;
        }
        let (n, d) = (win::from_wide(&name), win::from_wide(&domain));
        Some(if d.is_empty() { n } else { format!("{}\\{}", d, n) })
    }
}

/// The descriptors of the security IDs a volume's files use: each read from the first of its
/// paths that can be opened (`MAX_TRIES` at most). IDs whose files all went away are left out.
pub fn file_table(scope: &str, ids: HashMap<u32, Vec<String>>) -> SecurityTable {
    // With the backup privilege, administrators may read the descriptor of any file
    let _backup = crate::scan::secpolicy::EnabledPrivilege::new("SeBackupPrivilege");
    let mut entries: Vec<(u32, String)> =
        ids.into_par_iter().filter_map(|(id, paths)| paths.iter().find_map(|p| file_sddl(p)).map(|s| (id, s))).collect();
    entries.sort_unstable_by_key(|e| e.0);
    let names = account_names(entries.iter().map(|e| e.1.as_str()));
    SecurityTable { scope: scope.to_string(), entries, names }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none() -> HashMap<String, String> {
        HashMap::new()
    }

    /// The descriptor of C:\Program Files on Windows 11, and of a file inside it.
    const PROGRAM_FILES: &str = "O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464G:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464D:PAI(A;;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;CIIO;GA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;BA)(A;OICIIO;GA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;AC)(A;OICIIO;GXGR;;;AC)";

    #[test]
    fn parses_sddl() {
        let d = parse(PROGRAM_FILES, Kind::File);
        assert_eq!(d.owner, "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        assert!(d.protected);
        let aces = d.dacl.unwrap();
        assert_eq!(aces.len(), 11);
        assert_eq!((aces[0].mask, aces[0].contents_only, aces[0].inherited), (FILE_ALL, false, false));
        assert_eq!((aces[1].mask, aces[1].contents_only), (FILE_ALL, true));
        assert_eq!((aces[6].mask, aces[6].trustee.as_str()), (0x1200a9, "BU"));
        assert_eq!(aces[7].mask, 0x1200a9);
        // Keys, no access list, an empty one, odd entries
        assert_eq!(parse("O:BAD:(A;CI;KR;;;BU)(A;;CCDCLCSWRPSDRC;;;SY)", Kind::Key).dacl.unwrap()[1].mask, 0x3001F);
        assert_eq!(parse("O:BAD:NO_ACCESS_CONTROL", Kind::File).dacl, None);
        assert_eq!(parse("O:BAD:", Kind::File).dacl, Some(Vec::new()));
        assert_eq!(parse("O:BAG:SYD:P(AU;SA;FA;;;WD)(A;;FA)(x", Kind::File).dacl, Some(Vec::new()));
        assert_eq!(parse("", Kind::File), Descriptor::default());
        // An owner that ends with the letter of the next part
        assert_eq!(parse("O:DAD:(A;;FA;;;DA)", Kind::File).owner, "DA");
    }

    #[test]
    fn readable_text() {
        let names: HashMap<String, String> = [("S-1-5-21-1-2-3-1001".to_string(), r"PC\Bob".to_string())].into_iter().collect();
        assert_eq!(
            readable(PROGRAM_FILES, Kind::File, &names),
            "Owner: TrustedInstaller · Full control: TrustedInstaller · Full control (what it holds): TrustedInstaller, SYSTEM, Administrators, Creator Owner · Modify: SYSTEM, Administrators · Read and run: Users, All app packages · Read and run (what it holds): Users, All app packages · Does not inherit from its parent"
        );
        assert_eq!(
            readable("O:S-1-5-21-1-2-3-1001D:AI(D;;0x100116;;;WD)(A;ID;0xd0116;;;S-1-5-21-1-2-3-1002)", Kind::File, &names),
            r"Owner: PC\Bob · Denied write: Everyone · Write, delete, change permissions and take ownership: S-1-5-21-1-2-3-1002"
        );
        assert_eq!(readable("O:SYD:P(A;CI;KA;;;SY)(A;CI;KR;;;BU)(A;;0x20;;;AU)", Kind::Key, &none()), "Owner: SYSTEM · Full control: SYSTEM · Read: Users · Write: Authenticated Users · Does not inherit from its parent");
        assert_eq!(readable("O:BAD:NO_ACCESS_CONTROL", Kind::File, &none()), "Owner: Administrators · No access list: everyone has full control");
        assert_eq!(readable("D:(A;;0x100;;;BU)", Kind::File, &none()), "Special access (0x100): Users");
    }

    #[test]
    fn compares_own_entries_only() {
        let folder = "O:BAD:AI(A;OICI;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)";
        // Inherited entries changed: the change shows on the parent
        assert!(!differs(folder, "O:BAD:AI(A;OICI;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1301bf;;;BU)", Kind::File));
        // icacls /grant Users:(OI)(CI)W
        let granted = "O:BAD:AI(A;OICI;0x100116;;;BU)(A;OICI;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)";
        assert!(differs(folder, granted, Kind::File));
        assert!(differs(folder, "O:SYD:AI(A;OICI;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)", Kind::File));
        assert!(differs(folder, "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)", Kind::File));
        assert!(!differs(folder, folder, Kind::File));
        assert_eq!(change_summary(folder, granted, Kind::File, &none(), &none()), "Granted to Users: write");
        assert_eq!(
            change_summary(granted, "O:S-1-5-21-9D:P(A;;FA;;;S-1-5-21-9)", Kind::File, &none(), &none()),
            "Owner: Administrators → S-1-5-21-9 · Granted to S-1-5-21-9: full control · Removed from Users: write · Removed from SYSTEM: full control · Removed from Administrators: full control · Removed from Users: read and run · No longer inherits from its parent"
        );
    }

    #[test]
    fn write_access_for_every_user() {
        let base = "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;0x1200a9;;;AC)";
        assert!(every_user_may_write(base, Kind::File).is_empty());
        assert!(every_user_may_write(PROGRAM_FILES, Kind::File).is_empty());
        for (ace, who) in [
            ("(A;OICI;0x100116;;;BU)", "Users"),
            ("(A;;0x1301bf;;;AU)", "Authenticated Users"),
            ("(A;;FA;;;S-1-1-0)", "Everyone"),
            ("(A;;GA;;;IU)", "Interactive"),
            ("(A;;GW;;;BG)", "Guests"),
            ("(A;;WO;;;AN)", "Anonymous"),
            ("(A;;WDRC;;;BU)", "Users"),
            ("(A;OICIIO;0x2;;;WD)", "Everyone"),
        ] {
            let after = format!("{}{}", base, ace);
            assert_eq!(newly_writable(base, &after, Kind::File), vec![who], "{}", ace);
        }
        // Not write: reading, running, deleting, denied, a single user, an administrator
        for ace in ["(A;;FR;;;BU)", "(A;;FX;;;WD)", "(A;;SD;;;BU)", "(D;;FA;;;WD)", "(A;;FA;;;S-1-5-21-1-2-3-1001)", "(A;;FA;;;BA)", "(A;;0x100;;;BU)"] {
            assert!(newly_writable(base, &format!("{}{}", base, ace), Kind::File).is_empty(), "{}", ace);
        }
        // Already there before: not new
        let open = format!("{}(A;;FA;;;BU)", base);
        assert!(newly_writable(&open, &format!("{}(A;;FA;;;WD)", open), Kind::File) == vec!["Everyone"]);
        assert!(newly_writable(&open, &open, Kind::File).is_empty());
        assert_eq!(newly_writable(base, "O:BAD:NO_ACCESS_CONTROL", Kind::File), vec!["Everyone"]);
        // Keys: set value, create subkey
        let key = "O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)";
        assert!(every_user_may_write(key, Kind::Key).is_empty());
        assert_eq!(newly_writable(key, &format!("{}(A;CI;0x2;;;BU)", key), Kind::Key), vec!["Users"]);
        assert_eq!(newly_writable(key, &format!("{}(A;CI;KW;;;AU)", key), Kind::Key), vec!["Authenticated Users"]);
    }

    #[test]
    fn system_and_program_folders() {
        assert!(in_system_or_programs(r"C:\Program Files\App\app.exe"));
        assert!(in_system_or_programs(r"D:\Program Files (x86)\App"));
        assert!(in_system_or_programs(r"C:\Program Files (Arm)"));
        assert!(in_system_or_programs(r"C:\Windows\System32"));
        assert!(!in_system_or_programs(r"C:\Users\Bob\Program Files"));
        assert!(!in_system_or_programs(r"C:\ProgramData\App"));
        assert!(!in_system_or_programs(r"\\?\Volume{x}\EFI"));
    }
}
