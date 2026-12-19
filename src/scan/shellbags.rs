//! Folders opened, from the ShellBags: Explorer (and the Open and Save dialogs) remember the view
//! of every folder someone opened, in a tree of registry keys (BagMRU) that follows the folders'
//! shell items: drives, folders, network shares, phones and cameras, and the shell's own folders
//! (This PC, Network, Control Panel...). The folders stay listed after they are deleted, and the
//! drives they were on after they are unplugged. One system item ("shellbags") per folder path,
//! with the last time it was opened when it can be told: the write time of a BagMRU key is when
//! its most recently used entry was opened.
//!
//! Read from `Software\Microsoft\Windows\Shell\BagMRU` (NTUSER.DAT) and
//! `Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` (UsrClass.dat) of the
//! current user and, with administrator rights, of the other users whose registry is loaded
//! (signed in). Without administrator rights, an item keyed "Folders opened of other accounts
//! (could not be read)" says so, and comparisons keep only the current account's folders.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_USERS};

use super::exec_traces::{current_user_sid, is_user_hive_name, KnownFolders};
use super::recent::{self, ACCOUNT, LAST_OPENED};
use super::shelllink::{self, shell_item, split_id_list, ShellItem};
use crate::model::{Change, ChangeKind, SysItem, SEP, UNREADABLE};
use crate::win::{self, RegKey, REG_BINARY};

pub const PATH: &str = "Path";
pub const FOUND_IN: &str = "Found in";
pub const DRIVE: &str = "Drive";
pub const STILL_THERE: &str = "Still there";

/// The BagMRU trees, in NTUSER.DAT and in UsrClass.dat (under the classes of the user).
const NTUSER_BAGS: &str = r"Software\Microsoft\Windows\Shell\BagMRU";
const USRCLASS_BAGS: &str = r"Local Settings\Software\Microsoft\Windows\Shell\BagMRU";
/// BagMRU keys read at most per tree, and how deep.
const MAX_NODES: usize = 50_000;
const MAX_DEPTH: usize = 64;

/// Folders of the shell that have no path of their own, by GUID.
const SHELL_FOLDERS: &[(&str, &str)] = &[
    ("{20D04FE0-3AEA-1069-A2D8-08002B30309D}", "This PC"),
    ("{208D2C60-3AEA-1069-A2D7-08002B30309D}", "Network"),
    ("{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}", "Network"),
    ("{645FF040-5081-101B-9F08-00AA002F954E}", "Recycle Bin"),
    ("{21EC2020-3AEA-1069-A2DD-08002B30309D}", "Control Panel"),
    ("{26EE0668-A00A-44D7-9371-BEB064C98683}", "Control Panel"),
    ("{031E4825-7B94-4DC3-B131-E946B44C8DD5}", "Libraries"),
    ("{22877A6D-37A1-461A-91B0-DBDA5AAEBC99}", "Recent places"),
    ("{679F85CB-0220-4080-B29B-5540CC05AAB6}", "Quick access"),
    ("{F874310E-B6B7-47DC-BC84-B9E6B38F5903}", "Home"),
    ("{E88865EA-0E1C-4E20-9AA6-EDCD0212C87C}", "Gallery"),
    ("{9343812E-1C37-4A49-A12E-4B2D810D956B}", "Search results"),
    ("{35786D3C-B075-49B9-88DD-029876E11C01}", "Portable devices"),
    ("{2227A280-3AEA-1069-A2DE-08002B30309D}", "Printers"),
];

/// Shell folders that are folders of the user, by the GUID the shell items use, and the known
/// folder (FOLDERID) that gives their path.
const USER_FOLDERS: &[(&str, &str)] = &[
    ("{59031A47-3F72-44A7-89C5-5595FE6B30EE}", "{5E6C858F-0E22-4760-9AFE-EA3317B67173}"), // the user's folder
    ("{450D8FBA-AD25-11D0-98A8-0800361B1103}", "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"), // Documents
    ("{D3162B92-9365-467A-956B-92703ACA08AF}", "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"),
    ("{A8CDFF1C-4878-43BE-B5FD-F8091C1C60D0}", "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"),
    ("{088E3905-0323-4B02-9826-5D99428E115F}", "{374DE290-123F-4565-9164-39C4925E467B}"), // Downloads
    ("{24AD3AD4-A569-4530-98E1-AB02F9417AA8}", "{33E28130-4E1E-4676-835A-98395C3BC3BB}"), // Pictures
    ("{3ADD1653-EB32-4CB0-BBD7-DFA0ABB5ACCA}", "{33E28130-4E1E-4676-835A-98395C3BC3BB}"),
    ("{3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE}", "{4BD8D571-6D19-48D3-BE97-422220080E43}"), // Music
    ("{1CF1260C-4DD0-4EBB-811F-33C572699FDE}", "{4BD8D571-6D19-48D3-BE97-422220080E43}"),
    ("{F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A}", "{18989B1D-99B5-455B-841C-AB7C74E4DDFC}"), // Videos
    ("{A0953C92-50DC-43BF-BE83-3742FED03C9C}", "{18989B1D-99B5-455B-841C-AB7C74E4DDFC}"),
    ("{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}", "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}"), // Desktop
    ("{0DB7E03F-FC29-4DC6-9020-FF41B59E513A}", "{31C0DD25-9439-4F12-BF41-7FF4EDA38722}"), // 3D Objects
    ("{018D5C66-4533-4307-9B53-224DE2ED1FE6}", "{A52BBA46-E9E1-435F-B3D9-28DAA648C0F6}"), // OneDrive
];

/// A BagMRU key: its write time, the first entry of its MRUListEx (the one used last), and its
/// entries (number, shell item, the key under it).
#[derive(Clone, Debug, Default)]
struct Node {
    last_write: u64,
    last_used: Option<u32>,
    entries: Vec<(u32, Vec<u8>, Option<Node>)>,
}

/// Reads a BagMRU key and those under it.
fn read_node(key: &RegKey, depth: usize, budget: &mut usize) -> Node {
    let mut node = Node { last_write: key.info().map(|i| i.last_write).unwrap_or(0), ..Default::default() };
    if *budget == 0 {
        return node;
    }
    *budget -= 1;
    let mut values: Vec<(u32, Vec<u8>)> = Vec::new();
    for (name, kind, data) in key.values() {
        if name.eq_ignore_ascii_case("MRUListEx") {
            node.last_used = data.get(..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).filter(|&n| n != u32::MAX);
        } else if let (Ok(n), REG_BINARY) = (name.parse::<u32>(), kind) {
            values.push((n, data));
        }
    }
    values.sort_by_key(|v| v.0);
    for (n, data) in values {
        let child = (depth < MAX_DEPTH).then(|| key.open_sub(&n.to_string())).flatten().map(|k| read_node(&k, depth + 1, budget));
        node.entries.push((n, data, child));
    }
    node
}

/// The folders of a BagMRU tree: (path, last opened FILETIME or 0). `folder` gives the path of
/// a user folder by its known folder GUID.
fn folders(node: &Node, path: &str, folder: &mut dyn FnMut(&str) -> Option<String>, out: &mut Vec<(String, u64)>) {
    for (n, data, child) in &node.entries {
        let item = split_id_list(data).first().map(|i| shell_item(i)).unwrap_or(ShellItem::Unknown(0));
        let here = step(path, &item, folder);
        let opened = if node.last_used == Some(*n) { node.last_write } else { 0 };
        out.push((here.clone(), opened));
        if let Some(c) = child {
            folders(c, &here, folder, out);
        }
    }
}

/// The path after one more shell item.
fn step(path: &str, item: &ShellItem, folder: &mut dyn FnMut(&str) -> Option<String>) -> String {
    let under = |name: &str| if path.is_empty() { name.to_string() } else { shelllink::join(path, name) };
    match item {
        ShellItem::Guid(g) => {
            let known = USER_FOLDERS.iter().find(|(id, _)| id.eq_ignore_ascii_case(g)).map(|(_, f)| *f).unwrap_or(g);
            match SHELL_FOLDERS.iter().find(|(id, _)| id.eq_ignore_ascii_case(g)) {
                Some((_, name)) => under(name),
                None => folder(known).unwrap_or_else(|| under(g)),
            }
        }
        ShellItem::Volume(v) => v.clone(),
        ShellItem::Network(n) if n.starts_with(r"\\") => n.clone(),
        ShellItem::Entry(n) | ShellItem::Named(n) | ShellItem::Network(n) => under(n),
        ShellItem::Unknown(class) => under(&format!("(shell item of type 0x{:02X})", class)),
    }
}

/// An account whose BagMRU trees are read: its name, SID, whether it is the current one, and
/// its trees (hive, BagMRU key).
struct Account {
    name: String,
    sid: String,
    current: bool,
    trees: Vec<(&'static str, Option<RegKey>)>,
}

/// One folder, merged from the trees of an account.
#[derive(Default)]
struct Folder {
    path: String,
    opened: u64,
    found: BTreeSet<&'static str>,
}

/// The folders opened by each account whose registry can be read.
pub fn folders_opened() -> Vec<SysItem> {
    let sid = current_user_sid().unwrap_or_default();
    let mut known = KnownFolders::new(&sid);
    let mut accounts = vec![Account {
        name: recent::current_account(),
        sid: sid.clone(),
        current: true,
        trees: vec![
            ("NTUSER.DAT", RegKey::open(HKEY_CURRENT_USER, NTUSER_BAGS)),
            ("UsrClass.dat", RegKey::open(HKEY_CURRENT_USER, &format!(r"Software\Classes\{}", USRCLASS_BAGS))),
        ],
    }];
    let mut out = Vec::new();
    if win::is_admin() {
        let users = RegKey::open(HKEY_USERS, "").map(|k| k.subkeys()).unwrap_or_default();
        for s in users.into_iter().filter(|s| is_user_hive_name(s) && !s.eq_ignore_ascii_case(&sid)) {
            let trees = vec![
                ("NTUSER.DAT", RegKey::open(HKEY_USERS, &format!(r"{}\{}", s, NTUSER_BAGS))),
                ("UsrClass.dat", RegKey::open(HKEY_USERS, &format!(r"{}_Classes\{}", s, USRCLASS_BAGS))),
            ];
            accounts.push(Account { name: super::policies::account_name(&s).unwrap_or_else(|| s.clone()), sid: s, current: false, trees });
        }
    } else {
        out.push(recent::other_accounts_not_read("shellbags", "Folders opened"));
    }
    let mut drives: HashMap<u8, u32> = HashMap::new();
    for Account { name: account, sid, current, trees } in accounts {
        let mut merged: BTreeMap<String, Folder> = BTreeMap::new();
        for (hive, key) in trees {
            let Some(key) = key else { continue };
            let mut budget = MAX_NODES;
            let tree = read_node(&key, 0, &mut budget);
            let mut found = Vec::new();
            folders(&tree, "", &mut |g| known.resolve(g, &sid), &mut found);
            for (path, opened) in found {
                let f = merged.entry(path.to_lowercase()).or_insert_with(|| Folder { path, ..Default::default() });
                f.opened = f.opened.max(opened);
                f.found.insert(hive);
            }
        }
        for f in merged.into_values() {
            let key = if current { f.path.clone() } else { format!("{}{}{}", account, SEP, f.path) };
            let mut it = SysItem::new("shellbags", key);
            it.set(PATH, f.path.as_str());
            it.set(ACCOUNT, account.as_str());
            if f.opened > 0 {
                it.set(LAST_OPENED, win::format_filetime(f.opened));
            }
            it.set(FOUND_IN, f.found.into_iter().collect::<Vec<_>>().join(", "));
            let (drive, gone) = where_it_is(&f.path, &mut drives);
            it.set(DRIVE, drive);
            if gone {
                it.set(STILL_THERE, "no");
            }
            out.push(it);
        }
    }
    out
}

/// The kind of drive a folder is on (removable and network drives only, as the drive letter is
/// now), and whether a folder of a fixed drive is gone.
fn where_it_is(path: &str, drives: &mut HashMap<u8, u32>) -> (&'static str, bool) {
    use windows_sys::Win32::System::WindowsProgramming::{DRIVE_CDROM, DRIVE_FIXED, DRIVE_REMOTE, DRIVE_REMOVABLE};
    if path.starts_with(r"\\") {
        return ("Network share", false);
    }
    let b = path.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return ("", false);
    }
    let letter = b[0].to_ascii_uppercase();
    let kind = *drives.entry(letter).or_insert_with(|| {
        let root = win::wide(&format!("{}:\\", letter as char));
        unsafe { GetDriveTypeW(root.as_ptr()) }
    });
    match kind {
        DRIVE_REMOVABLE => ("Removable drive", false),
        DRIVE_REMOTE => ("Network drive", false),
        DRIVE_CDROM => ("CD or DVD drive", false),
        DRIVE_FIXED => ("", !std::path::Path::new(path).is_dir()),
        _ => ("", false),
    }
}

// ---------------------------------------------------------------------------------------------
// Points of interest
// ---------------------------------------------------------------------------------------------

const ADMIN_SHARE: &str =
    "A folder of an administrative share of another PC (C$, ADMIN$) was opened: tools that take control of other PCs copy their programs there";

/// "\\host\C$..." or "\\host\ADMIN$...".
fn admin_share(path: &str) -> bool {
    let Some(rest) = path.strip_prefix(r"\\") else { return false };
    let share = rest.split('\\').nth(1).unwrap_or("");
    share.eq_ignore_ascii_case("ADMIN$") || (share.len() == 2 && share.as_bytes()[0].is_ascii_alphabetic() && share.ends_with('$'))
}

/// Why a folder opened deserves a look. Folders on removable or network drives, or gone, are
/// common: they are shown, not flagged.
pub fn reason(it: &SysItem) -> Option<&'static str> {
    if it.key.ends_with(UNREADABLE) {
        return None;
    }
    it.get(PATH).filter(|p| admin_share(p)).map(|_| ADMIN_SHARE)
}

/// In a comparison: a folder opened for the first time is shown; opened again, gone, or aged out
/// of the bags, it is noise.
pub fn classify(c: &mut Change) {
    let now = c.new_item.as_ref().and_then(reason);
    match c.kind {
        ChangeKind::Added => {
            c.noise = false;
            if let Some(r) = now {
                c.add_reason(r);
            }
        }
        _ => c.noise = true,
    }
}

#[cfg(test)]
mod tests {
    use super::super::shelllink::tests::file_entry;
    use super::*;

    fn guid_item(class: u8, guid: &str) -> Vec<u8> {
        let hex: String = guid.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        let b: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        let mut g: Vec<u8> = Vec::new();
        g.extend(b[..4].iter().rev());
        g.extend(b[4..6].iter().rev());
        g.extend(b[6..8].iter().rev());
        g.extend(&b[8..]);
        let mut item = vec![0x14, 0, class, 0x50];
        item.extend(g);
        item
    }

    fn volume(letter: char) -> Vec<u8> {
        let mut v = vec![0x19, 0, 0x2F];
        v.extend(format!("{}:\\", letter).bytes());
        v.resize(0x19, 0);
        v
    }

    fn network(class: u8, location: &str) -> Vec<u8> {
        let mut v = vec![0, 0, class, 0, 0x80];
        v.extend(location.bytes());
        v.extend([0, 0, 0]);
        let n = v.len() as u16;
        v[..2].copy_from_slice(&n.to_le_bytes());
        v
    }

    /// A device item that gives its name in UTF-16, after an ID.
    fn device(name: &str) -> Vec<u8> {
        let mut v = vec![0, 0, 0x00, 0, 0x05, 0x20, 0x31, 0x10];
        for s in ["SID-{10001,,63858032640}", name] {
            v.extend(s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        }
        let n = v.len() as u16;
        v[..2].copy_from_slice(&n.to_le_bytes());
        v
    }

    fn value(item: Vec<u8>) -> Vec<u8> {
        [item, vec![0, 0]].concat()
    }

    fn node(last_write: u64, last_used: Option<u32>, entries: Vec<(Vec<u8>, Option<Node>)>) -> Node {
        Node { last_write, last_used, entries: entries.into_iter().enumerate().map(|(i, (d, c))| (i as u32, value(d), c)).collect() }
    }

    const THIS_PC: &str = "{20D04FE0-3AEA-1069-A2D8-08002B30309D}";

    #[test]
    fn shell_items_are_decoded() {
        assert_eq!(shell_item(&guid_item(0x1F, THIS_PC)), ShellItem::Guid(THIS_PC.into()));
        assert_eq!(shell_item(&volume('E')), ShellItem::Volume(r"E:\".into()));
        assert_eq!(shell_item(&file_entry(0x31, "PROJEC~1", Some("Projects 2026"))), ShellItem::Entry("Projects 2026".into()));
        assert_eq!(shell_item(&file_entry(0x31, "DATA", None)), ShellItem::Entry("DATA".into()));
        assert_eq!(shell_item(&network(0x43, r"\\server\share")), ShellItem::Network(r"\\server\share".into()));
        assert_eq!(shell_item(&network(0x47, "Entire Network")), ShellItem::Network("Entire Network".into()));
        assert_eq!(shell_item(&device("Apple iPhone")), ShellItem::Named("Apple iPhone".into()));
        assert_eq!(shell_item(&[4, 0, 0x99, 0]), ShellItem::Unknown(0x99));
        assert_eq!(shell_item(&[]), ShellItem::Unknown(0));
        // A file entry inside a user files delegate item
        let inner = file_entry(0x31, "REPORTS", Some("Reports"));
        let mut delegate = vec![0, 0, 0x74, 0, 0, 0];
        delegate.extend(b"CFSF");
        delegate.extend(&inner);
        delegate.extend([0u8; 32]);
        let n = delegate.len() as u16;
        delegate[..2].copy_from_slice(&n.to_le_bytes());
        assert_eq!(shell_item(&delegate), ShellItem::Entry("Reports".into()));
        // Truncated and flipped items never panic
        for item in [guid_item(0x1F, THIS_PC), volume('C'), file_entry(0x31, "A", Some("Abc")), device("Camera"), delegate] {
            for cut in 0..item.len() {
                let _ = shell_item(&item[..cut]);
                let mut flipped = item.clone();
                flipped[cut] ^= 0xFF;
                let _ = shell_item(&flipped);
            }
        }
    }

    #[test]
    fn bag_trees_become_folder_paths() {
        let t = 133_000_000_000_000_000u64;
        let downloads = "{088E3905-0323-4B02-9826-5D99428E115F}";
        let c = node(t + 2, Some(1), vec![(file_entry(0x31, "WINDOWS", Some("Windows")), None), (file_entry(0x31, "TOOLS", Some("Tools")), None)]);
        let phone = node(t + 3, None, vec![(device("Internal storage"), Some(node(t + 4, Some(0), vec![(device("DCIM"), None)])))]);
        let this_pc = node(
            t + 1,
            Some(0),
            vec![(volume('C'), Some(c)), (guid_item(0x2E, downloads), None), (device("Apple iPhone"), Some(phone))],
        );
        let root = node(
            t,
            Some(1),
            vec![(guid_item(0x1F, THIS_PC), Some(this_pc)), (network(0x43, r"\\pc2\c$"), Some(node(t + 5, Some(0), vec![(file_entry(0x31, "TEMP", Some("Temp")), None)])))],
        );
        let mut out = Vec::new();
        let mut asked = Vec::new();
        let mut folder = |g: &str| {
            asked.push(g.to_string());
            (g == "{374DE290-123F-4565-9164-39C4925E467B}").then(|| r"C:\Users\Bob\Downloads".to_string())
        };
        folders(&root, "", &mut folder, &mut out);
        let paths: Vec<&str> = out.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "This PC",
                r"C:\",
                r"C:\Windows",
                r"C:\Tools",
                r"C:\Users\Bob\Downloads",
                r"This PC\Apple iPhone",
                r"This PC\Apple iPhone\Internal storage",
                r"This PC\Apple iPhone\Internal storage\DCIM",
                r"\\pc2\c$",
                r"\\pc2\c$\Temp",
            ]
        );
        let opened: HashMap<&str, u64> = out.iter().map(|(p, t)| (p.as_str(), *t)).collect();
        // The write time of a key is when its most recently used entry was opened
        assert_eq!(opened["This PC"], 0);
        assert_eq!(opened[r"\\pc2\c$"], t);
        assert_eq!(opened[r"C:\"], t + 1);
        assert_eq!(opened[r"C:\Tools"], t + 2);
        assert_eq!(opened[r"C:\Windows"], 0);
        assert_eq!(opened[r"\\pc2\c$\Temp"], t + 5);
        assert!(asked.iter().any(|g| g == "{374DE290-123F-4565-9164-39C4925E467B}"));
    }

    #[test]
    fn what_deserves_a_look() {
        let item = |path: &str| {
            let mut it = SysItem::new("shellbags", path);
            it.set(PATH, path);
            it
        };
        assert_eq!(reason(&item(r"\\pc2\C$\Windows\Temp")), Some(ADMIN_SHARE));
        assert_eq!(reason(&item(r"\\pc2\ADMIN$")), Some(ADMIN_SHARE));
        assert_eq!(reason(&item(r"\\nas\photos")), None);
        assert_eq!(reason(&item(r"\\nas\ab$")), None);
        assert_eq!(reason(&item(r"E:\Photos")), None);
        let mut added = crate::compare::sys_change(&item(r"E:\Photos"), ChangeKind::Added);
        classify(&mut added);
        assert!(!added.noise && !added.sensitive);
        let mut again = crate::compare::sys_change(&item(r"\\pc2\C$"), ChangeKind::Deleted);
        classify(&mut again);
        assert!(again.noise);
    }

    /// Makes Windows remember the view of a folder, as Explorer does when it is opened (what
    /// the test needs on a PC where no folder was ever opened).
    fn remember_folder(path: &str) -> bool {
        use std::ffi::c_void;
        use windows_sys::core::GUID;
        use windows_sys::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
        windows_targets::link!("shell32.dll" "system" fn ILCreateFromPathW(path: *const u16) -> *mut c_void);
        windows_targets::link!("shell32.dll" "system" fn ILFree(pidl: *const c_void));
        windows_targets::link!("shlwapi.dll" "system" fn SHGetViewStatePropertyBag(pidl: *const c_void, name: *const u16, flags: u32, riid: *const GUID, bag: *mut *mut c_void) -> i32);
        /// Per user and per folder, without the defaults of the folder type.
        const SHGVSPB_FOLDERNODEFAULTS: u32 = 0x8000_0005;
        /// VT_I4 in a VARIANT.
        #[repr(C)]
        struct Variant {
            vt: u16,
            reserved: [u16; 3],
            value: i64,
            more: u64,
        }
        const IID_IPROPERTYBAG: GUID = GUID::from_u128(0x55272A00_42CB_11CE_8135_00AA004BB851);
        unsafe {
            CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
            let w = win::wide(path);
            let pidl = ILCreateFromPathW(w.as_ptr());
            if pidl.is_null() {
                return false;
            }
            let mut bag: *mut c_void = std::ptr::null_mut();
            let name = win::wide("Shell");
            let hr = SHGetViewStatePropertyBag(pidl, name.as_ptr(), SHGVSPB_FOLDERNODEFAULTS, &IID_IPROPERTYBAG, &mut bag);
            ILFree(pidl);
            if hr < 0 || bag.is_null() {
                return false;
            }
            // IPropertyBag: QueryInterface, AddRef, Release, Read, Write
            let vtable = *(bag as *const *const usize);
            let write: unsafe extern "system" fn(*mut c_void, *const u16, *const Variant) -> i32 = std::mem::transmute(*vtable.add(4));
            let release: unsafe extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(*vtable.add(2));
            let prop = win::wide("DeltaScopeTest");
            let v = Variant { vt: 3, reserved: [0; 3], value: 1, more: 0 };
            let ok = write(bag, prop.as_ptr(), &v) >= 0;
            release(bag);
            ok
        }
    }

    #[test]
    fn folders_opened_of_this_pc() {
        let started = std::time::Instant::now();
        let mut items = folders_opened();
        let mine = |v: &[SysItem]| v.iter().filter(|i| !i.key.ends_with(UNREADABLE) && !i.key.contains(SEP)).count();
        println!(
            "ShellBags: {} folders in {:?} ({} of the current account, {} last opened known, {} on removable or network drives, {} gone, {} with a point of interest)",
            items.len(),
            started.elapsed(),
            mine(&items),
            items.iter().filter(|i| i.get(LAST_OPENED).is_some()).count(),
            items.iter().filter(|i| i.get(DRIVE).is_some()).count(),
            items.iter().filter(|i| i.get(STILL_THERE).is_some()).count(),
            items.iter().filter(|i| reason(i).is_some()).count()
        );
        if mine(&items) > 0 {
            return;
        }
        // A PC where no folder was ever opened (a fresh test machine): open one
        let dir = super::super::locked::TempFolder::new("shellbag").unwrap();
        let name = dir.path().file_name().unwrap().to_string_lossy().to_string();
        assert!(remember_folder(&dir.path().to_string_lossy()), "the view of a folder could not be saved");
        items = folders_opened();
        let found = items.iter().find(|i| i.key.ends_with(&name));
        println!("No folder opened by this account: one was opened, and {} folders are now found", mine(&items));
        assert!(found.is_some(), "the folder opened is not among the folders found");
        assert!(found.and_then(|f| f.get(LAST_OPENED)).is_some());
    }
}
