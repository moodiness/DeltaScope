//! File system filters: the drivers Windows passes every file opened, read and written through
//! (antivirus, backup, encryption, cloud files...). A malicious one sees and can change every
//! file, and can hide files from every program; its altitude decides which filters see an
//! operation before the others.
//!
//! The filters loaded now, read with FilterFindFirst/FilterFindNext (the list `fltmc filters`
//! prints), which needs administrator rights: without them one item says "(could not be read)".
//! For each one: name, altitude, frame, instances (one per volume it is attached to), and its
//! driver file, from the service of the same name in the registry, whose signature is checked
//! with the other drivers.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::InstallableFileSystems::{
    FilterAggregateStandardInformation, FilterFindClose, FilterFindFirst, FilterFindNext, FLTFL_ASI_IS_MINIFILTER,
};
use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;

use super::system::DeviceMap;
use crate::model::{Change, ChangeKind, SysItem, UNREADABLE};
use crate::rules::Disk;
use crate::win::{self, RegKey};

/// Filters read at most (a PC has a few dozen).
const MAX_FILTERS: usize = 1_000;

pub const ALTITUDE: &str = "Altitude";
pub const DRIVER: &str = "Driver";
pub const INSTANCES: &str = "Instances";
/// The value of DRIVER when no service has the filter's name.
pub const NO_SERVICE: &str = "(no service of this name)";

/// One filter as fltlib describes it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Filter {
    pub name: String,
    pub altitude: String,
    /// None for a legacy filter (an old-style driver that attaches itself to volumes)
    pub frame: Option<u32>,
    pub instances: Option<u32>,
}

/// The filters loaded now.
pub fn items() -> Vec<SysItem> {
    let filters = match read() {
        Ok(v) => v,
        Err(e) => {
            let mut it = SysItem::new("filters", UNREADABLE);
            it.set("Reason", e);
            return vec![it];
        }
    };
    let dev = DeviceMap::new();
    filters.iter().map(|f| item(f, driver_file(&f.name, &dev))).collect()
}

fn read() -> Result<Vec<Filter>, String> {
    const E_ACCESSDENIED: i32 = 0x8007_0005_u32 as i32;
    const NO_MORE_ITEMS: i32 = 0x8007_0103_u32 as i32;
    const INSUFFICIENT_BUFFER: i32 = 0x8007_007A_u32 as i32;
    // u64 for the alignment of the structure
    let mut buf = vec![0u64; 512];
    let mut out = Vec::new();
    let mut find: HANDLE = std::ptr::null_mut();
    let mut first = true;
    while out.len() < MAX_FILTERS {
        let mut got = 0u32;
        let size = (buf.len() * 8) as u32;
        let p = buf.as_mut_ptr() as *mut c_void;
        // SAFETY: the buffer is writable for `size` bytes; `find` is the handle FilterFindFirst gave.
        let hr = unsafe {
            if first {
                FilterFindFirst(FilterAggregateStandardInformation, p, size, &mut got, &mut find)
            } else {
                FilterFindNext(find, FilterAggregateStandardInformation, p, size, &mut got)
            }
        };
        if hr == INSUFFICIENT_BUFFER && buf.len() < 8192 {
            buf = vec![0u64; buf.len() * 4];
            continue;
        }
        if hr == NO_MORE_ITEMS {
            break;
        }
        if hr < 0 {
            if first {
                return Err(if hr == E_ACCESSDENIED {
                    "administrator rights are needed".to_string()
                } else {
                    win::error_message(hr as u32 & 0xFFFF)
                });
            }
            break;
        }
        first = false;
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, (got as usize).min(buf.len() * 8)) };
        out.extend(parse(bytes));
    }
    if !find.is_null() {
        // SAFETY: the handle came from FilterFindFirst and is closed once.
        unsafe { FilterFindClose(find) };
    }
    Ok(out)
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

/// UTF-16 text at an offset from the start of the entry, `len` bytes long.
fn text_at(b: &[u8], off: u16, len: u16) -> Option<String> {
    let s = b.get(off as usize..off as usize + len as usize)?;
    Some(win::utf16_bytes(s))
}

/// The entries of a FILTER_AGGREGATE_STANDARD_INFORMATION buffer (one, or several chained by
/// NextEntryOffset). The offsets of the names count from the start of their entry.
pub fn parse(buf: &[u8]) -> Vec<Filter> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while let Some(entry) = buf.get(start..) {
        let (Some(next), Some(flags)) = (u32_at(entry, 0), u32_at(entry, 4)) else { break };
        let f = if flags & FLTFL_ASI_IS_MINIFILTER != 0 {
            // Flags, FrameID, NumberOfInstances, then the name and altitude lengths and offsets
            (|| {
                Some(Filter {
                    frame: Some(u32_at(entry, 12)?),
                    instances: Some(u32_at(entry, 16)?),
                    name: text_at(entry, u16_at(entry, 22)?, u16_at(entry, 20)?)?,
                    altitude: text_at(entry, u16_at(entry, 26)?, u16_at(entry, 24)?)?,
                })
            })()
        } else {
            // Legacy filter: Flags, then the name and altitude lengths and offsets
            (|| {
                Some(Filter {
                    frame: None,
                    instances: None,
                    name: text_at(entry, u16_at(entry, 14)?, u16_at(entry, 12)?)?,
                    altitude: text_at(entry, u16_at(entry, 18)?, u16_at(entry, 16)?)?,
                })
            })()
        };
        out.extend(f.filter(|f| !f.name.is_empty()));
        if next == 0 {
            break;
        }
        start += next as usize;
    }
    out
}

/// The driver file of a filter: the ImagePath of the service of the same name, as the drivers
/// category gives it. NO_SERVICE when there is no such service.
fn driver_file(name: &str, dev: &DeviceMap) -> String {
    let Some(k) = RegKey::open(HKEY_LOCAL_MACHINE, &format!(r"SYSTEM\CurrentControlSet\Services\{}", name)) else {
        return NO_SERVICE.to_string();
    };
    match k.string("ImagePath").map(|p| p.trim().to_string()) {
        Some(p) if !p.is_empty() => dev.to_win32(&win::expand_env(&p)),
        _ => format!(r"{}\System32\drivers\{}.sys", win::windows_dir(), name),
    }
}

pub fn item(f: &Filter, driver: String) -> SysItem {
    let mut it = SysItem::new("filters", f.name.as_str());
    it.set(ALTITUDE, f.altitude.as_str());
    it.set("Kind", if f.frame.is_some() { "minifilter" } else { "legacy filter" });
    if let Some(fr) = f.frame {
        it.set("Frame", fr.to_string());
    }
    if let Some(n) = f.instances {
        it.set(INSTANCES, n.to_string());
    }
    it.set(DRIVER, driver);
    it
}

const NO_DRIVER: &str = "No service has the name of this file system filter: its driver file is unknown (a way to hide one)";
const MISSING: &str = "The driver file of this file system filter no longer exists";

/// Why a filter that is simply present deserves a look (security check): no service of its name,
/// or a driver file that no longer exists. Unsigned drivers are flagged by the signature check.
pub fn audit_reason(it: &SysItem, disk: &Disk) -> Option<&'static str> {
    if it.key == UNREADABLE {
        return None;
    }
    let driver = it.get(DRIVER)?;
    if driver == NO_SERVICE {
        return Some(NO_DRIVER);
    }
    let local = driver.len() > 3 && driver.as_bytes()[1] == b':';
    (local && (disk.exists)(driver) == Some(false)).then_some(MISSING)
}

/// Why a change deserves a look: a new filter, a changed altitude, or a filter whose driver is
/// unknown. Missing and unsigned drivers are flagged by the signature check.
pub fn change_reason(c: &Change) -> Option<&'static str> {
    let it = c.new_item.as_ref()?;
    if it.key == UNREADABLE {
        return None;
    }
    match c.kind {
        ChangeKind::Added => Some("New file system filter (a driver that sees every file opened, read and written)"),
        ChangeKind::Modified if c.props.iter().any(|p| p.name == ALTITUDE) => {
            Some("The altitude of a file system filter changed: it now sees file operations before or after other filters")
        }
        ChangeKind::Modified if c.props.iter().any(|p| p.name == DRIVER && p.after == NO_SERVICE) => Some(NO_DRIVER),
        ChangeKind::Modified if c.props.iter().any(|p| p.name == DRIVER) => Some("The driver file of a file system filter changed"),
        _ => None,
    }
}

/// What to do by hand to undo a new filter.
pub fn undo_note(c: &Change) -> Option<String> {
    (c.kind == ChangeKind::Added && c.path != UNREADABLE).then(|| {
        format!(
            "File system filters: {} was added: unload it with fltmc unload {} (as administrator), and remove its driver (Drivers)",
            c.path, c.path
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::PropDiff;
    use std::time::Instant;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
    }

    /// A minifilter entry as fltlib writes it.
    fn minifilter(name: &str, altitude: &str, frame: u32, instances: u32, next: bool) -> Vec<u8> {
        let (n, a) = (utf16(name), utf16(altitude));
        let mut b = Vec::new();
        b.extend(0u32.to_le_bytes()); // NextEntryOffset, set below
        b.extend(FLTFL_ASI_IS_MINIFILTER.to_le_bytes());
        b.extend(0u32.to_le_bytes()); // Flags of the minifilter
        b.extend(frame.to_le_bytes());
        b.extend(instances.to_le_bytes());
        b.extend((n.len() as u16).to_le_bytes());
        b.extend(28u16.to_le_bytes());
        b.extend((a.len() as u16).to_le_bytes());
        b.extend((28 + n.len() as u16).to_le_bytes());
        b.extend(&n);
        b.extend(&a);
        while b.len() % 8 != 0 {
            b.push(0);
        }
        if next {
            let len = b.len() as u32;
            b[..4].copy_from_slice(&len.to_le_bytes());
        }
        b
    }

    #[test]
    fn entries_are_decoded() {
        let mut buf = minifilter("WdFilter", "328010", 0, 5, true);
        buf.extend(minifilter("bindflt", "409800", 0, 1, false));
        let v = parse(&buf);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], Filter { name: "WdFilter".into(), altitude: "328010".into(), frame: Some(0), instances: Some(5) });
        assert_eq!(v[1].name, "bindflt");
        assert_eq!(v[1].altitude, "409800");
        // A legacy filter: no frame, no instances
        let (n, a) = (utf16("oldflt"), utf16("123"));
        let mut legacy = Vec::new();
        legacy.extend(0u32.to_le_bytes());
        legacy.extend(2u32.to_le_bytes());
        legacy.extend(0u32.to_le_bytes());
        legacy.extend((n.len() as u16).to_le_bytes());
        legacy.extend(20u16.to_le_bytes());
        legacy.extend((a.len() as u16).to_le_bytes());
        legacy.extend((20 + n.len() as u16).to_le_bytes());
        legacy.extend(&n);
        legacy.extend(&a);
        assert_eq!(parse(&legacy), vec![Filter { name: "oldflt".into(), altitude: "123".into(), frame: None, instances: None }]);
        // Truncated: nothing rather than garbage
        assert!(parse(&buf[..30]).is_empty());
        let it = item(&v[0], r"C:\Windows\System32\drivers\wd\WdFilter.sys".into());
        assert_eq!(it.get(ALTITUDE), Some("328010"));
        assert_eq!(it.get("Kind"), Some("minifilter"));
        assert_eq!(crate::compare::item_program(&crate::compare::sys_change(&it, ChangeKind::Added)).as_deref(), Some(r"C:\Windows\System32\drivers\wd\WdFilter.sys"));
    }

    #[test]
    fn points_of_interest() {
        let f = Filter { name: "evilflt".into(), altitude: "385100".into(), frame: Some(0), instances: Some(3) };
        let present = |it: &SysItem| crate::compare::sys_change(it, ChangeKind::Added);
        let gone = r"C:\Windows\System32\drivers\no-such-driver-deltascope.sys";
        let missing = item(&f, gone.into());
        let unknown = item(&f, NO_SERVICE.into());
        let fine = item(&f, format!(r"{}\System32\drivers\null.sys", win::windows_dir()));
        assert_eq!(crate::rules::audit_reason(&present(&missing)), Some(MISSING));
        assert_eq!(crate::rules::audit_reason(&present(&unknown)), Some(NO_DRIVER));
        assert!(crate::rules::audit_reason(&present(&fine)).is_none());
        assert!(change_reason(&present(&fine)).is_some());
        let modified = |name: &str, before: &str, after: &str| {
            let mut c = Change::new("filters", ChangeKind::Modified, "evilflt");
            c.props.push(PropDiff { name: name.into(), before: before.into(), after: after.into() });
            c.new_item = Some(fine.clone());
            c
        };
        assert!(change_reason(&modified(ALTITUDE, "385100", "429999")).is_some());
        assert!(change_reason(&modified(INSTANCES, "3", "4")).is_none());
        let mut v = vec![modified(INSTANCES, "3", "4")];
        crate::compare::classify(&mut v);
        assert!(!v[0].sensitive);
        let unread = SysItem::new("filters", UNREADABLE);
        assert!(change_reason(&present(&unread)).is_none() && crate::rules::audit_reason(&present(&unread)).is_none());
    }

    /// The filters loaded on this PC (counts only): Windows always loads some as administrator.
    #[test]
    fn filters_of_this_pc() {
        let t = Instant::now();
        let items = items();
        let minifilters = items.iter().filter(|i| i.get("Kind") == Some("minifilter")).count();
        let missing = items.iter().filter(|i| audit_reason(i, &Disk::NOW).is_some()).count();
        println!("{} file system filters ({} minifilters, {} flagged) in {:.2?}", items.len(), minifilters, missing, t.elapsed());
        if win::is_admin() {
            assert!(minifilters > 0, "{:?}", items.first().and_then(|i| i.get("Reason")));
            assert!(items.iter().all(|i| i.get(DRIVER).is_some() && i.get(ALTITUDE).is_some()));
        } else {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].key, UNREADABLE);
        }
    }
}
