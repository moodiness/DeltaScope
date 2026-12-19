//! The NTFS change journal of a volume: where it stands, and which files programs wrote while it
//! was recording. A snapshot keeps both, so that a comparison finds the files whose contents
//! changed while their size and modification date stayed the same (written in place, then their
//! date set back), which size and dates alone cannot show.
//!
//! The journal is read through a handle to the volume's root folder, which needs no administrator
//! rights (FSCTL_READ_UNPRIVILEGED_USN_JOURNAL, Windows 10 1709 and later). File names are left
//! out of what it returns; file IDs are all this needs.
//!
//! It also tells which files were written lately: while a program keeps a file open, its folder's
//! listing (and its master file table record) can show its old size and date. A snapshot reads
//! those files one by one instead.

use std::collections::{HashMap, HashSet};
use std::mem::size_of;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::model::{JournalWrite, JournalWrites, VolumeJournal};
use crate::win;

const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00F4;
const FSCTL_READ_UNPRIVILEGED_USN_JOURNAL: u32 = 0x0009_03AB;

const REASON_DATA: u32 = 0x1 | 0x2 | 0x4; // overwrite, extend, truncation of the unnamed stream
const REASON_FILE_DELETE: u32 = 0x200;
const REASON_BASIC_INFO_CHANGE: u32 = 0x8000; // dates or attributes set by a program
const REASON_CLOSE: u32 = 0x8000_0000;

/// Bytes read per request.
const READ_BUFFER: usize = 1 << 20;

/// An open handle, closed when dropped.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn open_root(letter: char) -> Option<Handle> {
    let root = win::wide(&format!("{}:\\", letter.to_ascii_uppercase()));
    let h = unsafe {
        CreateFileW(
            root.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    (h != INVALID_HANDLE_VALUE && !h.is_null()).then_some(Handle(h))
}

/// (journal ID, oldest position still in the journal, next position)
fn query(h: &Handle) -> Option<(u64, i64, i64)> {
    // USN_JOURNAL_DATA_V0/V1/V2 all start with UsnJournalID, FirstUsn, NextUsn
    let mut buf = [0u64; 16];
    let mut got = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h.0,
            FSCTL_QUERY_USN_JOURNAL,
            std::ptr::null(),
            0,
            buf.as_mut_ptr().cast(),
            size_of::<[u64; 16]>() as u32,
            &mut got,
            std::ptr::null_mut(),
        )
    };
    (ok != 0 && got >= 24).then_some((buf[0], buf[1] as i64, buf[2] as i64))
}

/// Where the change journal of a volume ('C') stands now. None when the volume has no journal
/// (not NTFS, or the journal is turned off).
pub fn position(letter: char) -> Option<VolumeJournal> {
    let h = open_root(letter)?;
    let (journal_id, _, next_usn) = query(&h)?;
    Some(VolumeJournal { volume: format!("{}:", letter.to_ascii_uppercase()), journal_id, next_usn, end_usn: 0 })
}

/// One journal record: (file ID, position, FILETIME, reasons).
type Record = (u64, i64, u64, u32);

/// What a volume's journal held, up to a position.
pub struct JournalRead {
    /// The last write of each file, kept in the snapshot.
    pub writes: JournalWrites,
    /// Files written and still open at that position.
    pub open: Vec<u64>,
}

impl JournalRead {
    /// Files written while the journal was recording.
    pub fn written(&self) -> HashSet<u64> {
        self.writes.writes.iter().map(|w| w.id).chain(self.open.iter().copied()).collect()
    }
}

/// Reads the journal of a volume from its oldest record up to `until` (a position taken before),
/// and keeps the last time each file was written.
pub fn read_writes(letter: char, until: &VolumeJournal) -> Result<JournalRead, String> {
    let h = open_root(letter).ok_or_else(|| win::error_message(win::last_error()))?;
    let (journal_id, first_usn, _) = query(&h).ok_or_else(|| win::error_message(win::last_error()))?;
    if journal_id != until.journal_id {
        return Err("the change journal was recreated".into());
    }
    let mut sessions = Sessions::default();
    let mut buf = vec![0u64; READ_BUFFER / 8];
    let mut start = first_usn;
    'read: while start < until.next_usn {
        // READ_USN_JOURNAL_DATA_V1: StartUsn, ReasonMask, ReturnOnlyOnClose, Timeout,
        // BytesToWaitFor, UsnJournalID, MinMajorVersion, MaxMajorVersion
        let mut input = [0u8; 44];
        input[0..8].copy_from_slice(&start.to_le_bytes());
        input[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        input[32..40].copy_from_slice(&journal_id.to_le_bytes());
        input[40..42].copy_from_slice(&2u16.to_le_bytes());
        input[42..44].copy_from_slice(&3u16.to_le_bytes());
        let mut got = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h.0,
                FSCTL_READ_UNPRIVILEGED_USN_JOURNAL,
                input.as_ptr().cast(),
                input.len() as u32,
                buf.as_mut_ptr().cast(),
                READ_BUFFER as u32,
                &mut got,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(win::error_message(win::last_error()));
        }
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), (got as usize).min(READ_BUFFER)) };
        if bytes.len() < 8 {
            break;
        }
        let next = i64::from_le_bytes(bytes[..8].try_into().unwrap());
        for rec in records(&bytes[8..]) {
            if rec.1 >= until.next_usn {
                break 'read;
            }
            sessions.add(rec);
        }
        if next <= start {
            break;
        }
        start = next;
    }
    let open = sessions.open.iter().filter(|(_, s)| s.first != 0).map(|(id, _)| *id).collect();
    Ok(JournalRead {
        writes: JournalWrites {
            volume: format!("{}:", letter.to_ascii_uppercase()),
            journal_id,
            first_usn,
            writes: sessions.finish(),
        },
        open,
    })
}

/// The size, dates and attributes of a file as the file system holds them now, which its folder's
/// listing may not show yet. False when the file cannot be opened.
pub fn refresh(path: &str, f: &mut crate::model::FileEntry) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FileBasicInfo, FileStandardInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_STANDARD_INFO,
    };
    let w = win::long_path(path);
    unsafe {
        let h = CreateFileW(
            w.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return false;
        }
        let h = Handle(h);
        let mut basic: FILE_BASIC_INFO = std::mem::zeroed();
        let mut std_info: FILE_STANDARD_INFO = std::mem::zeroed();
        let ok = GetFileInformationByHandleEx(h.0, FileBasicInfo, (&mut basic as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32)
            != 0
            && GetFileInformationByHandleEx(
                h.0,
                FileStandardInfo,
                (&mut std_info as *mut FILE_STANDARD_INFO).cast(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            ) != 0;
        if ok {
            f.size = std_info.EndOfFile as u64;
            f.mtime = basic.LastWriteTime as u64;
            f.ctime = basic.CreationTime as u64;
            f.attr = basic.FileAttributes;
        }
        ok
    }
}

/// The records of one read: USN_RECORD_V2 and V3 (128-bit file IDs, of which NTFS uses 64 bits).
fn records(mut b: &[u8]) -> impl Iterator<Item = Record> + '_ {
    std::iter::from_fn(move || loop {
        if b.len() < 8 {
            return None;
        }
        let len = u32::from_le_bytes(b[0..4].try_into().unwrap()) as usize;
        if len < 8 || len > b.len() {
            return None;
        }
        let r = &b[..len];
        b = &b[len..];
        let major = u16::from_le_bytes(r[4..6].try_into().unwrap());
        let u64_at = |o: usize| r.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap()));
        let u32_at = |o: usize| r.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap()));
        let rec = match major {
            2 => (|| Some((u64_at(8)?, u64_at(24)? as i64, u64_at(32)?, u32_at(40)?)))(),
            // FILE_ID_128: the high half is 0 for NTFS
            3 => (|| {
                if u64_at(16)? != 0 {
                    return None;
                }
                Some((u64_at(8)?, u64_at(40)? as i64, u64_at(48)?, u32_at(56)?))
            })(),
            _ => None,
        };
        if let Some(rec) = rec {
            return Some(rec);
        }
    })
}

/// What a program did to a file between opening and closing it.
#[derive(Default)]
struct Session {
    /// Position and time of its first write (0: none yet)
    first: i64,
    time: u64,
    /// Dates or attributes set before that write, then after it
    dates_before: bool,
    dates_after: bool,
}

/// Files written, by file ID, from the journal records in order.
#[derive(Default)]
struct Sessions {
    open: HashMap<u64, Session>,
    done: HashMap<u64, JournalWrite>,
}

impl Sessions {
    fn add(&mut self, (id, usn, time, reason): Record) {
        // Within one session, each record holds every reason since the file was opened: a
        // write is new when the data reasons first show up
        let s = self.open.entry(id).or_default();
        if s.first == 0 && reason & REASON_DATA != 0 {
            s.first = usn.max(1);
            s.time = time;
            s.dates_before = reason & REASON_BASIC_INFO_CHANGE != 0;
        } else if s.first != 0 && !s.dates_before && reason & REASON_BASIC_INFO_CHANGE != 0 {
            s.dates_after = true;
        }
        if reason & REASON_CLOSE != 0 {
            let s = self.open.remove(&id).unwrap_or_default();
            if reason & REASON_FILE_DELETE != 0 {
                self.done.remove(&id);
            } else if s.first != 0 {
                self.done.insert(id, JournalWrite { id, usn: s.first, time: s.time, dates_set: s.dates_after });
            }
        }
    }

    /// Files whose last write session was closed, sorted by ID. Files still open may not show
    /// their new size and dates yet: they are left out.
    fn finish(self) -> Vec<JournalWrite> {
        let mut v: Vec<JournalWrite> = self.done.into_values().collect();
        v.sort_unstable_by_key(|w| w.id);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions() {
        let mut s = Sessions::default();
        // File 1: written then closed; written again, dates set after, closed
        s.add((1, 100, 1000, 0x2));
        s.add((1, 110, 1001, 0x2 | REASON_CLOSE));
        s.add((1, 200, 2000, 0x1));
        s.add((1, 210, 2001, 0x1 | REASON_BASIC_INFO_CHANGE));
        s.add((1, 220, 2002, 0x1 | REASON_BASIC_INFO_CHANGE | REASON_CLOSE));
        // File 2: dates set, then written: not set back afterwards
        s.add((2, 300, 3000, REASON_BASIC_INFO_CHANGE));
        s.add((2, 310, 3001, REASON_BASIC_INFO_CHANGE | 0x4));
        s.add((2, 320, 3002, REASON_BASIC_INFO_CHANGE | 0x4 | REASON_CLOSE));
        // File 3: written, still open
        s.add((3, 400, 4000, 0x1));
        // File 4: written, then deleted
        s.add((4, 500, 5000, 0x2 | REASON_CLOSE));
        s.add((4, 510, 5001, REASON_FILE_DELETE | REASON_CLOSE));
        // File 5: only renamed (no write)
        s.add((5, 600, 6000, 0x2000 | REASON_CLOSE));
        let v = s.finish();
        assert_eq!(
            v,
            vec![
                JournalWrite { id: 1, usn: 200, time: 2000, dates_set: true },
                JournalWrite { id: 2, usn: 310, time: 3001, dates_set: false },
            ]
        );
    }

    #[test]
    fn record_layouts() {
        let mut b = Vec::new();
        // V2: length 64, file 7, usn 1234, time 99, reason close|extend
        let mut r = vec![0u8; 64];
        r[0..4].copy_from_slice(&64u32.to_le_bytes());
        r[4..6].copy_from_slice(&2u16.to_le_bytes());
        r[8..16].copy_from_slice(&7u64.to_le_bytes());
        r[24..32].copy_from_slice(&1234u64.to_le_bytes());
        r[32..40].copy_from_slice(&99u64.to_le_bytes());
        r[40..44].copy_from_slice(&(REASON_CLOSE | 2).to_le_bytes());
        b.extend_from_slice(&r);
        // V3: length 80, file 8, usn 1300, time 100, reason overwrite
        let mut r = vec![0u8; 80];
        r[0..4].copy_from_slice(&80u32.to_le_bytes());
        r[4..6].copy_from_slice(&3u16.to_le_bytes());
        r[8..16].copy_from_slice(&8u64.to_le_bytes());
        r[40..48].copy_from_slice(&1300u64.to_le_bytes());
        r[48..56].copy_from_slice(&100u64.to_le_bytes());
        r[56..60].copy_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&r);
        // Truncated record: ignored
        b.extend_from_slice(&[200, 0, 0, 0, 2, 0, 0, 0]);
        let v: Vec<Record> = records(&b).collect();
        assert_eq!(v, vec![(7, 1234, 99, REASON_CLOSE | 2), (8, 1300, 100, 1)]);
    }

    /// The system drive's journal can be read without administrator rights.
    #[test]
    fn reads_the_system_drive() {
        let letter = std::env::var("SystemDrive").ok().and_then(|d| d.chars().next()).unwrap_or('C');
        let Some(pos) = position(letter) else {
            println!("no change journal on {}:", letter);
            return;
        };
        let r = read_writes(letter, &pos).expect("journal");
        let w = &r.writes;
        assert!(w.first_usn <= pos.next_usn);
        assert!(w.writes.windows(2).all(|x| x[0].id < x[1].id));
        println!("{}: {} files written since position {}, {} open", w.volume, w.writes.len(), w.first_usn, r.open.len());
    }

    /// A file kept open shows its old size in its folder's listing, its real one when read.
    #[test]
    fn refresh_reads_the_file() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("deltascope-refresh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("open.log");
        std::fs::write(&p, b"first\r\n").unwrap();
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(&[b'x'; 5000]).unwrap();
        f.flush().unwrap();
        let mut e = crate::model::FileEntry { name: "open.log".into(), size: 7, ..Default::default() };
        assert!(refresh(&p.to_string_lossy(), &mut e));
        assert_eq!(e.size, 5007);
        assert!(e.mtime > 0 && e.ctime > 0);
        drop(f);
        assert!(!refresh(&dir.join("missing.log").to_string_lossy(), &mut e));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
