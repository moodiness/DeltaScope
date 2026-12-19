//! Jump lists: the AutomaticDestinations-ms and CustomDestinations-ms files of Windows.

use super::cfb::Compound;
use super::shelllink::{self, ShellLink};

/// An item of a jump list: a file or folder an application opened.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct JumpEntry {
    /// File or folder opened: the DestList path, else the shortcut's target.
    pub path: String,
    /// When it was last opened (FILETIME), 0 when unknown.
    pub last_opened: u64,
    /// Times it was opened (Windows 10+ DestList), 0 when unknown.
    pub count: u32,
    /// Whether it is pinned to the jump list.
    pub pinned: bool,
    /// Its shortcut, when there is one.
    pub link: Option<ShellLink>,
}

/// An AutomaticDestinations-ms file: a compound file whose "DestList" stream lists the entries,
/// each with a stream named by its entry number in hexadecimal holding its shortcut.
///
/// Without a readable DestList, the entries come from the numbered streams alone (shortcut
/// targets, no times). None when `data` is not a readable compound file.
pub fn parse_automatic(data: &[u8]) -> Option<Vec<JumpEntry>> {
    let file = Compound::open(data)?;
    // Shortcut streams are read until they add up to the file's size: a sound file holds each
    // once, while a crafted one could make many entries share one long stream.
    let mut budget = data.len();
    let mut link_of = |number: u32| {
        if budget == 0 {
            return None;
        }
        let bytes = file.read(&format!("{number:x}"))?;
        budget = budget.saturating_sub(bytes.len());
        shelllink::parse(&bytes).map(|(link, _)| link)
    };
    let mut entries: Vec<JumpEntry> =
        match file.read("DestList").and_then(|stream| dest_list(&stream)) {
            Some(listed) => listed
                .into_iter()
                .map(|(number, entry)| JumpEntry {
                    link: link_of(number),
                    ..entry
                })
                .collect(),
            None => {
                let mut numbers: Vec<u32> = file
                    .streams()
                    .iter()
                    .filter_map(|name| entry_number(name))
                    .collect();
                numbers.sort_unstable();
                let links = numbers.into_iter().filter_map(&mut link_of);
                links
                    .map(|link| JumpEntry {
                        link: Some(link),
                        ..JumpEntry::default()
                    })
                    .collect()
            }
        };
    for entry in &mut entries {
        if entry.path.is_empty() {
            entry.path = entry
                .link
                .as_ref()
                .map(|link| link.target.clone())
                .unwrap_or_default();
        }
    }
    Some(entries)
}

/// A CustomDestinations-ms file: shortcuts one after the other (found by their header and
/// CLSID), no times.
pub fn parse_custom(data: &[u8]) -> Vec<JumpEntry> {
    let mut entries = Vec::new();
    let mut pos = 0;
    while let Some(rest) = data.get(pos..).filter(|rest| !rest.is_empty()) {
        match shelllink::parse(rest) {
            Some((link, size)) => {
                entries.push(JumpEntry {
                    path: link.target.clone(),
                    link: Some(link),
                    ..JumpEntry::default()
                });
                pos += size;
            }
            None => pos += 1,
        }
    }
    entries
}

/// Entries of a DestList stream, each with the number of its shortcut's stream; None when it
/// announces entries and none can be read, or when its version is past the known ones and its
/// entries do not fill it exactly as announced.
///
/// After a 32-byte header (version, entry count, pinned count), each entry holds its number
/// (u32 at 0x58), last access FILETIME (0x64), pin status (i32 at 0x6C, -1 when not pinned)
/// and its path (UTF-16, its length in characters first). Version 1 (Windows 7 and 8) has that
/// length at 0x70; later ones (3 and 4 on Windows 10, 6 seen on Windows 11 build 26300) have an
/// access count (u32 at 0x74), the length at 0x80 and 4 more bytes after the path.
fn dest_list(data: &[u8]) -> Option<Vec<(u32, JumpEntry)>> {
    let version = u32::from_le_bytes(le(data, 0)?);
    let (path_at, trailer) = if version == 1 { (0x70, 0) } else { (0x80, 4) };
    let announced = u32::from_le_bytes(le(data, 4)?);
    let mut entries = Vec::new();
    let mut pos = 32;
    while let Some(entry) = data.get(pos..) {
        let Some(chars) = le(entry, path_at).map(u16::from_le_bytes) else {
            break;
        };
        let path_end = path_at + 2 + 2 * usize::from(chars);
        let Some(path) = entry.get(path_at + 2..path_end) else {
            break;
        };
        let units = path
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair));
        let jump = JumpEntry {
            path: String::from_utf16_lossy(
                &units.take_while(|&unit| unit != 0).collect::<Vec<_>>(),
            ),
            last_opened: u64::from_le_bytes(le(entry, 0x64)?),
            count: if trailer > 0 {
                u32::from_le_bytes(le(entry, 0x74)?)
            } else {
                0
            },
            pinned: i32::from_le_bytes(le(entry, 0x6C)?) >= 0,
            link: None,
        };
        entries.push((u32::from_le_bytes(le(entry, 0x58)?), jump));
        pos += path_end + trailer;
    }
    let readable = match version {
        1..=6 => !entries.is_empty() || announced == 0,
        _ => pos == data.len() && entries.len() == announced as usize,
    };
    readable.then_some(entries)
}

/// The number of an entry, from the name of its stream (hexadecimal).
fn entry_number(name: &str) -> Option<u32> {
    name.bytes()
        .all(|byte| byte.is_ascii_hexdigit())
        .then(|| u32::from_str_radix(name, 16).ok())
        .flatten()
}

/// The `N` bytes at `offset`, when all are there.
fn le<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    data.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::super::cfb::tests::build;
    use super::super::shelllink::tests::{sample_id_list, sample_local};
    use super::*;

    const OPENED_1: u64 = 0x01DA_1234_5678_9ABC;
    const OPENED_2: u64 = 0x01DB_0000_1111_2222;

    /// A DestList stream of `version` holding `entries`: number, last opened, pin status,
    /// access count, path.
    fn dest_list_stream(version: u32, entries: &[(u32, u64, i32, u32, &str)]) -> Vec<u8> {
        let pinned = entries.iter().filter(|entry| entry.2 >= 0).count() as u32;
        let mut out: Vec<u8> = [version, entries.len() as u32, pinned]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        out.resize(32, 0);
        for &(number, opened, pin, count, path) in entries {
            let mut entry = vec![0u8; if version == 1 { 0x70 } else { 0x80 }];
            entry[0x48..0x50].copy_from_slice(b"HOSTNAME");
            entry[0x58..0x5C].copy_from_slice(&number.to_le_bytes());
            entry[0x64..0x6C].copy_from_slice(&opened.to_le_bytes());
            entry[0x6C..0x70].copy_from_slice(&pin.to_le_bytes());
            if version > 1 {
                entry[0x74..0x78].copy_from_slice(&count.to_le_bytes());
            }
            entry.extend((path.encode_utf16().count() as u16).to_le_bytes());
            entry.extend(path.encode_utf16().flat_map(u16::to_le_bytes));
            if version > 1 {
                entry.extend([0; 4]);
            }
            out.extend(entry);
        }
        out
    }

    fn sample_automatic() -> Vec<u8> {
        let list = dest_list_stream(
            4,
            &[
                (0x1A, OPENED_1, -1, 3, "C:\\Data\\report.txt"),
                (2, OPENED_2, 0, 7, ""),
            ],
        );
        build(&[
            ("DestList", &list),
            ("1a", &sample_local()),
            ("2", &sample_id_list()),
        ])
    }

    /// Two shortcuts between filler bytes (header, footer and a few stray 0x4C bytes).
    fn sample_custom() -> Vec<u8> {
        let filler = |byte, len| vec![byte; len];
        [
            vec![2, 0, 0, 0, 0x4C, 0, 0, 0],
            filler(0x4C, 5),
            sample_local(),
            filler(0xCC, 21),
            sample_id_list(),
            vec![0xAB, 0xFB, 0xBF, 0xBA],
        ]
        .concat()
    }

    fn links() -> (ShellLink, ShellLink) {
        (
            shelllink::parse(&sample_local()).unwrap().0,
            shelllink::parse(&sample_id_list()).unwrap().0,
        )
    }

    #[test]
    fn automatic_with_dest_list() {
        let (local, id_list) = links();
        let expected = [
            JumpEntry {
                path: "C:\\Data\\report.txt".into(),
                last_opened: OPENED_1,
                count: 3,
                pinned: false,
                link: Some(local),
            },
            JumpEntry {
                path: "C:\\Program Files\\app.exe".into(),
                last_opened: OPENED_2,
                count: 7,
                pinned: true,
                link: Some(id_list),
            },
        ];
        assert_eq!(parse_automatic(&sample_automatic()).unwrap(), expected);
    }

    #[test]
    fn automatic_with_version_1_dest_list() {
        let list = dest_list_stream(1, &[(1, OPENED_1, 0, 9, "D:\\x.txt")]);
        let entries = parse_automatic(&build(&[("DestList", &list)])).unwrap();
        let expected = JumpEntry {
            path: "D:\\x.txt".into(),
            last_opened: OPENED_1,
            count: 0,
            pinned: true,
            link: None,
        };
        assert_eq!(entries, [expected]);
    }

    #[test]
    fn automatic_without_usable_dest_list() {
        let (local, id_list) = links();
        let streams = [
            ("1a", sample_local()),
            ("2", sample_id_list()),
            ("Notes", b"not a shortcut".to_vec()),
        ];
        let expected = [
            JumpEntry {
                path: id_list.target.clone(),
                link: Some(id_list),
                ..JumpEntry::default()
            },
            JumpEntry {
                path: local.target.clone(),
                link: Some(local),
                ..JumpEntry::default()
            },
        ];
        let mut refs: Vec<(&str, &[u8])> = streams
            .iter()
            .map(|(name, data)| (*name, data.as_slice()))
            .collect();
        assert_eq!(parse_automatic(&build(&refs)).unwrap(), expected);
        // A version past the known ones whose entries do not fill the stream.
        let unknown_version = [
            dest_list_stream(9, &[(0x1A, OPENED_1, -1, 3, "C:\\x")]),
            vec![0; 3],
        ]
        .concat();
        refs.push(("DestList", &unknown_version));
        assert_eq!(parse_automatic(&build(&refs)).unwrap(), expected);
        assert_eq!(parse_automatic(&sample_local()), None);
    }

    #[test]
    fn dest_list_versions() {
        let entry = (0x1A, OPENED_1, 1, 3, "C:\\x");
        let expected = JumpEntry {
            path: "C:\\x".into(),
            last_opened: OPENED_1,
            count: 3,
            pinned: true,
            link: None,
        };
        for version in [3, 6, 9] {
            assert_eq!(
                dest_list(&dest_list_stream(version, &[entry])),
                Some(vec![(0x1A, expected.clone())])
            );
        }
        assert_eq!(
            dest_list(&dest_list_stream(1, &[entry])),
            Some(vec![(
                0x1A,
                JumpEntry {
                    count: 0,
                    ..expected
                }
            )])
        );
        assert_eq!(dest_list(&dest_list_stream(4, &[])), Some(vec![]));
        assert_eq!(dest_list(&[4, 0, 0, 0, 1, 0, 0, 0]), None);
    }

    #[test]
    fn custom_destinations() {
        let (local, id_list) = links();
        let expected = [
            JumpEntry {
                path: local.target.clone(),
                link: Some(local),
                ..JumpEntry::default()
            },
            JumpEntry {
                path: id_list.target.clone(),
                link: Some(id_list),
                ..JumpEntry::default()
            },
        ];
        assert_eq!(parse_custom(&sample_custom()), expected);
        assert_eq!(parse_custom(b""), []);
    }

    #[test]
    fn survives_truncation_and_flipped_bytes() {
        let (mut automatic, mut custom) = (sample_automatic(), sample_custom());
        for len in 0..=automatic.len() {
            let _ = parse_automatic(&automatic[..len]);
        }
        for len in 0..=custom.len() {
            let _ = parse_custom(&custom[..len]);
        }
        for flip in [0x01, 0x80, 0xFF] {
            for pos in 0..automatic.len() {
                automatic[pos] ^= flip;
                let _ = parse_automatic(&automatic);
                automatic[pos] ^= flip;
            }
            for pos in 0..custom.len() {
                custom[pos] ^= flip;
                let _ = parse_custom(&custom);
                custom[pos] ^= flip;
            }
        }
    }
}
