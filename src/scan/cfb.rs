//! OLE compound files (MS-CFB structured storage), read-only from memory.

use std::cmp::Ordering;
use std::collections::HashSet;

const SIGNATURE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
/// Longest stream read, in bytes; longer ones are cut.
const MAX_STREAM: usize = 64 << 20;
/// Size of the sectors of the mini stream.
const MINI_SECTOR: usize = 64;
/// Object types of directory entries.
const STREAM: u8 = 2;
const ROOT: u8 = 5;

/// A compound file in memory: its allocation tables and the streams of its root storage.
pub struct Compound<'a> {
    data: &'a [u8],
    sector_size: usize,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    mini_stream: Vec<u8>,
    /// Streams smaller than this many bytes live in the mini stream.
    mini_cutoff: u64,
    /// Streams directly in the root storage, sorted by name ignoring case.
    streams: Vec<Entry>,
}

/// A directory entry: a storage or stream and its links in the directory tree.
struct Entry {
    name: String,
    kind: u8,
    left: u32,
    right: u32,
    child: u32,
    start: u32,
    size: u64,
}

/// Sectors of one size laid out in `area` from offset `base`, chained by `table`.
struct Sectors<'b> {
    area: &'b [u8],
    base: usize,
    size: usize,
    table: &'b [u32],
}

impl<'a> Compound<'a> {
    /// Opens the compound file in `data`; None when it is not one (version 3 or 4) or when its
    /// FAT, directory or root entry cannot be read.
    pub fn open(data: &'a [u8]) -> Option<Compound<'a>> {
        if data.get(..8)? != SIGNATURE {
            return None;
        }
        let major = u16_at(data, 0x1A)?;
        let sector_size = match (major, u16_at(data, 0x1E)?) {
            (3, 9) => 512,
            (4, 12) => 4096,
            _ => return None,
        };
        let plain = Sectors {
            area: data,
            base: sector_size,
            size: sector_size,
            table: &[],
        };
        // FAT sector numbers: 109 in the header, then those of the DIFAT sectors.
        let mut difat = data.get(0x4C..0x200)?.to_vec();
        let (mut next, mut seen) = (u32_at(data, 0x44)? as usize, HashSet::new());
        for _ in 0..u32_at(data, 0x48)? {
            let sector = plain
                .sector(next)
                .and_then(|sector| sector.split_at_checked(sector_size - 4));
            let Some((numbers, link)) = sector else { break };
            if !seen.insert(next) {
                return None;
            }
            difat.extend_from_slice(numbers);
            next = u32_at(link, 0).map_or(usize::MAX, |link| link as usize);
        }
        let mut fat = Vec::new();
        for number in u32s(&difat).take(u32_at(data, 0x2C)? as usize) {
            let Some(sector) = plain.sector(number as usize) else {
                break;
            };
            fat.extend(u32s(sector));
            if sector.len() < sector_size {
                break;
            }
        }
        let regular = Sectors {
            table: &fat,
            ..plain
        };
        let directory = regular.read(u32_at(data, 0x30)?, MAX_STREAM)?;
        let entries: Vec<Entry> = directory
            .as_chunks::<128>()
            .0
            .iter()
            .map(|raw| entry(raw, major == 3))
            .collect::<Option<_>>()?;
        let root = entries.first().filter(|root| root.kind == ROOT)?;
        let mini_stream = regular
            .read(root.start, clamp(root.size))
            .unwrap_or_default();
        let mini_fat = regular
            .read(u32_at(data, 0x3C)?, MAX_STREAM)
            .map(|raw| u32s(&raw).collect())
            .unwrap_or_default();
        Some(Compound {
            data,
            sector_size,
            fat,
            mini_fat,
            mini_stream,
            mini_cutoff: u64::from(u32_at(data, 0x38)?),
            streams: root_streams(entries),
        })
    }

    /// Names of the streams directly in the root storage.
    pub fn streams(&self) -> Vec<String> {
        self.streams
            .iter()
            .map(|stream| stream.name.clone())
            .collect()
    }

    /// A stream of the root storage, by name (case-insensitive): at most its first 64 MB, and
    /// fewer bytes than its size says when the file is cut short. None when there is no such
    /// stream or its sector chain loops.
    pub fn read(&self, name: &str) -> Option<Vec<u8>> {
        let found = self
            .streams
            .binary_search_by(|stream| compare_names(&stream.name, name))
            .ok()?;
        let stream = self.streams.get(found)?;
        let sectors = if stream.size < self.mini_cutoff {
            Sectors {
                area: &self.mini_stream,
                base: 0,
                size: MINI_SECTOR,
                table: &self.mini_fat,
            }
        } else {
            Sectors {
                area: self.data,
                base: self.sector_size,
                size: self.sector_size,
                table: &self.fat,
            }
        };
        sectors.read(stream.start, clamp(stream.size))
    }
}

impl<'b> Sectors<'b> {
    /// Sector `index` (the last one of the area may be short), None when there is no such sector.
    fn sector(&self, index: usize) -> Option<&'b [u8]> {
        let start = index.checked_mul(self.size)?.checked_add(self.base)?;
        let rest = self.area.get(start..).filter(|rest| !rest.is_empty())?;
        Some(rest.get(..self.size).unwrap_or(rest))
    }

    /// Up to `len` bytes of the chain from sector `start`: fewer when the chain ends early or
    /// leaves the area; None when it comes back to a sector it went through (a loop).
    fn read(&self, start: u32, len: usize) -> Option<Vec<u8>> {
        let (mut out, mut index, mut seen) = (Vec::new(), start as usize, HashSet::new());
        while out.len() < len {
            let Some(bytes) = self.sector(index) else {
                break;
            };
            if !seen.insert(index) {
                return None;
            }
            out.extend_from_slice(bytes);
            index = self
                .table
                .get(index)
                .map_or(usize::MAX, |&next| next as usize);
        }
        out.truncate(len);
        Some(out)
    }
}

/// A 128-byte directory entry; version 3 files keep only the low 32 bits of the size.
fn entry(raw: &[u8], v3: bool) -> Option<Entry> {
    let name_len = usize::from(u16_at(raw, 0x40)?).min(64);
    let units: Vec<u16> = u16s(raw.get(..name_len)?)
        .take_while(|&unit| unit != 0)
        .collect();
    Some(Entry {
        name: String::from_utf16_lossy(&units),
        kind: *raw.get(0x42)?,
        left: u32_at(raw, 0x44)?,
        right: u32_at(raw, 0x48)?,
        child: u32_at(raw, 0x4C)?,
        start: u32_at(raw, 0x74)?,
        size: if v3 {
            u64::from(u32_at(raw, 0x78)?)
        } else {
            u64_at(raw, 0x78)?
        },
    })
}

/// Streams directly in the root storage (entry 0): the tree under its child, through left
/// and right siblings, each entry once; sorted by name ignoring case.
fn root_streams(entries: Vec<Entry>) -> Vec<Entry> {
    let mut reached: Vec<bool> = (0..entries.len()).map(|id| id == 0).collect();
    let mut todo = vec![entries.first().map_or(u32::MAX, |root| root.child)];
    while let Some(id) = todo.pop() {
        if let (Some(entry), Some(flag)) = (entries.get(id as usize), reached.get_mut(id as usize))
        {
            if !*flag {
                *flag = true;
                todo.extend([entry.left, entry.right]);
            }
        }
    }
    let mut streams: Vec<Entry> = entries
        .into_iter()
        .zip(reached)
        .skip(1)
        .filter(|(entry, reached)| *reached && entry.kind == STREAM)
        .map(|(entry, _)| entry)
        .collect();
    streams.sort_by(|a, b| compare_names(&a.name, &b.name));
    streams
}

/// Orders names ignoring case.
fn compare_names(a: &str, b: &str) -> Ordering {
    a.chars()
        .flat_map(char::to_uppercase)
        .cmp(b.chars().flat_map(char::to_uppercase))
}

/// A stream size as a byte count, capped at `MAX_STREAM`.
fn clamp(size: u64) -> usize {
    usize::try_from(size).map_or(MAX_STREAM, |size| size.min(MAX_STREAM))
}

fn u16s(data: &[u8]) -> impl Iterator<Item = u16> + '_ {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
}

fn u32s(data: &[u8]) -> impl Iterator<Item = u32> + '_ {
    data.as_chunks::<4>()
        .0
        .iter()
        .map(|&quad| u32::from_le_bytes(quad))
}

/// The `N` bytes at `offset`, when all are there.
fn bytes_at<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    data.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    bytes_at(data, offset).map(u16::from_le_bytes)
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    bytes_at(data, offset).map(u32::from_le_bytes)
}

fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    bytes_at(data, offset).map(u64::from_le_bytes)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const END: u32 = 0xFFFF_FFFE;
    const FREE: u32 = 0xFFFF_FFFF;
    const NONE: u32 = 0xFFFF_FFFF;

    fn le32(values: &[u32]) -> Vec<u8> {
        values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect()
    }

    /// A 128-byte directory entry.
    fn entry_bytes(
        name: &str,
        kind: u8,
        (left, right): (u32, u32),
        child: u32,
        start: u32,
        size: usize,
    ) -> Vec<u8> {
        let mut raw = vec![0u8; 128];
        let name: Vec<u8> = name
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        raw[..name.len()].copy_from_slice(&name);
        raw[0x40..0x42].copy_from_slice(&(name.len() as u16).to_le_bytes());
        raw[0x42] = kind;
        raw[0x43] = 1;
        raw[0x44..0x50].copy_from_slice(&le32(&[left, right, child]));
        raw[0x74..0x78].copy_from_slice(&start.to_le_bytes());
        raw[0x78..0x80].copy_from_slice(&(size as u64).to_le_bytes());
        raw
    }

    /// Links entries `lo..hi` into a balanced tree in `links` (left, right); returns its root.
    fn tree(lo: usize, hi: usize, links: &mut [(u32, u32)]) -> u32 {
        if lo >= hi {
            return NONE;
        }
        let mid = (lo + hi) / 2;
        links[mid] = (tree(lo, mid, links), tree(mid + 1, hi, links));
        mid as u32
    }

    /// A version 3 compound file whose root storage holds `streams`.
    pub(crate) fn build(streams: &[(&str, &[u8])]) -> Vec<u8> {
        layout(3, 0, 1, streams)
    }

    /// A compound file of major `version` whose root storage holds `streams` (those under 4096
    /// bytes in the mini stream), after `skip` unused sectors, with at least `min_fat` FAT
    /// sectors (those past the 109 of the header listed in DIFAT sectors).
    fn layout(version: u16, skip: usize, min_fat: usize, streams: &[(&str, &[u8])]) -> Vec<u8> {
        let size: usize = if version == 3 { 512 } else { 4096 };
        let per = size / 4;
        let (mut body, mut fat) = (vec![0u8; skip * size], vec![FREE; skip]);
        // Appends `bytes` as a chain of whole sectors; returns its first sector.
        let mut chain = |bytes: &[u8]| {
            if bytes.is_empty() {
                return END;
            }
            let first = fat.len();
            let n = bytes.len().div_ceil(size);
            fat.extend((first as u32 + 1..(first + n) as u32).chain([END]));
            body.extend_from_slice(bytes);
            body.resize((first + n) * size, 0);
            first as u32
        };
        let (mut mini, mut mini_fat, mut starts) = (Vec::new(), Vec::<u32>::new(), Vec::new());
        for &(_, data) in streams {
            if data.len() >= 4096 {
                starts.push(chain(data));
            } else if data.is_empty() {
                starts.push(END);
            } else {
                let first = (mini.len() / 64) as u32;
                mini_fat.extend((first + 1..first + data.len().div_ceil(64) as u32).chain([END]));
                mini.extend_from_slice(data);
                mini.resize(mini.len().div_ceil(64) * 64, 0);
                starts.push(first);
            }
        }
        let mini_fat_start = chain(&le32(&mini_fat));
        let mini_start = chain(&mini);
        let mut links = vec![(NONE, NONE); streams.len() + 1];
        let top = tree(1, streams.len() + 1, &mut links);
        let mut dir = entry_bytes("Root Entry", 5, (NONE, NONE), top, mini_start, mini.len());
        for (id, (&(name, data), &start)) in streams.iter().zip(&starts).enumerate() {
            dir.extend(entry_bytes(name, 2, links[id + 1], NONE, start, data.len()));
        }
        while !dir.len().is_multiple_of(size) {
            dir.extend(entry_bytes("", 0, (NONE, NONE), NONE, 0, 0));
        }
        let dir_start = chain(&dir);
        // The FAT, then DIFAT sectors for the FAT sectors past the 109 of the header.
        let used = fat.len();
        let difat_count = |fat_count: usize| fat_count.saturating_sub(109).div_ceil(per - 1);
        let fat_count = (min_fat..)
            .find(|&n| n * per >= used + n + difat_count(n))
            .unwrap();
        let fat_sectors: Vec<u32> = (used..used + fat_count).map(|n| n as u32).collect();
        fat.extend(std::iter::repeat_n(0xFFFF_FFFD, fat_count));
        fat.extend(std::iter::repeat_n(0xFFFF_FFFC, difat_count(fat_count)));
        fat.resize(fat_count * per, FREE);
        body.extend(le32(&fat));
        let difat_first = used + fat_count;
        for (k, numbers) in fat_sectors[fat_sectors.len().min(109)..]
            .chunks(per - 1)
            .enumerate()
        {
            let mut sector = numbers.to_vec();
            sector.resize(per - 1, FREE);
            sector.push(if k + 1 < difat_count(fat_count) {
                (difat_first + k + 1) as u32
            } else {
                END
            });
            body.extend(le32(&sector));
        }
        let mut header = vec![0u8; size];
        let mut put = |at: usize, bytes: &[u8]| header[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, &SIGNATURE);
        put(
            0x18,
            &[
                0x3E,
                0,
                version as u8,
                0,
                0xFE,
                0xFF,
                if version == 3 { 9 } else { 12 },
                0,
                6,
                0,
            ],
        );
        let dir_sectors = if version == 3 { 0 } else { dir.len() / size };
        let mut difat: Vec<u32> = fat_sectors.iter().take(109).copied().collect();
        difat.resize(109, FREE);
        let difat_start = if difat_count(fat_count) > 0 {
            difat_first as u32
        } else {
            END
        };
        put(
            0x28,
            &le32(&[
                dir_sectors as u32,
                fat_count as u32,
                dir_start,
                0,
                4096,
                mini_fat_start,
            ]),
        );
        put(
            0x40,
            &le32(&[
                le32(&mini_fat).len().div_ceil(size) as u32,
                difat_start,
                difat_count(fat_count) as u32,
            ]),
        );
        put(0x4C, &le32(&difat));
        [header, body].concat()
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// Small (mini stream), big (regular sectors) and empty streams.
    fn sample_streams() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("Small", pattern(100, 1)),
            ("Big", pattern(5000, 2)),
            ("Empty", Vec::new()),
            ("Notes", pattern(700, 3)),
        ]
    }

    fn sample(version: u16, skip: usize, min_fat: usize) -> Vec<u8> {
        let streams = sample_streams();
        let refs: Vec<(&str, &[u8])> = streams
            .iter()
            .map(|(name, data)| (*name, data.as_slice()))
            .collect();
        layout(version, skip, min_fat, &refs)
    }

    /// Streams past the first 109 * 128 sectors, so described by FAT sectors that only the
    /// DIFAT sectors (two of them) list.
    fn sample_with_difat() -> Vec<u8> {
        sample(3, 14_000, 240)
    }

    fn check(file: &[u8]) {
        let compound = Compound::open(file).unwrap();
        assert_eq!(compound.streams(), ["Big", "Empty", "Notes", "Small"]);
        for (name, data) in sample_streams() {
            assert_eq!(compound.read(name).unwrap(), data, "{name}");
        }
        assert_eq!(compound.read("BIG").unwrap().len(), 5000);
        assert_eq!(compound.read("small").unwrap(), pattern(100, 1));
        assert_eq!(compound.read("Root Entry"), None);
        assert_eq!(compound.read("Missing"), None);
    }

    #[test]
    fn reads_version_3_mini_and_regular_streams() {
        check(&sample(3, 0, 1));
    }

    #[test]
    fn reads_version_4() {
        check(&sample(4, 0, 1));
    }

    #[test]
    fn reads_fat_listed_in_difat_sectors() {
        let file = sample_with_difat();
        assert_eq!(u32_at(&file, 0x48), Some(2));
        check(&file);
        // A DIFAT chain whose second sector leads back to the first.
        let first = u32_at(&file, 0x44).unwrap();
        let mut looped = file.clone();
        let link = 512 * (first as usize + 2) + 508;
        looped[link..link + 4].copy_from_slice(&first.to_le_bytes());
        looped[0x48..0x4C].copy_from_slice(&3u32.to_le_bytes());
        assert!(Compound::open(&looped).is_none());
    }

    #[test]
    fn rejects_other_data() {
        assert!(Compound::open(b"").is_none());
        assert!(Compound::open(&[0u8; 4096]).is_none());
        let mut file = sample(3, 0, 1);
        file[0x1E] = 12; // version 3 with 4096-byte sectors
        assert!(Compound::open(&file).is_none());
    }

    #[test]
    fn loops_in_chains_are_broken() {
        let file = sample(3, 0, 1);
        let compound = Compound::open(&file).unwrap();
        // Point every FAT entry at sector 0: the directory chain now loops.
        let mut looped = file.clone();
        let fat_sector = u32_at(&file, 0x4C).unwrap() as usize;
        for at in (512 * (fat_sector + 1)..512 * (fat_sector + 2)).step_by(4) {
            looped[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
        }
        assert!(Compound::open(&looped).is_none());
        // A mini FAT that loops breaks the streams of the mini stream only.
        let mut mini_looped = compound.mini_fat.clone();
        mini_looped.iter_mut().for_each(|next| *next = 0);
        let broken = Compound {
            mini_fat: mini_looped,
            ..compound
        };
        assert_eq!(broken.read("Notes"), None);
        assert_eq!(broken.read("Big").unwrap().len(), 5000);
    }

    /// Opens `data` and reads all its streams.
    fn exercise(data: &[u8]) {
        if let Some(compound) = Compound::open(data) {
            for name in compound.streams() {
                let _ = compound.read(&name);
            }
        }
    }

    /// Exercises every truncation of `file` and every single-byte flip, one position in `step`.
    fn mangle(mut file: Vec<u8>, step: usize) {
        for len in (0..=file.len()).step_by(step) {
            exercise(&file[..len]);
        }
        for pos in (0..file.len()).step_by(step) {
            for flip in [0x01, 0x80, 0xFF] {
                file[pos] ^= flip;
                exercise(&file);
                file[pos] ^= flip;
            }
        }
    }

    #[test]
    fn survives_truncation_and_flipped_bytes() {
        mangle(sample(3, 0, 1), 1);
        mangle(
            build(&[("1", &pattern(300, 9)), ("DestList", &pattern(4200, 7))]),
            1,
        );
        // The larger samples (28 kB, mostly padding, and 7 MB) at a stride, and the end of the
        // 7 MB one, where its FAT and DIFAT sectors are, more closely.
        mangle(sample(4, 0, 1), 3);
        let file = sample_with_difat();
        mangle(file.clone(), 16_381);
        for len in (file.len() - 300 * 512..=file.len()).step_by(251) {
            exercise(&file[..len]);
        }
    }
}
