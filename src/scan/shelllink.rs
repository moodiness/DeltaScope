//! Windows shortcuts (.lnk), as laid out in MS-SHLLINK, and the shell items they and the
//! ShellBags are made of.

/// What a shortcut records about its target.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShellLink {
    /// Full path of the target, empty when unknown.
    pub target: String,
    /// Command-line arguments given to the target.
    pub arguments: String,
    /// Working directory the target starts in.
    pub working_dir: String,
    /// Path of the target relative to the shortcut.
    pub relative_path: String,
    /// Description of the shortcut (NAME_STRING).
    pub description: String,
    /// Where the shortcut's icon comes from.
    pub icon_location: String,
    /// Creation time of the target (FILETIME), 0 when not set.
    pub target_created: u64,
    /// Last access time of the target (FILETIME), 0 when not set.
    pub target_accessed: u64,
    /// Last write time of the target (FILETIME), 0 when not set.
    pub target_modified: u64,
    /// Size of the target in bytes (low 32 bits).
    pub target_size: u32,
    /// Type of the target's drive (2 removable, 3 fixed, 4 remote, 5 CD-ROM), 0 when unknown.
    pub drive_type: u32,
    /// Serial number of the target's volume, 0 when unknown.
    pub drive_serial: u32,
    /// Label of the target's volume.
    pub volume_label: String,
    /// NetBIOS name of the machine the target was on (TrackerDataBlock), empty when unknown.
    pub machine: String,
}

/// HeaderSize, the first field of a shortcut.
const HEADER_SIZE: usize = 0x4C;
/// LinkCLSID 00021401-0000-0000-C000-000000000046 as stored.
const CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46,
];
const HAS_ID_LIST: u32 = 0x01;
const HAS_LINK_INFO: u32 = 0x02;
const HAS_NAME: u32 = 0x04;
const HAS_RELATIVE_PATH: u32 = 0x08;
const HAS_WORKING_DIR: u32 = 0x10;
const HAS_ARGUMENTS: u32 = 0x20;
const HAS_ICON_LOCATION: u32 = 0x40;
const IS_UNICODE: u32 = 0x80;
/// Signature of the TrackerDataBlock.
const TRACKER_BLOCK: u32 = 0xA000_0003;
/// Signature of the shell item extension block that holds the long name.
const BEEF0004: [u8; 4] = [0x04, 0x00, 0xEF, 0xBE];

/// Parses a shortcut at the start of `data`: it and the number of bytes it takes.
///
/// None when `data` does not start with a shortcut header. When the data ends early, the
/// sections read whole are kept and the size covers only them.
pub fn parse(data: &[u8]) -> Option<(ShellLink, usize)> {
    let header = data.get(..HEADER_SIZE)?;
    if u32_at(header, 0)? != HEADER_SIZE as u32 || header.get(4..20)? != CLSID {
        return None;
    }
    let mut link = ShellLink {
        target_created: u64_at(header, 0x1C)?,
        target_accessed: u64_at(header, 0x24)?,
        target_modified: u64_at(header, 0x2C)?,
        target_size: u32_at(header, 0x34)?,
        ..ShellLink::default()
    };
    let mut end = HEADER_SIZE;
    // Stops at the first section cut short; `end` then covers the ones before it.
    read_sections(data, u32_at(header, 0x14)?, &mut link, &mut end);
    if link.target.is_empty() {
        link.target = link.relative_path.clone();
    }
    Some((link, end))
}

/// Reads the sections after the header into `link`, moving `end` past each one read whole.
fn read_sections(data: &[u8], flags: u32, link: &mut ShellLink, end: &mut usize) -> Option<()> {
    if flags & HAS_ID_LIST != 0 {
        let size = usize::from(u16_at(data, *end)?);
        link.target = id_list_path(take(data, end, 2 + size)?.get(2..)?);
    }
    if flags & HAS_LINK_INFO != 0 {
        let size = u32_at(data, *end)? as usize;
        if size < 0x1C {
            return None;
        }
        let path = link_info(take(data, end, size)?, link);
        if !path.is_empty() {
            link.target = path;
        }
    }
    let unicode = flags & IS_UNICODE != 0;
    let strings = [
        (HAS_NAME, &mut link.description),
        (HAS_RELATIVE_PATH, &mut link.relative_path),
        (HAS_WORKING_DIR, &mut link.working_dir),
        (HAS_ARGUMENTS, &mut link.arguments),
        (HAS_ICON_LOCATION, &mut link.icon_location),
    ];
    for (flag, field) in strings {
        if flags & flag != 0 {
            let chars = usize::from(u16_at(data, *end)?);
            let text = take(data, end, 2 + if unicode { 2 * chars } else { chars })?.get(2..)?;
            *field = if unicode { utf16z(text) } else { ansi_z(text) };
        }
    }
    // ExtraData blocks up to the terminal block, whose size (below 4) is all of it.
    loop {
        let size = u32_at(data, *end)? as usize;
        let block = take(data, end, size.max(4))?;
        if size < 4 {
            return Some(());
        }
        if let (Some(TRACKER_BLOCK), Some(machine)) = (u32_at(block, 4), block.get(16..32)) {
            link.machine = ansi_z(machine);
        }
    }
}

/// Reads a LinkInfo structure: its volume into `link`, and the target path it gives (empty
/// when none): the local base path, else the network share, each joined with the suffix.
fn link_info(info: &[u8], link: &mut ShellLink) -> String {
    let flags = u32_at(info, 8).unwrap_or(0);
    let wide = u32_at(info, 4).is_some_and(|header_size| header_size >= 0x24);
    let suffix = text_at(info, wide, 0x18, 0x20);
    let mut path = String::new();
    if flags & 2 != 0 {
        if let Some(net) = at_offset(info, 0x14) {
            let wide = u32_at(net, 8).is_some_and(|net_name_offset| net_name_offset > 0x14);
            let share = [
                text_at(net, wide, 0x08, 0x14),
                text_at(net, wide, 0x0C, 0x18),
            ];
            if let Some(share) = share.iter().find(|name| !name.is_empty()) {
                path = join(share, &suffix);
            }
        }
    }
    if flags & 1 != 0 {
        if let Some(volume) = at_offset(info, 0x0C) {
            link.drive_type = u32_at(volume, 4).unwrap_or(0);
            link.drive_serial = u32_at(volume, 8).unwrap_or(0);
            link.volume_label = text_at(volume, u32_at(volume, 0x0C) == Some(0x14), 0x0C, 0x10);
        }
        let base = text_at(info, wide, 0x10, 0x1C);
        if !base.is_empty() {
            path = join(&base, &suffix);
        }
    }
    path
}

/// Best-effort path from the shell items of a LinkTargetIDList: a drive, then the names of
/// the file entries after it, up to the first item that is neither.
fn id_list_path(list: &[u8]) -> String {
    let mut path = String::new();
    let mut pos = 0;
    while let Some(size) = u16_at(list, pos).map(usize::from).filter(|&size| size > 2) {
        let Some(item) = take(list, &mut pos, size) else {
            break;
        };
        match item.get(2).map(|class| class & 0x70) {
            Some(0x20) => path = volume_name(item).unwrap_or_default(),
            Some(0x30) if !path.is_empty() => match file_entry_name(item) {
                Some(name) => path = join(&path, &name),
                None => break,
            },
            _ if !path.is_empty() => break,
            _ => {}
        }
    }
    path
}

/// What one shell item names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShellItem {
    /// A folder of the shell known by its GUID ("{20D04FE0-3AEA-1069-A2D8-08002B30309D}", This
    /// PC), at the root or under This PC.
    Guid(String),
    /// A drive: "C:\".
    Volume(String),
    /// A file or folder name.
    Entry(String),
    /// A network location: "\\server", "\\server\share", or the name of a workgroup or network.
    Network(String),
    /// Something else that gives its name: a phone, a camera, a folder on such a device...
    Named(String),
    /// An item that could not be read, with its class byte.
    Unknown(u8),
}

/// The shell items of an ID list (each starts with its u16 size, the list ends with a zero size).
pub fn split_id_list(list: &[u8]) -> Vec<&[u8]> {
    let mut v = Vec::new();
    let mut pos = 0;
    while let Some(size) = u16_at(list, pos).map(usize::from).filter(|&size| size > 2) {
        match take(list, &mut pos, size) {
            Some(item) => v.push(item),
            None => break,
        }
    }
    v
}

/// Decodes one shell item (with its u16 size first).
pub fn shell_item(item: &[u8]) -> ShellItem {
    let Some(&class) = item.get(2) else {
        return ShellItem::Unknown(0);
    };
    match class {
        0x1F => guid_at(item, 4).map(ShellItem::Guid).unwrap_or(ShellItem::Unknown(class)),
        // Folders of This PC (Downloads, Documents...), or a device that gives its name
        0x2E => match (item.len() <= 0x16, guid_at(item, 4), readable_name(item)) {
            (true, Some(g), _) | (false, Some(g), None) => ShellItem::Guid(g),
            (false, _, Some(n)) => ShellItem::Named(n),
            _ => ShellItem::Unknown(class),
        },
        c if c & 0x70 == 0x20 => volume_name(item)
            .map(ShellItem::Volume)
            .or_else(|| readable_name(item).map(ShellItem::Named))
            .unwrap_or(ShellItem::Unknown(class)),
        c if c & 0x70 == 0x30 => file_entry_name(item).map(ShellItem::Entry).unwrap_or(ShellItem::Unknown(class)),
        c if c & 0x70 == 0x40 => {
            let name = item.get(5..).map(ansi_z).unwrap_or_default();
            if name.is_empty() {
                ShellItem::Unknown(class)
            } else {
                ShellItem::Network(name)
            }
        }
        // A file entry wrapped by the folder of a user's files ("CFSF" delegate items)
        0x74 if item.get(6..10) == Some(b"CFSF") => {
            let inner = item.get(0x0A..).unwrap_or(&[]);
            let inner = inner.get(..usize::from(u16_at(inner, 0).unwrap_or(0))).unwrap_or(inner);
            long_name(item)
                .filter(|n| !n.is_empty())
                .or_else(|| file_entry_name(inner))
                .map(ShellItem::Entry)
                .unwrap_or(ShellItem::Unknown(class))
        }
        _ => readable_name(item).map(ShellItem::Named).unwrap_or(ShellItem::Unknown(class)),
    }
}

/// "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" from the 16 bytes of a GUID at `offset`.
fn guid_at(data: &[u8], offset: usize) -> Option<String> {
    let b: [u8; 16] = bytes_at(data, offset)?;
    Some(format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

/// The first name an item of an unknown layout holds: a NUL-terminated UTF-16 text of at least
/// two characters, letters, digits, spaces and common punctuation only (device items hold their
/// name, and IDs such as "SID-{10001,,...}" that are skipped).
fn readable_name(item: &[u8]) -> Option<String> {
    let body = item.get(4..)?;
    for start in [0usize, 1] {
        let units: Vec<u16> = body.get(start..)?.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
        for run in units.split(|&u| u == 0) {
            if run.len() < 2 || run.len() > 260 {
                continue;
            }
            let Ok(s) = String::from_utf16(run) else { continue };
            let plain = s.chars().all(|c| c.is_alphanumeric() || " -_.,()&'+!".contains(c));
            if plain && s.chars().filter(|c| c.is_alphabetic()).count() >= 2 && !s.starts_with("SID-") {
                return Some(s);
            }
        }
    }
    None
}

/// "X:\" from a volume shell item named after a drive.
fn volume_name(item: &[u8]) -> Option<String> {
    match item.get(3..5)? {
        [letter, b':'] if letter.is_ascii_alphabetic() => {
            Some(format!("{}:\\", char::from(*letter)))
        }
        _ => None,
    }
}

/// Name of a file entry shell item: the long name of its 0xBEEF0004 extension block, else
/// its short name (UTF-16 when class bit 0x04 is set).
fn file_entry_name(item: &[u8]) -> Option<String> {
    let name = long_name(item)
        .filter(|long| !long.is_empty())
        .or_else(|| {
            let short = item.get(0x0E..)?;
            Some(if item.get(2)? & 0x04 != 0 {
                utf16z(short)
            } else {
                ansi_z(short)
            })
        })?;
    (!name.is_empty()).then_some(name)
}

/// Long name in the 0xBEEF0004 extension block of a file entry shell item (after its short
/// name, which starts at 0x0E).
fn long_name(item: &[u8]) -> Option<String> {
    let start = 0x0E
        + item
            .get(0x12..)?
            .windows(4)
            .position(|window| window == BEEF0004)?;
    let block = item.get(start..)?;
    let block = block.get(..usize::from(u16_at(block, 0)?)).unwrap_or(block);
    // Where the name starts, by block version: 3 (XP), 7 (Vista), 8 (7), 9 (8 and later).
    let name_at = match u16_at(block, 2)? {
        9.. => 0x2E,
        8 => 0x2A,
        7 => 0x26,
        3..=6 => 0x14,
        _ => return None,
    };
    Some(utf16z(block.get(name_at..)?))
}

/// `head` and `tail` joined by a single backslash.
pub(crate) fn join(head: &str, tail: &str) -> String {
    if head.is_empty() || tail.is_empty() {
        return format!("{head}{tail}");
    }
    format!(
        "{}\\{}",
        head.trim_end_matches('\\'),
        tail.trim_start_matches('\\')
    )
}

/// The NUL-terminated string at the offset held in field `wide_field` (UTF-16) when `wide` and
/// that offset is set, else at the one in field `ansi_field` (ANSI); empty when neither is.
fn text_at(data: &[u8], wide: bool, ansi_field: usize, wide_field: usize) -> String {
    let wide_text = if wide {
        at_offset(data, wide_field)
    } else {
        None
    };
    match wide_text {
        Some(text) => utf16z(text),
        None => at_offset(data, ansi_field).map(ansi_z).unwrap_or_default(),
    }
}

/// The bytes of `data` from the non-zero offset held in field `field`.
fn at_offset(data: &[u8], field: usize) -> Option<&[u8]> {
    let offset = u32_at(data, field).filter(|&offset| offset != 0)?;
    data.get(offset as usize..)
}

/// The `len` bytes at `*pos`, moving `pos` past them; None, leaving `pos`, when some are missing.
fn take<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let bytes = data.get(*pos..pos.checked_add(len)?)?;
    *pos += len;
    Some(bytes)
}

/// UTF-16LE text up to the first NUL.
fn utf16z(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// Windows-1252 text up to the first NUL.
fn ansi_z(data: &[u8]) -> String {
    data.iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| cp1252(byte))
        .collect()
}

/// A Windows-1252 byte as a character (its five unassigned bytes keep their own code point).
fn cp1252(byte: u8) -> char {
    const HIGH: [char; 32] = [
        '\u{20AC}', '\u{81}', '\u{201A}', '\u{192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{2C6}', '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8D}', '\u{17D}',
        '\u{8F}', '\u{90}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}',
        '\u{2014}', '\u{2DC}', '\u{2122}', '\u{161}', '\u{203A}', '\u{153}', '\u{9D}', '\u{17E}',
        '\u{178}',
    ];
    HIGH.get(usize::from(byte.wrapping_sub(0x80)))
        .copied()
        .unwrap_or(char::from(byte))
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

    const CREATED: u64 = 0x01D9_0000_1111_2222;
    const ACCESSED: u64 = 0x01D9_0000_3333_4444;
    const MODIFIED: u64 = 0x01D9_0000_5555_6666;

    /// A field of a test structure: a value, or a blob placed after the fields (the field
    /// then holds its offset).
    enum Field {
        Value(u32),
        Blob(Vec<u8>),
    }

    /// A structure that starts with its u32 size, then `fields`, then the blobs.
    fn structure(fields: Vec<Field>) -> Vec<u8> {
        let fields_end = 4 + 4 * fields.len();
        let (mut head, mut blobs) = (vec![0u8; 4], Vec::new());
        for field in fields {
            let value = match field {
                Field::Value(value) => value,
                Field::Blob(blob) => {
                    let offset = fields_end + blobs.len();
                    blobs.extend(blob);
                    offset as u32
                }
            };
            head.extend(value.to_le_bytes());
        }
        head.extend(blobs);
        let size = head.len() as u32;
        head[..4].copy_from_slice(&size.to_le_bytes());
        head
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn utf16_nul(text: &str) -> Vec<u8> {
        [utf16(text), vec![0, 0]].concat()
    }

    fn ansi_nul(text: &[u8]) -> Vec<u8> {
        [text, &[0]].concat()
    }

    /// A StringData string: its character count, then its characters.
    fn counted(text: &str) -> Vec<u8> {
        [
            (text.encode_utf16().count() as u16).to_le_bytes().to_vec(),
            utf16(text),
        ]
        .concat()
    }

    /// A shortcut whose header has `flags`, followed by `sections`.
    fn shortcut(flags: u32, sections: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0u8; HEADER_SIZE];
        out[..4].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
        out[4..20].copy_from_slice(&CLSID);
        out[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        out[0x1C..0x24].copy_from_slice(&CREATED.to_le_bytes());
        out[0x24..0x2C].copy_from_slice(&ACCESSED.to_le_bytes());
        out[0x2C..0x34].copy_from_slice(&MODIFIED.to_le_bytes());
        out[0x34..0x38].copy_from_slice(&1234u32.to_le_bytes());
        out.extend(sections.concat());
        out
    }

    fn tracker_block(machine: &[u8]) -> Vec<u8> {
        let mut block = vec![0u8; 0x60];
        block[..4].copy_from_slice(&0x60u32.to_le_bytes());
        block[4..8].copy_from_slice(&TRACKER_BLOCK.to_le_bytes());
        block[8..12].copy_from_slice(&0x58u32.to_le_bytes());
        block[16..16 + machine.len()].copy_from_slice(machine);
        block
    }

    const TERMINAL: [u8; 4] = [0; 4];

    /// Shortcut to C:\Data\report.txt through LinkInfo (local path + suffix, Unicode and ANSI),
    /// with a working directory, arguments and a TrackerDataBlock.
    pub(crate) fn sample_local() -> Vec<u8> {
        let volume = structure(vec![
            Field::Value(3),
            Field::Value(0x1234_ABCD),
            Field::Blob(ansi_nul(b"SYSTEM")),
        ]);
        let info = structure(vec![
            Field::Value(0x24),
            Field::Value(1),
            Field::Blob(volume),
            Field::Blob(ansi_nul(b"C:\\DATA")),
            Field::Value(0),
            Field::Blob(ansi_nul(b"REPORT.TXT")),
            Field::Blob(utf16_nul("C:\\Data\\")),
            Field::Blob(utf16_nul("report.txt")),
        ]);
        let flags = HAS_LINK_INFO | HAS_WORKING_DIR | HAS_ARGUMENTS | IS_UNICODE;
        shortcut(
            flags,
            &[
                info,
                counted("C:\\Data"),
                counted("--view \"fast\""),
                tracker_block(b"WORKSTATION-7"),
                TERMINAL.to_vec(),
            ],
        )
    }

    /// A file entry shell item of `class` with a short name and, when given, a version 9
    /// 0xBEEF0004 block holding the long name.
    pub(crate) fn file_entry(class: u8, short: &str, long: Option<&str>) -> Vec<u8> {
        let mut item = vec![0, 0, class, 0];
        item.extend([0u8; 10]); // size, modification time, attributes
        item.extend(ansi_nul(short.as_bytes()));
        if item.len() % 2 == 1 {
            item.push(0);
        }
        if let Some(long) = long {
            let block_at = item.len() as u16;
            let mut block = vec![0u8; 0x2E];
            block[2..4].copy_from_slice(&9u16.to_le_bytes());
            block[4..8].copy_from_slice(&BEEF0004);
            block[0x10..0x12].copy_from_slice(&0x2Eu16.to_le_bytes());
            block.extend(utf16_nul(long));
            block.extend(block_at.to_le_bytes());
            let size = block.len() as u16;
            block[..2].copy_from_slice(&size.to_le_bytes());
            item.extend(block);
        }
        let size = item.len() as u16;
        item[..2].copy_from_slice(&size.to_le_bytes());
        item
    }

    /// Shortcut to C:\Program Files\app.exe known only from its LinkTargetIDList.
    pub(crate) fn sample_id_list() -> Vec<u8> {
        let mut root = vec![0x14, 0, 0x1F, 0x50];
        root.extend([
            0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30,
            0x30, 0x9D,
        ]);
        let mut volume = vec![0x19, 0, 0x2F];
        volume.extend(b"C:\\");
        volume.resize(0x19, 0);
        let items = [
            root,
            volume,
            file_entry(0x31, "PROGRA~1", Some("Program Files")),
            file_entry(0x32, "app.exe", None),
        ]
        .concat();
        let list = [
            (items.len() as u16 + 2).to_le_bytes().to_vec(),
            items,
            vec![0, 0],
        ]
        .concat();
        shortcut(HAS_ID_LIST | IS_UNICODE, &[list, TERMINAL.to_vec()])
    }

    /// Shortcut to a network share, all strings ANSI (Windows-1252).
    fn sample_network() -> Vec<u8> {
        let net = structure(vec![
            Field::Value(2),
            Field::Blob(ansi_nul(b"\\\\server\\share\\")),
            Field::Value(0),
            Field::Value(0x0002_0000),
        ]);
        let info = structure(vec![
            Field::Value(0x1C),
            Field::Value(2),
            Field::Value(0),
            Field::Value(0),
            Field::Blob(net),
            Field::Blob(ansi_nul(b"\\caf\xE9\\menu.txt")),
        ]);
        let name = b"Caf\xE9 \x80 menu";
        let name = [(name.len() as u16).to_le_bytes().to_vec(), name.to_vec()].concat();
        shortcut(HAS_LINK_INFO | HAS_NAME, &[info, name, TERMINAL.to_vec()])
    }

    #[test]
    fn local_path_strings_and_tracker() {
        let data = sample_local();
        let (link, size) = parse(&data).unwrap();
        assert_eq!(size, data.len());
        let expected = ShellLink {
            target: "C:\\Data\\report.txt".into(),
            arguments: "--view \"fast\"".into(),
            working_dir: "C:\\Data".into(),
            target_created: CREATED,
            target_accessed: ACCESSED,
            target_modified: MODIFIED,
            target_size: 1234,
            drive_type: 3,
            drive_serial: 0x1234_ABCD,
            volume_label: "SYSTEM".into(),
            machine: "WORKSTATION-7".into(),
            ..ShellLink::default()
        };
        assert_eq!(link, expected);
        // Bytes after the shortcut are not part of it.
        let longer = [data.clone(), vec![0xAA; 10]].concat();
        assert_eq!(parse(&longer).unwrap().1, data.len());
        // Data ending where the terminal block should be: everything read, size without it.
        assert_eq!(
            parse(&data[..data.len() - 4]).unwrap(),
            (expected, data.len() - 4)
        );
        // Data cut inside the strings: the LinkInfo is kept and the size ends after it.
        let info_end = HEADER_SIZE + u32_at(&data, HEADER_SIZE).unwrap() as usize;
        let (cut, size) = parse(&data[..info_end + 3]).unwrap();
        assert_eq!(
            (cut.target.as_str(), cut.working_dir.as_str(), size),
            ("C:\\Data\\report.txt", "", info_end)
        );
    }

    #[test]
    fn id_list_volume_and_file_entries() {
        let data = sample_id_list();
        let (link, size) = parse(&data).unwrap();
        assert_eq!(size, data.len());
        assert_eq!(link.target, "C:\\Program Files\\app.exe");
        assert_eq!((link.drive_type, link.machine.as_str()), (0, ""));
    }

    #[test]
    fn network_share_and_ansi_strings() {
        let (link, _) = parse(&sample_network()).unwrap();
        assert_eq!(link.target, "\\\\server\\share\\caf\u{E9}\\menu.txt");
        assert_eq!(link.description, "Caf\u{E9} \u{20AC} menu");
    }

    #[test]
    fn relative_path_is_the_last_resort() {
        let data = shortcut(
            HAS_RELATIVE_PATH | IS_UNICODE,
            &[counted("..\\x.txt"), TERMINAL.to_vec()],
        );
        assert_eq!(parse(&data).unwrap().0.target, "..\\x.txt");
    }

    #[test]
    fn rejects_other_data() {
        let mut data = sample_local();
        data[4] ^= 1;
        assert_eq!(parse(&data), None);
        assert_eq!(parse(&sample_local()[..HEADER_SIZE - 1]), None);
        assert_eq!(parse(b""), None);
    }

    #[test]
    fn join_avoids_doubled_backslashes() {
        assert_eq!(join("C:\\", "x"), "C:\\x");
        assert_eq!(
            join("\\\\srv\\share\\", "\\dir\\f"),
            "\\\\srv\\share\\dir\\f"
        );
        assert_eq!(join("C:\\a", ""), "C:\\a");
    }

    #[test]
    fn survives_truncation_and_flipped_bytes() {
        for mut sample in [sample_local(), sample_id_list(), sample_network()] {
            for len in 0..=sample.len() {
                let _ = parse(&sample[..len]);
            }
            for pos in 0..sample.len() {
                for flip in [0x01, 0x80, 0xFF] {
                    sample[pos] ^= flip;
                    let _ = parse(&sample);
                    sample[pos] ^= flip;
                }
            }
        }
    }
}
