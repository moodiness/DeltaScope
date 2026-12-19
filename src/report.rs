//! Reports: the self-contained interactive HTML page (one file, no external resources),
//! plus CSV and JSON exports of the same changes.
//!
//! Everything is streamed to the file through a small buffer, so even very large
//! comparisons never hold the whole document in memory.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::Path;

use crate::model::{name_eq, Change, ChangeKind, CompareResult, FileEntry, RegValue, SnapshotHeader};
use crate::rules;
use crate::text;
use crate::win;

/// The page; the data replaces the placeholder.
const TEMPLATE: &str = include_str!("../assets/report-template.html");
const PLACEHOLDER: &str = "/*DATA*/null";
/// The HTML page lists at most this many changes (browsers struggle beyond).
const MAX_ITEMS: usize = 250_000;
/// Longest details text embedded per change in the HTML page, in characters.
const MAX_DETAILS: usize = 6000;
/// Children listed in the details of a folder or key group.
const MAX_CHILDREN: usize = 100;
/// Buffered text is written out once it grows past this size.
const FLUSH_AT: usize = 1 << 16;

// ---------------------------------------------------------------------------------------------
// HTML
// ---------------------------------------------------------------------------------------------

/// Writes the interactive HTML report with all the changes (the page itself hides the noise).
pub fn write_html(r: &CompareResult, path: &str) -> io::Result<()> {
    let (head, tail) = TEMPLATE
        .split_once(PLACEHOLDER)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the report template has no data placeholder"))?;
    let items = &r.changes[..r.changes.len().min(MAX_ITEMS)];

    // Categories the rules do not know get their own entry after the known ones,
    // so the page never looks up a category index past the end of its list.
    let known = rules::CATEGORIES.len();
    let mut extra: Vec<&str> = Vec::new();
    for c in items {
        if rules::index_of(&c.category) == known && !extra.contains(&c.category.as_str()) {
            extra.push(&c.category);
        }
    }

    let mut w = create(path)?;
    let mut s = String::with_capacity(FLUSH_AT * 2);
    s.push_str(head);
    s.push_str("{\"generated\":");
    json_str(&mut s, &minutes(win::format_filetime(win::filetime_now())));
    s.push_str(",\"audit\":");
    s.push_str(json_bool(r.audit));
    s.push_str(",\"a\":");
    html_snap(&mut s, &r.a);
    s.push_str(",\"b\":");
    html_snap(&mut s, &r.b);

    s.push_str(",\"warnings\":[");
    let mut n = 0;
    let lists: [(&str, &[String], usize); 3] = [
        ("", &r.warnings, usize::MAX),
        ("Before snapshot: ", &r.a.warnings, 5),
        ("After snapshot: ", &r.b.warnings, 5),
    ];
    for (prefix, list, max) in lists {
        for warning in list.iter().take(max) {
            if n > 0 {
                s.push(',');
            }
            n += 1;
            s.push('"');
            s.push_str(prefix);
            json_escape(&mut s, warning);
            s.push('"');
        }
    }

    s.push_str("],\"cats\":[");
    let labels = rules::CATEGORIES.iter().map(|c| c.1).chain(extra.iter().copied());
    for (i, label) in labels.enumerate() {
        if i > 0 {
            s.push(',');
        }
        json_str(&mut s, label);
    }
    s.push_str("],\"truncated\":");
    s.push_str(json_bool(r.changes.len() > MAX_ITEMS));

    // Item layout: [category index, kind, path, summary, noise, point of interest, reason, signature, details]
    s.push_str(",\"items\":[");
    for (i, c) in items.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let mut cat = rules::index_of(&c.category);
        if cat == known {
            cat += extra.iter().position(|e| *e == c.category).unwrap_or(0);
        }
        let _ = write!(s, "[{},{},", cat, kind_index(c.kind));
        json_str(&mut s, &c.path);
        s.push(',');
        json_str(&mut s, &c.summary);
        s.push(',');
        s.push(if c.noise { '1' } else { '0' });
        s.push(',');
        s.push(if c.sensitive { '1' } else { '0' });
        s.push(',');
        json_str(&mut s, &c.reason);
        s.push(',');
        json_str(&mut s, &c.signer);
        s.push(',');
        if needs_details(c) {
            let d = text::details(c, MAX_CHILDREN);
            match d.char_indices().nth(MAX_DETAILS) {
                Some((cut, _)) => {
                    s.push('"');
                    json_escape(&mut s, &d[..cut]);
                    s.push_str("\\n…\"");
                }
                None => json_str(&mut s, &d),
            }
        } else {
            s.push_str("\"\"");
        }
        s.push(']');
        if s.len() >= FLUSH_AT {
            w.write_all(s.as_bytes())?;
            s.clear();
        }
    }
    s.push_str("]}");
    s.push_str(tail);
    w.write_all(s.as_bytes())?;
    w.flush()
}

/// Plain added or deleted files need no details: the summary says it all.
fn needs_details(c: &Change) -> bool {
    c.is_dir
        || c.category != "files"
        || c.kind == ChangeKind::Modified
        || c.sensitive
        || !c.signer.is_empty()
        || !c.info.is_empty()
}

fn html_snap(s: &mut String, h: &SnapshotHeader) {
    s.push_str("{\"name\":");
    json_str(s, &h.name);
    s.push_str(",\"date\":");
    json_str(s, &win::format_filetime(h.created));
    s.push_str(",\"machine\":");
    json_str(s, &h.machine);
    s.push_str(",\"admin\":");
    s.push_str(json_bool(h.admin));
    s.push('}');
}

fn kind_index(k: ChangeKind) -> u8 {
    match k {
        ChangeKind::Added => 0,
        ChangeKind::Modified => 1,
        ChangeKind::Deleted => 2,
    }
}

// ---------------------------------------------------------------------------------------------
// CSV
// ---------------------------------------------------------------------------------------------

/// Writes one row per change. UTF-8 with a BOM (so Excel reads accents and symbols correctly),
/// comma separated, every field quoted, CRLF line ends.
pub fn write_csv(r: &CompareResult, path: &str) -> io::Result<()> {
    let mut w = create(path)?;
    w.write_all("\u{feff}Category,Kind,Path,Summary,Noise,Point of interest,Reason,Signature,Info\r\n".as_bytes())?;
    let mut line = String::with_capacity(1024);
    let mut info = String::new();
    for c in &r.changes {
        line.clear();
        info.clear();
        for (i, (k, v)) in c.info.iter().enumerate() {
            if i > 0 {
                info.push_str("; ");
            }
            info.push_str(k);
            info.push('=');
            info.push_str(v);
        }
        let fields: [&str; 9] = [
            rules::label(&c.category),
            kind_text(r, c),
            &c.path,
            &c.summary,
            yes_no(c.noise),
            yes_no(c.sensitive),
            &c.reason,
            &c.signer,
            &info,
        ];
        for (i, f) in fields.into_iter().enumerate() {
            if i > 0 {
                line.push(',');
            }
            csv_field(&mut line, f);
        }
        line.push_str("\r\n");
        w.write_all(line.as_bytes())?;
    }
    w.flush()
}

/// Quoted CSV field. Text a spreadsheet would run as a formula (=, +, -, @ first) gets a leading
/// apostrophe: names and values come from the scanned PC and must never execute when opened.
fn csv_field(out: &mut String, s: &str) {
    out.push('"');
    if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        out.push('\'');
    }
    for (i, part) in s.split('"').enumerate() {
        if i > 0 {
            out.push_str("\"\"");
        }
        out.push_str(part);
    }
    out.push('"');
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

// ---------------------------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------------------------

/// Writes both snapshot headers, the warnings and every change (one change per line).
pub fn write_json(r: &CompareResult, path: &str) -> io::Result<()> {
    let mut w = create(path)?;
    let mut s = String::with_capacity(FLUSH_AT * 2);
    s.push_str("{\n\"app\":");
    json_str(&mut s, concat!("DeltaScope ", env!("CARGO_PKG_VERSION")));
    s.push_str(",\n\"generated\":");
    json_str(&mut s, &win::format_filetime(win::filetime_now()));
    let _ = write!(s, ",\n\"securityCheck\":{}", json_bool(r.audit));
    s.push_str(",\n\"before\":");
    json_header(&mut s, &r.a);
    s.push_str(",\n\"after\":");
    json_header(&mut s, &r.b);
    let _ = write!(s, ",\n\"elapsedMs\":{}", r.elapsed_ms);
    s.push_str(",\n\"warnings\":");
    json_list(&mut s, &r.warnings);
    let _ = write!(s, ",\n\"changeCount\":{}", r.changes.len());
    s.push_str(",\n\"changes\":[");
    for (i, c) in r.changes.iter().enumerate() {
        s.push_str(if i == 0 { "\n" } else { ",\n" });
        json_change(&mut s, c, kind_text(r, c));
        if s.len() >= FLUSH_AT {
            w.write_all(s.as_bytes())?;
            s.clear();
        }
    }
    s.push_str("\n]\n}\n");
    w.write_all(s.as_bytes())?;
    w.flush()
}

fn json_header(s: &mut String, h: &SnapshotHeader) {
    s.push_str("{\"name\":");
    json_str(s, &h.name);
    s.push_str(",\"created\":");
    json_str(s, &win::format_filetime(h.created));
    s.push_str(",\"createdUtc\":");
    match iso_utc(h.created) {
        Some(t) => json_str(s, &t),
        None => s.push_str("null"),
    }
    s.push_str(",\"machine\":");
    json_str(s, &h.machine);
    s.push_str(",\"user\":");
    json_str(s, &h.user);
    s.push_str(",\"admin\":");
    s.push_str(json_bool(h.admin));
    s.push_str(",\"os\":");
    json_str(s, &h.os_version);
    s.push_str(",\"appVersion\":");
    json_str(s, &h.app_version);
    s.push_str(",\"hasFiles\":");
    s.push_str(json_bool(h.has_files));
    s.push_str(",\"hasRegistry\":");
    s.push_str(json_bool(h.has_registry));
    s.push_str(",\"hasSystem\":");
    s.push_str(json_bool(h.has_system));
    s.push_str(",\"fileRoots\":");
    json_list(s, &h.file_roots);
    s.push_str(",\"efiSystemPartition\":");
    json_str(s, &h.efi_root);
    s.push_str(",\"registryRoots\":");
    json_list(s, &h.reg_roots);
    let _ = write!(
        s,
        ",\"fileCount\":{},\"folderCount\":{},\"keyCount\":{},\"valueCount\":{},\"systemItemCount\":{},\"scanMs\":{}",
        h.file_count, h.dir_count, h.key_count, h.value_count, h.sys_count, h.scan_ms
    );
    s.push_str(",\"fileMethod\":");
    json_str(s, &h.file_method);
    s.push_str(",\"warnings\":");
    json_list(s, &h.warnings);
    s.push_str(",\"snapshotFile\":");
    json_str(s, &h.file_path);
    let _ = write!(s, ",\"snapshotSize\":{}}}", h.file_size);
}

/// "Added", "Modified", "Deleted", or "Present" in a security check.
fn kind_text(r: &CompareResult, c: &Change) -> &'static str {
    if r.audit {
        "Present"
    } else {
        text::kind(c.kind)
    }
}

fn json_change(s: &mut String, c: &Change, kind: &str) {
    s.push_str("{\"category\":");
    json_str(s, &c.category);
    s.push_str(",\"categoryLabel\":");
    json_str(s, rules::label(&c.category));
    s.push_str(",\"kind\":");
    json_str(s, kind);
    s.push_str(",\"path\":");
    json_str(s, &c.path);
    if !c.old_path.is_empty() {
        s.push_str(",\"oldPath\":");
        json_str(s, &c.old_path);
    }
    s.push_str(",\"summary\":");
    json_str(s, &c.summary);
    s.push_str(",\"noise\":");
    s.push_str(json_bool(c.noise));
    s.push_str(",\"pointOfInterest\":");
    s.push_str(json_bool(c.sensitive));
    s.push_str(",\"reason\":");
    json_str(s, &c.reason);
    s.push_str(",\"signature\":");
    json_str(s, &c.signer);

    // Extra facts as an object. Names repeated (ignoring case) are merged, so that every
    // JSON reader, including PowerShell's ConvertFrom-Json, accepts the object.
    s.push_str(",\"info\":{");
    let mut n = 0;
    for (i, (k, v)) in c.info.iter().enumerate() {
        if c.info[..i].iter().any(|(k0, _)| name_eq(k0, k)) {
            continue;
        }
        if n > 0 {
            s.push(',');
        }
        n += 1;
        json_str(s, if k.is_empty() { "(unnamed)" } else { k });
        s.push_str(":\"");
        json_escape(s, v);
        for (k2, v2) in &c.info[i + 1..] {
            if name_eq(k2, k) {
                s.push_str("; ");
                json_escape(s, v2);
            }
        }
        s.push('"');
    }
    s.push('}');

    let files = c.category == "files";
    if c.is_dir {
        if files {
            let _ = write!(
                s,
                ",\"group\":true,\"fileCount\":{},\"folderCount\":{},\"totalSize\":{}",
                c.file_count, c.dir_count, c.total_size
            );
        } else {
            let _ = write!(s, ",\"group\":true,\"valueCount\":{},\"subkeyCount\":{}", c.file_count, c.dir_count);
        }
        s.push_str(",\"children\":");
        json_list(s, &c.children);
        if !c.executables.is_empty() {
            s.push_str(",\"executables\":");
            json_list(s, &c.executables);
        }
        if c.subtree_truncated {
            s.push_str(",\"subtreeTruncated\":true");
        }
    }
    if c.category == "registry" {
        s.push_str(",\"key\":");
        json_str(s, &c.key_path);
        if let Some(name) = &c.value_name {
            s.push_str(",\"value\":");
            json_str(s, name);
        }
        if let Some(v) = &c.old_value {
            s.push_str(",\"before\":");
            json_reg_value(s, v);
        }
        if let Some(v) = &c.new_value {
            s.push_str(",\"after\":");
            json_reg_value(s, v);
        }
    } else if files {
        if let Some(f) = &c.old_file {
            s.push_str(",\"before\":");
            json_file(s, f);
        }
        if let Some(f) = &c.new_file {
            s.push_str(",\"after\":");
            json_file(s, f);
        }
    }
    if !c.props.is_empty() {
        s.push_str(",\"props\":[");
        for (i, p) in c.props.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str("{\"name\":");
            json_str(s, &p.name);
            s.push_str(",\"before\":");
            json_str(s, &p.before);
            s.push_str(",\"after\":");
            json_str(s, &p.after);
            s.push('}');
        }
        s.push(']');
    }
    // Unchanged properties give context for modified system items (as in the details pane).
    if c.kind == ChangeKind::Modified && !files && c.category != "registry" {
        if let Some(item) = c.new_item.as_ref().or(c.old_item.as_ref()) {
            let mut n = 0;
            for (k, v) in item.props.iter().filter(|(k, _)| !c.props.iter().any(|p| &p.name == *k)) {
                s.push_str(if n == 0 { ",\"unchanged\":[" } else { "," });
                n += 1;
                s.push_str("{\"name\":");
                json_str(s, k);
                s.push_str(",\"value\":");
                json_str(s, v);
                s.push('}');
            }
            if n > 0 {
                s.push(']');
            }
        }
    }
    s.push('}');
}

fn json_reg_value(s: &mut String, v: &RegValue) {
    s.push_str("{\"type\":");
    json_str(s, &text::reg_type(v.vtype));
    let _ = write!(s, ",\"size\":{},\"text\":", v.len);
    json_str(s, &text::reg_value_text(v, 4000));
    s.push_str(",\"data\":");
    match &v.data {
        Some(d) => {
            s.push('"');
            for b in d {
                let _ = write!(s, "{:02x}", b);
            }
            s.push('"');
        }
        None => s.push_str("null"),
    }
    s.push('}');
}

fn json_file(s: &mut String, f: &FileEntry) {
    let _ = write!(s, "{{\"size\":{},\"modified\":", f.size);
    json_str(s, &win::format_filetime(f.mtime));
    s.push_str(",\"created\":");
    json_str(s, &win::format_filetime(f.ctime));
    s.push_str(",\"attributes\":");
    json_str(s, &text::attr(f.attr));
    s.push('}');
}

fn json_list(s: &mut String, list: &[String]) {
    s.push('[');
    for (i, item) in list.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        json_str(s, item);
    }
    s.push(']');
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// JSON string literal.
fn json_str(out: &mut String, s: &str) {
    out.reserve(s.len() + 2);
    out.push('"');
    json_escape(out, s);
    out.push('"');
}

/// Escapes text for a JSON string. '<' is escaped too, so the data can never close the page's
/// script element, and so are U+2028 and U+2029, which older JavaScript engines take as line ends.
fn json_escape(out: &mut String, s: &str) {
    let mut start = 0;
    for (i, ch) in s.char_indices() {
        let esc = match ch {
            '"' => "\\\"",
            '\\' => "\\\\",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            '<' => "\\u003c",
            '\u{2028}' => "\\u2028",
            '\u{2029}' => "\\u2029",
            c if (c as u32) < 0x20 => "",
            _ => continue,
        };
        out.push_str(&s[start..i]);
        if esc.is_empty() {
            let _ = write!(out, "\\u{:04x}", ch as u32);
        } else {
            out.push_str(esc);
        }
        start = i + ch.len_utf8();
    }
    out.push_str(&s[start..]);
}

fn json_bool(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

/// "2026-12-17 13:28:02" -> "2026-12-17 13:28"
fn minutes(mut s: String) -> String {
    if s.len() > 16 && s.is_char_boundary(16) {
        s.truncate(16);
    }
    s
}

/// FILETIME as ISO 8601 UTC ("2026-12-17T12:28:02Z"), or None when unset.
fn iso_utc(ft: u64) -> Option<String> {
    if ft == 0 {
        return None;
    }
    let secs = ft / 10_000_000;
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Days since 1601-01-01 -> civil date (Howard Hinnant's algorithm, counted from 0000-03-01)
    let z = days - 134_774 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    ))
}

/// Creates the file (and its folder when needed) behind a write buffer.
fn create(path: &str) -> io::Result<BufWriter<File>> {
    if let Some(dir) = Path::new(path).parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
    }
    Ok(BufWriter::with_capacity(FLUSH_AT, File::create(path)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esc(s: &str) -> String {
        let mut out = String::new();
        json_str(&mut out, s);
        out
    }

    #[test]
    fn template_has_one_placeholder() {
        assert_eq!(TEMPLATE.matches(PLACEHOLDER).count(), 1);
    }

    #[test]
    fn json_escaping() {
        assert_eq!(esc(""), "\"\"");
        assert_eq!(esc("C:\\a \"b\"\r\n\t"), "\"C:\\\\a \\\"b\\\"\\r\\n\\t\"");
        assert_eq!(esc("</script><!--"), "\"\\u003c/script>\\u003c!--\"");
        assert_eq!(esc("a\u{2028}b\u{2029}c"), "\"a\\u2028b\\u2029c\"");
        assert_eq!(esc("\u{0}\u{1f}é→…"), "\"\\u0000\\u001fé→…\"");
    }

    #[test]
    fn csv_quoting() {
        let mut s = String::new();
        csv_field(&mut s, "a \"b\", c");
        csv_field(&mut s, "=HYPERLINK(1)");
        csv_field(&mut s, "@%SystemRoot%\\x.dll,-1");
        assert_eq!(s, "\"a \"\"b\"\", c\"\"'=HYPERLINK(1)\"\"'@%SystemRoot%\\x.dll,-1\"");
    }

    #[test]
    fn utc_dates() {
        assert_eq!(iso_utc(0), None);
        assert_eq!(iso_utc(116_444_736_000_000_000).as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(iso_utc(133_536_816_000_000_000).as_deref(), Some("2024-02-29T12:00:00Z"));
        assert_eq!(iso_utc(1).as_deref(), Some("1601-01-01T00:00:00Z"));
        assert!(iso_utc(u64::MAX).is_some());
    }

    #[test]
    fn minutes_cut() {
        assert_eq!(minutes("2026-12-17 13:28:02".into()), "2026-12-17 13:28");
        assert_eq!(minutes("?".into()), "?");
    }
}
