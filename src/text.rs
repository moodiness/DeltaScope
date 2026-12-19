//! Text formatting shared by the command line, the user interface and the reports.

use crate::model::{Change, ChangeKind, RegValue};
use crate::rules;
use crate::win;

/// 1234567 -> "1,234,567"
pub fn num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// "42 s", "3 min 05 s", "2 h 10 min"
pub fn duration(d: std::time::Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{} s", s)
    } else if s < 3600 {
        format!("{} min {:02} s", s / 60, s % 60)
    } else {
        format!("{} h {:02} min", s / 3600, (s % 3600) / 60)
    }
}

pub fn size(b: u64) -> String {
    if b < 1024 {
        return format!("{} B", b);
    }
    let units = ["KB", "MB", "GB", "TB"];
    let mut v = b as f64 / 1024.0;
    let mut i = 0usize;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v < 10.0 {
        format!("{:.1} {}", v, units[i])
    } else {
        format!("{:.0} {}", v, units[i])
    }
}

pub fn filetime(ft: u64) -> String {
    win::format_filetime(ft)
}

pub fn attr(a: u32) -> String {
    let mut l = Vec::new();
    if a & 0x1 != 0 {
        l.push("read-only");
    }
    if a & 0x2 != 0 {
        l.push("hidden");
    }
    if a & 0x4 != 0 {
        l.push("system");
    }
    if a & 0x400 != 0 {
        l.push("link");
    }
    if l.is_empty() {
        "normal".into()
    } else {
        l.join(", ")
    }
}

/// Single line, at most `n` characters.
pub fn cut(s: &str, n: usize) -> String {
    let s = s.replace(['\r', '\n'], " ");
    if s.chars().count() <= n {
        return s;
    }
    let mut out: String = s.chars().take(n).collect();
    out.push('…');
    out
}

pub fn value_name(n: &str) -> String {
    if n.is_empty() {
        "(default)".into()
    } else {
        n.to_string()
    }
}

pub const REG_TYPES: [&str; 12] = [
    "REG_NONE",
    "REG_SZ",
    "REG_EXPAND_SZ",
    "REG_BINARY",
    "REG_DWORD",
    "REG_DWORD_BIG_ENDIAN",
    "REG_LINK",
    "REG_MULTI_SZ",
    "REG_RESOURCE_LIST",
    "REG_FULL_RESOURCE_DESCRIPTOR",
    "REG_RESOURCE_REQUIREMENTS_LIST",
    "REG_QWORD",
];

pub fn reg_type(t: u32) -> String {
    REG_TYPES.get(t as usize).map(|s| s.to_string()).unwrap_or_else(|| format!("type {}", t))
}

pub fn reg_value_text(v: &RegValue, max: usize) -> String {
    let d = match &v.data {
        None => return format!("({}, {} bytes, content not stored)", reg_type(v.vtype), v.len),
        Some(d) => d,
    };
    let s = match v.vtype {
        1 | 2 | 6 => win::utf16_bytes(d),
        7 => win::utf16_multi(d).join(" | "),
        4 if d.len() >= 4 => {
            let x = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
            format!("0x{:08x} ({})", x, x)
        }
        11 if d.len() >= 8 => {
            let x = u64::from_le_bytes(d[..8].try_into().unwrap());
            format!("0x{:016x} ({})", x, x)
        }
        4 | 11 => hex(d, 32),
        _ => hex(d, 48),
    };
    cut(&s, max)
}

pub fn hex(d: &[u8], max: usize) -> String {
    if d.is_empty() {
        return "(empty)".into();
    }
    let mut s = d.iter().take(max).map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
    if d.len() > max {
        s.push_str(&format!(" … ({} bytes)", d.len()));
    }
    s
}

pub fn plural(n: u64, w: &str) -> String {
    format!("{} {}{}", num(n), w, if n == 1 { "" } else { "s" })
}

/// As `plural`, for words whose plural is not made by adding an s ("entry", "entries").
pub fn plural_of(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", num(n), if n == 1 { one } else { many })
}

pub fn kind(k: ChangeKind) -> &'static str {
    match k {
        ChangeKind::Added => "Added",
        ChangeKind::Modified => "Modified",
        ChangeKind::Deleted => "Deleted",
    }
}

pub fn group_summary(c: &Change) -> String {
    let files = c.category == "files";
    let mut s = format!(
        "{} {}: {}, {}",
        if files { "Folder" } else { "Key" },
        if c.kind == ChangeKind::Added { "added" } else { "deleted" },
        plural(c.file_count, if files { "file" } else { "value" }),
        plural(c.dir_count, if files { "subfolder" } else { "subkey" })
    );
    if files {
        s.push_str(", ");
        s.push_str(&size(c.total_size));
    }
    s
}

/// The changed properties, one per line, names aligned.
fn push_props(s: &mut String, c: &Change) {
    let w = c.props.iter().map(|p| p.name.chars().count()).max().unwrap_or(0);
    for p in &c.props {
        let pad = " ".repeat(w.saturating_sub(p.name.chars().count()));
        match c.kind {
            ChangeKind::Modified => s.push_str(&format!("{}{} : {}  →  {}\n", p.name, pad, p.before, p.after)),
            ChangeKind::Added => s.push_str(&format!("{}{} : {}\n", p.name, pad, p.after)),
            ChangeKind::Deleted => s.push_str(&format!("{}{} : {}\n", p.name, pad, p.before)),
        }
    }
}

/// Full multi-line description of a change, used by the details pane and the reports.
pub fn details(c: &Change, max_children: usize) -> String {
    let mut s = String::new();
    s.push_str(&format!("{} · {}\n{}\n\n", kind(c.kind), rules::label(&c.category), c.path));
    if c.sensitive {
        s.push_str(&format!("⚠ Point of interest: {}\n", c.reason));
    }
    if c.noise {
        s.push_str("Classified as noise (changes Windows or common apps make on their own).\n");
    }
    if !c.signer.is_empty() {
        s.push_str(&format!("Signature: {}\n", c.signer));
    }
    for (k, v) in &c.info {
        s.push_str(&format!("{}: {}\n", k, v));
    }
    if c.sensitive || c.noise || !c.signer.is_empty() || !c.info.is_empty() {
        s.push('\n');
    }

    if c.category == "registry" && !c.is_dir && c.value_name.is_some() {
        if let Some(v) = c.new_value.as_ref().or(c.old_value.as_ref()) {
            s.push_str(&format!(
                "Value: {}  ({})\n",
                value_name(c.value_name.as_deref().unwrap_or("")),
                reg_type(v.vtype)
            ));
        }
        if let Some(v) = &c.old_value {
            s.push_str(&format!("Before: {}\n", reg_value_text(v, 4000)));
        }
        if let Some(v) = &c.new_value {
            s.push_str(&format!("After:  {}\n", reg_value_text(v, 4000)));
        }
    } else if c.is_dir {
        if c.kind == ChangeKind::Modified && !c.props.is_empty() {
            // Renamed or moved folder, or folder attributes
            push_props(&mut s, c);
            if c.file_count + c.dir_count > 0 {
                s.push_str(&format!(
                    "Contains : {}, {}, {}\n",
                    plural(c.file_count, "file"),
                    plural(c.dir_count, "subfolder"),
                    size(c.total_size)
                ));
            }
        } else {
            s.push_str(&c.summary);
            s.push('\n');
        }
        if c.category == "registry" && !c.subtree.is_empty() {
            s.push('\n');
            let mut shown = 0usize;
            'outer: for k in &c.subtree {
                if shown >= max_children {
                    s.push_str("…\n");
                    break;
                }
                s.push_str(&format!("[{}]\n", k.path));
                shown += 1;
                for v in &k.values {
                    if shown >= max_children {
                        break 'outer;
                    }
                    s.push_str(&format!("  {} = {}\n", value_name(&v.name), reg_value_text(v, 300)));
                    shown += 1;
                }
            }
        } else if !c.children.is_empty() {
            s.push('\n');
            if (c.children.len() as u64) < c.file_count {
                s.push_str(&format!("Contents (first {}):\n", c.children.len()));
            } else {
                s.push_str("Contents:\n");
            }
            for f in c.children.iter().take(max_children) {
                s.push_str(&format!("  {}\n", f));
            }
            if c.children.len() > max_children {
                s.push_str("  …\n");
            }
        }
    } else if !c.props.is_empty() {
        push_props(&mut s, c);
        // Unchanged properties give context for modified system items
        if c.kind == ChangeKind::Modified {
            if let Some(item) = c.new_item.as_ref().or(c.old_item.as_ref()) {
                let same: Vec<_> = item.props.iter().filter(|(k, _)| !c.props.iter().any(|p| &p.name == *k)).collect();
                if !same.is_empty() {
                    s.push_str("\nUnchanged:\n");
                    for (k, v) in same {
                        s.push_str(&format!("  {} : {}\n", k, v));
                    }
                }
            }
        }
    } else if !c.summary.is_empty() {
        s.push_str(&c.summary);
        s.push('\n');
    }
    s
}
