//! Line by line differences between two versions of a text file, shown as hunks with a few lines
//! of context, as `diff -u` does.
//!
//! The lines are compared with Myers' algorithm in linear space (the "middle snake" bisection),
//! after the common start and end are set aside. Line endings are compared apart: a file whose
//! CRLF became LF shows that once, not as every line changed. UTF-8, UTF-16 (with a byte order
//! mark, or plain English text without one) and Windows-1252 are read; other data is binary.

use std::collections::HashMap;

/// Larger files are not compared.
pub const MAX_BYTES: u64 = 16 << 20;
/// Files with more lines are not compared.
const MAX_LINES: usize = 400_000;
/// Past this many edits, a block of lines is shown as removed then added instead of being
/// searched further (it bounds the time on very different files).
const MAX_EDITS: isize = 4000;
/// Lines of context around each change.
pub const CONTEXT: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Same,
    Removed,
    Added,
}

/// One line of a hunk, with its numbers in the old and new versions (from 1; 0 when it has none
/// on that side).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffLine {
    pub kind: Kind,
    pub old_no: usize,
    pub new_no: usize,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hunk {
    /// First line and number of lines in the old version, then in the new one (`diff -u` style).
    pub old_start: usize,
    pub old_len: usize,
    pub new_start: usize,
    pub new_len: usize,
    pub lines: Vec<DiffLine>,
}

#[derive(Clone, Debug, Default)]
pub struct TextDiff {
    pub hunks: Vec<Hunk>,
    pub added: usize,
    pub removed: usize,
    /// "UTF-8", "UTF-16 LE"... of each version.
    pub encodings: (String, String),
    /// "CRLF", "LF", "CR", "mixed" or "" (a single line) of each version.
    pub endings: (String, String),
    pub lines: (usize, usize),
}

impl TextDiff {
    pub fn same(&self) -> bool {
        self.hunks.is_empty()
    }

    /// Notes on what is not shown in the lines: the encoding or line endings changed.
    pub fn notes(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.encodings.0 != self.encodings.1 {
            v.push(format!("The encoding changed: {} → {}", self.encodings.0, self.encodings.1));
        }
        let (a, b) = (&self.endings.0, &self.endings.1);
        if a != b && !a.is_empty() && !b.is_empty() {
            v.push(format!("The line endings changed: {} → {}", a, b));
        }
        v
    }

    /// The differences as `diff -u` writes them.
    pub fn unified(&self, old_label: &str, new_label: &str) -> String {
        let mut s = format!("--- {}\n+++ {}\n", old_label, new_label);
        for n in self.notes() {
            s.push_str(&format!("# {}\n", n));
        }
        for h in &self.hunks {
            s.push_str(&format!("@@ -{},{} +{},{} @@\n", h.old_start, h.old_len, h.new_start, h.new_len));
            for l in &h.lines {
                let c = match l.kind {
                    Kind::Same => ' ',
                    Kind::Removed => '-',
                    Kind::Added => '+',
                };
                s.push(c);
                s.push_str(&l.text);
                s.push('\n');
            }
        }
        s
    }
}

// ---------------------------------------------------------------------------------------------
// Reading text
// ---------------------------------------------------------------------------------------------

/// The text of a file and its encoding; None when the data is not text.
pub fn decode(b: &[u8]) -> Option<(String, &'static str)> {
    let utf16 = |b: &[u8], le: bool| -> String {
        let units: Vec<u16> =
            b.as_chunks::<2>().0.iter().map(|c| if le { u16::from_le_bytes(*c) } else { u16::from_be_bytes(*c) }).collect();
        String::from_utf16_lossy(&units)
    };
    if let Some(rest) = b.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Some((String::from_utf8_lossy(rest).into_owned(), "UTF-8 with BOM"));
    }
    if let Some(rest) = b.strip_prefix(&[0xFF, 0xFE]) {
        return Some((utf16(rest, true), "UTF-16 LE"));
    }
    if let Some(rest) = b.strip_prefix(&[0xFE, 0xFF]) {
        return Some((utf16(rest, false), "UTF-16 BE"));
    }
    let head = &b[..b.len().min(64 * 1024)];
    if head.contains(&0) {
        // UTF-16 without a byte order mark: mostly ASCII, so every other byte is zero
        let pairs = head.len() / 2;
        let odd_zero = head.as_chunks::<2>().0.iter().filter(|c| c[1] == 0 && c[0] != 0).count();
        let even_zero = head.as_chunks::<2>().0.iter().filter(|c| c[0] == 0).count();
        if pairs > 0 && odd_zero * 10 >= pairs * 7 && even_zero * 50 <= pairs {
            return Some((utf16(b, true), "UTF-16 LE"));
        }
        return None;
    }
    let control = head.iter().filter(|&&c| c < 0x09 || (0x0E..0x20).contains(&c) && c != 0x1B).count();
    if control * 100 > head.len() {
        return None;
    }
    match std::str::from_utf8(b) {
        Ok(s) => Some((s.to_string(), "UTF-8")),
        Err(_) => Some((b.iter().map(|&c| windows_1252(c)).collect(), "Windows-1252")),
    }
}

fn windows_1252(c: u8) -> char {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8D}', 'Ž', '\u{8F}', '\u{90}', '‘', '’', '“', '”', '•',
        '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9D}', 'ž', 'Ÿ',
    ];
    match c {
        0x80..=0x9F => HIGH[(c - 0x80) as usize],
        _ => c as char,
    }
}

/// The lines without their endings, and the endings used.
fn split_lines(s: &str) -> (Vec<&str>, String) {
    let (mut crlf, mut lf, mut cr) = (0usize, 0usize, 0usize);
    let bytes = s.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' if bytes.get(i + 1) == Some(&b'\n') => {
                lines.push(&s[start..i]);
                crlf += 1;
                i += 2;
                start = i;
                continue;
            }
            b'\r' => {
                lines.push(&s[start..i]);
                cr += 1;
                start = i + 1;
            }
            b'\n' => {
                lines.push(&s[start..i]);
                lf += 1;
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < bytes.len() {
        lines.push(&s[start..]);
    }
    let kinds = [(crlf, "CRLF"), (lf, "LF"), (cr, "CR")];
    let used: Vec<&str> = kinds.iter().filter(|(n, _)| *n > 0).map(|(_, k)| *k).collect();
    let endings = match used.len() {
        0 => String::new(),
        1 => used[0].to_string(),
        _ => "mixed".to_string(),
    };
    (lines, endings)
}

// ---------------------------------------------------------------------------------------------
// Comparing
// ---------------------------------------------------------------------------------------------

/// Compares two files.
pub fn diff_files(old: &str, new: &str) -> Result<TextDiff, String> {
    let read = |p: &str| -> Result<Vec<u8>, String> {
        let size = std::fs::metadata(p).map_err(|e| format!("{}: {}", p, e))?.len();
        if size > MAX_BYTES {
            return Err(format!("{} is too large to compare line by line ({}).", p, crate::text::size(size)));
        }
        std::fs::read(p).map_err(|e| format!("{}: {}", p, e))
    };
    let (a, b) = (read(old)?, read(new)?);
    diff_bytes(&a, &b)
}

/// Compares two versions given as bytes.
pub fn diff_bytes(a: &[u8], b: &[u8]) -> Result<TextDiff, String> {
    let not_text = "This file is not text: its changes cannot be shown line by line.".to_string();
    let (ta, ea) = decode(a).ok_or_else(|| not_text.clone())?;
    let (tb, eb) = decode(b).ok_or(not_text)?;
    let mut d = diff_text(&ta, &tb)?;
    d.encodings = (ea.to_string(), eb.to_string());
    Ok(d)
}

/// Compares two texts.
pub fn diff_text(a: &str, b: &str) -> Result<TextDiff, String> {
    let (la, ea) = split_lines(a);
    let (lb, eb) = split_lines(b);
    if la.len() > MAX_LINES || lb.len() > MAX_LINES {
        return Err(format!("Too many lines to compare ({}).", crate::text::num(la.len().max(lb.len()) as u64)));
    }
    // Lines as numbers: equal lines, equal numbers
    let mut ids: HashMap<&str, u32> = HashMap::new();
    let numbers = |lines: &[&str]| -> Vec<u32> { Vec::with_capacity(lines.len()) };
    let (mut ia, mut ib) = (numbers(&la), numbers(&lb));
    for (lines, out) in [(&la, &mut ia), (&lb, &mut ib)] {
        for l in lines.iter() {
            let n = ids.len() as u32;
            out.push(*ids.entry(l).or_insert(n));
        }
    }
    let mut ops = Vec::with_capacity(ia.len().max(ib.len()));
    diff_ids(&ia, &ib, &mut ops);
    removed_first(&mut ops);
    let added = ops.iter().filter(|o| **o == Kind::Added).count();
    let removed = ops.iter().filter(|o| **o == Kind::Removed).count();
    Ok(TextDiff {
        hunks: hunks(&ops, &la, &lb, CONTEXT),
        added,
        removed,
        encodings: (String::new(), String::new()),
        endings: (ea, eb),
        lines: (la.len(), lb.len()),
    })
}

/// The edit script from `a` to `b`: one Kind per line kept, removed or added, in order.
fn diff_ids(a: &[u32], b: &[u32], out: &mut Vec<Kind>) {
    // The common start and end
    let pre = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a2, b2) = (&a[pre..], &b[pre..]);
    let suf = a2.iter().rev().zip(b2.iter().rev()).take_while(|(x, y)| x == y).count();
    let (a3, b3) = (&a2[..a2.len() - suf], &b2[..b2.len() - suf]);
    out.extend(std::iter::repeat_n(Kind::Same, pre));
    if a3.is_empty() {
        out.extend(std::iter::repeat_n(Kind::Added, b3.len()));
    } else if b3.is_empty() {
        out.extend(std::iter::repeat_n(Kind::Removed, a3.len()));
    } else {
        // A split at either end would not make the problem smaller
        let inside = |&(x, y): &(usize, usize)| (x, y) != (0, 0) && (x, y) != (a3.len(), b3.len());
        match middle_snake(a3, b3).filter(inside) {
            Some((x, y)) => {
                diff_ids(&a3[..x], &b3[..y], out);
                diff_ids(&a3[x..], &b3[y..], out);
            }
            None => {
                out.extend(std::iter::repeat_n(Kind::Removed, a3.len()));
                out.extend(std::iter::repeat_n(Kind::Added, b3.len()));
            }
        }
    }
    out.extend(std::iter::repeat_n(Kind::Same, suf));
}

/// Where the shortest edit script crosses the middle (Myers 1986, section 4b): a split point
/// (x, y) such that diff(a[..x], b[..y]) and diff(a[x..], b[y..]) together are shortest. None
/// when the versions have nothing in common or the search goes past MAX_EDITS.
fn middle_snake(a: &[u32], b: &[u32]) -> Option<(usize, usize)> {
    let (n, m) = (a.len() as isize, b.len() as isize);
    let max_d = ((n + m + 1) / 2).min(MAX_EDITS);
    let offset = max_d;
    let len = (2 * max_d + 2) as usize;
    let mut v1 = vec![-1isize; len];
    let mut v2 = vec![-1isize; len];
    v1[(offset + 1) as usize] = 0;
    v2[(offset + 1) as usize] = 0;
    let delta = n - m;
    // With an odd delta the forward path meets the reverse one, otherwise the reverse meets it
    let front = delta % 2 != 0;
    let (mut k1start, mut k1end, mut k2start, mut k2end) = (0isize, 0isize, 0isize, 0isize);
    for d in 0..max_d {
        // Forward
        let mut k1 = -d + k1start;
        while k1 <= d - k1end {
            let i = (offset + k1) as usize;
            let mut x1 = if k1 == -d || (k1 != d && v1[i - 1] < v1[i + 1]) { v1[i + 1] } else { v1[i - 1] + 1 };
            let mut y1 = x1 - k1;
            while x1 < n && y1 < m && a[x1 as usize] == b[y1 as usize] {
                x1 += 1;
                y1 += 1;
            }
            v1[i] = x1;
            if x1 > n {
                k1end += 2;
            } else if y1 > m {
                k1start += 2;
            } else if front {
                let j = offset + delta - k1;
                if j >= 0 && (j as usize) < len && v2[j as usize] != -1 {
                    let x2 = n - v2[j as usize];
                    if x1 >= x2 {
                        return Some((x1 as usize, y1 as usize));
                    }
                }
            }
            k1 += 2;
        }
        // Reverse
        let mut k2 = -d + k2start;
        while k2 <= d - k2end {
            let i = (offset + k2) as usize;
            let mut x2 = if k2 == -d || (k2 != d && v2[i - 1] < v2[i + 1]) { v2[i + 1] } else { v2[i - 1] + 1 };
            let mut y2 = x2 - k2;
            while x2 < n && y2 < m && a[(n - x2 - 1) as usize] == b[(m - y2 - 1) as usize] {
                x2 += 1;
                y2 += 1;
            }
            v2[i] = x2;
            if x2 > n {
                k2end += 2;
            } else if y2 > m {
                k2start += 2;
            } else if !front {
                let j = offset + delta - k2;
                if j >= 0 && (j as usize) < len && v1[j as usize] != -1 {
                    let x1 = v1[j as usize];
                    let y1 = offset + x1 - j;
                    if x1 >= n - x2 {
                        return Some((x1 as usize, y1 as usize));
                    }
                }
            }
            k2 += 2;
        }
    }
    None
}

/// In each run of changed lines, the removed ones first, then the added ones, as `diff -u` shows
/// them (the script stays as short).
fn removed_first(ops: &mut [Kind]) {
    let mut i = 0;
    while i < ops.len() {
        if ops[i] == Kind::Same {
            i += 1;
            continue;
        }
        let end = ops[i..].iter().position(|k| *k == Kind::Same).map_or(ops.len(), |n| i + n);
        let removed = ops[i..end].iter().filter(|k| **k == Kind::Removed).count();
        ops[i..i + removed].fill(Kind::Removed);
        ops[i + removed..end].fill(Kind::Added);
        i = end;
    }
}

/// Groups the edit script into hunks with `context` lines around each change.
fn hunks(ops: &[Kind], a: &[&str], b: &[&str], context: usize) -> Vec<Hunk> {
    // Line numbers before each op
    let mut pos = Vec::with_capacity(ops.len());
    let (mut i, mut j) = (0usize, 0usize);
    for op in ops {
        pos.push((i, j));
        match op {
            Kind::Same => {
                i += 1;
                j += 1;
            }
            Kind::Removed => i += 1,
            Kind::Added => j += 1,
        }
    }
    let changed: Vec<usize> = ops.iter().enumerate().filter(|(_, o)| **o != Kind::Same).map(|(k, _)| k).collect();
    let mut out = Vec::new();
    let mut k = 0;
    while k < changed.len() {
        let start = changed[k].saturating_sub(context);
        let mut end = changed[k];
        // Join the changes whose contexts touch
        while k + 1 < changed.len() && changed[k + 1] <= end + 2 * context + 1 {
            k += 1;
            end = changed[k];
        }
        let end = (end + context + 1).min(ops.len());
        let lines: Vec<DiffLine> = (start..end)
            .map(|t| {
                let (oi, nj) = pos[t];
                match ops[t] {
                    Kind::Same => DiffLine { kind: Kind::Same, old_no: oi + 1, new_no: nj + 1, text: a[oi].to_string() },
                    Kind::Removed => DiffLine { kind: Kind::Removed, old_no: oi + 1, new_no: 0, text: a[oi].to_string() },
                    Kind::Added => DiffLine { kind: Kind::Added, old_no: 0, new_no: nj + 1, text: b[nj].to_string() },
                }
            })
            .collect();
        let old_len = lines.iter().filter(|l| l.kind != Kind::Added).count();
        let new_len = lines.iter().filter(|l| l.kind != Kind::Removed).count();
        let (oi, nj) = pos[start];
        // diff -u numbers an empty side by the line before it
        out.push(Hunk {
            old_start: if old_len == 0 { oi } else { oi + 1 },
            old_len,
            new_start: if new_len == 0 { nj } else { nj + 1 },
            new_len,
            lines,
        });
        k += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Applying the edit script to `a` gives `b`, and it is as short as the longest common
    /// subsequence allows.
    fn check(a: &str, b: &str) -> TextDiff {
        let d = diff_text(a, b).unwrap();
        let (la, _) = split_lines(a);
        let (lb, _) = split_lines(b);
        // Rebuild the new version from the hunks and the unchanged lines between them
        let mut rebuilt: Vec<String> = Vec::new();
        let mut next_old = 1;
        for h in &d.hunks {
            let first_old = h.lines.iter().find(|l| l.old_no > 0).map(|l| l.old_no).unwrap_or(h.old_start + 1);
            while next_old < first_old {
                rebuilt.push(la[next_old - 1].to_string());
                next_old += 1;
            }
            for l in &h.lines {
                match l.kind {
                    Kind::Same => {
                        rebuilt.push(l.text.clone());
                        next_old = l.old_no + 1;
                    }
                    Kind::Removed => next_old = l.old_no + 1,
                    Kind::Added => rebuilt.push(l.text.clone()),
                }
            }
        }
        while next_old <= la.len() {
            rebuilt.push(la[next_old - 1].to_string());
            next_old += 1;
        }
        assert_eq!(rebuilt, lb.iter().map(|s| s.to_string()).collect::<Vec<_>>(), "{}", d.unified("a", "b"));
        // Shortest: removed + added = |a| + |b| - 2 * LCS
        let lcs = {
            let mut t = vec![vec![0usize; lb.len() + 1]; la.len() + 1];
            for i in (0..la.len()).rev() {
                for j in (0..lb.len()).rev() {
                    t[i][j] = if la[i] == lb[j] { t[i + 1][j + 1] + 1 } else { t[i + 1][j].max(t[i][j + 1]) };
                }
            }
            t[0][0]
        };
        assert_eq!(d.removed + d.added, la.len() + lb.len() - 2 * lcs, "{}", d.unified("a", "b"));
        d
    }

    #[test]
    fn edits_are_found_and_minimal() {
        assert!(check("a\nb\nc\n", "a\nb\nc\n").same());
        let d = check("a\nb\nc\nd\n", "a\nx\nc\nd\ne\n");
        assert_eq!((d.removed, d.added), (1, 2));
        check("", "one\ntwo\n");
        check("one\ntwo\n", "");
        check("a\nb\nc\na\nb\nb\na\n", "c\nb\na\nb\na\nc\n");
        // Pseudo-random texts over a small alphabet: many overlapping matches
        let mut seed = 7u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % 5
        };
        for _ in 0..200 {
            let la: Vec<String> = (0..(next() * 4)).map(|_| format!("l{}", next())).collect();
            let lb: Vec<String> = (0..(next() * 4)).map(|_| format!("l{}", next())).collect();
            check(&la.join("\n"), &lb.join("\n"));
        }
    }

    #[test]
    fn hunks_have_context_and_numbers() {
        let a: String = (1..=20).map(|i| format!("line {}\n", i)).collect();
        let b = a.replace("line 5\n", "line five\n").replace("line 18\n", "");
        let d = check(&a, &b);
        assert_eq!(d.hunks.len(), 2);
        let u = d.unified("old", "new");
        assert!(u.contains("@@ -2,7 +2,7 @@\n line 2\n line 3\n line 4\n-line 5\n+line five\n line 6\n"), "{}", u);
        assert!(u.contains("@@ -15,6 +15,5 @@"), "{}", u);
        let e = check("k\na=1\nb=2\nc=3\nz\n", "k\na=9\nb=8\nc=3\nz\n");
        assert!(e.unified("o", "n").contains(" k\n-a=1\n-b=2\n+a=9\n+b=8\n c=3\n"), "{}", e.unified("o", "n"));
        // Changes close to each other share one hunk
        let c = a.replace("line 5\n", "x\n").replace("line 9\n", "y\n");
        assert_eq!(check(&a, &c).hunks.len(), 1);
    }

    #[test]
    fn encodings_and_line_endings() {
        let utf16: Vec<u8> = [0xFF, 0xFE].into_iter().chain("a\r\nb\r\n".encode_utf16().flat_map(|u| u.to_le_bytes())).collect();
        let d = diff_bytes(&utf16, b"a\nb\n").unwrap();
        assert!(d.same());
        assert_eq!(d.notes().len(), 2, "{:?}", d.notes());
        let no_bom: Vec<u8> = "Windows Registry Editor".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(decode(&no_bom), Some(("Windows Registry Editor".to_string(), "UTF-16 LE")));
        assert_eq!(decode(b"caf\xe9\n").map(|(s, _)| s), Some("café\n".to_string()));
        assert!(decode(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff").is_none());
        assert!(diff_bytes(b"\x00\x01\x02\x03", b"text").is_err());
    }

    #[test]
    fn very_different_files_stay_fast() {
        let a: String = (0..20_000).map(|i| format!("a{}\n", i)).collect();
        let b: String = (0..20_000).map(|i| format!("b{}\n", i)).collect();
        let t = std::time::Instant::now();
        let d = diff_text(&a, &b).unwrap();
        assert_eq!((d.removed, d.added), (20_000, 20_000));
        assert!(t.elapsed().as_secs_f64() < 5.0);
    }
}
