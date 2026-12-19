//! Compares two folders, for example a folder and its backup, or two backups.
//! Quick mode compares sizes, dates and attributes. Content mode also compares the bytes of
//! every pair of files with the same size, which finds damaged copies even when size and
//! date are identical.

use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rayon::prelude::*;

use crate::compare::{diff_dir_meta, Moves, ATTR_MASK, CANCELLED};
use crate::model::{
    path_cmp, path_combine, Change, ChangeKind, CompareResult, DirRecord, PropDiff, ScanProgress, SnapshotHeader,
};
use crate::scan::{self, files};
use crate::text;
use crate::win;

/// Reads a folder tree into memory, with paths relative to the root ("\", "\Photos", ...).
/// File IDs are dropped: the two trees are different files (a hard link aside).
fn read_tree(root: &str, p: &ScanProgress) -> (Vec<DirRecord>, Vec<String>) {
    let mut out = Vec::new();
    let res = files::scan_files(&[root.to_string()], &[], false, p, &mut |mut d| {
        let rel = d.path.get(root.len()..).unwrap_or("").trim_start_matches('\\');
        d.path = format!("\\{}", rel);
        d.id = 0;
        for f in &mut d.files {
            f.id = 0;
        }
        out.push(d);
    });
    (out, res.warnings)
}

/// True when both files have the same bytes.
fn same_content(a: &str, b: &str, buf_a: &mut [u8], buf_b: &mut [u8], done: &AtomicU64) -> std::io::Result<bool> {
    let mut fa = File::open(a)?;
    let mut fb = File::open(b)?;
    loop {
        let na = read_full(&mut fa, buf_a)?;
        let nb = read_full(&mut fb, buf_b)?;
        done.fetch_add(na as u64, Ordering::Relaxed);
        if na != nb || buf_a[..na] != buf_b[..nb] {
            return Ok(false);
        }
        if na == 0 {
            return Ok(true);
        }
    }
}

fn read_full(f: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let r = f.read(&mut buf[n..])?;
        if r == 0 {
            break;
        }
        n += r;
    }
    Ok(n)
}

struct Pair {
    rel: String,
    a: String,
    b: String,
    size: u64,
    a_mtime: u64,
    b_mtime: u64,
}

/// Compares folder `a` (before / original) with folder `b` (after / copy).
pub fn run(a_root: &str, b_root: &str, content: bool, p: &ScanProgress) -> Result<CompareResult, String> {
    let t = Instant::now();
    let roots = scan::normalize_file_roots(&[a_root.to_string()]);
    let a_root = roots.first().ok_or("The first folder is empty")?.clone();
    let roots = scan::normalize_file_roots(&[b_root.to_string()]);
    let b_root = roots.first().ok_or("The second folder is empty")?.clone();
    for r in [&a_root, &b_root] {
        if !std::path::Path::new(r).is_dir() {
            return Err(format!("Folder not found: {}", r));
        }
    }
    p.set_phase("Reading both folders…");
    let ((da, wa), (db, wb)) = std::thread::scope(|s| {
        let ha = s.spawn(|| read_tree(&a_root, p));
        let hb = s.spawn(|| read_tree(&b_root, p));
        (ha.join().unwrap_or_default(), hb.join().unwrap_or_default())
    });
    if p.cancelled() {
        return Err(CANCELLED.into());
    }

    let mut res = CompareResult::default();
    res.warnings.extend(wa);
    res.warnings.extend(wb);
    let now = win::filetime_now();
    let header = |root: &str, d: &[DirRecord]| SnapshotHeader {
        name: root.to_string(),
        created: now,
        machine: win::computer_name(),
        has_files: true,
        file_roots: vec![root.to_string()],
        file_count: d.iter().map(|x| x.files.len() as u64).sum(),
        dir_count: d.len() as u64,
        file_method: "folder comparison".into(),
        app_version: env!("CARGO_PKG_VERSION").into(),
        ..Default::default()
    };
    res.a = header(&a_root, &da);
    res.b = header(&b_root, &db);

    p.set_phase("Comparing…");
    let mut out: Vec<Change> = Vec::new();
    let mut pairs: Vec<Pair> = Vec::new();
    let mut moves = Moves::default();
    let (mut i, mut j) = (0, 0);
    let mut date_only = 0u64;
    while i < da.len() || j < db.len() {
        let c = if i >= da.len() {
            std::cmp::Ordering::Greater
        } else if j >= db.len() {
            std::cmp::Ordering::Less
        } else {
            path_cmp(&da[i].path, &db[j].path)
        };
        match c {
            std::cmp::Ordering::Less => {
                moves.dir(&da[i], ChangeKind::Deleted, &mut out);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                moves.dir(&db[j], ChangeKind::Added, &mut out);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                let (a, b) = (&da[i], &db[j]);
                if a.denied || b.denied {
                    res.warnings.push(format!("Could not read {}", if a.denied { a.path.clone() } else { b.path.clone() }));
                } else {
                    diff_dir_meta(a, b, &mut out);
                    let (fa, fb) = (&a.files, &b.files);
                    let (mut x, mut y) = (0, 0);
                    while x < fa.len() || y < fb.len() {
                        let c = if x >= fa.len() {
                            std::cmp::Ordering::Greater
                        } else if y >= fb.len() {
                            std::cmp::Ordering::Less
                        } else {
                            path_cmp(&fa[x].name, &fb[y].name)
                        };
                        match c {
                            std::cmp::Ordering::Less => {
                                let f = &fa[x];
                                let mut ch = Change::new("files", ChangeKind::Deleted, path_combine(&a.path, &f.name));
                                ch.summary = format!("Only in the first folder  ·  {}  ·  {}", text::size(f.size), text::filetime(f.mtime));
                                ch.old_file = Some(f.clone());
                                out.push(ch);
                                x += 1;
                            }
                            std::cmp::Ordering::Greater => {
                                let f = &fb[y];
                                let mut ch = Change::new("files", ChangeKind::Added, path_combine(&b.path, &f.name));
                                ch.summary = format!("Only in the second folder  ·  {}  ·  {}", text::size(f.size), text::filetime(f.mtime));
                                ch.new_file = Some(f.clone());
                                out.push(ch);
                                y += 1;
                            }
                            std::cmp::Ordering::Equal => {
                                let (f, g) = (&fa[x], &fb[y]);
                                let rel = path_combine(&b.path, &g.name);
                                let attr = (f.attr ^ g.attr) & ATTR_MASK != 0;
                                if f.size != g.size || attr || (!content && f.mtime != g.mtime) {
                                    let mut ch = Change::new("files", ChangeKind::Modified, rel.clone());
                                    if f.size != g.size {
                                        ch.props.push(PropDiff { name: "Size".into(), before: text::size(f.size), after: text::size(g.size) });
                                    }
                                    if f.mtime != g.mtime {
                                        ch.props.push(PropDiff {
                                            name: "Modified".into(),
                                            before: text::filetime(f.mtime),
                                            after: text::filetime(g.mtime),
                                        });
                                    }
                                    if attr {
                                        ch.props.push(PropDiff { name: "Attributes".into(), before: text::attr(f.attr), after: text::attr(g.attr) });
                                    }
                                    ch.summary = ch.props.iter().map(|d| format!("{} → {}", d.before, d.after)).collect::<Vec<_>>().join("  ·  ");
                                    ch.old_file = Some(f.clone());
                                    ch.new_file = Some(g.clone());
                                    out.push(ch);
                                } else if content {
                                    pairs.push(Pair {
                                        a: path_combine(&a_root, rel.trim_start_matches('\\')),
                                        b: path_combine(&b_root, rel.trim_start_matches('\\')),
                                        rel,
                                        size: f.size,
                                        a_mtime: f.mtime,
                                        b_mtime: g.mtime,
                                    });
                                }
                                x += 1;
                                y += 1;
                            }
                        }
                    }
                }
                i += 1;
                j += 1;
            }
        }
    }

    // Folders and files found under another name or in another folder (same contents)
    let mut n = 0;
    moves.resolve(&mut out, 0, Default::default(), p, &mut n)?;

    if content && !pairs.is_empty() {
        let total: u64 = pairs.iter().map(|x| x.size).sum();
        p.set_phase(&format!("Comparing the contents of {} ({})…", text::plural(pairs.len() as u64, "file"), text::size(total)));
        let done = AtomicU64::new(0);
        let results: Vec<(usize, Result<bool, String>)> = pairs
            .par_iter()
            .enumerate()
            .map_init(
                || (vec![0u8; 1 << 20], vec![0u8; 1 << 20]),
                |(ba, bb), (k, pr)| {
                    if p.cancelled() {
                        return (k, Ok(true));
                    }
                    let r = same_content(&pr.a, &pr.b, ba, bb, &done).map_err(|e| e.to_string());
                    p.values.store(done.load(Ordering::Relaxed) >> 20, Ordering::Relaxed);
                    (k, r)
                },
            )
            .collect();
        if p.cancelled() {
            return Err(CANCELLED.into());
        }
        for (k, r) in results {
            let pr = &pairs[k];
            match r {
                Ok(true) => {
                    if pr.a_mtime != pr.b_mtime {
                        date_only += 1;
                    }
                }
                Ok(false) => {
                    let mut ch = Change::new("files", ChangeKind::Modified, pr.rel.clone());
                    ch.props.push(PropDiff { name: "Content".into(), before: "original".into(), after: "different bytes".into() });
                    if pr.a_mtime != pr.b_mtime {
                        ch.props.push(PropDiff {
                            name: "Modified".into(),
                            before: text::filetime(pr.a_mtime),
                            after: text::filetime(pr.b_mtime),
                        });
                        ch.summary = format!("Content differs ({})", text::size(pr.size));
                    } else {
                        ch.summary = format!("Content differs although size and date are the same ({}): possibly a damaged copy", text::size(pr.size));
                        ch.add_reason("Same size and date but different content");
                    }
                    out.push(ch);
                }
                Err(e) => {
                    let mut ch = Change::new("files", ChangeKind::Modified, pr.rel.clone());
                    ch.summary = format!("Could not compare the content: {}", e);
                    out.push(ch);
                }
            }
        }
        if date_only > 0 {
            res.warnings.push(format!(
                "{} {} identical content but different dates (not listed).",
                text::plural(date_only, "file"),
                if date_only == 1 { "has" } else { "have" }
            ));
        }
    }
    for c in out.iter_mut().filter(|c| c.is_dir && c.kind != ChangeKind::Modified) {
        c.summary = text::group_summary(c);
    }
    out.sort_by(|x, y| path_cmp(&x.path, &y.path));
    res.changes = out;
    res.elapsed_ms = t.elapsed().as_millis() as u64;
    Ok(res)
}
