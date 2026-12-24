//! Independent, versioned Live format. Snapshot formats and previous reports remain readable.
use super::*;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
const MAGIC: &[u8; 8] = b"DSACT\x01\r\n";
const MAX: u64 = 512 * 1024 * 1024;
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn read(path: &Path) -> io::Result<Session> {
    let mut f = BufReader::new(File::open(path)?);
    let mut header = [0; 8];
    f.read_exact(&mut header)?;
    if &header != MAGIC {
        return Err(invalid("Unsupported Live session header"));
    }
    let mut input = lz4_flex::frame::FrameDecoder::new(f).take(MAX + 1);
    let mut s: Session = serde_json::from_reader(&mut input)?;
    if input.limit() == 0
        || s.version != 1
        || s.processes.len() > 8192
        || s.elapsed_ms > 31_536_000_000
        || s.origin_utc.checked_add(s.elapsed_ms * 10000).is_none()
    {
        return Err(invalid("Unsupported or oversized Live session"));
    }
    for p in &s.processes {
        if !p.samples.iter().map(|s| s.ms).is_sorted()
            || !p.events.iter().map(|e| e.ms).is_sorted()
            || p.samples.len() > 4096
            || p.events.len() > 8192
        {
            return Err(invalid("Invalid process history"));
        }
    }
    if let Some(traffic) = &mut s.traffic {
        traffic.stats.stopped = true;
        traffic.stats.paused = false;
        traffic.stats.active = 0;
        if traffic.flows.len() > 16384 || traffic.flows.iter().any(|f| f.bins.len() > 1024) {
            return Err(invalid("Invalid traffic history"));
        }
    }
    s.stopped = true;
    s.rebuild();
    Ok(s)
}
pub fn write(path: &Path, s: &Session) -> io::Result<()> {
    let mut w = BufWriter::new(File::create(path)?);
    match path.extension().and_then(|v| v.to_str()).unwrap_or_default().to_ascii_lowercase().as_str() {
        "json" => serde_json::to_writer(&mut w, s)?,
        "csv" => csv(&mut w, s)?,
        "html" => {
            w.write_all(b"<!doctype html><meta charset=utf-8><title>DeltaScope - Process Activity</title>")?;
            html(&mut w, s)?;
        }
        _ => {
            w.write_all(MAGIC)?;
            let mut out = lz4_flex::frame::FrameEncoder::new(&mut w);
            serde_json::to_writer(&mut out, s)?;
            out.finish().map_err(io::Error::other)?;
        }
    }
    w.flush()
}
pub fn field(s: &str) -> String {
    let protect = if s.trim_start().starts_with(['=', '+', '-', '@']) { "'" } else { "" };
    format!("\"{protect}{}\"", s.replace('"', "\"\""))
}
fn csv(w: &mut impl Write, s: &Session) -> io::Result<()> {
    writeln!(w,"\u{feff}Record,Program,Path,PID,Created FILETIME UTC,Parent PID,Elapsed ms,FILETIME UTC,Working set,Private bytes,Down bytes,Up bytes,Generic read bytes,Generic write bytes,Details JSON\r")?;
    let mut row = |kind: &str, p: &Process, ms: u64, utc: u64, n: [Option<u64>; 6], details: String| {
        let numbers = n.map(|x| x.map(|n| n.to_string()).unwrap_or_default()).join(",");
        writeln!(
            w,
            "{kind},{},{},{},{},{},{ms},{utc},{numbers},{}\r",
            field(&p.name),
            field(&p.path),
            p.id.pid,
            p.id.created,
            p.parent,
            field(&details)
        )
    };
    row(
        "Session",
        &Process::default(),
        0,
        s.origin_utc,
        [None; 6],
        serde_json::to_string(&(&s.config, &s.limitations, s.traced, s.lost, s.dropped, &s.gaps))?,
    )?;
    for p in &s.processes {
        let t = &p.totals;
        row(
            "Process",
            p,
            p.first,
            p.id.created,
            [t.peak_working, t.peak_private, Some(t.received), Some(t.sent), None, None],
            serde_json::to_string(&(&p.totals, p.exit, &p.issue, &p.signature, &p.sha256, &p.summary))?,
        )?;
        for dest in &p.destinations {
            row("Destination", p, dest.first.saturating_sub(s.origin_utc) / 10000, dest.first, [None; 6], serde_json::to_string(dest)?)?;
        }
        if let Some(traffic) = &s.traffic {
            for flow in traffic.flows.iter().filter(|flow| flow.owner == p.id) {
                row("Connection", p, flow.first.saturating_sub(s.origin_utc) / 10000, flow.first, [None; 6], serde_json::to_string(flow)?)?;
            }
        }
        for v in &p.samples {
            row(
                "Sample",
                p,
                v.ms,
                v.utc,
                [
                    v.mem.as_ref().map(|m| m.working),
                    v.mem.as_ref().map(|m| m.private),
                    Some(v.down),
                    Some(v.up),
                    v.io.as_ref().map(|i| i.read),
                    v.io.as_ref().map(|i| i.write),
                ],
                serde_json::to_string(v)?,
            )?;
        }
        for e in &p.events {
            row("Source", p, e.ms, e.utc, [None; 6], serde_json::to_string(e)?)?;
        }
        for f in &p.findings {
            row("Correlation", p, f.ms, f.utc, [None; 6], serde_json::to_string(f)?)?;
        }
        if let Some(r) = &p.regions {
            for v in &r.regions {
                row("Region", p, r.ms, s.origin_utc + r.ms * 10000, [None; 6], serde_json::to_string(v)?)?;
            }
        }
    }
    Ok(())
}
pub fn html(w: &mut impl Write, s: &Session) -> io::Result<()> {
    let (a, b) = include_str!("../../assets/activity.html").split_once("/*ACTIVITY*/").unwrap();
    w.write_all(a.as_bytes())?;
    // Escape as a stream, including any script closing tags in process or file names.
    struct Escaped<'a, W>(&'a mut W);
    impl<W: Write> Write for Escaped<'_, W> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut start = 0;
            for (i, &v) in buf.iter().enumerate() {
                if v == b'<' {
                    self.0.write_all(&buf[start..i])?;
                    self.0.write_all(b"\\u003c")?;
                    start = i + 1;
                }
            }
            self.0.write_all(&buf[start..])?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
    serde_json::to_writer(Escaped(w), s)?;
    w.write_all(b.as_bytes())
}
pub fn companion(path: &str, s: &Session) -> io::Result<()> {
    let name = Path::new(path);
    if name.extension().is_some_and(|x| x.eq_ignore_ascii_case("html")) {
        let mut w = BufWriter::new(File::options().append(true).open(name)?);
        html(&mut w, s)?;
        w.flush()
    } else {
        let mut side = path.to_owned();
        side.push_str(if path.to_lowercase().ends_with(".csv") { ".activity.csv" } else { ".activity.json" });
        write(Path::new(&side), s)
    }
}
