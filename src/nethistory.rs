//! The network activity of each day, as the background watch records it: which program talked to
//! which host, how many connections and bytes, from when to when ("Network <day>.csv" in the
//! background log). And the list of the programs that used the network before, to tell when one
//! does it for the first time.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::netwatch::NetWatch;
use crate::{settings, win};

/// How often the day's file is written again.
pub const WRITE_EVERY: Duration = Duration::from_secs(60);
/// Without a list of the programs seen before, the first minutes make it: no alert then.
const LEARNING: Duration = Duration::from_secs(600);
/// Days of network logs kept.
const DAYS_KEPT: usize = 30;
const PREFIX: &str = "Network ";
const KNOWN_FILE: &str = "Programs seen on the network.txt";
const HEADER: &str = "\u{feff}\"Program\",\"Host\",\"Address\",\"Port\",\"Protocol\",\"Direction\",\"First seen\",\"Last seen\",\"Connections\",\"Sent\",\"Received\"\r\n";

/// A program and a host it talked to, on one day.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Row {
    pub program: String,
    /// Its name when known, else its address
    pub host: String,
    pub address: String,
    pub port: u16,
    /// "TCP" or "UDP"
    pub proto: String,
    /// The host connected to this PC
    pub incoming: bool,
    /// Local times, "2026-12-18 09:41:07": they sort as text
    pub first: String,
    pub last: String,
    pub connections: u64,
    /// Bytes (counted as administrator only)
    pub sent: u64,
    pub received: u64,
}

type Key = (String, String, u16, String, bool);

impl Row {
    fn key(&self) -> Key {
        (self.program.to_uppercase(), self.address.clone(), self.port, self.proto.clone(), self.incoming)
    }

    /// Adds what another part of the day saw.
    fn merge(&mut self, o: &Row) {
        if self.first.is_empty() || (!o.first.is_empty() && o.first < self.first) {
            self.first = o.first.clone();
        }
        if o.last > self.last {
            self.last = o.last.clone();
        }
        if self.host == self.address && o.host != o.address {
            self.host = o.host.clone();
        }
        self.connections += o.connections;
        self.sent += o.sent;
        self.received += o.received;
    }
}

/// A program that used the network for the first time.
#[derive(Clone, Debug, PartialEq)]
pub struct FirstUse {
    pub time: u64,
    pub program: String,
    /// "www.example.com:443", "1.2.3.4:443"
    pub host: String,
    pub incoming: bool,
}

/// The network history the background watch keeps.
pub struct History {
    dir: PathBuf,
    day: String,
    /// The day's lines written before this watch started (or before the day began)
    saved: BTreeMap<Key, Row>,
    /// What the watch had counted when the day began: (connections, sent, received)
    baseline: HashMap<Key, (u64, u64, u64)>,
    /// The watch's activity before that is yesterday's
    day_start: u64,
    known: HashSet<String>,
    /// No list yet: programs are learnt silently until then
    learning_until: Option<Instant>,
    seq: u64,
    written: Option<Instant>,
}

fn day_of(ft: u64) -> String {
    win::format_filetime(ft).get(..10).unwrap_or("today").to_string()
}

impl History {
    /// The history kept in `dir` (the background log).
    pub fn new(dir: &Path) -> History {
        let now = win::filetime_now();
        let day = day_of(now);
        let known_path = dir.join(KNOWN_FILE);
        let known: HashSet<String> = fs::read_to_string(&known_path)
            .map(|t| t.lines().filter_map(|l| l.split_once('\t')).map(|(_, p)| p.trim().to_uppercase()).filter(|p| !p.is_empty()).collect())
            .unwrap_or_default();
        let learning_until = (!known_path.exists()).then(|| Instant::now() + LEARNING);
        let saved = read_day(dir, &day).into_iter().map(|r| (r.key(), r)).collect();
        History { dir: dir.to_path_buf(), day, saved, baseline: HashMap::new(), day_start: 0, known, learning_until, seq: 0, written: None }
    }

    /// Every second: the programs that used the network for the first time (none while
    /// learning), and the day's file, written every minute and when the day ends.
    pub fn tick(&mut self, net: &NetWatch) -> Vec<FirstUse> {
        let now = win::filetime_now();
        let today = day_of(now);
        if today != self.day {
            self.write(net);
            self.baseline = current(net, 0).into_iter().map(|(k, r)| (k, (r.connections, r.sent, r.received))).collect();
            self.saved = BTreeMap::new();
            self.day = today;
            self.day_start = now;
            self.written = None;
            prune(&self.dir);
        }
        let learning = self.learning_until.is_some_and(|t| Instant::now() < t);
        if self.learning_until.is_some() && !learning {
            self.learning_until = None;
        }
        let (news, next) = net.news_since(self.seq);
        self.seq = next;
        let mut out = Vec::new();
        let mut learnt = Vec::new();
        for n in news {
            if n.local || n.image.is_empty() || n.image.starts_with("process ") {
                continue;
            }
            let key = n.image.to_uppercase();
            if !self.known.insert(key) {
                continue;
            }
            learnt.push(n.image.clone());
            // Open before the watch started: not a first time
            if !learning && !n.already {
                let host = match &n.name {
                    Some(name) => format!("{}:{}", name, n.port),
                    None => crate::netwatch::endpoint(n.addr, n.port),
                };
                out.push(FirstUse { time: n.time, program: n.image.clone(), host, incoming: n.incoming });
            }
        }
        if !learnt.is_empty() {
            self.remember(&learnt, now);
        }
        if self.written.is_none_or(|t| t.elapsed() >= WRITE_EVERY) {
            self.write(net);
        }
        out
    }

    fn remember(&self, programs: &[String], now: u64) {
        let _ = fs::create_dir_all(&self.dir);
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(self.dir.join(KNOWN_FILE)) {
            let when = win::format_filetime(now);
            let text: String = programs.iter().map(|p| format!("{}\t{}\r\n", when, p)).collect();
            let _ = f.write_all(text.as_bytes());
        }
    }

    /// The day's lines: those saved before, and what this watch saw since the day began.
    pub fn rows(&self, net: &NetWatch) -> Vec<Row> {
        let mut all = self.saved.clone();
        for (k, mut r) in current(net, self.day_start) {
            if let Some(&(c, s, rc)) = self.baseline.get(&k) {
                r.connections = r.connections.saturating_sub(c);
                r.sent = r.sent.saturating_sub(s);
                r.received = r.received.saturating_sub(rc);
            }
            match all.get_mut(&k) {
                Some(old) => old.merge(&r),
                None => {
                    all.insert(k, r);
                }
            }
        }
        all.into_values().collect()
    }

    /// Writes the day's file again.
    pub fn write(&mut self, net: &NetWatch) {
        self.written = Some(Instant::now());
        let rows = self.rows(net);
        if rows.is_empty() {
            return;
        }
        let _ = fs::create_dir_all(&self.dir);
        let path = day_file(&self.dir, &self.day);
        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, to_csv(&rows)).is_ok() {
            let _ = fs::rename(&tmp, &path);
        }
    }
}

/// What the watch counted per program and host, with the activity before `since` left out.
fn current(net: &NetWatch, since: u64) -> BTreeMap<Key, Row> {
    let mut out = BTreeMap::new();
    for s in net.summaries(false, "") {
        let Some(d) = net.detail(&s.image, false) else { continue };
        for p in d.peers {
            if p.local || p.last < since {
                continue;
            }
            let address = p.addr.to_string();
            let r = Row {
                program: s.image.clone(),
                host: p.name.unwrap_or_else(|| address.clone()),
                address,
                port: p.port,
                proto: p.proto.label().to_string(),
                incoming: p.incoming,
                first: win::format_filetime(p.first.max(since)),
                last: win::format_filetime(p.last),
                connections: p.connections as u64,
                sent: p.sent,
                received: p.received,
            };
            out.insert(r.key(), r);
        }
    }
    out
}

/// Where the background watch keeps its logs, the network ones among them.
pub fn dir() -> PathBuf {
    settings::data_dir().join("Background log")
}

pub fn day_file(dir: &Path, day: &str) -> PathBuf {
    dir.join(format!("{}{}.csv", PREFIX, day))
}

/// The days that have a network file, the most recent first.
pub fn days(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().to_string();
                    n.strip_prefix(PREFIX).and_then(|d| d.strip_suffix(".csv")).filter(|d| d.len() == 10).map(String::from)
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort_by(|a, b| b.cmp(a));
    v
}

fn prune(dir: &Path) {
    for d in days(dir).into_iter().skip(DAYS_KEPT) {
        let _ = fs::remove_file(day_file(dir, &d));
    }
}

/// The programs seen on the network, with when they were first seen: (time, program).
pub fn known_programs(dir: &Path) -> Vec<(String, String)> {
    fs::read_to_string(dir.join(KNOWN_FILE))
        .map(|t| t.lines().filter_map(|l| l.split_once('\t')).map(|(a, b)| (a.to_string(), b.trim().to_string())).collect())
        .unwrap_or_default()
}

fn to_csv(rows: &[Row]) -> String {
    let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
    let mut t = String::from(HEADER);
    for r in rows {
        t.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\r\n",
            q(&r.program),
            q(&r.host),
            q(&r.address),
            r.port,
            q(&r.proto),
            q(if r.incoming { "incoming" } else { "outgoing" }),
            q(&r.first),
            q(&r.last),
            r.connections,
            r.sent,
            r.received
        ));
    }
    t
}

/// The fields of a CSV line (quotes doubled inside quoted fields).
fn fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// The lines of a day.
pub fn read_day(dir: &Path, day: &str) -> Vec<Row> {
    let Ok(t) = fs::read_to_string(day_file(dir, day)) else { return Vec::new() };
    t.lines()
        .skip(1)
        .filter_map(|l| {
            let f = fields(l);
            (f.len() >= 11).then(|| Row {
                program: f[0].clone(),
                host: f[1].clone(),
                address: f[2].clone(),
                port: f[3].parse().unwrap_or(0),
                proto: f[4].clone(),
                incoming: f[5] == "incoming",
                first: f[6].clone(),
                last: f[7].clone(),
                connections: f[8].parse().unwrap_or(0),
                sent: f[9].parse().unwrap_or(0),
                received: f[10].parse().unwrap_or(0),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netwatch::Source;
    use std::net::IpAddr;

    fn watch() -> std::sync::Arc<NetWatch> {
        let net = NetWatch::new(Source::Polling);
        net.set_local(&["192.168.1.10".parse().unwrap()]);
        net
    }

    fn connect(net: &NetWatch, image: &str, to: &str, port: u16, time: u64) {
        let me: IpAddr = "192.168.1.10".parse().unwrap();
        net.connection(100, image, (me, 50000), (to.parse().unwrap(), port), false, time);
    }

    #[test]
    fn days_are_written_and_read_back() {
        let dir = std::env::temp_dir().join(format!("deltascope-nethistory-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let now = win::filetime_now();
        let net = watch();
        let mut h = History::new(&dir);
        // No list yet: the first programs are learnt silently
        assert!(h.learning_until.is_some());
        connect(&net, r"C:\Apps\old.exe", "1.2.3.4", 443, now);
        assert!(h.tick(&net).is_empty());
        assert!(known_programs(&dir).iter().any(|(_, p)| p == r"C:\Apps\old.exe"));
        // Then a new program is told, once; a known one is not, nor this PC talking to itself
        h.learning_until = None;
        connect(&net, r"C:\Apps\new.exe", "5.6.7.8", 80, now);
        connect(&net, r"C:\Apps\new.exe", "5.6.7.9", 80, now);
        connect(&net, r"C:\Apps\old.exe", "9.9.9.9", 443, now);
        connect(&net, r"C:\Apps\self.exe", "192.168.1.10", 8080, now);
        let first = h.tick(&net);
        assert_eq!(first.len(), 1, "{:?}", first);
        assert_eq!(first[0].program, r"C:\Apps\new.exe");
        assert_eq!(first[0].host, "5.6.7.8:80");
        assert!(h.tick(&net).is_empty());

        // The day's file has one line per program and host; a new watch the same day adds to it
        h.write(&net);
        let rows = read_day(&dir, &h.day);
        assert_eq!(rows.len(), 4, "{:?}", rows);
        assert!(rows.iter().all(|r| r.connections == 1 && r.proto == "TCP" && !r.incoming));
        let h2 = History::new(&dir);
        let net2 = watch();
        connect(&net2, r"C:\Apps\old.exe", "1.2.3.4", 443, now);
        let rows = h2.rows(&net2);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows.iter().find(|r| r.address == "1.2.3.4").unwrap().connections, 2);
        assert!(days(&dir).contains(&h.day));
        // A program name with a comma and quotes survives
        let odd = Row { program: r#"C:\a, "b"\c.exe"#.into(), host: "h".into(), ..Default::default() };
        assert_eq!(fields(to_csv(std::slice::from_ref(&odd)).lines().nth(1).unwrap())[0], odd.program);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A later lookup of another site at the same address does not rename the day's lines.
    #[test]
    fn lines_keep_the_name_of_their_time() {
        let dir = std::env::temp_dir().join(format!("deltascope-nethistory-names-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let now = win::filetime_now();
        let net = watch();
        let mut h = History::new(&dir);
        net.names_found("tool.example", "188.114.97.6;");
        connect(&net, r"D:\tool.exe", "188.114.97.6", 443, now);
        h.write(&net);
        net.names_found("ads.example", "188.114.97.6;");
        connect(&net, r"D:\tool.exe", "188.114.97.6", 443, now);
        connect(&net, r"C:\Browser\browser.exe", "188.114.97.6", 443, now);
        h.write(&net);
        let rows = read_day(&dir, &h.day);
        let host_of = |program: &str| rows.iter().find(|r| r.program == program).map(|r| r.host.clone());
        assert_eq!(host_of(r"D:\tool.exe").as_deref(), Some("tool.example"), "{:?}", rows);
        assert_eq!(host_of(r"C:\Browser\browser.exe").as_deref(), Some("ads.example"));
        let _ = fs::remove_dir_all(&dir);
    }
}
