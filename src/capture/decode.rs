//! Parse only complete transport headers. A port number is never protocol evidence.
use super::*;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn word(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?) as usize)
}
fn long(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
#[derive(Debug, Clone)]
pub struct Frame {
    pub pair: Tuple,
    pub header: usize,
    pub end: usize,
    pub seq: u32,
    pub syn: bool,
    pub fin: bool,
}
impl Frame {
    pub fn parse(b: &[u8], link: u16) -> Option<Self> {
        let mut i = match link {
            0 | 108 => 4,
            101 => 0,
            1 => {
                let mut n = 14;
                let mut ether = word(b, 12)?;
                for _ in 0..3 {
                    if matches!(ether, 0x8100 | 0x88a8) {
                        ether = word(b, n + 2)?;
                        n += 4;
                    }
                }
                if !matches!(ether, 0x0800 | 0x86dd) {
                    return None;
                }
                n
            }
            _ => return None,
        };
        let (src, dst, proto, end) = match b.get(i)? >> 4 {
            4 => {
                let header = (b[i] & 15) as usize * 4;
                if header < 20 || word(b, i + 6)? & 0x3fff != 0 {
                    return None;
                }
                let addr = |n: usize| Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(b.get(n..n + 4)?).ok()?)));
                let result = (addr(i + 12)?, addr(i + 16)?, b[i + 9], i + word(b, i + 2)?);
                i += header;
                result
            }
            6 => {
                let addr = |n: usize| Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b.get(n..n + 16)?).ok()?)).to_canonical());
                let (src, dst) = (addr(i + 8)?, addr(i + 24)?);
                let end = i + 40 + word(b, i + 4)?;
                let mut next = b[i + 6];
                i += 40;
                for _ in 0..8 {
                    let n = match next {
                        0 | 43 | 60 => (*b.get(i + 1)? as usize + 1) * 8,
                        51 => (*b.get(i + 1)? as usize + 2) * 4,
                        _ => break,
                    };
                    next = b[i];
                    i += n;
                }
                (src, dst, next, end)
            }
            _ => return None,
        };
        let pair = Tuple { local: (src, word(b, i)? as u16).into(), remote: (dst, word(b, i + 2)? as u16).into(), udp: proto == 17 };
        let (header, seq, syn, fin) = match proto {
            6 => {
                let n = (*b.get(i + 12)? >> 4) as usize * 4;
                if n < 20 {
                    return None;
                }
                let flags = *b.get(i + 13)?;
                (i + n, long(b, i + 4)?, flags & 2 != 0 && flags & 16 == 0, flags & 5 != 0)
            }
            17 if word(b, i + 4)? == end.checked_sub(i)? => (i + 8, 0, false, false),
            _ => return None,
        };
        if header > b.len() || header > end {
            return None;
        }
        Some(Self { pair, header, end, seq, syn, fin })
    }
}
/// Non-overlapping half-open intervals in unwrapped sequence space. Holes can be
/// filled by late segments. Retransmitted portions of partial overlaps count once.
#[derive(Default)]
pub struct Segments {
    ranges: BTreeMap<i64, i64>,
    reference: Option<i64>,
    pub saturated: bool,
}
impl Segments {
    pub fn insert(&mut self, seq: u32, n: u64) -> Option<u64> {
        if self.saturated {
            return None;
        }
        if n == 0 {
            return Some(0);
        }
        let base = self.reference.unwrap_or(seq as i64);
        let mut start = base + seq.wrapping_sub(base as u32) as i32 as i64;
        let mut end = start + n as i64;
        self.reference = Some(base.max(end));
        if let Some((&a, &b)) = self.ranges.range(..=start).next_back() {
            if b >= start {
                start = a;
            }
        }
        let mut old = 0;
        while let Some((&a, &b)) = self.ranges.range(start..=end).next() {
            old += b - a;
            end = end.max(b);
            self.ranges.remove(&a);
        }
        if self.ranges.len() >= 1024 {
            self.saturated = true;
            return None;
        }
        self.ranges.insert(start, end);
        Some((end - start - old) as u64)
    }
    pub fn gaps(&self) -> usize {
        self.ranges.len().saturating_sub(1)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Facts {
    pub protocol: String,
    pub visibility: String,
    pub dns: Vec<(u64, String)>,
    pub tls: Option<String>,
    pub server_name: Option<String>,
    pub certificate_sha256: Option<String>,
    pub http_status: Option<u16>,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
    pub observed_http_body: Option<u64>,
}
impl Facts {
    pub fn observe(&mut self, p: &[u8], udp: bool, utc: u64) {
        if p.is_empty() {
            return;
        }
        let dns = if udp {
            Some(p)
        } else if word(p, 0) == Some(p.len().saturating_sub(2)) {
            p.get(2..)
        } else {
            None
        };
        if let Some(message) = dns.and_then(dns_message) {
            self.protocol = "DNS".into();
            self.visibility = "Unencrypted".into();
            if self.dns.len() < 64 {
                self.dns.push((utc, message));
            }
            return;
        }
        if udp {
            // Long headers for QUIC v1 and v2 have fixed/header bits and two length-prefixed connection IDs.
            if p.len() >= 12 && p[0] & 0xc0 == 0xc0 && matches!(long(p, 1), Some(1 | 0x6b3343cf)) {
                let n = p[5] as usize;
                if n <= 20 && p.get(6 + n).is_some_and(|&len| len <= 20 && 7 + n + (len as usize) < p.len()) {
                    self.protocol = "QUIC (long header)".into();
                    self.visibility = "Encrypted".into();
                }
            }
            return;
        }
        if p.len() >= 6 && (20..=23).contains(&p[0]) && p[1] == 3 && p[2] <= 4 && word(p, 3).is_some_and(|n| (1..=18432).contains(&n)) {
            self.protocol = "TLS".into();
            if p[0] == 23 {
                self.visibility = "Encrypted records".into();
            }
            if self.tls.is_none() {
                self.tls = Some(format!("Record 3.{} (negotiated version unknown)", p[2]));
            }
            if p[0] == 22 {
                self.hello(&p[5..]);
            }
            return;
        }
        if !p.starts_with(b"HTTP/1.") {
            return;
        }
        let Some(end) = p.windows(4).position(|w| w == b"\r\n\r\n") else { return };
        let Ok(headers) = std::str::from_utf8(&p[..end]) else { return };
        let Some(status) = headers.split_ascii_whitespace().nth(1).and_then(|v| v.parse::<u16>().ok()).filter(|v| (100..600).contains(v))
        else {
            return;
        };
        self.protocol = "HTTP".into();
        self.visibility = "Unencrypted".into();
        self.http_status = Some(status);
        self.content_type = None;
        self.content_length = None;
        self.observed_http_body = None;
        let mut chunked = false;
        for line in headers.lines().skip(1) {
            let Some((name, v)) = line.split_once(':') else { continue };
            if name.eq_ignore_ascii_case("content-type") {
                let mime = v.split(';').next().unwrap_or("").trim();
                if mime.len() < 128 && mime.contains('/') && mime.bytes().all(|c| c.is_ascii_alphanumeric() || b"/.+-_".contains(&c)) {
                    self.content_type = Some(mime.into());
                }
            } else if name.eq_ignore_ascii_case("content-length") {
                self.content_length = v.trim().parse().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                chunked = true;
            }
        }
        if !chunked {
            self.observed_http_body = self.content_length.map(|n| n.min((p.len() - end - 4) as u64));
        }
    }
    fn hello(&mut self, b: &[u8]) -> Option<()> {
        if *b.first()? == 11 {
            use sha2::{Digest, Sha256};
            let n = long(b, 6)? as usize & 0xffffff;
            let cert = b.get(10..10 + n)?;
            if cert.starts_with(&[0x30, 0x82]) && word(cert, 2)? + 4 == n {
                self.certificate_sha256 = Some(Sha256::digest(cert).iter().map(|b| format!("{b:02x}")).collect());
            }
            return Some(());
        }
        let client = b[0] == 1;
        if !client && b[0] != 2 {
            return None;
        }
        let mut pos = 39 + *b.get(38)? as usize;
        if client {
            pos += 2 + word(b, pos)?;
            pos += 1 + *b.get(pos)? as usize;
        } else {
            pos += 3;
        }
        let end = pos + 2 + word(b, pos)?;
        pos += 2;
        while pos + 4 <= end {
            let kind = word(b, pos)?;
            let len = word(b, pos + 2)?;
            pos += 4;
            if pos + len > end {
                return None;
            }
            let v = b.get(pos..pos + len)?;
            pos += len;
            if kind == 0 && client && *v.get(2)? == 0 {
                let name = std::str::from_utf8(v.get(5..5 + word(v, 3)?)?).ok()?;
                if hostname(name) {
                    self.server_name = Some(name.into());
                }
            }
            if kind == 43 && !client && len == 2 {
                self.tls = Some(match word(v, 0)? {
                    0x304 => "TLS 1.3".into(),
                    0x303 => "TLS 1.2".into(),
                    other => format!("Negotiated 0x{other:X}"),
                });
            }
        }
        Some(())
    }
}
fn hostname(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"-._".contains(&c))
}
fn dns_message(b: &[u8]) -> Option<String> {
    if word(b, 4)? != 1 || b[2] & 0x78 != 0 || b[3] & 0x40 != 0 {
        return None;
    }
    let mut pos = 12;
    let mut name = String::new();
    loop {
        let n = *b.get(pos)? as usize;
        pos += 1;
        if n == 0 {
            break;
        }
        if n > 63 || name.len() + n > 253 {
            return None;
        }
        if !name.is_empty() {
            name.push('.')
        }
        name.push_str(std::str::from_utf8(b.get(pos..pos + n)?).ok()?);
        pos += n;
    }
    if !hostname(&name) || word(b, pos + 2)? != 1 {
        return None;
    }
    let typ = word(b, pos)?;
    pos += 4;
    if b[2] & 128 == 0 {
        return Some(format!("Query {name} (type {typ})"));
    }
    let mut r = format!("Response {name} (status {})", b[3] & 15);
    for _ in 0..word(b, 6)?.min(16) {
        if b.get(pos)? & 0xc0 != 0xc0 {
            break;
        }
        let t = word(b, pos + 2)?;
        let n = word(b, pos + 10)?;
        pos += 12;
        let addr = b.get(pos..pos + n)?;
        pos += n;
        if t == 1 && n == 4 {
            r.push_str(&format!(" {}", Ipv4Addr::from(<[u8; 4]>::try_from(addr).ok()?)))
        }
        if t == 28 && n == 16 {
            r.push_str(&format!(" {}", Ipv6Addr::from(<[u8; 16]>::try_from(addr).ok()?)))
        }
    }
    Some(r)
}
