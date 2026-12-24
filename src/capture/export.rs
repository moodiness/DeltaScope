//! Scoped export. The packet whitelist is built from frozen flow IDs. The anonymized
//! path writes only aggregate measures, with no free text, raw addresses or process IDs.
use super::*;
use crate::activity::export::field;
use serde_json::json;
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufWriter, Write};
#[derive(Clone, Debug, Default)]
pub struct Scope {
    pub process: Option<Id>,
    pub children: bool,
    pub connection: Option<u64>,
    pub remote: Option<std::net::IpAddr>,
    pub range: Option<(u64, u64)>,
    pub anonymize: bool,
}
impl Scope {
    pub fn matches(&self, s: &Session, f: &Flow) -> bool {
        self.connection.is_none_or(|id| f.id == id)
            && self.remote.is_none_or(|ip| f.pair.remote.ip() == ip)
            && self.process.is_none_or(|id| s.selected(f.owner, &[id], &[], self.children))
            && self.range.is_none_or(|(a, b)| f.first <= b && f.last >= a)
    }
}
fn json_file(path: PathBuf, value: &impl Serialize) -> io::Result<()> {
    let mut w = BufWriter::new(File::create_new(path)?);
    serde_json::to_writer(&mut w, value)?;
    w.flush()
}
pub fn bundle(s: &Session, r: &Report, scope: &Scope, base: &Path) -> io::Result<PathBuf> {
    if !r.stats.stopped {
        return Err(io::Error::other("Stop capture before exporting"));
    }
    if base.to_string_lossy().starts_with(r"\\") {
        return Err(io::Error::other("Select a local folder"));
    }
    let stamp = win::format_filetime_compact(win::filetime_now());
    let flows: Vec<_> = r.flows.iter().filter(|f| scope.matches(s, f)).collect();
    if flows.is_empty() {
        return Err(io::Error::other("No matching traffic"));
    }
    let dir = base.join(format!("DeltaScope_{}_{stamp}", if scope.anonymize { "anonymous" } else { "capture" }));
    pcapng::private_folder(&dir)?;
    if scope.anonymize {
        let rows: Vec<_> = flows
            .iter()
            .map(|f| {
                json!({"transport":f.pair.protocol(),"sent":f.sent,"received":f.received,
            "captured":f.captured,"packets":f.packets(),"unique_tcp":f.unique,"repeated":f.retransmitted,
            "confidence":f.confidence,"truncated":f.truncated})
            })
            .collect();
        json_file(dir.join("anonymous.json"), &rows)?;
        return Ok(dir);
    }
    let ids: HashSet<_> = flows.iter().map(|f| f.id).collect();
    let owners: HashSet<_> = flows.iter().map(|f| f.owner).collect();
    let times = |utc| scope.range.is_none_or(|(a, b)| (a..=b).contains(&utc));
    let mut exported = None;
    if !r.parts.is_empty() {
        let name = if let Some(p) = scope.process.and_then(|id| s.get(id)).filter(|_| !scope.children) {
            let stem: String = p.name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(50).collect();
            format!("{}_{}_{}.pcapng", stem, p.id.pid, stamp)
        } else {
            "session.pcapng".into()
        };
        let n = pcapng::subset(&r.parts, &dir.join(name), |id, utc| ids.contains(&id) && times(utc))?;
        exported = Some(n);
    }
    let processes: Vec<_> = s
        .processes
        .iter()
        .filter(|p| owners.contains(&p.id))
        .map(|p| {
            json!({
                "id":p.id,"parent_pid":p.parent,"name":p.name,"path":p.path,"sha256":p.sha256,"signature":p.signature,
                "exit_utc":p.exit,"creation_known":!p.provisional,"observed_peak_private":p.totals.peak_private,
                "observed_file_writes":p.totals.written,"temporary":p.totals.temporary
            })
        })
        .collect();
    let correlations: Vec<_> =
        s.processes.iter().filter(|p| owners.contains(&p.id)).flat_map(|p| &p.findings).filter(|c| times(c.utc)).collect();
    json_file(dir.join("processes.json"), &processes)?;
    json_file(dir.join("correlations.json"), &correlations)?;
    json_file(
        dir.join("capture_stats.json"),
        &json!({"session":r.stats,"exported_packets":exported,"scope_utc":scope.range,
        "etw_lost":s.lost,"dropped_events":s.dropped,"limitations":s.limitations}),
    )?;
    // A clipped interval must never expose another interval's DNS or application fields.
    let mut selected = Vec::new();
    for f in flows {
        let mut v = f.clone();
        if let Some((a, b)) = scope.range {
            v.first = v.first.max(a);
            v.last = v.last.min(b);
            v.ended = v.ended.filter(|&when| times(when));
            if f.first < a {
                v.incoming = None;
            }
            v.facts =
                Facts { protocol: v.pair.protocol().into(), visibility: "Range export • metadata omitted".into(), ..Default::default() };
            v.bins.retain(|bin| times(s.origin_utc.saturating_add(bin.ms.saturating_mul(10000))));
            v.sent = v.bins.iter().map(|b| b.sent).sum();
            v.received = v.bins.iter().map(|b| b.received).sum();
            v.unique = v.bins.iter().map(|b| b.unique).sum();
            v.retransmitted = v.bins.iter().map(|b| b.retransmitted).sum();
        }
        selected.push(v)
    }
    let mut csv = BufWriter::new(File::create_new(dir.join("connections.csv"))?);
    writeln!(csv,"Flow,PID,Creation UTC,Program,Interface,Transport,Local,Remote,Origin,Sent,Received,First UTC,Last UTC,Confidence,Unique TCP,Repeated TCP,Direction,Close UTC\r")?;
    for f in &selected {
        writeln!(
            csv,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{:?},{},{},{},{}\r",
            f.id,
            f.owner.pid,
            f.owner.created,
            field(&f.program),
            field(&f.interface),
            f.pair.protocol(),
            f.pair.local,
            f.pair.remote,
            f.origin,
            f.sent,
            f.received,
            f.first,
            f.last,
            f.confidence,
            f.unique,
            f.retransmitted,
            match f.incoming {
                Some(true) => "Inbound",
                Some(false) => "Outbound",
                None => "Unknown",
            },
            f.ended.map(|x| x.to_string()).unwrap_or_default()
        )?;
    }
    csv.flush()?;
    json_file(
        dir.join("session.json"),
        &json!({"version":1,"origin_filetime_utc":s.origin_utc,"mode":r.options.mode,"connections":selected,
        "notes":"Frame bytes include overhead. Repeated TCP sequence space is counted once. Times are FILETIME UTC. Ranged volumes use retained time buckets; packet counters and quality describe the source connection. PCAPNG time filtering uses exact packet timestamps."}),
    )?;
    Ok(dir)
}
