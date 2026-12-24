//! Foreground-only capture controls. Consent and targets are reset for each watch.
use super::activity_view::{bytes, time};
use crate::{
    activity::{Id, Process, Session, Shared},
    capture::{self, export::Scope, Capture, Interface, Mode, Options, Report},
    text, win,
};
use eframe::egui::{self, Color32, RichText};
use std::collections::BTreeMap;
use std::thread;

#[derive(Default)]
pub struct Traffic {
    pub capture: Option<Capture>,
    enabled: bool,
    options: Options,
    paths: String,
    interfaces: Vec<Interface>,
    issues: Vec<String>,
    lookup: Option<thread::JoinHandle<(Vec<Interface>, Vec<String>)>>,
    export: Option<thread::JoinHandle<Result<String, String>>>,
    message: String,
    search: String,
    addresses: [String; 4],
    pub jump: Option<Id>,
    connection: Option<u64>,
    target_find: String,
    full: bool,
}
impl Traffic {
    pub fn label(&self) -> Option<&'static str> {
        if self.capture.as_ref().is_some_and(Capture::active) {
            Some(if self.full { "● FULL CAPTURE" } else { "● Capturing" })
        } else {
            None
        }
    }
    pub fn select(&mut self, id: Id) {
        if !self.options.targets.contains(&id) {
            self.options.targets.push(id);
        }
    }
    pub fn poll(&mut self) {
        if self.lookup.as_ref().is_some_and(|t| t.is_finished()) {
            match self.lookup.take().unwrap().join() {
                Ok((list, issues)) => {
                    self.interfaces = list;
                    self.issues = issues;
                }
                Err(_) => self.message = "Packet provider enumeration failed".into(),
            }
        }
        if self.export.as_ref().is_some_and(|t| t.is_finished()) {
            self.message = self.export.take().unwrap().join().unwrap_or_else(|_| Err("Export failed".into())).unwrap_or_else(|e| e);
        }
    }
    pub fn badge(&self, ui: &mut egui::Ui) {
        if let Some(label) = self.label() {
            ui.colored_label(Color32::from_rgb(225, 74, 60), RichText::new(label).strong());
            if let Some(c) = &self.capture {
                if let Ok(r) = c.report.try_lock() {
                    Self::statistics(ui, &r);
                }
                if ui.small_button("Stop capture").clicked() {
                    c.request_stop();
                }
            }
        }
    }
    fn save(&mut self, session: &Shared, scope: Scope) {
        let session = session.clone();
        let data = self.capture.as_ref().map(|c| c.report.clone());
        self.export = Some(thread::spawn(move || {
            let Some(folder) = rfd::FileDialog::new().set_title("Local parent folder for a private traffic export").pick_folder() else {
                return Ok(String::new());
            };
            let s = session.lock().unwrap().clone();
            let report = data.as_ref().map(|r| r.lock().unwrap().clone());
            let r = report.as_ref().or(s.traffic.as_ref()).ok_or("Traffic unavailable")?;
            capture::export::bundle(&s, r, &scope, &folder).map(|p| format!("Saved • {}", p.display())).map_err(|e| e.to_string())
        }));
    }
    fn refresh(&mut self) {
        if self.lookup.is_none() {
            self.lookup = Some(thread::spawn(capture::interfaces));
        }
    }
    fn start(&mut self, session: &Shared) -> Result<(), String> {
        let mut o = self.options.clone();
        o.paths = self.paths.split(';').map(|s| s.trim().trim_matches('"').to_owned()).filter(|s| !s.is_empty()).collect();
        if o.paths.iter().any(|s| !std::path::Path::new(s).is_absolute()) {
            return Err("Use complete executable paths".into());
        }
        let parse_ip = |s: &str| if s.trim().is_empty() { Ok(None) } else { s.trim().parse().map(Some).map_err(|_| "Invalid IP address") };
        let parse_port = |s: &str| if s.trim().is_empty() { Ok(None) } else { s.trim().parse().map(Some).map_err(|_| "Invalid port") };
        o.filter.local = parse_ip(&self.addresses[0])?;
        o.filter.remote = parse_ip(&self.addresses[1])?;
        o.filter.local_port = parse_port(&self.addresses[2])?;
        o.filter.remote_port = parse_port(&self.addresses[3])?;
        if o.mode == Mode::Metadata {
            o.interface = None;
        }
        self.capture = Some(Capture::start(session.clone(), o)?);
        self.full = self.options.mode == Mode::Full;
        self.options.consent = false;
        self.message.clear();
        Ok(())
    }
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        s: &Session,
        session: &Shared,
        running: bool,
        selected: Option<Id>,
        range: Option<(u64, u64)>,
    ) {
        let active = self.label().is_some();
        let data = self.capture.as_ref().map(|c| c.report.clone());
        let guard = data.as_ref().and_then(|d| d.try_lock().ok());
        let report = guard.as_deref().or(s.traffic.as_ref());
        egui::ScrollArea::vertical().id_salt("packet-pane").auto_shrink([false, false]).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading("Packet Capture");
                if ui.add_enabled(!active && running, egui::Checkbox::new(&mut self.enabled, "Enable packet capture")).changed()
                    && self.enabled
                {
                    self.refresh();
                }
                if active {
                    if let Some(c) = &self.capture {
                        if ui.button(if report.is_some_and(|r| r.stats.paused) { "Resume" } else { "Pause capture" }).clicked() {
                            c.toggle();
                        }
                        if ui.button("Stop capture").clicked() {
                            c.request_stop();
                        }
                    }
                }
                if let Some(folder) = report.and_then(|r| r.dir.as_ref()) {
                    if ui.button("Open capture folder").clicked() {
                        let _ = super::open_file(&folder.to_string_lossy());
                    }
                }
            });
            if !running {
                ui.weak("Start watching for a new foreground capture. Saved sessions contain metadata only.");
            }
            if !self.enabled && !active {
                ui.label("Off by default. Choose a process or an executable before launch. Only matching local traffic can be saved.");
                ui.separator();
                ui.label("1. Enable capture and choose metadata, headers or full packets.");
                ui.label("2. Select a process tree or enter exact paths. Choose a source for raw packets.");
                ui.label("3. Start capture before the transfer, then stop to export.");
                ui.weak("For localhost, Pktmon may report no packets. Use Npcap Loopback when available.");
                ui.weak("Metadata uses Windows events. Packet files require the Pktmon streaming API or an existing Npcap installation.");
            }
            if self.enabled && !active && running {
                self.setup(ui, s, session, selected);
            }
            if let Some(r) = report {
                ui.separator();
                if !active {
                    Self::statistics(ui, r);
                }
                self.results(ui, s, session, r, range);
            }
            self.status(ui);
        });
    }
    fn setup(&mut self, ui: &mut egui::Ui, s: &Session, session: &Shared, selected: Option<Id>) {
        ui.horizontal_wrapped(|ui| {
            for (mode, label) in [(Mode::Metadata, "Metadata only"), (Mode::Headers, "Packet headers"), (Mode::Full, "Full packets")] {
                if ui.selectable_value(&mut self.options.mode, mode, label).changed() {
                    self.options.consent = false;
                }
            }
            if self.options.mode != Mode::Metadata {
                egui::ComboBox::from_id_salt("capture-interface")
                    .selected_text(
                        self.options
                            .interface
                            .as_ref()
                            .map(|i| format!("{} • {}", i.engine, i.name))
                            .unwrap_or_else(|| "Select network interface".into()),
                    )
                    .width(270.)
                    .show_ui(ui, |ui| {
                        for (i, v) in self.interfaces.iter().enumerate() {
                            ui.selectable_value(
                                &mut self.options.interface,
                                Some(v.clone()),
                                format!("{} • {} • {}", v.engine, i + 1, v.name),
                            )
                            .on_hover_text(&v.key);
                        }
                    });
                if ui.button("Refresh").clicked() {
                    self.refresh();
                }
                if self.lookup.is_some() {
                    ui.spinner();
                }
            }
        });
        match self.options.mode {
            Mode::Full => {
                let warning =
                    "Full packets can expose passwords, cookies and tokens. Keep files private. Encrypted traffic stays encrypted.";
                ui.colored_label(ui.visuals().warn_fg_color, warning);
                ui.checkbox(&mut self.options.consent, "I authorize full packet storage for the selected flows on this computer");
            }
            Mode::Headers => {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Header limit");
                    ui.add(egui::DragValue::new(&mut self.options.header_limit).range(32..=1024).suffix(" bytes"));
                    ui.weak("Clipped at TCP / UDP header end. No application payload.");
                });
            }
            Mode::Metadata => {
                ui.weak("ETW or TCP table only • no raw packets or PCAPNG. No selection includes all monitored processes.");
            }
        }
        if self.options.mode != Mode::Metadata {
            for issue in &self.issues {
                ui.weak(issue);
            }
            ui.weak("Pktmon may omit loopback and truncate large frames. For localhost use Npcap Loopback if installed.");
            ui.weak("DeltaScope does not install a driver.");
        }
        ui.horizontal_wrapped(|ui| {
            if let Some(id) = selected.filter(|id| s.get(*id).is_some_and(|p| !p.provisional)) {
                if ui.button(format!("Add PID {}", id.pid)).clicked() {
                    self.select(id);
                }
            }
            ui.menu_button(format!("Select processes ({})", self.options.targets.len()), |ui| {
                ui.add(egui::TextEdit::singleline(&mut self.target_find).hint_text("Name, PID or path"));
                let find = self.target_find.to_lowercase();
                egui::ScrollArea::vertical().max_height(240.).show(ui, |ui| {
                    for p in s.processes.iter().filter(|p| !p.provisional && p.exit.is_none()) {
                        let label = format!("{} • {} • {}", p.name, p.id.pid, time(Some(p.id.created)));
                        if !label.to_lowercase().contains(&find) && !p.path.to_lowercase().contains(&find) {
                            continue;
                        }
                        let mut checked = self.options.targets.contains(&p.id);
                        if ui.checkbox(&mut checked, label).on_hover_text(&p.path).changed() {
                            if checked {
                                self.select(p.id)
                            } else {
                                self.options.targets.retain(|v| *v != p.id);
                            }
                        }
                    }
                });
                if ui.button("Clear targets").clicked() {
                    self.options.targets.clear();
                }
            });
            ui.checkbox(&mut self.options.children, "Include descendants");
            ui.add(egui::TextEdit::singleline(&mut self.paths).hint_text(r"C:\path\app.exe ; another full path").desired_width(310.));
        });
        ui.collapsing("Optional filters", |ui| {
            ui.horizontal_wrapped(|ui| {
                for (v, t) in self.addresses.iter_mut().zip(["Local IP", "Remote IP", "Local port", "Remote port"]) {
                    ui.add(egui::TextEdit::singleline(v).hint_text(t).desired_width(114.));
                }
                let f = &mut self.options.filter;
                ui.selectable_value(&mut f.udp, None, "Both");
                ui.selectable_value(&mut f.udp, Some(false), "TCP");
                ui.selectable_value(&mut f.udp, Some(true), "UDP");
                ui.selectable_value(&mut f.incoming, None, "Any direction");
                ui.selectable_value(&mut f.incoming, Some(true), "In");
                ui.selectable_value(&mut f.incoming, Some(false), "Out");
                ui.label("Minimum transfer per packet / event");
                ui.add(egui::DragValue::new(&mut f.minimum).suffix(" B"));
            });
        });
        ui.horizontal_wrapped(|ui| {
            if self.options.mode != Mode::Metadata {
                ui.label("Storage");
                for (v, label) in [(100, "100 MB"), (500, "500 MB"), (1000, "1 GB"), (5000, "5 GB")] {
                    ui.selectable_value(&mut self.options.limit_mb, v, label);
                }
                ui.add(egui::DragValue::new(&mut self.options.limit_mb).range(1..=100000).suffix(" MB"));
                ui.checkbox(&mut self.options.rotate, "Rotate two files")
                    .on_hover_text("Deletes the older segment on rotation. Without rotation the capture stops at the limit.");
            }
            if ui
                .add_enabled(
                    s.config.network && (self.options.mode != Mode::Full || self.options.consent),
                    egui::Button::new("Start capture"),
                )
                .clicked()
            {
                if let Err(e) = self.start(session) {
                    self.message = e;
                }
            }
            if !s.config.network {
                ui.weak("Restart watching with Network activity enabled.");
            }
        });
    }
    fn statistics(ui: &mut egui::Ui, r: &Report) {
        let t = &r.stats;
        let status = if t.stopped {
            "Stopped"
        } else if t.paused {
            "Paused"
        } else {
            "Live"
        };
        let seconds = t.end.saturating_sub(t.start) as f64 / 1e7;
        ui.strong(format!("{} • {status} • {seconds:.1} s • {} active flows", t.backend, t.active));
        if r.options.mode == Mode::Metadata {
            let (mut rx, mut tx) = (0u64, 0u64);
            for f in &r.flows {
                rx = rx.saturating_add(f.received);
                tx = tx.saturating_add(f.sent);
            }
            ui.label(format!(
                "{} flows • observed ↓ {} ↑ {} • {} missed events • metadata only",
                r.flows.len(),
                text::size(rx),
                text::size(tx),
                t.dropped
            ));
        } else {
            ui.label(format!(
                "{} packets • {} captured • {} stored • {} drops • {} truncated",
                t.packets,
                text::size(t.bytes),
                text::size(t.size),
                t.dropped,
                t.truncated
            ));
            ui.label(format!(
                "{} unresolved / outside selection • {} ambiguous • {} omitted • {} unsupported",
                t.unknown, t.ambiguous, t.omitted, t.unsupported
            ));
        }
        let partial = t.dropped + t.truncated + t.omitted + t.ambiguous > 0 || !t.gaps.is_empty() || t.rotations > 0;
        ui.weak(if partial { "Partial coverage" } else { "Completeness unknown" });
    }
    fn results(&mut self, ui: &mut egui::Ui, s: &Session, session: &Shared, r: &Report, range: Option<(u64, u64)>) {
        let t = &r.stats;
        let active = !t.stopped || self.export.is_some();
        if !t.message.is_empty() {
            ui.colored_label(ui.visuals().warn_fg_color, &t.message);
        }
        ui.horizontal_wrapped(|ui| {
            let raw = !r.parts.is_empty();
            if ui
                .add_enabled(
                    !active && !r.flows.is_empty(),
                    egui::Button::new(if raw { "Export PCAPNG + metadata…" } else { "Export metadata…" }),
                )
                .clicked()
            {
                self.save(session, Scope::default());
            }
            if ui.add_enabled(!active, egui::Button::new("Anonymized metadata…")).clicked() {
                self.save(session, Scope { anonymize: true, ..Default::default() });
            }
            if let Some((a, b)) = range {
                if ui.add_enabled(!active, egui::Button::new("Export selected period…")).clicked() {
                    self.save(session, Scope { range: Some((s.origin_utc + a * 10000, s.origin_utc + b * 10000)), ..Default::default() });
                }
            }
            if !raw {
                ui.weak("PCAPNG unavailable • no retained raw frames");
            }
        });
        ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("IP, domain, PID or program"));
        for f in r.flows.iter().rev().filter(|f| self.matches(f, s)).take(250).collect::<Vec<_>>() {
            let line = format!(
                "{} • PID {}    {}   {}    {}    ↓ {}   ↑ {}    {:?}",
                f.program,
                f.owner.pid,
                f.pair.protocol(),
                f.pair.remote,
                f.host(s),
                text::size(f.received),
                text::size(f.sent),
                f.confidence
            );
            if ui.selectable_label(false, line).clicked() {
                self.jump = Some(f.owner);
                self.connection = Some(f.id);
            }
        }
    }
    fn status(&self, ui: &mut egui::Ui) {
        if self.export.is_some() {
            ui.spinner();
        }
        if !self.message.is_empty() {
            ui.label(&self.message);
        }
    }
    fn matches(&self, f: &capture::Flow, s: &Session) -> bool {
        self.search.is_empty()
            || format!("{} {} {} {} {}", f.program, f.owner.pid, f.pair.local, f.pair.remote, f.host(s))
                .to_lowercase()
                .contains(&self.search.to_lowercase())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn details(
        &mut self,
        ui: &mut egui::Ui,
        s: &Session,
        p: &Process,
        r: Option<&Report>,
        session: &Shared,
        range: &mut Option<(u64, u64)>,
        tab: &mut usize,
    ) {
        let Some(r) = r else {
            ui.weak("Use Packet Capture for scoped traffic. Network shows events recorded throughout the watch.");
            return;
        };
        ui.label(r.summary(p.id));
        let ready = r.stats.stopped && self.export.is_none();
        let raw = !r.parts.is_empty();
        ui.horizontal_wrapped(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Remote IP, host, PID or program"));
            for (tree, label) in [(false, "Export process"), (true, "Export tree")] {
                if ui.add_enabled(ready, egui::Button::new(label)).clicked() {
                    self.save(session, Scope { process: Some(p.id), children: tree, ..Default::default() });
                }
            }
        });
        let mut groups = BTreeMap::new();
        for f in r.flows.iter().filter(|f| f.owner == p.id && self.matches(f, s)) {
            groups.entry((f.pair.remote, f.pair.udp)).or_insert_with(Vec::new).push(f);
        }
        egui::ScrollArea::horizontal().id_salt("destinations").show(ui, |ui| {
            egui::Grid::new("traffic-grid").striped(true).spacing([16., 6.]).show(ui, |ui| {
                for label in [
                    "Remote host",
                    "Remote IP",
                    "Port",
                    "Protocol",
                    "Sent",
                    "Received",
                    "Packets",
                    "Connections",
                    "First",
                    "Last",
                    "Duration",
                    "Attribution",
                ] {
                    ui.strong(label);
                }
                ui.end_row();
                for ((addr, _), group) in groups {
                    let first = group.iter().map(|f| f.first).min().unwrap();
                    let last = group.iter().map(|f| f.last).max().unwrap();
                    let f = group[0];
                    let id = ui.make_persistent_id((p.id, addr, f.pair.udp));
                    let mut expanded = ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
                    if ui.selectable_label(expanded, format!("{} {}", if expanded { "▼" } else { "▶" }, f.host(s))).clicked() {
                        expanded = !expanded;
                        ui.data_mut(|d| d.insert_temp(id, expanded));
                    }
                    ui.label(addr.ip().to_string());
                    ui.label(addr.port().to_string());
                    ui.label(&f.facts.protocol);
                    ui.label(text::size(group.iter().map(|f| f.sent).sum()));
                    ui.label(text::size(group.iter().map(|f| f.received).sum()));
                    ui.label(if r.options.mode == Mode::Metadata {
                        "—".into()
                    } else {
                        group.iter().map(|f| f.packets()).sum::<u64>().to_string()
                    });
                    ui.label(group.len().to_string());
                    ui.label(win::format_time_ms(first));
                    ui.label(win::format_time_ms(last));
                    ui.label(format!("{:.3} s", last.saturating_sub(first) as f64 / 1e7));
                    ui.label(if group.iter().all(|v| v.confidence == f.confidence) {
                        format!("{:?}", f.confidence)
                    } else {
                        "Mixed".into()
                    });
                    ui.end_row();
                    if !expanded {
                        continue;
                    }
                    for f in group {
                        let resp = ui.selectable_label(self.connection == Some(f.id), format!("#{}  {}", f.id, f.pair.local));
                        if resp.clicked() {
                            self.connection = Some(f.id);
                        }
                        resp.context_menu(|ui| {
                            if ui.button("Connection details").clicked() {
                                self.connection = Some(f.id);
                                ui.close();
                            }
                            for (label, scope) in [
                                ("Export connection as PCAPNG", Scope { connection: Some(f.id), ..Default::default() }),
                                ("Export process traffic", Scope { process: Some(p.id), ..Default::default() }),
                                ("Export remote host", Scope { process: Some(p.id), remote: Some(addr.ip()), ..Default::default() }),
                            ] {
                                if ui.add_enabled(ready && (raw || !label.contains("PCAPNG")), egui::Button::new(label)).clicked() {
                                    self.save(session, scope);
                                    ui.close();
                                }
                            }
                            if ui.button("Copy remote address").clicked() {
                                ui.ctx().copy_text(addr.ip().to_string());
                                ui.close();
                            }
                            if ui.button("Copy Wireshark display filter").clicked() {
                                ui.ctx().copy_text(f.display_filter());
                                ui.close();
                            }
                            for (label, target) in [("Show in timeline", 6), ("Related memory activity", 1), ("Related file activity", 4)] {
                                if ui.button(label).clicked() {
                                    *range =
                                        Some((f.first.saturating_sub(s.origin_utc) / 10000, f.last.saturating_sub(s.origin_utc) / 10000));
                                    *tab = target;
                                    ui.close();
                                }
                            }
                        });
                        ui.label(f.pair.remote.ip().to_string());
                        ui.label(f.pair.remote.port().to_string());
                        ui.label(&f.facts.protocol);
                        ui.label(text::size(f.sent));
                        ui.label(text::size(f.received));
                        ui.label(if r.options.mode == Mode::Metadata { "—".into() } else { f.packets().to_string() });
                        ui.label(&f.interface);
                        ui.label(win::format_time_ms(f.first));
                        ui.label(win::format_time_ms(f.last));
                        ui.label(format!("{:.3} s", f.last.saturating_sub(f.first) as f64 / 1e7));
                        ui.label(format!("{:?}", f.confidence));
                        ui.end_row();
                    }
                }
            });
        });
        if let Some(f) = r.flows.iter().find(|f| Some(f.id) == self.connection && f.owner == p.id) {
            ui.separator();
            ui.label(format!("{} ↔ {} • {} • {}", f.pair.local, f.pair.remote, f.origin, f.facts.visibility));
            ui.label(format!(
                "Direction • {}   Observed close • {}",
                match f.incoming {
                    Some(true) => "Inbound",
                    Some(false) => "Outbound",
                    None => "Unobserved",
                },
                time(f.ended)
            ));
            if f.packets() > 0 {
                ui.label(format!(
                    "Captured {} • headers {} • TCP payload {} • unique {} • repeated {} • sequence gaps {} • truncated {}",
                    text::size(f.captured),
                    text::size(f.overhead),
                    text::size(f.payload),
                    text::size(f.unique),
                    text::size(f.retransmitted),
                    f.holes,
                    f.truncated
                ));
            }
            let m = &f.facts;
            if let Some(v) = &m.tls {
                ui.label(format!(
                    "{} • SNI {} • certificate SHA-256 {}",
                    v,
                    m.server_name.as_deref().unwrap_or("—"),
                    m.certificate_sha256.as_deref().unwrap_or("—")
                ));
            }
            if let Some(status) = m.http_status {
                ui.label(format!(
                    "HTTP {} • {} • declared length {} • body observed in header segment {}",
                    status,
                    m.content_type.as_deref().unwrap_or("—"),
                    bytes(m.content_length),
                    bytes(m.observed_http_body)
                ));
            }
            for (t, name) in &m.dns {
                ui.label(format!("{} • {name}", win::format_time_ms(*t)));
            }
            ui.weak("Frame size, TCP data and file size differ. Sequence overlap may also be caused by duplicate observations.");
        }
        self.status(ui);
    }
}
