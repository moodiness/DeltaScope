//! Live instance table and details. Try-locking prevents a busy collector from blocking a frame.
use super::{activity_chart::Chart, traffic_view::Traffic};
use crate::{activity::*, capture::Report, text, win};
use eframe::egui;
use egui_extras::{Column, TableBuilder};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Default)]
pub struct Pane {
    pub config: Config,
    pub session: Option<Shared>,
    pub traffic: Traffic,
    pub selected: Option<Id>,
    pub search: String,
    pub range: Option<(u64, u64)>,
    pub changes: Option<(u64, u64)>,
    pub auto_chart: bool,
    pub open: bool,
    pub message: String,
    pub restored: bool,
    terminated: bool,
    net: bool,
    points: bool,
    identifiers: bool,
    tree: Option<Id>,
    sort: Option<usize>,
    ascending: bool,
    tab: usize,
    chart: Chart,
    expand: bool,
    job: Option<thread::JoinHandle<Result<Loaded, String>>>,
}
pub enum Loaded {
    Message(String),
    Session(Box<Session>),
}
pub fn bytes(n: Option<u64>) -> String {
    n.map(text::size).unwrap_or_else(|| "—".into())
}
pub fn signed(n: Option<i64>) -> String {
    n.map(|v| format!("{}{}", if v < 0 { "−" } else { "+" }, text::size(v.unsigned_abs()))).unwrap_or_else(|| "—".into())
}
pub fn time(t: Option<u64>) -> String {
    t.map(win::format_filetime).unwrap_or_else(|| "—".into())
}
pub fn speed(n: Option<u64>) -> String {
    n.map(|v| format!("{}/s", text::size(v))).unwrap_or_else(|| "—".into())
}
fn stamp(d: u64) -> String {
    format!("{}:{:02}.{:03}", d / 60000, d / 1000 % 60, d % 1000)
}
impl Pane {
    pub fn attach(&mut self, session: Option<Shared>) {
        self.session = session;
        self.restored = false;
        self.selected = None;
        self.expand = false;
        self.tree = None;
        self.range = None;
        self.changes = None;
        self.traffic = Traffic::default();
        self.config.focus.clear();
        self.chart = Chart::default();
        self.message.clear();
    }
    pub fn capture_label(&self) -> Option<&'static str> {
        self.traffic.label()
    }
    pub fn busy(&self) -> bool {
        self.job.is_some()
    }
    pub fn stop(&mut self) {
        if let Some(c) = &self.traffic.capture {
            c.request_stop();
        }
    }
    pub fn poll(&mut self) {
        if self.job.as_ref().is_some_and(|j| j.is_finished()) {
            let result = self.job.take().unwrap().join().unwrap_or_else(|_| Err("Activity worker stopped unexpectedly".into()));
            match result {
                Ok(Loaded::Session(s)) => {
                    self.attach(None);
                    self.config = s.config.clone();
                    self.session = Some(Arc::new(Mutex::new(*s)));
                    self.restored = true;
                    self.open = true;
                    self.search.clear();
                }
                Ok(Loaded::Message(m)) => self.message = m,
                Err(e) => self.message = e,
            }
        }
        self.traffic.poll();
    }
    fn save(&mut self, ext: &'static str, companion: Option<(String, crate::program_filter::ProgramFilter)>) {
        let Some(session) = self.session.clone() else { return };
        let report = self.traffic.capture.as_ref().map(|c| c.report.clone());
        self.job = Some(thread::spawn(move || {
            let target = if let Some((path, _)) = &companion {
                std::path::PathBuf::from(path)
            } else {
                let Some(path) = rfd::FileDialog::new()
                    .set_file_name(format!("DeltaScope Activity {}.{ext}", win::format_filetime_compact(win::filetime_now())))
                    .add_filter("Process activity", &[ext])
                    .save_file()
                else {
                    return Ok(Loaded::Message(String::new()));
                };
                path
            };
            let mut s = session.lock().unwrap().clone();
            if let Some(r) = report {
                s.traffic = Some(r.lock().unwrap().clone());
            }
            if let Some((path, filter)) = companion {
                s.filter_programs(&filter);
                export::companion(&path, &s)
            } else {
                export::write(&target, &s)
            }
            .map_err(|e| e.to_string())?;
            Ok(Loaded::Message(format!("Activity exported • {}", target.display())))
        }));
    }
    pub fn companion(&mut self, path: String, filter: crate::program_filter::ProgramFilter) {
        self.save("", Some((path, filter)));
    }
    pub fn controls(&mut self, ui: &mut egui::Ui, running: bool) {
        ui.menu_button(format!("Process activity • {} ms", self.config.interval), |ui| {
            ui.set_min_width(300.);
            ui.label("Sampling interval");
            ui.horizontal(|ui| {
                for n in INTERVALS {
                    ui.selectable_value(&mut self.config.interval, n, format!("{n} ms"));
                }
            });
            ui.checkbox(&mut self.config.regions, "Region metadata • VirtualQueryEx")
                .on_hover_text("One staggered address-space walk per tick. Focus a process tree for faster refresh. No memory contents.");
            ui.label("Correlation thresholds");
            ui.horizontal(|ui| {
                ui.label("Outbound activity after an ID request");
                ui.add(
                    egui::DragValue::new(&mut self.config.id_window_ms)
                        .speed(100.)
                        .suffix(" ms")
                        .range(1000..=30000),
                );
            });
            for (label, v) in [("Received", &mut self.config.transfer), ("Private growth", &mut self.config.growth)] {
                ui.horizontal(|ui| {
                    ui.label(label);
                    ui.add(egui::DragValue::new(v).speed(65536.).suffix(" B").range(1..=1u64 << 50));
                });
            }
            ui.horizontal(|ui| {
                ui.label("Limited writes");
                ui.add(egui::DragValue::new(&mut self.config.max_write_percent).range(0..=100).suffix("% of received"));
            });
            ui.weak("Administrator rights enable ETW attribution. Reads and writes are file requests, not physical storage traffic.");
        });
        if running {
            if let Some(s) = &self.session {
                if let Ok(mut s) = s.try_lock() {
                    let c = &mut s.config;
                    c.interval = self.config.interval;
                    c.regions = self.config.regions;
                    c.transfer = self.config.transfer;
                    c.growth = self.config.growth;
                    c.max_write_percent = self.config.max_write_percent;
                    c.id_window_ms = self.config.id_window_ms;
                    c.focus.clone_from(&self.config.focus);
                }
            }
        }
        if ui.add_enabled(!running && self.job.is_none(), egui::Button::new("Open Live session…")).clicked() {
            self.job = Some(thread::spawn(|| {
                let Some(path) = rfd::FileDialog::new().add_filter("DeltaScope Live", &["dsact"]).pick_file() else {
                    return Ok(Loaded::Message(String::new()));
                };
                export::read(&path).map(|s| Loaded::Session(Box::new(s))).map_err(|e| e.to_string())
            }));
        }
        if self.session.is_some() && self.job.is_none() {
            ui.menu_button("Save activity ⏷", |ui| {
                for (ext, label) in
                    [("dsact", "Live session • reopen graphs"), ("json", "JSON"), ("csv", "CSV"), ("html", "Interactive HTML")]
                {
                    if ui.button(label).clicked() {
                        ui.close();
                        self.save(ext, None);
                    }
                }
                ui.weak("Includes paths and network metadata. Raw packets are separate.");
            });
        }
        if self.job.is_some() {
            ui.spinner();
        }
        if !self.message.is_empty() {
            ui.add(egui::Label::new(&self.message).truncate()).on_hover_text(&self.message);
        }
    }
    pub fn pick_program(&mut self, line: &str, utc: u64) {
        if let Some((path, pid)) = crate::etw::programs(line).next() {
            self.search = crate::etw::file_name(path).to_owned();
            if let Some(s) = &self.session {
                if let Ok(s) = s.try_lock() {
                    self.selected = pid.and_then(|pid| s.at(pid, utc)).map(|i| s.processes[i].id);
                }
            }
            self.terminated = false;
            self.net = false;
            self.points = false;
            self.identifiers = false;
            self.tree = None;
        }
    }
    pub fn show(&mut self, ui: &mut egui::Ui, packets: bool, running: bool) {
        let Some(session) = self.session.clone() else {
            ui.label("Start watching or open a saved Live session.");
            return;
        };
        let Ok(s) = session.try_lock() else {
            ui.ctx().request_repaint_after(Duration::from_millis(16));
            ui.spinner();
            return;
        };
        self.check_selection(&s);
        if self.auto_chart {
            if let Some(p) = s.processes.iter().filter(|p| !p.provisional && p.current().is_some()).max_by_key(|p| p.totals.peak_private) {
                self.choose(p.id);
                self.tab = 6;
                self.expand = true;
                self.auto_chart = false;
            }
        }
        if packets {
            self.traffic.show(ui, &s, &session, running, self.selected, self.range);
            if let Some(id) = self.traffic.jump.take() {
                self.choose(id);
                self.tab = 3;
                self.open = true;
            }
            return;
        }
        ui.horizontal_wrapped(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Name, PID or path").desired_width(200.));
            ui.checkbox(&mut self.terminated, "Exited");
            ui.checkbox(&mut self.net, "Network");
            ui.checkbox(&mut self.points, "Points of interest");
            ui.checkbox(&mut self.identifiers, "ID access");
            if let Some(id) = self.selected {
                let verified = s.get(id).is_some_and(|p| !p.provisional);
                if verified && ui.selectable_label(self.tree.is_some(), "Tree only").clicked() {
                    self.tree = if self.tree.is_some() { None } else { Some(id) };
                }
                if running && verified {
                    let focused = self.config.focus.contains(&id);
                    if ui
                        .selectable_label(focused, "Focus tree • 100 ms")
                        .on_hover_text(
                            "Selected processes and descendants at 100 ms. Others at 2 s. Region scans restricted to focused trees.",
                        )
                        .clicked()
                    {
                        if focused {
                            self.config.focus.retain(|v| *v != id)
                        } else {
                            self.config.focus.push(id);
                        }
                    }
                    if !self.config.focus.is_empty() && ui.small_button("Reset focus").clicked() {
                        self.config.focus.clear();
                    }
                }
                if ui.button(if self.expand { "Show table" } else { "Expand details" }).clicked() {
                    self.expand = !self.expand;
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.weak(format!(
                "{} instances • {} • {}",
                s.processes.len(),
                if s.traced { "ETW" } else { "Polling only • short processes can be missed" },
                if s.stopped { "Recorded" } else { "Live" }
            ));
            if s.lost != (0, 0) || s.dropped > 0 || !s.gaps.is_empty() {
                ui.menu_button(format!("⚠ Incomplete • {} drops • {} ETW events / {} buffers", s.dropped, s.lost.0, s.lost.1), |ui| {
                    egui::ScrollArea::vertical().max_height(240.).show(ui, |ui| {
                        for g in &s.gaps {
                            ui.label(format!("{} – {} • {}", stamp(g.from), stamp(g.through), g.reason));
                        }
                    });
                });
            }
            if self.restored {
                ui.weak("Saved session • raw packet files are separate");
            }
        });
        if !self.expand || self.selected.is_none() {
            self.table(ui, &s);
        }
        let Some(p) = self.selected.and_then(|id| s.get(id)) else {
            ui.weak("Select an instance to inspect its counters, timeline and source events.");
            return;
        };
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.add(egui::Label::new(egui::RichText::new(format!("{} • {}", p.name, p.id.pid)).strong()).truncate())
                .on_hover_text(&p.path);
            for (i, t) in [
                "Overview",
                "Memory",
                "Network",
                "Traffic",
                "Disk",
                "Correlations",
                "Timeline",
                "Sources",
                "Identifiers",
            ]
            .iter()
            .enumerate()
            {
                ui.selectable_value(&mut self.tab, i, *t);
            }
        });
        if let Some(error) = &p.issue {
            ui.colored_label(ui.visuals().warn_fg_color, error);
        }
        if let Some((a, b)) = self.range {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Selection {} – {}", stamp(a), stamp(b)));
                if !self.restored && ui.small_button("Show in Live changes").clicked() {
                    self.changes = Some((s.origin_utc + a * 10000, s.origin_utc + b * 10000));
                }
                if ui.small_button("Clear selection").clicked() {
                    self.range = None;
                }
            });
        }
        let source = self.traffic.capture.as_ref().map(|c| c.report.clone());
        let guard = source.as_ref().and_then(|r| r.try_lock().ok());
        let r = guard.as_deref().or(s.traffic.as_ref());
        egui::ScrollArea::vertical().id_salt(("activity-detail", self.tab, p.id)).auto_shrink([false, false]).show(ui, |ui| {
            match self.tab {
                0 => self.overview(ui, &s, p, r, &session),
                1 => {
                    if let Some((a, b)) = self.range {
                        let d = p.period(a, b);
                        ui.label(format!(
                            "Selection • private {} → {} • peak {} • working Δ {}",
                            bytes(d.private_before),
                            bytes(d.private_after),
                            bytes(d.peak_private),
                            signed(d.working_delta)
                        ));
                    }
                    memory(ui, p, self.range)
                }
                2 => network(ui, &s, p),
                3 => {
                    self.traffic.details(ui, &s, p, r, &session, &mut self.range, &mut self.tab);
                }
                4 => disk(ui, &s, p, self.range),
                5 => self.findings(ui, p),
                6 => self.chart.show(ui, &s, p, r, &mut self.range),
                8 => {
                    let t = &p.totals;
                    if !s.config.identifiers || !s.traced {
                        ui.weak("ID tracing unavailable. Start a new session as administrator with Registry and File and ID reads enabled.");
                    } else {
                        ui.label(format!("{} observations • {} denied • {} retained", t.identifier_events, t.identifier_denied,
                            p.events.iter().filter(|e| matches!(e.kind, Kind::Identifier(_))).count()));
                        ui.weak("Confidence describes the source match. A file read or WMI request does not confirm the value used. Direct APIs and cached reads can be invisible.");
                        if p.network_available(&s) {
                            ui.weak(format!("Correlations show outbound activity within {} ms. Timing cannot establish which data was sent.", s.config.id_window_ms));
                        } else {
                            ui.weak("Network tracking unavailable for this session.");
                        }
                    }
                    events(ui, p, self.range, |k| matches!(k, Kind::Identifier(_)));
                }
                _ => events(ui, p, self.range, |_| true),
            }
        });
    }
    fn check_selection(&mut self, s: &Session) {
        // ETW may deliver I/O before the process start. If a provisional
        // identity is reconciled, never follow a PID across lifetimes.
        if self.selected.is_some_and(|id| s.get(id).is_none()) {
            self.selected = None;
            self.range = None;
            self.expand = false;
            self.chart = Chart::default();
        }
        if self.tree.is_some_and(|id| s.get(id).is_none()) {
            self.tree = None;
        }
        self.config.focus.retain(|id| s.get(*id).is_some_and(|p| !p.provisional));
    }
    fn choose(&mut self, id: Id) {
        if self.selected != Some(id) {
            self.range = None;
            self.chart = Chart::default();
        }
        self.selected = Some(id);
    }
    fn table(&mut self, ui: &mut egui::Ui, s: &Session) {
        let needle = self.search.trim().to_lowercase();
        let mut rows: Vec<_> = s
            .processes
            .iter()
            .filter(|p| {
                (!self.terminated || p.exit.is_some())
                    && (!self.points || !p.findings.is_empty())
                    && (!self.identifiers || p.totals.identifier_events > 0)
                    && (!self.net || p.totals.connections + p.totals.received + p.totals.sent > 0)
                    && self.tree.is_none_or(|id| s.selected(p.id, &[id], &[], true))
                    && (needle.is_empty()
                        || p.name.to_lowercase().contains(&needle)
                        || p.path.to_lowercase().contains(&needle)
                        || p.id.pid.to_string().contains(&needle))
            })
            .collect();
        let sort = self.sort.unwrap_or(4);
        let metric = |p: &Process| -> i128 {
            let t = &p.totals;
            match sort {
                1 => p.id.pid as i128,
                2 => p.parent as i128,
                3 => p.exit.is_none() as i128,
                4 => p.current().map_or(-1, |m| m.working as i128),
                5 => t.peak_working.map_or(-1, i128::from),
                6 => p.current().map_or(-1, |m| m.private as i128),
                7 => p.delta().map_or(i128::MIN, i128::from),
                8 => t.received as i128,
                9 => t.sent as i128,
                10 => t.read as i128,
                11 => t.written as i128,
                12 => t.connections as i128,
                13 => p.duration(s.origin_utc, s.elapsed_ms) as i128,
                _ => p.findings.len() as i128,
            }
        };
        rows.sort_by(|a, b| {
            let c = if sort == 0 { a.name.cmp(&b.name) } else { metric(a).cmp(&metric(b)) };
            if self.ascending {
                c
            } else {
                c.reverse()
            }
        });
        let height = if self.selected.is_none() { ui.available_height() - 34. } else { (ui.available_height() * 0.36).clamp(95., 320.) };
        let titles = [
            "Process",
            "PID",
            "Parent PID",
            "Status",
            "Current RAM",
            "Peak RAM",
            "Private Bytes",
            "Memory Δ",
            "Net RX",
            "Net TX",
            "File Read",
            "File Write",
            "Connections",
            "Duration",
            "Points of interest",
        ];
        let widths = [156., 58., 97., 91., 121., 104., 123., 106., 90., 90., 100., 100., 112., 95., 145.];
        egui::ScrollArea::horizontal().id_salt("activity-x").show(ui, |ui| {
            ui.set_min_width(widths.iter().sum::<f32>() + 120.);
            let mut table = TableBuilder::new(ui)
                .id_salt("process-activity")
                .striped(true)
                .resizable(true)
                .sense(egui::Sense::click())
                .max_scroll_height(height.max(80.))
                .auto_shrink([false, false]);
            for width in widths {
                table = table.column(Column::initial(width).clip(true));
            }
            table
                .header(23., |mut h| {
                    for (i, title) in titles.iter().enumerate() {
                        h.col(|ui| {
                            let arrow = if i != sort {
                                ""
                            } else if self.ascending {
                                " ↑"
                            } else {
                                " ↓"
                            };
                            if ui.selectable_label(sort == i, format!("{title}{arrow}")).clicked() {
                                self.ascending = sort == i && !self.ascending;
                                self.sort = Some(i);
                            }
                        });
                    }
                })
                .body(|body| {
                    body.rows(22., rows.len(), |mut row| {
                        let p = rows[row.index()];
                        let t = &p.totals;
                        let m = p.current();
                        row.set_selected(self.selected == Some(p.id));
                        let file = |v| bytes((s.traced && s.config.files).then_some(v));
                        let net = |v| bytes((p.network_available(s)).then_some(v));
                        for value in [
                            p.name.clone(),
                            p.id.pid.to_string(),
                            p.parent.to_string(),
                            if p.exit.is_some() {
                                "Exited"
                            } else if s.stopped {
                                "Last seen"
                            } else if p.provisional {
                                "Unverified"
                            } else {
                                "Running"
                            }
                            .into(),
                            bytes(m.map(|m| m.working)),
                            bytes(t.peak_working),
                            bytes(m.map(|m| m.private)),
                            signed(p.delta()),
                            net(t.received),
                            net(t.sent),
                            file(t.read),
                            file(t.written),
                            if s.config.network { t.connections.to_string() } else { "—".into() },
                            stamp(p.duration(s.origin_utc, s.elapsed_ms)),
                            titled(p),
                        ] {
                            row.col(|ui| {
                                ui.add(egui::Label::new(value).truncate());
                            });
                        }
                        let response = row.response().on_hover_text(&p.path);
                        if response.clicked() || response.secondary_clicked() {
                            self.choose(p.id);
                        }
                        response.context_menu(|ui| {
                            if ui.button("Timeline").clicked() {
                                self.tab = 6;
                                ui.close();
                            }
                            if ui.button("Traffic").clicked() {
                                self.tab = 3;
                                ui.close();
                            }
                            if ui.add_enabled(!p.provisional, egui::Button::new("Select for packet capture")).clicked() {
                                self.traffic.select(p.id);
                                ui.close();
                            }
                        });
                    })
                });
        });
    }
    fn overview(&mut self, ui: &mut egui::Ui, s: &Session, p: &Process, r: Option<&Report>, session: &Shared) {
        ui.label(&p.path);
        ui.label(format!(
            "PID {} • parent {} • start {} • exit {} • {}",
            p.id.pid,
            p.parent,
            if p.provisional { "unknown".into() } else { time(Some(p.id.created)) },
            time(p.exit),
            stamp(p.duration(s.origin_utc, s.elapsed_ms))
        ));
        ui.label(format!("Signature • {}    SHA-256 • {}", p.signature.as_deref().unwrap_or("—"), p.sha256.as_deref().unwrap_or("—")));
        if !self.restored
            && p.path.as_bytes().get(1) == Some(&b':')
            && self.job.is_none()
            && ui.small_button("Check signature and SHA-256 of current file").clicked()
        {
            let (id, path, shared) = (p.id, p.path.clone(), session.clone());
            self.job = Some(thread::spawn(move || {
                let sig = crate::signature::check(&path).text;
                let hash = crate::signature::sha256(&path);
                let mut s = shared.lock().unwrap();
                if let Some(p) = s.processes.iter_mut().find(|p| p.id == id) {
                    p.signature = Some(sig);
                    p.sha256 = hash;
                }
                Ok(Loaded::Message("Current on-disk image checked".into()))
            }));
        }
        if !p.summary.is_empty() {
            ui.separator();
            ui.label(&p.summary);
        } else {
            ui.label(format!(
                "Private {} • peak {} • Δ {}    Network ↓ {} ↑ {}    File writes {}",
                bytes(p.current().map(|m| m.private)),
                bytes(p.totals.peak_private),
                signed(p.delta()),
                bytes((p.network_available(s)).then_some(p.totals.received)),
                bytes((p.network_available(s)).then_some(p.totals.sent)),
                bytes((s.traced && s.config.files).then_some(p.totals.written))
            ));
        }
        if let Some(r) = r {
            ui.label(r.summary(p.id));
        }
        ui.weak(format!(
            "{} samples • {} merged • {} older sources removed • {} incomplete observations",
            p.samples.len(),
            p.totals.compacted,
            p.totals.removed_events,
            p.totals.missed
        ));
        ui.weak(LIMIT);
    }
    fn findings(&mut self, ui: &mut egui::Ui, p: &Process) {
        ui.weak("Temporal associations do not demonstrate causality. Confidence describes the observations only.");
        if p.findings.is_empty() {
            ui.label("No matching windows in the retained observations.");
        }
        for f in p.findings.iter().rev() {
            let w = f.window_ms.map_or("lifetime".into(), |n| format!("{} s", n / 1000));
            ui.push_id(&f.id, |ui| {
                ui.collapsing(format!("{}   {}    • {} • {}", win::format_time_ms(f.utc), f.title, w, f.confidence), |ui| {
                    ui.label(&f.explanation);
                    let d = &f.period;
                    ui.label(format!(
                        "↓ {} ↑ {}    Private Δ {}    Working Δ {}    Writes {}",
                        text::size(d.received),
                        text::size(d.sent),
                        signed(d.private_delta),
                        signed(d.working_delta),
                        text::size(d.writes)
                    ));
                    if let Some(other) = &f.related_period {
                        ui.label(format!(
                            "Related process • ↓ {} ↑ {}    Private Δ {}    Working Δ {}    Writes {}",
                            text::size(other.received),
                            text::size(other.sent),
                            signed(other.private_delta),
                            signed(other.working_delta),
                            text::size(other.writes)
                        ));
                    }
                    if let Some(id) = f.related {
                        if ui.button(format!("Related PID {}", id.pid)).clicked() {
                            self.choose(id);
                            self.tab = 6;
                        }
                    }
                    if ui.button("Show supporting events").clicked() {
                        self.range = Some((d.from, d.to));
                        self.tab = 7;
                    }
                    ui.weak(&f.limitations);
                });
            });
        }
    }
}
fn titled(p: &Process) -> String {
    if p.findings.is_empty() {
        "—".into()
    } else {
        format!("{} windows", p.findings.len())
    }
}
fn memory(ui: &mut egui::Ui, p: &Process, range: Option<(u64, u64)>) {
    ui.label(format!(
        "Initial RAM {} • initial private {} • observed peak private {} • Δ {}",
        bytes(p.initial.as_ref().map(|m| m.working)),
        bytes(p.initial.as_ref().map(|m| m.private)),
        bytes(p.totals.peak_private),
        signed(p.delta())
    ));
    if let Some(m) = p.current() {
        ui.label(format!(
            "Working {} • lifetime peak {} • private {} • peak {} • commit {} • {} page faults",
            text::size(m.working),
            text::size(m.peak_working),
            text::size(m.private),
            text::size(m.peak_private),
            text::size(m.commit),
            m.faults
        ));
    }
    if let Some(v) = p.samples.back() {
        ui.label(format!(
            "Virtual {} • handles {} • threads {}",
            bytes(v.virtual_size),
            v.handles.map_or("—".into(), |n| n.to_string()),
            v.threads.map_or("—".into(), |n| n.to_string())
        ));
    }
    if let Some(r) = &p.regions {
        ui.label(format!(
            "At {} • committed {} • reserved {} • executable {} • private executable {} • RWX {}",
            stamp(r.ms),
            text::size(r.committed),
            text::size(r.reserved),
            text::size(r.executable),
            text::size(r.exec_private),
            text::size(r.rwx)
        ));
        ui.weak("Review private executable and RWX pages in context. Browsers and JIT engines can allocate them legitimately.");
        ui.collapsing(format!("{} regions", r.regions.len()), |ui| {
            egui::ScrollArea::vertical().max_height(220.).show_rows(ui, 20., r.regions.len(), |ui, range| {
                for i in range {
                    ui.monospace(r.regions[i].label());
                }
            });
        });
    } else {
        ui.weak("No complete region inventory. Enable region metadata in Process activity settings.");
    }
    events(ui, p, range, |k| matches!(k, Kind::Region { .. }));
}
fn network(ui: &mut egui::Ui, s: &Session, p: &Process) {
    if !s.traced || !s.config.network {
        ui.weak("ETW byte counts unavailable. Polling can miss short connections.");
    }
    let t = &p.totals;
    ui.label(format!("{} connections • first {} • last {}", t.connections, time(t.first_connection), time(t.last_connection)));
    if p.network_available(s) {
        if let Some(v) = p.samples.back() {
            ui.label(format!(
                "↓ {} {} • peak {}    ↑ {} {} • peak {}",
                text::size(t.received),
                speed(Some(v.rates.download)),
                speed(Some(t.peaks.download)),
                text::size(t.sent),
                speed(Some(v.rates.upload)),
                speed(Some(t.peaks.upload))
            ));
        }
    }
    ui.collapsing(format!("{} remote endpoints", p.destinations.len()), |ui| {
        for d in &p.destinations {
            ui.label(d.label(p.network_available(s))).on_hover_text(format!("{} – {}", time(Some(d.first)), time(Some(d.last))));
        }
    });
    events(ui, p, None, |k| matches!(k, Kind::Net { .. } | Kind::Disconnect(_) | Kind::Packets { .. } | Kind::Dns { .. }));
}
fn disk(ui: &mut egui::Ui, s: &Session, p: &Process, range: Option<(u64, u64)>) {
    let t = &p.totals;
    if let Some(v) = p.samples.back() {
        if let Some(io) = &v.io {
            ui.label(format!(
                "Generic I/O • {} reads {} ({}, peak {}) • {} writes {} ({}, peak {}) • other {}",
                io.read_ops,
                text::size(io.read),
                speed(v.rates.read),
                speed(t.peaks.read),
                io.write_ops,
                text::size(io.write),
                speed(v.rates.write),
                speed(t.peaks.write),
                text::size(io.other)
            ));
        }
    }
    ui.weak("Generic I/O includes non-file operations. ETW records requested file sizes. Physical disk writes are unavailable.");
    if s.traced && s.config.files {
        ui.label(format!(
            "ETW files • read {} • written {} • created {} • deleted {} • temporary {}",
            text::size(t.read),
            text::size(t.written),
            t.created,
            t.deleted,
            t.temporary
        ));
    } else {
        ui.weak("File activity unavailable without Files and ETW.");
    }
    events(ui, p, range, |k| {
        matches!(k, Kind::WatchedFile { .. } | Kind::Read(_) | Kind::Write(_) | Kind::Create(_) | Kind::Delete(_) | Kind::Rename(_))
    });
}
fn events(ui: &mut egui::Ui, p: &Process, range: Option<(u64, u64)>, keep: impl Fn(&Kind) -> bool) {
    let rows: Vec<_> = p.events.iter().rev().filter(|e| keep(&e.kind) && range.is_none_or(|(a, b)| (a..=b).contains(&e.ms))).collect();
    if rows.is_empty() {
        ui.weak("No matching source events retained.");
    }
    egui::ScrollArea::vertical().id_salt("sources").max_height(ui.available_height().max(120.)).show_rows(ui, 20., rows.len(), |ui, r| {
        for i in r {
            let e = rows[i];
            let label = format!("{}   ×{}   {}", win::format_time_ms(e.utc), e.count, e.label());
            ui.add(egui::Label::new(&label).truncate()).on_hover_text(label);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_selection_cannot_hide_table_or_follow_reused_pid() {
        let old = Id { pid: 123, created: 100 };
        let mut pane = Pane { selected: Some(old), tree: Some(old), expand: true, range: Some((10, 20)), ..Default::default() };
        pane.config.focus.push(old);
        let mut s = Session::default();
        s.processes.push(Process { id: Id { pid: 123, created: 500 }, ..Default::default() });
        s.rebuild();
        pane.check_selection(&s);
        assert!(pane.selected.is_none() && pane.tree.is_none() && !pane.expand && pane.range.is_none() && pane.config.focus.is_empty());
    }
}
