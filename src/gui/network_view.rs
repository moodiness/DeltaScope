//! The network activity per program, in the live tab: the programs, then the hosts and names of
//! the one selected.

use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

use crate::netwatch::{self, Detail, NetWatch, Source, Summary};
use crate::{etw, text, win};

/// How often the view reads the activity again while watching
const REFRESH: Duration = Duration::from_secs(1);

#[derive(Default)]
pub struct NetPane {
    watch: Option<Arc<NetWatch>>,
    list: Vec<Summary>,
    detail: Option<Detail>,
    read: Option<Instant>,
    /// The selected program's path
    selected: Option<String>,
    find: String,
    /// Also the hosts that are this PC
    local: bool,
    /// Selects the first program whose path contains this, once it is seen (self-test)
    pending: Option<String>,
    /// End a process, block a program in the firewall
    actions: super::actions_ui::Actions,
    /// The day of the background watch's history shown, instead of this watch
    day: Option<String>,
    days: Vec<String>,
    days_read: Option<Instant>,
    /// The lines of that day, and the programs first seen on the network that day
    history: Vec<crate::nethistory::Row>,
    first_seen: Vec<(String, String)>,
    history_find: String,
}

impl NetPane {
    /// Shows a day of the background watch's history (used by the self-test).
    pub fn show_day(&mut self, day: &str) {
        self.load_day(Some(day.to_string()));
    }

    fn load_day(&mut self, day: Option<String>) {
        let dir = crate::nethistory::dir();
        self.history = day.as_deref().map(|d| crate::nethistory::read_day(&dir, d)).unwrap_or_default();
        self.history.sort_by(|a, b| a.program.to_lowercase().cmp(&b.program.to_lowercase()).then((b.sent + b.received).cmp(&(a.sent + a.received))));
        self.first_seen = day.as_deref().map(|d| crate::nethistory::known_programs(&dir).into_iter().filter(|(t, _)| t.starts_with(d)).collect()).unwrap_or_default();
        self.day = day;
    }

    /// Shows the activity of a new watch (None: not followed).
    pub fn set(&mut self, w: Option<Arc<NetWatch>>) {
        self.watch = w;
        self.list.clear();
        self.detail = None;
        self.read = None;
    }

    /// Selects the first program whose path contains `text` once it is seen.
    pub fn select_later(&mut self, text: &str) {
        self.pending = Some(text.to_lowercase());
    }

    /// Network activity is followed, or was during the last watch.
    pub fn has_watch(&self) -> bool {
        self.watch.is_some()
    }

    /// Programs listed
    pub fn programs(&self) -> usize {
        self.list.len()
    }

    fn refresh(&mut self) {
        let Some(w) = &self.watch else { return };
        self.read = Some(Instant::now());
        self.list = w.summaries(self.local, &self.find);
        if let Some(t) = self.pending.as_deref().filter(|t| !t.is_empty()) {
            if let Some(s) = self.list.iter().find(|s| s.image.to_lowercase().contains(t)) {
                self.selected = Some(s.image.clone());
                self.pending = None;
            }
        }
        self.detail = self.selected.as_ref().and_then(|i| w.detail(i, self.local));
    }
}

fn time(ft: u64) -> String {
    if ft == 0 {
        String::new()
    } else {
        win::format_time(ft)
    }
}

fn pids(v: &[u32]) -> String {
    v.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
}

pub fn show(ui: &mut egui::Ui, p: &mut NetPane, running: bool) {
    // The days the background watch recorded
    if p.days_read.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
        p.days = crate::nethistory::days(&crate::nethistory::dir());
        p.days_read = Some(Instant::now());
    }
    if !p.days.is_empty() || p.day.is_some() {
        let mut chosen = p.day.clone();
        ui.horizontal(|ui| {
            ui.label("Show:");
            egui::ComboBox::from_id_salt("net-day")
                .selected_text(match &chosen {
                    None => "This watch, live".to_string(),
                    Some(d) => format!("The day {}, as the background watch recorded it", d),
                })
                .width(380.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut chosen, None, "This watch, live");
                    for d in &p.days {
                        ui.selectable_value(&mut chosen, Some(d.clone()), format!("The day {}, as the background watch recorded it", d));
                    }
                })
                .response
                .on_hover_text("The background watch writes down each day which program talked to which host, and says when a program uses the network for the first time.");
        });
        if chosen != p.day {
            p.load_day(chosen);
        }
        if p.day.is_some() {
            history(ui, p);
            return;
        }
    }
    let Some(w) = p.watch.clone() else {
        ui.add_space(20.0);
        let t = if running {
            "The network activity is not followed: tick \"Network activity\" before you start watching."
        } else {
            "Start watching to see which programs connect to which hosts."
        };
        ui.label(RichText::new(t).weak());
        return;
    };
    if p.read.is_none_or(|t| running && t.elapsed() >= REFRESH) {
        p.refresh();
    }
    if running {
        ui.ctx().request_repaint_after(REFRESH);
    }
    ui.horizontal(|ui| {
        ui.label("Find:");
        let mut changed =
            ui.add(egui::TextEdit::singleline(&mut p.find).hint_text("program, host, name or address").desired_width(260.0)).changed();
        changed |= ui
            .checkbox(&mut p.local, "Show the connections within this PC")
            .on_hover_text("Programs also talk to each other through the network functions of this PC (loopback). They are never counted in Sent and Received.")
            .changed();
        if changed {
            p.refresh();
        }
    });
    let mut note = w.source().note().to_string();
    if w.source() == Source::Trace {
        note.push_str(&format!(" {} counted.", text::plural(w.packets(), "packet")));
    }
    ui.label(RichText::new(note).small().weak());
    ui.separator();

    let traced = w.source() == Source::Trace;
    egui::TopBottomPanel::bottom("net-details").resizable(true).default_height(270.0).min_height(110.0).show_inside(ui, |ui| match &p.detail {
        Some(d) => details(ui, d, traced, &mut p.actions),
        None => {
            ui.add_space(20.0);
            ui.label(RichText::new("Select a program to see the hosts it talked to and the names it looked up.").weak());
        }
    });
    egui::CentralPanel::default().show_inside(ui, |ui| programs(ui, p, traced));
    p.actions.confirm(ui.ctx());
}

/// A day of the background watch's history: each program and host, with its times and counts.
fn history(ui: &mut egui::Ui, p: &mut NetPane) {
    ui.horizontal(|ui| {
        ui.label("Find:");
        ui.add(egui::TextEdit::singleline(&mut p.history_find).hint_text("program, host or address").desired_width(260.0));
    });
    let find = p.history_find.trim().to_lowercase();
    let rows: Vec<&crate::nethistory::Row> = p
        .history
        .iter()
        .filter(|r| find.is_empty() || r.program.to_lowercase().contains(&find) || r.host.to_lowercase().contains(&find) || r.address.contains(&find))
        .collect();
    let programs: std::collections::HashSet<String> = rows.iter().map(|r| r.program.to_uppercase()).collect();
    let bytes: u64 = rows.iter().map(|r| r.sent + r.received).sum();
    let mut note = format!("{}, {}", text::plural(programs.len() as u64, "program"), text::plural(rows.len() as u64, "host"));
    if bytes > 0 {
        note.push_str(&format!(", {} in all", text::size(bytes)));
    } else {
        note.push_str(". Bytes are counted when the background watch runs as administrator.");
    }
    ui.label(RichText::new(note).small().weak());
    if !p.first_seen.is_empty() {
        let names: Vec<String> = p.first_seen.iter().map(|(t, prog)| format!("{} at {}", etw::file_name(prog), t.get(11..16).unwrap_or(t))).collect();
        ui.label(
            RichText::new(format!("First time on the network that day: {}", names.join(", ")))
                .color(ui.visuals().warn_fg_color),
        )
        .on_hover_text(p.first_seen.iter().map(|(t, prog)| format!("{}  {}", t, prog)).collect::<Vec<_>>().join("\n"));
    }
    ui.separator();
    if rows.is_empty() {
        ui.add_space(12.0);
        ui.label(RichText::new(if p.history.is_empty() { "Nothing was recorded that day." } else { "Nothing matches." }).weak());
        return;
    }
    let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
    TableBuilder::new(ui)
        .id_salt("net-history")
        .striped(true)
        .resizable(true)
        .auto_shrink([false, false])
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(190.0).at_least(80.0).clip(true))
        .column(Column::initial(300.0).at_least(100.0).clip(true))
        .column(Column::initial(90.0).at_least(60.0).clip(true))
        .column(Column::initial(75.0).at_least(50.0).clip(true))
        .column(Column::initial(75.0).at_least(50.0).clip(true))
        .column(Column::initial(80.0).at_least(40.0).clip(true))
        .column(Column::initial(90.0).at_least(50.0).clip(true))
        .column(Column::remainder().at_least(70.0).clip(true))
        .header(row_h, |mut h| {
            for t in ["Program", "Host", "Port", "First", "Last", "Connections", "Sent", "Received"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(row_h, rows.len(), |mut row| {
                let r = rows[row.index()];
                row.col(|ui| {
                    ui.add(egui::Label::new(etw::file_name(&r.program)).truncate()).on_hover_text(&r.program);
                });
                row.col(|ui| {
                    let arrow = if r.incoming { "← " } else { "" };
                    let text = if r.host == r.address { format!("{}{}", arrow, r.address) } else { format!("{}{} ({})", arrow, r.host, r.address) };
                    ui.add(egui::Label::new(text).truncate()).on_hover_text(if r.incoming { "It connected to this PC" } else { "This PC connected to it" });
                });
                row.col(|ui| {
                    ui.label(format!("{} {}", r.proto, r.port));
                });
                row.col(|ui| {
                    ui.label(r.first.get(11..).unwrap_or(&r.first));
                });
                row.col(|ui| {
                    ui.label(r.last.get(11..).unwrap_or(&r.last));
                });
                row.col(|ui| {
                    ui.label(text::num(r.connections));
                });
                row.col(|ui| {
                    ui.label(if r.sent > 0 { text::size(r.sent) } else { String::new() });
                });
                row.col(|ui| {
                    ui.label(if r.received > 0 { text::size(r.received) } else { String::new() });
                });
            });
        });
}

fn programs(ui: &mut egui::Ui, p: &mut NetPane, traced: bool) {
    if p.list.is_empty() {
        ui.add_space(12.0);
        let t = if p.find.trim().is_empty() { "No network activity yet." } else { "No program matches." };
        ui.label(RichText::new(t).weak());
        return;
    }
    let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
    let mut clicked: Option<String> = None;
    let dash = || RichText::new("—").weak();
    // Programs of the same name are told apart by their folder
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for s in &p.list {
        *seen.entry(etw::file_name(&s.image).to_lowercase()).or_default() += 1;
    }
    let shown = |image: &str| {
        let name = etw::file_name(image);
        if seen.get(&name.to_lowercase()).copied().unwrap_or(0) > 1 {
            let folder = std::path::Path::new(image).parent().and_then(|f| f.file_name()).map(|f| f.to_string_lossy().to_string());
            if let Some(f) = folder {
                return format!("{}  ({})", name, f);
            }
        }
        name.to_string()
    };
    TableBuilder::new(ui)
        .id_salt("net-programs")
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .auto_shrink([false, false])
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(300.0).at_least(120.0).clip(true))
        .column(Column::initial(90.0))
        .column(Column::initial(90.0))
        .column(Column::initial(60.0))
        .column(Column::initial(70.0))
        .column(Column::remainder().at_least(90.0))
        .header(row_h, |mut h| {
            for t in ["Program", "Sent", "Received", "Hosts", "Names", "Last activity"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(row_h, p.list.len(), |mut row| {
                let s = &p.list[row.index()];
                row.set_selected(p.selected.as_deref() == Some(s.image.as_str()));
                row.col(|ui| {
                    ui.add(egui::Label::new(shown(&s.image)).truncate())
                        .on_hover_text(format!("{}\nProcess IDs: {}", s.image, pids(&s.pids)));
                });
                row.col(|ui| {
                    ui.label(if traced { RichText::new(text::size(s.sent)) } else { dash() });
                });
                row.col(|ui| {
                    ui.label(if traced { RichText::new(text::size(s.received)) } else { dash() });
                });
                row.col(|ui| {
                    ui.label(format!("{}{}", text::num(s.peers as u64), if s.more_peers { "+" } else { "" }));
                });
                row.col(|ui| {
                    ui.label(if traced { RichText::new(text::num(s.lookups as u64)) } else { dash() });
                });
                row.col(|ui| {
                    ui.label(time(s.last));
                });
                if row.response().clicked() {
                    clicked = Some(s.image.clone());
                }
            });
        });
    if let Some(i) = clicked {
        p.selected = Some(i);
        p.refresh();
    }
}

fn details(ui: &mut egui::Ui, d: &Detail, traced: bool, actions: &mut super::actions_ui::Actions) {
    let s = &d.summary;
    ui.horizontal(|ui| {
        ui.add(egui::Label::new(RichText::new(&s.image).strong()).truncate());
        if ui.small_button("Copy as text").on_hover_text("The hosts and names of this program").clicked() {
            ui.ctx().copy_text(as_text(d, traced));
        }
        actions.firewall_button(ui, &s.image);
    });
    actions.outcome(ui);
    let mut facts = vec![format!("Process IDs: {}", pids(&s.pids))];
    if traced {
        facts.push(netwatch::traffic(s.sent, s.received));
    }
    facts.push(format!("from {} to {}", time(s.first), time(s.last)));
    ui.label(RichText::new(facts.into_iter().filter(|f| !f.is_empty()).collect::<Vec<_>>().join("  ·  ")).weak());
    if s.more_peers {
        ui.label(RichText::new("It talked to more hosts than are listed (5,000 at most).").italics());
    }
    ui.add_space(4.0);
    let row_h = ui.text_style_height(&egui::TextStyle::Body) + 4.0;
    let size = ui.available_size();
    let down = egui::Layout::top_down(egui::Align::Min);
    ui.horizontal_top(|ui| {
        let hosts_w = if traced { size.x * 0.64 } else { size.x };
        ui.allocate_ui_with_layout(egui::vec2(hosts_w, size.y), down, |ui| hosts(ui, d, traced, row_h));
        if traced {
            ui.separator();
            let w = ui.available_width();
            ui.allocate_ui_with_layout(egui::vec2(w, size.y), down, |ui| names(ui, d, row_h));
        }
    });
}

fn hosts(ui: &mut egui::Ui, d: &Detail, traced: bool, row_h: f32) {
    ui.strong(format!("Hosts ({})", text::num(d.peers.len() as u64))).on_hover_text(if traced {
        "The name is the one the program looked up for this address, when it was seen while watching."
    } else {
        "Names are seen only as administrator: the names programs look up come from the event trace."
    });
    let mut t = TableBuilder::new(ui)
        .id_salt("net-hosts")
        .striped(true)
        .resizable(true)
        .auto_shrink([false, false])
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(220.0).at_least(80.0).clip(true))
        .column(Column::initial(170.0).clip(true))
        .column(Column::initial(44.0));
    if traced {
        t = t.column(Column::initial(76.0)).column(Column::initial(76.0));
    }
    t.column(Column::initial(80.0)).column(Column::remainder().at_least(60.0).clip(true))
        .header(row_h, |mut h| {
            let mut titles = vec!["Host", "Address", "Proto"];
            if traced {
                titles.extend(["Sent", "Received"]);
            }
            titles.extend(["Last", "Note"]);
            for t in titles {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(row_h, d.peers.len(), |mut row| {
                let (x, name) = &d.peers[row.index()];
                row.col(|ui| {
                    match name {
                        Some(n) => ui.add(egui::Label::new(n.as_str()).truncate()),
                        None => ui.label(RichText::new("—").weak()),
                    };
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(x.endpoint()).truncate());
                });
                row.col(|ui| {
                    ui.label(x.proto.label());
                });
                if traced {
                    row.col(|ui| {
                        ui.label(text::size(x.sent));
                    });
                    row.col(|ui| {
                        ui.label(text::size(x.received));
                    });
                }
                row.col(|ui| {
                    ui.label(time(x.last)).on_hover_text(format!("First: {}\nLast: {}", win::format_filetime(x.first), win::format_filetime(x.last)));
                });
                row.col(|ui| {
                    ui.label(RichText::new(note(x)).weak());
                });
            });
        });
}

/// "incoming", "already open", "this PC", "3 connections"
fn note(x: &netwatch::Peer) -> String {
    let mut v: Vec<String> = Vec::new();
    if x.incoming {
        v.push("incoming".into());
    }
    if x.local {
        v.push("this PC".into());
    }
    if x.already {
        v.push("already open".into());
    }
    if x.connections > 1 {
        v.push(format!("{} connections", text::num(x.connections as u64)));
    }
    v.join(", ")
}

fn names(ui: &mut egui::Ui, d: &Detail, row_h: f32) {
    ui.strong(format!("Names looked up ({})", text::num(d.lookups.len() as u64)));
    TableBuilder::new(ui)
        .id_salt("net-names")
        .striped(true)
        .resizable(true)
        .auto_shrink([false, false])
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(200.0).at_least(80.0).clip(true))
        .column(Column::initial(40.0))
        .column(Column::remainder().at_least(80.0).clip(true))
        .header(row_h, |mut h| {
            for t in ["Name", "Times", "Addresses found"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(row_h, d.lookups.len(), |mut row| {
                let l = &d.lookups[row.index()];
                row.col(|ui| {
                    ui.add(egui::Label::new(l.name.as_str()).truncate()).on_hover_text(format!("Last looked up at {}", win::format_filetime(l.last)));
                });
                row.col(|ui| {
                    ui.label(text::num(l.count as u64));
                });
                row.col(|ui| {
                    if l.failed {
                        ui.label(RichText::new("not found").italics());
                    } else {
                        let a: Vec<String> = l.addrs.iter().map(|a| a.to_string()).collect();
                        ui.add(egui::Label::new(RichText::new(a.join(", ")).monospace()).truncate());
                    }
                });
            });
        });
}

fn as_text(d: &Detail, traced: bool) -> String {
    let s = &d.summary;
    let mut t = format!("{}\r\nProcess IDs: {}\r\n", s.image, pids(&s.pids));
    if traced {
        t.push_str(&format!("{}\r\n", netwatch::traffic(s.sent, s.received)));
    }
    t.push_str(&format!("\r\nHosts ({}):\r\n", d.peers.len()));
    for (x, name) in &d.peers {
        let mut line = format!("  {} {}", x.proto.label(), netwatch::host(name.as_deref(), x.addr, x.port));
        let traffic = netwatch::traffic(x.sent, x.received);
        if !traffic.is_empty() {
            line.push_str(&format!("  {}", traffic));
        }
        let n = note(x);
        if !n.is_empty() {
            line.push_str(&format!("  ({})", n));
        }
        t.push_str(&line);
        t.push_str("\r\n");
    }
    if !d.lookups.is_empty() {
        t.push_str(&format!("\r\nNames looked up ({}):\r\n", d.lookups.len()));
        for l in &d.lookups {
            let found = if l.failed { "not found".to_string() } else { l.addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ") };
            t.push_str(&format!("  {} ({}×): {}\r\n", l.name, l.count, found));
        }
    }
    t
}
