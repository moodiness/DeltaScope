//! Three tracks, one time transform, selection and hover position.
use super::activity_view::{bytes, signed};
use crate::{activity::*, capture::Report, win};
use eframe::egui::{self, pos2, vec2, Align2, Color32, FontId, Pos2, Rect, Stroke};
#[derive(Default)]
pub struct Chart {
    view: Option<(u64, u64)>,
    anchor: Option<u64>,
}
const PALETTE: [Color32; 3] = [Color32::from_rgb(64, 154, 230), Color32::from_rgb(229, 144, 61), Color32::from_rgb(35, 181, 137)];
fn values(sample: &Sample, track: usize, net: bool) -> [Option<u64>; 3] {
    match track {
        0 => [sample.high_working, sample.high_private, sample.high_exec],
        1 if net => [Some(sample.peak.download), Some(sample.peak.upload), None],
        1 => [None; 3],
        _ => [sample.peak.read, sample.peak.write, None],
    }
}
impl Chart {
    pub fn show(&mut self, ui: &mut egui::Ui, s: &Session, p: &Process, report: Option<&Report>, range: &mut Option<(u64, u64)>) {
        let max = p.exit.map_or(s.elapsed_ms, |t| t.saturating_sub(s.origin_utc) / 10000).max(p.first.saturating_add(100));
        ui.horizontal_wrapped(|ui| {
            if ui.button("Fit lifetime").clicked() {
                self.view = None;
            }
            if let Some((a, b)) = *range {
                if b > a && ui.button("Zoom to selection").clicked() {
                    self.view = Some((a, b));
                }
            }
            ui.weak("Wheel to zoom • drag to select • right drag to pan • vertical marks show events and collection gaps");
        });
        let (lo, hi) = self.view.unwrap_or((p.first, max));
        let span = hi.saturating_sub(lo).max(1);
        let width = ui.available_width().max(200.);
        let (rect, response) = ui.allocate_exact_size(vec2(width, 322.), egui::Sense::click_and_drag());
        let area = rect.shrink2(vec2(7., 0.));
        let x = |ms: u64| area.left() + (ms as f64 - lo as f64) as f32 / span as f32 * area.width();
        let ms = |pt: Pos2| lo + (((pt.x - area.left()) / area.width()).clamp(0., 1.) * span as f32) as u64;
        let hover = response.hover_pos().or(response.interact_pointer_pos()).map(ms);
        if let Some(t) = hover {
            let scroll = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll != 0. && response.hovered() {
                ui.input_mut(|i| i.smooth_scroll_delta.y = 0.);
                let n = ((span as f64) * (-scroll as f64 * 0.005).exp()).max(100.).min((max - p.first) as f64) as u64;
                let start = t.saturating_sub(((t - lo) as f64 * n as f64 / span as f64) as u64).clamp(p.first, max - n);
                self.view = Some((start, start + n));
            }
            if response.dragged_by(egui::PointerButton::Secondary) {
                let dx = ui.input(|i| i.pointer.delta().x);
                let start = (lo as i64 - (dx * span as f32 / area.width()) as i64)
                    .clamp(p.first as i64, max.saturating_sub(span).max(p.first) as i64) as u64;
                self.view = Some((start, start + span));
            }
            if response.drag_started_by(egui::PointerButton::Primary) {
                self.anchor = ui.input(|i| i.pointer.press_origin()).map(ms);
            }
            if let Some(a) = self.anchor {
                *range = Some((a.min(t), a.max(t)));
            }
        }
        if response.drag_stopped() {
            self.anchor = None;
        }
        let paint = ui.painter_at(rect);
        let weak = ui.visuals().weak_text_color();
        let font = FontId::proportional(11.5);
        let net = p.network_available(s);
        let start = p.samples.partition_point(|v| v.ms < lo);
        let end = p.samples.partition_point(|v| v.ms <= hi);
        let selected = hover.and_then(|t| p.samples.range(start..end).min_by_key(|v| v.ms.abs_diff(t)));
        for (track, names) in
            [["Working set", "Private", "Executable private"], ["Download/s", "Upload/s", ""], ["Generic read/s", "Generic write/s", ""]]
                .iter()
                .enumerate()
        {
            let y = area.top() + track as f32 * 98.;
            let graph = Rect::from_min_max(pos2(area.left(), y + 23.), pos2(area.right(), y + 94.));
            paint.rect_filled(graph, 3., ui.visuals().extreme_bg_color);
            let peak = p.samples.range(start..end).flat_map(|v| values(v, track, net)).flatten().max().unwrap_or(0);
            let top = peak.max(1) as f32;
            for k in 0..=4 {
                let x = graph.left() + graph.width() * k as f32 / 4.;
                paint.line_segment([pos2(x, graph.top()), pos2(x, graph.bottom())], Stroke::new(1., weak.gamma_multiply(0.18)));
            }
            for (k, name) in names.iter().enumerate().filter(|(_, name)| !name.is_empty()) {
                let mut last = None;
                for sample in p.samples.range(start..end) {
                    let point =
                        values(sample, track, net)[k].map(|v| pos2(x(sample.ms), graph.bottom() - v as f32 / top * (graph.height() - 3.)));
                    if let (Some(a), Some(b)) = (last, point) {
                        paint.line_segment([a, b], Stroke::new(1.6, PALETTE[k]));
                    }
                    last = point;
                }
                let label = selected.map_or_else(
                    || name.to_string(),
                    |v| format!("{name}  {} B", values(v, track, net)[k].map_or("—".into(), |n| n.to_string())),
                );
                paint.text(pos2(area.left() + k as f32 * (width / 3.5), y + 11.), Align2::LEFT_CENTER, label, font.clone(), PALETTE[k]);
            }
            paint.text(pos2(area.right(), y + 11.), Align2::RIGHT_CENTER, bytes((peak > 0).then_some(peak)), font.clone(), weak);
            if let Some((a, b)) = *range {
                if a < hi && b > lo {
                    paint.rect_filled(
                        Rect::from_min_max(pos2(x(a.max(lo)), graph.top()), pos2(x(b.min(hi)), graph.bottom())),
                        0.,
                        PALETTE[0].gamma_multiply(0.20),
                    );
                }
            }
        }
        let line = |t: u64, color: Color32| {
            if (lo..=hi).contains(&t) {
                paint.line_segment([pos2(x(t), area.top() + 20.), pos2(x(t), area.bottom() - 31.)], Stroke::new(1., color));
            }
        };
        let mut tip = Vec::new();
        for g in &s.gaps {
            if g.from <= hi && g.through >= lo {
                paint.rect_filled(
                    Rect::from_min_max(pos2(x(g.from.max(lo)), area.top()), pos2(x(g.through.min(hi)), area.bottom() - 31.)),
                    0.,
                    Color32::RED.gamma_multiply(0.14),
                );
            }
        }
        for e in p.events.iter().filter(|e| (lo..=hi).contains(&e.ms)) {
            let c = match e.kind {
                Kind::Start { .. } | Kind::Exit => PALETTE[2],
                Kind::Module(_) => PALETTE[0],
                Kind::Identifier(_) => Color32::from_rgb(224, 96, 142),
                Kind::Thread { .. } => Color32::from_rgb(177, 115, 233),
                Kind::Child(_) => PALETTE[2],
                _ => continue,
            };
            paint.circle_filled(pos2(x(e.ms), area.bottom() - 27.), 2.5, c);
            if hover.is_some_and(|t| (x(t) - x(e.ms)).abs() < 4.) && tip.len() < 6 {
                tip.push(e.label());
            }
        }
        if p.id.created >= s.origin_utc {
            line(p.first, PALETTE[2]);
        }
        if p.exit.is_some() {
            line(max, Color32::LIGHT_RED);
        }
        for f in &p.findings {
            line(f.ms, PALETTE[1].gamma_multiply(0.5));
        }
        for (t, align) in [(lo, Align2::LEFT_BOTTOM), (hi, Align2::RIGHT_BOTTOM)] {
            paint.text(pos2(x(t), area.bottom()), align, win::format_time_ms(s.origin_utc + t * 10000), font.clone(), weak);
        }
        if let Some(t) = hover {
            line(t, ui.visuals().text_color());
            paint.text(
                pos2(area.center().x, area.bottom()),
                Align2::CENTER_BOTTOM,
                win::format_time_ms(s.origin_utc + t * 10000),
                font,
                weak,
            );
            if !tip.is_empty() {
                response.on_hover_text_at_pointer(tip.join("\n"));
            }
        }
        ui.weak("Green • start / child    Red • exit / gaps    Blue • DLL    Purple • cross-process    Orange • correlation. Older buckets display peaks.");
        if let Some((a, b)) = *range {
            let d = p.period(a, b);
            let unique = report.and_then(|r| {
                (r.options.mode == crate::capture::Mode::Full).then(|| {
                    r.flows
                        .iter()
                        .filter(|f| f.owner == p.id)
                        .flat_map(|f| &f.bins)
                        .filter(|v| v.ms <= b && v.ms + 99 >= a)
                        .map(|v| v.unique)
                        .sum()
                })
            });
            ui.label(format!(
                "Received {} • sent {} • unique TCP {} • private {} → {} ({}) • peak {}",
                bytes(net.then_some(d.received)),
                bytes(net.then_some(d.sent)),
                bytes(unique),
                bytes(d.private_before),
                bytes(d.private_after),
                signed(d.private_delta),
                bytes(d.peak_private)
            ));
            ui.label(format!(
                "Observed write requests {} • created {} • deleted {} • modules {} • children {}",
                bytes((s.config.files && s.traced).then_some(d.writes)),
                d.created,
                d.deleted,
                d.modules,
                d.children
            ));
            for child in s
                .processes
                .iter()
                .filter(|v| {
                    v.id != p.id
                        && s.selected(v.id, &[p.id], &[], true)
                        && v.first <= b
                        && v.exit.is_none_or(|t| t >= s.origin_utc + a * 10000)
                })
                .take(25)
            {
                let d = child.period(a, b);
                ui.weak(format!(
                    "{} • PID {} • Δ {} • ↓ {} • writes {}",
                    child.name,
                    child.id.pid,
                    signed(d.private_delta),
                    bytes(net.then_some(d.received)),
                    bytes(s.traced.then_some(d.writes))
                ));
            }
        }
    }
}
