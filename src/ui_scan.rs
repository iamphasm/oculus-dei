//! The two designs' frames and Scan pages.
//! Standard: top bar with centred tabs, a left scan-configuration sidebar, KPI cards, a terminal
//! scan log and an expandable devices table. Advanced: a cockpit bar with an inline scan toolbar,
//! a live subnet topology beside a host inspector / live console, a KPI strip and a devices table.

use crate::model::*;
use crate::scan::ScanOptions;
use crate::theme::*;
use crate::ui::{App, Section, Tab};
use egui::{Align, Align2, Color32, CornerRadius, FontId, Layout, Margin, RichText, Sense, Stroke, StrokeKind, UiBuilder};
use std::sync::atomic::Ordering;

// Terminal colours (both designs use a dark console in either mode).
const T_TEXT: Color32 = Color32::from_rgb(0xCB, 0xD5, 0xE1);
const T_TIME: Color32 = Color32::from_rgb(0x64, 0x74, 0x8B);
const T_FOUND: Color32 = Color32::from_rgb(0x34, 0xD3, 0x99);
const T_WARN: Color32 = Color32::from_rgb(0xFB, 0xBF, 0x24);
const T_CVE: Color32 = Color32::from_rgb(0xF8, 0x71, 0x71);
const T_BATCH: Color32 = Color32::from_rgb(0x7D, 0xD3, 0xFC);

fn soft(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

fn mono(t: impl Into<String>, size: f32) -> RichText {
    RichText::new(t.into()).font(FontId::monospace(size))
}

/// Small monospace tag with a soft background, e.g. "ONLINE", "AT RISK".
fn tag(ui: &mut egui::Ui, text: &str, color: Color32) -> egui::Response {
    egui::Frame::new()
        .fill(soft(color, if pal().dark { 34 } else { 22 }))
        .stroke(Stroke::new(1.0, soft(color, 70)))
        .corner_radius(4)
        .inner_margin(Margin::symmetric(6, 1))
        .show(ui, |ui| ui.label(mono(text, 10.5).color(color)))
        .response
}

/// Port chip: "22/tcp".
fn port_chip(ui: &mut egui::Ui, text: &str) {
    egui::Frame::new()
        .fill(CARD())
        .stroke(Stroke::new(1.0, pal().border_strong))
        .corner_radius(4)
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| ui.label(mono(text, 11.5).color(BODY())));
}

/// The eye mark from the designs, drawn as four cubic curves and an iris.
pub fn eye_mark(ui: &mut egui::Ui, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), Sense::hover());
    let s = size / 24.0;
    let p = |x: f32, y: f32| rect.min + egui::vec2(x * s, y * s);
    let st = Stroke::new((1.9 * s).max(0.8), color);
    for pts in [
        [p(2.5, 12.0), p(4.8, 7.3), p(8.2, 5.0), p(12.0, 5.0)],
        [p(12.0, 5.0), p(15.8, 5.0), p(19.2, 7.3), p(21.5, 12.0)],
        [p(21.5, 12.0), p(19.2, 16.7), p(15.8, 19.0), p(12.0, 19.0)],
        [p(12.0, 19.0), p(8.2, 19.0), p(4.8, 16.7), p(2.5, 12.0)],
    ] {
        ui.painter().add(egui::epaint::CubicBezierShape::from_points_stroke(pts, false, Color32::TRANSPARENT, st));
    }
    ui.painter().circle_stroke(p(12.0, 12.0), 3.2 * s, st);
    ui.painter().circle_filled(p(12.0, 12.0), 1.1 * s, color);
}

pub struct Kpi {
    pub devices: usize,
    pub clean: usize,
    pub vuln: usize,
    pub ports: usize,
    pub cves: usize,
    pub critical: usize,
    pub hosts_with_ports: usize,
    pub failed: usize,
}

pub fn max_cvss(d: &Device) -> Option<f32> {
    d.cve_details.iter().filter_map(|c| c.score).fold(None, |a: Option<f32>, s| Some(a.map_or(s, |m| m.max(s))))
}

/// Sort key for the inventory list (compared descending): scored-vulnerable hosts first by
/// highest CVSS, then vulnerable hosts not yet scored, then clean hosts; CVE count breaks ties.
fn device_risk_key(d: &Device) -> (u8, f32, usize) {
    if d.cves.is_empty() {
        (0, 0.0, 0)
    } else {
        match max_cvss(d) {
            Some(m) => (2, m, d.cves.len()),
            None => (1, 0.0, d.cves.len()),
        }
    }
}

/// IPv4 address as a sortable integer, so equal-risk hosts list in numeric address order.
fn ip_sort_key(ip: &str) -> u32 {
    let mut n = 0u32;
    for (i, part) in ip.split('.').take(4).enumerate() {
        n |= part.parse::<u32>().unwrap_or(0) << (24 - i as u32 * 8);
    }
    n
}

fn kpi(devices: &[Device]) -> Kpi {
    Kpi {
        devices: devices.len(),
        clean: devices.iter().filter(|d| d.cves.is_empty() && !d.scan_failed).count(),
        vuln: devices.iter().filter(|d| !d.cves.is_empty()).count(),
        ports: devices.iter().map(|d| d.ports.len()).sum(),
        cves: devices.iter().map(|d| d.cves.len()).sum(),
        critical: devices.iter().filter(|d| max_cvss(d).map_or(false, |m| m >= 9.0)).count(),
        hosts_with_ports: devices.iter().filter(|d| !d.ports.is_empty()).count(),
        failed: devices.iter().filter(|d| d.scan_failed).count(),
    }
}

fn pct(a: usize, b: usize) -> String {
    if b == 0 { "–".into() } else { format!("{:.1}%", a as f64 * 100.0 / b as f64) }
}

fn fmt_secs(s: f64) -> String {
    format!("{:02}:{:02}", (s as u64) / 60, (s as u64) % 60)
}

pub struct ScanSnap {
    pub running: bool,
    pub progress: u32,
    pub status: String,
    pub started: String,
    pub elapsed: f64,
    pub remaining: String,
    pub finished: bool,
}

impl App {
    fn snap(&self) -> ScanSnap {
        let c = self.shared.lock().unwrap();
        let elapsed = c.scan.started_at.map(|s| c.scan.finished_at.unwrap_or_else(now_secs) - s).unwrap_or(0.0);
        let remaining = if !c.scan.running {
            "–".into()
        } else if let (true, Some(cs)) = (c.scan.cve_total > 0 && c.scan.cve_done > 0, c.scan.cve_started_at) {
            // CVE enrichment dominates the run but barely moves the overall %; estimate from the
            // measured time per CVE and how many are left.
            let per = (now_secs() - cs) / c.scan.cve_done as f64;
            fmt_secs(per * (c.scan.cve_total - c.scan.cve_done) as f64)
        } else if c.scan.progress > 5 {
            fmt_secs(elapsed * (100.0 - c.scan.progress as f64) / c.scan.progress as f64)
        } else {
            "–".into()
        };
        ScanSnap {
            running: c.scan.running,
            progress: c.scan.progress,
            status: c.scan.status.clone(),
            started: if c.scan.started_label.is_empty() { "–".into() } else { c.scan.started_label.clone() },
            elapsed,
            remaining,
            finished: c.scan.finished_at.is_some(),
        }
    }

    /// Apply the design/mode chosen in Settings when it changes.
    pub fn theme_tick(&mut self, ctx: &egui::Context) {
        let (design, dark) = {
            let c = self.shared.lock().unwrap();
            (c.settings.design, true) // dark-only
        };
        if self.applied_theme != Some((design, dark)) {
            apply(ctx, design, dark);
            self.applied_theme = Some((design, dark));
        }
    }

    fn start_from_form(&mut self) {
        let ranges: Vec<String> = self.ranges.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
        let ranges = if ranges.is_empty() { vec![crate::netinfo::local_network().0] } else { ranges };
        self.start_scan(ScanOptions { ranges, cve_scripts: self.opt_cve, nvd: self.opt_nvd, os_detect: self.opt_os, port_mode: self.mode, from_scheduler: false });
    }

    fn stop_scan(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        let mut c = self.shared.lock().unwrap();
        c.scan.cancel_requested = true;
        c.scan.status = "Cancelling...".into();
    }

    fn discover(&self) {
        let slot = self.discovered.clone();
        std::thread::spawn(move || {
            let n = crate::netinfo::discover_networks();
            *slot.lock().unwrap() = Some(n);
        });
    }

    fn nav_items(&mut self, ui: &mut egui::Ui, advanced: bool) {
        let alerts = self.shared.lock().unwrap().unacked_alerts();
        let bar_bottom = ui.max_rect().bottom();
        for (t, name) in [(Some(Tab::Scan), "Scan"), (Some(Tab::Hosts), "Hosts"), (Some(Tab::Map), "Map"), (Some(Tab::Traffic), "Traffic"), (Some(Tab::Responder), "Responder"), (Some(Tab::Events), "Events"), (None, "Settings"), (Some(Tab::About), "About")] {
            let active = match t {
                Some(t) => self.tab == t && !self.settings_open,
                None => self.settings_open,
            };
            let text = if active { RichText::new(name).font(semibold(13.5)).color(ACCENT()) } else { RichText::new(name).size(13.5).color(BODY()) };
            let resp = ui.add(
                egui::Button::new(text)
                    .fill(if active { SELECTED() } else { Color32::TRANSPARENT })
                    .stroke(Stroke::NONE)
                    .corner_radius(6)
                    .min_size(egui::vec2(0.0, 30.0)),
            );
            if active && !advanced {
                let r = resp.rect;
                let y = bar_bottom + 12.0;
                ui.painter().line_segment([egui::pos2(r.left() + r.width() * 0.16, y), egui::pos2(r.right() - r.width() * 0.16, y)], Stroke::new(2.0, ACCENT()));
            }
            if resp.clicked() {
                match t {
                    Some(t) => {
                        self.tab = t;
                        self.settings_open = false;
                    }
                    None => self.settings_open = !self.settings_open,
                }
            }
            if t == Some(Tab::Events) && alerts > 0 {
                tag(ui, &alerts.to_string(), DANGER());
            }
        }
    }

    // ───────────────────────── Top bars ─────────────────────────
    pub fn top_bar(&mut self, ctx: &egui::Context) {
        let p = pal();
        let advanced = p.design == Design::Advanced;
        egui::TopBottomPanel::top("topbar")
            .exact_height(if advanced { 106.0 } else { 56.0 })
            .frame(egui::Frame::new().fill(p.bar).stroke(Stroke::new(1.0, p.border)).inner_margin(Margin::symmetric(20, 0)))
            .show(ctx, |ui| {
                if advanced {
                    self.advanced_bar(ui);
                } else {
                    self.standard_bar(ui);
                }
            });
    }

    /// The app's icon as the logo in the top bar.
    fn brand_box(&self, ui: &mut egui::Ui, size: f32) {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(size + 2.0, size + 2.0), Sense::hover());
        let tex = icon_texture(ui.ctx());
        let uv = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
        ui.painter().image(tex.id(), rect, uv, Color32::WHITE);
    }

    fn status_pill(&self, ui: &mut egui::Ui) {
        let s = self.snap();
        let (text, col) = if s.running { (format!("SCANNING {}%", s.progress), ACCENT()) } else { ("READY".to_string(), ACCENT2()) };
        egui::Frame::new()
            .fill(soft(col, if pal().dark { 30 } else { 20 }))
            .stroke(Stroke::new(1.0, soft(col, 90)))
            .corner_radius(6)
            .inner_margin(Margin::symmetric(10, 4))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 3.5, col);
                    ui.label(mono(text, 11.5).color(col));
                });
            });
    }

    fn standard_bar(&mut self, ui: &mut egui::Ui) {
        let full = ui.max_rect();
        ui.horizontal_centered(|ui| {
            logo(ui, 40.0).on_hover_text(APP_TITLE);
        });
        // Centred tabs (pushed right of the brand on narrow windows).
        let nav_w = 600.0;
        let cx = full.center().x.max(full.left() + 200.0 + nav_w / 2.0);
        let nav = egui::Rect::from_center_size(egui::pos2(cx, full.center().y), egui::vec2(nav_w, 32.0));
        ui.scope_builder(UiBuilder::new().max_rect(nav).layout(Layout::left_to_right(Align::Center)), |ui| self.nav_items(ui, false));
        let right = egui::Rect::from_min_max(egui::pos2(full.right() - 260.0, full.top()), full.max);
        ui.scope_builder(UiBuilder::new().max_rect(right).layout(Layout::right_to_left(Align::Center)), |ui| {
            self.status_pill(ui);
        });
    }

    fn advanced_bar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            logo(ui, 38.0).on_hover_text(APP_TITLE);
            ui.add_space(14.0);
            let (r, _) = ui.allocate_exact_size(egui::vec2(1.0, 26.0), Sense::hover());
            ui.painter().rect_filled(r, 0.0, BORDER());
            ui.add_space(8.0);
            self.nav_items(ui, true);
        });
        ui.add_space(10.0);
        // Inline quick-scan toolbar.
        let snap = self.snap();
        ui.horizontal(|ui| {
            if self.ranges.is_empty() {
                self.ranges.push(String::new());
            }
            let extra = self.ranges.len().saturating_sub(1);
            egui::Frame::new().fill(INPUT()).stroke(Stroke::new(1.0, pal().border_strong)).corner_radius(6).inner_margin(Margin::symmetric(8, 3)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.ranges[0]).frame(false).desired_width(150.0).font(egui::TextStyle::Monospace).hint_text("192.168.1.0/24"));
                    if ui.add(egui::Button::new(RichText::new("×").color(MUTED())).frame(false)).on_hover_text("Clear").clicked() {
                        self.ranges[0].clear();
                    }
                });
            });
            if extra > 0 {
                tag(ui, &format!("+{extra} more"), ACCENT());
            }
            if ui.add(small_button("+ Subnet", TEXT()).min_size(egui::vec2(0.0, 30.0))).on_hover_text("Add another VLAN / subnet (edit it under Options & Profile)").clicked() {
                self.ranges.push(String::new());
                self.adv_options_open = true;
            }
            if ui.add(small_button("Discover", TEXT()).min_size(egui::vec2(0.0, 30.0))).on_hover_text("Read the routing table and fill in every reachable network").clicked() {
                self.discover();
            }
            let label = format!("Options & Profile:  {}     ", self.mode.label());
            let opt = ui.add(
                egui::Button::new(RichText::new(label).size(13.0).color(TEXT()))
                    .fill(if self.adv_options_open { SELECTED() } else { SURFACE() })
                    .stroke(Stroke::new(1.0, pal().border_strong))
                    .min_size(egui::vec2(0.0, 30.0)),
            );
            let c = opt.rect.right_center() - egui::vec2(14.0, 0.0);
            ui.painter().add(egui::Shape::convex_polygon(vec![c + egui::vec2(-4.0, -2.0), c + egui::vec2(4.0, -2.0), c + egui::vec2(0.0, 3.0)], MUTED(), Stroke::NONE));
            if opt.clicked() {
                self.adv_options_open = !self.adv_options_open;
            }
            self.adv_options_anchor = Some(opt.rect.left_bottom());
            let (label, fill) = if snap.running { ("■  Stop Scan", DANGER()) } else { ("▶  Start Scan", ACCENT()) };
            let fg = if pal().dark { BG() } else { Color32::WHITE };
            let b = egui::Button::new(RichText::new(label).font(semibold(13.5)).color(fg)).fill(fill).stroke(Stroke::NONE).min_size(egui::vec2(120.0, 30.0));
            if ui.add(b).clicked() {
                if snap.running {
                    self.stop_scan()
                } else {
                    self.start_from_form()
                }
            }
        });
    }

    /// Options & port-profile popover of the Advanced toolbar.
    pub fn advanced_options_popover(&mut self, ctx: &egui::Context) {
        if !self.adv_options_open || pal().design != Design::Advanced {
            return;
        }
        let pos = self.adv_options_anchor.unwrap_or(egui::pos2(300.0, 100.0)) + egui::vec2(0.0, 6.0);
        let key_set = self.shared.lock().unwrap().nvd_key().is_some();
        let mut open_keys = false;
        let mut close = false;
        let shadow = ctx.style().visuals.popup_shadow;
        egui::Area::new(egui::Id::new("adv_options")).order(egui::Order::Foreground).fixed_pos(pos).show(ctx, |ui| {
            egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, pal().border_strong)).corner_radius(10).inner_margin(Margin::same(16)).shadow(shadow).show(ui, |ui| {
                ui.set_width(420.0);
                ui.horizontal(|ui| {
                    ui.label(strong("Scan options & port profile", 14.0));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(egui::Button::new(RichText::new("×").size(16.0).color(MUTED())).frame(false)).clicked() {
                            close = true;
                        }
                    });
                });
                ui.add_space(6.0);
                ui.label(RichText::new("TARGET RANGES").font(semibold(11.0)).color(MUTED()));
                let mut remove = None;
                for (i, r) in self.ranges.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(r).desired_width(340.0).font(egui::TextStyle::Monospace));
                        if ui.add(small_button("×", MUTED()).min_size(egui::vec2(28.0, 26.0))).clicked() {
                            remove = Some(i);
                        }
                    });
                }
                if let Some(i) = remove {
                    if self.ranges.len() > 1 {
                        self.ranges.remove(i);
                    } else {
                        self.ranges[0].clear();
                    }
                }
                ui.add_space(8.0);
                ui.label(RichText::new("SCANNERS").font(semibold(11.0)).color(MUTED()));
                for (on, title, sub) in [(&mut self.opt_cve, "CVE scan", "Nmap vulnerability scripts"), (&mut self.opt_os, "OS detection", "Identify each device's operating system")] {
                    ui.horizontal(|ui| {
                        toggle(ui, on);
                        ui.label(RichText::new(title).font(semibold(13.0)).color(TEXT()));
                        ui.label(RichText::new(sub).size(12.0).color(MUTED()));
                    });
                }
                ui.horizontal(|ui| {
                    toggle(ui, &mut self.opt_nvd);
                    ui.label(RichText::new("NVD enrichment").font(semibold(13.0)).color(TEXT()));
                    if key_set {
                        tag(ui, "KEY SET", ACCENT2());
                    } else if ui.link(RichText::new("Set NVD API key").size(12.0)).clicked() {
                        open_keys = true;
                    }
                });
                ui.add_space(8.0);
                ui.label(RichText::new("PORT PROFILE").font(semibold(11.0)).color(MUTED()));
                egui::Grid::new("adv_profiles").num_columns(2).spacing([8.0, 8.0]).show(ui, |ui| {
                    for (i, m) in PortMode::all().iter().enumerate() {
                        let sel = self.mode == *m;
                        let r = egui::Frame::new()
                            .fill(if sel { SELECTED() } else { CARD() })
                            .stroke(Stroke::new(1.0, if sel { ACCENT() } else { BORDER() }))
                            .corner_radius(8)
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.set_width(186.0);
                                ui.horizontal(|ui| {
                                    ui.label(mono(m.label(), 13.0).color(if sel { ACCENT() } else { TEXT() }));
                                    ui.label(mono(profile_eta(*m), 11.0).color(MUTED()));
                                });
                                ui.label(RichText::new(profile_desc(*m)).size(11.5).color(MUTED()));
                            })
                            .response;
                        if r.interact(Sense::click()).clicked() {
                            self.mode = *m;
                        }
                        if i % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
            });
        });
        if close {
            self.adv_options_open = false;
        }
        if open_keys {
            self.settings_open = true;
            self.section = Some(Section::ApiKeys);
            self.adv_options_open = false;
        }
    }

    // ───────────────────────── Standard ─────────────────────────
    /// The collapsed Scan sidebar: a slim rail with a button to bring the configuration back.
    pub fn scan_config_rail(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("scan_config_rail")
            .exact_width(36.0)
            .resizable(false)
            .frame(egui::Frame::new().fill(pal().sidebar).stroke(Stroke::new(1.0, BORDER())).inner_margin(Margin::same(0)))
            .show(ctx, |ui| {
                ui.add_space(18.0);
                ui.vertical_centered(|ui| {
                    if ui
                        .add(small_button("»", TEXT()).min_size(egui::vec2(26.0, 26.0)))
                        .on_hover_text("Show scan configuration")
                        .clicked()
                    {
                        self.scan_config_hidden = false;
                    }
                });
            });
    }

    pub fn standard_sidebar(&mut self, ctx: &egui::Context) {
        if let Some(found) = self.discovered.lock().unwrap().take() {
            self.ranges = found;
        }
        if self.sys_info.lock().unwrap().is_none() {
            *self.sys_info.lock().unwrap() = Some((None, Some("checking".into())));
            let (slot, custom) = (self.sys_info.clone(), self.shared.lock().unwrap().settings.nmap_path.clone());
            std::thread::spawn(move || {
                let bin = crate::netinfo::find_nmap(&custom);
                let ver = bin.as_ref().and_then(|b| crate::netinfo::nmap_version(b));
                *slot.lock().unwrap() = Some((bin, ver));
            });
        }
        let nmap = self.sys_info.lock().unwrap().clone().and_then(|(_, v)| v).unwrap_or_default();
        let nmap_tag = nmap
            .split_whitespace()
            .find(|w| w.chars().next().map_or(false, |c| c.is_ascii_digit()))
            .map(|v| format!("NMAP v{v}"))
            .unwrap_or_else(|| "NMAP".into());
        let key_set = self.shared.lock().unwrap().nvd_key().is_some();
        let snap = self.snap();
        egui::SidePanel::left("scan_config")
            .exact_width(336.0)
            .resizable(false)
            .frame(egui::Frame::new().fill(pal().sidebar).stroke(Stroke::new(1.0, BORDER())).inner_margin(Margin::same(0)))
            .show(ctx, |ui| {
                let footer_h = 150.0;
                let scroll_h = (ui.available_height() - footer_h).max(120.0);
                egui::ScrollArea::vertical().id_salt("sidebar").max_height(scroll_h).auto_shrink([false, false]).show(ui, |ui| {
                    egui::Frame::new().inner_margin(Margin::same(20)).show(ui, |ui| {
                        ui.set_width(292.0);
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(strong("Scan Configuration", 15.0));
                                ui.label(RichText::new("Target CIDR, NSE scripts & port depth").size(12.0).color(MUTED()));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                if ui
                                    .add(small_button("«", MUTED()).min_size(egui::vec2(26.0, 26.0)))
                                    .on_hover_text("Hide configuration \u{2014} give the results full width")
                                    .clicked()
                                {
                                    self.scan_config_hidden = true;
                                }
                                ui.add_space(6.0);
                                tag(ui, &nmap_tag, ACCENT());
                            });
                        });
                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(8.0);
                        section_head(ui, "1. NETWORK RANGES", "IPv4 / CIDR");
                        let mut remove = None;
                        for (i, r) in self.ranges.iter_mut().enumerate() {
                            egui::Frame::new().fill(INPUT()).stroke(Stroke::new(1.0, pal().border_strong)).corner_radius(6).inner_margin(Margin::symmetric(10, 5)).show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.add(egui::TextEdit::singleline(r).frame(false).desired_width(236.0).font(egui::TextStyle::Monospace).hint_text("192.168.1.0/24"));
                                    if ui.add(egui::Button::new(RichText::new("×").size(15.0).color(MUTED())).frame(false)).on_hover_text("Remove").clicked() {
                                        remove = Some(i);
                                    }
                                });
                            });
                            ui.add_space(4.0);
                        }
                        if let Some(i) = remove {
                            if self.ranges.len() > 1 {
                                self.ranges.remove(i);
                            } else {
                                self.ranges[0].clear();
                            }
                        }
                        ui.horizontal(|ui| {
                            if ui.add(small_button("+ Add VLAN / subnet", TEXT()).min_size(egui::vec2(140.0, 30.0))).clicked() {
                                self.ranges.push(String::new());
                            }
                            if ui.add(small_button("Discover networks", TEXT()).min_size(egui::vec2(140.0, 30.0))).clicked() {
                                self.discover();
                            }
                        });
                        ui.add_space(14.0);
                        section_head(ui, "2. OPTIONS", "");
                        option_row(ui, &mut self.opt_cve, "CVE scan", "Nmap vulnerability scripts", None, false);
                        option_row(ui, &mut self.opt_os, "OS detection", "Identify each device's operating system", None, false);
                        let link = if key_set { "Change NVD API key" } else { "Set NVD API key" };
                        if option_row(ui, &mut self.opt_nvd, "NVD enrichment", "CVSS scores from NVD", Some(link), key_set) {
                            self.settings_open = true;
                            self.section = Some(Section::ApiKeys);
                        }
                        ui.add_space(14.0);
                        section_head(ui, "3. PORT PROFILE", profile_eta(self.mode));
                        for m in PortMode::all() {
                            let sel = self.mode == m;
                            let resp = egui::Frame::new()
                                .fill(if sel { SELECTED() } else { SURFACE() })
                                .stroke(Stroke::new(if sel { 1.5 } else { 1.0 }, if sel { ACCENT() } else { BORDER() }))
                                .corner_radius(6)
                                .inner_margin(Margin::symmetric(12, 10))
                                .show(ui, |ui| {
                                    ui.set_width(266.0);
                                    ui.horizontal(|ui| {
                                        ui.radio_value(&mut self.mode, m, mono(m.label(), 13.0).color(TEXT()));
                                        tag(ui, profile_eta(m), MUTED());
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| depth_bars(ui, m, sel));
                                    });
                                    ui.label(RichText::new(profile_desc(m)).size(12.0).color(BODY()));
                                })
                                .response;
                            if resp.interact(Sense::click()).clicked() {
                                self.mode = m;
                            }
                            ui.add_space(6.0);
                        }
                    });
                });
                // Sticky footer
                let r = ui.cursor();
                ui.painter().line_segment([r.left_top(), egui::pos2(r.left() + 336.0, r.top())], Stroke::new(1.0, BORDER()));
                egui::Frame::new().inner_margin(Margin::same(18)).show(ui, |ui| {
                    ui.set_width(300.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Elapsed").size(12.0).color(MUTED()));
                        ui.label(mono(fmt_secs(snap.elapsed), 12.0).color(TEXT()));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(mono(snap.remaining.clone(), 12.0).color(TEXT()));
                            ui.label(RichText::new("Remaining").size(12.0).color(MUTED()));
                        });
                    });
                    progress_line(ui, snap.progress, 4.0);
                    ui.add_space(8.0);
                    let (label, fill) = if snap.running { ("Stop scan", DANGER()) } else { ("Start scan", ACCENT()) };
                    let fg = if pal().dark { BG() } else { Color32::WHITE };
                    if ui
                        .add(egui::Button::new(RichText::new(label).font(semibold(14.0)).color(fg)).fill(fill).stroke(Stroke::NONE).corner_radius(6).min_size(egui::vec2(300.0, 38.0)))
                        .clicked()
                    {
                        if snap.running {
                            self.stop_scan()
                        } else {
                            self.start_from_form()
                        }
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("Only scan networks you own or are explicitly authorized to assess.").size(11.5).color(MUTED()));
                });
            });
    }

    pub fn standard_main(&mut self, ui: &mut egui::Ui) {
        let devices = self.shared.lock().unwrap().results.clone();
        let k = kpi(&devices);
        let snap = self.snap();
        // KPI cards (click to filter the table).
        ui.columns(4, |cols| {
            let cards = [
                (0u8, "Devices", "ONLINE", ACCENT(), k.devices, TEXT(), if k.devices > 0 { "100% reachable".to_string() } else { "–".into() }),
                (3, "Without CVEs", "CLEAN", ACCENT2(), k.clean, ACCENT2(), pct(k.clean, k.devices)),
                (1, "With CVEs", "AT RISK", DANGER(), k.vuln, DANGER(), format!("{} CVEs total", k.cves)),
                (9, "Open ports", "TCP / UDP", MUTED(), k.ports, TEXT(), "Active services".into()),
            ];
            for (i, (filter, label, tg, tc, v, vc, sub)) in cards.into_iter().enumerate() {
                let sel = filter != 9 && self.table_filter == filter;
                let resp = egui::Frame::new()
                    .fill(SURFACE())
                    .stroke(Stroke::new(if sel { 2.0 } else { 1.0 }, if sel { ACCENT() } else { BORDER() }))
                    .corner_radius(6)
                    .inner_margin(Margin::symmetric(16, 14))
                    .show(&mut cols[i], |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(label).size(13.0).color(BODY()));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                tag(ui, tg, tc);
                            });
                        });
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(v.to_string()).font(semibold(28.0)).color(vc));
                            ui.with_layout(Layout::right_to_left(Align::Max), |ui| ui.label(mono(sub, 11.5).color(MUTED())));
                        });
                    })
                    .response;
                if filter != 9 && resp.interact(Sense::click()).clicked() {
                    self.table_filter = filter;
                }
            }
        });
        ui.add_space(16.0);
        // Terminal scan log
        egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).corner_radius(6).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::Frame::new().inner_margin(Margin::symmetric(16, 10)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    for c in [Color32::from_rgb(0xF8, 0x71, 0x71), Color32::from_rgb(0xFB, 0xBF, 0x24), Color32::from_rgb(0x34, 0xD3, 0x99)] {
                        let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 5.0, c);
                    }
                    ui.add_space(6.0);
                    ui.label(strong("Scan log", 13.5));
                    ui.add_space(8.0);
                    ui.label(mono(format!("Started {}   Elapsed {}   Remaining {}", snap.started, fmt_secs(snap.elapsed), snap.remaining), 12.0).color(MUTED()));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(small_button(if self.log_open { "Hide" } else { "Show" }, TEXT())).clicked() {
                            self.log_open = !self.log_open;
                        }
                        let (t, c) = if snap.running {
                            (snap.status.clone(), ACCENT())
                        } else if snap.finished {
                            (snap.status.clone(), ACCENT2())
                        } else {
                            ("Ready".to_string(), ACCENT2())
                        };
                        ui.add(egui::Label::new(RichText::new(t).font(semibold(12.5)).color(c)).truncate());
                    });
                });
            });
            if snap.running {
                progress_line(ui, snap.progress, 2.0);
            }
            if self.log_open {
                self.terminal(ui, 220.0, "No active scan. Configure targets in the left sidebar and press Start scan.", CornerRadius { nw: 0, ne: 0, sw: 6, se: 6 });
            }
        });
        ui.add_space(16.0);
        self.devices_panel(ui, &devices, &k, false);
    }

    pub fn terminal(&self, ui: &mut egui::Ui, height: f32, empty: &str, radius: CornerRadius) {
        let lines = self.shared.lock().unwrap().log.clone();
        egui::Frame::new().fill(pal().terminal).corner_radius(radius).inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::ScrollArea::vertical().id_salt(("terminal", height as i32)).max_height(height).stick_to_bottom(true).auto_shrink([false, true]).show(ui, |ui| {
                if lines.is_empty() {
                    ui.label(mono(empty, 12.5).color(T_TEXT));
                }
                for l in &lines {
                    let col = match l.cls {
                        LogCls::Info => T_TEXT,
                        LogCls::Found => T_FOUND,
                        LogCls::Batch => T_BATCH,
                        LogCls::Warn => T_WARN,
                        LogCls::Cve => T_CVE,
                    };
                    ui.horizontal(|ui| {
                        ui.label(mono(&l.t, 12.0).color(T_TIME));
                        ui.label(mono(&l.msg, 12.5).color(col));
                    });
                }
            });
        });
    }

    /// Devices table for both designs. Advanced adds a "Focus" column that selects the node on the map.
    fn devices_panel(&mut self, ui: &mut egui::Ui, devices: &[Device], k: &Kpi, advanced: bool) {
        let (last_scan, mode, running) = {
            let c = self.shared.lock().unwrap();
            (c.scan.last_scan.clone(), c.scan.last_mode, c.scan.running)
        };
        let r = if advanced { 10 } else { 6 };
        egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).corner_radius(r).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let w = ui.available_width();
            egui::Frame::new().inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
                // Title + exports/search on one row (exports stay reachable on a narrow window);
                // the filter chips wrap onto their own line below.
                ui.horizontal(|ui| {
                    ui.label(strong(if advanced { "DISCOVERED DEVICES" } else { "Discovered devices" }, if advanced { 13.0 } else { 15.0 }));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let pdf = small_button("Export PDF report", TEXT()).min_size(egui::vec2(0.0, 30.0));
                        let resp = ui.add_enabled(!running, pdf);
                        if running {
                            resp.on_hover_text("Available when the scan finishes");
                        } else if resp.clicked() {
                            self.make_report(devices, &last_scan, mode);
                        }
                        if advanced && ui.add(small_button("Export CSV", TEXT()).min_size(egui::vec2(0.0, 30.0))).clicked() {
                            self.export_devices_csv(devices);
                        }
                        ui.add(egui::TextEdit::singleline(&mut self.device_filter).hint_text("Filter IP, host, OS, port, CVE...").desired_width(220.0));
                    });
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    for (f, label, n) in [(0u8, "All", k.devices), (1, "With CVEs", k.vuln), (2, "Critical CVSS 9.0+", k.critical), (3, "Without CVEs", k.clean), (4, "Scan failed", k.failed)] {
                        if f == 4 && n == 0 {
                            continue;
                        }
                        let sel = self.table_filter == f;
                        let t = RichText::new(format!("{label} ({n})")).size(12.5).color(if sel { ACCENT() } else { BODY() });
                        let b = egui::Button::new(t)
                            .fill(if sel { SELECTED() } else { Color32::TRANSPARENT })
                            .stroke(if sel { Stroke::new(1.0, pal().accent_border) } else { Stroke::NONE })
                            .corner_radius(6);
                        if ui.add(b).clicked() {
                            self.table_filter = f;
                        }
                    }
                });
            });
            let f = self.device_filter.to_lowercase();
            let mut shown: Vec<&Device> = devices
                .iter()
                .filter(|d| match self.table_filter {
                    1 => !d.cves.is_empty(),
                    2 => max_cvss(d).map_or(false, |m| m >= 9.0),
                    3 => d.cves.is_empty() && !d.scan_failed,
                    4 => d.scan_failed,
                    _ => true,
                })
                .filter(|d| {
                    let ports = d.ports.iter().map(|p| p.port.to_string()).collect::<Vec<_>>().join(" ");
                    f.is_empty() || format!("{} {} {} {} {} {} {} {}", d.ip, d.hostname, d.vendor, d.os, d.device_label, d.label, d.cves.join(" "), ports).to_lowercase().contains(&f)
                })
                .collect();
            // Order: hosts with CVEs first, by highest CVSS (red → yellow), then hosts with CVEs
            // but no score yet, then clean hosts; ties broken by CVE count then IP.
            shown.sort_by(|a, b| device_risk_key(b).partial_cmp(&device_risk_key(a)).unwrap_or(std::cmp::Ordering::Equal).then_with(|| ip_sort_key(&a.ip).cmp(&ip_sort_key(&b.ip))));
            let inner_w = w - 32.0;
            let cols: [f32; 5] = [0.24, 0.22, 0.24, 0.17, 0.13];
            let cw = |i: usize| inner_w * cols[i] - 8.0;
            egui::Frame::new().fill(CARD()).inner_margin(Margin::symmetric(16, 8)).show(ui, |ui| {
                ui.set_width(inner_w);
                ui.horizontal(|ui| {
                    let last = if advanced { "TOPOLOGY FOCUS" } else { "POSTURE" };
                    for (i, h) in ["IP ADDRESS / HOSTNAME", "OPERATING SYSTEM & VENDOR", "OPEN PORTS", "NVD CVES & MAX CVSS", last].iter().enumerate() {
                        ui.allocate_ui(egui::vec2(cw(i), 16.0), |ui| {
                            ui.set_width(cw(i));
                            ui.label(RichText::new(*h).font(semibold(11.0)).color(MUTED()));
                        });
                    }
                });
            });
            if shown.is_empty() {
                egui::Frame::new().inner_margin(Margin::same(18)).show(ui, |ui| {
                    ui.label(RichText::new(if devices.is_empty() { "No devices yet - results appear here while the scan runs." } else { "No device matches this filter." }).color(MUTED()));
                });
            }
            for d in &shown {
                let open = self.expanded.contains(&d.ip);
                let sel_adv = advanced && self.adv_selected.as_deref() == Some(d.ip.as_str());
                let row = egui::Frame::new().fill(if open || sel_adv { SELECTED() } else { SURFACE() }).inner_margin(Margin::symmetric(16, 8)).show(ui, |ui| {
                    ui.set_width(inner_w);
                    let mut focus = false;
                    ui.horizontal(|ui| {
                        ui.allocate_ui(egui::vec2(cw(0), 34.0), |ui| {
                            ui.set_width(cw(0));
                            ui.horizontal(|ui| {
                                if !advanced {
                                    chevron(ui, open);
                                }
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    ui.add(egui::Label::new(mono(&d.ip, 13.5).color(TEXT())).truncate());
                                    let hn = if d.label.is_empty() { d.hostname.clone() } else { format!("{} ({})", d.label, d.hostname) };
                                    ui.add(egui::Label::new(RichText::new(hn).size(12.0).color(MUTED())).truncate());
                                });
                            });
                        });
                        ui.allocate_ui(egui::vec2(cw(1), 34.0), |ui| {
                            ui.set_width(cw(1));
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                ui.add(egui::Label::new(RichText::new(&d.os).size(13.0).color(TEXT())).truncate());
                                ui.add(egui::Label::new(RichText::new(&d.vendor).size(12.0).color(MUTED())).truncate());
                            });
                        });
                        ui.allocate_ui(egui::vec2(cw(2), 34.0), |ui| {
                            ui.set_width(cw(2));
                            ui.horizontal(|ui| {
                                for p in d.ports.iter().take(3) {
                                    port_chip(ui, &format!("{}/{}", p.port, p.protocol));
                                }
                                if d.ports.len() > 3 {
                                    ui.label(mono(format!("+{}", d.ports.len() - 3), 11.5).color(MUTED()));
                                }
                                if d.ports.is_empty() {
                                    ui.label(RichText::new("none").size(12.0).color(MUTED()));
                                }
                            });
                        });
                        ui.allocate_ui(egui::vec2(cw(3), 34.0), |ui| {
                            ui.set_width(cw(3));
                            if d.cves.is_empty() {
                                tag(ui, "0 CVEs", ACCENT2());
                            } else {
                                let m = max_cvss(d).map(|m| format!(" · CVSS {m:.1}")).unwrap_or_default();
                                tag(ui, &format!("{} CVEs{m}", d.cves.len()), sev_color(d.worst_severity()));
                            }
                        });
                        ui.allocate_ui(egui::vec2(cw(4), 34.0), |ui| {
                            ui.set_width(cw(4));
                            if advanced {
                                let t = if sel_adv { "● Focused" } else { "Focus" };
                                if ui.add(small_button(t, ACCENT())).clicked() {
                                    focus = true;
                                }
                            } else {
                                let (t, c) = if d.scan_failed {
                                    ("Scan failed", WARN())
                                } else if d.cves.is_empty() {
                                    ("Clean", ACCENT2())
                                } else {
                                    ("At Risk", DANGER())
                                };
                                ui.horizontal(|ui| {
                                    let (r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), Sense::hover());
                                    ui.painter().circle_filled(r.center(), 3.5, c);
                                    ui.add(egui::Label::new(RichText::new(t).font(semibold(12.5)).color(c)).truncate());
                                });
                            }
                        });
                    });
                    focus
                });
                let rr = row.response.rect;
                ui.painter().line_segment([rr.left_bottom(), rr.right_bottom()], Stroke::new(1.0, BORDER()));
                if row.inner {
                    self.adv_selected = Some(d.ip.clone());
                    self.adv_console = false;
                } else if row.response.interact(Sense::click()).clicked() {
                    if advanced {
                        self.adv_selected = Some(d.ip.clone());
                        self.adv_console = false;
                    } else if open {
                        self.expanded.remove(&d.ip);
                    } else {
                        self.expanded.insert(d.ip.clone());
                    }
                }
                if open && !advanced {
                    egui::Frame::new().fill(CARD()).inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
                        ui.set_width(inner_w);
                        // Side-by-side only when there is room; stack on a narrow window so neither
                        // the ports nor the CVE column is squeezed to the point of clipping.
                        if inner_w > 720.0 {
                            ui.columns(2, |c| {
                                services_list(&mut c[0], d);
                                cve_list(&mut c[1], d);
                            });
                        } else {
                            services_list(ui, d);
                            ui.add_space(12.0);
                            cve_list(ui, d);
                        }
                        self.label_row(ui, d);
                    });
                }
            }
            egui::Frame::new().inner_margin(Margin::symmetric(16, 10)).show(ui, |ui| {
                let hint = if advanced { "Click a row or Focus to inspect it on the map" } else { "Click any row to inspect services & NVD CVE details" };
                ui.label(RichText::new(format!("Showing {} of {} devices · {hint}", shown.len(), devices.len())).size(12.0).color(MUTED()));
            });
        });
    }

    fn label_row(&mut self, ui: &mut egui::Ui, d: &Device) {
        ui.add_space(6.0);
        let buf = self.label_edit.entry(d.ip.clone()).or_insert_with(|| d.label.clone());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Label").size(12.5).color(MUTED()));
            ui.add(egui::TextEdit::singleline(buf).hint_text("Name this device...").desired_width(200.0));
            if ui.add(small_button("Save", ACCENT())).clicked() {
                let label = buf.trim().to_string();
                let mut c = self.shared.lock().unwrap();
                if label.is_empty() {
                    c.labels.remove(&d.ip);
                } else {
                    c.labels.insert(d.ip.clone(), label.clone());
                }
                for r in c.results.iter_mut().filter(|r| r.ip == d.ip) {
                    r.label = label.clone();
                }
                c.dirty = true;
            }
            if !d.previous_ips.is_empty() {
                ui.label(RichText::new(format!("Previous IPs: {}", d.previous_ips.join(", "))).size(12.0).color(WARN()));
            }
            if !d.blocklist_feeds.is_empty() {
                tag(ui, &format!("BLOCKLISTED · {}", d.blocklist_feeds.join(", ")), DANGER());
            }
        });
    }

    fn export_devices_csv(&mut self, devices: &[Device]) {
        let dir = self.shared.lock().unwrap().dir.join("exports");
        let p = dir.join(format!("oculus-dei-devices-{}.csv", chrono::Local::now().format("%Y%m%d-%H%M%S")));
        let q = |x: &str| if x.contains(';') || x.contains('"') { format!("\"{}\"", x.replace('"', "\"\"")) } else { x.to_string() };
        let mut s = String::from("ip;hostname;label;type;vendor;os;mac;open_ports;cves;max_cvss;posture\n");
        for d in devices {
            let ports = d.ports.iter().map(|p| format!("{}/{}", p.port, p.protocol)).collect::<Vec<_>>().join(" ");
            let m = max_cvss(d).map(|m| format!("{m:.1}")).unwrap_or_default();
            s.push_str(&format!(
                "{};{};{};{};{};{};{};{};{};{};{}\n",
                d.ip,
                q(&d.hostname),
                q(&d.label),
                q(&d.device_label),
                q(&d.vendor),
                q(&d.os),
                d.mac,
                ports,
                d.cves.join(" "),
                m,
                if d.cves.is_empty() { "clean" } else { "at risk" }
            ));
        }
        let msg = match std::fs::write(&p, s) {
            Ok(()) => format!("Devices exported: {}", p.display()),
            Err(e) => format!("CSV export failed: {e}"),
        };
        self.shared.lock().unwrap().notice = Some(msg);
    }

    // ───────────────────────── Advanced ─────────────────────────
    pub fn advanced_main(&mut self, ui: &mut egui::Ui) {
        if let Some(found) = self.discovered.lock().unwrap().take() {
            self.ranges = found;
        }
        let devices = self.shared.lock().unwrap().results.clone();
        let k = kpi(&devices);
        if self.adv_selected.as_ref().map_or(true, |s| !devices.iter().any(|d| &d.ip == s)) {
            self.adv_selected = devices.iter().find(|d| !d.cves.is_empty()).or(devices.first()).map(|d| d.ip.clone());
        }
        let h = 500.0;
        let total = ui.available_width();
        let left_w = (total - 16.0) * 0.58;
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(egui::vec2(left_w, h), Layout::top_down(Align::Min), |ui| {
                ui.set_width(left_w);
                self.topology_panel(ui, &devices, h);
            });
            ui.add_space(8.0);
            let rw = total - left_w - 16.0;
            ui.allocate_ui_with_layout(egui::vec2(rw, h), Layout::top_down(Align::Min), |ui| {
                ui.set_width(rw);
                self.inspector_panel(ui, &devices, h);
            });
        });
        ui.add_space(16.0);
        // KPI strip
        let cves_tag = format!("{} CVES", k.cves);
        ui.columns(4, |cols| {
            let cards = [
                (0u8, "DEVICES", "ONLINE", ACCENT(), k.devices, TEXT(), format!("{} with open ports", k.hosts_with_ports)),
                (3, "WITHOUT CVES", "CLEAN", ACCENT2(), k.clean, ACCENT2(), format!("{} of LAN", pct(k.clean, k.devices))),
                (1, "WITH CVES", cves_tag.as_str(), DANGER(), k.vuln, DANGER(), format!("{} critical", k.critical)),
                (9, "OPEN PORTS", "TCP / UDP", pal().amber, k.ports, pal().amber, format!("Across {} hosts", k.hosts_with_ports)),
            ];
            for (i, (filter, label, tg, tc, v, vc, sub)) in cards.into_iter().enumerate() {
                let sel = filter != 9 && self.table_filter == filter;
                let resp = egui::Frame::new()
                    .fill(SURFACE())
                    .stroke(Stroke::new(1.0, if sel { pal().accent_border } else { BORDER() }))
                    .corner_radius(10)
                    .inner_margin(Margin::symmetric(16, 12))
                    .show(&mut cols[i], |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(label).font(semibold(11.5)).color(BODY()));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                tag(ui, tg, tc);
                            });
                        });
                        ui.horizontal(|ui| {
                            ui.label(mono(v.to_string(), 24.0).color(vc));
                            ui.with_layout(Layout::right_to_left(Align::Max), |ui| ui.label(RichText::new(sub).size(12.0).color(MUTED())));
                        });
                    })
                    .response;
                if filter != 9 && resp.interact(Sense::click()).clicked() {
                    self.table_filter = filter;
                }
            }
        });
        ui.add_space(16.0);
        self.devices_panel(ui, &devices, &k, true);
    }

    fn topology_panel(&mut self, ui: &mut egui::Ui, devices: &[Device], h: f32) {
        let snap = self.snap();
        let p = pal();
        egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).corner_radius(10).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::Frame::new().inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 4.0, if snap.running { p.accent } else { p.safe });
                    ui.label(strong("LIVE SUBNET TOPOLOGY", 13.0));
                    let net = devices.first().map(|d| d.subnet()).unwrap_or_else(|| self.ranges.first().cloned().unwrap_or_default());
                    tag(ui, &format!("{net} · {} Nodes", devices.len()), ACCENT());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let vuln = devices.iter().filter(|d| !d.cves.is_empty()).count();
                        for (c, t) in [(p.danger, format!("With CVEs ({vuln})")), (p.safe, format!("Clean ({})", devices.len() - vuln)), (p.accent, "Gateway".to_string())] {
                            ui.label(RichText::new(t).size(12.0).color(BODY()));
                            let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), Sense::hover());
                            ui.painter().circle_filled(r.center(), 4.0, c);
                        }
                    });
                });
            });
            let (resp, painter) = ui.allocate_painter(egui::vec2(ui.available_width(), h - 52.0), Sense::click());
            let rect = resp.rect.shrink(1.0);
            painter.rect_filled(rect, CornerRadius { nw: 0, ne: 0, sw: 10, se: 10 }, if p.dark { p.bg } else { p.subtle });
            let mut x = rect.left() + 20.0;
            while x < rect.right() {
                painter.line_segment([egui::pos2(x, rect.top()), egui::pos2(x, rect.bottom())], Stroke::new(1.0, p.grid));
                x += 40.0;
            }
            let mut y = rect.top() + 20.0;
            while y < rect.bottom() {
                painter.line_segment([egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)], Stroke::new(1.0, p.grid));
                y += 40.0;
            }
            let center = rect.center() - egui::vec2(0.0, 14.0);
            let max_r = (rect.height() * 0.5 - 58.0).min(rect.width() * 0.4);
            for f in [0.4, 0.75, 1.0] {
                painter.circle_stroke(center, max_r * f, Stroke::new(1.0, soft(p.accent, 40)));
            }
            if devices.is_empty() {
                painter.text(center + egui::vec2(0.0, 64.0), Align2::CENTER_CENTER, "Run a scan to draw the live topology", FontId::proportional(13.0), p.muted);
            }
            let gw = devices
                .iter()
                .position(|d| (d.device_type == "router" || d.device_type == "firewall") && d.ip.ends_with(".1"))
                .or_else(|| devices.iter().position(|d| d.device_type == "router" || d.device_type == "firewall"))
                .or_else(|| devices.iter().position(|d| d.ip.ends_with(".1")));
            let others: Vec<usize> = (0..devices.len()).filter(|i| Some(*i) != gw).collect();
            // Up to three rings; the outer ring first, wider than tall to fit the panel.
            let mut nodes: Vec<(egui::Pos2, usize)> = vec![];
            let caps = [10usize, 16, 24];
            let radii = [1.0f32, 0.66, 0.4];
            let mut idx = 0;
            for ring in 0..3 {
                if idx >= others.len() {
                    break;
                }
                let n = (others.len() - idx).min(caps[ring]);
                let rad = max_r * radii[ring];
                for k in 0..n {
                    let a = k as f32 / n as f32 * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2 + ring as f32 * 0.35;
                    nodes.push((center + egui::vec2(a.cos() * rad * 1.35, a.sin() * rad), others[idx + k]));
                }
                idx += n;
            }
            let sel = self.adv_selected.clone();
            for (pt, i) in &nodes {
                let d = &devices[*i];
                let selected = sel.as_deref() == Some(d.ip.as_str());
                let st = if selected {
                    Stroke::new(2.0, p.amber)
                } else if !d.cves.is_empty() {
                    Stroke::new(1.2, soft(p.danger, 150))
                } else {
                    Stroke::new(1.0, p.border_strong)
                };
                painter.line_segment([center, *pt], st);
            }
            painter.circle_filled(center, 25.0, p.surface);
            painter.circle_stroke(center, 25.0, Stroke::new(3.0, p.accent));
            painter.text(center, Align2::CENTER_CENTER, "GW", FontId::monospace(12.0), p.text);
            if let Some(g) = gw {
                label_box(&painter, center + egui::vec2(0.0, 32.0), &devices[g].ip, &devices[g].hostname, sel.as_deref() == Some(devices[g].ip.as_str()), &p);
            }
            let pointer = resp.interact_pointer_pos();
            for (pt, i) in &nodes {
                let d = &devices[*i];
                let selected = sel.as_deref() == Some(d.ip.as_str());
                let col = if d.cves.is_empty() { p.safe } else { p.danger };
                if selected {
                    let n = 24;
                    for k in (0..n).step_by(2) {
                        let a0 = k as f32 / n as f32 * std::f32::consts::TAU;
                        let a1 = (k + 1) as f32 / n as f32 * std::f32::consts::TAU;
                        painter.line_segment([*pt + egui::vec2(a0.cos(), a0.sin()) * 25.0, *pt + egui::vec2(a1.cos(), a1.sin()) * 25.0], Stroke::new(2.0, p.amber));
                    }
                }
                painter.circle_filled(*pt, 18.0, p.surface);
                painter.circle_stroke(*pt, 18.0, Stroke::new(2.5, col));
                let last = d.ip.rsplit('.').next().unwrap_or("");
                painter.text(*pt, Align2::CENTER_CENTER, format!(".{last}"), FontId::monospace(11.5), p.text);
                if !d.cves.is_empty() {
                    let b = *pt + egui::vec2(14.0, -14.0);
                    painter.circle_filled(b, 8.0, p.danger);
                    painter.text(b, Align2::CENTER_CENTER, d.cves.len().to_string(), FontId::proportional(10.0), Color32::WHITE);
                }
                label_box(&painter, *pt + egui::vec2(0.0, 24.0), &d.ip, &d.hostname, selected, &p);
            }
            if resp.clicked() {
                if let Some(pp) = pointer {
                    if let Some((_, i)) = nodes.iter().find(|(pt, _)| pt.distance(pp) < 22.0) {
                        self.adv_selected = Some(devices[*i].ip.clone());
                        self.adv_console = false;
                    } else if pp.distance(center) < 26.0 {
                        if let Some(g) = gw {
                            self.adv_selected = Some(devices[g].ip.clone());
                        }
                    }
                }
            }
            // Telemetry overlay and hint.
            let status = if snap.running { format!("SCANNING {}%", snap.progress) } else { "READY".into() };
            let text = format!("{status}  |  Elapsed: {}  Rem: {}", fmt_secs(snap.elapsed), snap.remaining);
            let galley = painter.layout_no_wrap(text, FontId::monospace(11.5), p.text);
            let tb = egui::Rect::from_min_size(rect.left_bottom() + egui::vec2(12.0, -36.0), galley.size() + egui::vec2(30.0, 12.0));
            painter.rect_filled(tb, 6.0, p.surface);
            painter.rect_stroke(tb, 6.0, Stroke::new(1.0, p.border), StrokeKind::Inside);
            painter.circle_filled(tb.left_center() + egui::vec2(10.0, 0.0), 3.5, if snap.running { p.accent } else { p.safe });
            painter.galley(tb.min + egui::vec2(20.0, 6.0), galley, p.text);
            let hg = painter.layout_no_wrap("Click any node to inspect ports & CVEs".to_string(), FontId::proportional(11.5), p.muted);
            let hb = egui::Rect::from_min_size(rect.right_bottom() + egui::vec2(-hg.size().x - 28.0, -36.0), hg.size() + egui::vec2(16.0, 12.0));
            painter.rect_filled(hb, 6.0, p.surface);
            painter.rect_stroke(hb, 6.0, Stroke::new(1.0, p.border), StrokeKind::Inside);
            painter.galley(hb.min + egui::vec2(8.0, 6.0), hg, p.muted);
        });
    }

    fn inspector_panel(&mut self, ui: &mut egui::Ui, devices: &[Device], h: f32) {
        let p = pal();
        let running = self.snap().running;
        egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).corner_radius(10).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(h);
            egui::Frame::new().inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    for (console, t) in [(false, "Host Inspector & CVEs"), (true, "Live Nmap/NSE Console")] {
                        let sel = self.adv_console == console;
                        let rt = if sel { RichText::new(t).font(semibold(13.0)).color(ACCENT()) } else { RichText::new(t).size(13.0).color(BODY()) };
                        let b = egui::Button::new(rt)
                            .fill(if sel { SELECTED() } else { Color32::TRANSPARENT })
                            .stroke(if sel { Stroke::new(1.0, p.accent_border) } else { Stroke::NONE })
                            .corner_radius(6);
                        if ui.add(b).clicked() {
                            self.adv_console = console;
                        }
                    }
                    let (r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 3.5, if running { p.accent } else { p.safe });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some(s) = &self.adv_selected {
                            ui.label(mono(s, 12.5).color(p.amber));
                        }
                    });
                });
            });
            let r = ui.cursor();
            ui.painter().line_segment([r.left_top(), egui::pos2(r.left() + ui.available_width(), r.top())], Stroke::new(1.0, BORDER()));
            egui::Frame::new().inner_margin(Margin::same(14)).show(ui, |ui| {
                if self.adv_console {
                    self.terminal(ui, h - 96.0, "Console idle. Press Start Scan to stream Nmap / NSE output here.", CornerRadius::same(8));
                    return;
                }
                let Some(d) = self.adv_selected.as_ref().and_then(|s| devices.iter().find(|d| &d.ip == s)).cloned() else {
                    ui.label(RichText::new("No host selected. Run a scan, then click a node or a table row.").color(MUTED()));
                    return;
                };
                egui::ScrollArea::vertical().id_salt("inspector").max_height(h - 84.0).auto_shrink([false, false]).show(ui, |ui| {
                    egui::Frame::new().fill(CARD()).stroke(Stroke::new(1.0, BORDER())).corner_radius(8).inner_margin(Margin::same(12)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(mono(&d.ip, 15.5).color(TEXT()));
                                let hn = if d.label.is_empty() { d.hostname.clone() } else { d.label.clone() };
                                ui.label(RichText::new(format!("{hn} · {}", d.device_label)).size(12.5).color(BODY()));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                if d.cves.is_empty() {
                                    tag(ui, "NO KNOWN CVES", ACCENT2());
                                } else {
                                    tag(ui, &format!("{} VULNERABILITIES", d.cves.len()), DANGER());
                                }
                            });
                        });
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("MAC:").size(12.0).color(MUTED()));
                            ui.label(mono(&d.mac, 12.0).color(TEXT()));
                            ui.add_space(16.0);
                            ui.label(RichText::new("Vendor:").size(12.0).color(MUTED()));
                            ui.label(RichText::new(&d.vendor).size(12.0).color(TEXT()));
                        });
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("OS Fingerprint:").size(12.0).color(MUTED()));
                            ui.label(RichText::new(&d.os).size(12.0).color(ACCENT()));
                        });
                    });
                    ui.add_space(10.0);
                    services_list(ui, &d);
                    ui.add_space(10.0);
                    cve_list(ui, &d);
                    self.label_row(ui, &d);
                });
            });
        });
    }
}

fn label_box(painter: &egui::Painter, top_center: egui::Pos2, ip: &str, host: &str, selected: bool, p: &Palette) {
    let host: String = if host.chars().count() > 18 { format!("{}...", host.chars().take(16).collect::<String>()) } else { host.to_string() };
    let g1 = painter.layout_no_wrap(ip.to_string(), FontId::monospace(10.5), p.text);
    let g2 = painter.layout_no_wrap(host, FontId::proportional(9.5), p.muted);
    let w = g1.size().x.max(g2.size().x) + 14.0;
    let r = egui::Rect::from_min_size(top_center - egui::vec2(w / 2.0, 0.0), egui::vec2(w, 28.0));
    painter.rect_filled(r, 4.0, p.surface);
    painter.rect_stroke(r, 4.0, Stroke::new(1.0, if selected { p.amber } else { p.border }), StrokeKind::Inside);
    let (s1, s2) = (g1.size(), g2.size());
    painter.galley(egui::pos2(r.center().x - s1.x / 2.0, r.top() + 2.0), g1, p.text);
    painter.galley(egui::pos2(r.center().x - s2.x / 2.0, r.top() + 15.0), g2, p.muted);
}

fn services_list(ui: &mut egui::Ui, d: &Device) {
    // Force every label here to wrap rather than extend: the page scrolls only vertically, so a
    // too-wide child would be clipped off the right edge with no way to reach it.
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("OPEN PORTS & SERVICES ({})", d.ports.len())).font(semibold(11.5)).color(BODY()));
        if d.mac != "-" && !d.mac.is_empty() {
            ui.label(mono(format!("· MAC {}", d.mac), 11.0).color(MUTED()));
        }
    });
    if d.ports.is_empty() {
        ui.label(RichText::new("No open ports found.").size(12.5).color(MUTED()));
    }
    for p in &d.ports {
        egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).corner_radius(6).inner_margin(Margin::symmetric(10, 5)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add_sized([72.0, 16.0], egui::Label::new(mono(format!("{}/{}", p.port, p.protocol), 12.0).color(ACCENT())));
                let prod = if p.product.is_empty() { p.service.clone() } else { p.product.clone() };
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let (t, c) = match p.banner_status.as_str() {
                        "active" | "open" => ("open", ACCENT2()),
                        "filtered" => ("filtered", MUTED()),
                        _ => ("unknown", MUTED()),
                    };
                    ui.label(mono(t, 11.0).color(c));
                    ui.add(egui::Label::new(mono(prod, 12.0).color(TEXT())).truncate());
                });
            });
        });
        ui.add_space(3.0);
    }
}

fn cve_list(ui: &mut egui::Ui, d: &Device) {
    let mut details = d.cve_details.clone();
    for id in &d.cves {
        if !details.iter().any(|c| &c.id == id) {
            details.push(CveInfo { id: id.clone(), severity: "UNKNOWN".into(), description: "NVD data unavailable (enrichment off, rate limit or timeout)".into(), ..Default::default() });
        }
    }
    // Highest-risk CVE first (KEV + CVSS + EPSS); unscored entries fall to the bottom.
    details.sort_by(|a, b| b.priority().partial_cmp(&a.priority()).unwrap_or(std::cmp::Ordering::Equal));
    // Wrap, don't extend: the page scrolls only vertically (see services_list).
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
    ui.label(RichText::new(format!("NVD CVE ENRICHMENT ({})", details.len())).font(semibold(11.5)).color(BODY()));
    if details.is_empty() {
        ui.label(RichText::new("No known CVEs for this host.").size(12.5).color(MUTED()));
    }
    for c in &details {
        let col = sev_color(&c.severity);
        egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).corner_radius(6).inner_margin(Margin::symmetric(10, 6)).show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            // Cap the width so a long run of badges can't stretch the card past its column and stop
            // the description from wrapping (which clipped it off the right edge on narrow windows).
            ui.set_max_width(w);
            ui.horizontal_wrapped(|ui| {
                let sc = c.score.map(|s| format!(" · {s:.1}")).unwrap_or_default();
                if tag(ui, &format!("{}{sc}", c.id), col).interact(Sense::click()).on_hover_text("Open in NVD").clicked() {
                    open_external(&format!("https://nvd.nist.gov/vuln/detail/{}", c.id));
                }
                tag(ui, &c.severity, col);
                if c.kev {
                    tag(ui, "KEV", DANGER()).on_hover_text(format!("CISA known exploited · added {} · {}", c.kev_date_added, c.kev_action));
                }
                if let Some(e) = c.epss_score {
                    tag(ui, &format!("EPSS {:.1}%", e * 100.0), MUTED());
                }
            });
            if !c.description.is_empty() {
                ui.label(RichText::new(&c.description).size(12.5).color(TEXT()));
            }
            if !c.exploits.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Exploit refs:").size(11.5).color(MUTED()));
                    for x in &c.exploits {
                        if ui.link(RichText::new(&x.label).size(11.5)).on_hover_text(&x.url).clicked() {
                            open_external(&x.url);
                        }
                    }
                });
            }
        });
        ui.add_space(3.0);
    }
}

fn section_head(ui: &mut egui::Ui, left: &str, right: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(left).font(semibold(11.5)).color(BODY()));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(mono(right, 11.0).color(MUTED()));
        });
    });
    ui.add_space(4.0);
}

/// Option row of the Standard sidebar: title, description and a switch on the right.
fn option_row(ui: &mut egui::Ui, on: &mut bool, title: &str, sub: &str, link: Option<&str>, key_set: bool) -> bool {
    let mut clicked = false;
    egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).corner_radius(6).inner_margin(Margin::symmetric(12, 10)).show(ui, |ui| {
        ui.set_width(268.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.set_width(206.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(title).font(semibold(13.0)).color(TEXT()));
                    if key_set {
                        tag(ui, "KEY SET", ACCENT2());
                    }
                });
                ui.label(RichText::new(sub).size(12.0).color(MUTED()));
                if let Some(l) = link {
                    if ui.link(RichText::new(l).size(12.0)).clicked() {
                        clicked = true;
                    }
                }
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                toggle(ui, on);
            });
        });
    });
    ui.add_space(6.0);
    clicked
}

fn progress_line(ui: &mut egui::Ui, progress: u32, h: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), h), Sense::hover());
    ui.painter().rect_filled(rect, h / 2.0, pal().subtle);
    let mut fill = rect;
    fill.set_width(rect.width() * progress.min(100) as f32 / 100.0);
    ui.painter().rect_filled(fill, h / 2.0, ACCENT());
}

/// Four little bars showing how deep a profile scans.
fn depth_bars(ui: &mut egui::Ui, m: PortMode, sel: bool) {
    let level = match m {
        PortMode::Std => 1,
        PortMode::High => 2,
        PortMode::HighPlus => 3,
        PortMode::Deep => 4,
    };
    let (rect, _) = ui.allocate_exact_size(egui::vec2(20.0, 12.0), Sense::hover());
    for i in 0..4 {
        let h = 3.0 + i as f32 * 3.0;
        let r = egui::Rect::from_min_size(egui::pos2(rect.left() + i as f32 * 5.0, rect.bottom() - h), egui::vec2(3.0, h));
        let c = if i < level {
            if sel { ACCENT() } else { MUTED() }
        } else {
            pal().border_strong
        };
        ui.painter().rect_filled(r, 1.0, c);
    }
}

pub fn profile_eta(m: PortMode) -> &'static str {
    match m {
        PortMode::Std => "~25s/host",
        PortMode::High => "~1m/host",
        PortMode::HighPlus => "minutes",
        PortMode::Deep => "~10m/host",
    }
}

pub fn profile_desc(m: PortMode) -> &'static str {
    match m {
        PortMode::Std => "Top 1000 TCP + common LAN UDP",
        PortMode::High => "All IANA-assigned TCP ports",
        PortMode::HighPlus => "All IANA-assigned TCP and UDP ports",
        PortMode::Deep => "All 65,535 TCP + UDP top 100",
    }
}

/// Small row chevron: right when closed, down when open.
fn chevron(ui: &mut egui::Ui, open: bool) {
    let (r, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), Sense::hover());
    let c = r.center();
    let pts = if open {
        vec![c + egui::vec2(-4.0, -2.0), c + egui::vec2(4.0, -2.0), c + egui::vec2(0.0, 3.0)]
    } else {
        vec![c + egui::vec2(-2.0, -4.0), c + egui::vec2(3.0, 0.0), c + egui::vec2(-2.0, 4.0)]
    };
    ui.painter().add(egui::Shape::convex_polygon(pts, MUTED(), Stroke::NONE));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CveInfo, Device};

    fn dev(ip: &str, cves: &[(f32, bool)]) -> Device {
        let mut d = Device::new_bare(ip);
        for (i, (score, _)) in cves.iter().enumerate() {
            let id = format!("CVE-2024-{:04}", i);
            d.cves.push(id.clone());
            d.cve_details.push(CveInfo { id, score: Some(*score), ..Default::default() });
        }
        d
    }

    #[test]
    fn inventory_sorts_risky_hosts_first_then_clean() {
        let clean = dev("192.168.1.5", &[]);
        let medium = dev("192.168.1.20", &[(5.5, false)]);
        let critical = dev("192.168.1.10", &[(9.8, false), (4.0, false)]);
        let mut list: Vec<&Device> = vec![&clean, &medium, &critical];
        list.sort_by(|a, b| device_risk_key(b).partial_cmp(&device_risk_key(a)).unwrap().then_with(|| ip_sort_key(&a.ip).cmp(&ip_sort_key(&b.ip))));
        let order: Vec<&str> = list.iter().map(|d| d.ip.as_str()).collect();
        assert_eq!(order, vec!["192.168.1.10", "192.168.1.20", "192.168.1.5"]);
    }

    #[test]
    fn vulnerable_host_without_score_ranks_above_clean() {
        let mut unscored = Device::new_bare("10.0.0.2");
        unscored.cves.push("CVE-2024-9999".into()); // no cve_details -> no score yet
        let clean = Device::new_bare("10.0.0.1");
        assert!(device_risk_key(&unscored) > device_risk_key(&clean));
    }

    #[test]
    fn ip_key_orders_numerically() {
        assert!(ip_sort_key("192.168.1.2") < ip_sort_key("192.168.1.10"));
    }
}
