//! Hosts inventory, network map with the BSI check, traffic monitor and events.

use crate::model::*;
use crate::theme::*;
use crate::ui::App;
use egui::{Align2, Color32, FontId, Margin, RichText, Stroke};
use std::collections::BTreeMap;

impl App {
    // ───────────────────────── Hosts ─────────────────────────
    pub fn hosts_tab(&mut self, ui: &mut egui::Ui) {
        let (known, results, labels) = {
            let c = self.shared.lock().unwrap();
            (c.known.clone(), c.results.clone(), c.labels.clone())
        };
        let online: std::collections::HashSet<String> = results.iter().map(|d| d.ip.clone()).collect();
        // Inventory: every known device, plus anything in the current results.
        let mut rows: BTreeMap<String, Vec<(String, KnownDevice)>> = BTreeMap::new();
        let mut all = known.clone();
        for d in &results {
            all.entry(d.ip.clone()).or_insert_with(|| KnownDevice {
                mac: d.mac.clone(),
                vendor: d.vendor.clone(),
                hostname: d.hostname.clone(),
                first_seen: d.first_seen.clone(),
                last_seen: d.last_seen.clone(),
                previous_ips: d.previous_ips.clone(),
                device_type: d.device_type.clone(),
                device_label: d.device_label.clone(),
                os: d.os.clone(),
                port_count: d.ports.len(),
                cve_count: d.cves.len(),
            });
        }
        let f = self.hosts_filter.to_lowercase();
        for (ip, k) in all {
            let label = labels.get(&ip).cloned().unwrap_or_default();
            if !f.is_empty() && !format!("{ip} {} {} {} {} {label}", k.hostname, k.vendor, k.os, k.device_label).to_lowercase().contains(&f) {
                continue;
            }
            rows.entry(subnet24(&ip)).or_default().push((ip, k));
        }
        let total: usize = rows.values().map(|v| v.len()).sum();
        ui.horizontal(|ui| {
            caption(ui, &format!("// INVENTORY · {total} DEVICES · {} ONLINE", online.len()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(small_button("Clear inventory", MUTED())).on_hover_text("Forget all known devices (labels are kept)").clicked() {
                    let mut c = self.shared.lock().unwrap();
                    c.known.clear();
                    c.dirty = true;
                }
                ui.add(egui::TextEdit::singleline(&mut self.hosts_filter).hint_text("Filter...").desired_width(220.0));
            });
        });
        ui.add_space(8.0);
        if rows.is_empty() {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("No devices known yet. Run a scan first.").color(MUTED()));
            });
        }
        for (net, mut list) in rows {
            list.sort_by_key(|(ip, _)| crate::blocklist::parse_ipv4(ip).unwrap_or(0));
            let with_cves = list.iter().filter(|(_, k)| k.cve_count > 0).count();
            let on = list.iter().filter(|(ip, _)| online.contains(ip)).count();
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&net).font(semibold(14.0)).color(ACCENT()));
                    ui.label(RichText::new(format!("{} hosts · {on} online · {with_cves} with CVEs", list.len())).size(12.0).color(MUTED()));
                });
                ui.add_space(6.0);
                egui::Grid::new(("hosts", &net)).striped(true).num_columns(10).spacing([14.0, 6.0]).show(ui, |ui| {
                    for h in ["IP", "HOSTNAME / LABEL", "TYPE", "VENDOR", "OS", "PORTS", "CVES", "STATUS", "FIRST SEEN", "LAST SEEN"] {
                        ui.label(RichText::new(spaced(h)).size(12.5).color(MUTED()));
                    }
                    ui.end_row();
                    for (ip, k) in &list {
                        let label = labels.get(ip).cloned().unwrap_or_default();
                        let is_on = online.contains(ip);
                        if ui.link(RichText::new(ip).font(semibold(14.0)).color(ACCENT())).on_hover_text("Show on the scan page").clicked() {
                            self.tab = crate::ui::Tab::Scan;
                            self.expanded.insert(ip.clone());
                        }
                        let name = if label.is_empty() { k.hostname.clone() } else { format!("{label} ({})", k.hostname) };
                        ui.label(RichText::new(name).size(12.5));
                        ui.label(RichText::new(format!("{} {}", crate::classify::type_glyph(&k.device_type), k.device_label)).size(12.0).color(MUTED()));
                        ui.label(RichText::new(&k.vendor).size(12.0).color(MUTED()));
                        ui.label(RichText::new(&k.os).size(11.5).color(ACCENT2()));
                        ui.label(RichText::new(k.port_count.to_string()).color(ACCENT()));
                        ui.label(RichText::new(k.cve_count.to_string()).color(if k.cve_count > 0 { DANGER() } else { MUTED() }));
                        if is_on {
                            ui.label(RichText::new("online").size(12.0).color(ACCENT2()));
                        } else {
                            ui.label(RichText::new("offline").size(12.0).color(MUTED()));
                        }
                        ui.label(RichText::new(&k.first_seen).size(11.0).color(MUTED()));
                        let mut ls = k.last_seen.clone();
                        if !k.previous_ips.is_empty() {
                            ls = format!("{ls}  (was {})", k.previous_ips.join(", "));
                        }
                        ui.label(RichText::new(ls).size(11.0).color(MUTED()));
                        ui.end_row();
                    }
                });
            });
            ui.add_space(10.0);
        }
    }

    // ───────────────────────── Map ─────────────────────────
    pub fn map_tab(&mut self, ui: &mut egui::Ui) {
        let devices = self.shared.lock().unwrap().results.clone();
        ui.horizontal(|ui| {
            for (b, t) in [(false, "Topology"), (true, "BSI architecture check")] {
                let sel = self.map_bsi == b;
                if ui.add(small_button(t, if sel { ACCENT() } else { MUTED() }).fill(if sel { SELECTED() } else { Color32::TRANSPARENT })).clicked() {
                    self.map_bsi = b;
                }
            }
            ui.add_space(10.0);
            let info = if self.map_bsi {
                let r = crate::bsi::check(&devices);
                format!("Score {}/100 · {} high · {} medium · {} passed", r.score, r.high, r.medium, r.ok)
            } else {
                format!("{} devices · red = CVE matches · click a node for details", devices.len())
            };
            ui.label(RichText::new(info).size(12.0).color(MUTED()));
        });
        ui.add_space(8.0);
        if devices.is_empty() {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("No scan results yet. Run a scan to draw the map.").color(MUTED()));
            });
            return;
        }
        if self.map_bsi {
            self.bsi_view(ui, &devices);
        } else {
            self.topology(ui, &devices);
        }
    }

    fn topology(&mut self, ui: &mut egui::Ui, devices: &[Device]) {
        let gw_idx = devices
            .iter()
            .position(|d| (d.device_type == "router" || d.device_type == "firewall") && d.ip.ends_with(".1"))
            .or_else(|| devices.iter().position(|d| d.device_type == "router" || d.device_type == "firewall"))
            .or_else(|| devices.iter().position(|d| d.ip.ends_with(".1")));
        let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, d) in devices.iter().enumerate() {
            if Some(i) != gw_idx {
                groups.entry(d.subnet()).or_default().push(i);
            }
        }
        let height = 560.0;
        card_frame().inner_margin(Margin::same(0)).show(ui, |ui| {
            let (resp, painter) = ui.allocate_painter(egui::vec2(ui.available_width(), height), egui::Sense::click());
            let rect = resp.rect;
            // faint grid
            let mut x = rect.left();
            while x < rect.right() {
                painter.line_segment([egui::pos2(x, rect.top()), egui::pos2(x, rect.bottom())], Stroke::new(1.0, Color32::from_rgb(0xf0, 0xee, 0xe9)));
                x += 40.0;
            }
            let mut y = rect.top();
            while y < rect.bottom() {
                painter.line_segment([egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)], Stroke::new(1.0, Color32::from_rgb(0xf0, 0xee, 0xe9)));
                y += 40.0;
            }
            let center = rect.center();
            let ng = groups.len().max(1) as f32;
            let mut nodes: Vec<(egui::Pos2, usize)> = vec![];
            // Subnet clusters around the gateway
            for (gi, (net, idxs)) in groups.iter().enumerate() {
                // Clusters left/right (then around) the gateway, since the canvas is wide.
                let ang = std::f32::consts::PI + gi as f32 / ng * std::f32::consts::TAU;
                let cdist = if ng == 1.0 { 0.0 } else { rect.width() * 0.27 };
                let cc = center + egui::vec2(ang.cos(), ang.sin() * 0.75) * cdist;
                let n = idxs.len().max(1) as f32;
                let radius = if ng == 1.0 { (rect.height() * 0.38).min(rect.width() * 0.4) } else { (70.0 + n * 10.0).min(rect.height() * 0.30).min(cdist * 0.7) };
                if ng > 1.0 {
                    painter.circle_stroke(cc, radius + 22.0, Stroke::new(1.0, BORDER()));
                    painter.text(cc + egui::vec2(0.0, -radius - 34.0), Align2::CENTER_CENTER, net, FontId::monospace(10.5), MUTED());
                }
                let link = Stroke::new(1.0, Color32::from_rgb(0xc9, 0xcf, 0xd6));
                if ng > 1.0 {
                    painter.line_segment([center, cc], Stroke::new(1.5, Color32::from_rgb(0xb3, 0xbb, 0xc4)));
                    painter.circle_filled(cc, 3.0, BORDER());
                }
                for (k, &i) in idxs.iter().enumerate() {
                    let a = k as f32 / n * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
                    let p = cc + egui::vec2(a.cos(), a.sin()) * radius;
                    painter.line_segment([cc, p], link);
                    nodes.push((p, i));
                }
            }
            // Gateway node
            painter.circle_filled(center, 24.0, SURFACE());
            painter.circle_stroke(center, 24.0, Stroke::new(2.0, ACCENT2()));
            painter.text(center, Align2::CENTER_CENTER, "GW", FontId::monospace(12.0), ACCENT2());
            let gw_label = gw_idx.map(|i| devices[i].ip.clone()).unwrap_or_else(|| "Gateway".into());
            painter.text(center + egui::vec2(0.0, 36.0), Align2::CENTER_CENTER, gw_label, FontId::monospace(11.0), TEXT());
            if let Some(i) = gw_idx {
                nodes.push((center, i));
            }
            let pointer = resp.interact_pointer_pos();
            let hover = resp.hover_pos();
            for (p, i) in &nodes {
                let d = &devices[*i];
                if Some(*i) == gw_idx {
                    continue;
                }
                let vuln = !d.cves.is_empty();
                let col = if vuln { DANGER() } else { ACCENT() };
                let sel = self.map_selected.as_deref() == Some(d.ip.as_str());
                painter.circle_filled(*p, 16.0, col.gamma_multiply(0.18));
                painter.circle_stroke(*p, 16.0, Stroke::new(if sel { 3.0 } else { 1.5 }, col));
                painter.text(*p, Align2::CENTER_CENTER, crate::classify::type_glyph(&d.device_type), FontId::monospace(9.5), col);
                let last = d.ip.rsplit('.').next().unwrap_or("");
                painter.text(*p + egui::vec2(0.0, 26.0), Align2::CENTER_CENTER, format!(".{last}"), FontId::monospace(10.5), TEXT());
                if let Some(h) = hover {
                    if h.distance(*p) < 18.0 {
                        painter.text(*p + egui::vec2(0.0, -28.0), Align2::CENTER_CENTER, format!("{} {}", d.ip, d.hostname), FontId::proportional(12.0), TEXT());
                    }
                }
            }
            if resp.clicked() {
                if let Some(pp) = pointer {
                    self.map_selected = nodes.iter().find(|(p, _)| p.distance(pp) < 18.0).map(|(_, i)| devices[*i].ip.clone());
                }
            }
            // legend
            let lg = rect.left_bottom() + egui::vec2(16.0, -16.0);
            painter.circle_stroke(lg, 6.0, Stroke::new(2.0, ACCENT2()));
            painter.text(lg + egui::vec2(12.0, 0.0), Align2::LEFT_CENTER, "Gateway / router", FontId::proportional(11.0), MUTED());
            painter.circle_stroke(lg + egui::vec2(130.0, 0.0), 6.0, Stroke::new(1.5, ACCENT()));
            painter.text(lg + egui::vec2(142.0, 0.0), Align2::LEFT_CENTER, "No CVEs", FontId::proportional(11.0), MUTED());
            painter.circle_stroke(lg + egui::vec2(215.0, 0.0), 6.0, Stroke::new(1.5, DANGER()));
            painter.text(lg + egui::vec2(227.0, 0.0), Align2::LEFT_CENTER, "CVE matches", FontId::proportional(11.0), MUTED());
        });
        if let Some(ip) = self.map_selected.clone() {
            if let Some(d) = devices.iter().find(|d| d.ip == ip) {
                ui.add_space(10.0);
                self.expanded.insert(d.ip.clone());
                self.device_card(ui, d);
            }
        }
    }

    fn bsi_view(&mut self, ui: &mut egui::Ui, devices: &[Device]) {
        let r = crate::bsi::check(devices);
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(strong("Network architecture check", 17.0));
            ui.label(RichText::new("BSI IT-Grundschutz Compendium 2023 · NET.1.1, NET.1.2, NET.2.1, NET.3.1, NET.3.2").size(13.0).color(MUTED()));
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                let sc = if r.score >= 80 { ACCENT2() } else if r.score >= 50 { WARN() } else { DANGER() };
                ui.vertical(|ui| {
                    ui.label(RichText::new("Score").size(13.0).color(MUTED()));
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(r.score.to_string()).font(semibold(34.0)).color(sc));
                        ui.label(RichText::new("/ 100").size(14.0).color(MUTED()));
                    });
                });
                ui.add_space(36.0);
                for (n, l) in [(r.high, "High"), (r.medium, "Medium"), (r.ok, "Passed")] {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(l).size(13.0).color(MUTED()));
                        ui.label(RichText::new(n.to_string()).font(semibold(22.0)).color(TEXT()));
                    });
                    ui.add_space(28.0);
                }
                ui.vertical(|ui| {
                    ui.label(RichText::new("Scope").size(13.0).color(MUTED()));
                    ui.label(RichText::new(format!("{} segments · {} hosts", r.segments, r.hosts)).size(14.0).color(TEXT()));
                });
            });
            ui.add_space(16.0);
            for f in &r.findings {
                let col = match f.sev { "HIGH" => DANGER(), "MEDIUM" => WARN(), "OK" => ACCENT2(), _ => ACCENT() };
                let label = match f.sev { "HIGH" => "High", "MEDIUM" => "Medium", "OK" => "Passed", _ => "Info" };
                let resp = egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).corner_radius(3).inner_margin(Margin { left: 18, right: 14, top: 10, bottom: 10 }).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(strong(&f.title, 14.0));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            badge(ui, label, col);
                            ui.label(RichText::new(format!("{} · {}", f.id, if f.prio == "MUST" { "must" } else { "should" })).monospace().size(12.0).color(FAINT()));
                        });
                    });
                    ui.label(RichText::new(&f.detail).size(13.0).color(MUTED()));
                    if !f.fix.is_empty() {
                        ui.add_space(2.0);
                        ui.label(RichText::new(format!("Recommendation: {}", f.fix)).size(13.0).color(BODY()));
                    }
                });
                let rr = resp.response.rect;
                ui.painter().rect_filled(egui::Rect::from_min_size(rr.min, egui::vec2(3.0, rr.height())), egui::CornerRadius { nw: 3, ne: 0, sw: 3, se: 0 }, col);
                ui.add_space(8.0);
            }
            ui.label(RichText::new("The results are hints based on what the scan can observe. They do not replace a full IT-Grundschutz assessment.").size(12.5).color(FAINT()));
        });
    }

    // ───────────────────────── Traffic ─────────────────────────
    pub fn traffic_tab(&mut self, ui: &mut egui::Ui) {
        let (running, polls, err, mut conns, started) = {
            let c = self.shared.lock().unwrap();
            (c.traffic.running, c.traffic.polls, c.traffic.last_error.clone(), c.traffic.connections.values().cloned().collect::<Vec<_>>(), c.traffic.started_at)
        };
        let now = now_secs();
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                caption(ui, "// TRAFFIC MONITOR");
                ui.add_space(10.0);
                if running {
                    badge(ui, "LIVE", ACCENT2());
                    let up = started.map(|s| now - s).unwrap_or(0.0) as u64;
                    ui.label(RichText::new(format!("{polls} polls · running {:02}:{:02}", up / 60, up % 60)).size(12.0).color(MUTED()));
                } else {
                    badge(ui, "STOPPED", MUTED());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(small_button("Clear", MUTED())).clicked() {
                        let mut c = self.shared.lock().unwrap();
                        c.traffic.connections.clear();
                        c.traffic.blocklist_hits.clear();
                    }
                    if running {
                        if ui.add(small_button("■ Stop", DANGER()).min_size(egui::vec2(90.0, 30.0))).clicked() {
                            crate::traffic::stop(&self.shared);
                        }
                    } else if ui.add(small_button("▶ Start monitoring", ACCENT2()).min_size(egui::vec2(140.0, 30.0))).clicked() {
                        crate::traffic::start(&self.shared);
                    }
                });
            });
            ui.label(RichText::new("Shows which local program talks to which remote address (polled every 2 s); external addresses are checked against the enabled blocklists.").size(12.0).color(MUTED()));
            if !err.is_empty() {
                ui.label(RichText::new(&err).color(WARN()));
            }
            let ext = conns.iter().filter(|c| c.external).count();
            let hits = conns.iter().filter(|c| !c.blocklist.is_empty()).count();
            let procs: std::collections::HashSet<&str> = conns.iter().map(|c| c.process.as_str()).collect();
            ui.add_space(8.0);
            ui.columns(4, |cols| {
                for (i, (v, l, c)) in [(conns.len(), "CONNECTIONS", ACCENT()), (ext, "EXTERNAL", WARN()), (procs.len(), "PROCESSES", ACCENT2()), (hits, "BLOCKLIST HITS", DANGER())].into_iter().enumerate() {
                    inner_frame().show(&mut cols[i], |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(v.to_string()).font(semibold(24.0)).color(c));
                        ui.label(RichText::new(spaced(l)).size(12.5).color(MUTED()));
                    });
                }
            });
        });
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            for (b, t) in [(true, "Grouped by host"), (false, "All connections")] {
                let sel = self.traffic_grouped == b;
                if ui.add(small_button(t, if sel { ACCENT() } else { MUTED() }).fill(if sel { SELECTED() } else { Color32::TRANSPARENT })).clicked() {
                    self.traffic_grouped = b;
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(egui::TextEdit::singleline(&mut self.traffic_filter).hint_text("Filter process / IP...").desired_width(220.0));
            });
        });
        ui.add_space(6.0);
        let f = self.traffic_filter.to_lowercase();
        conns.retain(|c| f.is_empty() || format!("{} {} {} {}", c.process, c.pid, c.raddr_ip, c.laddr).to_lowercase().contains(&f));
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if conns.is_empty() {
                ui.label(RichText::new(if running { "Waiting for connections..." } else { "Press Start monitoring to watch this computer's connections." }).color(MUTED()));
                return;
            }
            if self.traffic_grouped {
                let mut by: BTreeMap<String, Vec<&Connection>> = BTreeMap::new();
                for c in conns.iter().filter(|c| c.external) {
                    by.entry(c.raddr_ip.clone()).or_default().push(c);
                }
                let mut groups: Vec<(String, Vec<&Connection>)> = by.into_iter().collect();
                groups.sort_by_key(|(_, v)| (v.iter().all(|c| c.blocklist.is_empty()), std::cmp::Reverse(v.len())));
                egui::Grid::new("traffic_grouped").striped(true).num_columns(6).spacing([16.0, 6.0]).show(ui, |ui| {
                    for h in ["REMOTE IP", "CONNECTIONS", "PROCESSES", "PORTS", "LAST SEEN", "BLOCKLIST"] {
                        ui.label(RichText::new(spaced(h)).size(12.5).color(MUTED()));
                    }
                    ui.end_row();
                    for (ip, list) in &groups {
                        let hit: Vec<String> = list.iter().flat_map(|c| c.blocklist.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
                        ui.label(RichText::new(ip).font(semibold(14.0)).color(if hit.is_empty() { ACCENT() } else { DANGER() }));
                        ui.label(list.len().to_string());
                        let p: std::collections::BTreeSet<String> = list.iter().map(|c| format!("{} ({})", c.process, c.pid)).collect();
                        ui.label(RichText::new(p.into_iter().collect::<Vec<_>>().join(", ")).size(12.0));
                        let ports: std::collections::BTreeSet<u32> = list.iter().map(|c| c.rport).collect();
                        ui.label(RichText::new(ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")).size(12.0).color(MUTED()));
                        let last = list.iter().map(|c| c.last_seen).fold(0.0, f64::max);
                        ui.label(RichText::new(format!("{:.0}s ago", (now - last).max(0.0))).size(11.5).color(MUTED()));
                        if hit.is_empty() {
                            ui.label(RichText::new("-").color(MUTED()));
                        } else {
                            ui.label(RichText::new(hit.join(", ")).font(semibold(14.0)).color(DANGER()));
                        }
                        ui.end_row();
                    }
                });
                if groups.is_empty() {
                    ui.label(RichText::new("No external connections right now (switch to All connections for LAN traffic).").color(MUTED()));
                }
            } else {
                conns.sort_by(|a, b| (a.blocklist.is_empty(), !a.external, &a.process).cmp(&(b.blocklist.is_empty(), !b.external, &b.process)));
                egui::Grid::new("traffic_all").striped(true).num_columns(8).spacing([14.0, 6.0]).show(ui, |ui| {
                    for h in ["PROCESS", "PID", "PROTO", "LOCAL", "REMOTE", "STATE", "SCOPE", "FEED"] {
                        ui.label(RichText::new(spaced(h)).size(12.5).color(MUTED()));
                    }
                    ui.end_row();
                    for c in conns.iter().take(800) {
                        let closed = now - c.last_seen > crate::traffic::POLL_SECS * 2.0;
                        let tc = if closed { MUTED() } else { TEXT() };
                        ui.label(RichText::new(&c.process).font(semibold(14.0)).color(tc));
                        ui.label(RichText::new(c.pid.to_string()).size(12.0).color(MUTED()));
                        ui.label(RichText::new(&c.proto).size(12.0).color(MUTED()));
                        ui.label(RichText::new(&c.laddr).monospace().size(11.5).color(MUTED()));
                        ui.label(RichText::new(format!("{}:{}", c.raddr_ip, c.rport)).monospace().size(11.5).color(if c.blocklist.is_empty() { ACCENT() } else { DANGER() }));
                        ui.label(RichText::new(if closed { "closed" } else { &c.status }).size(11.5).color(MUTED()));
                        ui.label(RichText::new(if c.external { "external" } else { "LAN" }).size(11.5).color(if c.external { WARN() } else { MUTED() }));
                        ui.label(RichText::new(if c.blocklist.is_empty() { "-".into() } else { c.blocklist.join(", ") }).size(11.5).color(DANGER()));
                        ui.end_row();
                    }
                });
            }
        });
    }

    // ───────────────────────── Events ─────────────────────────
    fn filtered_events(&self) -> Vec<Event> {
        let c = self.shared.lock().unwrap();
        let t = self.ev_text.to_lowercase();
        c.events
            .iter()
            .rev()
            .filter(|e| self.ev_sev == "all" || e.severity == self.ev_sev)
            .filter(|e| self.ev_src == "all" || e.source == self.ev_src)
            .filter(|e| t.is_empty() || format!("{} {} {}", e.message, e.host, e.event_type).to_lowercase().contains(&t))
            .cloned()
            .collect()
    }

    pub fn events_tab(&mut self, ui: &mut egui::Ui) {
        let (alerts, counts) = {
            let c = self.shared.lock().unwrap();
            let cnt = |s: &str| c.events.iter().filter(|e| e.severity == s).count();
            (c.alerts.clone(), [(c.events.len(), "TOTAL", TEXT()), (cnt("critical"), "CRITICAL", CRITICAL()), (cnt("error"), "ERROR", DANGER()), (cnt("warn"), "WARN", WARN()), (cnt("info"), "INFO", TEXT())])
        };
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            caption(ui, "// EVENT LOG AND REPORT");
            ui.add_space(6.0);
            ui.columns(5, |cols| {
                for (i, (n, l, c)) in counts.iter().enumerate() {
                    egui::Frame::new().fill(CARD()).stroke(Stroke::new(1.0, BORDER())).inner_margin(Margin::symmetric(14, 10)).show(&mut cols[i], |ui| {
                        ui.set_width(ui.available_width());
                        let (r, _) = ui.allocate_exact_size(egui::vec2(3.0, 0.0), egui::Sense::hover());
                        let _ = r;
                        ui.label(RichText::new(n.to_string()).font(semibold(24.0)).color(*c));
                        ui.label(RichText::new(spaced(l)).size(12.5).color(MUTED()));
                    });
                }
            });
        });
        ui.add_space(12.0);
        // Alerts
        let open: Vec<&Alert> = alerts.iter().rev().filter(|a| !a.acknowledged).collect();
        if !open.is_empty() {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    caption(ui, &format!("// ALERTS ({})", open.len()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(small_button("Acknowledge all", ACCENT())).clicked() {
                            let mut c = self.shared.lock().unwrap();
                            for a in c.alerts.iter_mut() {
                                a.acknowledged = true;
                            }
                            c.dirty = true;
                        }
                    });
                });
                for a in open.iter().take(30) {
                    ui.horizontal(|ui| {
                        badge(ui, &a.severity.to_uppercase(), sev_color(&a.severity));
                        ui.label(RichText::new(&a.time).size(11.5).color(MUTED()));
                        ui.label(RichText::new(&a.message).size(12.5));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("✔ Ack").clicked() {
                                let mut c = self.shared.lock().unwrap();
                                if let Some(x) = c.alerts.iter_mut().find(|x| x.id == a.id) {
                                    x.acknowledged = true;
                                }
                                c.dirty = true;
                            }
                        });
                    });
                }
            });
            ui.add_space(12.0);
        }
        // Filters + export
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Severity").size(11.5).color(MUTED()));
                egui::ComboBox::from_id_salt("ev_sev").selected_text(self.ev_sev.clone()).width(100.0).show_ui(ui, |ui| {
                    for s in ["all", "critical", "error", "warn", "info"] {
                        ui.selectable_value(&mut self.ev_sev, s.to_string(), s);
                    }
                });
                ui.label(RichText::new("Source").size(11.5).color(MUTED()));
                egui::ComboBox::from_id_salt("ev_src").selected_text(self.ev_src.clone()).width(100.0).show_ui(ui, |ui| {
                    for s in ["all", "scan", "scheduler", "alert", "traffic", "system", "user"] {
                        ui.selectable_value(&mut self.ev_src, s.to_string(), s);
                    }
                });
                ui.add(egui::TextEdit::singleline(&mut self.ev_text).hint_text("Search message / host...").desired_width(220.0));
                if ui.small_button("Reset").clicked() {
                    self.ev_sev = "all".into();
                    self.ev_src = "all".into();
                    self.ev_text.clear();
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(spaced("EXPORT")).size(12.5).color(MUTED()));
                let filtered = self.filtered_events();
                let dir = self.shared.lock().unwrap().dir.join("exports");
                let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
                if ui.add(small_button("PDF", ACCENT())).clicked() {
                    let p = dir.join(format!("oculus-dei-events-{stamp}.pdf"));
                    let desc = format!("severity={} source={} text='{}'", self.ev_sev, self.ev_src, self.ev_text);
                    let msg = match crate::report::events_report(&p, &filtered, &desc) {
                        Ok(()) => {
                            open_external(&p.to_string_lossy());
                            format!("Events exported: {}", p.display())
                        }
                        Err(e) => format!("PDF export failed: {e}"),
                    };
                    self.shared.lock().unwrap().notice = Some(msg);
                }
                if ui.add(small_button("CSV", ACCENT())).clicked() {
                    let p = dir.join(format!("oculus-dei-events-{stamp}.csv"));
                    let mut s = String::from("timestamp;severity;source;event_type;host;message\n");
                    for e in &filtered {
                        let q = |x: &str| if x.contains(';') || x.contains('"') { format!("\"{}\"", x.replace('"', "\"\"")) } else { x.to_string() };
                        s.push_str(&format!("{};{};{};{};{};{}\n", e.ts, e.severity, e.source, q(&e.event_type), q(&e.host), q(&e.message)));
                    }
                    let msg = match std::fs::write(&p, s) { Ok(()) => format!("Events exported: {}", p.display()), Err(e) => format!("CSV export failed: {e}") };
                    self.shared.lock().unwrap().notice = Some(msg);
                }
                if ui.add(small_button("Syslog", ACCENT())).clicked() {
                    let p = dir.join(format!("oculus-dei-events-{stamp}.log"));
                    let mut s = String::new();
                    for e in filtered.iter().rev() {
                        let pri = match e.severity.as_str() { "warn" => 12, "error" => 11, "critical" => 10, _ => 14 };
                        let ts = chrono::NaiveDateTime::parse_from_str(&e.ts, "%Y-%m-%dT%H:%M:%S").map(|d| d.format("%b %d %H:%M:%S").to_string()).unwrap_or(e.ts.clone());
                        let host = if e.host.is_empty() { "oculus-dei" } else { &e.host };
                        s.push_str(&format!("<{pri}>{ts} {host} oculus-dei-{}: {}\n", if e.source.is_empty() { "sys" } else { &e.source }, e.message));
                    }
                    let msg = match std::fs::write(&p, s) { Ok(()) => format!("Events exported: {}", p.display()), Err(e) => format!("Syslog export failed: {e}") };
                    self.shared.lock().unwrap().notice = Some(msg);
                }
                ui.label(RichText::new(format!("{} events match the current filter", filtered.len())).size(11.5).color(MUTED()));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(small_button("Clear log", DANGER())).clicked() {
                        let mut c = self.shared.lock().unwrap();
                        c.events.clear();
                        c.dirty = true;
                    }
                });
            });
        });
        ui.add_space(12.0);
        let shown = self.filtered_events();
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            caption(ui, "// EVENTS");
            if shown.is_empty() {
                ui.label(RichText::new("No events.").color(MUTED()));
                return;
            }
            egui::Grid::new("events").striped(true).num_columns(5).spacing([14.0, 5.0]).show(ui, |ui| {
                for h in ["TIME", "SEVERITY", "SOURCE", "HOST", "MESSAGE"] {
                    ui.label(RichText::new(spaced(h)).size(12.5).color(MUTED()));
                }
                ui.end_row();
                for e in shown.iter().take(500) {
                    ui.label(RichText::new(e.ts.replace('T', " ")).monospace().size(11.0).color(MUTED()));
                    badge(ui, &e.severity.to_uppercase(), sev_color(&e.severity));
                    ui.label(RichText::new(&e.source).size(12.0).color(ACCENT()));
                    ui.label(RichText::new(if e.host.is_empty() { "-" } else { &e.host }).size(12.0).color(ACCENT2()));
                    ui.label(RichText::new(&e.message).size(12.0));
                    ui.end_row();
                }
            });
            if shown.len() > 500 {
                ui.label(RichText::new(format!("Showing the newest 500 of {}. Use export for all.", shown.len())).size(11.5).color(MUTED()));
            }
        });
    }
}
