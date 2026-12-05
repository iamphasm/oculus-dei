//! Settings drawer: API keys (NVD), scheduler and alerts, blocklists, history and reports, system check.

use crate::model::*;
use crate::theme::*;
use crate::ui::{App, Section};
use egui::{Color32, Margin, RichText, Stroke};

fn masked(k: &str) -> String {
    let n = k.chars().count();
    if n <= 12 {
        "*".repeat(n)
    } else {
        let a: String = k.chars().take(8).collect();
        let b: String = k.chars().skip(n - 4).collect();
        format!("{a}****{b}")
    }
}

impl App {
    pub fn settings_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if self.section.is_some() && ui.add(small_button("< Back", MUTED())).clicked() {
                self.section = None;
            }
            let title = match self.section {
                None => "⚙ Settings",
                Some(Section::Design) => "Design",
                Some(Section::ApiKeys) => "API keys (NVD)",
                Some(Section::Scheduler) => "Scheduler & alerts",
                Some(Section::Blocklists) => "Blocklist feeds",
                Some(Section::History) => "Scan history & saved reports",
                Some(Section::System) => "System check & diagnostics",
                Some(Section::Updates) => "Updates",
            };
            ui.label(RichText::new(title).font(semibold(17.0)));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(small_button("Close ✖", MUTED())).clicked() {
                    self.settings_open = false;
                    self.section = None;
                }
            });
        });
        ui.add_space(10.0);
        egui::ScrollArea::vertical().id_salt("settings_scroll").auto_shrink([false, false]).show(ui, |ui| match self.section {
            None => self.settings_home(ui),
            Some(Section::Design) => self.design_ui(ui),
            Some(Section::ApiKeys) => self.api_keys(ui),
            Some(Section::Scheduler) => self.scheduler_ui(ui),
            Some(Section::Blocklists) => self.blocklists_ui(ui),
            Some(Section::History) => self.history_ui(ui),
            Some(Section::System) => self.system_ui(ui),
            Some(Section::Updates) => self.updates_ui(ui),
        });
    }

    fn settings_home(&mut self, ui: &mut egui::Ui) {
        let key_set = self.shared.lock().unwrap().nvd_key().is_some();
        let design_name = match self.shared.lock().unwrap().settings.design { Design::Standard => "Standard", Design::Advanced => "Advanced" };
        let cards = [
            (Section::Design, "◐ Design", format!("Theme: {design_name} (dark)")),
            (Section::ApiKeys, "🔑 API keys - NVD", if key_set { "NVD API key is set · faster CVE lookups".to_string() } else { "No NVD API key yet · set one for faster CVE lookups".to_string() }),
            (Section::Scheduler, "⏱ Scheduler & auto-scan", "Interval, daily or weekly scans · new-device and CVE alerts".to_string()),
            (Section::Blocklists, "⛔ Blocklist feeds", "FireHOL / Spamhaus / Emerging Threats · custom entries · IP lookup".to_string()),
            (Section::History, "📁 Scan history & saved reports", "Past scans · archived PDF reports · clear all previous scans".to_string()),
            (Section::Updates, "⬆ Updates", self.update_summary()),
            (Section::System, "🔧 System check & diagnostics", "Nmap status · port lists · KEV catalog · data folder".to_string()),
        ];
        for (s, title, sub) in cards {
            let resp = egui::Frame::new()
                .fill(CARD())
                .stroke(Stroke::new(1.0, if s == Section::ApiKeys && !key_set { WARN().gamma_multiply(0.6) } else { BORDER() }))
                .corner_radius(4)
                .inner_margin(Margin::symmetric(16, 12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(title).font(semibold(14.5)).color(ACCENT()));
                    ui.label(RichText::new(sub).size(11.5).color(MUTED()));
                })
                .response;
            if resp.interact(egui::Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                self.section = Some(s);
            }
            ui.add_space(8.0);
        }
        ui.add_space(8.0);
        egui::Frame::new().fill(CARD()).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(3.0, 16.0), egui::Sense::hover());
                ui.painter().rect_filled(r, 0.0, ACCENT2());
                ui.label(RichText::new("Tip: press Esc to close").size(11.0).color(MUTED()));
            });
        });
    }

    // ───────────── Design ─────────────
    fn design_ui(&mut self, ui: &mut egui::Ui) {
        let design = self.shared.lock().unwrap().settings.design;
        let mut chosen = design;
        ui.label(RichText::new("Theme").font(semibold(14.0)).color(TEXT()));
        ui.label(RichText::new("Choose how Oculus Dei looks. Both designs run dark. The change applies at once and is remembered.").size(12.5).color(MUTED()));
        ui.add_space(8.0);
        for (d, title, sub) in [
            (Design::Standard, "Standard", "Dedicated left sidebar & enterprise workspace. Scan settings on the left, results table on the right."),
            (Design::Advanced, "Advanced", "Interactive topology & live audit cockpit. Quick-scan toolbar, live network map with host inspector and console."),
        ] {
            let sel = design == d;
            let resp = egui::Frame::new()
                .fill(if sel { SELECTED() } else { SURFACE() })
                .stroke(Stroke::new(if sel { 2.0 } else { 1.0 }, if sel { ACCENT() } else { BORDER() }))
                .corner_radius(8)
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        design_preview(ui, d);
                        ui.add_space(8.0);
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.radio_value(&mut chosen, d, RichText::new(title).font(semibold(14.0)).color(TEXT()));
                                if sel {
                                    badge(ui, "In use", ACCENT());
                                }
                            });
                            ui.label(RichText::new(sub).size(12.0).color(BODY()));
                        });
                    });
                })
                .response;
            if resp.interact(egui::Sense::click()).clicked() {
                chosen = d;
            }
            ui.add_space(8.0);
        }
        if chosen != design {
            let mut c = self.shared.lock().unwrap();
            c.settings.design = chosen;
            let m = format!("Design changed to {}", if chosen == Design::Standard { "Standard" } else { "Advanced" });
            c.event("info", "user", "design_change", "", &m);
            c.dirty = true;
        }
    }

    // ───────────── API keys ─────────────
    fn api_keys(&mut self, ui: &mut egui::Ui) {
        let (saved, env, in_use, prefer, dir) = {
            let c = self.shared.lock().unwrap();
            (c.settings.nvd_api_key.clone(), c.nvd_key_from_env(), c.nvd_key(), c.settings.prefer_nvd_with_key, c.dir.clone())
        };
        inner_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("NVD API key").font(semibold(15.0)).color(ACCENT()));
            ui.label(
                RichText::new("Oculus Dei looks up CVSS scores in the NVD CVE API 2.0. Without a key NVD allows about 5 requests per 30 seconds; with a free key about 50, so CVE enrichment is roughly ten times faster.")
                    .size(12.0)
                    .color(TEXT()),
            );
            ui.add_space(4.0);
            if ui.link(RichText::new("Request a free key at nvd.nist.gov").size(12.0)).clicked() {
                open_external("https://nvd.nist.gov/developers/request-an-api-key");
            }
            ui.add_space(10.0);
            match &in_use {
                Some(k) => {
                    ui.horizontal(|ui| {
                        badge(ui, "KEY IN USE", ACCENT2());
                        ui.label(RichText::new(masked(k)).monospace().color(ACCENT2()));
                    });
                    if env {
                        ui.label(RichText::new("Taken from the NVD_API_KEY environment variable (it overrides the saved key).").size(11.5).color(WARN()));
                    }
                }
                None => {
                    ui.horizontal(|ui| {
                        badge(ui, "NO KEY", WARN());
                        ui.label(RichText::new("CVE lookups use NVD's slow public rate limit.").size(12.0).color(MUTED()));
                    });
                }
            }
            ui.add_space(10.0);
            ui.label(RichText::new(spaced("PASTE YOUR KEY")).size(12.5).color(MUTED()));
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.key_input).password(!self.key_show).hint_text("Paste your NVD API key here").desired_width(330.0).font(egui::TextStyle::Monospace));
                ui.checkbox(&mut self.key_show, "show");
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let k = self.key_input.trim().to_string();
                if ui.add_enabled(!k.is_empty(), small_button("Save key", ACCENT2())).clicked() {
                    let mut c = self.shared.lock().unwrap();
                    c.settings.nvd_api_key = k.clone();
                    c.event("info", "user", "nvd_key_set", "", "NVD API key saved");
                    c.save();
                    c.notice = Some("NVD API key saved. It is used from the next CVE lookup.".into());
                    self.key_input.clear();
                }
                let test_key = if !k.is_empty() { Some(k.clone()) } else { in_use.clone() };
                if ui.add_enabled(test_key.is_some(), small_button("Test key", ACCENT())).clicked() {
                    let slot = self.key_test.clone();
                    *slot.lock().unwrap() = Some(Ok("Testing...".into()));
                    let key = test_key.unwrap_or_default();
                    std::thread::spawn(move || {
                        let r = crate::cve::test_nvd_key(&key);
                        *slot.lock().unwrap() = Some(r);
                    });
                }
                if ui.add_enabled(!saved.is_empty(), small_button("Remove saved key", DANGER())).clicked() {
                    let mut c = self.shared.lock().unwrap();
                    c.settings.nvd_api_key.clear();
                    c.event("info", "user", "nvd_key_removed", "", "NVD API key removed");
                    c.save();
                    *self.key_test.lock().unwrap() = None;
                }
            });
            if let Some(r) = self.key_test.lock().unwrap().clone() {
                ui.add_space(4.0);
                match r {
                    Ok(m) => ui.label(RichText::new(m).size(12.0).color(ACCENT2())),
                    Err(e) => ui.label(RichText::new(e).size(12.0).color(DANGER())),
                };
            }
            ui.add_space(10.0);
            let mut p = prefer;
            if ui.checkbox(&mut p, "Ask NVD first when a key is set (otherwise CIRCL first, NVD as fallback)").changed() {
                let mut c = self.shared.lock().unwrap();
                c.settings.prefer_nvd_with_key = p;
                c.dirty = true;
            }
        });
        ui.add_space(10.0);
        inner_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Where the key lives").font(semibold(14.0)));
            ui.label(RichText::new(format!("Saved in {} (field nvd_api_key), only on this computer.", dir.join("state.json").display())).size(11.5).color(MUTED()));
            ui.label(RichText::new("Alternative: set the NVD_API_KEY environment variable before starting Oculus Dei; it takes priority over the saved key.").size(11.5).color(MUTED()));
            ui.label(RichText::new("The key is sent only to services.nvd.nist.gov, in the apiKey request header. Only CVE IDs are sent to lookup services, never your scanned addresses.").size(11.5).color(MUTED()));
        });
    }

    // ───────────── Scheduler ─────────────
    fn scheduler_ui(&mut self, ui: &mut egui::Ui) {
        let mut s = self.shared.lock().unwrap().scheduler.clone();
        let before = format!("{:?}", (s.enabled, s.mode, s.interval_minutes, &s.time, s.weekdays, s.port_mode, s.alert_new_device, s.alert_cve));
        inner_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                toggle(ui, &mut s.enabled);
                ui.label(RichText::new("Automatic scans").font(semibold(14.0)));
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.radio_value(&mut s.mode, SchedMode::Interval, "Interval");
                ui.radio_value(&mut s.mode, SchedMode::Daily, "Daily");
                ui.radio_value(&mut s.mode, SchedMode::Weekly, "Weekly");
            });
            match s.mode {
                SchedMode::Interval => {
                    ui.horizontal(|ui| {
                        ui.label("Every");
                        ui.add(egui::DragValue::new(&mut s.interval_minutes).range(5..=10080));
                        ui.label("minutes");
                    });
                }
                _ => {
                    ui.horizontal(|ui| {
                        ui.label("At (HH:MM)");
                        ui.add(egui::TextEdit::singleline(&mut s.time).desired_width(70.0));
                    });
                    if s.mode == SchedMode::Weekly {
                        ui.horizontal(|ui| {
                            for (i, d) in ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"].iter().enumerate() {
                                ui.checkbox(&mut s.weekdays[i], *d);
                            }
                        });
                    }
                }
            }
            ui.add_space(6.0);
            ui.label(RichText::new("Ranges (comma separated; empty = this computer's network)").size(11.5).color(MUTED()));
            ui.add(egui::TextEdit::singleline(&mut self.sched_ranges).desired_width(f32::INFINITY));
            ui.horizontal(|ui| {
                ui.label("Port profile");
                egui::ComboBox::from_id_salt("sched_mode").selected_text(s.port_mode.label()).show_ui(ui, |ui| {
                    for m in PortMode::all() {
                        ui.selectable_value(&mut s.port_mode, m, m.title());
                    }
                });
            });
            ui.add_space(6.0);
            ui.label(RichText::new(format!("Last run: {}", s.last_run.clone().unwrap_or("-".into()))).size(11.5).color(MUTED()));
            ui.label(RichText::new("Scheduled scans run while Oculus Dei is open.").size(11.5).color(MUTED()));
        });
        ui.add_space(10.0);
        inner_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Alerts").font(semibold(14.0)));
            ui.checkbox(&mut s.alert_new_device, "Alert when a new device appears");
            ui.checkbox(&mut s.alert_cve, "Alert when CVEs are found on a device");
            ui.label(RichText::new("IP changes of known devices (same MAC) are always reported.").size(11.5).color(MUTED()));
        });
        let ranges: Vec<String> = self.sched_ranges.split(',').map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
        let after = format!("{:?}", (s.enabled, s.mode, s.interval_minutes, &s.time, s.weekdays, s.port_mode, s.alert_new_device, s.alert_cve));
        let mut c = self.shared.lock().unwrap();
        if before != after || c.scheduler.ranges != ranges {
            s.ranges = ranges;
            if s.enabled != c.scheduler.enabled {
                let m = if s.enabled { "Scheduler enabled" } else { "Scheduler disabled" };
                c.event("info", "scheduler", "scheduler_change", "", m);
            }
            c.scheduler = s;
            c.dirty = true;
        }
    }

    // ───────────── Blocklists ─────────────
    fn blocklists_ui(&mut self, ui: &mut egui::Ui) {
        let (feeds, customs, idx_len) = {
            let c = self.shared.lock().unwrap();
            (c.feeds.clone(), c.custom_entries.clone(), c.block_index.len())
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("{idx_len} active entries in the lookup index")).size(12.0).color(MUTED()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(small_button("Update all enabled", ACCENT())).clicked() {
                    let shared = self.shared.clone();
                    let ids: Vec<u32> = feeds.iter().filter(|f| f.enabled).map(|f| f.id).collect();
                    std::thread::spawn(move || {
                        for id in ids {
                            crate::blocklist::update_feed(&shared, id);
                        }
                    });
                }
            });
        });
        ui.add_space(6.0);
        for f in &feeds {
            inner_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let mut en = f.enabled;
                    if toggle(ui, &mut en).changed() {
                        let mut c = self.shared.lock().unwrap();
                        if let Some(x) = c.feeds.iter_mut().find(|x| x.id == f.id) {
                            x.enabled = en;
                        }
                        c.rebuild_block_index();
                        c.dirty = true;
                        drop(c);
                        if en && f.entry_count == 0 {
                            let (shared, id) = (self.shared.clone(), f.id);
                            std::thread::spawn(move || crate::blocklist::update_feed(&shared, id));
                        }
                    }
                    ui.label(RichText::new(&f.name).font(semibold(14.0)).color(if f.enabled { ACCENT() } else { TEXT() }));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if f.is_custom && ui.add(small_button("Delete", DANGER())).clicked() {
                            let mut c = self.shared.lock().unwrap();
                            c.feeds.retain(|x| x.id != f.id);
                            let _ = std::fs::remove_file(c.dir.join("blocklists").join(format!("feed_{}.txt", f.id)));
                            c.rebuild_block_index();
                            c.dirty = true;
                        }
                        if ui.add(small_button("Update", ACCENT())).clicked() {
                            let (shared, id) = (self.shared.clone(), f.id);
                            std::thread::spawn(move || crate::blocklist::update_feed(&shared, id));
                        }
                    });
                });
                ui.label(RichText::new(format!("{} entries · updated {} · {}", f.entry_count, if f.last_updated.is_empty() { "never" } else { &f.last_updated }, f.format)).size(11.0).color(MUTED()));
                ui.label(RichText::new(&f.url).size(10.5).color(MUTED()));
                if !f.last_error.is_empty() {
                    ui.label(RichText::new(&f.last_error).size(11.0).color(DANGER()));
                }
            });
            ui.add_space(6.0);
        }
        ui.add_space(6.0);
        inner_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("IP lookup").font(semibold(14.0)));
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.bl_lookup).hint_text("203.0.113.66").desired_width(200.0));
                if ui.add(small_button("Check", ACCENT())).clicked() {
                    let ip = self.bl_lookup.trim().to_string();
                    let res = if crate::blocklist::parse_ipv4(&ip).is_none() {
                        "Enter a valid IPv4 address.".to_string()
                    } else {
                        let m = self.shared.lock().unwrap().block_index.lookup(&ip);
                        if m.is_empty() {
                            format!("{ip} is on none of the enabled lists.")
                        } else {
                            format!("{ip} matches: {}", m.iter().map(|x| format!("{} ({} {})", x.feed, x.kind, x.entry)).collect::<Vec<_>>().join(", "))
                        }
                    };
                    self.bl_lookup_result = Some(res);
                }
            });
            if let Some(r) = &self.bl_lookup_result {
                ui.label(RichText::new(r).size(12.0).color(if r.contains("matches") { DANGER() } else { ACCENT2() }));
            }
        });
        ui.add_space(8.0);
        inner_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(format!("Custom entries ({})", customs.len())).font(semibold(14.0)));
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.bl_new_entry).hint_text("IP or CIDR").desired_width(140.0));
                ui.add(egui::TextEdit::singleline(&mut self.bl_new_note).hint_text("Note").desired_width(140.0));
                if ui.add(small_button("Add", ACCENT2())).clicked() {
                    let e = self.bl_new_entry.trim().to_string();
                    let mut c = self.shared.lock().unwrap();
                    if crate::blocklist::parse_cidr(&e).is_some() {
                        let id = c.custom_entries.iter().map(|x| x.id).max().unwrap_or(0) + 1;
                        c.custom_entries.push(CustomEntry { id, ip_or_net: e, notes: self.bl_new_note.trim().to_string(), added_at: now_iso() });
                        c.rebuild_block_index();
                        c.dirty = true;
                        self.bl_new_entry.clear();
                        self.bl_new_note.clear();
                    } else {
                        c.notice = Some("Not a valid IPv4 address or CIDR range.".into());
                    }
                }
            });
            for e in &customs {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&e.ip_or_net).monospace().color(ACCENT()));
                    ui.label(RichText::new(&e.notes).size(11.5).color(MUTED()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("✖").clicked() {
                            let mut c = self.shared.lock().unwrap();
                            c.custom_entries.retain(|x| x.id != e.id);
                            c.rebuild_block_index();
                            c.dirty = true;
                        }
                    });
                });
            }
        });
        ui.add_space(8.0);
        inner_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Add a feed").font(semibold(14.0)));
            ui.add(egui::TextEdit::singleline(&mut self.feed_name).hint_text("Name").desired_width(f32::INFINITY));
            ui.add(egui::TextEdit::singleline(&mut self.feed_url).hint_text("https://...").desired_width(f32::INFINITY));
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("feed_fmt").selected_text(self.feed_fmt.clone()).show_ui(ui, |ui| {
                    for f in ["netset", "plain", "spamhaus", "any"] {
                        ui.selectable_value(&mut self.feed_fmt, f.to_string(), f);
                    }
                });
                if ui.add(small_button("Add feed", ACCENT2())).clicked() {
                    let (name, url) = (self.feed_name.trim().to_string(), self.feed_url.trim().to_string());
                    let mut c = self.shared.lock().unwrap();
                    if name.is_empty() || !(url.starts_with("http://") || url.starts_with("https://")) {
                        c.notice = Some("A feed needs a name and an http(s) address.".into());
                    } else if c.feeds.iter().any(|f| f.name == name) {
                        c.notice = Some("A feed with that name exists already.".into());
                    } else {
                        let id = c.feeds.iter().map(|f| f.id).max().unwrap_or(0) + 1;
                        c.feeds.push(Feed { id, name, url, format: self.feed_fmt.clone(), enabled: false, is_custom: true, ..Default::default() });
                        c.dirty = true;
                        self.feed_name.clear();
                        self.feed_url.clear();
                    }
                }
            });
        });
    }

    // ───────────── History & reports ─────────────
    /// "Clear all previous scans": forget the results, the scan history and the scan log,
    /// optionally also the device inventory, saved PDF reports and the event log.
    fn clear_scans_ui(&mut self, ui: &mut egui::Ui) {
        let (n_hist, n_results, n_known, n_reports, n_events, running) = {
            let c = self.shared.lock().unwrap();
            (c.history.len(), c.results.len(), c.known.len(), c.reports.len(), c.events.len(), c.scan.running)
        };
        egui::Frame::new().fill(CARD()).stroke(Stroke::new(1.0, BORDER())).corner_radius(8).inner_margin(Margin::same(12)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Clear all previous scans").font(semibold(14.0)).color(TEXT()));
            ui.label(
                RichText::new(format!(
                    "Removes the {n_results} devices on the Scan page, the {n_hist} scans in the history below and the scan log, so the next scan starts from a clean slate."
                ))
                .size(12.5)
                .color(BODY()),
            );
            ui.add_space(4.0);
            ui.checkbox(&mut self.clear_inventory, format!("Also forget the device inventory on the Hosts page ({n_known} devices)"));
            ui.checkbox(&mut self.clear_reports, format!("Also remove the saved PDF reports ({n_reports})"));
            ui.checkbox(&mut self.clear_events, format!("Also clear the event log and alerts ({n_events} events)"));
            ui.label(RichText::new("Kept: your settings, NVD API key, device labels, blocklists and the CVE cache.").size(12.0).color(MUTED()));
            ui.add_space(6.0);
            if running {
                ui.label(RichText::new("A scan is running. Stop it first.").size(12.5).color(WARN()));
            } else if !self.clear_confirm {
                if ui.add(small_button("Clear all previous scans...", DANGER())).clicked() {
                    self.clear_confirm = true;
                }
            } else {
                ui.label(RichText::new("This can't be undone. Clear now?").font(semibold(13.0)).color(DANGER()));
                ui.horizontal(|ui| {
                    if ui.add(egui::Button::new(RichText::new("Yes, clear").font(semibold(13.0)).color(BG())).fill(DANGER()).stroke(Stroke::NONE)).clicked() {
                        self.clear_all_scans();
                        self.clear_confirm = false;
                    }
                    if ui.add(small_button("Cancel", MUTED())).clicked() {
                        self.clear_confirm = false;
                    }
                });
            }
        });
    }

    fn clear_all_scans(&mut self) {
        let mut c = self.shared.lock().unwrap();
        let n = c.history.len();
        c.results.clear();
        c.history.clear();
        c.log.clear();
        c.scan.last_scan.clear();
        c.scan.last_mode = None;
        c.scan.started_at = None;
        c.scan.finished_at = None;
        c.scan.started_label.clear();
        c.scan.progress = 0;
        c.scan.status = "Ready".into();
        let mut extra = vec![];
        if self.clear_inventory {
            c.known.clear();
            extra.push("device inventory");
        }
        if self.clear_reports {
            for r in std::mem::take(&mut c.reports) {
                let _ = std::fs::remove_file(&r.path);
            }
            extra.push("saved reports");
        }
        if self.clear_events {
            c.events.clear();
            c.alerts.clear();
            extra.push("event log and alerts");
        }
        let msg = if extra.is_empty() {
            format!("Cleared all previous scans ({n} in history).")
        } else {
            format!("Cleared all previous scans ({n} in history) and the {}.", extra.join(", "))
        };
        c.event("info", "user", "scans_cleared", "", &msg);
        c.notice = Some(msg);
        c.dirty = true;
        c.save();
        drop(c);
        self.expanded.clear();
        self.adv_selected = None;
        self.map_selected = None;
        self.history_open = None;
    }

    fn history_ui(&mut self, ui: &mut egui::Ui) {
        self.clear_scans_ui(ui);
        ui.add_space(10.0);
        let (history, reports, max) = {
            let c = self.shared.lock().unwrap();
            (c.history.clone(), c.reports.clone(), c.settings.max_reports)
        };
        inner_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(format!("Scan history ({})", history.len())).font(semibold(14.0)));
            if history.is_empty() {
                ui.label(RichText::new("No scans yet.").color(MUTED()));
            }
            for (i, h) in history.iter().enumerate().rev() {
                let open = self.history_open == Some(i);
                let resp = ui.horizontal(|ui| {
                    ui.label(RichText::new(if open { "▼" } else { "▶" }).color(MUTED()));
                    ui.label(RichText::new(&h.time).monospace().size(12.0));
                    badge(ui, &h.port_mode, ACCENT());
                    ui.label(RichText::new(format!("{} devices", h.device_count)).size(12.0));
                    ui.label(RichText::new(format!("{} with CVEs", h.vuln_count)).size(12.0).color(if h.vuln_count > 0 { DANGER() } else { MUTED() }));
                    ui.label(RichText::new(format!("{} ports", h.port_count)).size(12.0).color(MUTED()));
                });
                if ui.interact(resp.response.rect, ui.id().with(("hist", i)), egui::Sense::click()).clicked() {
                    self.history_open = if open { None } else { Some(i) };
                }
                if open {
                    egui::Frame::new().inner_margin(Margin { left: 20, right: 0, top: 0, bottom: 6 }).show(ui, |ui| {
                        for d in &h.devices {
                            ui.label(RichText::new(format!("{}  {}  [{}]  {} ports  {} CVEs", d.ip, d.hostname, d.vendor, d.port_count, d.cve_count)).size(11.5).color(if d.cve_count > 0 { DANGER() } else { MUTED() }));
                        }
                    });
                }
            }
        });
        ui.add_space(10.0);
        inner_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("Saved PDF reports ({})", reports.len())).font(semibold(14.0)));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut m = max;
                    if ui.add(egui::DragValue::new(&mut m).range(1..=20)).changed() {
                        let mut c = self.shared.lock().unwrap();
                        c.settings.max_reports = m;
                        c.dirty = true;
                    }
                    ui.label(RichText::new("keep").size(11.5).color(MUTED()));
                });
            });
            if reports.is_empty() {
                ui.label(RichText::new("No saved reports. Use PDF report on the Scan page.").color(MUTED()));
            }
            for r in reports.iter().rev() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&r.created_at).monospace().size(12.0));
                    ui.label(RichText::new(&r.label).size(12.0).color(MUTED()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Delete").clicked() {
                            let mut c = self.shared.lock().unwrap();
                            c.reports.retain(|x| x.id != r.id);
                            let _ = std::fs::remove_file(&r.path);
                            c.dirty = true;
                        }
                        if ui.small_button("Open").clicked() {
                            open_external(&r.path);
                        }
                    });
                });
            }
        });
    }

    // ───────────── System check ─────────────
    fn system_ui(&mut self, ui: &mut egui::Ui) {
        if self.sys_info.lock().unwrap().is_none() {
            *self.sys_info.lock().unwrap() = Some((None, Some("checking...".into())));
            let (slot, custom) = (self.sys_info.clone(), self.shared.lock().unwrap().settings.nmap_path.clone());
            std::thread::spawn(move || {
                let bin = crate::netinfo::find_nmap(&custom);
                let ver = bin.as_ref().and_then(|b| crate::netinfo::nmap_version(b));
                *slot.lock().unwrap() = Some((bin, ver));
            });
        }
        let (bin, ver) = self.sys_info.lock().unwrap().clone().unwrap_or((None, None));
        let (dir, iana, kev_n, kev_t, cache_n, key, mut nmap_path) = {
            let c = self.shared.lock().unwrap();
            (c.dir.clone(), c.iana.clone(), c.kev.len(), c.kev_updated.clone(), c.cve_cache.len(), c.nvd_key().is_some(), c.settings.nmap_path.clone())
        };
        let row = |ui: &mut egui::Ui, ok: bool, name: &str, detail: String| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(if ok { "✔" } else { "✖" }).color(if ok { ACCENT2() } else { WARN() }));
                ui.label(RichText::new(name).font(semibold(14.0)));
                ui.label(RichText::new(detail).size(11.5).color(MUTED()));
            });
        };
        inner_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            row(ui, bin.is_some(), "Nmap", match (&bin, &ver) {
                (Some(b), Some(v)) => format!("{v} · {b}"),
                (Some(b), None) => b.clone(),
                (None, Some(v)) => v.clone(),
                _ => "not found - install from nmap.org".into(),
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("Nmap path (optional)").size(11.5).color(MUTED()));
                if ui.add(egui::TextEdit::singleline(&mut nmap_path).hint_text("auto").desired_width(220.0)).changed() {
                    let mut c = self.shared.lock().unwrap();
                    c.settings.nmap_path = nmap_path.clone();
                    c.dirty = true;
                }
                if ui.small_button("Re-check").clicked() {
                    *self.sys_info.lock().unwrap() = None;
                }
            });
            if bin.is_none() {
                if ui.link("Download Nmap").clicked() {
                    open_external("https://nmap.org/download.html");
                }
            }
            row(ui, key, "NVD API key", if key { "set".into() } else { "not set - lookups are slow".into() });
            if ui.link(RichText::new("Configure NVD API key").size(12.0)).clicked() {
                self.section = Some(Section::ApiKeys);
            }
            let (ok, d) = match &iana {
                Some(i) => (true, format!("{} TCP / {} UDP ports · {} · {}", i.tcp.len(), i.udp.len(), i.source, i.last_updated.clone().unwrap_or("-".into()))),
                None => (false, "not downloaded yet (fetched on the first HIGH/HIGH+ scan)".into()),
            };
            row(ui, ok, "IANA port lists", d);
            if ui.small_button("Refresh port lists").clicked() {
                let shared = self.shared.clone();
                std::thread::spawn(move || {
                    let r = crate::scan::fetch_iana();
                    let mut c = shared.lock().unwrap();
                    match r {
                        Ok(i) => {
                            c.notice = Some(format!("IANA port lists updated: {} TCP, {} UDP", i.tcp.len(), i.udp.len()));
                            c.iana = Some(i);
                            c.dirty = true;
                        }
                        Err(e) => c.notice = Some(format!("IANA download failed: {e}")),
                    }
                });
            }
            row(ui, kev_n > 0, "CISA KEV catalog", format!("{kev_n} known exploited CVEs · updated {}", kev_t.unwrap_or("never".into())));
            if ui.small_button("Refresh KEV now").clicked() {
                let shared = self.shared.clone();
                std::thread::spawn(move || {
                    let r = crate::cve::kev_refresh(&shared, true);
                    shared.lock().unwrap().notice = Some(match r {
                        Some(n) => format!("KEV catalog updated: {n} entries"),
                        None => "KEV download failed".into(),
                    });
                });
            }
            ui.horizontal(|ui| {
                row(ui, true, "CVE cache", format!("{cache_n} CVEs"));
                if ui.small_button("Clear").clicked() {
                    let mut c = self.shared.lock().unwrap();
                    c.cve_cache.clear();
                    c.cache_dirty = true;
                    c.dirty = true;
                }
            });
            ui.horizontal(|ui| {
                row(ui, true, "Data folder", dir.display().to_string());
                if ui.small_button("Open").clicked() {
                    open_external(&dir.to_string_lossy());
                }
            });
            ui.label(RichText::new(format!("Oculus Dei - Network Assesment Tool · v{} by IamPhasm · {}", env!("CARGO_PKG_VERSION"), if cfg!(windows) { "Windows" } else { std::env::consts::OS })).size(11.0).color(FAINT()));
        });
    }
}

/// Small picture of a design's layout, in its own default colours.
fn design_preview(ui: &mut egui::Ui, d: Design) {
    let p = palette_for(d, default_dark(d));
    let (rect, _) = ui.allocate_exact_size(egui::vec2(120.0, 76.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 6.0, p.bg);
    painter.rect_stroke(rect, 6.0, Stroke::new(1.0, p.border_strong), egui::StrokeKind::Inside);
    let bar = egui::Rect::from_min_size(rect.min, egui::vec2(rect.width(), if d == Design::Advanced { 16.0 } else { 10.0 }));
    painter.rect_filled(bar, egui::CornerRadius { nw: 6, ne: 6, sw: 0, se: 0 }, p.bar);
    painter.rect_filled(egui::Rect::from_min_size(bar.min + egui::vec2(5.0, 3.0), egui::vec2(4.0, 4.0)), 1.0, p.accent);
    if d == Design::Standard {
        let side = egui::Rect::from_min_max(egui::pos2(rect.left(), bar.bottom()), egui::pos2(rect.left() + 34.0, rect.bottom()));
        painter.rect_filled(side, egui::CornerRadius { nw: 0, ne: 0, sw: 6, se: 0 }, p.sidebar);
        painter.line_segment([side.right_top(), side.right_bottom()], Stroke::new(1.0, p.border));
        for i in 0..4 {
            painter.rect_filled(egui::Rect::from_min_size(side.min + egui::vec2(5.0, 6.0 + i as f32 * 12.0), egui::vec2(24.0, 7.0)), 2.0, p.subtle);
        }
        painter.rect_filled(egui::Rect::from_min_size(egui::pos2(side.left() + 5.0, rect.bottom() - 10.0), egui::vec2(24.0, 5.0)), 2.0, p.accent);
        let x0 = side.right() + 6.0;
        for i in 0..4 {
            painter.rect_filled(egui::Rect::from_min_size(egui::pos2(x0 + i as f32 * 19.0, bar.bottom() + 5.0), egui::vec2(16.0, 10.0)), 2.0, p.surface);
        }
        painter.rect_filled(egui::Rect::from_min_size(egui::pos2(x0, bar.bottom() + 19.0), egui::vec2(74.0, 14.0)), 2.0, p.terminal);
        painter.rect_filled(egui::Rect::from_min_size(egui::pos2(x0, bar.bottom() + 37.0), egui::vec2(74.0, 16.0)), 2.0, p.surface);
    } else {
        painter.rect_filled(egui::Rect::from_min_size(rect.min + egui::vec2(5.0, 10.0), egui::vec2(60.0, 4.0)), 1.0, p.subtle);
        painter.rect_filled(egui::Rect::from_min_size(rect.min + egui::vec2(70.0, 10.0), egui::vec2(14.0, 4.0)), 1.0, p.accent);
        let map = egui::Rect::from_min_size(egui::pos2(rect.left() + 5.0, bar.bottom() + 4.0), egui::vec2(66.0, 36.0));
        painter.rect_filled(map, 3.0, p.surface);
        let c = map.center();
        painter.circle_stroke(c, 12.0, Stroke::new(1.0, p.border_strong));
        for (i, col) in [p.safe, p.danger, p.safe, p.safe, p.danger].iter().enumerate() {
            let a = i as f32 / 5.0 * std::f32::consts::TAU;
            let pt = c + egui::vec2(a.cos() * 22.0, a.sin() * 12.0);
            painter.line_segment([c, pt], Stroke::new(0.5, p.border_strong));
            painter.circle_filled(pt, 2.5, *col);
        }
        painter.circle_filled(c, 3.5, p.accent);
        painter.rect_filled(egui::Rect::from_min_size(egui::pos2(map.right() + 4.0, map.top()), egui::vec2(40.0, 36.0)), 3.0, p.surface);
        for i in 0..4 {
            painter.rect_filled(egui::Rect::from_min_size(egui::pos2(rect.left() + 5.0 + i as f32 * 27.5, map.bottom() + 4.0), egui::vec2(25.0, 8.0)), 2.0, p.surface);
        }
        painter.rect_filled(egui::Rect::from_min_size(egui::pos2(rect.left() + 5.0, map.bottom() + 15.0), egui::vec2(110.0, 7.0)), 2.0, p.surface);
    }
}
