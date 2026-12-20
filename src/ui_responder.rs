//! The Responder screen: configure, start and stop the external Responder tool and watch what it
//! sees. Oculus Dei runs the tool the user installed (like it runs Nmap); it does no poisoning itself.

use crate::model::{now_secs, LogCls};
use crate::responder::{find_responder, ResponderOpts};
use crate::theme::*;
use crate::ui::{App, Tab};
use egui::{Align, Color32, CornerRadius, FontId, Layout, Margin, RichText, Sense, Stroke};

const T_TEXT: Color32 = Color32::from_rgb(0xCB, 0xD5, 0xE1);
const T_TIME: Color32 = Color32::from_rgb(0x64, 0x74, 0x8B);
const T_FOUND: Color32 = Color32::from_rgb(0x34, 0xD3, 0x99);
const T_WARN: Color32 = Color32::from_rgb(0xFB, 0xBF, 0x24);
const T_CVE: Color32 = Color32::from_rgb(0xF8, 0x71, 0x71);
const T_INFO: Color32 = Color32::from_rgb(0x9A, 0xA5, 0xB4);

fn mono(t: impl Into<String>, size: f32) -> RichText {
    RichText::new(t.into()).font(FontId::monospace(size))
}

fn soft(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

impl App {
    pub fn responder_tab(&mut self, ui: &mut egui::Ui) {
        // First visit: fill the path from the saved setting and the interface from the local IP.
        if !self.resp_prefilled {
            self.resp_prefilled = true;
            let saved = self.shared.lock().unwrap().settings.responder_path.clone();
            if self.resp_path.is_empty() {
                // Saved path, else the copy bundled on Linux/macOS (no process is spawned here).
                self.resp_path = if saved.is_empty() { crate::responder::bundled_responder().unwrap_or_default() } else { saved };
            }
            if self.resp_interface.is_empty() {
                self.resp_interface = crate::netinfo::local_network().1;
            }
        }
        if let Some(found) = self.resp_detect.lock().unwrap().take() {
            match found {
                Some(p) => {
                    self.resp_path = p.clone();
                    let mut c = self.shared.lock().unwrap();
                    c.settings.responder_path = p;
                    c.dirty = true;
                    c.notice = Some("Found Responder.".into());
                }
                None => self.shared.lock().unwrap().notice = Some("Responder was not found. Set its path below or install it.".into()),
            }
        }

        let (running, analyze_mode, started, captures, poison, observe, logs_dir, last_err) = {
            let c = self.shared.lock().unwrap();
            let r = &c.responder;
            (r.running, r.analyze_mode, r.started_at, r.captures.clone(), r.poison_count, r.observe_count, r.logs_dir.clone(), r.last_error.clone())
        };

        // Authorization banner
        egui::Frame::new().fill(soft(WARN(), if pal().dark { 34 } else { 22 })).stroke(Stroke::new(1.0, soft(WARN(), 110))).corner_radius(6).inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Authorized use only").font(semibold(13.5)).color(WARN()));
            ui.label(
                RichText::new("Responder listens for LLMNR, NBT-NS and mDNS name lookups. In Analyze mode it only reports them. Active poisoning answers them to capture sign-in hashes - an active attack technique you may run only on networks you own or are explicitly authorized to assess. Oculus Dei runs the Responder tool you install; it is not bundled.")
                    .size(12.5)
                    .color(BODY()),
            );
        });
        ui.add_space(14.0);

        // Configuration. The screen is tailored to the platform this build was compiled for:
        // a Windows build drives the compiled Responder.exe (binds by interface IP, no DHCP option),
        // while a Linux/macOS build drives the cross-platform Responder.py (binds by interface name).
        let win = cfg!(windows);
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(strong("Responder", 16.0));
                ui.add_space(8.0);
                // Platform marker so the two compilations visibly read as different builds.
                if win {
                    badge(ui, "WINDOWS BUILD", ACCENT());
                } else {
                    badge(ui, "LINUX / MACOS BUILD", ACCENT2());
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let (label, url) = if win {
                        ("Get Responder for Windows", "https://github.com/lgandx/Responder-Windows")
                    } else {
                        ("Get Responder (cross-platform)", "https://github.com/lgandx/Responder")
                    };
                    if ui.link(RichText::new(label).size(12.5)).clicked() {
                        open_external(url);
                    }
                });
            });
            ui.label(RichText::new("See which hosts could have credentials captured on this network.").size(12.5).color(MUTED()));
            ui.label(
                RichText::new(if win {
                    "This build drives the compiled Responder.exe (binds by interface IP address)."
                } else {
                    "This build drives the cross-platform Responder.py (binds by interface name)."
                })
                .size(11.5)
                .color(FAINT()),
            );
            ui.add_space(10.0);

            caption(ui, "Responder program");
            ui.horizontal(|ui| {
                let found = !self.resp_path.trim().is_empty() && std::path::Path::new(self.resp_path.trim()).exists();
                let w = ui.available_width() - 180.0;
                let path_hint = if win { "C:\\Tools\\Responder\\Responder.exe" } else { "/usr/share/responder/Responder.py" };
                let changed = ui.add(egui::TextEdit::singleline(&mut self.resp_path).hint_text(path_hint).desired_width(w.max(220.0)).font(egui::TextStyle::Monospace)).changed();
                if changed {
                    let mut c = self.shared.lock().unwrap();
                    c.settings.responder_path = self.resp_path.clone();
                    c.dirty = true;
                }
                if ui.add(small_button("Detect", ACCENT()).min_size(egui::vec2(72.0, 28.0))).on_hover_text("Look for Responder in the usual places").clicked() {
                    let (slot, custom) = (self.resp_detect.clone(), self.resp_path.clone());
                    std::thread::spawn(move || {
                        *slot.lock().unwrap() = Some(find_responder(&custom));
                    });
                }
                if found {
                    badge(ui, "Found", ACCENT2());
                } else {
                    badge(ui, "Not set", MUTED());
                }
            });

            ui.add_space(8.0);
            caption(ui, if win { "Interface IP address" } else { "Network interface" });
            ui.horizontal(|ui| {
                let iface_hint = if win { "192.168.1.50" } else { "eth0" };
                ui.add(egui::TextEdit::singleline(&mut self.resp_interface).hint_text(iface_hint).desired_width(220.0).font(egui::TextStyle::Monospace));
                ui.label(RichText::new(if win {
                    "The local IP address of the adapter Responder should bind to."
                } else {
                    "The name of the interface Responder should bind to (e.g. eth0)."
                }).size(12.0).color(MUTED()));
            });

            ui.add_space(10.0);
            caption(ui, "Mode");
            ui.horizontal(|ui| {
                toggle(ui, &mut self.resp_analyze);
                ui.vertical(|ui| {
                    if self.resp_analyze {
                        ui.label(RichText::new("Analyze mode (passive)").font(semibold(13.0)).color(ACCENT2()));
                        ui.label(RichText::new("Only observes who sends name lookups. Nothing is answered.").size(12.0).color(MUTED()));
                    } else {
                        ui.label(RichText::new("Active poisoning").font(semibold(13.0)).color(DANGER()));
                        ui.label(RichText::new("Answers lookups to capture sign-in hashes. Authorized networks only.").size(12.0).color(MUTED()));
                    }
                });
            });

            ui.add_space(8.0);
            caption(ui, "Options");
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.resp_wpad, "Rogue WPAD proxy (-w)");
                ui.checkbox(&mut self.resp_force_wpad, "Force WPAD auth (-F)").on_hover_text("Force NTLM/Basic auth on wpad.dat retrieval (may show a prompt)");
                // The compiled Responder.exe has no DHCP option (its -d answers NBT-NS domain
                // suffixes, not DHCP), so this is offered only on the Linux/macOS build.
                if !win {
                    ui.checkbox(&mut self.resp_dhcp, "Answer DHCP (-d)");
                }
                ui.checkbox(&mut self.resp_verbose, "Verbose (-v)");
            });

            ui.add_space(12.0);
            if running {
                if ui.add(primary_button("STOP RESPONDER").fill(DANGER())).clicked() {
                    crate::responder::stop(&self.shared);
                    self.resp_confirm_active = false;
                }
            } else if self.resp_confirm_active && !self.resp_analyze {
                egui::Frame::new().fill(soft(DANGER(), 30)).stroke(Stroke::new(1.0, soft(DANGER(), 110))).corner_radius(6).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
                    ui.label(RichText::new("Active poisoning answers real name lookups and captures credentials. Start only if you are authorized to assess this network.").size(12.5).color(DANGER()));
                    ui.horizontal(|ui| {
                        let fg = if pal().dark { BG() } else { Color32::WHITE };
                        if ui.add(egui::Button::new(RichText::new("Yes, start active poisoning").font(semibold(13.0)).color(fg)).fill(DANGER()).stroke(Stroke::NONE)).clicked() {
                            self.start_responder();
                            self.resp_confirm_active = false;
                        }
                        if ui.add(small_button("Cancel", MUTED())).clicked() {
                            self.resp_confirm_active = false;
                        }
                    });
                });
            } else if ui.add(primary_button(if self.resp_analyze { "START ANALYZE" } else { "START POISONING" })).clicked() {
                if self.resp_analyze {
                    self.start_responder();
                } else {
                    self.resp_confirm_active = true;
                }
            }
            if !last_err.is_empty() {
                ui.add_space(4.0);
                ui.label(RichText::new(&last_err).size(12.5).color(DANGER()));
            }
            // On Windows, Responder (and especially the compiled Responder.exe) needs administrator
            // rights, which an in-process launch cannot request. Offer a relaunch that raises UAC —
            // but only when we are not already elevated (Oculus Dei normally elevates at startup).
            if win && !running && !crate::scan::can_raw_scan() {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(small_button("Restart as administrator", WARN()))
                        .on_hover_text("Responder needs admin rights on Windows. This relaunches Oculus Dei with a UAC prompt.")
                        .clicked()
                    {
                        match crate::responder::relaunch_as_admin() {
                            Ok(()) => {
                                self.shared.lock().unwrap().save();
                                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                            Err(e) => self.shared.lock().unwrap().notice = Some(e),
                        }
                    }
                    ui.label(RichText::new("Needed when Responder reports it requires elevation.").size(11.5).color(MUTED()));
                });
            }
        });
        ui.add_space(14.0);

        // Status strip
        ui.columns(4, |cols| {
            let now = now_secs();
            let up = started.map(|s| now - s).unwrap_or(0.0) as u64;
            let state = if running { if analyze_mode { ("ANALYZING", ACCENT2()) } else { ("POISONING", DANGER()) } } else { ("STOPPED", MUTED()) };
            let cards = [
                ("STATUS", state.0.to_string(), state.1),
                ("UPTIME", if running { format!("{:02}:{:02}", up / 60, up % 60) } else { "–".into() }, TEXT()),
                ("CAPTURED", captures.len().to_string(), if captures.is_empty() { TEXT() } else { DANGER() }),
                (if analyze_mode { "OBSERVED" } else { "POISONED" }, if analyze_mode { observe.to_string() } else { poison.to_string() }, WARN()),
            ];
            for (i, (label, value, col)) in cards.into_iter().enumerate() {
                egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).corner_radius(6).inner_margin(Margin::symmetric(16, 12)).show(&mut cols[i], |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(label).size(12.0).color(MUTED()));
                    ui.label(RichText::new(value).font(semibold(22.0)).color(col));
                });
            }
        });
        ui.add_space(14.0);

        // Captured credentials
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(strong("Captured credentials", 15.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(dir) = &logs_dir {
                        if ui.add(small_button("Open logs folder", TEXT())).clicked() {
                            open_external(&dir.to_string_lossy());
                        }
                    }
                });
            });
            if captures.is_empty() {
                ui.label(RichText::new(if analyze_mode { "Analyze mode captures nothing (it only observes). Turn Analyze off to capture, on an authorized network." } else { "No credentials captured yet. They appear here when a host authenticates to a poisoned name." }).size(12.5).color(MUTED()));
            } else {
                egui::Grid::new("resp_caps").striped(true).num_columns(5).spacing([14.0, 6.0]).show(ui, |ui| {
                    for h in ["TIME", "PROTO", "TYPE", "CLIENT", "ACCOUNT"] {
                        ui.label(RichText::new(h).font(semibold(11.0)).color(MUTED()));
                    }
                    ui.end_row();
                    for cap in captures.iter().rev().take(200) {
                        ui.label(mono(&cap.time, 12.0).color(MUTED()));
                        ui.label(mono(&cap.protocol, 12.0).color(ACCENT()));
                        ui.label(RichText::new(&cap.hash_type).size(12.0).color(TEXT()));
                        ui.label(mono(&cap.client, 12.0).color(TEXT()));
                        ui.label(RichText::new(if cap.username.is_empty() { "-" } else { &cap.username }).size(12.0).color(DANGER()));
                        ui.end_row();
                    }
                });
                ui.add_space(4.0);
                ui.label(RichText::new("Full hashes are in Responder's own logs folder. Oculus Dei keeps these only while it is open.").size(11.5).color(MUTED()));
            }
        });
        ui.add_space(14.0);

        // Live console
        card_frame().inner_margin(Margin::same(0)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::Frame::new().inner_margin(Margin::symmetric(16, 10)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(strong("Live console", 13.5));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(small_button("Clear", MUTED())).clicked() {
                            self.shared.lock().unwrap().responder.console.clear();
                        }
                    });
                });
            });
            let lines = self.shared.lock().unwrap().responder.console.clone();
            egui::Frame::new().fill(pal().terminal).corner_radius(CornerRadius { nw: 0, ne: 0, sw: 6, se: 6 }).inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::ScrollArea::vertical().id_salt("resp_console").max_height(460.0).stick_to_bottom(true).auto_shrink([false, true]).show(ui, |ui| {
                    // Tight line spacing so streamed output reads as a console, not double-spaced.
                    ui.spacing_mut().item_spacing.y = 1.0;
                    if lines.is_empty() {
                        ui.label(mono("Console idle. Set the program and interface above, then Start.", 12.5).color(T_INFO));
                    }
                    for l in &lines {
                        let col = match l.cls {
                            LogCls::Info => T_TEXT,
                            LogCls::Found => T_FOUND,
                            LogCls::Batch => T_INFO,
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
        });

        if running {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(400));
        }
        let _ = (Tab::Responder, Sense::hover());
    }

    fn start_responder(&mut self) {
        let path = self.resp_path.trim().to_string();
        if path.is_empty() {
            self.shared.lock().unwrap().notice = Some("Set the path to Responder first (or press Detect).".into());
            return;
        }
        if self.resp_interface.trim().is_empty() {
            self.shared.lock().unwrap().notice = Some("Enter the network interface for Responder.".into());
            return;
        }
        {
            let mut c = self.shared.lock().unwrap();
            c.settings.responder_path = path.clone();
            c.dirty = true;
        }
        let opts = ResponderOpts {
            path,
            interface: self.resp_interface.trim().to_string(),
            analyze: self.resp_analyze,
            wpad: self.resp_wpad,
            force_wpad_auth: self.resp_force_wpad,
            dhcp: self.resp_dhcp,
            verbose: self.resp_verbose,
        };
        if let Err(e) = crate::responder::start(&self.shared, opts) {
            let mut c = self.shared.lock().unwrap();
            c.responder.last_error = e.clone();
            c.notice = Some(e);
        }
    }
}
