//! Main window: header, tabs, the Scan screen and device cards.

use crate::core::{data_dir, Core, Shared};
use crate::model::*;
use crate::scan::ScanOptions;
use crate::theme::*;
use egui::{Color32, CornerRadius, Margin, RichText, Stroke};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Scan,
    Hosts,
    Map,
    Traffic,
    Responder,
    Events,
    About,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Design,
    ApiKeys,
    Scheduler,
    Blocklists,
    History,
    System,
    Updates,
}

pub struct App {
    pub shared: Shared,
    pub tab: Tab,
    pub settings_open: bool,
    pub section: Option<Section>,
    // scan form
    pub ranges: Vec<String>,
    pub opt_cve: bool,
    pub opt_os: bool,
    pub opt_nvd: bool,
    pub mode: PortMode,
    pub cancel: Arc<AtomicBool>,
    pub discovered: Arc<Mutex<Option<Vec<String>>>>,
    pub device_filter: String,
    pub expanded: HashSet<String>,
    pub log_open: bool,
    pub label_edit: HashMap<String, String>,
    // other tabs
    pub hosts_filter: String,
    pub map_bsi: bool,
    pub map_selected: Option<String>,
    pub traffic_grouped: bool,
    pub traffic_filter: String,
    // responder
    pub resp_path: String,
    pub resp_interface: String,
    pub resp_analyze: bool,
    pub resp_wpad: bool,
    pub resp_fingerprint: bool,
    pub resp_dhcp: bool,
    pub resp_verbose: bool,
    pub resp_confirm_active: bool,
    pub resp_detect: Arc<Mutex<Option<Option<String>>>>,
    pub resp_prefilled: bool,
    pub ev_sev: String,
    pub ev_src: String,
    pub ev_text: String,
    // settings
    pub key_input: String,
    pub key_show: bool,
    pub key_test: Arc<Mutex<Option<Result<String, String>>>>,
    pub bl_lookup: String,
    pub bl_lookup_result: Option<String>,
    pub bl_new_entry: String,
    pub bl_new_note: String,
    pub feed_name: String,
    pub feed_url: String,
    pub feed_fmt: String,
    pub sched_ranges: String,
    pub history_open: Option<usize>,
    /// "Clear all previous scans": confirmation step and what else to clear.
    pub clear_confirm: bool,
    pub clear_inventory: bool,
    pub clear_reports: bool,
    pub clear_events: bool,
    pub sys_info: Arc<Mutex<Option<(Option<String>, Option<String>)>>>,
    pub update: crate::update::UpdateShared,
    // housekeeping
    pub screenshot: Option<PathBuf>,
    pub frame: u64,
    /// Whether the window has already been fitted to the screen resolution (done once, on launch).
    pub sized: bool,
    pub shot_requested: bool,
    pub last_save: Instant,
    pub last_sched: Instant,
    // designs
    pub applied_theme: Option<(Design, bool)>,
    pub table_filter: u8,
    pub adv_selected: Option<String>,
    pub adv_console: bool,
    pub adv_options_open: bool,
    pub adv_options_anchor: Option<egui::Pos2>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, screenshot: Option<PathBuf>) -> App {
        let core = Core::load(data_dir());
        let design = core.settings.design;
        let dark = true; // dark-only
        apply(&cc.egui_ctx, design, dark);
        let (net, _) = crate::netinfo::local_network();
        let sched_ranges = core.scheduler.ranges.join(", ");
        let auto_update = core.settings.auto_update_check;
        let shared: Shared = Arc::new(Mutex::new(core));
        let update: crate::update::UpdateShared = Default::default();
        if screenshot.is_none() {
            crate::update::cleanup_old();
            if auto_update {
                crate::update::start_check(&update);
            }
        }
        // Developer switches for screenshots of other screens: OCULUS_DEI_TAB / OCULUS_DEI_SECTION.
        let tab = match std::env::var("OCULUS_DEI_TAB").unwrap_or_default().as_str() {
            "hosts" => Tab::Hosts,
            "map" => Tab::Map,
            "bsi" => Tab::Map,
            "traffic" => Tab::Traffic,
            "responder" => Tab::Responder,
            "events" => Tab::Events,
            "about" => Tab::About,
            _ => Tab::Scan,
        };
        let section = match std::env::var("OCULUS_DEI_SECTION").unwrap_or_default().as_str() {
            "api" => Some(Section::ApiKeys),
            "design" => Some(Section::Design),
            "scheduler" => Some(Section::Scheduler),
            "blocklists" => Some(Section::Blocklists),
            "history" => Some(Section::History),
            "system" => Some(Section::System),
            "updates" => Some(Section::Updates),
            _ => None,
        };
        let settings_open = section.is_some() || std::env::var("OCULUS_DEI_SECTION").map(|s| s == "home").unwrap_or(false);
        let map_bsi = std::env::var("OCULUS_DEI_TAB").map(|s| s == "bsi").unwrap_or(false);
        App {
            shared,
            tab,
            settings_open,
            section,
            ranges: vec![net],
            opt_cve: true,
            opt_os: true,
            opt_nvd: true,
            mode: PortMode::Std,
            cancel: Arc::new(AtomicBool::new(false)),
            discovered: Arc::new(Mutex::new(None)),
            device_filter: String::new(),
            expanded: HashSet::new(),
            log_open: true,
            label_edit: HashMap::new(),
            hosts_filter: String::new(),
            map_bsi,
            map_selected: None,
            traffic_grouped: true,
            traffic_filter: String::new(),
            resp_path: String::new(),
            resp_interface: String::new(),
            resp_analyze: true,
            resp_wpad: false,
            resp_fingerprint: false,
            resp_dhcp: false,
            resp_verbose: true,
            resp_confirm_active: false,
            resp_detect: Arc::new(Mutex::new(None)),
            resp_prefilled: false,
            ev_sev: "all".into(),
            ev_src: "all".into(),
            ev_text: String::new(),
            key_input: String::new(),
            key_show: false,
            key_test: Arc::new(Mutex::new(None)),
            bl_lookup: String::new(),
            bl_lookup_result: None,
            bl_new_entry: String::new(),
            bl_new_note: String::new(),
            feed_name: String::new(),
            feed_url: String::new(),
            feed_fmt: "netset".into(),
            sched_ranges,
            history_open: None,
            clear_confirm: false,
            clear_inventory: false,
            clear_reports: false,
            clear_events: false,
            sys_info: Arc::new(Mutex::new(None)),
            update,
            // In screenshot mode keep the fixed fallback size so captures stay reproducible.
            sized: screenshot.is_some(),
            screenshot,
            frame: 0,
            shot_requested: false,
            last_save: Instant::now(),
            last_sched: Instant::now(),
            applied_theme: Some((design, dark)),
            table_filter: 0,
            adv_selected: None,
            adv_console: false,
            adv_options_open: false,
            adv_options_anchor: None,
        }
    }

    pub fn start_scan(&mut self, opts: ScanOptions) {
        if self.shared.lock().unwrap().scan.running {
            return;
        }
        self.cancel = Arc::new(AtomicBool::new(false));
        let (shared, cancel) = (self.shared.clone(), self.cancel.clone());
        shared.lock().unwrap().scan.running = true;
        std::thread::spawn(move || crate::scan::run_scan(shared, opts, cancel));
    }

    fn scheduler_tick(&mut self) {
        if self.last_sched.elapsed() < Duration::from_secs(30) || self.screenshot.is_some() {
            return;
        }
        self.last_sched = Instant::now();
        let (cfg, running) = {
            let c = self.shared.lock().unwrap();
            (c.scheduler.clone(), c.scan.running)
        };
        if !cfg.enabled || running {
            return;
        }
        let now = chrono::Local::now().naive_local();
        let last = cfg.last_run.as_ref().and_then(|l| chrono::NaiveDateTime::parse_from_str(l, "%d.%m.%Y %H:%M:%S").ok());
        let target_ok = || -> bool {
            let Some((h, m)) = cfg.time.split_once(':') else { return false };
            let (Ok(h), Ok(m)) = (h.trim().parse::<u32>(), m.trim().parse::<u32>()) else { return false };
            let Some(t) = now.date().and_hms_opt(h, m, 0) else { return false };
            (now - t).num_seconds().abs() < 60 && last.map(|l| l.date() < now.date()).unwrap_or(true)
        };
        use chrono::Datelike;
        let due = match cfg.mode {
            SchedMode::Interval => last.map(|l| (now - l).num_seconds() >= cfg.interval_minutes as i64 * 60).unwrap_or(true),
            SchedMode::Daily => target_ok(),
            SchedMode::Weekly => cfg.weekdays[now.weekday().num_days_from_sunday() as usize] && target_ok(),
        };
        if due {
            let ranges = if cfg.ranges.is_empty() { vec![crate::netinfo::local_network().0] } else { cfg.ranges.clone() };
            {
                let mut c = self.shared.lock().unwrap();
                c.scheduler.last_run = Some(now_dmy());
                c.dirty = true;
                let m = format!("Scheduler: auto-scan starting ({:?}) {} [{}]", cfg.mode, ranges.join(", "), cfg.port_mode.label());
                c.event("info", "scheduler", "scheduled_scan", "", &m);
            }
            self.start_scan(ScanOptions { ranges, cve_scripts: false, nvd: true, os_detect: true, port_mode: cfg.port_mode, from_scheduler: true });
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        let alerts = self.shared.lock().unwrap().unacked_alerts();
        ui.add_space(22.0);
        ui.horizontal(|ui| {
            // A small square mark instead of a logo.
            let (r, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
            ui.painter().rect_filled(r, 2.0, ACCENT());
            ui.painter().rect_filled(r.shrink(4.0), 1.0, BG());
            ui.add_space(2.0);
            ui.label(strong(APP_NAME, 22.0));
            ui.add_space(6.0);
            ui.label(RichText::new(format!("{APP_SUBTITLE}  ·  v{} by IamPhasm", env!("CARGO_PKG_VERSION"))).size(13.0).color(MUTED()));
        });
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            for (t, name) in [(Tab::Scan, "SCAN"), (Tab::Hosts, "HOSTS"), (Tab::Map, "MAP"), (Tab::Traffic, "TRAFFIC"), (Tab::Events, "EVENTS")] {
                let active = self.tab == t;
                let text = if active { strong(spaced(name), 14.5) } else { RichText::new(spaced(name)).size(14.5).color(MUTED()) };
                let resp = ui.add(egui::Button::new(text).fill(Color32::TRANSPARENT).stroke(Stroke::NONE).min_size(egui::vec2(0.0, 34.0)));
                if active {
                    let r = resp.rect;
                    ui.painter().line_segment([r.left_bottom() + egui::vec2(8.0, 0.0), r.right_bottom() - egui::vec2(8.0, 0.0)], Stroke::new(2.0, ACCENT()));
                }
                if resp.clicked() {
                    self.tab = t;
                }
                if t == Tab::Events && alerts > 0 {
                    badge(ui, &alerts.to_string(), DANGER());
                }
                ui.add_space(10.0);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let b = small_button("Settings", if self.settings_open { ACCENT() } else { MUTED() });
                let b = if self.settings_open { b.fill(SELECTED()) } else { b };
                if ui.add(b).clicked()
                {
                    self.settings_open = !self.settings_open;
                }
            });
        });
        let r = ui.max_rect();
        let y = ui.cursor().top();
        ui.painter().line_segment([egui::pos2(r.left(), y), egui::pos2(r.right(), y)], Stroke::new(1.0, BORDER()));
        ui.add_space(20.0);
    }

    fn notice_bar(&mut self, ui: &mut egui::Ui) {
        let notice = self.shared.lock().unwrap().notice.clone();
        if let Some(n) = notice {
            egui::Frame::new()
                .fill(SELECTED())
                .stroke(Stroke::new(1.0, Color32::from_rgb(0xc4, 0xd3, 0xe1)))
                .corner_radius(3)
                .inner_margin(Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(n).color(TEXT()));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("✖").clicked() {
                                self.shared.lock().unwrap().notice = None;
                            }
                        });
                    });
                });
            ui.add_space(8.0);
        }
    }

    // ───────────────────────── Scan tab ─────────────────────────
    fn scan_tab(&mut self, ui: &mut egui::Ui) {
        if let Some(found) = self.discovered.lock().unwrap().take() {
            self.ranges = found;
        }
        let (running, progress, status, started, started_at, finished_at, key_set) = {
            let c = self.shared.lock().unwrap();
            (c.scan.running, c.scan.progress, c.scan.status.clone(), c.scan.started_label.clone(), c.scan.started_at, c.scan.finished_at, c.nvd_key().is_some())
        };
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(strong("New scan", 17.0));
            ui.add_space(10.0);
            caption(ui, "NETWORK RANGES");
            let mut remove = None;
            for (i, r) in self.ranges.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(r).desired_width(ui.available_width() - 64.0).font(egui::TextStyle::Monospace).margin(egui::vec2(10.0, 7.0)));
                    if ui.add(small_button("×", MUTED()).min_size(egui::vec2(34.0, 30.0))).on_hover_text("Remove this range").clicked() {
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
            ui.horizontal(|ui| {
                let w = ui.available_width() - 190.0;
                if ui.add(egui::Button::new(RichText::new("+ Add VLAN / subnet").size(13.0).color(BODY())).fill(CARD()).stroke(Stroke::new(1.0, BORDER())).min_size(egui::vec2(w, 28.0))).clicked() {
                    self.ranges.push(String::new());
                }
                if ui.add(small_button("Discover networks", ACCENT()).min_size(egui::vec2(180.0, 28.0))).on_hover_text("Read the routing table and fill in every reachable network").clicked() {
                    let slot = self.discovered.clone();
                    std::thread::spawn(move || {
                        let n = crate::netinfo::discover_networks();
                        *slot.lock().unwrap() = Some(n);
                    });
                }
            });
            ui.add_space(16.0);
            caption(ui, "Options");
            let mut open_keys = false;
            ui.columns(3, |cols| {
                option_box(&mut cols[0], &mut self.opt_cve, "CVE scan", "Nmap vulnerability scripts. Slower, more thorough.", None);
                option_box(&mut cols[1], &mut self.opt_os, "OS detection", "Identify each device's operating system.", None);
                let sub = if key_set { "CVSS scores from NVD. API key is set." } else { "CVSS scores from NVD. No API key, so lookups are slow." };
                if option_box(&mut cols[2], &mut self.opt_nvd, "NVD enrichment", sub, Some(if key_set { "Change NVD API key" } else { "Set NVD API key" })) {
                    open_keys = true;
                }
            });
            if open_keys {
                self.settings_open = true;
                self.section = Some(Section::ApiKeys);
            }
            ui.add_space(16.0);
            {
                caption(ui, "PORT PROFILE");
                ui.columns(4, |cols| {
                    for (i, m) in PortMode::all().iter().enumerate() {
                        let ui = &mut cols[i];
                        let sel = self.mode == *m;
                        let sub = match m {
                            PortMode::Std => "Top 1000 TCP and common LAN UDP ports. About 25 s per host.".to_string(),
                            PortMode::High => "All IANA-assigned TCP ports. About 1 min per host.".to_string(),
                            PortMode::HighPlus => "All IANA-assigned TCP and UDP ports. Several minutes.".to_string(),
                            PortMode::Deep => "All 65,535 TCP ports and top 100 UDP. Up to 10 min.".to_string(),
                        };
                        let resp = egui::Frame::new()
                            .fill(if sel { SELECTED() } else { SURFACE() })
                            .stroke(Stroke::new(1.0, if sel { ACCENT() } else { BORDER() }))
                            .corner_radius(3)
                            .inner_margin(Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.radio_value(&mut self.mode, *m, strong(m.label(), 14.0));
                                });
                                ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                                    ui.label(RichText::new(sub).size(12.5).color(MUTED()));
                                });
                            })
                            .response;
                        if resp.interact(egui::Sense::click()).clicked() {
                            self.mode = *m;
                        }
                    }
                });
            }
            ui.add_space(18.0);
            ui.horizontal(|ui| {
                if running {
                    if ui.add(primary_button("CANCEL SCAN").fill(DANGER())).clicked() {
                        self.cancel.store(true, Ordering::Relaxed);
                        let mut c = self.shared.lock().unwrap();
                        c.scan.cancel_requested = true;
                        c.scan.status = "Cancelling...".into();
                    }
                } else if ui.add(primary_button("START SCAN")).clicked() {
                    let ranges: Vec<String> = self.ranges.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
                    // No ranges: scan this computer's own network.
                    let ranges = if ranges.is_empty() { vec![crate::netinfo::local_network().0] } else { ranges };
                    {
                        self.start_scan(ScanOptions { ranges, cve_scripts: self.opt_cve, nvd: self.opt_nvd, os_detect: self.opt_os, port_mode: self.mode, from_scheduler: false });
                    }
                }
                ui.add_space(12.0);
                ui.label(RichText::new("Only scan networks you own or are explicitly authorized to assess.").size(13.0).color(MUTED()));
            });
            ui.add_space(14.0);
            inner_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let elapsed = started_at.map(|s| finished_at.unwrap_or_else(now_secs) - s).unwrap_or(0.0);
                    let fmt = |s: f64| format!("{:02}:{:02}", (s as u64) / 60, (s as u64) % 60);
                    ui.label(RichText::new("Started").size(13.0).color(MUTED()));
                    ui.label(RichText::new(if started.is_empty() { "–".into() } else { started.clone() }).size(13.0).color(TEXT()));
                    ui.add_space(14.0);
                    ui.label(RichText::new("Elapsed").size(13.0).color(MUTED()));
                    ui.label(RichText::new(fmt(elapsed)).size(13.0).color(TEXT()));
                    ui.add_space(14.0);
                    ui.label(RichText::new("Remaining").size(13.0).color(MUTED()));
                    let eta = if running && progress > 5 { fmt(elapsed * (100.0 - progress as f64) / progress as f64) } else if !running && finished_at.is_some() { "Done".into() } else { "–".into() };
                    ui.label(RichText::new(eta).size(13.0).color(TEXT()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(&status).size(13.0).color(BODY()));
                    });
                });
                ui.add_space(4.0);
                let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 4.0), egui::Sense::hover());
                ui.painter().rect_filled(rect, 1.0, BORDER());
                let mut fill = rect;
                fill.set_width(rect.width() * progress.min(100) as f32 / 100.0);
                ui.painter().rect_filled(fill, 1.0, ACCENT());
            });
        });
        ui.add_space(16.0);
        self.kpis(ui);
        ui.add_space(16.0);
        self.scan_log(ui);
        ui.add_space(16.0);
        self.device_list(ui);
    }

    fn kpis(&self, ui: &mut egui::Ui) {
        let (n, vuln, ports) = {
            let c = self.shared.lock().unwrap();
            (c.results.len(), c.results.iter().filter(|d| !d.cves.is_empty()).count(), c.results.iter().map(|d| d.ports.len()).sum::<usize>())
        };
        ui.columns(4, |cols| {
            let vc = if vuln > 0 { DANGER() } else { TEXT() };
            for (i, (v, label, col)) in [(n, "Devices", TEXT()), (n - vuln, "Without CVEs", TEXT()), (vuln, "With CVEs", vc), (ports, "Open ports", TEXT())].into_iter().enumerate() {
                card_frame().inner_margin(Margin::symmetric(20, 14)).show(&mut cols[i], |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(label).size(13.0).color(MUTED()));
                    ui.label(RichText::new(v.to_string()).font(semibold(28.0)).color(col));
                });
            }
        });
    }

    fn scan_log(&mut self, ui: &mut egui::Ui) {
        let lines = self.shared.lock().unwrap().log.clone();
        card_frame().inner_margin(Margin::same(0)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::Frame::new().inner_margin(Margin::symmetric(20, 10)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(strong("Scan log", 15.0));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let t = if self.log_open { "Hide" } else { "Show" };
                        if ui.add(egui::Button::new(RichText::new(t).size(13.0).color(ACCENT())).fill(Color32::TRANSPARENT).stroke(Stroke::NONE)).clicked() {
                            self.log_open = !self.log_open;
                        }
                    });
                });
            });
            if self.log_open {
                let r = ui.cursor();
                ui.painter().line_segment([egui::pos2(r.left(), r.top()), egui::pos2(r.left() + ui.available_width(), r.top())], Stroke::new(1.0, BORDER()));
                egui::Frame::new().fill(CARD()).corner_radius(CornerRadius { nw: 0, ne: 0, sw: 4, se: 4 }).inner_margin(Margin::symmetric(20, 12)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::ScrollArea::vertical().id_salt("scanlog").max_height(260.0).stick_to_bottom(true).auto_shrink([false, true]).show(ui, |ui| {
                        if lines.is_empty() {
                            ui.label(RichText::new("No scan yet. Enter a network range and press Start scan.").size(13.0).color(MUTED()));
                        }
                        for l in &lines {
                            let col = match l.cls {
                                LogCls::Info => BODY(),
                                LogCls::Found => ACCENT2(),
                                LogCls::Batch => MUTED(),
                                LogCls::Warn => WARN(),
                                LogCls::Cve => DANGER(),
                            };
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&l.t).monospace().size(12.0).color(FAINT()));
                                ui.label(RichText::new(&l.msg).monospace().size(12.5).color(col));
                            });
                        }
                    });
                });
            }
        });
    }

    fn device_list(&mut self, ui: &mut egui::Ui) {
        let (devices, last_scan, mode) = {
            let c = self.shared.lock().unwrap();
            (c.results.clone(), c.scan.last_scan.clone(), c.scan.last_mode)
        };
        ui.horizontal(|ui| {
            ui.label(strong("Discovered devices", 17.0));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(small_button("Export PDF report", ACCENT()).min_size(egui::vec2(140.0, 30.0))).clicked() {
                    self.make_report(&devices, &last_scan, mode);
                }
                ui.add(egui::TextEdit::singleline(&mut self.device_filter).hint_text("Filter...").desired_width(220.0).margin(egui::vec2(10.0, 6.0)));
            });
        });
        ui.add_space(6.0);
        let f = self.device_filter.to_lowercase();
        let shown: Vec<&Device> = devices
            .iter()
            .filter(|d| f.is_empty() || format!("{} {} {} {} {} {}", d.ip, d.hostname, d.vendor, d.os, d.device_label, d.label).to_lowercase().contains(&f))
            .collect();
        if shown.is_empty() {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(if devices.is_empty() { "No devices yet - results appear here while the scan runs." } else { "No device matches the filter." }).color(MUTED()));
            });
        }
        for d in shown {
            self.device_card(ui, d);
            ui.add_space(6.0);
        }
    }

    pub fn make_report(&mut self, devices: &[Device], last_scan: &str, mode: Option<PortMode>) {
        let dir = self.shared.lock().unwrap().dir.join("reports");
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let path = dir.join(format!("oculus-dei-report-{stamp}.pdf"));
        match crate::report::network_report(&path, devices, last_scan, mode) {
            Ok(()) => {
                let mut c = self.shared.lock().unwrap();
                let id = c.reports.iter().map(|r| r.id).max().unwrap_or(0) + 1;
                c.reports.push(SavedReport { id, created_at: now_dmy(), label: format!("Report {} devices", devices.len()), path: path.to_string_lossy().to_string() });
                while c.reports.len() > c.settings.max_reports.max(1) {
                    let old = c.reports.remove(0);
                    let _ = std::fs::remove_file(&old.path);
                }
                c.notice = Some(format!("PDF report saved: {}", path.display()));
                c.dirty = true;
                open_external(&path.to_string_lossy());
            }
            Err(e) => self.shared.lock().unwrap().notice = Some(format!("Could not write the PDF report: {e}")),
        }
    }

    pub fn device_card(&mut self, ui: &mut egui::Ui, d: &Device) {
        let open = self.expanded.contains(&d.ip);
        let vuln = !d.cves.is_empty();
        let frame = egui::Frame::new()
            .fill(SURFACE())
            .stroke(Stroke::new(1.0, if open { Color32::from_rgb(0xb9, 0xc8, 0xd6) } else { BORDER() }))
            .corner_radius(3)
            .inner_margin(Margin { left: 20, right: 16, top: 12, bottom: 12 });
        let resp = frame.show(ui, |ui| {
            ui.set_width(ui.available_width());
            let head = ui.horizontal(|ui| {
                let w = ui.available_width();
                ui.add_sized([w * 0.12, 20.0], egui::Label::new(RichText::new(&d.ip).monospace().size(14.0).color(TEXT())).truncate());
                ui.add_sized([w * 0.18, 20.0], egui::Label::new(strong(if d.label.is_empty() { d.hostname.clone() } else { d.label.clone() }, 14.0)).truncate());
                ui.add_sized([w * 0.16, 20.0], egui::Label::new(RichText::new(&d.vendor).size(13.0).color(MUTED())).truncate());
                ui.add_sized([w * 0.17, 20.0], egui::Label::new(RichText::new(&d.os).size(13.0).color(MUTED())).truncate());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if vuln {
                        let sev = d.worst_severity();
                        badge(ui, &format!("{} CVE{} · {}", d.cves.len(), if d.cves.len() == 1 { "" } else { "s" }, spaced(sev)), sev_color(sev));
                    }
                    if !d.blocklist_feeds.is_empty() {
                        badge(ui, "Blocklisted", DANGER());
                    }
                    let n = d.ports.len();
                    ui.label(RichText::new(format!("{n} port{}", if n == 1 { "" } else { "s" })).size(13.0).color(BODY()));
                    ui.add_space(8.0);
                    ui.label(RichText::new(&d.device_label).size(13.0).color(MUTED()));
                });
            });
            let clicked = ui.interact(head.response.rect, ui.id().with(("card", &d.ip)), egui::Sense::click()).clicked();
            if open {
                ui.add_space(8.0);
                self.device_details(ui, d);
            }
            clicked
        });
        if vuln {
            let r = resp.response.rect;
            ui.painter().rect_filled(egui::Rect::from_min_size(r.min, egui::vec2(3.0, r.height())), CornerRadius { nw: 3, ne: 0, sw: 3, se: 0 }, sev_color(d.worst_severity()));
        }
        if resp.inner {
            if open {
                self.expanded.remove(&d.ip);
            } else {
                self.expanded.insert(d.ip.clone());
            }
        }
    }

    pub fn device_details(&mut self, ui: &mut egui::Ui, d: &Device) {
        caption(ui, "OPEN PORTS");
        if d.ports.is_empty() {
            ui.label(RichText::new("No open ports found.").color(MUTED()));
        } else {
            egui::Grid::new(("ports", &d.ip)).striped(true).num_columns(4).min_col_width(80.0).spacing([24.0, 6.0]).show(ui, |ui| {
                for h in ["Port", "Status", "Service", "Product / info"] {
                    ui.label(RichText::new(h).size(12.5).color(MUTED()));
                }
                ui.end_row();
                for p in &d.ports {
                    ui.label(RichText::new(format!("{}/{}", p.port, p.protocol)).monospace().color(TEXT()));
                    let (t, c) = match p.banner_status.as_str() {
                        "active" => ("Active", ACCENT2()),
                        "open" => ("Open - review", WARN()),
                        "filtered" => ("Filtered", MUTED()),
                        _ => ("Unknown", MUTED()),
                    };
                    ui.label(RichText::new(t).size(13.0).color(c));
                    ui.label(RichText::new(&p.service).color(TEXT()));
                    let info = if p.extra_info.is_empty() { p.product.clone() } else { format!("{}  {}", p.product, p.extra_info) };
                    ui.label(RichText::new(info).size(13.0).color(MUTED()));
                    ui.end_row();
                }
            });
        }
        if !d.cves.is_empty() {
            ui.add_space(10.0);
            caption(ui, "CVE FINDINGS");
            let mut details = d.cve_details.clone();
            for id in &d.cves {
                if !details.iter().any(|c| &c.id == id) {
                    details.push(CveInfo { id: id.clone(), severity: "UNKNOWN".into(), description: "NVD data unavailable (enrichment off, rate limit or timeout)".into(), ..Default::default() });
                }
            }
            for c in &details {
                let col = sev_color(&c.severity);
                egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).corner_radius(3).inner_margin(Margin::same(12)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        badge(ui, &spaced(&c.severity), col);
                        if let Some(s) = c.score {
                            ui.label(RichText::new(format!("{s:.1}")).font(semibold(15.0)).color(TEXT()));
                        }
                        if ui.link(RichText::new(&c.id).monospace().color(ACCENT())).on_hover_text("Look up in NVD").clicked() {
                            open_external(&format!("https://nvd.nist.gov/vuln/detail/{}", c.id));
                        }
                        if c.kev {
                            badge(ui, "KEV", DANGER()).on_hover_text(format!("CISA known exploited · added {} · {}", c.kev_date_added, c.kev_action));
                        }
                        if let Some(e) = c.epss_score {
                            badge(ui, &format!("EPSS {:.1}%", e * 100.0), MUTED()).on_hover_text(format!("Exploit probability (30 days); percentile {:.0}%", c.epss_percentile.unwrap_or(0.0) * 100.0));
                        }
                        for x in &c.exploits {
                            if ui.link(RichText::new(&x.label).size(12.5)).on_hover_text(&x.url).clicked() {
                                open_external(&x.url);
                            }
                        }
                        if !c.source.is_empty() {
                            ui.label(RichText::new(format!("via {}", c.source)).size(12.0).color(FAINT()));
                        }
                    });
                    if !c.description.is_empty() {
                        ui.label(RichText::new(&c.description).size(13.0).color(BODY()));
                    }
                });
                ui.add_space(4.0);
            }
        }
        if !d.blocklist_feeds.is_empty() {
            ui.label(RichText::new(format!("This address is on blocklists: {}", d.blocklist_feeds.join(", "))).color(DANGER()));
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("MAC").size(12.5).color(MUTED()));
            ui.label(RichText::new(&d.mac).monospace().size(12.5).color(TEXT()));
            ui.label(RichText::new(format!("· {}", d.vendor)).size(12.5).color(MUTED()));
        });
        ui.label(RichText::new(format!("First seen {}  ·  Last seen {}", d.first_seen, d.last_seen)).size(12.5).color(MUTED()));
        if !d.previous_ips.is_empty() {
            ui.label(RichText::new(format!("Previous IPs: {}", d.previous_ips.join(", "))).size(12.5).color(WARN()));
        }
        for (k, v) in d.host_scripts.iter().take(4) {
            ui.label(RichText::new(format!("{k}: {}", v.replace('\n', " "))).size(12.0).color(MUTED()));
        }
        ui.add_space(4.0);
        let buf = self.label_edit.entry(d.ip.clone()).or_insert_with(|| d.label.clone());
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(buf).hint_text("Name device...").desired_width(220.0));
            if ui.add(small_button("Save label", ACCENT())).clicked() {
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
        });
    }
}

/// Option card with a switch; returns true when its link was clicked.
fn option_box(ui: &mut egui::Ui, on: &mut bool, title: &str, sub: &str, link: Option<&str>) -> bool {
    let mut clicked = false;
    egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).corner_radius(3).inner_margin(Margin::symmetric(14, 12)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.set_min_height(58.0);
        ui.horizontal_top(|ui| {
            toggle(ui, on);
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.label(strong(title, 14.0));
                ui.label(RichText::new(sub).size(12.5).color(MUTED()));
                if let Some(l) = link {
                    if ui.link(RichText::new(l).size(12.5).color(ACCENT())).clicked() {
                        clicked = true;
                    }
                }
            });
        });
    });
    clicked
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.frame += 1;
        self.fit_to_screen(ctx);
        self.scheduler_tick();
        if self.screenshot.is_none() && self.last_save.elapsed() > Duration::from_secs(2) {
            self.last_save = Instant::now();
            let mut c = self.shared.lock().unwrap();
            if c.dirty || c.cache_dirty {
                c.save();
            }
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) && self.settings_open {
            if self.section.is_some() {
                self.section = None;
            } else {
                self.settings_open = false;
            }
        }

        self.theme_tick(ctx);
        self.top_bar(ctx);
        let design = pal().design;
        if design == Design::Standard && self.tab == Tab::Scan && !self.settings_open {
            self.standard_sidebar(ctx);
        }
        if self.settings_open {
            // Responsive: a share of the window width, so the panel never crowds out the content
            // on a small screen yet stays readable on a large one.
            let panel_w = (ctx.screen_rect().width() * 0.42).clamp(360.0, 480.0);
            egui::SidePanel::right("settings")
                .exact_width(panel_w)
                .resizable(false)
                .frame(egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).inner_margin(Margin::same(18)))
                .show(ctx, |ui| self.settings_panel(ui));
        }
        self.advanced_options_popover(ctx);
        egui::CentralPanel::default().frame(egui::Frame::new().fill(BG()).inner_margin(Margin::same(0))).show(ctx, |ui| {
            egui::ScrollArea::vertical().id_salt("main").auto_shrink([false, false]).show(ui, |ui| {
                let avail = ui.available_width();
                // Cap the reading width so lines don't get unwieldy, but high enough that a large
                // high-resolution window is filled with content rather than wide empty margins.
                let content = (avail - 40.0).min(1900.0);
                let pad = ((avail - content) / 2.0).max(20.0);
                ui.horizontal_top(|ui| {
                    ui.add_space(pad);
                    ui.vertical(|ui| {
                        ui.set_width(content);
                        ui.add_space(18.0);
                        self.update_bar(ui);
                        self.notice_bar(ui);
                        match (self.tab, design) {
                            (Tab::Scan, Design::Standard) => self.standard_main(ui),
                            (Tab::Scan, Design::Advanced) => self.advanced_main(ui),
                            (Tab::Hosts, _) => self.hosts_tab(ui),
                            (Tab::Map, _) => self.map_tab(ui),
                            (Tab::Traffic, _) => self.traffic_tab(ui),
                            (Tab::Responder, _) => self.responder_tab(ui),
                            (Tab::Events, _) => self.events_tab(ui),
                            (Tab::About, _) => self.about_tab(ui),
                        }
                        ui.add_space(24.0);
                    });
                });
            });
        });

        // Keep drawing while busy (and always in screenshot mode, focused or not).
        let busy = {
            let c = self.shared.lock().unwrap();
            c.scan.running || c.traffic.running
        } || matches!(self.update.lock().unwrap().phase, crate::update::Phase::Checking | crate::update::Phase::Installing);
        if self.screenshot.is_some() {
            ctx.request_repaint();
        } else if busy {
            ctx.request_repaint_after(Duration::from_millis(250));
        } else {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
        self.screenshot_step(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if self.screenshot.is_none() {
            self.cancel.store(true, Ordering::Relaxed);
            let mut c = self.shared.lock().unwrap();
            c.traffic.running = false;
            c.save();
            drop(c);
            if self.update.lock().unwrap().restart {
                crate::update::spawn_new_instance();
            }
        }
    }
}

impl App {
    /// On the first frame, size the window to the user's screen resolution and centre it, so the
    /// app opens comfortably on small laptops and large displays alike. The monitor size is only
    /// known once the window exists, so this runs from `update` rather than at window creation.
    fn fit_to_screen(&mut self, ctx: &egui::Context) {
        if self.sized {
            return;
        }
        // Give the backend a few frames to report the monitor size; fall back to the default after.
        let monitor = ctx.input(|i| i.viewport().monitor_size);
        match monitor {
            Some(m) if m.x > 1.0 && m.y > 1.0 => {
                // Fill most of the screen, leaving room for the taskbar/menu bar, never below the
                // usable minimum. There is no small upper cap, so high-resolution displays get a
                // correspondingly large window instead of a small fixed one.
                let w = (m.x * 0.90).min(m.x - 40.0).max(760.0);
                let h = (m.y * 0.90).min(m.y - 80.0).max(560.0);
                let size = egui::vec2(w, h);
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(size));
                let pos = egui::pos2(((m.x - w) / 2.0).max(0.0), ((m.y - h) / 2.0).max(0.0));
                ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(pos));
                self.sized = true;
            }
            // The monitor size can be unavailable for a while on some setups (notably Wayland, where
            // the window has no current monitor until it is mapped). Rather than leave the window at
            // the small fallback size, maximise it so it still fills the screen.
            _ if self.frame > 20 => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(true));
                self.sized = true;
            }
            _ => {}
        }
    }

    fn screenshot_step(&mut self, ctx: &egui::Context) {
        let Some(path) = self.screenshot.clone() else { return };
        if self.frame >= 120 && !self.shot_requested {
            self.shot_requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
        }
        let shot = ctx.input(|i| {
            i.raw.events.iter().find_map(|e| match e {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });
        if let Some(img) = shot {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(f) = std::fs::File::create(&path) {
                let mut enc = png::Encoder::new(std::io::BufWriter::new(f), img.size[0] as u32, img.size[1] as u32);
                enc.set_color(png::ColorType::Rgba);
                enc.set_depth(png::BitDepth::Eight);
                if let Ok(mut w) = enc.write_header() {
                    let _ = w.write_image_data(img.as_raw());
                }
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else if self.shot_requested && self.frame > 600 {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}
