//! Update notification bar and the Settings > Updates page.

use crate::theme::*;
use crate::ui::{App, Section};
use crate::update::{self, Phase};
use egui::{Margin, RichText, Stroke};

impl App {
    /// Banner above the main content: a new version is available, installing, or installed.
    pub fn update_bar(&mut self, ui: &mut egui::Ui) {
        let (phase, dismissed) = {
            let s = self.update.lock().unwrap();
            (s.phase.clone(), s.dismissed)
        };
        let frame = || {
            egui::Frame::new()
                .fill(SELECTED())
                .stroke(Stroke::new(1.0, ACCENT()))
                .corner_radius(3)
                .inner_margin(Margin::symmetric(12, 8))
        };
        match phase {
            Phase::Available(rel) if !dismissed => {
                frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("⬆").color(ACCENT()));
                        ui.label(RichText::new(format!("Update available: version {} (you have {})", rel.version, update::CURRENT)).font(semibold(13.0)).color(TEXT()));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(small_button("Later", MUTED())).clicked() {
                                self.update.lock().unwrap().dismissed = true;
                            }
                            if ui.add(small_button("Details", ACCENT())).clicked() {
                                self.settings_open = true;
                                self.section = Some(Section::Updates);
                            }
                            if rel.asset_url.is_empty() {
                                if ui.add(small_button("View release", ACCENT())).clicked() && !rel.page_url.is_empty() {
                                    open_external(&rel.page_url);
                                }
                            } else if ui.add(primary_button("Update now")).clicked() {
                                update::start_install(&self.update, rel.clone());
                            }
                        });
                    });
                });
                ui.add_space(8.0);
            }
            Phase::Installing => {
                frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("Downloading and verifying the update...").color(TEXT()));
                });
                ui.add_space(8.0);
            }
            Phase::Installed(v) => {
                frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("Version {v} is installed. Restart to use it.")).font(semibold(13.0)).color(TEXT()));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(primary_button("Restart now")).clicked() {
                                self.update.lock().unwrap().restart = true;
                                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        });
                    });
                });
                ui.add_space(8.0);
            }
            _ => {}
        }
    }

    /// One line for the Settings home card.
    pub fn update_summary(&self) -> String {
        match &self.update.lock().unwrap().phase {
            Phase::Available(r) => format!("Version {} is available · you have {}", r.version, update::CURRENT),
            Phase::Installed(v) => format!("Version {v} installed · restart to use it"),
            Phase::Checking => "Checking for updates...".into(),
            _ => format!("Version {} · check GitHub for new releases", update::CURRENT),
        }
    }

    pub fn updates_ui(&mut self, ui: &mut egui::Ui) {
        let (phase, checked_at) = {
            let s = self.update.lock().unwrap();
            (s.phase.clone(), s.checked_at.clone())
        };
        let mut auto = self.shared.lock().unwrap().settings.auto_update_check;
        inner_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Updates").font(semibold(15.0)).color(ACCENT()));
            ui.label(
                RichText::new(format!(
                    "Oculus Dei looks for new releases at github.com/{}. Nothing but the request itself is sent. A downloaded update is only installed when its SHA-256 matches the release's SHA256SUMS file.",
                    update::REPO
                ))
                .size(12.0)
                .color(TEXT()),
            );
            ui.add_space(8.0);
            ui.label(RichText::new(format!("Installed version: {}", update::CURRENT)).size(12.5).color(BODY()));
            if let Some(t) = &checked_at {
                ui.label(RichText::new(format!("Last checked: {t}")).size(11.5).color(MUTED()));
            }
            ui.add_space(8.0);
            if ui.checkbox(&mut auto, "Check for updates when the program starts").changed() {
                let mut c = self.shared.lock().unwrap();
                c.settings.auto_update_check = auto;
                c.dirty = true;
            }
            ui.add_space(8.0);
            let busy = matches!(phase, Phase::Checking | Phase::Installing);
            ui.horizontal(|ui| {
                if ui.add_enabled(!busy, small_button("Check now", ACCENT())).clicked() {
                    self.update.lock().unwrap().dismissed = false;
                    update::start_check(&self.update);
                }
            });
            ui.add_space(6.0);
            match &phase {
                Phase::Checking => {
                    ui.label(RichText::new("Checking...").color(MUTED()));
                }
                Phase::UpToDate => {
                    ui.label(RichText::new("✔ You have the latest version.").color(ACCENT2()));
                }
                Phase::Failed(e) => {
                    ui.label(RichText::new(format!("✖ {e}")).color(WARN()));
                }
                Phase::Installing => {
                    ui.label(RichText::new("Downloading and verifying the update...").color(MUTED()));
                }
                Phase::Installed(v) => {
                    ui.label(RichText::new(format!("✔ Version {v} is installed.")).color(ACCENT2()));
                    if ui.add(primary_button("Restart now")).clicked() {
                        self.update.lock().unwrap().restart = true;
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
                Phase::Available(rel) => {
                    ui.label(RichText::new(format!("Version {} is available", rel.version)).font(semibold(14.0)).color(ACCENT()));
                    if !rel.notes.is_empty() {
                        egui::ScrollArea::vertical().id_salt("update_notes").max_height(180.0).show(ui, |ui| {
                            ui.label(RichText::new(&rel.notes).size(12.0).color(TEXT()));
                        });
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if rel.asset_url.is_empty() {
                            ui.label(RichText::new("This release has no download for this system.").size(12.0).color(WARN()));
                        } else if ui.add(primary_button("Update now")).clicked() {
                            update::start_install(&self.update, rel.clone());
                        }
                        if !rel.page_url.is_empty() && ui.add(small_button("Release page", MUTED())).clicked() {
                            open_external(&rel.page_url);
                        }
                    });
                }
                Phase::Idle => {}
            }
        });
    }
}
