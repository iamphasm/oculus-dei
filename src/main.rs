#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Oculus Dei - Network Assesment Tool (v1.0 by IamPhasm): local network inventory and vulnerability scanner (Nmap based).

mod blocklist;
mod bsi;
mod classify;
mod core;
mod cve;
mod model;
mod netinfo;
mod report;
mod scan;
mod theme;
mod traffic;
mod ui;
mod ui_about;
mod ui_scan;
mod ui_settings;
mod ui_tabs;
mod ui_update;
mod update;

use std::path::PathBuf;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut screenshot: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--screenshot" && i + 1 < args.len() {
            screenshot = Some(PathBuf::from(&args[i + 1]));
            i += 1;
        }
        i += 1;
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_title(model::APP_TITLE)
        .with_inner_size([1320.0, 900.0])
        .with_min_inner_size([900.0, 600.0])
        .with_icon({
            let (w, h, px) = theme::icon_rgba();
            egui::IconData { rgba: px.to_vec(), width: w, height: h }
        });
    if screenshot.is_some() {
        viewport = viewport.with_active(false);
        #[cfg(windows)]
        {
            viewport = viewport.with_window_level(egui::WindowLevel::AlwaysOnBottom);
        }
    }
    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions { viewport, ..Default::default() };
    #[cfg(target_os = "macos")]
    if screenshot.is_some() {
        options.event_loop_builder = Some(Box::new(|b| {
            use eframe::egui_winit::winit::platform::macos::EventLoopBuilderExtMacOS;
            b.with_activate_ignoring_other_apps(false);
        }));
    }
    eframe::run_native(
        model::APP_TITLE,
        options,
        Box::new(move |cc| Ok(Box::new(ui::App::new(cc, screenshot)))),
    )
}
