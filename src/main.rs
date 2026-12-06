#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Oculus Dei - Network Assesment Tool: local network inventory and vulnerability scanner (Nmap based).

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
mod responder;
mod ui_responder;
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
        // Restored (un-maximised) size, used if the window manager ignores the maximise hint below.
        // Kept small enough to fit a 1366×768 laptop; eframe also clamps it to the monitor on launch.
        .with_inner_size([1280.0, 820.0])
        // Low enough to fit a 1366×768 laptop with room for the taskbar.
        .with_min_inner_size([760.0, 560.0])
        .with_icon({
            let (w, h, px) = theme::icon_rgba();
            egui::IconData { rgba: px.to_vec(), width: w, height: h }
        });
    if screenshot.is_some() {
        // Screenshot mode keeps a fixed window size so captures stay reproducible.
        viewport = viewport.with_inner_size([1320.0, 900.0]).with_active(false);
        #[cfg(windows)]
        {
            viewport = viewport.with_window_level(egui::WindowLevel::AlwaysOnBottom);
        }
    } else {
        // Normal launch: let the window manager size the window to the screen it opens on. This
        // adapts to any resolution (and multi-monitor / HiDPI setups) far more reliably than
        // computing a size ourselves, and is never larger than the screen. If the window manager
        // ignores the hint, the restored size above still fits, and `centered` places it sensibly.
        viewport = viewport.with_maximized(true);
    }
    let options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
    eframe::run_native(
        model::APP_TITLE,
        options,
        Box::new(move |cc| Ok(Box::new(ui::App::new(cc, screenshot)))),
    )
}
