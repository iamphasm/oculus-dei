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

/// On Windows, ask for administrator rights once, at startup. Nmap's OS detection (-O) and UDP
/// scans (-sU), and the compiled Responder.exe, all need raw sockets via Npcap, which a
/// non-elevated process cannot open without a per-host UAC/Npcap prompt. Relaunching elevated once
/// here means the whole session has admin and nothing prompts again. If the user declines, Oculus
/// Dei still runs: scans fall back to a plain TCP connect scan and Responder stays unavailable
/// until elevated. Returns true when an elevated instance was launched and this one should exit.
#[cfg(windows)]
fn elevate_at_startup(args: &[String]) -> bool {
    // Not during automated screenshots, when explicitly opted out, or when already elevated.
    if args.iter().any(|a| a == "--screenshot" || a == "--no-elevate") {
        return false;
    }
    if scan::can_raw_scan() {
        return false;
    }
    // The relaunched copy starts a fresh process and passes the elevation check above, so it never
    // loops. On decline (or any failure) relaunch_as_admin returns Err and we carry on non-elevated.
    responder::relaunch_as_admin().is_ok()
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();

    #[cfg(windows)]
    {
        if elevate_at_startup(&args) {
            return Ok(());
        }
    }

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
