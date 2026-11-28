//! Colours, fonts and small widgets. Two designs the person chose (Settings > Design):
//! Standard ("Dedicated left sidebar & enterprise workspace") and Advanced ("Interactive topology
//! & live audit cockpit"), both in the dark palettes taken from their design files (dark only).

use crate::model::Design;
use egui::{Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, RichText, Stroke, StrokeKind, Ui};
use std::sync::RwLock;

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub design: Design,
    pub dark: bool,
    pub bg: Color32,
    pub bar: Color32,
    pub sidebar: Color32,
    pub surface: Color32,
    pub subtle: Color32,
    pub hover: Color32,
    pub terminal: Color32,
    pub terminal_text: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub accent_border: Color32,
    pub amber: Color32,
    pub safe: Color32,
    pub safe_bg: Color32,
    pub danger: Color32,
    pub danger_bg: Color32,
    pub warn: Color32,
    pub warn_bg: Color32,
    pub critical: Color32,
    pub text: Color32,
    pub text2: Color32,
    pub muted: Color32,
    pub faint: Color32,
    pub input: Color32,
    pub grid: Color32,
}

const fn rgb(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

/// Solid colour of `top` laid over `base` at `pct` percent (CSS rgba() over a panel).
const fn over(base: u32, top: u32, pct: u32) -> Color32 {
    Color32::from_rgb(mix_ch(base, top, pct, 16), mix_ch(base, top, pct, 8), mix_ch(base, top, pct, 0))
}

const fn mix_ch(base: u32, top: u32, pct: u32, shift: u32) -> u8 {
    let b = (base >> shift) & 0xff;
    let t = (top >> shift) & 0xff;
    ((b * (100 - pct) + t * pct) / 100) as u8
}


/// Standard, dark (design 2 `[data-theme="dark"]`).
pub const STANDARD_DARK: Palette = Palette {
    design: Design::Standard,
    dark: true,
    bg: rgb(0x090D16),
    bar: rgb(0x0D1320),
    sidebar: rgb(0x0D1320),
    surface: rgb(0x111827),
    subtle: rgb(0x1A2333),
    hover: rgb(0x243044),
    terminal: rgb(0x060911),
    terminal_text: rgb(0xCBD5E1),
    border: rgb(0x1E293B),
    border_strong: rgb(0x334155),
    accent: rgb(0x38BDF8),
    accent_soft: over(0x111827, 0x38BDF8, 12),
    accent_border: over(0x111827, 0x38BDF8, 35),
    amber: rgb(0xFBBF24),
    safe: rgb(0x10B981),
    safe_bg: over(0x111827, 0x10B981, 12),
    danger: rgb(0xF87171),
    danger_bg: over(0x111827, 0xEF4444, 14),
    warn: rgb(0xFBBF24),
    warn_bg: over(0x111827, 0xF59E0B, 14),
    critical: rgb(0xEF4444),
    text: rgb(0xF8FAFC),
    text2: rgb(0x94A3B8),
    muted: rgb(0x64748B),
    faint: rgb(0x475569),
    input: rgb(0x0D1320),
    grid: rgb(0x1A2333),
};

/// Advanced, dark (design 3 `[data-theme="dark"]`, its default).
pub const ADVANCED_DARK: Palette = Palette {
    design: Design::Advanced,
    dark: true,
    bg: rgb(0x070B14),
    bar: rgb(0x0B111E),
    sidebar: rgb(0x0E1525),
    surface: rgb(0x0E1525),
    subtle: rgb(0x151F34),
    hover: rgb(0x1C2840),
    terminal: rgb(0x050810),
    terminal_text: rgb(0xCBD5E1),
    border: over(0x0E1525, 0x94A3B8, 14),
    border_strong: over(0x0E1525, 0x94A3B8, 28),
    accent: rgb(0x06B6D4),
    accent_soft: over(0x0E1525, 0x06B6D4, 14),
    accent_border: over(0x0E1525, 0x38BDF8, 55),
    amber: rgb(0xF59E0B),
    safe: rgb(0x10B981),
    safe_bg: over(0x0E1525, 0x10B981, 15),
    danger: rgb(0xF43F5E),
    danger_bg: over(0x0E1525, 0xF43F5E, 16),
    warn: rgb(0xF59E0B),
    warn_bg: over(0x0E1525, 0xF59E0B, 16),
    critical: rgb(0xF43F5E),
    text: rgb(0xF1F5F9),
    text2: rgb(0x94A3B8),
    muted: rgb(0x64748B),
    faint: rgb(0x475569),
    input: rgb(0x090E1A),
    grid: over(0x070B14, 0x38BDF8, 6),
};


static PALETTE: RwLock<Palette> = RwLock::new(STANDARD_DARK);

pub fn pal() -> Palette {
    *PALETTE.read().unwrap()
}

/// The palette of a design. Only dark is offered (the person chose dark-only); `dark` is kept for callers.
pub fn palette_for(design: Design, _dark: bool) -> Palette {
    match design {
        Design::Standard => STANDARD_DARK,
        Design::Advanced => ADVANCED_DARK,
    }
}

/// Both designs run dark.
pub fn default_dark(_design: Design) -> bool {
    true
}

// Short names used across the screens (they follow the active palette).
#[allow(non_snake_case)]
pub fn BG() -> Color32 { pal().bg }
#[allow(non_snake_case)]
pub fn SURFACE() -> Color32 { pal().surface }
#[allow(non_snake_case)]
pub fn CARD() -> Color32 { pal().subtle }
#[allow(non_snake_case)]
pub fn BORDER() -> Color32 { pal().border }
#[allow(non_snake_case)]
pub fn ACCENT() -> Color32 { pal().accent }
#[allow(non_snake_case)]
pub fn ACCENT2() -> Color32 { pal().safe }
#[allow(non_snake_case)]
pub fn WARN() -> Color32 { pal().warn }
#[allow(non_snake_case)]
pub fn DANGER() -> Color32 { pal().danger }
#[allow(non_snake_case)]
pub fn CRITICAL() -> Color32 { pal().critical }
#[allow(non_snake_case)]
pub fn TEXT() -> Color32 { pal().text }
#[allow(non_snake_case)]
pub fn MUTED() -> Color32 { pal().muted }
#[allow(non_snake_case)]
pub fn FAINT() -> Color32 { pal().faint }
#[allow(non_snake_case)]
pub fn INPUT() -> Color32 { pal().input }
#[allow(non_snake_case)]
pub fn SELECTED() -> Color32 { pal().accent_soft }
#[allow(non_snake_case)]
pub fn BODY() -> Color32 { pal().text2 }

/// Use the system's Segoe UI / Consolas when present (Windows); egui's own fonts otherwise.
fn load_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let dir = std::path::Path::new(r"C:\Windows\Fonts");
    let mut add = |name: &str, file: &str| -> bool {
        match std::fs::read(dir.join(file)) {
            Ok(bytes) => {
                fonts.font_data.insert(name.to_string(), FontData::from_owned(bytes).into());
                true
            }
            Err(_) => false,
        }
    };
    let regular = add("ui", "segoeui.ttf");
    let semi = add("ui-semibold", "seguisb.ttf") || add("ui-semibold", "segoeuib.ttf");
    let mono = add("mono", "consola.ttf");
    if regular {
        fonts.families.get_mut(&FontFamily::Proportional).unwrap().insert(0, "ui".into());
    }
    if mono {
        fonts.families.get_mut(&FontFamily::Monospace).unwrap().insert(0, "mono".into());
    }
    let mut semi_list = vec![];
    if semi {
        semi_list.push("ui-semibold".to_string());
    }
    semi_list.extend(fonts.families[&FontFamily::Proportional].iter().cloned());
    fonts.families.insert(FontFamily::Name("semibold".into()), semi_list);
    ctx.set_fonts(fonts);
}

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

/// Text in the semibold face.
pub fn strong(t: impl Into<String>, size: f32) -> RichText {
    RichText::new(t.into()).font(semibold(size)).color(TEXT())
}

static FONTS_LOADED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Switch to a design and mode: sets the palette and egui's look.
pub fn apply(ctx: &egui::Context, design: Design, dark: bool) {
    if !FONTS_LOADED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        load_fonts(ctx);
    }
    let p = palette_for(design, dark);
    *PALETTE.write().unwrap() = p;
    let mut v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    v.panel_fill = p.bg;
    v.window_fill = p.surface;
    v.extreme_bg_color = p.input;
    v.faint_bg_color = p.subtle;
    v.code_bg_color = p.subtle;
    v.hyperlink_color = p.accent;
    v.selection.bg_fill = p.accent_border;
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_shadow = egui::epaint::Shadow::NONE;
    v.popup_shadow = egui::epaint::Shadow { offset: [0, 4], blur: 16, spread: 0, color: Color32::from_black_alpha(if dark { 120 } else { 28 }) };
    v.text_cursor.stroke = Stroke::new(1.5, p.text);
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = p.surface;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    w.inactive.bg_fill = p.surface;
    w.inactive.weak_bg_fill = p.surface;
    w.inactive.bg_stroke = Stroke::new(1.0, p.border_strong);
    w.inactive.fg_stroke = Stroke::new(1.0, p.text);
    w.hovered.bg_fill = p.hover;
    w.hovered.weak_bg_fill = p.subtle;
    w.hovered.bg_stroke = Stroke::new(1.0, p.accent_border);
    w.hovered.fg_stroke = Stroke::new(1.0, p.text);
    w.active.bg_fill = p.accent_soft;
    w.active.weak_bg_fill = p.accent_soft;
    w.active.bg_stroke = Stroke::new(1.0, p.accent);
    w.active.fg_stroke = Stroke::new(1.0, p.text);
    w.open.weak_bg_fill = p.surface;
    let radius = if design == Design::Advanced { 6 } else { 6 };
    for wv in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
        wv.corner_radius = CornerRadius::same(radius);
        wv.expansion = 0.0;
    }
    ctx.set_visuals(v);
    ctx.style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(12.0, 5.0);
        s.spacing.interact_size.y = 26.0;
        s.text_styles.insert(egui::TextStyle::Body, FontId::proportional(14.0));
        s.text_styles.insert(egui::TextStyle::Button, FontId::proportional(13.5));
        s.text_styles.insert(egui::TextStyle::Small, FontId::proportional(12.0));
        s.text_styles.insert(egui::TextStyle::Monospace, FontId::monospace(13.0));
    });
}

/// White panel with a hairline border.
pub fn card_frame() -> egui::Frame {
    let r = if pal().design == Design::Advanced { 10 } else { 6 };
    egui::Frame::new().fill(SURFACE()).stroke(Stroke::new(1.0, BORDER())).corner_radius(r).inner_margin(Margin::same(20))
}

/// Inset area inside a panel.
pub fn inner_frame() -> egui::Frame {
    egui::Frame::new().fill(CARD()).stroke(Stroke::new(1.0, BORDER())).corner_radius(6).inner_margin(Margin::same(12))
}

const ACRONYMS: &[&str] = &[
    "CVE", "CVES", "OS", "NVD", "IANA", "TCP", "UDP", "BSI", "IP", "PDF", "API", "KEV", "EPSS", "LAN", "MAC", "STD",
    "DEEP", "HIGH", "HIGH+", "VLAN", "NET", "MUST", "SHOULD", "CSV", "IAMPHASM", "V1.0",
];

/// Sentence case for labels written in capitals ("CVE SCAN" -> "CVE scan"), keeping acronyms.
pub fn spaced(t: &str) -> String {
    let t = t.trim_start_matches("// ").trim();
    let mut out = String::new();
    for (i, word) in t.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let bare = word.trim_matches(|c: char| !c.is_alphanumeric() && c != '+' && c != '.');
        if ACRONYMS.contains(&bare.to_uppercase().as_str()) && bare.chars().all(|c| !c.is_lowercase()) {
            if bare.eq_ignore_ascii_case("cves") {
                out.push_str(&word.replace(bare, "CVEs"));
            } else if bare.eq_ignore_ascii_case("iamphasm") {
                out.push_str(&word.replace(bare, "IamPhasm"));
            } else if bare.eq_ignore_ascii_case("v1.0") {
                out.push_str(&word.replace(bare, "v1.0"));
            } else {
                out.push_str(word);
            }
        } else if i == 0 {
            let lower = word.to_lowercase();
            let mut c = lower.chars();
            if let Some(f) = c.next() {
                out.extend(f.to_uppercase());
                out.push_str(c.as_str());
            }
        } else {
            out.push_str(&word.to_lowercase());
        }
    }
    out
}

/// Section label: small semibold text, sentence case.
pub fn caption(ui: &mut Ui, t: &str) {
    ui.label(RichText::new(spaced(t)).font(semibold(13.0)).color(MUTED()));
}

/// Quiet status label: tinted background, no border.
pub fn badge(ui: &mut Ui, text: &str, color: Color32) -> egui::Response {
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 22);
    egui::Frame::new()
        .fill(fill)
        .corner_radius(2)
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| ui.label(RichText::new(text).font(semibold(11.5)).color(color)))
        .response
}

pub fn sev_color(s: &str) -> Color32 {
    match s {
        "CRITICAL" | "critical" => CRITICAL(),
        "HIGH" | "error" => DANGER(),
        "MEDIUM" | "warn" | "warning" => WARN(),
        "LOW" => Color32::from_rgb(0x8a, 0x73, 0x16),
        "OK" => ACCENT2(),
        "INFO" | "info" => ACCENT(),
        _ => MUTED(),
    }
}

/// On/off switch: grey track when off, accent track when on.
pub fn toggle(ui: &mut Ui, on: &mut bool) -> egui::Response {
    let size = egui::vec2(34.0, 18.0);
    let (rect, mut resp) = ui.allocate_exact_size(size, egui::Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool(resp.id, *on);
    let r = rect.height() / 2.0;
    let track = if *on { ACCENT() } else { Color32::from_rgb(0xcf, 0xcc, 0xc5) };
    ui.painter().rect_filled(rect, r, track);
    let x = egui::lerp((rect.left() + r)..=(rect.right() - r), t);
    ui.painter().circle_filled(egui::pos2(x, rect.center().y), r - 2.5, Color32::WHITE);
    resp
}

/// Main action: solid ink-blue button with white text.
pub fn primary_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(spaced(text)).font(semibold(14.0)).color(Color32::WHITE))
        .fill(ACCENT())
        .stroke(Stroke::NONE)
        .corner_radius(3)
        .min_size(egui::vec2(140.0, 36.0))
}

/// Secondary action: white button with a hairline border; text in the given colour.
pub fn small_button(text: &str, color: Color32) -> egui::Button<'static> {
    let c = if color == MUTED() { BODY() } else { color };
    egui::Button::new(RichText::new(text.to_string()).size(13.0).color(c))
        .fill(SURFACE())
        .stroke(Stroke::new(1.0, Color32::from_rgb(0xd4, 0xd1, 0xca)))
}

/// Open a web address, file or folder with the system's default program.
pub fn open_external(target: &str) {
    #[cfg(windows)]
    {
        let _ = crate::netinfo::hidden_command("rundll32").args(["url.dll,FileProtocolHandler", target]).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(target).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(target).spawn();
    }
}

/// The app icon (assets/icon.png with its white corners cleared by build.rs): (width, height, RGBA).
pub fn icon_rgba() -> (u32, u32, &'static [u8]) {
    static RAW: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/icon.rgba"));
    let w = u32::from_le_bytes([RAW[0], RAW[1], RAW[2], RAW[3]]);
    let h = u32::from_le_bytes([RAW[4], RAW[5], RAW[6], RAW[7]]);
    (w, h, &RAW[8..])
}

/// The icon as a texture for the in-app logo (loaded once).
pub fn icon_texture(ctx: &egui::Context) -> egui::TextureHandle {
    static TEX: std::sync::OnceLock<egui::TextureHandle> = std::sync::OnceLock::new();
    TEX.get_or_init(|| {
        let (w, h, px) = icon_rgba();
        let img = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], px);
        ctx.load_texture("app-icon", img, egui::TextureOptions::LINEAR)
    })
    .clone()
}

/// The logo for the current mode: white lettering on dark backgrounds, dark lettering on light ones.
/// Both are trimmed and fitted to the same size by build.rs.
pub fn logo_texture(ctx: &egui::Context, dark: bool) -> egui::TextureHandle {
    static DARK: std::sync::OnceLock<egui::TextureHandle> = std::sync::OnceLock::new();
    static LIGHT: std::sync::OnceLock<egui::TextureHandle> = std::sync::OnceLock::new();
    let (cell, raw, name): (&std::sync::OnceLock<egui::TextureHandle>, &'static [u8], &str) = if dark {
        (&DARK, include_bytes!(concat!(env!("OUT_DIR"), "/logo_dark.rgba")), "logo-dark")
    } else {
        (&LIGHT, include_bytes!(concat!(env!("OUT_DIR"), "/logo_light.rgba")), "logo-light")
    };
    cell.get_or_init(|| {
        let w = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        let h = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
        let img = egui::ColorImage::from_rgba_unmultiplied([w, h], &raw[8..]);
        ctx.load_texture(name, img, egui::TextureOptions::LINEAR)
    })
    .clone()
}

/// Draw the logo at the given height, keeping its proportions.
pub fn logo(ui: &mut Ui, height: f32) -> egui::Response {
    let tex = logo_texture(ui.ctx(), pal().dark);
    let [w, h] = tex.size();
    let size = egui::vec2(height * w as f32 / h as f32, height);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter().image(tex.id(), rect, egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)), Color32::WHITE);
    resp
}
