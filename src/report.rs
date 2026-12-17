//! PDF reports: network security report (summary, inventory per subnet, port legend,
//! CVE action plan with KEV/EPSS) and an events export.

use crate::model::*;
use printpdf::*;
use std::collections::BTreeMap;
use std::io::BufWriter;
use std::path::Path;

const W: f32 = 210.0;
const H: f32 = 297.0;
const LEFT: f32 = 15.0;
const BOTTOM: f32 = 18.0;

type Rgbf = (f32, f32, f32);
// Colors taken from the logo: bright cyan ("Dei", eye ring) and the deep navy of the eye.
const CYAN: Rgbf = (0.22, 0.78, 0.85);
const NAVY_BAND: Rgbf = (0.0, 0.063, 0.102);
const NAVY: Rgbf = (0.0, 0.125, 0.188);
const TEAL: Rgbf = (0.04, 0.45, 0.53);
const TINT: Rgbf = (0.92, 0.97, 0.98);
const BAND_H: f32 = 34.0;
static LOGO_PNG: &[u8] = include_bytes!("../assets/oculus_dei_horizontal_dark.png");

fn ascii(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '─' | '—' | '–' => '-',
            '→' => '>',
            '·' => '-',
            c if c.is_ascii() && !c.is_ascii_control() => c,
            _ => '?',
        })
        .collect()
}

struct Pdf {
    doc: PdfDocumentReference,
    layer: PdfLayerReference,
    font: IndirectFontRef,
    bold: IndirectFontRef,
    y: f32,
    page_no: usize,
    footer: String,
}

impl Pdf {
    fn new(title: &str, footer: &str) -> Result<Pdf, String> {
        let (doc, p, l) = PdfDocument::new(ascii(title), Mm(W), Mm(H), "Layer 1");
        let font = doc.add_builtin_font(BuiltinFont::Helvetica).map_err(|e| e.to_string())?;
        let bold = doc.add_builtin_font(BuiltinFont::HelveticaBold).map_err(|e| e.to_string())?;
        let layer = doc.get_page(p).get_layer(l);
        let mut pdf = Pdf { doc, layer, font, bold, y: H - 15.0, page_no: 1, footer: footer.into() };
        pdf.draw_footer();
        Ok(pdf)
    }

    fn color(&self, r: f32, g: f32, b: f32) {
        self.layer.set_fill_color(Color::Rgb(Rgb::new(r, g, b, None)));
    }

    fn draw_footer(&mut self) {
        self.color(0.45, 0.5, 0.55);
        let t = format!("{}   -   page {}", self.footer, self.page_no);
        self.layer.use_text(ascii(&t), 7.0, Mm(LEFT), Mm(8.0), &self.font);
        self.color(0.0, 0.0, 0.0);
    }

    fn new_page(&mut self) {
        let (p, l) = self.doc.add_page(Mm(W), Mm(H), "Layer 1");
        self.layer = self.doc.get_page(p).get_layer(l);
        self.page_no += 1;
        self.y = H - 15.0;
        self.draw_footer();
    }

    fn need(&mut self, mm: f32) {
        if self.y - mm < BOTTOM {
            self.new_page();
        }
    }

    fn rect(&self, x: f32, y: f32, w: f32, h: f32, rgb: (f32, f32, f32)) {
        self.color(rgb.0, rgb.1, rgb.2);
        let r = Rect::new(Mm(x), Mm(y), Mm(x + w), Mm(y + h)).with_mode(path::PaintMode::Fill);
        self.layer.add_rect(r);
        self.color(0.0, 0.0, 0.0);
    }

    fn text_at(&self, t: &str, size: f32, x: f32, y: f32, bold: bool, rgb: (f32, f32, f32)) {
        self.color(rgb.0, rgb.1, rgb.2);
        let f = if bold { &self.bold } else { &self.font };
        self.layer.use_text(ascii(t), size, Mm(x), Mm(y), f);
        self.color(0.0, 0.0, 0.0);
    }

    /// Wrapped paragraph at the current position.
    fn para(&mut self, t: &str, size: f32, bold: bool, rgb: (f32, f32, f32)) {
        let max_chars = ((W - 2.0 * LEFT) / (size * 0.175)) as usize;
        let mut line = String::new();
        let mut lines = vec![];
        for w in ascii(t).split_whitespace() {
            if line.len() + w.len() + 1 > max_chars && !line.is_empty() {
                lines.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(w);
        }
        if !line.is_empty() {
            lines.push(line);
        }
        let lh = size * 0.45;
        for l in lines {
            self.need(lh);
            self.y -= lh;
            self.text_at(&l, size, LEFT, self.y, bold, rgb);
        }
        self.y -= 1.0;
    }

    fn heading(&mut self, t: &str) {
        self.need(14.0);
        self.y -= 4.0;
        self.rect(LEFT, self.y - 6.5, W - 2.0 * LEFT, 7.5, NAVY);
        self.text_at(t, 11.0, LEFT + 2.0, self.y - 4.5, true, CYAN);
        self.y -= 9.0;
    }

    /// Table row; columns given as (text, width mm).
    fn row(&mut self, cols: &[(&str, f32)], size: f32, bold: bool, rgb: (f32, f32, f32), shade: bool) {
        let lh = size * 0.5 + 1.2;
        self.need(lh);
        if shade {
            self.rect(LEFT, self.y - lh + 0.4, W - 2.0 * LEFT, lh, TINT);
        }
        self.y -= lh;
        let mut x = LEFT + 1.0;
        for (t, w) in cols {
            let max = (*w / (size * 0.175)) as usize;
            let s: String = ascii(t).chars().take(max.max(3)).collect();
            self.text_at(&s, size, x, self.y + 1.0, bold, rgb);
            x += w;
        }
    }

    /// Title band with the logo (drawn over the band color) and the lines of text beside it.
    fn logo_band(&mut self, title: &str, lines: &[String]) {
        self.rect(0.0, H - BAND_H, W, BAND_H, NAVY_BAND);
        self.rect(0.0, H - BAND_H - 0.8, W, 0.8, CYAN);
        let logo_h = 27.0;
        let text_x = match logo_image() {
            Some(img) => {
                let dpi = img.image.height.0 as f32 * 25.4 / logo_h;
                let w_mm = img.image.width.0 as f32 / dpi * 25.4;
                img.add_to_layer(
                    self.layer.clone(),
                    ImageTransform { translate_x: Some(Mm(LEFT - 3.0)), translate_y: Some(Mm(H - BAND_H + (BAND_H - logo_h) / 2.0)), dpi: Some(dpi), ..Default::default() },
                );
                LEFT - 3.0 + w_mm + 6.0
            }
            None => {
                self.text_at("Oculus Dei", 22.0, LEFT, H - 15.0, true, CYAN);
                LEFT + 60.0
            }
        };
        self.text_at(title, 15.0, text_x, H - 14.0, true, CYAN);
        for (i, l) in lines.iter().enumerate() {
            self.text_at(l, 8.0, text_x, H - 20.5 - i as f32 * 4.2, false, (0.72, 0.84, 0.88));
        }
        self.y = H - BAND_H - 6.0;
    }

    fn save(self, path: &Path) -> Result<(), String> {
        let f = std::fs::File::create(path).map_err(|e| e.to_string())?;
        self.doc.save(&mut BufWriter::new(f)).map_err(|e| e.to_string())
    }
}

/// The logo as a PDF image, flattened onto the title band color so no transparency is needed.
fn logo_image() -> Option<Image> {
    let mut reader = png::Decoder::new(LOGO_PNG).read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight {
        return None;
    }
    let bg = [(NAVY_BAND.0 * 255.0) as f32, (NAVY_BAND.1 * 255.0) as f32, (NAVY_BAND.2 * 255.0) as f32];
    let mut rgb = Vec::with_capacity(info.width as usize * info.height as usize * 3);
    for px in buf[..info.buffer_size()].chunks_exact(4) {
        let a = px[3] as f32 / 255.0;
        for k in 0..3 {
            rgb.push((px[k] as f32 * a + bg[k] * (1.0 - a)).round() as u8);
        }
    }
    Some(Image::from(ImageXObject {
        width: Px(info.width as usize),
        height: Px(info.height as usize),
        color_space: ColorSpace::Rgb,
        bits_per_component: ColorBits::Bit8,
        interpolate: true,
        image_data: rgb,
        image_filter: None,
        clipping_bbox: None,
        smask: None,
    }))
}

fn sev_rgb(s: &str) -> (f32, f32, f32) {
    match s {
        "CRITICAL" => (0.75, 0.0, 0.1),
        "HIGH" => (0.85, 0.25, 0.1),
        "MEDIUM" => (0.85, 0.55, 0.0),
        "LOW" => (0.2, 0.55, 0.2),
        _ => (0.4, 0.4, 0.45),
    }
}

pub fn network_report(path: &Path, devices: &[Device], scan_time: &str, mode: Option<PortMode>) -> Result<(), String> {
    let mut p = Pdf::new("Network Security Report", "Oculus Dei - Network Assesment Tool - for authorized use on networks you own or are permitted to assess")?;
    p.logo_band(
        "Network Security Report",
        &[
            format!("Generated: {}", now_dmy()),
            format!("Scan time: {}", if scan_time.is_empty() { "-" } else { scan_time }),
            format!("Port profile: {}", mode.map(|m| m.title()).unwrap_or("-")),
        ],
    );

    let total = devices.len();
    let vuln = devices.iter().filter(|d| !d.cves.is_empty()).count();
    let ports: usize = devices.iter().map(|d| d.ports.len()).sum();
    let kpis = [("DEVICES", total, TEAL), ("NO CVEs", total - vuln, (0.15, 0.6, 0.1)), ("WITH CVEs", vuln, (0.8, 0.15, 0.15)), ("OPEN PORTS", ports, (0.85, 0.5, 0.0))];
    let bw = (W - 2.0 * LEFT - 9.0) / 4.0;
    for (i, (label, n, c)) in kpis.iter().enumerate() {
        let x = LEFT + i as f32 * (bw + 3.0);
        p.rect(x, p.y - 18.0, bw, 18.0, TINT);
        p.text_at(&n.to_string(), 18.0, x + 3.0, p.y - 10.0, true, *c);
        p.text_at(label, 7.0, x + 3.0, p.y - 15.5, false, (0.35, 0.4, 0.45));
    }
    p.y -= 22.0;

    p.heading("Risk assessment");
    let all_cves: Vec<&CveInfo> = devices.iter().flat_map(|d| d.cve_details.iter()).collect();
    let count = |s: &str| all_cves.iter().filter(|c| c.severity == s).count();
    let kev = all_cves.iter().filter(|c| c.kev).count();
    if vuln == 0 {
        p.para("No known CVEs were identified in this scan. This does not prove that the network is secure.", 9.0, false, (0.1, 0.4, 0.1));
    } else {
        p.para(
            &format!("{vuln} of {total} devices have CVE matches: {} critical, {} high, {} medium, {} low; {kev} are in the CISA KEV catalog (known exploited).",
                count("CRITICAL"), count("HIGH"), count("MEDIUM"), count("LOW")),
            9.0, true, (0.6, 0.1, 0.1),
        );
        p.para("Recommendation: immediately update firmware and software on affected devices, isolate them in a separate VLAN, review open ports and close those not required, and check the CVE details in the NVD database.", 9.0, false, (0.1, 0.1, 0.1));
    }

    p.heading("Discovered devices (by VLAN/subnet)");
    let mut by: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for d in devices {
        by.entry(d.subnet()).or_default().push(d);
    }
    let cols = [("IP", 28.0), ("Hostname", 40.0), ("Vendor", 32.0), ("OS", 34.0), ("Type", 22.0), ("Ports", 12.0), ("Risk", 12.0)];
    for (net, list) in &by {
        let wc = list.iter().filter(|d| !d.cves.is_empty()).count();
        p.need(12.0);
        p.y -= 2.0;
        p.para(&format!("{net}  -  {} hosts online, {wc} with CVEs", list.len()), 9.5, true, TEAL);
        let hdr: Vec<(&str, f32)> = cols.to_vec();
        p.row(&hdr, 7.5, true, (0.2, 0.25, 0.3), false);
        for (i, d) in list.iter().enumerate() {
            let risk = if d.scan_failed {
                "Scan failed".to_string()
            } else if d.cves.is_empty() {
                "No CVE".to_string()
            } else {
                d.worst_severity().to_string()
            };
            let pc = d.ports.len().to_string();
            let r = [
                (d.ip.as_str(), 28.0), (d.hostname.as_str(), 40.0), (d.vendor.as_str(), 32.0), (d.os.as_str(), 34.0),
                (d.device_label.as_str(), 22.0), (pc.as_str(), 12.0), (risk.as_str(), 12.0),
            ];
            let rgb = if d.scan_failed {
                (0.6, 0.4, 0.0)
            } else if d.cves.is_empty() {
                (0.1, 0.1, 0.1)
            } else {
                sev_rgb(d.worst_severity())
            };
            p.row(&r, 7.5, false, rgb, i % 2 == 0);
        }
    }

    p.heading("Port status explanation");
    for (st, meaning, action) in [
        ("Active", "Service responds with a banner; it appears to be in use.", "Keep enabled. Check for updates regularly."),
        ("Open - review", "Port is open, but no service banner was detected. It may be unused.", "Check whether it is needed. If not, disable it."),
        ("Filtered", "Port is blocked by a firewall or wrapper.", "The firewall protects this port. Document the rule."),
        ("Unknown", "Nmap could not identify a service.", "Manually check whether the port is required."),
    ] {
        p.row(&[(st, 22.0), (meaning, 90.0), (action, 68.0)], 7.0, false, (0.1, 0.1, 0.1), false);
    }

    p.heading("CVE details and action plan (CRITICAL first)");
    let mut vulnerable: Vec<&Device> = devices.iter().filter(|d| !d.cves.is_empty()).collect();
    let rank = |s: &str| match s { "CRITICAL" => 0, "HIGH" => 1, "MEDIUM" => 2, "LOW" => 3, _ => 4 };
    vulnerable.sort_by_key(|d| rank(d.worst_severity()));
    if vulnerable.is_empty() {
        p.para("No CVE findings.", 9.0, false, (0.1, 0.4, 0.1));
    }
    for d in vulnerable {
        p.need(20.0);
        p.y -= 2.0;
        p.para(&format!("{}  {}  ({}, {})", d.ip, d.hostname, d.vendor, d.device_label), 10.0, true, (0.1, 0.1, 0.1));
        for port in &d.ports {
            let status = match port.banner_status.as_str() { "active" => "Active", "open" => "Open - review", "filtered" => "Filtered", _ => "Unknown" };
            let pp = format!("{}/{}", port.port, port.protocol);
            p.row(&[(pp.as_str(), 22.0), (port.service.as_str(), 28.0), (port.product.as_str(), 70.0), (status, 30.0)], 7.5, false, (0.25, 0.25, 0.3), false);
        }
        p.row(&[("CVE ID", 34.0), ("Score", 16.0), ("Severity", 22.0), ("KEV", 18.0), ("EPSS", 18.0), ("Source", 30.0), ("Exploit refs", 42.0)], 7.5, true, (0.2, 0.25, 0.3), false);
        let mut shown: Vec<CveInfo> = if d.cve_details.is_empty() {
            d.cves.iter().map(|c| CveInfo { id: c.clone(), severity: "UNKNOWN".into(), description: "NVD data unavailable".into(), ..Default::default() }).collect()
        } else {
            d.cve_details.clone()
        };
        // Highest-risk first (KEV + CVSS + EPSS), matching the in-app list. Without this the rows
        // fall in text order, so e.g. CVE-2026-116316 sorts before CVE-2026-2003.
        shown.sort_by(|a, b| b.priority().partial_cmp(&a.priority()).unwrap_or(std::cmp::Ordering::Equal));
        for (i, c) in shown.iter().enumerate() {
            let sc = c.score.map(|s| format!("{s:.1}")).unwrap_or("-".into());
            let ep = c.epss_score.map(|e| format!("{:.1}%", e * 100.0)).unwrap_or("-".into());
            let kv = if c.kev { "ACTIVE" } else { "-" };
            let ex = if c.exploits.is_empty() { "-".to_string() } else { format!("{} ({})", c.exploits.len(), c.exploits[0].label) };
            p.row(&[(c.id.as_str(), 34.0), (sc.as_str(), 16.0), (c.severity.as_str(), 22.0), (kv, 18.0), (ep.as_str(), 18.0), (c.source.as_str(), 30.0), (ex.as_str(), 42.0)], 7.0, false, sev_rgb(&c.severity), i % 2 == 0);
            if !c.description.is_empty() {
                p.para(&c.description, 7.0, false, (0.3, 0.3, 0.35));
            }
        }
        p.para("What to do: update the device firmware and software, check the vendor website for updates, and isolate the device until it is updated. Details: https://nvd.nist.gov/vuln/detail/<CVE ID>", 7.5, false, (0.2, 0.3, 0.2));
    }
    p.save(path)
}

pub fn events_report(path: &Path, events: &[Event], filter_desc: &str) -> Result<(), String> {
    let mut p = Pdf::new("Event log", "Oculus Dei - Network Assesment Tool - event log export")?;
    p.logo_band("Event log", &[format!("Generated: {}", now_dmy()), format!("Filter: {}", filter_desc), format!("{} events", events.len())]);
    let count = |s: &str| events.iter().filter(|e| e.severity == s).count();
    p.para(&format!("Critical: {}   Error: {}   Warn: {}   Info: {}", count("critical"), count("error"), count("warn"), count("info")), 9.0, true, (0.1, 0.1, 0.1));
    p.y -= 2.0;
    p.row(&[("Time", 34.0), ("Severity", 18.0), ("Source", 18.0), ("Host", 26.0), ("Message", 84.0)], 7.5, true, (0.2, 0.25, 0.3), false);
    for (i, e) in events.iter().take(3000).enumerate() {
        let rgb = match e.severity.as_str() { "critical" => (0.75, 0.0, 0.1), "error" => (0.8, 0.2, 0.1), "warn" => (0.75, 0.45, 0.0), _ => (0.15, 0.15, 0.15) };
        p.row(&[(e.ts.as_str(), 34.0), (e.severity.as_str(), 18.0), (e.source.as_str(), 18.0), (e.host.as_str(), 26.0), (e.message.as_str(), 84.0)], 7.0, false, rgb, i % 2 == 0);
    }
    p.save(path)
}
