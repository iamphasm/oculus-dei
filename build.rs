//! Prepares the app icon (assets/icon.png): makes the white corners around the round badge
//! transparent, writes raw RGBA for the window icon and logo, and on Windows builds an .ico
//! into the program file so Explorer, the taskbar and shortcuts show it.

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.png");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/source/logo-dark-ui.png");
    println!("cargo:rerun-if-changed=assets/source/logo-light-ui.png");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    process_logos(&out);
    mirror::update_github_folder();

    let decoder = png::Decoder::new(File::open("assets/icon.png").expect("assets/icon.png"));
    let mut reader = decoder.read_info().expect("icon header");
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).expect("icon pixels");
    let (w, h) = (info.width as usize, info.height as usize);
    let src = &buf[..info.buffer_size()];
    let mut rgba: Vec<u8> = match info.color_type {
        png::ColorType::Rgba => src.to_vec(),
        png::ColorType::Rgb => src.chunks(3).flat_map(|c| [c[0], c[1], c[2], 255]).collect(),
        png::ColorType::GrayscaleAlpha => src.chunks(2).flat_map(|c| [c[0], c[0], c[0], c[1]]).collect(),
        png::ColorType::Grayscale => src.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        other => panic!("unsupported icon colour type {other:?}"),
    };

    // Flood-fill the near-white background from the four corners and clear it.
    let light = |px: &[u8]| px[0].min(px[1]).min(px[2]);
    let mut seen = vec![false; w * h];
    let mut q = VecDeque::new();
    for (x, y) in [(0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1)] {
        q.push_back((x, y));
    }
    while let Some((x, y)) = q.pop_front() {
        let i = y * w + x;
        if seen[i] {
            continue;
        }
        seen[i] = true;
        let px = &rgba[i * 4..i * 4 + 4];
        if px[3] < 8 || light(px) >= 236 {
            rgba[i * 4 + 3] = 0;
            if x > 0 { q.push_back((x - 1, y)); }
            if x + 1 < w { q.push_back((x + 1, y)); }
            if y > 0 { q.push_back((x, y - 1)); }
            if y + 1 < h { q.push_back((x, y + 1)); }
        }
    }
    // Soften the edge: light pixels touching the cleared area fade with their lightness.
    let cleared: Vec<bool> = (0..w * h).map(|i| rgba[i * 4 + 3] == 0).collect();
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            if cleared[i] {
                continue;
            }
            let near = [(-1i32, 0i32), (1, 0), (0, -1), (0, 1)].iter().any(|(dx, dy)| {
                let (nx, ny) = (x as i32 + dx, y as i32 + dy);
                nx >= 0 && ny >= 0 && (nx as usize) < w && (ny as usize) < h && cleared[ny as usize * w + nx as usize]
            });
            let l = light(&rgba[i * 4..i * 4 + 4]) as u32;
            if near && l > 170 {
                let a = (255 * (236u32.saturating_sub(l)) / 66).min(255) as u8;
                rgba[i * 4 + 3] = rgba[i * 4 + 3].min(a.max(40));
            }
        }
    }

    // Raw pixels for the window icon / in-app logo.
    let mut f = File::create(out.join("icon.rgba")).unwrap();
    f.write_all(&(w as u32).to_le_bytes()).unwrap();
    f.write_all(&(h as u32).to_le_bytes()).unwrap();
    f.write_all(&rgba).unwrap();

    // PNG of the cleaned icon, wrapped in a one-image .ico (PNG entries are valid in .ico).
    let mut png_bytes = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut png_bytes, w as u32, h as u32);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut wr = enc.write_header().unwrap();
        wr.write_image_data(&rgba).unwrap();
    }
    let mut ico = Vec::new();
    ico.extend_from_slice(&[0, 0, 1, 0, 1, 0]);
    ico.push(if w >= 256 { 0 } else { w as u8 });
    ico.push(if h >= 256 { 0 } else { h as u8 });
    ico.extend_from_slice(&[0, 0, 1, 0, 32, 0]);
    ico.extend_from_slice(&(png_bytes.len() as u32).to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes());
    ico.extend_from_slice(&png_bytes);
    let ico_path = out.join("icon.ico");
    std::fs::write(&ico_path, &ico).unwrap();

    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon(ico_path.to_str().unwrap());
        res.set("ProductName", "Oculus Dei - Network Assesment Tool");
        res.set("FileDescription", "Oculus Dei - Network Assesment Tool");
        if let Err(e) = res.compile() {
            println!("cargo:warning=could not embed the program icon: {e}");
        }
    }
}

fn decode_rgba(path: &str) -> (usize, usize, Vec<u8>) {
    let decoder = png::Decoder::new(File::open(path).unwrap_or_else(|_| panic!("{path}")));
    let mut reader = decoder.read_info().expect("png header");
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).expect("png pixels");
    let src = &buf[..info.buffer_size()];
    let px = match info.color_type {
        png::ColorType::Rgba => src.to_vec(),
        png::ColorType::Rgb => src.chunks(3).flat_map(|c| [c[0], c[1], c[2], 255]).collect(),
        other => panic!("unsupported colour type {other:?} in {path}"),
    };
    (info.width as usize, info.height as usize, px)
}

/// Bounding box of visible pixels (alpha >= 32): (x0, y0, x1, y1) inclusive.
fn content_box(w: usize, h: usize, px: &[u8]) -> (usize, usize, usize, usize) {
    let (mut x0, mut y0, mut x1, mut y1) = (w, h, 0, 0);
    for y in 0..h {
        for x in 0..w {
            if px[(y * w + x) * 4 + 3] >= 32 {
                x0 = x0.min(x);
                y0 = y0.min(y);
                x1 = x1.max(x);
                y1 = y1.max(y);
            }
        }
    }
    (x0, y0, x1, y1)
}

/// Area-average resize with premultiplied alpha (no dark fringes on transparent edges).
fn resize(w: usize, h: usize, px: &[u8], nw: usize, nh: usize) -> Vec<u8> {
    let mut out = vec![0u8; nw * nh * 4];
    let sx = w as f32 / nw as f32;
    let sy = h as f32 / nh as f32;
    for oy in 0..nh {
        let fy0 = oy as f32 * sy;
        let fy1 = fy0 + sy;
        for ox in 0..nw {
            let fx0 = ox as f32 * sx;
            let fx1 = fx0 + sx;
            let mut acc = [0f32; 4];
            let mut area = 0f32;
            let mut y = fy0.floor() as usize;
            while (y as f32) < fy1 && y < h {
                let wy = ((y + 1) as f32).min(fy1) - (y as f32).max(fy0);
                let mut x = fx0.floor() as usize;
                while (x as f32) < fx1 && x < w {
                    let wx = ((x + 1) as f32).min(fx1) - (x as f32).max(fx0);
                    let wgt = wx * wy;
                    let i = (y * w + x) * 4;
                    let a = px[i + 3] as f32 / 255.0;
                    acc[0] += px[i] as f32 * a * wgt;
                    acc[1] += px[i + 1] as f32 * a * wgt;
                    acc[2] += px[i + 2] as f32 * a * wgt;
                    acc[3] += a * wgt;
                    area += wgt;
                    x += 1;
                }
                y += 1;
            }
            let o = (oy * nw + ox) * 4;
            if area > 0.0 && acc[3] > 0.0 {
                out[o] = (acc[0] / acc[3]).round().min(255.0) as u8;
                out[o + 1] = (acc[1] / acc[3]).round().min(255.0) as u8;
                out[o + 2] = (acc[2] / acc[3]).round().min(255.0) as u8;
                out[o + 3] = (acc[3] / area * 255.0).round().min(255.0) as u8;
            }
        }
    }
    out
}

fn write_png(path: &std::path::Path, w: usize, h: usize, px: &[u8]) {
    let f = File::create(path).unwrap();
    let mut enc = png::Encoder::new(std::io::BufWriter::new(f), w as u32, h as u32);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header().unwrap().write_image_data(px).unwrap();
}

/// Trim both logos to their content and fit them, centred, on one shared canvas size
/// (the smaller logo's trimmed size), so light and dark logos are exactly the same size.
fn process_logos(out: &std::path::Path) {
    let sources = [("dark", "assets/source/logo-dark-ui.png"), ("light", "assets/source/logo-light-ui.png")];
    let mut trimmed = vec![];
    for (name, path) in sources {
        let (w, h, px) = decode_rgba(path);
        let (x0, y0, x1, y1) = content_box(w, h, &px);
        let (cw, ch) = (x1 - x0 + 1, y1 - y0 + 1);
        let mut crop = Vec::with_capacity(cw * ch * 4);
        for y in y0..=y1 {
            crop.extend_from_slice(&px[(y * w + x0) * 4..(y * w + x1 + 1) * 4]);
        }
        trimmed.push((name, cw, ch, crop));
    }
    // Shared canvas: the smallest trimmed width and height, so nothing is enlarged.
    let cw = trimmed.iter().map(|t| t.1).min().unwrap();
    let chh = trimmed.iter().map(|t| t.2).min().unwrap();
    for (name, w, h, px) in &trimmed {
        let scale = (cw as f32 / *w as f32).min(chh as f32 / *h as f32).min(1.0);
        let (nw, nh) = (((*w as f32) * scale).round() as usize, ((*h as f32) * scale).round() as usize);
        let scaled = if (nw, nh) == (*w, *h) { px.clone() } else { resize(*w, *h, px, nw, nh) };
        let mut canvas = vec![0u8; cw * chh * 4];
        let (ox, oy) = ((cw - nw) / 2, (chh - nh) / 2);
        for y in 0..nh {
            let dst = ((oy + y) * cw + ox) * 4;
            canvas[dst..dst + nw * 4].copy_from_slice(&scaled[y * nw * 4..(y + 1) * nw * 4]);
        }
        let mut f = File::create(out.join(format!("logo_{name}.rgba"))).unwrap();
        f.write_all(&(cw as u32).to_le_bytes()).unwrap();
        f.write_all(&(chh as u32).to_le_bytes()).unwrap();
        f.write_all(&canvas).unwrap();
        write_png(&out.join(format!("logo-{name}-ui.png")), cw, chh, &canvas);
    }
}

/// Keeps `github/` a clean mirror of this project, ready to upload: the source, assets, docs and
/// start files only. Never copied: build output (target/), screenshots (shots/), build logs,
/// the mirror itself and the marker file. User data (scan results, settings, the NVD API key)
/// lives in %APPDATA%\OculusDei / ~/.oculus-dei, never in the project, so it is never copied.
/// Runs only where `.mirror-source` exists, so the GitHub copy doesn't mirror itself.
mod mirror {
    use std::path::{Path, PathBuf};

    /// What goes to GitHub (files or folders, relative to the project).
    const INCLUDE: &[&str] = &[
        ".gitattributes",
        ".gitignore",
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        "README.md",
        "ascii.txt",
        "start_windows.bat",
        "start_linux.sh",
        "start_macos.sh",
        "src",
        "assets",
        "tests",
    ];
    const DEST: &str = "github";

    pub fn update_github_folder() {
        let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        if !root.join(".mirror-source").exists() {
            return;
        }
        for item in INCLUDE {
            println!("cargo:rerun-if-changed={item}");
        }
        println!("cargo:rerun-if-changed=.mirror-source");
        let dest = root.join(DEST);
        let mut wanted: Vec<PathBuf> = vec![];
        for item in INCLUDE {
            collect(&root, Path::new(item), &mut wanted);
        }
        let mut copied = 0;
        for rel in &wanted {
            let (src, dst) = (root.join(rel), dest.join(rel));
            let same = std::fs::read(&src).ok().zip(std::fs::read(&dst).ok()).map_or(false, |(a, b)| a == b);
            if !same {
                if let Some(parent) = dst.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if std::fs::copy(&src, &dst).is_ok() {
                    copied += 1;
                }
            }
        }
        // Drop files that are no longer in the project (keeps a .git folder if you made one there).
        let mut existing = vec![];
        collect(&dest, Path::new(""), &mut existing);
        let mut pruned = 0;
        for rel in existing {
            let first = rel.components().next().map(|c| c.as_os_str().to_string_lossy().to_string()).unwrap_or_default();
            if first == ".git" || wanted.contains(&rel) {
                continue;
            }
            let path = dest.join(&rel);
            if path.starts_with(&dest) && std::fs::remove_file(&path).is_ok() {
                pruned += 1;
            }
        }
        remove_empty_dirs(&dest, &dest);
        if copied + pruned > 0 {
            println!("cargo:warning=github/ mirror updated: {copied} file(s) copied, {pruned} removed");
        }
    }

    /// Every file under `rel` (a file or folder relative to `base`), skipping symlinks.
    fn collect(base: &Path, rel: &Path, out: &mut Vec<PathBuf>) {
        let full = base.join(rel);
        let Ok(meta) = std::fs::symlink_metadata(&full) else { return };
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.is_file() {
            out.push(rel.to_path_buf());
        } else if meta.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&full) {
                let mut names: Vec<_> = rd.flatten().map(|e| e.file_name()).collect();
                names.sort();
                for n in names {
                    collect(base, &rel.join(n), out);
                }
            }
        }
    }

    fn remove_empty_dirs(dir: &Path, top: &Path) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() && !p.ends_with(".git") {
                remove_empty_dirs(&p, top);
            }
        }
        if dir != top {
            let _ = std::fs::remove_dir(dir);
        }
    }
}
