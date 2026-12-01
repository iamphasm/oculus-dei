//! Self-update: looks for a newer release on GitHub and installs it over the running program.
//!
//! The check asks the public GitHub Releases API for the latest release of the repository.
//! A release carries one program file per system (`oculus-dei-<os>-<arch>[.exe]`) and a
//! `SHA256SUMS` file. The download is only used when its SHA-256 matches that file.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const REPO: &str = "iamphasm/oculus-dei";
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
const MAX_DOWNLOAD: u64 = 300 * 1024 * 1024;
const MIN_PROGRAM_SIZE: usize = 100 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub struct Release {
    /// Version without the leading "v", e.g. "1.1".
    pub version: String,
    pub notes: String,
    pub page_url: String,
    /// Program file for this system; empty when the release has none.
    pub asset_name: String,
    pub asset_url: String,
    pub sums_url: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub enum Phase {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Available(Release),
    Installing,
    /// Installed; holds the new version. The new version runs after a restart.
    Installed(String),
    Failed(String),
}

#[derive(Default)]
pub struct UpdateState {
    pub phase: Phase,
    /// "Later" was pressed for this session.
    pub dismissed: bool,
    /// Start the new program once this one has saved its data and exited.
    pub restart: bool,
    pub checked_at: Option<String>,
}

pub type UpdateShared = Arc<Mutex<UpdateState>>;

// ───────────── versions ─────────────

/// "v1.2.3", "1.2" or "1.2.3-beta" -> [1, 2, 3].
pub fn parse_version(s: &str) -> Option<[u64; 3]> {
    let s = s.trim().trim_start_matches(['v', 'V']);
    let core = s.split(['-', '+']).next()?;
    let mut out = [0u64; 3];
    for (i, part) in core.split('.').enumerate() {
        if i >= 3 {
            return None;
        }
        out[i] = part.parse().ok()?;
    }
    Some(out)
}

pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

/// File name of the program in a release for this system, e.g. `oculus-dei-windows-x86_64.exe`.
pub fn platform_asset() -> Option<String> {
    let os = match std::env::consts::OS {
        "windows" => "windows",
        "linux" => "linux",
        "macos" => "macos",
        _ => return None,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        _ => return None,
    };
    Some(format!("oculus-dei-{os}-{arch}{}", if os == "windows" { ".exe" } else { "" }))
}

fn download_prefix() -> String {
    format!("https://github.com/{REPO}/releases/download/")
}

/// Reads the answer of `releases/latest`. None when it is not newer than `current`.
pub fn parse_release(v: &Value, current: &str, asset: Option<&str>) -> Result<Option<Release>, String> {
    let tag = v["tag_name"].as_str().ok_or("The release answer has no tag_name")?;
    if v["draft"].as_bool().unwrap_or(false) || v["prerelease"].as_bool().unwrap_or(false) || !is_newer(tag, current) {
        return Ok(None);
    }
    let find = |name: &str| -> String {
        v["assets"]
            .as_array()
            .and_then(|a| a.iter().find(|x| x["name"].as_str() == Some(name)))
            .and_then(|x| x["browser_download_url"].as_str())
            .filter(|u| u.starts_with(&download_prefix()))
            .unwrap_or("")
            .to_string()
    };
    let asset_name = asset.unwrap_or("").to_string();
    Ok(Some(Release {
        version: tag.trim_start_matches(['v', 'V']).to_string(),
        notes: v["body"].as_str().unwrap_or("").trim().to_string(),
        page_url: v["html_url"].as_str().filter(|u| u.starts_with("https://github.com/")).unwrap_or("").to_string(),
        asset_url: if asset_name.is_empty() { String::new() } else { find(&asset_name) },
        sums_url: find("SHA256SUMS"),
        asset_name,
    }))
}

// ───────────── network ─────────────

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .user_agent(&format!("oculus-dei-updater/{CURRENT}"))
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
        .build()
}

pub fn check() -> Result<Option<Release>, String> {
    check_at(&format!("https://api.github.com/repos/{REPO}/releases/latest"))
}

pub fn check_at(url: &str) -> Result<Option<Release>, String> {
    let resp = agent()
        .get(url)
        .set("Accept", "application/vnd.github+json")
        .timeout(Duration::from_secs(15))
        .call()
        .map_err(|e| match e {
            ureq::Error::Status(404, _) => "No release found. The repository may be private or have no release yet.".to_string(),
            ureq::Error::Status(403 | 429, _) => "GitHub refused the request (rate limit). Try again later.".to_string(),
            ureq::Error::Status(c, _) => format!("GitHub answered HTTP {c}"),
            e => format!("Could not reach GitHub: {e}"),
        })?;
    let v: Value = resp.into_json().map_err(|e| format!("Unreadable answer from GitHub: {e}"))?;
    parse_release(&v, CURRENT, platform_asset().as_deref())
}

fn download(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    if !url.starts_with(&download_prefix()) {
        return Err("Refusing to download from an unexpected address.".into());
    }
    let resp = agent().get(url).call().map_err(|e| format!("Download failed: {e}"))?;
    let mut buf = Vec::new();
    resp.into_reader().take(limit + 1).read_to_end(&mut buf).map_err(|e| format!("Download failed: {e}"))?;
    if buf.len() as u64 > limit {
        return Err("The download is larger than expected.".into());
    }
    Ok(buf)
}

// ───────────── install ─────────────

/// Finds the hash for `name` in a `sha256sum` style list ("<hash>  <name>").
pub fn parse_sums(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (hash, file) = l.trim().split_once(char::is_whitespace)?;
        (file.trim().trim_start_matches('*') == name && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| hash.to_ascii_lowercase())
    })
}

pub fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn sibling(exe: &Path, suffix: &str) -> PathBuf {
    let mut name = exe.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(suffix);
    exe.with_file_name(name)
}

/// Puts `data` in place of the program file `exe`. A running program cannot be overwritten on
/// Windows, but it can be renamed, so the old file is moved aside (`.old`) and removed on the next start.
pub fn replace_exe(exe: &Path, data: &[u8]) -> Result<(), String> {
    let (new, old) = (sibling(exe, ".new"), sibling(exe, ".old"));
    let denied = |e: std::io::Error| format!("Cannot write to {} ({e}). Is the program in a protected folder?", exe.parent().unwrap_or(exe).display());
    {
        let mut f = std::fs::File::create(&new).map_err(denied)?;
        f.write_all(data).and_then(|_| f.sync_all()).map_err(|e| {
            let _ = std::fs::remove_file(&new);
            denied(e)
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755));
    }
    if cfg!(windows) {
        let _ = std::fs::remove_file(&old);
        if let Err(e) = std::fs::rename(exe, &old) {
            let _ = std::fs::remove_file(&new);
            return Err(denied(e));
        }
        if let Err(e) = std::fs::rename(&new, exe) {
            let _ = std::fs::rename(&old, exe);
            let _ = std::fs::remove_file(&new);
            return Err(denied(e));
        }
    } else if let Err(e) = std::fs::rename(&new, exe) {
        let _ = std::fs::remove_file(&new);
        return Err(denied(e));
    }
    Ok(())
}

/// Downloads the release for this system, checks it against SHA256SUMS and installs it.
pub fn install(rel: &Release) -> Result<(), String> {
    if rel.asset_url.is_empty() {
        return Err(format!("Version {} has no download for this system. Open the release page instead.", rel.version));
    }
    if rel.sums_url.is_empty() {
        return Err("The release has no SHA256SUMS file, so the download cannot be verified.".into());
    }
    let exe = std::env::current_exe().map_err(|e| format!("Cannot find the running program: {e}"))?;
    let sums = String::from_utf8_lossy(&download(&rel.sums_url, 1024 * 1024)?).to_string();
    let expected = parse_sums(&sums, &rel.asset_name).ok_or_else(|| format!("SHA256SUMS has no entry for {}.", rel.asset_name))?;
    let data = download(&rel.asset_url, MAX_DOWNLOAD)?;
    if data.len() < MIN_PROGRAM_SIZE {
        return Err("The downloaded file is too small to be the program.".into());
    }
    if sha256_hex(&data) != expected {
        return Err("Checksum mismatch: the download was discarded and nothing was changed.".into());
    }
    replace_exe(&exe, &data)
}

/// Removes files left over from an earlier update.
pub fn cleanup_old() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(sibling(&exe, ".old"));
        let _ = std::fs::remove_file(sibling(&exe, ".new"));
    }
}

/// Starts the program again (after this instance has saved and exited).
pub fn spawn_new_instance() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe).spawn();
    }
}

// ───────────── background jobs ─────────────

pub fn start_check(state: &UpdateShared) {
    {
        let mut s = state.lock().unwrap();
        if matches!(s.phase, Phase::Checking | Phase::Installing | Phase::Installed(_)) {
            return;
        }
        s.phase = Phase::Checking;
    }
    let state = state.clone();
    std::thread::spawn(move || {
        let r = check();
        let mut s = state.lock().unwrap();
        s.checked_at = Some(crate::model::now_dmy());
        s.phase = match r {
            Ok(Some(rel)) => Phase::Available(rel),
            Ok(None) => Phase::UpToDate,
            Err(e) => Phase::Failed(e),
        };
    });
}

pub fn start_install(state: &UpdateShared, rel: Release) {
    state.lock().unwrap().phase = Phase::Installing;
    let state = state.clone();
    std::thread::spawn(move || {
        let r = install(&rel);
        state.lock().unwrap().phase = match r {
            Ok(()) => Phase::Installed(rel.version.clone()),
            Err(e) => Phase::Failed(e),
        };
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v1.2.3"), Some([1, 2, 3]));
        assert_eq!(parse_version("1.0"), Some([1, 0, 0]));
        assert_eq!(parse_version("2.0.1-beta.1"), Some([2, 0, 1]));
        assert_eq!(parse_version("nope"), None);
        assert!(is_newer("v1.1", "1.0.0"));
        assert!(is_newer("1.0.1", "1.0"));
        assert!(!is_newer("v1.0", "1.0.0"));
        assert!(!is_newer("0.9", "1.0.0"));
        assert!(!is_newer("garbage", "1.0.0"));
    }

    fn release_json(tag: &str) -> Value {
        let base = download_prefix();
        serde_json::json!({
            "tag_name": tag, "body": " notes ", "html_url": format!("https://github.com/{REPO}/releases/tag/{tag}"),
            "assets": [
                {"name": "oculus-dei-linux-x86_64", "browser_download_url": format!("{base}{tag}/oculus-dei-linux-x86_64")},
                {"name": "SHA256SUMS", "browser_download_url": format!("{base}{tag}/SHA256SUMS")},
                {"name": "oculus-dei-windows-x86_64.exe", "browser_download_url": "https://evil.example/x.exe"},
            ]
        })
    }

    #[test]
    fn reads_release() {
        let r = parse_release(&release_json("v1.1"), "1.0.0", Some("oculus-dei-linux-x86_64")).unwrap().unwrap();
        assert_eq!((r.version.as_str(), r.notes.as_str()), ("1.1", "notes"));
        assert!(r.asset_url.ends_with("/v1.1/oculus-dei-linux-x86_64") && r.sums_url.ends_with("/SHA256SUMS"));
        // not newer
        assert!(parse_release(&release_json("v1.0"), "1.0.0", Some("oculus-dei-linux-x86_64")).unwrap().is_none());
        // download links outside the repository's releases are ignored
        let r = parse_release(&release_json("v1.1"), "1.0.0", Some("oculus-dei-windows-x86_64.exe")).unwrap().unwrap();
        assert!(r.asset_url.is_empty());
        // no program for this system
        let r = parse_release(&release_json("v1.1"), "1.0.0", None).unwrap().unwrap();
        assert!(r.asset_url.is_empty() && !r.sums_url.is_empty());
        // pre-releases are skipped
        let mut j = release_json("v2.0");
        j["prerelease"] = true.into();
        assert!(parse_release(&j, "1.0.0", None).unwrap().is_none());
    }

    #[test]
    fn checksums() {
        let h = sha256_hex(b"abc");
        assert_eq!(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let sums = format!("{h}  oculus-dei-linux-x86_64\n{} *other.exe\n", "0".repeat(64));
        assert_eq!(parse_sums(&sums, "oculus-dei-linux-x86_64").as_deref(), Some(h.as_str()));
        assert!(parse_sums(&sums, "other.exe").is_some());
        assert!(parse_sums(&sums, "missing").is_none());
        assert!(parse_sums("short  file", "file").is_none());
    }

    #[test]
    fn replaces_program_file() {
        let dir = std::env::temp_dir().join(format!("oculus-dei-update-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("oculus-dei");
        std::fs::write(&exe, b"old").unwrap();
        replace_exe(&exe, b"new program").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new program");
        assert!(!sibling(&exe, ".new").exists());
        if cfg!(windows) {
            assert_eq!(std::fs::read(sibling(&exe, ".old")).unwrap(), b"old");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Answers one request with a fixed JSON body on a local port.
    #[test]
    fn checks_over_http() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = release_json("v999.0").to_string();
        let t = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            s.write_all(head.as_bytes()).unwrap();
            s.write_all(body.as_bytes()).unwrap();
        });
        let r = check_at(&format!("http://127.0.0.1:{port}/latest")).unwrap();
        t.join().unwrap();
        assert_eq!(r.map(|r| r.version), Some("999.0".to_string()));
    }
}
