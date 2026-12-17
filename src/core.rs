//! Shared state of the app and where it is saved on disk.

use crate::blocklist::BlockIndex;
use crate::model::*;
use serde::{de::DeserializeOwned, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub type Shared = Arc<Mutex<Core>>;

#[derive(Default)]
pub struct ScanState {
    pub running: bool,
    pub cancel_requested: bool,
    pub progress: u32,
    pub status: String,
    pub started_at: Option<f64>,
    pub started_label: String,
    pub finished_at: Option<f64>,
    pub hosts_done: usize,
    pub hosts_total: usize,
    pub os_disabled_runtime: bool,
    pub last_scan: String,
    pub last_mode: Option<PortMode>,
    pub dhcp_servers: Vec<String>,
    /// CVE-enrichment progress, used for a time-based ETA (the overall % barely moves during
    /// enrichment, so the remaining-time estimate is driven by the CVE counter instead).
    pub cve_total: usize,
    pub cve_done: usize,
    pub cve_started_at: Option<f64>,
}

#[derive(Default)]
pub struct TrafficState {
    pub running: bool,
    pub started_at: Option<f64>,
    pub polls: u64,
    pub last_error: String,
    pub connections: HashMap<(String, u32, String, u32, String), Connection>,
    pub blocklist_hits: HashSet<String>,
}

/// State of the Responder integration (it runs the external Responder tool and reads its output).
#[derive(Default)]
pub struct ResponderState {
    pub running: bool,
    /// Bumped on every start and stop. Reader threads capture the value at spawn and stop parsing
    /// once it changes, so a stopped run's buffered pipe backlog can't keep updating the UI or bleed
    /// into the next run.
    pub generation: u64,
    pub analyze_mode: bool,
    pub started_at: Option<f64>,
    pub last_error: String,
    pub logs_dir: Option<PathBuf>,
    pub console: Vec<LogLine>,
    pub captures: Vec<Capture>,
    pub seen_hashes: HashSet<String>,
    pub poison_count: u64,
    pub observe_count: u64,
    /// The running process, kept so it can be stopped.
    pub child: Option<std::process::Child>,
    // Carried between console lines while the three-line capture block streams in.
    pub cur_proto: String,
    pub cur_type: String,
    pub cur_client: String,
    pub cur_user: String,
}

pub struct Core {
    pub dir: PathBuf,
    pub settings: Settings,
    pub scheduler: Scheduler,
    pub results: Vec<Device>,
    pub log: Vec<LogLine>,
    pub scan: ScanState,
    pub events: Vec<Event>,
    pub next_event_id: u64,
    pub alerts: Vec<Alert>,
    pub known: BTreeMap<String, KnownDevice>,
    pub labels: BTreeMap<String, String>,
    pub history: Vec<HistoryEntry>,
    pub feeds: Vec<Feed>,
    pub custom_entries: Vec<CustomEntry>,
    pub block_index: BlockIndex,
    pub reports: Vec<SavedReport>,
    pub cve_cache: HashMap<String, CveInfo>,
    pub kev: HashMap<String, KevEntry>,
    pub kev_updated: Option<String>,
    pub iana: Option<IanaPorts>,
    pub traffic: TrafficState,
    pub responder: ResponderState,
    pub dirty: bool,
    pub cache_dirty: bool,
    pub notice: Option<String>,
}

fn load_json<T: DeserializeOwned + Default>(dir: &Path, name: &str) -> T {
    std::fs::read_to_string(dir.join(name))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_json<T: Serialize>(dir: &Path, name: &str, v: &T) {
    if let Ok(s) = serde_json::to_string_pretty(v) {
        let tmp = dir.join(format!("{name}.tmp"));
        if std::fs::write(&tmp, s).is_ok() {
            let _ = std::fs::rename(&tmp, dir.join(name));
        }
    }
}

/// Where Oculus Dei keeps its data: %APPDATA%\OculusDei (or ~/.oculus-dei), or OCULUS_DEI_DATA.
/// Data saved under the app's earlier name (UltimaEye) is moved over on first start.
pub fn data_dir() -> PathBuf {
    for var in ["OCULUS_DEI_DATA", "ULTIMA_EYE_DATA"] {
        if let Ok(p) = std::env::var(var) {
            return PathBuf::from(p);
        }
    }
    let (base, new, old) = if let Ok(p) = std::env::var("APPDATA") {
        (PathBuf::from(p), "OculusDei", "UltimaEye")
    } else if let Ok(p) = std::env::var("HOME") {
        (PathBuf::from(p), ".oculus-dei", ".ultima-eye")
    } else {
        return PathBuf::from("oculus-dei-data");
    };
    let (new, old) = (base.join(new), base.join(old));
    if !new.exists() && old.exists() {
        let _ = std::fs::rename(&old, &new);
    }
    new
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct Saved {
    #[serde(default)]
    settings: Settings,
    #[serde(default)]
    scheduler: Scheduler,
    #[serde(default)]
    known: BTreeMap<String, KnownDevice>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    history: Vec<HistoryEntry>,
    #[serde(default)]
    alerts: Vec<Alert>,
    #[serde(default)]
    feeds: Vec<Feed>,
    #[serde(default)]
    custom_entries: Vec<CustomEntry>,
    #[serde(default)]
    reports: Vec<SavedReport>,
    #[serde(default)]
    last_results: Vec<Device>,
    #[serde(default)]
    last_scan: String,
    #[serde(default)]
    last_mode: Option<PortMode>,
    #[serde(default)]
    kev_updated: Option<String>,
    #[serde(default)]
    iana: Option<IanaPorts>,
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct SavedEvents {
    next_id: u64,
    events: Vec<Event>,
}

impl Core {
    pub fn load(dir: PathBuf) -> Core {
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::create_dir_all(dir.join("blocklists"));
        let _ = std::fs::create_dir_all(dir.join("reports"));
        let _ = std::fs::create_dir_all(dir.join("exports"));
        let saved: Saved = load_json(&dir, "state.json");
        let ev: SavedEvents = load_json(&dir, "events.json");
        let cve_cache: HashMap<String, CveInfo> = load_json(&dir, "cve_cache.json");
        let kev: HashMap<String, KevEntry> = load_json(&dir, "kev.json");
        let mut feeds = saved.feeds;
        crate::blocklist::seed_default_feeds(&mut feeds);
        let mut core = Core {
            dir,
            settings: saved.settings,
            scheduler: saved.scheduler,
            results: saved.last_results,
            log: Vec::new(),
            scan: ScanState {
                status: "Ready".into(),
                last_scan: saved.last_scan,
                last_mode: saved.last_mode,
                ..Default::default()
            },
            events: ev.events,
            next_event_id: ev.next_id.max(1),
            alerts: saved.alerts,
            known: saved.known,
            labels: saved.labels,
            history: saved.history,
            feeds,
            custom_entries: saved.custom_entries,
            block_index: BlockIndex::default(),
            reports: saved.reports,
            cve_cache,
            kev,
            kev_updated: saved.kev_updated,
            iana: saved.iana,
            traffic: TrafficState::default(),
            responder: ResponderState::default(),
            dirty: false,
            cache_dirty: false,
            notice: None,
        };
        core.rebuild_block_index();
        core
    }

    pub fn save(&mut self) {
        let saved = Saved {
            settings: self.settings.clone(),
            scheduler: self.scheduler.clone(),
            known: self.known.clone(),
            labels: self.labels.clone(),
            history: self.history.clone(),
            alerts: self.alerts.clone(),
            feeds: self.feeds.clone(),
            custom_entries: self.custom_entries.clone(),
            reports: self.reports.clone(),
            last_results: self.results.clone(),
            last_scan: self.scan.last_scan.clone(),
            last_mode: self.scan.last_mode,
            kev_updated: self.kev_updated.clone(),
            iana: self.iana.clone(),
        };
        save_json(&self.dir, "state.json", &saved);
        let ev = SavedEvents { next_id: self.next_event_id, events: self.events.clone() };
        save_json(&self.dir, "events.json", &ev);
        if self.cache_dirty {
            save_json(&self.dir, "cve_cache.json", &self.cve_cache);
            save_json(&self.dir, "kev.json", &self.kev);
            self.cache_dirty = false;
        }
        self.dirty = false;
    }

    /// The NVD key in use: the NVD_API_KEY environment variable wins over the saved setting.
    pub fn nvd_key(&self) -> Option<String> {
        if let Ok(k) = std::env::var("NVD_API_KEY") {
            let k = k.trim().to_string();
            if !k.is_empty() {
                return Some(k);
            }
        }
        let k = self.settings.nvd_api_key.trim();
        if k.is_empty() { None } else { Some(k.to_string()) }
    }

    pub fn nvd_key_from_env(&self) -> bool {
        std::env::var("NVD_API_KEY").map(|k| !k.trim().is_empty()).unwrap_or(false)
    }

    /// Live scan log line (also persisted as an event).
    pub fn log(&mut self, msg: impl Into<String>, cls: LogCls) -> usize {
        let msg = msg.into();
        let sev = match cls {
            LogCls::Warn => "warn",
            LogCls::Cve => "critical",
            _ => "info",
        };
        let low = msg.to_lowercase();
        let src = if low.contains("scheduler") { "scheduler" } else { "scan" };
        self.push_event(sev, src, "", "", &msg);
        self.log.push(LogLine { t: now_hms(), msg, cls });
        if self.log.len() > 500 {
            let cut = self.log.len() - 400;
            self.log.drain(0..cut);
        }
        self.log.len() - 1
    }

    /// Replace a log line in place (used for per-host progress lines).
    pub fn log_update(&mut self, slot: usize, msg: impl Into<String>, cls: LogCls) {
        if let Some(l) = self.log.get_mut(slot) {
            l.t = now_hms();
            l.msg = msg.into();
            l.cls = cls;
        }
    }

    /// Explicit event (also mirrored into the live log).
    pub fn event(&mut self, severity: &str, source: &str, event_type: &str, host: &str, message: &str) {
        let cls = match severity {
            "critical" => LogCls::Cve,
            "error" | "warn" => LogCls::Warn,
            _ => LogCls::Info,
        };
        self.log.push(LogLine { t: now_hms(), msg: message.to_string(), cls });
        self.push_event(severity, source, event_type, host, message);
    }

    fn push_event(&mut self, severity: &str, source: &str, event_type: &str, host: &str, message: &str) {
        let id = self.next_event_id;
        self.next_event_id += 1;
        self.events.push(Event {
            id,
            ts: now_iso(),
            severity: severity.into(),
            source: source.into(),
            event_type: event_type.into(),
            host: host.into(),
            message: message.chars().take(2000).collect(),
        });
        if self.events.len() > 20000 {
            let cut = self.events.len() - 15000;
            self.events.drain(0..cut);
        }
        self.dirty = true;
    }

    pub fn rebuild_block_index(&mut self) {
        let mut idx = BlockIndex::default();
        for f in &self.feeds {
            if !f.enabled {
                continue;
            }
            let path = self.dir.join("blocklists").join(format!("feed_{}.txt", f.id));
            if let Ok(text) = std::fs::read_to_string(path) {
                for line in text.lines() {
                    idx.add(line.trim(), &f.name);
                }
            }
        }
        for e in &self.custom_entries {
            idx.add(e.ip_or_net.trim(), "Custom");
        }
        self.block_index = idx;
    }

    pub fn unacked_alerts(&self) -> usize {
        self.alerts.iter().filter(|a| !a.acknowledged).count()
    }
}
