//! Data the app keeps: devices, CVEs, events, alerts, blocklists, scheduler and settings.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const APP_TITLE: &str = "Oculus Dei - Network Assesment Tool";
pub const APP_NAME: &str = "Oculus Dei";
pub const APP_SUBTITLE: &str = "Network Assesment Tool";
pub const USER_AGENT: &str = "OculusDei/1.0";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Port {
    pub port: u32,
    pub protocol: String,
    pub service: String,
    pub product: String,
    pub extra_info: String,
    pub cves: Vec<String>,
    /// active | open | filtered | unknown
    pub banner_status: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExploitRef {
    pub label: String,
    pub url: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CveInfo {
    pub id: String,
    pub score: Option<f32>,
    pub severity: String,
    pub vector: String,
    pub description: String,
    pub source: String,
    #[serde(default)]
    pub exploits: Vec<ExploitRef>,
    #[serde(default)]
    pub kev: bool,
    #[serde(default)]
    pub kev_date_added: String,
    #[serde(default)]
    pub kev_action: String,
    #[serde(default)]
    pub epss_score: Option<f32>,
    #[serde(default)]
    pub epss_percentile: Option<f32>,
}

impl CveInfo {
    /// Priority used to sort a host's CVEs: KEV first, then CVSS plus EPSS x 10.
    pub fn priority(&self) -> f32 {
        let kev = if self.kev { 100.0 } else { 0.0 };
        kev + self.score.unwrap_or(0.0) + self.epss_score.unwrap_or(0.0) * 10.0
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Device {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub hostname: String,
    pub os: String,
    pub ports: Vec<Port>,
    pub cves: Vec<String>,
    #[serde(default)]
    pub cve_details: Vec<CveInfo>,
    #[serde(default)]
    pub host_scripts: BTreeMap<String, String>,
    #[serde(default)]
    pub device_type: String,
    #[serde(default)]
    pub device_label: String,
    #[serde(default)]
    pub first_seen: String,
    #[serde(default)]
    pub last_seen: String,
    #[serde(default)]
    pub previous_ips: Vec<String>,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub blocklist_feeds: Vec<String>,
    /// True when Nmap returned no result for this host (quit, timeout or error), so the host is a
    /// bare placeholder rather than a genuinely clean result. Kept out of the "Without CVEs" count.
    #[serde(default)]
    pub scan_failed: bool,
}

impl Device {
    pub fn new_bare(ip: &str) -> Self {
        Device {
            ip: ip.to_string(),
            mac: "-".into(),
            vendor: "Unknown".into(),
            hostname: "-".into(),
            os: "Unknown".into(),
            device_type: "unknown".into(),
            device_label: "Unknown".into(),
            ..Default::default()
        }
    }

    pub fn worst_severity(&self) -> &str {
        let order = |s: &str| match s {
            "CRITICAL" => 0,
            "HIGH" => 1,
            "MEDIUM" => 2,
            "LOW" => 3,
            _ => 4,
        };
        let mut best = "UNKNOWN";
        for c in &self.cve_details {
            if order(&c.severity) < order(best) {
                best = c.severity.as_str();
            }
        }
        best
    }

    pub fn subnet(&self) -> String {
        subnet24(&self.ip)
    }
}

pub fn subnet24(ip: &str) -> String {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() == 4 {
        format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2])
    } else {
        ip.to_string()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogCls {
    Info,
    Found,
    Batch,
    Warn,
    Cve,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogLine {
    pub t: String,
    pub msg: String,
    pub cls: LogCls,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Event {
    pub id: u64,
    /// ISO timestamp (seconds)
    pub ts: String,
    /// info | warn | error | critical
    pub severity: String,
    /// scan | scheduler | alert | traffic | system | user
    pub source: String,
    pub event_type: String,
    pub host: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    /// new_device | ip_change | cve_found
    pub kind: String,
    /// info | warning | critical
    pub severity: String,
    pub message: String,
    pub ip: String,
    pub time: String,
    pub acknowledged: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KnownDevice {
    pub mac: String,
    pub vendor: String,
    pub hostname: String,
    pub first_seen: String,
    pub last_seen: String,
    pub previous_ips: Vec<String>,
    #[serde(default)]
    pub device_type: String,
    #[serde(default)]
    pub device_label: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub port_count: usize,
    #[serde(default)]
    pub cve_count: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HistoryDevice {
    pub ip: String,
    pub hostname: String,
    pub vendor: String,
    pub cve_count: usize,
    pub port_count: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub time: String,
    pub device_count: usize,
    pub vuln_count: usize,
    pub port_count: usize,
    pub port_mode: String,
    pub devices: Vec<HistoryDevice>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Feed {
    pub id: u32,
    pub name: String,
    pub url: String,
    /// netset | plain | spamhaus | any
    pub format: String,
    pub enabled: bool,
    pub is_custom: bool,
    pub last_updated: String,
    pub entry_count: usize,
    pub last_error: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CustomEntry {
    pub id: u32,
    pub ip_or_net: String,
    pub notes: String,
    pub added_at: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SavedReport {
    pub id: u32,
    pub created_at: String,
    pub label: String,
    pub path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortMode {
    Std,
    High,
    HighPlus,
    Deep,
}

impl PortMode {
    pub fn label(&self) -> &'static str {
        match self {
            PortMode::Std => "STD",
            PortMode::High => "HIGH",
            PortMode::HighPlus => "HIGH+",
            PortMode::Deep => "DEEP",
        }
    }
    pub fn title(&self) -> &'static str {
        match self {
            PortMode::Std => "STD (TCP Top 1000 + LAN-UDP)",
            PortMode::High => "HIGH (IANA TCP)",
            PortMode::HighPlus => "HIGH+ (All IANA TCP + UDP)",
            PortMode::Deep => "DEEP (all TCP ports 1-65535 + UDP top 100)",
        }
    }
    pub fn all() -> [PortMode; 4] {
        [PortMode::Std, PortMode::High, PortMode::HighPlus, PortMode::Deep]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SchedMode {
    Interval,
    Daily,
    Weekly,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Scheduler {
    pub enabled: bool,
    pub mode: SchedMode,
    pub interval_minutes: u32,
    pub time: String,
    /// Sunday = 0 ... Saturday = 6
    pub weekdays: [bool; 7],
    pub ranges: Vec<String>,
    pub port_mode: PortMode,
    pub last_run: Option<String>,
    pub alert_new_device: bool,
    pub alert_cve: bool,
}

impl Default for Scheduler {
    fn default() -> Self {
        Scheduler {
            enabled: false,
            mode: SchedMode::Interval,
            interval_minutes: 60,
            time: "02:00".into(),
            weekdays: [false, true, false, false, false, false, false],
            ranges: vec![],
            port_mode: PortMode::Std,
            last_run: None,
            alert_new_device: true,
            alert_cve: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settings {
    /// NVD API key (https://nvd.nist.gov/developers/request-an-api-key). Sent as the `apiKey` header.
    #[serde(default)]
    pub nvd_api_key: String,
    /// Ask NVD first (instead of CIRCL) when a key is set.
    #[serde(default = "yes")]
    pub prefer_nvd_with_key: bool,
    #[serde(default)]
    pub nmap_path: String,
    /// Look for a newer release when the program starts.
    #[serde(default = "yes")]
    pub auto_update_check: bool,
    /// Path to the external Responder tool (Responder.exe or Responder.py).
    #[serde(default)]
    pub responder_path: String,
    #[serde(default = "three")]
    pub max_reports: usize,
    /// How the tool looks: Standard or Advanced (Settings > Design).
    #[serde(default)]
    pub design: Design,
    /// Light or dark; None = the design's own default (Standard light, Advanced dark).
    #[serde(default)]
    pub dark: Option<bool>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Design {
    /// Dedicated left sidebar & enterprise workspace.
    #[default]
    Standard,
    /// Interactive topology & live audit cockpit.
    Advanced,
}

fn yes() -> bool {
    true
}
fn three() -> usize {
    3
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            nvd_api_key: String::new(),
            prefer_nvd_with_key: true,
            nmap_path: String::new(),
            auto_update_check: true,
            responder_path: String::new(),
            design: Design::Standard,
            dark: None,
            max_reports: 3,
        }
    }
}

/// One credential block captured by Responder (shown in the Responder screen; never stored to disk).
#[derive(Clone, Debug, Default)]
pub struct Capture {
    pub time: String,
    pub protocol: String,
    pub hash_type: String,
    pub client: String,
    pub username: String,
    pub hash: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KevEntry {
    pub vendor: String,
    pub product: String,
    pub date_added: String,
    pub required_action: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IanaPorts {
    pub tcp: Vec<u32>,
    pub udp: Vec<u32>,
    pub last_updated: Option<String>,
    pub source: String,
}

#[derive(Clone, Debug, Default)]
pub struct Connection {
    pub process: String,
    pub pid: u32,
    pub laddr: String,
    pub raddr_ip: String,
    pub rport: u32,
    pub proto: String,
    pub status: String,
    pub external: bool,
    pub first_seen: f64,
    pub last_seen: f64,
    pub blocklist: Vec<String>,
    pub poll_count: u32,
}

pub fn now_dmy() -> String {
    chrono::Local::now().format("%d.%m.%Y %H:%M:%S").to_string()
}

pub fn now_iso() -> String {
    chrono::Local::now().format("%Y-%m-%dT%H:%M:%S").to_string()
}

pub fn now_hms() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

pub fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}
