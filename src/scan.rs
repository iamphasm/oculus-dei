//! The Nmap scan: host discovery, per-host port and service scan, UDP pass, ARP/vendor/DNS
//! enrichment, CVE enrichment, blocklist check, alerts and history.

use crate::classify;
use crate::core::Shared;
use crate::model::*;
use crate::netinfo::{self, run_cmd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const LAN_UDP: &str = "53,67,68,123,137,138,161,162,500,1900,4500,5353,5355";
pub const IANA_CSV_URL: &str = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv";

#[derive(Clone)]
pub struct ScanOptions {
    pub ranges: Vec<String>,
    pub cve_scripts: bool,
    pub nvd: bool,
    pub os_detect: bool,
    pub port_mode: PortMode,
    pub from_scheduler: bool,
}

/// Per-profile settings of the port scan.
pub struct Profile {
    pub port_args: Vec<String>,
    pub udp_args: Vec<String>,
    pub timing: &'static str,
    pub min_rate: &'static str,
    pub parallel: usize,
    pub timeout_s: u64,
    pub host_est_s: u64,
}

pub fn profile(mode: PortMode, cve: bool, iana: &IanaPorts) -> Profile {
    match mode {
        PortMode::Deep => Profile {
            port_args: vec!["-p".into(), "1-65535".into()],
            // `-sU -F` scans the top 100 UDP ports. We avoid `--top-ports` because Nmap 7.993
            // rejects a valid value for it (an upstream errno bug), which aborts the scan.
            udp_args: vec!["-sU".into(), "-F".into()],
            timing: "-T3",
            min_rate: "50",
            parallel: 2,
            timeout_s: 3600,
            host_est_s: 600,
        },
        PortMode::High | PortMode::HighPlus => {
            let (port_args, parallel) = if mode == PortMode::HighPlus {
                let mut all: Vec<u32> = iana.tcp.iter().chain(iana.udp.iter()).cloned().collect();
                all.sort();
                all.dedup();
                let list = all.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
                (vec!["-sS".into(), "-sU".into(), "-p".into(), list], 2)
            } else {
                let list = iana.tcp.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
                (vec!["-p".into(), list], if cve { 3 } else { 4 })
            };
            Profile {
                port_args,
                udp_args: vec![],
                timing: "-T4",
                min_rate: if cve { "120" } else { "250" },
                parallel,
                timeout_s: if cve { 1200 } else { 600 },
                host_est_s: if cve { 120 } else { 60 },
            }
        }
        PortMode::Std => Profile {
            // No `-p`/`--top-ports`: Nmap already scans its top 1000 TCP ports by default. Passing
            // `--top-ports 1000` tripped an upstream Nmap 7.993 bug that aborted every STD scan.
            port_args: vec![],
            udp_args: vec!["-sU".into(), "-p".into(), LAN_UDP.into()],
            timing: "-T4",
            min_rate: if cve { "200" } else { "500" },
            parallel: if cve { 3 } else { 4 },
            timeout_s: if cve { 500 } else { 300 },
            host_est_s: if cve { 60 } else { 25 },
        },
    }
}

const NSE_SAFE: &[&str] = &[
    "http-title", "http-auth", "http-methods", "ssl-cert", "ssl-enum-ciphers", "dns-recursion", "snmp-info",
    "ftp-anon", "telnet-encryption", "nbstat", "smtp-commands", "ssh-auth-methods", "ssh2-enum-algos",
];
const NSE_PRIVILEGED: &[&str] = &[
    "smb-security-mode", "smb-vuln-ms17-010", "smb-protocols", "smb2-security-mode", "smb-enum-shares",
    "ssl-poodle", "ssl-heartbleed", "ssl-dh-params", "ssl-ccs-injection", "sslv2", "tls-ticketbleed", "sshv1",
    "smtp-open-relay", "rdp-enum-encryption", "rdp-vuln-ms12-020", "mysql-empty-password", "mysql-info",
    "ms-sql-empty-password", "ms-sql-info", "ftp-bounce",
];

/// Fallback when the IANA registry can't be downloaded: well-known ports plus common service ports (estimated).
pub fn fallback_iana() -> IanaPorts {
    let mut tcp: Vec<u32> = (1..=1024).collect();
    tcp.extend([
        1080, 1194, 1433, 1521, 1723, 1883, 2049, 2082, 2083, 2181, 2375, 2376, 2379, 3000, 3128, 3268, 3306, 3389,
        3690, 4369, 4443, 4500, 5000, 5001, 5060, 5061, 5432, 5601, 5672, 5900, 5985, 5986, 6379, 6443, 6667, 7001,
        7070, 8000, 8006, 8008, 8080, 8081, 8088, 8443, 8883, 8888, 9000, 9090, 9100, 9200, 9443, 10000, 11211,
        15672, 27017, 32400, 49152,
    ]);
    IanaPorts {
        tcp,
        udp: vec![53, 67, 68, 69, 123, 161, 162, 500, 514, 520, 1194, 4500, 5060, 5353],
        last_updated: None,
        source: "fallback".into(),
    }
}

/// Download the IANA service-name registry and keep its TCP and UDP port numbers.
pub fn fetch_iana() -> Result<IanaPorts, String> {
    let body = ureq::get(IANA_CSV_URL)
        .set("User-Agent", USER_AGENT)
        .timeout(Duration::from_secs(30))
        .call()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())?;
    let mut tcp = std::collections::BTreeSet::new();
    let mut udp = std::collections::BTreeSet::new();
    for line in body.lines().skip(1) {
        // Columns: Service Name, Port Number, Transport Protocol, ...
        let cols: Vec<&str> = line.splitn(4, ',').collect();
        if cols.len() < 3 {
            continue;
        }
        let Ok(p) = cols[1].trim().parse::<u32>() else { continue };
        if !(1..=65535).contains(&p) {
            continue;
        }
        match cols[2].trim().to_lowercase().as_str() {
            "tcp" => {
                tcp.insert(p);
            }
            "udp" => {
                udp.insert(p);
            }
            _ => {}
        }
    }
    if tcp.is_empty() {
        return Err("IANA registry had no ports".into());
    }
    Ok(IanaPorts {
        tcp: tcp.into_iter().collect(),
        udp: udp.into_iter().collect(),
        last_updated: Some(chrono::Local::now().format("%Y-%m-%d").to_string()),
        source: "IANA".into(),
    })
}

pub fn iana_ports(shared: &Shared) -> IanaPorts {
    if let Some(i) = shared.lock().unwrap().iana.clone() {
        return i;
    }
    match fetch_iana() {
        Ok(i) => {
            let mut c = shared.lock().unwrap();
            c.iana = Some(i.clone());
            c.dirty = true;
            i
        }
        Err(_) => fallback_iana(),
    }
}

/// Nmap XML always carries a DOCTYPE line, which roxmltree refuses unless allowed.
fn parse_xml(xml: &str) -> Result<roxmltree::Document<'_>, roxmltree::Error> {
    let opts = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    roxmltree::Document::parse_with_options(xml, opts)
}

fn live_hosts(xml: &str) -> Vec<String> {
    let Ok(doc) = parse_xml(xml) else { return vec![] };
    let mut out = vec![];
    for h in doc.root_element().children().filter(|n| n.has_tag_name("host")) {
        let up = h.children().any(|c| c.has_tag_name("status") && c.attribute("state") == Some("up"));
        if !up {
            continue;
        }
        if let Some(a) = h.children().find(|c| c.has_tag_name("address") && c.attribute("addrtype") == Some("ipv4")) {
            if let Some(ip) = a.attribute("addr") {
                out.push(ip.to_string());
            }
        }
    }
    out
}

/// Read Nmap XML output into devices (open ports, services, CVE ids from script output).
pub fn parse_nmap_xml(xml: &str) -> Vec<Device> {
    let Ok(doc) = parse_xml(xml) else { return vec![] };
    let cve_re = regex::Regex::new(r"CVE-\d{4}-\d{4,}").unwrap();
    let cn_re = regex::Regex::new(r"commonName=([^\s/,]+)").unwrap();
    let mut devices = vec![];
    for h in doc.root_element().children().filter(|n| n.has_tag_name("host")) {
        let up = h.children().any(|c| c.has_tag_name("status") && c.attribute("state") == Some("up"));
        if !up {
            continue;
        }
        let addr = |t: &str| h.children().find(|c| c.has_tag_name("address") && c.attribute("addrtype") == Some(t));
        let ip = addr("ipv4").and_then(|a| a.attribute("addr")).unwrap_or("?").to_string();
        let mut d = Device::new_bare(&ip);
        if let Some(m) = addr("mac") {
            d.mac = m.attribute("addr").unwrap_or("-").to_string();
            d.vendor = m.attribute("vendor").unwrap_or("Unknown").to_string();
        }
        if let Some(hn) = h.descendants().find(|c| c.has_tag_name("hostname")) {
            d.hostname = hn.attribute("name").unwrap_or("-").to_string();
        }
        if let Some(os) = h.descendants().find(|c| c.has_tag_name("osmatch")) {
            d.os = os.attribute("name").unwrap_or("Unknown").to_string();
        }
        let mut cves: Vec<String> = vec![];
        for p in h.descendants().filter(|c| c.has_tag_name("port")) {
            let open = p.children().any(|c| c.has_tag_name("state") && c.attribute("state") == Some("open"));
            if !open {
                continue;
            }
            let svc = p.children().find(|c| c.has_tag_name("service"));
            let service = svc.and_then(|s| s.attribute("name")).unwrap_or("?").to_string();
            let product = svc.and_then(|s| s.attribute("product")).unwrap_or("");
            let version = svc.and_then(|s| s.attribute("version")).unwrap_or("");
            let full = format!("{product} {version}").trim().to_string();
            let mut port_cves = vec![];
            let mut scripts = std::collections::BTreeMap::new();
            for sc in p.descendants().filter(|c| c.has_tag_name("script")) {
                let sid = sc.attribute("id").unwrap_or("");
                let out = sc.attribute("output").unwrap_or("");
                for m in cve_re.find_iter(out) {
                    port_cves.push(m.as_str().to_string());
                }
                scripts.insert(sid.to_string(), out.trim().chars().take(300).collect::<String>());
            }
            let banner_status = if !full.is_empty() {
                "active"
            } else if service == "tcpwrapped" {
                "filtered"
            } else if !service.is_empty() && service != "?" && service != "unknown" {
                "open"
            } else {
                "unknown"
            };
            let oneline = |s: &String| s.replace('\n', " ").trim().chars().take(80).collect::<String>();
            let extra = if let Some(t) = scripts.get("http-title") {
                format!("Title: {}", oneline(t))
            } else if let Some(b) = scripts.get("banner") {
                format!("Banner: {}", oneline(b))
            } else if let Some(c) = scripts.get("ssl-cert").and_then(|s| cn_re.captures(s)) {
                format!("SSL: {}", &c[1])
            } else if let Some(s) = scripts.get("smb-security-mode") {
                format!("SMB: {}", oneline(s))
            } else {
                String::new()
            };
            port_cves.sort();
            port_cves.dedup();
            cves.extend(port_cves.iter().cloned());
            d.ports.push(Port {
                port: p.attribute("portid").and_then(|x| x.parse().ok()).unwrap_or(0),
                protocol: p.attribute("protocol").unwrap_or("tcp").to_string(),
                service,
                product: full,
                extra_info: extra,
                cves: port_cves,
                banner_status: banner_status.into(),
            });
        }
        for hs in h.descendants().filter(|c| c.has_tag_name("hostscript")) {
            for sc in hs.children().filter(|c| c.has_tag_name("script")) {
                let sid = sc.attribute("id").unwrap_or("").to_string();
                let out: String = sc.attribute("output").unwrap_or("").trim().chars().take(300).collect();
                for m in cve_re.find_iter(&out) {
                    cves.push(m.as_str().to_string());
                }
                if !sid.is_empty() {
                    d.host_scripts.insert(sid, out);
                }
            }
        }
        cves.sort();
        cves.dedup();
        d.cves = cves;
        classify::classify(&mut d);
        devices.push(d);
    }
    devices
}

/// HTTP banner check on plain-HTTP ports: improves vendor/OS/type of unknown devices.
fn http_banner(d: &mut Device) {
    const SIGS: &[(&str, &str, &str, &str)] = &[
        ("/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query", "SYNO", "Synology", "DSM"),
        ("/cgi-bin/authLogin.cgi", "QNAP", "QNAP", "QTS"),
        ("/api2/json/version", "proxmox", "Proxmox", "Proxmox VE"),
        ("/remote/login", "FortiGate", "Fortinet", "FortiOS"),
        ("/", "FRITZ!Box", "AVM", "Fritz!OS"),
        ("/", "MikroTik", "MikroTik", "RouterOS"),
        ("/", "OpenWrt", "OpenWrt", "OpenWrt"),
        ("/api/health", "Grafana", "Grafana Labs", "Grafana"),
        ("/-/healthy", "Prometheus", "Prometheus", "Prometheus"),
    ];
    if !(d.device_type == "unknown" || d.device_type == "server" || d.vendor == "Unknown") {
        return;
    }
    let ports: Vec<u32> =
        d.ports.iter().map(|p| p.port).filter(|p| [80, 8080, 5000, 9000, 3000, 9090].contains(p)).take(2).collect();
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(3)).user_agent(USER_AGENT).build();
    for port in ports {
        for (path, kw, vendor, os) in SIGS {
            let url = format!("http://{}:{}{}", d.ip, port, path);
            let body = match agent.get(&url).call() {
                Ok(r) => r.into_string().unwrap_or_default(),
                Err(ureq::Error::Status(_, r)) => r.into_string().unwrap_or_default(),
                Err(_) => break, // port doesn't answer HTTP; skip remaining paths
            };
            if body.to_lowercase().contains(&kw.to_lowercase()) {
                d.vendor = vendor.to_string();
                d.os = os.to_string();
                classify::classify(d);
                return;
            }
        }
    }
}

/// True when running as root on Linux/macOS (raw sockets for the SYN scan).
/// Always false on Windows, which always uses the connect scan (-sT).
pub fn is_root() -> bool {
    if cfg!(windows) {
        return false;
    }
    static ROOT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ROOT.get_or_init(|| {
        run_cmd("id", &["-u".to_string()], Duration::from_secs(3), None).map(|r| r.stdout.trim() == "0").unwrap_or(false)
    })
}

/// True when Nmap can open raw sockets here: root on Linux/macOS, or an elevated
/// (administrator) process on Windows. Raw sockets are needed for OS detection (-O)
/// and UDP scans (-sU). Without them Nmap aborts the host and returns no ports, and on
/// Windows every attempt first raises a Npcap/UAC prompt. Oculus Dei asks for elevation
/// once at startup; if that was declined we skip -O/-sU and keep the plain TCP connect
/// scan (-sT), which needs no administrator rights and still finds open TCP ports.
pub fn can_raw_scan() -> bool {
    #[cfg(windows)]
    {
        static ELEV: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        return *ELEV.get_or_init(|| {
            // `fltmc` (Filter Manager control) only succeeds for an elevated process;
            // the Windows launcher uses the same probe. Non-admin exits non-zero.
            run_cmd("fltmc", &[], Duration::from_secs(5), None).map(|r| r.code == Some(0)).unwrap_or(false)
        });
    }
    #[cfg(not(windows))]
    {
        is_root()
    }
}

fn nmap_bin(shared: &Shared) -> Option<String> {
    let custom = shared.lock().unwrap().settings.nmap_path.clone();
    netinfo::find_nmap(&custom)
}

fn diag_hint(stderr: &str, stdout: &str, code: Option<i32>, shared: &Shared) -> String {
    let e = stderr.to_lowercase();
    let o = stdout.to_lowercase();
    if e.contains("requires privileges") || e.contains("requires root") || e.contains("operation not permitted") {
        "Nmap requires administrator privileges".into()
    } else if e.contains("wpcap.dll") || e.contains("npcap") || e.contains("no permission to scan") {
        "Npcap is missing or inactive (Windows) - install from npcap.com".into()
    } else if e.contains("failed to open") && (e.contains("raw socket") || e.contains("ethernet device") || e.contains("dnet:")) {
        let mut c = shared.lock().unwrap();
        if !c.scan.os_disabled_runtime {
            c.scan.os_disabled_runtime = true;
            c.log("  OS detection automatically disabled for remaining hosts (raw socket unavailable)", LogCls::Warn);
        }
        "raw socket error (often OS detection without Npcap/admin)".into()
    } else if e.contains("failed to determine route") || o.contains("failed to determine route") {
        "Routing issue - check the interface or gateway".into()
    } else if o.contains("0 hosts up") {
        "Nmap reports 0 hosts up - check the firewall or interface".into()
    } else if stdout.len() < 100 {
        format!("Nmap returned very little output ({} bytes)", stdout.len())
    } else if code.unwrap_or(0) != 0 {
        format!("nmap exit={}", code.unwrap_or(-1))
    } else {
        "no matching pattern".into()
    }
}

/// Run a whole scan. Call on a background thread.
pub fn run_scan(shared: Shared, opts: ScanOptions, cancel: Arc<AtomicBool>) {
    {
        let mut c = shared.lock().unwrap();
        c.scan.running = true;
        c.scan.cancel_requested = false;
        c.scan.progress = 5;
        c.scan.status = "Starting scan...".into();
        c.scan.started_at = Some(now_secs());
        c.scan.started_label = now_hms();
        c.scan.finished_at = None;
        c.scan.os_disabled_runtime = false;
        c.scan.cve_total = 0;
        c.scan.cve_done = 0;
        c.scan.cve_started_at = None;
        c.results.clear();
        c.log.clear();
        let who = if opts.from_scheduler { "Scheduler: auto-scan" } else { "Scan" };
        c.log(format!("{who} started  >>  {}  [{}]", opts.ranges.join(", "), opts.port_mode.label()), LogCls::Info);
    }
    let Some(nmap) = nmap_bin(&shared) else {
        let mut c = shared.lock().unwrap();
        c.log("Nmap was not found. Install it from nmap.org or set its path in Settings > System check.", LogCls::Warn);
        c.scan.status = "Nmap not found".into();
        c.scan.running = false;
        c.scan.progress = 0;
        c.scan.finished_at = Some(now_secs());
        return;
    };
    let is_windows = cfg!(windows);

    // DHCP server discovery
    shared.lock().unwrap().log("DHCP discovery - searching for DHCP servers on the network...", LogCls::Info);
    let dhcp_args: Vec<String> =
        ["--script", "broadcast-dhcp-discover", "--script-timeout", "10s", "-oX", "-"].iter().map(|s| s.to_string()).collect();
    if let Some(r) = run_cmd(&nmap, &dhcp_args, Duration::from_secs(15), Some(cancel.clone())) {
        let servers: Vec<String> = r
            .stdout
            .lines()
            .filter(|l| l.contains("Server Identifier"))
            .filter_map(|l| l.split_whitespace().last().map(|s| s.trim_matches('"').to_string()))
            .collect();
        let mut c = shared.lock().unwrap();
        if servers.is_empty() {
            c.log("  DHCP discovery: no server found (broadcast may be blocked)", LogCls::Info);
        } else {
            for s in &servers {
                c.log(format!("  DHCP SERVER  {s}"), LogCls::Found);
            }
        }
        c.scan.dhcp_servers = servers;
    }

    let iana = if matches!(opts.port_mode, PortMode::High | PortMode::HighPlus) {
        let i = iana_ports(&shared);
        shared.lock().unwrap().log(
            format!("  IANA list ({}): {} TCP + {} UDP ports loaded", i.source, i.tcp.len(), i.udp.len()),
            LogCls::Info,
        );
        i
    } else {
        IanaPorts::default()
    };

    let all_devices: Arc<Mutex<Vec<Device>>> = Arc::new(Mutex::new(vec![]));
    let n_ranges = opts.ranges.len().max(1);
    for (ri, range) in opts.ranges.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        {
            let mut c = shared.lock().unwrap();
            c.scan.status = format!("Scanning {range} ...");
            c.scan.progress = (10 + ri * 80 / n_ranges) as u32;
        }
        let methods: Vec<Vec<&str>> = if is_windows {
            vec![
                vec!["-sn", "-PS80,443,22,8080,3389", "-T4", "-oX", "-"],
                vec!["-sn", "-PA80,443", "-T4", "-oX", "-"],
                vec!["-sn", "-Pn", "-T4", "-oX", "-"],
            ]
        } else {
            vec![
                vec!["-sn", "-PR", "-T4", "--min-rate", "200", "-oX", "-"],
                vec!["-sn", "-PE", "-PS80,443,22,8080", "-T4", "-oX", "-"],
                vec!["-sn", "-PE", "-T4", "-oX", "-"],
                vec!["-sn", "-Pn", "-T4", "-oX", "-"],
            ]
        };
        let mut live = vec![];
        for m in methods {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            {
                let mut c = shared.lock().unwrap();
                c.scan.status = format!("Host discovery ({}) in {range}...", m[1]);
                c.log(format!("Host discovery {}  in  {range}...", m[1]), LogCls::Info);
            }
            let mut args: Vec<String> = m.iter().map(|s| s.to_string()).collect();
            args.push(range.clone());
            if let Some(r) = run_cmd(&nmap, &args, Duration::from_secs(60), Some(cancel.clone())) {
                let hosts = live_hosts(&r.stdout);
                if !hosts.is_empty() {
                    live = hosts;
                    break;
                }
            } else {
                shared.lock().unwrap().log(format!("Discovery {} failed, trying the next method...", m[1]), LogCls::Warn);
            }
        }
        if live.is_empty() {
            let mut c = shared.lock().unwrap();
            c.scan.status = format!("No hosts in {range} found");
            c.log(format!("No hosts in {range} found"), LogCls::Warn);
            continue;
        }
        let prof = profile(opts.port_mode, opts.cve_scripts, &iana);
        let total = live.len();
        let start_pct = 10 + ri * 30 / n_ranges;
        let range_pct = 65 / n_ranges;
        {
            let mut c = shared.lock().unwrap();
            c.log(format!("─── {total} HOSTS ONLINE ───"), LogCls::Batch);
            for h in &live {
                c.log(format!("  ONLINE   {h}"), LogCls::Found);
            }
            c.log(
                format!("─── PORT SCAN {}  {total} hosts  max {}x parallel ───", opts.port_mode.label(), prof.parallel),
                LogCls::Batch,
            );
            c.scan.hosts_done = 0;
            c.scan.hosts_total = total;
            c.scan.progress = start_pct as u32;
            c.scan.status = format!("{total} hosts, max {} parallel...", prof.parallel);
        }
        let queue: Arc<Mutex<Vec<(usize, String)>>> = Arc::new(Mutex::new(live.iter().cloned().enumerate().rev().collect()));
        let done = Arc::new(AtomicUsize::new(0));
        let prof = Arc::new(prof);
        let mut workers = vec![];
        for _ in 0..prof.parallel.min(total) {
            let (shared, queue, done, prof, cancel, nmap, all) =
                (shared.clone(), queue.clone(), done.clone(), prof.clone(), cancel.clone(), nmap.clone(), all_devices.clone());
            let opts = opts.clone();
            workers.push(std::thread::spawn(move || loop {
                let Some((idx, host)) = queue.lock().unwrap().pop() else { break };
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let devs = scan_host(&shared, &nmap, &opts, &prof, idx, total, &host, &cancel, start_pct, range_pct, &done);
                all.lock().unwrap().extend(devs);
                let snapshot = all.lock().unwrap().clone();
                shared.lock().unwrap().results = snapshot;
            }));
        }
        for w in workers {
            let _ = w.join();
        }
        // Safety net: hosts without a result still appear as online.
        let mut all = all_devices.lock().unwrap();
        for h in &live {
            if !all.iter().any(|d| &d.ip == h) && !cancel.load(Ordering::Relaxed) {
                let mut d = Device::new_bare(h);
                d.scan_failed = true;
                classify::classify(&mut d);
                all.push(d);
            }
        }
        let mut c = shared.lock().unwrap();
        c.results = all.clone();
        c.scan.progress = (start_pct + range_pct) as u32;
    }

    let mut devices = all_devices.lock().unwrap().clone();
    // ARP / vendor / reverse DNS
    {
        let mut c = shared.lock().unwrap();
        c.scan.progress = 76;
        c.scan.status = "Reading ARP table...".into();
    }
    let arp = netinfo::arp_table();
    for d in devices.iter_mut() {
        if d.mac == "-" || d.mac.is_empty() {
            if let Some(m) = arp.get(&d.ip) {
                d.mac = m.clone();
            }
        }
        if d.mac != "-" && (d.vendor.is_empty() || d.vendor == "Unknown") {
            if let Some(v) = netinfo::oui_vendor(&d.mac) {
                d.vendor = v.to_string();
            }
        }
        if d.hostname.is_empty() || d.hostname == "-" {
            if let Some(n) = netinfo::reverse_dns(&d.ip) {
                d.hostname = n;
            }
        }
        classify::classify(d);
        if !cancel.load(Ordering::Relaxed) {
            http_banner(d);
        }
    }
    {
        let mut c = shared.lock().unwrap();
        let macs = devices.iter().filter(|d| d.mac != "-" && !d.mac.is_empty()).count();
        c.log(format!("ARP enrichment complete - {macs} MAC addresses known"), LogCls::Batch);
        c.scan.progress = 85;
        c.results = devices.clone();
    }

    if opts.nvd && !cancel.load(Ordering::Relaxed) {
        shared.lock().unwrap().scan.status = "Querying CVE databases (CIRCL / NVD)...".into();
        crate::cve::enrich(&shared, &mut devices, cancel.clone());
    } else if !opts.nvd {
        shared.lock().unwrap().log("NVD enrichment skipped", LogCls::Info);
    }

    devices.sort_by_key(|d| std::cmp::Reverse(d.cves.len()));
    finish_scan(&shared, devices, opts.port_mode, cancel.load(Ordering::Relaxed));
}

#[allow(clippy::too_many_arguments)]
fn scan_host(
    shared: &Shared,
    nmap: &str,
    opts: &ScanOptions,
    prof: &Profile,
    idx: usize,
    total: usize,
    host: &str,
    cancel: &Arc<AtomicBool>,
    start_pct: usize,
    range_pct: usize,
    done: &Arc<AtomicUsize>,
) -> Vec<Device> {
    let slot = shared.lock().unwrap().log(format!("  START  ({}/{total})  {host}  (Discovery 0%)", idx + 1), LogCls::Info);
    // SYN scan (-sS) only with root on Linux/macOS; connect scan (-sT) on Windows or without root.
    let root = is_root();
    // Raw sockets (for -O and -sU) need root on unix or an elevated process on Windows.
    let can_raw = can_raw_scan();
    let mut args: Vec<String> = vec![if root { "-sS" } else { "-sT" }.into()];
    // HIGH+ asks for SYN+UDP; without raw sockets the connect scan is kept and UDP is dropped.
    args.extend(["-sV", "-Pn", prof.timing, "--min-rate", prof.min_rate, "--max-retries", "1", "-oX", "-"].iter().map(|s| s.to_string()));
    let port_args: Vec<String> = prof.port_args.iter().filter(|a| !(*a == "-sS" && !root) && !(*a == "-sU" && !can_raw)).cloned().collect();
    args.extend(port_args);
    // Without raw sockets Nmap quits on -O ("requires privileges"), losing the host; and on Windows
    // each raw-socket attempt first raises a Npcap/UAC prompt. Skip OS detection and UDP there, so a
    // non-elevated session still gets its TCP ports and is never prompted per host.
    if !can_raw && opts.os_detect && idx == 0 {
        let msg = if cfg!(windows) {
            "  OS detection and UDP need administrator rights; skipped. Restart Oculus Dei as administrator for them."
        } else {
            "  OS detection and UDP need root rights here; skipped for this scan"
        };
        shared.lock().unwrap().log(msg, LogCls::Warn);
    }
    let use_os = opts.os_detect && can_raw && !shared.lock().unwrap().scan.os_disabled_runtime;
    if use_os {
        args.extend(["-O", "--osscan-guess", "--osscan-limit"].iter().map(|s| s.to_string()));
    }
    if opts.cve_scripts {
        args.extend(["--script", "vuln,banner,http-title,ssl-cert,smb-security-mode", "--script-timeout", "60s"].iter().map(|s| s.to_string()));
    } else {
        let mut scripts: Vec<&str> = NSE_SAFE.to_vec();
        if !cfg!(windows) {
            scripts.extend_from_slice(NSE_PRIVILEGED);
        }
        args.push("--script".into());
        args.push(scripts.join(","));
        args.push("--script-timeout".into());
        args.push("30s".into());
    }
    args.push(host.to_string());

    // Progress ticker for this host.
    let stop = Arc::new(AtomicBool::new(false));
    {
        let (shared, stop, done) = (shared.clone(), stop.clone(), done.clone());
        let host = host.to_string();
        let est = prof.host_est_s.max(1) as f64;
        std::thread::spawn(move || {
            let t0 = Instant::now();
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(1000));
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let pct = ((t0.elapsed().as_secs_f64() / est) * 100.0).min(95.0) as usize;
                let phase = if pct < 20 {
                    format!("Discovery {pct}%")
                } else if pct < 80 {
                    format!("Port scan {pct}%")
                } else {
                    format!("Service detection {pct}%")
                };
                let n_done = done.load(Ordering::Relaxed) as f64;
                let g = start_pct as f64 + ((n_done + pct as f64 / 100.0) / total as f64) * range_pct as f64;
                let mut c = shared.lock().unwrap();
                c.log_update(slot, format!("  START  ({}/{total})  {host}  ({phase})", idx + 1), LogCls::Info);
                c.scan.progress = (g as u32).min((start_pct + range_pct).saturating_sub(1) as u32);
            }
        });
    }
    let r = run_cmd(nmap, &args, Duration::from_secs(prof.timeout_s), Some(cancel.clone()));
    stop.store(true, Ordering::Relaxed);
    let mut devs = match r {
        Some(r) if r.timed_out => {
            shared.lock().unwrap().log(format!("  TIMEOUT ({}/{total})  {host}", idx + 1), LogCls::Warn);
            vec![]
        }
        Some(r) if r.cancelled => vec![],
        Some(r) => {
            let d = parse_nmap_xml(&r.stdout);
            if d.is_empty() {
                let hint = diag_hint(&r.stderr, &r.stdout, r.code, shared);
                let mut c = shared.lock().unwrap();
                c.log(format!("  Nmap ran but returned no result for {host} ({hint})"), LogCls::Warn);
                let err = r.stderr.trim();
                if !err.is_empty() {
                    c.log(format!("     stderr: {}", err.chars().take(300).collect::<String>()), LogCls::Warn);
                }
            }
            d
        }
        None => {
            shared.lock().unwrap().log(format!("  ERROR ({}/{total})  {host}: could not start Nmap", idx + 1), LogCls::Warn);
            vec![]
        }
    };
    // UDP pass (needs raw sockets: root on unix, elevated + Npcap on Windows)
    if !prof.udp_args.is_empty() && can_raw && !cancel.load(Ordering::Relaxed) && !devs.is_empty() {
        let mut uargs: Vec<String> =
            ["-Pn", prof.timing, "--min-rate", prof.min_rate, "-oX", "-"].iter().map(|s| s.to_string()).collect();
        uargs.extend(prof.udp_args.iter().cloned());
        uargs.push(host.to_string());
        if let Some(r) = run_cmd(nmap, &uargs, Duration::from_secs(120), Some(cancel.clone())) {
            if let Some(u) = parse_nmap_xml(&r.stdout).into_iter().next() {
                if !u.ports.is_empty() {
                    let n = u.ports.len();
                    devs[0].ports.extend(u.ports);
                    classify::classify(&mut devs[0]);
                    shared.lock().unwrap().log(format!("  UDP  {host}  {n} UDP port(s) found"), LogCls::Info);
                }
            }
        }
    }
    if devs.is_empty() && !cancel.load(Ordering::Relaxed) {
        let mut d = Device::new_bare(host);
        d.scan_failed = true;
        classify::classify(&mut d);
        devs.push(d);
    }
    let n = done.fetch_add(1, Ordering::Relaxed) + 1;
    let mut c = shared.lock().unwrap();
    c.scan.hosts_done = n;
    c.scan.progress = (start_pct + n * range_pct / total.max(1)) as u32;
    c.scan.status = format!("{n}/{total} hosts completed...");
    if let Some(d) = devs.first() {
        let hn = if d.hostname != "-" && !d.hostname.is_empty() { format!("  {}", d.hostname) } else { String::new() };
        let vendor = if d.vendor != "Unknown" && !d.vendor.is_empty() {
            format!("  [{}]", d.vendor.chars().take(20).collect::<String>())
        } else {
            String::new()
        };
        let (msg, cls) = if !d.cves.is_empty() {
            (format!("  DONE ({}/{total})  {}{hn}{vendor}   {} Ports  !! {} CVE(s)  100%", idx + 1, d.ip, d.ports.len(), d.cves.len()), LogCls::Cve)
        } else if !d.ports.is_empty() {
            (format!("  DONE ({}/{total})  {}{hn}{vendor}   {} Ports  100%", idx + 1, d.ip, d.ports.len()), LogCls::Found)
        } else {
            (format!("  DONE ({}/{total})  {}{hn}{vendor}   online, no ports  100%", idx + 1, d.ip), LogCls::Found)
        };
        c.log_update(slot, msg, cls);
    }
    devs
}

/// After a scan: labels, known-device tracking, alerts, blocklist check, history, save.
pub fn finish_scan(shared: &Shared, mut devices: Vec<Device>, mode: PortMode, cancelled: bool) {
    let mut c = shared.lock().unwrap();
    let now = now_dmy();
    // Blocklist check of discovered hosts
    let mut bl_hits = 0;
    for d in devices.iter_mut() {
        let m = c.block_index.lookup(&d.ip);
        if !m.is_empty() {
            bl_hits += 1;
            let mut feeds: Vec<String> = m.iter().map(|x| x.feed.clone()).collect();
            feeds.sort();
            feeds.dedup();
            d.blocklist_feeds = feeds.clone();
            let msg = format!("Blocklist hit: {} ({}) in {}", d.ip, d.hostname, feeds.join(", "));
            c.event("critical", "alert", "blacklist_hit", &d.ip.clone(), &msg);
        }
    }
    if bl_hits > 0 {
        c.log(format!("─── Blocklists: {bl_hits} host(s) matched blocklists! ───"), LogCls::Warn);
    }
    // Known devices + alerts (identity follows the MAC when the IP changes)
    let (alert_new, alert_cve) = (c.scheduler.alert_new_device, c.scheduler.alert_cve);
    let mac_to_ip: std::collections::HashMap<String, String> = c
        .known
        .iter()
        .filter(|(_, k)| !k.mac.is_empty() && k.mac != "-")
        .map(|(ip, k)| (k.mac.to_uppercase(), ip.clone()))
        .collect();
    let stamp = (now_secs() * 1000.0) as u64;
    for (i, d) in devices.iter_mut().enumerate() {
        let mac = d.mac.to_uppercase();
        let prev = if mac != "-" && !mac.is_empty() { mac_to_ip.get(&mac).cloned() } else { None };
        if let Some(prev_ip) = prev.filter(|p| p != &d.ip) {
            if let Some(mut old) = c.known.remove(&prev_ip) {
                if !old.previous_ips.contains(&prev_ip) {
                    old.previous_ips.push(prev_ip.clone());
                }
                let keep = old.previous_ips.len().saturating_sub(10);
                old.previous_ips.drain(0..keep);
                old.last_seen = now.clone();
                c.known.insert(d.ip.clone(), old);
            }
            c.alerts.push(Alert {
                id: format!("ip_change_{stamp}_{i}"),
                kind: "ip_change".into(),
                severity: "info".into(),
                message: format!("IP address changed: {} was {prev_ip}, now {}", d.vendor, d.ip),
                ip: d.ip.clone(),
                time: now.clone(),
                acknowledged: false,
            });
            let m = format!("IP CHANGE  {prev_ip} -> {}  MAC:{mac}", d.ip);
            c.log(m, LogCls::Warn);
        } else if !c.known.contains_key(&d.ip) {
            if alert_new {
                c.alerts.push(Alert {
                    id: format!("new_{stamp}_{i}"),
                    kind: "new_device".into(),
                    severity: "warning".into(),
                    message: format!("New device discovered: {} ({})", d.ip, d.vendor),
                    ip: d.ip.clone(),
                    time: now.clone(),
                    acknowledged: false,
                });
            }
            c.known.insert(
                d.ip.clone(),
                KnownDevice {
                    mac: mac.clone(),
                    vendor: d.vendor.clone(),
                    hostname: d.hostname.clone(),
                    first_seen: now.clone(),
                    last_seen: now.clone(),
                    ..Default::default()
                },
            );
        }
        if let Some(k) = c.known.get_mut(&d.ip) {
            k.last_seen = now.clone();
            if k.mac.is_empty() || k.mac == "-" {
                k.mac = mac.clone();
            }
            // Fill vendor only when the record has none.
            if d.vendor != "Unknown" && (k.vendor.is_empty() || k.vendor == "Unknown") {
                k.vendor = d.vendor.clone();
            }
            if d.hostname != "-" && (k.hostname.is_empty() || k.hostname == "-") {
                k.hostname = d.hostname.clone();
            }
            k.device_type = d.device_type.clone();
            k.device_label = d.device_label.clone();
            k.os = d.os.clone();
            k.port_count = d.ports.len();
            k.cve_count = d.cves.len();
            d.first_seen = k.first_seen.clone();
            d.previous_ips = k.previous_ips.clone();
        }
        d.last_seen = now.clone();
        d.label = c.labels.get(&d.ip).cloned().unwrap_or_default();
        if !d.cves.is_empty() && alert_cve {
            let worst = d.worst_severity().to_string();
            let list: Vec<String> = d.cves.iter().take(3).cloned().collect();
            c.alerts.push(Alert {
                id: format!("cve_{stamp}_{i}"),
                kind: "cve_found".into(),
                severity: if worst == "CRITICAL" || worst == "HIGH" { "critical" } else { "warning" }.into(),
                message: format!("CVEs found on {}: {}{}", d.ip, list.join(", "), if d.cves.len() > 3 { "..." } else { "" }),
                ip: d.ip.clone(),
                time: now.clone(),
                acknowledged: false,
            });
        }
    }
    let keep = c.alerts.len().saturating_sub(100);
    c.alerts.drain(0..keep);
    let vuln = devices.iter().filter(|d| !d.cves.is_empty()).count();
    let ports: usize = devices.iter().map(|d| d.ports.len()).sum();
    c.history.push(HistoryEntry {
        time: now.clone(),
        device_count: devices.len(),
        vuln_count: vuln,
        port_count: ports,
        port_mode: mode.label().into(),
        devices: devices
            .iter()
            .map(|d| HistoryDevice {
                ip: d.ip.clone(),
                hostname: d.hostname.clone(),
                vendor: d.vendor.clone(),
                cve_count: d.cves.len(),
                port_count: d.ports.len(),
            })
            .collect(),
    });
    let keep = c.history.len().saturating_sub(50);
    c.history.drain(0..keep);
    let n = devices.len();
    c.results = devices;
    c.scan.running = false;
    c.scan.progress = 100;
    c.scan.finished_at = Some(now_secs());
    c.scan.last_scan = now;
    c.scan.last_mode = Some(mode);
    let alerts = c.unacked_alerts();
    c.scan.status = if cancelled {
        format!("Scan cancelled - {n} device(s) so far")
    } else {
        format!("Complete - {n} device(s), {vuln} with CVEs, {alerts} alerts")
    };
    c.log(format!("─── SCAN COMPLETE: {n} devices, {vuln} with CVEs ───"), LogCls::Batch);
    c.dirty = true;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sample_host_xml() {
        // Real Nmap output layout (DOCTYPE, stylesheet, extraports) with made-up documentation data.
        let xml = std::fs::read_to_string("tests/data/sample-host.xml").unwrap();
        let devs = parse_nmap_xml(&xml);
        assert_eq!(devs.len(), 1);
        let d = &devs[0];
        assert_eq!(d.ip, "192.0.2.10");
        assert_eq!(d.hostname, "web01.example");
        assert_eq!(d.vendor, "Example Systems");
        // 5 open ports; the filtered one is left out.
        assert_eq!(d.ports.len(), 5);
        let status: Vec<&str> = d.ports.iter().map(|p| p.banner_status.as_str()).collect();
        assert_eq!(status, vec!["active", "active", "active", "open", "filtered"]);
        assert_eq!(d.ports[1].extra_info, "Title: Example intranet");
        assert_eq!(d.ports[2].extra_info, "SSL: web01.example");
        for p in &d.ports {
            println!("{}/{} {} [{}] {} {}", p.port, p.protocol, p.service, p.banner_status, p.product, p.extra_info);
        }
        println!("type={} label={}", d.device_type, d.device_label);
    }

    #[test]
    fn finds_cves_in_script_output() {
        let xml = r#"<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
        <address addr="00:0C:29:AA:BB:CC" addrtype="mac" vendor="VMware"/>
        <ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.49"/>
        <script id="vulners" output="cpe:/a:apache:http_server:2.4.49&#xa; CVE-2021-41773 7.5 https://vulners.com&#xa; CVE-2021-42013 9.8"/></port>
        <port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port></ports>
        <hostscript><script id="smb-vuln-ms17-010" output="VULNERABLE CVE-2017-0143"/></hostscript></host></nmaprun>"#;
        let d = &parse_nmap_xml(xml)[0];
        assert_eq!(d.cves, vec!["CVE-2017-0143", "CVE-2021-41773", "CVE-2021-42013"]);
        assert_eq!(d.ports[0].banner_status, "active");
        assert_eq!(d.ports[1].banner_status, "open");
        assert_eq!(d.device_type, "vm_host");
    }

    #[test]
    fn blocklist_parsing_and_lookup() {
        let body = "# comment\n1.2.3.0/24\n5.6.7.8\n; x\n";
        let e = crate::blocklist::parse_body(body, "netset");
        assert_eq!(e, vec!["1.2.3.0/24", "5.6.7.8"]);
        let sp = crate::blocklist::parse_body("193.169.244.0/23 ; SBL123456\n", "spamhaus");
        assert_eq!(sp, vec!["193.169.244.0/23"]);
        let mut idx = crate::blocklist::BlockIndex::default();
        for x in &e {
            idx.add(x, "Test");
        }
        assert_eq!(idx.lookup("1.2.3.200").len(), 1);
        assert_eq!(idx.lookup("5.6.7.8").len(), 1);
        assert!(idx.lookup("8.8.8.8").is_empty());
    }

    #[test]
    fn bsi_score() {
        let mut a = Device::new_bare("10.0.0.1");
        a.ports.push(Port { port: 23, ..Default::default() });
        a.device_type = "workstation".into();
        let r = crate::bsi::check(&[a]);
        // one segment (HIGH), no firewall (HIGH), telnet (HIGH) -> 100 - 60
        assert_eq!(r.high, 3);
        assert_eq!(r.score, 40);
    }

    /// Live: asks NVD (no key) and CIRCL for one public CVE. Run with --ignored.
    #[test]
    #[ignore]
    fn live_cve_lookup() {
        let cancel = AtomicBool::new(false);
        let mut pacer = crate::cve::NvdPacer::new();
        let nvd = crate::cve::fetch_nvd("CVE-2021-41773", None);
        println!("NVD: {:?}", nvd);
        let mut nvd_err = None;
        let c = crate::cve::fetch_cve("CVE-2021-41773", None, true, &mut pacer, &cancel, &mut nvd_err);
        println!("chain: {:?}", c);
        assert!(c.score.is_some());
        let e = crate::cve::epss_batch(&["CVE-2021-41773".to_string()]);
        println!("EPSS: {:?}", e);
    }

    /// Live: full scan pipeline against this computer only. Run with --ignored.
    #[test]
    #[ignore]
    fn live_scan_localhost() {
        let dir = std::env::temp_dir().join("oculus-dei-test");
        let _ = std::fs::remove_dir_all(&dir);
        let shared: crate::core::Shared = Arc::new(Mutex::new(crate::core::Core::load(dir)));
        let opts = ScanOptions { ranges: vec!["127.0.0.1/32".into()], cve_scripts: false, nvd: true, os_detect: false, port_mode: PortMode::Std, from_scheduler: false };
        run_scan(shared.clone(), opts, Arc::new(AtomicBool::new(false)));
        let c = shared.lock().unwrap();
        for l in &c.log { println!("{} {}", l.t, l.msg); }
        println!("status: {}", c.scan.status);
        assert!(!c.results.is_empty());
        assert!(!c.results[0].ports.is_empty());
        assert_eq!(c.history.len(), 1);
    }

    #[test]
    #[ignore]
    fn live_traffic_poll() {
        let dir = std::env::temp_dir().join("oculus-dei-test2");
        let shared: crate::core::Shared = Arc::new(Mutex::new(crate::core::Core::load(dir)));
        let mut names = std::collections::HashMap::new();
        crate::traffic::poll_once(&shared, &mut names);
        let c = shared.lock().unwrap();
        println!("err='{}' conns={}", c.traffic.last_error, c.traffic.connections.len());
        for x in c.traffic.connections.values().take(5) { println!("{} {} {} -> {}:{} {} ext={}", x.process, x.pid, x.proto, x.raddr_ip, x.rport, x.status, x.external); }
        assert!(c.traffic.last_error.is_empty());
    }

    #[test]
    fn writes_pdf_reports() {
        let mut d = Device::new_bare("192.0.2.10");
        d.hostname = "web01.example".into();
        d.ports.push(Port { port: 80, protocol: "tcp".into(), service: "http".into(), product: "Apache httpd 2.4.49".into(), banner_status: "active".into(), ..Default::default() });
        d.cves = vec!["CVE-2021-41773".into()];
        d.cve_details = vec![CveInfo { id: "CVE-2021-41773".into(), score: Some(7.5), severity: "HIGH".into(), description: "Path traversal — test".into(), kev: true, epss_score: Some(0.94), ..Default::default() }];
        let p = std::env::temp_dir().join("oculus-dei-test-report.pdf");
        crate::report::network_report(&p, &[d, Device::new_bare("192.0.2.1")], "23.11.2026 00:20:00", Some(PortMode::Std)).unwrap();
        let bytes = std::fs::read(&p).unwrap();
        assert!(bytes.starts_with(b"%PDF"));
        let e = vec![Event { id: 1, ts: now_iso(), severity: "critical".into(), source: "scan".into(), message: "test".into(), ..Default::default() }];
        let p2 = std::env::temp_dir().join("oculus-dei-test-events.pdf");
        crate::report::events_report(&p2, &e, "all").unwrap();
        assert!(std::fs::read(&p2).unwrap().starts_with(b"%PDF"));
        println!("{} bytes", bytes.len());
    }
}
