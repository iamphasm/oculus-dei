//! Local network facts: Nmap location, local subnet, routes, ARP cache, MAC vendors, running commands.

use std::io::Read;
use std::net::{Ipv4Addr, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub fn hidden_command(program: &str) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    c
}

pub fn find_nmap(custom: &str) -> Option<String> {
    if !custom.trim().is_empty() && std::path::Path::new(custom.trim()).exists() {
        return Some(custom.trim().to_string());
    }
    let candidates = [
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe",
        "/usr/bin/nmap",
        "/usr/local/bin/nmap",
        "/opt/homebrew/bin/nmap",
        // The official macOS installer (nmap.org) drops Nmap here and adds nothing to PATH.
        "/Applications/nmap.app/Contents/MacOS/nmap",
    ];
    for c in candidates {
        if std::path::Path::new(c).exists() {
            return Some(c.to_string());
        }
    }
    let ok = hidden_command("nmap")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok { Some("nmap".into()) } else { None }
}

pub fn nmap_version(bin: &str) -> Option<String> {
    let out = hidden_command(bin).arg("--version").output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout);
    s.lines().next().map(|l| l.trim().to_string())
}

pub struct CmdResult {
    pub stdout: String,
    pub stderr: String,
    pub code: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
}

/// Run a program with a time limit; kills it on timeout or when `cancel` turns true.
pub fn run_cmd(program: &str, args: &[String], timeout: Duration, cancel: Option<Arc<AtomicBool>>) -> Option<CmdResult> {
    let mut child = hidden_command(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut so = child.stdout.take()?;
    let mut se = child.stderr.take()?;
    let t1 = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = so.read_to_end(&mut b);
        b
    });
    let t2 = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = se.read_to_end(&mut b);
        b
    });
    let start = Instant::now();
    let mut timed_out = false;
    let mut cancelled = false;
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code(),
            Ok(None) => {}
            Err(_) => break None,
        }
        if start.elapsed() > timeout {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        if cancel.as_ref().map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
            cancelled = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let stdout = String::from_utf8_lossy(&t1.join().unwrap_or_default()).to_string();
    let stderr = String::from_utf8_lossy(&t2.join().unwrap_or_default()).to_string();
    Some(CmdResult { stdout, stderr, code, timed_out, cancelled })
}

/// (network CIDR, local IP). Falls back to a /24 around the address used for outbound traffic.
pub fn local_network() -> (String, String) {
    if let Ok(s) = UdpSocket::bind("0.0.0.0:0") {
        if s.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = s.local_addr() {
                if let std::net::IpAddr::V4(ip) = addr.ip() {
                    let o = ip.octets();
                    return (format!("{}.{}.{}.0/24", o[0], o[1], o[2]), ip.to_string());
                }
            }
        }
    }
    ("192.168.1.0/24".into(), "192.168.1.1".into())
}

fn mask_to_prefix(mask: Ipv4Addr) -> u8 {
    u32::from(mask).count_ones() as u8
}

/// Reachable networks from the routing table (prefix 8..=30, no loopback/multicast), supernets win.
pub fn discover_networks() -> Vec<String> {
    let mut nets: Vec<(u32, u8)> = Vec::new();
    let push = |nets: &mut Vec<(u32, u8)>, ip: u32, p: u8| {
        if !(8..=30).contains(&p) {
            return;
        }
        let mask = u32::MAX << (32 - p);
        let net = ip & mask;
        let first = (net >> 24) as u8;
        if first == 0 || first == 127 || (224..=239).contains(&first) || first >= 240 {
            return;
        }
        if !nets.contains(&(net, p)) {
            nets.push((net, p));
        }
    };
    if cfg!(windows) {
        if let Some(r) = run_cmd("route", &["print".into(), "-4".into()], Duration::from_secs(5), None) {
            let re = regex::Regex::new(r"^\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)").unwrap();
            for line in r.stdout.lines() {
                if let Some(c) = re.captures(line) {
                    if let (Ok(ip), Ok(mask)) = (c[1].parse::<Ipv4Addr>(), c[2].parse::<Ipv4Addr>()) {
                        push(&mut nets, u32::from(ip), mask_to_prefix(mask));
                    }
                }
            }
        }
    } else if cfg!(target_os = "macos") {
        // macOS has no `ip`; read the directly-attached subnets from ifconfig
        // (inet <addr> netmask 0x<hex> ...). This also picks up host-only / VM networks.
        if let Some(r) = run_cmd("ifconfig", &[], Duration::from_secs(5), None) {
            let re = regex::Regex::new(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+)").unwrap();
            for c in re.captures_iter(&r.stdout) {
                if let (Ok(ip), Ok(mask)) = (c[1].parse::<Ipv4Addr>(), u32::from_str_radix(c[2].trim_start_matches("0x"), 16)) {
                    push(&mut nets, u32::from(ip), mask.count_ones() as u8);
                }
            }
        }
    } else if let Some(r) = run_cmd("ip", &["route".into()], Duration::from_secs(5), None) {
        let re = regex::Regex::new(r"^(\d+\.\d+\.\d+\.\d+)/(\d+)").unwrap();
        for line in r.stdout.lines() {
            if let Some(c) = re.captures(line) {
                if let (Ok(ip), Ok(p)) = (c[1].parse::<Ipv4Addr>(), c[2].parse::<u8>()) {
                    push(&mut nets, u32::from(ip), p);
                }
            }
        }
    }
    let (base, _) = local_network();
    if let Some((n, p)) = crate::blocklist::parse_cidr(&base) {
        if !nets.contains(&(n, p)) {
            nets.insert(0, (n, p));
        }
    }
    let all = nets.clone();
    let mut out = Vec::new();
    for (n, p) in nets {
        let covered = all.iter().any(|&(on, op)| (on, op) != (n, p) && op < p && crate::blocklist::cidr_contains(on, op, n));
        if !covered {
            out.push(format!("{}/{}", Ipv4Addr::from(n), p));
        }
    }
    if out.is_empty() {
        out.push(base);
    }
    out
}

/// ip -> MAC from the operating system's ARP cache.
pub fn arp_table() -> std::collections::HashMap<String, String> {
    let mut m = std::collections::HashMap::new();
    let ip_re = regex::Regex::new(r"^\d+\.\d+\.\d+\.\d+$").unwrap();
    let mac_re = regex::Regex::new(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$").unwrap();
    let (args, mac_col): (Vec<String>, usize) =
        if cfg!(windows) { (vec!["-a".into()], 1) } else { (vec!["-n".into()], 2) };
    if let Some(r) = run_cmd("arp", &args, Duration::from_secs(10), None) {
        for line in r.stdout.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() > mac_col {
                let ip = parts[0].trim();
                let mac = parts[mac_col].trim().replace('-', ":").to_uppercase();
                if ip_re.is_match(ip) && mac_re.is_match(&mac) {
                    m.insert(ip.to_string(), mac);
                }
            }
        }
    }
    m
}

/// Small built-in table of MAC prefixes for common vendors (used when Nmap didn't name one).
pub fn oui_vendor(mac: &str) -> Option<&'static str> {
    let oui: String = mac.replace([':', '-'], "").to_uppercase().chars().take(6).collect();
    const TABLE: &[(&str, &str)] = &[
        ("001A2B", "Cisco"), ("00505A", "Cisco"), ("B8BE4D", "AVM"), ("28C68E", "AVM"), ("A4B1E9", "AVM"),
        ("DC0B34", "AVM"), ("1C3950", "AVM"), ("E0CB4E", "AVM"), ("48BA4E", "AVM"), ("B827EB", "Raspberry Pi"),
        ("DCA632", "Raspberry Pi"), ("E45F01", "Raspberry Pi"), ("001B63", "Apple"), ("3C0754", "Apple"),
        ("F0DBF8", "Apple"), ("A85C2C", "Apple"), ("000C29", "VMware"), ("005056", "VMware"), ("000569", "VMware"),
        ("00155D", "Microsoft"), ("7C1E52", "Microsoft"), ("28187C", "Microsoft"), ("001E58", "D-Link"),
        ("1CAFF7", "D-Link"), ("B0C554", "D-Link"), ("14D64D", "TP-Link"), ("50C7BF", "TP-Link"),
        ("A42BB0", "TP-Link"), ("E84DD0", "TP-Link"), ("C46E1F", "Nintendo"), ("002709", "Nintendo"),
        ("0009BF", "Nintendo"), ("606BBD", "Amazon"), ("FC65DE", "Amazon"), ("74C246", "Amazon"),
        ("B4E62D", "Samsung"), ("8C77B3", "Samsung"), ("6C2B59", "Samsung"), ("001C55", "Sonos"),
        ("5CAAFA", "Sonos"), ("949F3E", "Sonos"), ("9059C3", "Synology"), ("001132", "Synology"),
        ("7085C2", "Intel"), ("8086F2", "Intel"), ("A4C3F0", "Intel"), ("C8D9D2", "Intel"), ("B47C9C", "Dell"),
        ("F48E38", "Dell"), ("BCEE7B", "Dell"), ("A4BADB", "Dell"), ("000C76", "Hikvision"), ("4C11AE", "Hikvision"),
        ("3894ED", "Xiaomi"), ("64B473", "Xiaomi"), ("D4970B", "Xiaomi"),
    ];
    TABLE.iter().find(|(p, _)| *p == oui).map(|(_, v)| *v)
}

pub fn reverse_dns(ip: &str) -> Option<String> {
    let addr: std::net::IpAddr = ip.parse().ok()?;
    let name = dns_lookup::lookup_addr(&addr).ok()?;
    if name == ip { None } else { Some(name) }
}

pub fn is_external(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => {
            !(a.is_loopback() || a.is_private() || a.is_link_local() || a.is_multicast() || a.is_unspecified()
                || a.is_broadcast())
        }
        Ok(std::net::IpAddr::V6(a)) => {
            let seg = a.segments()[0];
            !(a.is_loopback() || a.is_multicast() || a.is_unspecified() || (seg & 0xfe00) == 0xfc00 || (seg & 0xffc0) == 0xfe80)
        }
        Err(_) => false,
    }
}
