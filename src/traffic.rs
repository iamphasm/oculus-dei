//! Traffic monitor: which local process talks to which remote address, with blocklist matching.
//! Polls the system's connection table every 2 s (netstat), keeps closed connections for 60 s.

use crate::core::Shared;
use crate::model::*;
use crate::netinfo::{is_external, run_cmd};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

pub const POLL_SECS: f64 = 2.0;
pub const STALE_SECS: f64 = 60.0;

struct Raw {
    proto: String,
    laddr: String,
    rip: String,
    rport: u32,
    status: String,
    pid: u32,
}

fn split_addr(a: &str) -> Option<(String, u32)> {
    let (ip, port) = a.rsplit_once(':')?;
    let ip = ip.trim_start_matches('[').trim_end_matches(']');
    let ip = ip.split('%').next().unwrap_or(ip).to_string();
    Some((ip, port.parse().ok()?))
}

fn read_connections() -> Result<Vec<Raw>, String> {
    let mut out = vec![];
    if cfg!(windows) {
        let r = run_cmd("netstat", &["-ano".into()], Duration::from_secs(10), None).ok_or("netstat could not run")?;
        for line in r.stdout.lines() {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() < 4 {
                continue;
            }
            let proto = p[0].to_uppercase();
            if proto != "TCP" && proto != "UDP" {
                continue;
            }
            let (status, pid) = if proto == "TCP" && p.len() >= 5 {
                (p[3].to_string(), p[4].parse().unwrap_or(0))
            } else {
                ("-".to_string(), p[p.len() - 1].parse().unwrap_or(0))
            };
            let Some((rip, rport)) = split_addr(p[2]) else { continue };
            if rip == "*" || rip == "0.0.0.0" || rip == "::" || rport == 0 {
                continue;
            }
            out.push(Raw { proto, laddr: p[1].to_string(), rip, rport, status, pid });
        }
    } else if cfg!(target_os = "macos") {
        // macOS has no `ss`. lsof field output (-F) gives, per socket, the pid (p), protocol (P),
        // the TCP state (T), and the name (n) as "laddr->raddr"; listening sockets have no "->".
        let r = run_cmd("lsof", &["-nP".into(), "-i".into(), "-FpPnT".into()], Duration::from_secs(10), None)
            .ok_or("lsof could not run")?;
        let mut pid: u32 = 0;
        let mut proto = String::new();
        let mut name = String::new();
        let mut state = String::new();
        let flush = |out: &mut Vec<Raw>, pid: u32, proto: &str, name: &str, state: &str| {
            let Some((laddr, raddr)) = name.split_once("->") else { return };
            let Some((rip, rport)) = split_addr(raddr) else { return };
            if rip == "*" || rport == 0 {
                return;
            }
            out.push(Raw {
                proto: proto.to_uppercase(),
                laddr: laddr.to_string(),
                rip,
                rport,
                status: if state.is_empty() { "-".into() } else { state.to_string() },
                pid,
            });
        };
        for line in r.stdout.lines() {
            let Some(tag) = line.chars().next() else { continue };
            let val = &line[1..];
            match tag {
                // A new file descriptor or process ends the previous socket record.
                'f' | 'p' => {
                    flush(&mut out, pid, &proto, &name, &state);
                    proto.clear();
                    name.clear();
                    state.clear();
                    if tag == 'p' {
                        pid = val.parse().unwrap_or(0);
                    }
                }
                'P' => proto = val.to_string(),
                'n' => name = val.to_string(),
                'T' => {
                    if let Some(s) = val.strip_prefix("ST=") {
                        state = s.to_string();
                    }
                }
                _ => {}
            }
        }
        flush(&mut out, pid, &proto, &name, &state);
    } else {
        let r = run_cmd("ss", &["-tunpH".into()], Duration::from_secs(10), None).ok_or("ss could not run")?;
        let pid_re = regex::Regex::new(r"pid=(\d+)").unwrap();
        for line in r.stdout.lines() {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() < 6 {
                continue;
            }
            let Some((rip, rport)) = split_addr(p[5]) else { continue };
            if rip == "*" || rport == 0 {
                continue;
            }
            let pid = pid_re.captures(line).and_then(|c| c[1].parse().ok()).unwrap_or(0);
            out.push(Raw { proto: p[0].to_uppercase(), laddr: p[4].to_string(), rip, rport, status: p[1].to_string(), pid });
        }
    }
    Ok(out)
}

fn process_names() -> HashMap<u32, String> {
    let mut m = HashMap::new();
    if cfg!(windows) {
        if let Some(r) = run_cmd("tasklist", &["/FO".into(), "CSV".into(), "/NH".into()], Duration::from_secs(10), None) {
            for line in r.stdout.lines() {
                let cols: Vec<&str> = line.split("\",\"").collect();
                if cols.len() >= 2 {
                    let name = cols[0].trim_matches('"').to_string();
                    if let Ok(pid) = cols[1].trim_matches('"').parse() {
                        m.insert(pid, name);
                    }
                }
            }
        }
    } else if let Some(r) = run_cmd("ps", &["-eo".into(), "pid=,comm=".into()], Duration::from_secs(10), None) {
        for line in r.stdout.lines() {
            let mut it = line.split_whitespace();
            if let (Some(pid), Some(name)) = (it.next(), it.next()) {
                if let Ok(pid) = pid.parse() {
                    m.insert(pid, name.to_string());
                }
            }
        }
    }
    m
}

pub fn poll_once(shared: &Shared, names: &mut HashMap<u32, String>) {
    let conns = match read_connections() {
        Ok(c) => c,
        Err(e) => {
            shared.lock().unwrap().traffic.last_error = e;
            return;
        }
    };
    if conns.iter().any(|c| c.pid != 0 && !names.contains_key(&c.pid)) {
        *names = process_names();
    }
    let now = now_secs();
    let mut hits = vec![];
    let mut c = shared.lock().unwrap();
    c.traffic.last_error.clear();
    let mut active = HashSet::new();
    for r in conns {
        let pname = names.get(&r.pid).cloned().unwrap_or_else(|| if r.pid == 0 { "System".into() } else { "?".into() });
        let key = (pname.clone(), r.pid, r.rip.clone(), r.rport, r.proto.clone());
        active.insert(key.clone());
        let external = is_external(&r.rip);
        if let Some(e) = c.traffic.connections.get_mut(&key) {
            e.last_seen = now;
            e.status = r.status;
            e.poll_count += 1;
            continue;
        }
        let mut entry = Connection {
            process: pname.clone(),
            pid: r.pid,
            laddr: r.laddr,
            raddr_ip: r.rip.clone(),
            rport: r.rport,
            proto: r.proto,
            status: r.status,
            external,
            first_seen: now,
            last_seen: now,
            blocklist: vec![],
            poll_count: 1,
        };
        if external {
            let m = c.block_index.lookup(&r.rip);
            if !m.is_empty() {
                let mut feeds: Vec<String> = m.iter().map(|x| x.feed.clone()).collect();
                feeds.sort();
                feeds.dedup();
                entry.blocklist = feeds.clone();
                if c.traffic.blocklist_hits.insert(r.rip.clone()) {
                    hits.push((pname, r.pid, r.rip.clone(), r.rport, feeds));
                }
            }
        }
        c.traffic.connections.insert(key, entry);
    }
    c.traffic.connections.retain(|k, e| active.contains(k) || now - e.last_seen < STALE_SECS);
    c.traffic.polls += 1;
    for (p, pid, ip, port, feeds) in hits {
        let msg = format!("Traffic blocklist hit: {p} (pid={pid}) -> {ip}:{port} in {}", feeds.join(", "));
        c.event("critical", "traffic", "traffic_blacklist_hit", &ip, &msg);
    }
}

pub fn start(shared: &Shared) {
    {
        let mut c = shared.lock().unwrap();
        if c.traffic.running {
            return;
        }
        c.traffic.running = true;
        c.traffic.started_at = Some(now_secs());
        c.traffic.polls = 0;
        c.traffic.last_error.clear();
        c.event("info", "traffic", "traffic_start", "", "Traffic monitor started");
    }
    let shared = shared.clone();
    std::thread::spawn(move || {
        let mut names = process_names();
        loop {
            if !shared.lock().unwrap().traffic.running {
                break;
            }
            poll_once(&shared, &mut names);
            for _ in 0..(POLL_SECS * 10.0) as u32 {
                if !shared.lock().unwrap().traffic.running {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    });
}

pub fn stop(shared: &Shared) {
    let mut c = shared.lock().unwrap();
    if c.traffic.running {
        c.traffic.running = false;
        c.event("info", "traffic", "traffic_stop", "", "Traffic monitor stopped");
    }
}
