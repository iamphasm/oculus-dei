//! IP blocklists: feed parsing, the lookup index and feed downloads.

use crate::core::Shared;
use crate::model::*;
use std::collections::HashMap;
use std::net::Ipv4Addr;

pub fn seed_default_feeds(feeds: &mut Vec<Feed>) {
    let defaults = [
        ("FireHOL Level 1", "https://iplists.firehol.org/files/firehol_level1.netset", "netset"),
        ("Spamhaus DROP", "https://www.spamhaus.org/drop/drop.txt", "spamhaus"),
        (
            "Emerging Threats Compromised",
            "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
            "plain",
        ),
    ];
    for (name, url, fmt) in defaults {
        if !feeds.iter().any(|f| f.name == name) {
            let id = feeds.iter().map(|f| f.id).max().unwrap_or(0) + 1;
            feeds.push(Feed {
                id,
                name: name.into(),
                url: url.into(),
                format: fmt.into(),
                enabled: false,
                is_custom: false,
                ..Default::default()
            });
        }
    }
}

pub fn parse_ipv4(s: &str) -> Option<u32> {
    s.trim().parse::<Ipv4Addr>().ok().map(u32::from)
}

/// Parse "a.b.c.d" or "a.b.c.d/n" into (network, prefix).
pub fn parse_cidr(s: &str) -> Option<(u32, u8)> {
    let s = s.trim();
    if let Some((ip, p)) = s.split_once('/') {
        let ip = parse_ipv4(ip)?;
        let p: u8 = p.trim().parse().ok()?;
        if p > 32 {
            return None;
        }
        let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
        Some((ip & mask, p))
    } else {
        Some((parse_ipv4(s)?, 32))
    }
}

pub fn cidr_contains(net: u32, prefix: u8, ip: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    (ip & mask) == net
}

/// Entries of one feed payload (IP or CIDR strings), deduplicated in order.
pub fn parse_body(text: &str, fmt: &str) -> Vec<String> {
    let ip_re = regex::Regex::new(r"^(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?$").unwrap();
    let cidr_re = regex::Regex::new(r"(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)").unwrap();
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let found = match fmt {
            "netset" | "plain" => {
                let first = line.split_whitespace().next().unwrap_or(line);
                if ip_re.is_match(first) { Some(first.to_string()) } else { None }
            }
            _ => cidr_re.captures(line).map(|c| c[1].to_string()),
        };
        if let Some(e) = found {
            if parse_cidr(&e).is_some() && seen.insert(e.clone()) {
                out.push(e);
            }
        }
    }
    out
}

#[derive(Default, Clone)]
pub struct BlockIndex {
    exact: HashMap<u32, Vec<(String, String)>>,
    nets: Vec<(u32, u8, String, String)>,
}

#[derive(Clone, Debug)]
pub struct BlockMatch {
    pub entry: String,
    pub kind: &'static str,
    pub feed: String,
}

impl BlockIndex {
    pub fn add(&mut self, entry: &str, feed: &str) {
        if let Some((net, p)) = parse_cidr(entry) {
            if p == 32 {
                self.exact.entry(net).or_default().push((entry.to_string(), feed.to_string()));
            } else {
                self.nets.push((net, p, entry.to_string(), feed.to_string()));
            }
        }
    }

    pub fn len(&self) -> usize {
        self.exact.values().map(|v| v.len()).sum::<usize>() + self.nets.len()
    }

    pub fn lookup(&self, ip: &str) -> Vec<BlockMatch> {
        let Some(a) = parse_ipv4(ip) else { return vec![] };
        let mut out = Vec::new();
        if let Some(v) = self.exact.get(&a) {
            for (e, f) in v {
                out.push(BlockMatch { entry: e.clone(), kind: "exact", feed: f.clone() });
            }
        }
        for (net, p, e, f) in &self.nets {
            if cidr_contains(*net, *p, a) {
                out.push(BlockMatch { entry: e.clone(), kind: "cidr", feed: f.clone() });
            }
        }
        out
    }
}

/// Download one feed and store its entries. Runs on a background thread.
pub fn update_feed(shared: &Shared, feed_id: u32) {
    let (url, fmt, name, dir) = {
        let c = shared.lock().unwrap();
        let Some(f) = c.feeds.iter().find(|f| f.id == feed_id) else { return };
        (f.url.clone(), f.format.clone(), f.name.clone(), c.dir.clone())
    };
    let res = ureq::get(&url)
        .set("User-Agent", &format!("{USER_AGENT} blocklist-updater"))
        .timeout(std::time::Duration::from_secs(20))
        .call()
        .map_err(|e| e.to_string())
        .and_then(|r| r.into_string().map_err(|e| e.to_string()));
    let mut c = shared.lock().unwrap();
    match res {
        Ok(body) => {
            let entries = parse_body(&body, &fmt);
            let path = dir.join("blocklists").join(format!("feed_{feed_id}.txt"));
            let _ = std::fs::write(&path, entries.join("\n"));
            if let Some(f) = c.feeds.iter_mut().find(|f| f.id == feed_id) {
                f.last_updated = now_iso();
                f.entry_count = entries.len();
                f.last_error.clear();
            }
            c.rebuild_block_index();
            let msg = format!("Blocklist '{name}' updated: {} entries", entries.len());
            c.event("info", "system", "blacklist_update", "", &msg);
        }
        Err(e) => {
            let err: String = e.chars().take(200).collect();
            if let Some(f) = c.feeds.iter_mut().find(|f| f.id == feed_id) {
                f.last_error = err.clone();
            }
            let msg = format!("Blocklist update failed ({name}): {err}");
            c.event("error", "system", "blacklist_update_error", "", &msg);
        }
    }
    c.dirty = true;
}
