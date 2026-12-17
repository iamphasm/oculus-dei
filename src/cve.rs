//! CVE enrichment: CIRCL Vulnerability-Lookup, CIRCL legacy and NVD (with your API key),
//! plus CISA KEV (known exploited) and FIRST EPSS (exploit probability).

use crate::core::Shared;
use crate::model::*;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
pub const KEV_URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const EPSS_URL: &str = "https://api.first.org/data/v1/epss";
pub const KEV_REFRESH_SECS: i64 = 24 * 60 * 60;
pub const EPSS_BATCH: usize = 80;
/// NVD's published limits: 5 requests per 30 s without a key, 50 per 30 s with one.
pub const NVD_GAP_NO_KEY: Duration = Duration::from_millis(6000);
pub const NVD_GAP_WITH_KEY: Duration = Duration::from_millis(600);

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().user_agent(USER_AGENT).build()
}

fn get_json(url: &str, timeout_s: u64, headers: &[(&str, &str)]) -> Result<Value, String> {
    let mut req = agent().get(url).timeout(Duration::from_secs(timeout_s));
    for (k, v) in headers {
        req = req.set(k, v);
    }
    match req.call() {
        Ok(r) => r.into_json::<Value>().map_err(|e| e.to_string()),
        Err(ureq::Error::Status(code, _)) => Err(format!("HTTP {code}")),
        Err(e) => Err(e.to_string()),
    }
}

pub fn severity_from_score(score: f32) -> &'static str {
    if score >= 9.0 {
        "CRITICAL"
    } else if score >= 7.0 {
        "HIGH"
    } else if score >= 4.0 {
        "MEDIUM"
    } else if score > 0.0 {
        "LOW"
    } else {
        "UNKNOWN"
    }
}

fn num(v: &Value) -> Option<f32> {
    match v {
        Value::Number(n) => n.as_f64().map(|x| x as f32),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn s(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

fn short(t: &str) -> String {
    t.chars().take(200).collect()
}

pub fn exploit_refs(refs: &Value) -> Vec<ExploitRef> {
    let mut out = Vec::new();
    let Some(arr) = refs.as_array() else { return out };
    for r in arr {
        let url = if let Some(u) = r.as_str() { u.to_string() } else { s(&r["url"]) };
        if url.is_empty() {
            continue;
        }
        let low = url.to_lowercase();
        let label = if low.contains("exploit-db.com") {
            "ExploitDB"
        } else if low.contains("metasploit") || low.contains("rapid7.com/db") {
            "Metasploit"
        } else if low.contains("packetstorm") {
            "PacketStorm"
        } else if low.contains("0day") {
            "0day"
        } else if low.contains("github.com") && ["exploit", "poc", "metasploit", "0day", "cve-"].iter().any(|k| low.contains(k)) {
            "GitHub PoC"
        } else {
            continue;
        };
        out.push(ExploitRef { label: label.into(), url });
    }
    out
}

/// Read NVD 2.0 style `cve` object (metrics.cvssMetricV31/V30/V2, descriptions).
fn read_nvd_cve(id: &str, cve: &Value, source: &str) -> CveInfo {
    let mut info = CveInfo { id: id.into(), severity: "UNKNOWN".into(), source: source.into(), ..Default::default() };
    for mk in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
        if let Some(m) = cve["metrics"][mk].as_array().and_then(|a| a.first()) {
            let d = &m["cvssData"];
            info.score = num(&d["baseScore"]);
            let sev = s(&d["baseSeverity"]);
            let sev = if sev.is_empty() { s(&m["baseSeverity"]) } else { sev };
            if !sev.is_empty() {
                info.severity = sev.to_uppercase();
            }
            info.vector = s(&d["vectorString"]);
            break;
        }
    }
    if let Some(ds) = cve["descriptions"].as_array() {
        if let Some(d) = ds.iter().find(|d| s(&d["lang"]).to_lowercase().starts_with("en")) {
            info.description = short(&s(&d["value"]));
        }
    }
    info.exploits = exploit_refs(&cve["references"]);
    info
}

fn finish(mut info: CveInfo) -> CveInfo {
    if info.severity == "UNKNOWN" || info.severity.is_empty() {
        if let Some(sc) = info.score {
            info.severity = severity_from_score(sc).into();
        } else {
            info.severity = "UNKNOWN".into();
        }
    }
    info
}

/// vulnerability.circl.lu (MITRE cvelistv5, legacy flat or NVD-nested shapes).
pub fn fetch_circl_vl(id: &str) -> Option<CveInfo> {
    for url in [
        format!("https://vulnerability.circl.lu/api/vulnerability/{id}"),
        format!("https://vulnerability.circl.lu/api/cve/{id}"),
    ] {
        let Ok(data) = get_json(&url, 6, &[]) else { continue };
        if !data.is_object() {
            continue;
        }
        let mut info = CveInfo { id: id.into(), severity: "UNKNOWN".into(), source: "CIRCL-VL".into(), ..Default::default() };
        let cna = &data["containers"]["cna"];
        if cna.is_object() {
            if let Some(ds) = cna["descriptions"].as_array() {
                if let Some(d) = ds.iter().find(|d| s(&d["lang"]).to_lowercase().starts_with("en")) {
                    info.description = short(&s(&d["value"]));
                }
            }
            'outer: for m in cna["metrics"].as_array().cloned().unwrap_or_default() {
                for key in ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2"] {
                    if m[key].is_object() {
                        let c = &m[key];
                        info.score = num(&c["baseScore"]).or_else(|| num(&c["score"]));
                        let sev = s(&c["baseSeverity"]).to_uppercase();
                        if !sev.is_empty() {
                            info.severity = sev;
                        }
                        info.vector = s(&c["vectorString"]);
                        if info.score.is_some() {
                            break 'outer;
                        }
                    }
                }
            }
            info.exploits.extend(exploit_refs(&cna["references"]));
        }
        // Newer records keep the CVSS score in an ADP container (e.g. CISA-ADP) instead of the CNA one.
        if info.score.is_none() {
            'adp: for adp in data["containers"]["adp"].as_array().cloned().unwrap_or_default() {
                for m in adp["metrics"].as_array().cloned().unwrap_or_default() {
                    for key in ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2"] {
                        if m[key].is_object() {
                            if let Some(sc) = num(&m[key]["baseScore"]) {
                                info.score = Some(sc);
                                let sev = s(&m[key]["baseSeverity"]).to_uppercase();
                                if !sev.is_empty() {
                                    info.severity = sev;
                                }
                                info.vector = s(&m[key]["vectorString"]);
                                break 'adp;
                            }
                        }
                    }
                }
            }
        }
        if info.score.is_none() {
            if info.description.is_empty() {
                let d = s(&data["summary"]);
                info.description = short(if d.is_empty() { data["Description"].as_str().unwrap_or("") } else { &d });
            }
            if data["cvss3"].is_object() {
                info.score = num(&data["cvss3"]["baseScore"]).or_else(|| num(&data["cvss3"]["score"]));
                let sev = s(&data["cvss3"]["baseSeverity"]).to_uppercase();
                if !sev.is_empty() {
                    info.severity = sev;
                }
                info.vector = s(&data["cvss3"]["vectorString"]);
            } else if let Some(sc) = num(&data["cvss3"]) {
                info.score = Some(sc);
            }
            if info.score.is_none() {
                if let Some(sc) = num(&data["cvss"]) {
                    info.score = Some(sc);
                    info.vector = s(&data["cvss-vector"]);
                }
            }
        }
        if info.score.is_none() && data["cve"].is_object() {
            let n = read_nvd_cve(id, &data["cve"], "CIRCL-VL");
            if info.description.is_empty() {
                info.description = n.description;
            }
            info.score = n.score;
            info.severity = n.severity;
            info.vector = n.vector;
        }
        info.exploits.extend(exploit_refs(&data["references"]));
        if info.score.is_none() && info.description.is_empty() {
            continue;
        }
        return Some(finish(info));
    }
    None
}

/// cve.circl.lu legacy API.
pub fn fetch_circl_legacy(id: &str) -> Option<CveInfo> {
    let data = get_json(&format!("https://cve.circl.lu/api/cve/{id}"), 6, &[]).ok()?;
    if !data.is_object() {
        return None;
    }
    let mut info = CveInfo { id: id.into(), severity: "UNKNOWN".into(), source: "CIRCL".into(), ..Default::default() };
    let d = s(&data["summary"]);
    info.description = short(if d.is_empty() { data["Description"].as_str().unwrap_or("") } else { &d });
    if data["cvss3"].is_object() {
        info.score = num(&data["cvss3"]["score"]).or_else(|| num(&data["cvss3"]["baseScore"]));
        let sev = s(&data["cvss3"]["baseSeverity"]).to_uppercase();
        if !sev.is_empty() {
            info.severity = sev;
        }
        info.vector = s(&data["cvss3"]["vectorString"]);
    } else if let Some(sc) = num(&data["cvss3"]) {
        info.score = Some(sc);
    }
    if info.score.is_none() {
        if let Some(sc) = num(&data["cvss"]) {
            info.score = Some(sc);
            info.vector = s(&data["cvss-vector"]);
        }
    }
    if info.score.is_none() && info.description.is_empty() {
        return None;
    }
    info.exploits = exploit_refs(&data["references"]);
    Some(finish(info))
}

/// NVD CVE API 2.0. The key (when set) goes in the `apiKey` request header.
pub fn fetch_nvd(id: &str, key: Option<&str>) -> Result<Option<CveInfo>, String> {
    let url = format!("{NVD_URL}?cveId={id}");
    let headers: Vec<(&str, &str)> = match key {
        Some(k) => vec![("apiKey", k)],
        None => vec![],
    };
    let data = get_json(&url, 10, &headers)?;
    let Some(v) = data["vulnerabilities"].as_array().and_then(|a| a.first()) else { return Ok(None) };
    Ok(Some(finish(read_nvd_cve(id, &v["cve"], "NVD"))))
}

/// Check an NVD key: one request with it. Returns a plain-language result.
pub fn test_nvd_key(key: &str) -> Result<String, String> {
    let url = format!("{NVD_URL}?cveId=CVE-2021-44228");
    let r = agent().get(&url).set("apiKey", key.trim()).timeout(Duration::from_secs(15)).call();
    match r {
        Ok(resp) => {
            let v: Value = resp.into_json().map_err(|e| e.to_string())?;
            let total = v["totalResults"].as_u64().unwrap_or(0);
            Ok(format!("Key accepted by NVD (test lookup returned {total} result)."))
        }
        Err(ureq::Error::Status(403, _)) | Err(ureq::Error::Status(401, _)) => {
            Err("NVD refused the key (HTTP 403). Check that it was copied completely and is activated.".into())
        }
        Err(ureq::Error::Status(404, _)) => Err("NVD answered 404: the key is probably invalid.".into()),
        Err(ureq::Error::Status(c, _)) => Err(format!("NVD answered HTTP {c}.")),
        Err(e) => Err(format!("Could not reach NVD: {e}")),
    }
}

/// Keeps NVD requests within its rate limit across threads.
pub struct NvdPacer {
    last: Option<Instant>,
}

impl NvdPacer {
    pub fn new() -> Self {
        NvdPacer { last: None }
    }
    pub fn wait(&mut self, has_key: bool, cancel: &AtomicBool) {
        let gap = if has_key { NVD_GAP_WITH_KEY } else { NVD_GAP_NO_KEY };
        if let Some(l) = self.last {
            while l.elapsed() < gap && !cancel.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        self.last = Some(Instant::now());
    }
}

/// Time one CVE may take in the lookup services (each CVE's lookup thread is joined
/// with a 12 s timeout). The NVD pacing wait added here doesn't count against it.
pub const CVE_BUDGET: Duration = Duration::from_secs(12);

/// Source chain for one CVE: CIRCL-VL, CIRCL, then NVD.
/// With a key and "prefer NVD", NVD is asked first. Sources stop once 12 s are spent.
/// Any NVD error (bad key, rate limit, unreachable) is written to `nvd_err` so the
/// caller can surface it in the events log instead of failing over to CIRCL silently.
pub fn fetch_cve(id: &str, key: Option<&str>, prefer_nvd: bool, pacer: &mut NvdPacer, cancel: &AtomicBool, nvd_err: &mut Option<String>) -> CveInfo {
    let mut spent = Duration::ZERO;
    let mut timed = |f: &mut dyn FnMut() -> Option<CveInfo>, spent: &mut Duration| -> Option<CveInfo> {
        if *spent >= CVE_BUDGET || cancel.load(Ordering::Relaxed) {
            return None;
        }
        let t = Instant::now();
        let r = f();
        *spent += t.elapsed();
        r.filter(|d| d.score.is_some())
    };
    let nvd_first = key.is_some() && prefer_nvd;
    let mut nvd = |pacer: &mut NvdPacer| -> Option<CveInfo> {
        pacer.wait(key.is_some(), cancel);
        match fetch_nvd(id, key) {
            Ok(v) => v,
            Err(e) => {
                *nvd_err = Some(e);
                None
            }
        }
    };
    if nvd_first {
        if let Some(d) = timed(&mut || nvd(pacer), &mut spent) {
            return d;
        }
    }
    if let Some(d) = timed(&mut || fetch_circl_vl(id), &mut spent) {
        return d;
    }
    if let Some(d) = timed(&mut || fetch_circl_legacy(id), &mut spent) {
        return d;
    }
    if !nvd_first {
        if let Some(d) = timed(&mut || nvd(pacer), &mut spent) {
            return d;
        }
    }
    let over = spent >= CVE_BUDGET;
    CveInfo {
        id: id.into(),
        score: None,
        severity: "UNKNOWN".into(),
        description: if over {
            "NVD data unavailable (rate limit or timeout)".into()
        } else {
            "No public CVE data found (possibly too new, reserved or withdrawn)".into()
        },
        source: if over { "timeout".into() } else { "none".into() },
        ..Default::default()
    }
}

/// Download the CISA KEV catalog when it is older than a day (or `force`).
pub fn kev_refresh(shared: &Shared, force: bool) -> Option<usize> {
    {
        let c = shared.lock().unwrap();
        if !force && !c.kev.is_empty() {
            if let Some(t) = &c.kev_updated {
                if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S") {
                    let age = chrono::Local::now().naive_local() - dt;
                    if age.num_seconds() < KEV_REFRESH_SECS {
                        return None;
                    }
                }
            }
        }
    }
    let data = get_json(KEV_URL, 20, &[]).ok()?;
    let vulns = data["vulnerabilities"].as_array()?;
    let mut map = HashMap::new();
    for v in vulns {
        let id = s(&v["cveID"]);
        if id.is_empty() {
            continue;
        }
        map.insert(
            id,
            KevEntry {
                vendor: s(&v["vendorProject"]),
                product: s(&v["product"]),
                date_added: s(&v["dateAdded"]),
                required_action: s(&v["requiredAction"]),
            },
        );
    }
    let n = map.len();
    let mut c = shared.lock().unwrap();
    c.kev = map;
    c.kev_updated = Some(now_iso());
    c.cache_dirty = true;
    c.dirty = true;
    Some(n)
}

/// EPSS scores in batches of 80. cve -> (score, percentile)
pub fn epss_batch(ids: &[String]) -> HashMap<String, (f32, f32)> {
    let mut out = HashMap::new();
    for chunk in ids.chunks(EPSS_BATCH) {
        let url = format!("{EPSS_URL}?cve={}", chunk.join(","));
        if let Ok(v) = get_json(&url, 10, &[]) {
            for row in v["data"].as_array().cloned().unwrap_or_default() {
                let id = s(&row["cve"]);
                if let (Some(e), Some(p)) = (num(&row["epss"]), num(&row["percentile"])) {
                    out.insert(id, (e, p));
                }
            }
        }
    }
    out
}

/// Enrich every CVE found on the devices; updates progress 85..98 and the log.
pub fn enrich(shared: &Shared, devices: &mut [Device], cancel: Arc<AtomicBool>) {
    let mut all: Vec<String> = devices.iter().flat_map(|d| d.cves.iter().cloned()).collect();
    all.sort();
    all.dedup();
    if all.is_empty() {
        return;
    }
    let (key, prefer, from_env) = {
        let mut c = shared.lock().unwrap();
        c.scan.status = format!("CVE enrichment: {} CVE(s)...", all.len());
        c.scan.progress = 85;
        c.scan.cve_total = all.len();
        c.scan.cve_done = 0;
        c.scan.cve_started_at = Some(now_secs());
        let key = c.nvd_key();
        let from_env = c.nvd_key_from_env();
        let msg = format!(
            "─── CVE ENRICHMENT: {} CVEs (CIRCL + NVD + KEV + EPSS) · NVD key: {} ───",
            all.len(),
            if key.is_some() { "set" } else { "not set (slow NVD rate limit)" }
        );
        c.log(msg, LogCls::Batch);
        (key, c.settings.prefer_nvd_with_key, from_env)
    };
    // Preflight the NVD key once so a bad/rejected key is visible in the Events tab instead of
    // silently falling back to CIRCL for the whole scan.
    if let Some(k) = key.as_deref() {
        let src = if from_env { "NVD_API_KEY env" } else { "settings" };
        match test_nvd_key(k) {
            Ok(m) => {
                shared.lock().unwrap().log(format!("  NVD key check ({src}): {m}"), LogCls::Info);
            }
            Err(e) => {
                shared.lock().unwrap().event(
                    "warn",
                    "scan",
                    "nvd",
                    "",
                    &format!("NVD key check failed ({src}): {e} NVD results will be skipped; falling back to CIRCL."),
                );
            }
        }
    }
    if let Some(n) = kev_refresh(shared, false) {
        shared.lock().unwrap().log(format!("  KEV catalog updated: {n} actively exploited CVEs"), LogCls::Info);
    }
    shared
        .lock()
        .unwrap()
        .log(format!("  EPSS enrichment running (batch request for {} CVEs)...", all.len()), LogCls::Info);
    let epss = epss_batch(&all);
    let slot = {
        let mut c = shared.lock().unwrap();
        c.log(format!("  EPSS: {} CVEs with exploitation probability", epss.len()), LogCls::Info);
        c.log(format!("  CVE scan 0/{}  0%", all.len()), LogCls::Info)
    };
    let mut pacer = NvdPacer::new();
    let mut results: HashMap<String, CveInfo> = HashMap::new();
    let mut sources: std::collections::BTreeMap<String, usize> = Default::default();
    // Distinct NVD errors seen during the run, each logged to Events once.
    let mut nvd_errors: std::collections::BTreeSet<String> = Default::default();
    let (mut kev_hits, mut exploit_hits) = (0, 0);
    let total = all.len();
    for (i, id) in all.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let cached = shared.lock().unwrap().cve_cache.get(id).cloned().filter(|c| c.score.is_some());
        let mut info = match cached {
            Some(mut c) => {
                c.source = "cache".into();
                c
            }
            None => {
                let mut nvd_err = None;
                let d = fetch_cve(id, key.as_deref(), prefer, &mut pacer, &cancel, &mut nvd_err);
                if let Some(e) = nvd_err {
                    if nvd_errors.insert(e.clone()) {
                        shared.lock().unwrap().event("warn", "scan", "nvd", "", &format!("NVD request failed: {e} (first seen at {id})"));
                    }
                }
                d
            }
        };
        {
            let c = shared.lock().unwrap();
            if let Some(k) = c.kev.get(id) {
                info.kev = true;
                info.kev_date_added = k.date_added.clone();
                info.kev_action = k.required_action.clone();
            } else {
                info.kev = false;
            }
        }
        if let Some((e, p)) = epss.get(id) {
            info.epss_score = Some(*e);
            info.epss_percentile = Some(*p);
        }
        if info.kev {
            kev_hits += 1;
        }
        if !info.exploits.is_empty() {
            exploit_hits += 1;
        }
        *sources.entry(info.source.clone()).or_default() += 1;
        {
            let mut c = shared.lock().unwrap();
            if info.score.is_some() {
                let mut stored = info.clone();
                if stored.source == "cache" {
                    if let Some(old) = c.cve_cache.get(id) {
                        stored.source = old.source.clone();
                    }
                }
                c.cve_cache.insert(id.clone(), stored);
                c.cache_dirty = true;
            }
            let n = i + 1;
            let pct = n * 100 / total.max(1);
            c.scan.progress = (85 + n * 13 / total.max(1)) as u32;
            c.scan.cve_done = n;
            c.scan.status = format!("CVE {n}/{total}: {id} [{}]{}", info.source, if info.kev { " KEV" } else { "" });
            c.log_update(slot, format!("  CVE scan {n}/{total}  {pct}%"), LogCls::Info);
        }
        results.insert(id.clone(), info);
        std::thread::sleep(Duration::from_millis(200));
    }
    let summary: Vec<String> = sources.iter().map(|(k, v)| format!("{k}={v}")).collect();
    shared.lock().unwrap().log(
        format!(
            "─── CVE enrichment complete: {} enriched ({}) · KEV={kev_hits} · Exploits={exploit_hits} ───",
            results.len(),
            summary.join(", ")
        ),
        LogCls::Batch,
    );
    // Surface unresolved CVEs (rate limit / timeout / no public data) as a warning event.
    let unresolved = sources.get("timeout").copied().unwrap_or(0) + sources.get("none").copied().unwrap_or(0);
    if unresolved > 0 {
        let hint = if key.is_none() {
            " Add an NVD API key in Settings to raise the rate limit."
        } else {
            ""
        };
        shared.lock().unwrap().event(
            "warn",
            "scan",
            "cve",
            "",
            &format!("{unresolved} of {total} CVE(s) could not be scored (too new/reserved, rate limit or timeout).{hint}"),
        );
    }
    for d in devices.iter_mut() {
        d.cve_details = d.cves.iter().filter_map(|c| results.get(c).cloned()).collect();
        d.cve_details.sort_by(|a, b| b.priority().partial_cmp(&a.priority()).unwrap_or(std::cmp::Ordering::Equal));
    }
}
