//! Network architecture check against BSI IT-Grundschutz NET requirements.
//! Score = max(0, 100 - 20 x HIGH - 8 x MEDIUM).

use crate::model::Device;
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub struct Finding {
    pub id: &'static str,
    pub prio: &'static str,
    /// HIGH | MEDIUM | OK | INFO
    pub sev: &'static str,
    pub title: String,
    pub detail: String,
    pub fix: String,
}

pub struct ArchResult {
    pub findings: Vec<Finding>,
    pub score: i32,
    pub high: usize,
    pub medium: usize,
    pub ok: usize,
    pub segments: usize,
    pub hosts: usize,
}

fn seg(ip: &str) -> String {
    ip.split('.').take(3).collect::<Vec<_>>().join(".")
}

fn has_port(d: &Device, p: u32) -> bool {
    d.ports.iter().any(|x| x.port == p)
}

pub fn check(devs: &[Device]) -> ArchResult {
    let mut segs: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for d in devs {
        segs.entry(seg(&d.ip)).or_default().push(d);
    }
    let keys: Vec<String> = segs.keys().cloned().collect();
    let mut f = vec![];
    let fnd = |id, prio, sev, title: String, detail: String, fix: &str| Finding { id, prio, sev, title, detail, fix: fix.into() };

    if keys.len() < 2 {
        f.push(fnd("NET.1.1.A4", "MUST", "HIGH", "Network segmentation into zones is missing".into(),
            format!("All {} devices in one segment ({}.0/24). Review the separation of the internal network, DMZ and external connections.", devs.len(), keys.first().cloned().unwrap_or_default()),
            "Separate internal, DMZ and external zones with firewall controls."));
    } else {
        f.push(fnd("NET.1.1.A4", "MUST", "OK", format!("Network segmentation detected - {} segments", keys.len()),
            format!("Segments: {}", keys.iter().map(|s| format!("{s}.0/24")).collect::<Vec<_>>().join(", ")), ""));
    }
    for (s, hosts) in &segs {
        let client = hosts.iter().any(|d| d.device_type == "workstation" || d.device_type == "mobile");
        let server = hosts.iter().any(|d| ["server", "dc", "vm_host"].contains(&d.device_type.as_str()));
        if client && server {
            f.push(fnd("NET.1.1.A5", "MUST", "HIGH", format!("Client/server separation is missing ({s}.0/24)"),
                "Clients and servers share a segment. Review separation into different network segments.".into(),
                "Use a dedicated server VLAN and control access with a firewall."));
        }
    }
    for (s, hosts) in &segs {
        let t: Vec<&str> = hosts.iter().map(|d| d.device_type.as_str()).collect();
        if (t.contains(&"iot") || t.contains(&"camera") || t.contains(&"printer")) && (t.contains(&"server") || t.contains(&"dc")) {
            f.push(fnd("NET.1.1.A6", "MUST", "HIGH", format!("Mixed security levels ({s}.0/24)"),
                "IoT devices, cameras or printers share a segment with servers. Group endpoints by security requirement.".into(),
                "Place IoT devices, cameras and printers in separate VLANs and apply firewall access rules."));
        }
    }
    let has_fw = devs.iter().any(|d| d.device_type == "firewall");
    if !has_fw {
        f.push(fnd("NET.1.1.A8", "MUST", "HIGH", "No firewall detected".into(),
            "BSI NET.1.1.A8: Review whether internet traffic passes through the required firewall architecture.".into(),
            "Use a firewall and apply access controls between segments."));
    } else {
        let fws: Vec<String> = devs.iter().filter(|d| d.device_type == "firewall" || d.device_type == "router")
            .map(|d| format!("{} ({})", d.ip, d.vendor)).collect();
        f.push(fnd("NET.1.1.A8", "MUST", "OK", "Firewall/router detected".into(), format!("Detected: {}", fws.join(", ")), ""));
    }
    let mgmt: Vec<&Device> = devs.iter().filter(|d| ["switch", "router", "firewall", "ap"].contains(&d.device_type.as_str())).collect();
    let mgmt_segs: Vec<String> = { let mut v: Vec<String> = mgmt.iter().map(|d| seg(&d.ip)).collect(); v.sort(); v.dedup(); v };
    let user_segs: Vec<String> = keys.iter().filter(|s| segs[*s].iter().any(|d| d.device_type == "workstation")).cloned().collect();
    if !mgmt.is_empty() && mgmt_segs.iter().any(|s| user_segs.contains(s)) {
        f.push(fnd("NET.1.1.A21", "SHOULD", "MEDIUM", "Management devices in a user segment".into(),
            "Switches or routers share a segment with workstations. Review the need for a separate management network.".into(),
            "Use a dedicated management VLAN and restrict access to administrators."));
    } else if !mgmt.is_empty() {
        f.push(fnd("NET.1.1.A21", "SHOULD", "OK", "Management devices separated".into(),
            format!("Infrastructure in a separate segment: {}", mgmt_segs.iter().map(|s| format!("{s}.0/24")).collect::<Vec<_>>().join(", ")), ""));
    }
    let snmp: Vec<&Device> = devs.iter().filter(|d| has_port(d, 161)).collect();
    if !snmp.is_empty() {
        f.push(fnd("NET.1.2.A10", "MUST", "HIGH", format!("SNMP service exposed; version review required ({} device(s))", snmp.len()),
            format!("BSI NET.1.2.A10: Review and disable insecure SNMP versions. Hosts: {}", snmp.iter().map(|d| d.ip.as_str()).collect::<Vec<_>>().join(", ")),
            "Use SNMPv3, change default community strings and restrict access to the management VLAN."));
    }
    let aps: Vec<&Device> = devs.iter().filter(|d| d.device_type == "ap").collect();
    if !aps.is_empty() {
        if aps.iter().any(|d| user_segs.contains(&seg(&d.ip))) {
            f.push(fnd("NET.2.1.A6", "MUST", "MEDIUM", "Wireless network shares a LAN segment".into(),
                format!("BSI NET.2.1.A6: Review wireless separation between security zones. Access points: {}", aps.iter().map(|d| d.ip.as_str()).collect::<Vec<_>>().join(", ")),
                "Use a separate wireless VLAN and isolate guest access."));
        } else {
            f.push(fnd("NET.2.1.A6", "MUST", "OK", "Wireless segment separated".into(), "Access points are in a separate segment.".into(), ""));
        }
    }
    let telnet: Vec<&Device> = devs.iter().filter(|d| has_port(d, 23)).collect();
    if !telnet.is_empty() {
        f.push(fnd("NET.3.1.A4", "MUST", "HIGH", "Telnet exposed - insecure administration".into(),
            format!("BSI NET.3.1.A4: Secure administrative access. Telnet exposed on: {}", telnet.iter().map(|d| d.ip.as_str()).collect::<Vec<_>>().join(", ")),
            "Disable Telnet and use SSH."));
    }
    if has_fw {
        f.push(fnd("NET.3.2.A2", "MUST", "INFO", "Firewall rules - manual review required".into(),
            "BSI NET.3.2.A2: Review firewall coverage and rules manually.".into(),
            "Apply deny by default, document rules and review them regularly."));
    }
    let high = f.iter().filter(|x| x.sev == "HIGH").count();
    let medium = f.iter().filter(|x| x.sev == "MEDIUM").count();
    let ok = f.iter().filter(|x| x.sev == "OK").count();
    let order = |s: &str| match s { "HIGH" => 0, "MEDIUM" => 1, "OK" => 2, _ => 3 };
    f.sort_by_key(|x| order(x.sev));
    ArchResult {
        score: (100 - high as i32 * 20 - medium as i32 * 8).max(0),
        findings: f,
        high,
        medium,
        ok,
        segments: keys.len(),
        hosts: devs.len(),
    }
}
