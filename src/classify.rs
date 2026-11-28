//! Device type detection from host name, MAC vendor, OS guess and open ports.
//! Order: host name pattern, then vendor override, then rules by priority, then "unknown".

use crate::model::Device;
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

/// (pattern, type, label)
const HOSTNAME_PATTERNS: &[(&str, &str, &str)] = &[
    (r"^pixel[-_]?\d+", "mobile", "Smartphone (Google Pixel)"),
    (r"^iphone", "mobile", "Smartphone (Apple iPhone)"),
    (r"^ipad", "tablet", "Tablet (Apple iPad)"),
    (r"^samsung", "mobile", "Smartphone (Samsung)"),
    (r"^huawei[-_]", "mobile", "Smartphone (Huawei)"),
    (r"^oneplus", "mobile", "Smartphone (OnePlus)"),
    (r"^xiaomi[-_]?\d*", "mobile", "Smartphone (Xiaomi)"),
    (r"^redmi", "mobile", "Smartphone (Redmi)"),
    (r"^macbook", "workstation", "Laptop (MacBook)"),
    (r"^imac", "workstation", "Desktop (iMac)"),
    (r"^desktop[-_]", "workstation", "Windows Workstation"),
    (r"^laptop[-_]", "workstation", "Laptop"),
    (r"^win[-_]?\d", "workstation", "Windows PC"),
    (r"^pc[-_]\w", "workstation", "PC"),
    (r"fritz\.repeater", "ap", "Wi-Fi repeater"),
    (r"^fritz", "router", "FRITZ!Box device"),
    (r"^re\d+", "ap", "Wi-Fi range extender"),
    (r"^speedport", "router", "Speedport router"),
    (r"^vodafone[-_]", "router", "Vodafone router"),
    (r"^easybox", "router", "EasyBox router"),
    (r"^router", "router", "Router"),
    (r"^gateway", "router", "Gateway"),
    (r"^ap[-_]", "ap", "Access Point"),
    (r"doorbell", "doorbell", "Smart doorbell"),
    (r"camera|cam[-_]", "camera", "IP camera"),
    (r"^cam\d", "camera", "IP camera"),
    (r"^tado", "smart_home", "Smart heating controller"),
    (r"^homematic|^hmip", "smart_home", "Smart home hub"),
    (r"^hue[-_]?bridge|^philips[-_]hue", "smart_home", "Philips Hue Bridge"),
    (r"^shelly", "smart_home", "Shelly smart switch"),
    (r"^sonos", "media", "Sonos speaker"),
    (r"^echo|alexa", "media", "Amazon Echo"),
    (r"^chromecast", "media", "Chromecast"),
    (r"^appletv|apple-tv", "media", "Apple TV"),
    (r"^firetv|fire-?tv", "media", "Fire TV"),
    (r"^smarttv|samsung-?tv|lg-?tv", "media", "Smart TV"),
    (r"^printer|hp[-_]?print|canon[-_]?print|epson[-_]?print|brother[-_]", "printer", "Printer"),
    (r"^nas|synology|qnap|truenas", "nas", "NAS"),
    (r"^proxmox|^esxi|^vmware|^xen", "vm_host", "VM host"),
    (r"^dc[-_]|^pdc|^bdc|domain-?controller", "dc", "Domain Controller"),
    (r"^firewall|^fw[-_]|^pfsense|^opnsense", "firewall", "Firewall"),
];

/// (vendor substring, type, label)
const VENDOR_OVERRIDES: &[(&str, &str, &str)] = &[
    ("avm", "router", "FRITZ!Box / AVM"),
    ("fritz", "router", "FRITZ!Box"),
    ("tado", "smart_home", "tado heating bridge"),
    ("eq-3", "smart_home", "Smart home (eQ-3)"),
    ("elv", "smart_home", "Smart home (ELV)"),
    ("lumi", "smart_home", "Aqara/Xiaomi smart home"),
    ("xiaomi", "smart_home", "Xiaomi smart home"),
    ("shelly", "smart_home", "Shelly smart switch"),
    ("allterco", "smart_home", "Shelly (Allterco)"),
    ("philips lighting", "smart_home", "Philips Hue"),
    ("signify", "smart_home", "Philips Hue (Signify)"),
    ("sonos", "media", "Sonos speaker"),
    ("apple", "apple", "Apple device"),
    ("nest labs", "smart_home", "Google Nest"),
    ("google", "media", "Google device"),
    ("ring llc", "doorbell", "Ring doorbell"),
    ("tp-link", "router", "TP-Link router/AP"),
    ("hikvision", "camera", "Hikvision IP camera"),
    ("dahua", "camera", "Dahua IP camera"),
    ("axis", "camera", "Axis IP camera"),
    ("reolink", "camera", "Reolink IP camera"),
    ("eufy", "camera", "Eufy IP camera"),
    ("lcfc", "workstation", "Laptop (Lenovo OEM)"),
    ("compal", "workstation", "Laptop (Compal OEM)"),
    ("quanta", "workstation", "Laptop (Quanta OEM)"),
    ("wistron", "workstation", "Laptop (Wistron OEM)"),
    ("pegatron", "workstation", "PC (Pegatron OEM)"),
    ("asustek", "workstation", "ASUS PC/Laptop"),
    ("dell", "workstation", "Dell PC/Laptop"),
    ("lenovo", "workstation", "Lenovo PC/Laptop"),
    ("hp inc", "workstation", "HP PC/Laptop"),
    ("hewlett packard", "workstation", "HP PC/Laptop"),
    ("acer", "workstation", "Acer PC/Laptop"),
    ("msi", "workstation", "MSI PC/Laptop"),
    ("microsoft", "workstation", "Microsoft Surface"),
    ("intel corporate", "workstation", "PC (Intel Wi-Fi chip)"),
    ("canon", "printer", "Canon printer"),
    ("epson seiko", "printer", "Epson printer"),
    ("brother", "printer", "Brother printer"),
    ("ricoh", "printer", "Ricoh printer"),
    ("kyocera", "printer", "Kyocera printer"),
    ("samsung electronics co", "mobile", "Samsung device"),
    ("synology", "nas", "Synology NAS"),
    ("qnap", "nas", "QNAP NAS"),
    ("buffalo", "nas", "Buffalo NAS"),
];

/// Vendors whose Nmap OS guesses of switch gear are thrown away.
const VENDOR_OS_SUSPICIOUS: &[(&str, &[&str])] = &[
    ("tado", &["Cisco", "HP ProCurve", "Switch"]),
    ("eq-3", &["Cisco", "HP ProCurve", "Switch"]),
    ("lumi", &["Cisco", "HP ProCurve", "Switch"]),
    ("philips lighting", &["Cisco", "HP ProCurve", "Switch"]),
    ("shelly", &["Cisco", "HP ProCurve", "Switch"]),
];

fn hostname_res() -> &'static Vec<(Regex, &'static str, &'static str)> {
    static R: OnceLock<Vec<(Regex, &'static str, &'static str)>> = OnceLock::new();
    R.get_or_init(|| {
        HOSTNAME_PATTERNS
            .iter()
            .filter_map(|(p, t, l)| Regex::new(p).ok().map(|r| (r, *t, *l)))
            .collect()
    })
}

fn any_in(hay: &str, list: &[&str]) -> bool {
    list.iter().any(|x| hay.contains(x))
}

/// Rule-based type (in priority order).
fn rule_type(v: &str, o: &str, d: &Device, s: &HashSet<String>) -> (&'static str, &'static str) {
    let has = |p: &str| s.contains(p);
    if any_in(v, &["Fortinet", "FortiGate", "Palo Alto", "pfSense", "OPNsense", "Sophos", "Checkpoint", "Check Point", "Barracuda", "SonicWall", "Cisco ASA", "Juniper SRX"])
        || any_in(o, &["pfSense", "OPNsense", "FortiOS", "PAN-OS", "ScreenOS"])
    {
        return ("firewall", "Firewall");
    }
    if any_in(v, &["Cisco", "MikroTik", "Ubiquiti", "AVM", "FRITZ", "Netgear", "TP-Link", "D-Link", "ASUS", "Linksys", "Zyxel", "Huawei", "Juniper"])
        || any_in(o, &["RouterOS", "IOS", "JunOS", "VxWorks", "OpenWrt", "DD-WRT"])
        || (has("80") && has("443") && has("22") && has("23") && d.ports.len() < 10)
    {
        return ("router", "Router");
    }
    if any_in(v, &["Cisco", "HP", "Aruba", "Juniper", "Extreme", "Brocade", "Netgear", "D-Link", "TP-Link", "Dell EMC", "Huawei"])
        && has("161")
        && d.ports.iter().any(|p| matches!(p.service.as_str(), "snmp" | "snmp-trap" | "lldp"))
    {
        return ("switch", "Switch");
    }
    if any_in(v, &["Ubiquiti", "Aruba", "Ruckus", "Aerohive", "Meraki", "Cisco AIR", "EnGenius", "Zyxel NWA"])
        || any_in(o, &["ArubaOS", "UniFi", "AireOS"])
    {
        return ("ap", "Access Point");
    }
    if has("445") && has("88") && has("389") {
        return ("dc", "Domain Controller");
    }
    if any_in(v, &["Synology", "QNAP", "Buffalo", "Seagate", "Western Digital", "NETGEAR ReadyNAS"])
        || any_in(o, &["DSM", "QTS", "TrueNAS", "FreeNAS", "NAS4Free"])
    {
        return ("nas", "NAS");
    }
    if any_in(o, &["ESXi", "vSphere", "Proxmox", "Hyper-V", "XenServer"]) || any_in(v, &["VMware", "Proxmox"]) {
        return ("vm_host", "VM host");
    }
    if any_in(o, &["Windows Server", "Ubuntu Server", "Debian", "CentOS", "Red Hat", "RHEL", "Rocky", "AlmaLinux", "FreeBSD", "ESXi", "Proxmox", "TrueNAS", "NAS"])
        || (["22", "3306", "5432", "1433", "3389", "5985", "5986", "8443", "8080", "9200"].iter().any(|p| has(p))
            && !any_in(o, &["Android", "iOS", "macOS", "Windows 10", "Windows 11"]))
    {
        return ("server", "Server");
    }
    if any_in(v, &["HP", "Hewlett-Packard", "Canon", "Epson", "Brother", "Ricoh", "Kyocera", "Lexmark", "Xerox", "Konica", "OKI", "Samsung Print", "Sharp"])
        || any_in(o, &["HP-ChaiSOE", "Epson", "Canon", "Kyocera"])
        || has("9100")
        || (has("515") && has("631"))
    {
        return ("printer", "Printer");
    }
    if (any_in(v, &["Cisco", "Polycom", "Yealink", "Snom", "Grandstream", "Avaya", "Mitel", "Gigaset"])
        && ["5060", "5061", "2000", "2001"].iter().any(|p| has(p)))
        || (any_in(o, &["VxWorks", "RTOS"]) && has("5060"))
    {
        return ("phone", "IP phone");
    }
    if any_in(o, &["Android", "iOS", "iPadOS"]) || any_in(v, &["Apple", "Samsung", "Xiaomi", "Huawei", "OnePlus"]) {
        return ("mobile", "Smartphone/tablet");
    }
    if any_in(o, &["Windows 10", "Windows 11", "Windows 7", "Windows 8", "macOS", "Mac OS X"])
        || any_in(v, &["Apple", "Dell", "HP", "Lenovo", "Acer", "Asus", "Microsoft Surface"])
    {
        return ("workstation", "Workstation");
    }
    if any_in(v, &["Hikvision", "Dahua", "Axis", "Hanwha", "Vivotek", "Bosch Security", "Pelco"])
        || any_in(o, &["Hikvision", "Dahua", "Axis ARTPEC"])
        || has("554")
    {
        return ("camera", "IP camera");
    }
    if any_in(v, &["Espressif", "Arduino", "Raspberry Pi", "Shelly", "Sonos", "Philips Hue", "Belkin", "TP-Link Tapo", "Tuya"])
        || any_in(o, &["FreeRTOS", "ThreadX", "VxWorks", "Contiki", "RIOT"])
    {
        return ("iot", "IoT device");
    }
    ("unknown", "Unknown")
}

pub fn classify(d: &mut Device) {
    let vendor = d.vendor.trim().to_string();
    let vlow = vendor.to_lowercase();
    // Drop OS guesses that contradict a clearly IoT vendor.
    for (vk, bad) in VENDOR_OS_SUSPICIOUS {
        if vlow.contains(vk) && bad.iter().any(|b| d.os.to_lowercase().contains(&b.to_lowercase())) {
            d.os = "Unknown".into();
        }
    }
    let host = d.hostname.trim().to_lowercase();
    if !host.is_empty() && host != "-" {
        let short = Regex::new(r"\.(fritz\.box|local|lan|home)$").unwrap().replace(&host, "").to_string();
        for (re, t, l) in hostname_res() {
            if re.is_match(&short) {
                d.device_type = t.to_string();
                d.device_label = l.to_string();
                return;
            }
        }
    }
    if !vlow.is_empty() && vlow != "unknown" {
        for (k, t, l) in VENDOR_OVERRIDES {
            if vlow.contains(k) {
                d.device_type = t.to_string();
                d.device_label = l.to_string();
                return;
            }
        }
    }
    let ports: HashSet<String> = d.ports.iter().map(|p| p.port.to_string()).collect();
    let os = d.os.clone();
    let (t, l) = rule_type(&vendor, &os, d, &ports);
    d.device_type = t.into();
    d.device_label = l.into();
}

/// Short glyph per device type for lists and the map.
pub fn type_glyph(t: &str) -> &'static str {
    match t {
        "router" => "RTR",
        "firewall" => "FW",
        "switch" => "SW",
        "ap" => "AP",
        "dc" => "DC",
        "server" => "SRV",
        "nas" => "NAS",
        "vm_host" => "VM",
        "printer" => "PRN",
        "phone" => "TEL",
        "mobile" | "tablet" => "MOB",
        "workstation" => "PC",
        "camera" => "CAM",
        "iot" | "smart_home" => "IOT",
        "media" => "MED",
        "doorbell" => "BEL",
        "apple" => "APL",
        _ => "?",
    }
}
