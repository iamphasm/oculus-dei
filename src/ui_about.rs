//! About page: what Oculus Dei is, every function with a short explanation, and credits.

use crate::model::*;
use crate::theme::*;
use crate::ui::{App, Section, Tab};
use egui::RichText;

/// (group, intro, [(function, explanation)])
const FUNCTIONS: &[(&str, &str, &[(&str, &str)])] = &[
    (
        "Scan",
        "Finds the devices on your network and what they expose.",
        &[
            ("Network ranges", "The addresses to scan, written as a range such as 192.168.1.0/24. Add one line per VLAN or subnet; if you leave it empty, your own network is scanned."),
            ("Discover networks", "Reads this computer's routing table and fills in every network it can reach."),
            ("CVE scan", "Runs Nmap's vulnerability scripts on each device. Slower, but finds known security flaws (CVEs) in the services it sees."),
            ("OS detection", "Lets Nmap guess each device's operating system. Works best with administrator rights."),
            ("NVD enrichment", "Looks up every CVE found for its severity score (CVSS), whether it is actively exploited (CISA KEV) and how likely an attack is (FIRST EPSS)."),
            ("Port profiles", "How deep each device is checked: STD (top 1000 TCP + common LAN UDP, about 25 s per device), HIGH (all IANA-assigned TCP ports), HIGH+ (IANA TCP and UDP) and DEEP (all 65,535 TCP ports + top 100 UDP, up to 10 minutes per device)."),
            ("Start / stop scan", "Starts the scan, or stops it; results found so far are kept."),
            ("Scan log", "Live progress of the scan: devices found, ports, CVEs and warnings."),
            ("Summary cards", "Devices found, devices with and without CVEs, and open ports. Click a card to filter the device table."),
            ("Device table", "Every device with its address, name, operating system, vendor, open ports, CVEs and highest score. Filter by risk or search by any word; open a row to see services and CVE details."),
            ("Device labels", "Give a device your own name; it is remembered between scans."),
            ("PDF report", "A printable report with a risk summary, the inventory per subnet, a port legend and a CVE action plan."),
            ("CSV export", "The device table as a spreadsheet file (Advanced design)."),
        ],
    ),
    (
        "Advanced design extras",
        "Shown on the Scan page when Settings > Design is set to Advanced.",
        &[
            ("Live subnet topology", "A map of the network around the gateway. Green devices have no known CVEs, red ones do; the red number is how many. Click a device to inspect it."),
            ("Host inspector", "The selected device's address, MAC, vendor, operating system, open services and CVEs."),
            ("Live console", "The scan log as a running terminal next to the map."),
            ("Options & Profile", "The scan switches, extra ranges and port profile in one drop-down."),
        ],
    ),
    (
        "Hosts",
        "Your device inventory over time.",
        &[
            ("Inventory per subnet", "Every device ever seen, grouped by network, with type, vendor, OS, ports, CVEs, and first and last seen dates."),
            ("Online / offline", "Online means the device answered in the latest scan."),
            ("IP change tracking", "A device that comes back with a new address (same MAC) keeps its history and shows its previous addresses."),
        ],
    ),
    (
        "Map",
        "Two views of how your network is built.",
        &[
            ("Topology", "Devices grouped by subnet around the gateway; devices with CVEs are red. Click one for its details."),
            ("BSI architecture check", "Rates the network against German BSI IT-Grundschutz rules (segmentation, firewall, management, SNMP, Wi-Fi, Telnet). The score is 100 minus 20 per high and 8 per medium finding, each with a recommendation. A hint, not a full audit."),
        ],
    ),
    (
        "Traffic",
        "Who this computer talks to.",
        &[
            ("Traffic monitor", "Lists which program on this computer connects to which address, refreshed every 2 seconds."),
            ("Grouped / all connections", "Grouped shows outside addresses with their programs and ports; All shows every connection, including your own network."),
            ("Blocklist matching", "Outside addresses are checked against the enabled blocklists; a match is flagged and logged."),
        ],
    ),
    (
        "Responder",
        "Runs the external Responder tool to see who could have their sign-in captured on this network. Oculus Dei launches the tool you install; it does not poison anything itself.",
        &[
            ("Responder tool", "On Linux and macOS the start scripts fetch Responder (github.com/lgandx/Responder) and the app finds it automatically. On Windows, get Responder-Windows and point to Responder.exe, run Oculus Dei as administrator and have Npcap installed."),
            ("Analyze mode", "The default: Responder only listens and reports which hosts send LLMNR, NBT-NS or mDNS name lookups that an attacker could answer. It never replies, so nothing on the network is affected."),
            ("Active poisoning", "Turn Analyze mode off to let Responder answer those lookups and capture the sign-in hashes that result. Use only on networks you are authorized to assess; this is an active attack technique."),
            ("Live console & captures", "Responder's output as it runs, a table of any captured accounts and hashes, and counts of answered or observed lookups. Captures stay in memory; Responder's own logs are in its logs folder."),
        ],
    ),
    (
        "Events",
        "Everything the tool noticed.",
        &[
            ("Alerts", "New devices, devices that changed address, and devices with CVEs. Acknowledge them one by one or all at once."),
            ("Event log", "A searchable history of scans, alerts, traffic hits and settings changes, with counts per severity."),
            ("Export", "Save the filtered log as PDF, CSV or Syslog."),
        ],
    ),
    (
        "Settings",
        "Open with Settings in the top bar.",
        &[
            ("Design", "Choose the Standard or Advanced layout. Both run in dark mode."),
            ("API keys - NVD", "Paste your free NVD API key so CVE lookups go about ten times faster. Save, test or remove it here."),
            ("Scheduler & alerts", "Scan automatically every few minutes, daily or weekly while the app is open, and choose which alerts to raise."),
            ("Blocklist feeds", "Turn on FireHOL, Spamhaus DROP and Emerging Threats lists, add your own feeds or addresses, and look up any address."),
            ("Scan history & reports", "Past scans with their results, and saved PDF reports to open or remove. \"Clear all previous scans\" wipes the results and history for a fresh start; tick the boxes to also forget the device inventory, saved reports or event log."),
            ("System check", "Shows whether Nmap is found and its version, the port lists, the known-exploited list, the CVE cache and where your data is kept."),
        ],
    ),
];

impl App {
    pub fn about_tab(&mut self, ui: &mut egui::Ui) {
        // Header
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                logo(ui, 84.0);
                ui.add_space(18.0);
                ui.vertical(|ui| {
                    ui.label(strong(APP_TITLE, 20.0));
                    ui.label(RichText::new(format!("Version {} · by IamPhasm", env!("CARGO_PKG_VERSION"))).size(13.5).color(BODY()));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("A local network inventory and vulnerability scanner. It finds the devices on networks you are allowed to assess, shows what they expose, looks up known security flaws and helps you decide what to fix first. Your scan data stays on this computer.")
                            .size(13.5)
                            .color(TEXT()),
                    );
                });
            });
        });
        ui.add_space(14.0);
        // Functions
        for (group, intro, items) in FUNCTIONS {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(strong(*group, 16.0));
                    let target = match *group {
                        "Scan" | "Advanced design extras" => Some(Tab::Scan),
                        "Hosts" => Some(Tab::Hosts),
                        "Map" => Some(Tab::Map),
                        "Traffic" => Some(Tab::Traffic),
                        "Responder" => Some(Tab::Responder),
                        "Events" => Some(Tab::Events),
                        _ => None,
                    };
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(t) = target {
                            if ui.add(small_button("Open", ACCENT())).clicked() {
                                self.tab = t;
                            }
                        } else if *group == "Settings" && ui.add(small_button("Open", ACCENT())).clicked() {
                            self.settings_open = true;
                            self.section = None;
                        }
                    });
                });
                ui.label(RichText::new(*intro).size(13.0).color(MUTED()));
                ui.add_space(8.0);
                egui::Grid::new(("about", *group)).num_columns(2).spacing([18.0, 9.0]).min_col_width(170.0).show(ui, |ui| {
                    for (name, what) in items.iter() {
                        ui.label(RichText::new(*name).font(semibold(13.5)).color(TEXT()));
                        ui.add(egui::Label::new(RichText::new(*what).size(13.0).color(BODY())).wrap());
                        ui.end_row();
                    }
                });
            });
            ui.add_space(12.0);
        }
        // Data, privacy and credits
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(strong("Data & privacy", 16.0));
            ui.add_space(4.0);
            let dir = self.shared.lock().unwrap().dir.clone();
            for line in [
                format!("Scan results, settings and your NVD key are stored only on this computer, in {}.", dir.display()),
                "Only CVE numbers are sent to the lookup services; your network addresses never are.".to_string(),
                "Only scan networks you own or are explicitly authorized to assess. Scans create traffic and can disturb fragile devices.".to_string(),
            ] {
                ui.label(RichText::new(line).size(13.0).color(BODY()));
            }
            ui.add_space(10.0);
            ui.label(strong("Built on", 16.0));
            ui.add_space(4.0);
            egui::Grid::new("about_credits").num_columns(2).spacing([18.0, 6.0]).min_col_width(170.0).show(ui, |ui| {
                for (name, what, url) in [
                    ("Nmap", "Network discovery and port scanning (installed separately).", "https://nmap.org"),
                    ("NVD", "CVSS scores. This product uses the NVD API but is not endorsed or certified by the NVD.", "https://nvd.nist.gov"),
                    ("CIRCL Vulnerability-Lookup", "CVE details and exploit references.", "https://vulnerability.circl.lu"),
                    ("CISA KEV", "Catalog of actively exploited vulnerabilities.", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
                    ("FIRST EPSS", "Exploit prediction scores.", "https://www.first.org/epss"),
                    ("FireHOL, Spamhaus, Emerging Threats", "Optional IP blocklists.", "https://iplists.firehol.org"),
                ] {
                    if ui.link(RichText::new(name).font(semibold(13.0))).on_hover_text(url).clicked() {
                        open_external(url);
                    }
                    ui.label(RichText::new(what).size(13.0).color(BODY()));
                    ui.end_row();
                }
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Where to set the NVD API key:").size(13.0).color(MUTED()));
                if ui.link(RichText::new("Settings > API keys - NVD").size(13.0)).clicked() {
                    self.settings_open = true;
                    self.section = Some(Section::ApiKeys);
                }
            });
        });
    }
}
