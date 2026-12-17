<div align="center">

<img src="assets/logo-dark-ui.png" alt="Oculus Dei" width="360">

# Oculus Dei

**Local network inventory and vulnerability scanner built on Nmap**

v1.4.10 by IamPhasm · Rust · egui · Windows, Linux, macOS

</div>

Oculus Dei discovers the devices on your network, finds open ports and services, and enriches them with CVE data so you can see what is exposed and what to fix first.

> [!WARNING]
> Only scan networks you own or are explicitly authorized to assess.

## Features

- **Device discovery and inventory**: Nmap-based scans with OS detection, MAC vendor lookup and automatic device-type classification.
- **CVE enrichment**: CIRCL Vulnerability-Lookup, NVD, CISA KEV (known exploited) and FIRST EPSS (exploit probability).
- **Network map** with a BSI IT-Grundschutz (NET) architecture check and score.
- **Traffic monitor**: shows which local process talks to which remote address, matched against IP blocklists (FireHOL, Spamhaus, Emerging Threats).
- **Events and alerts** for new and changed devices.
- **Scheduler** for recurring scans.
- **PDF reports**: network security report with inventory per subnet and a CVE action plan, plus an events export, with the Oculus Dei logo and colors.
- **Two layouts** (Standard and Advanced), both dark, under **Settings → Design**.
- **In-app updates**: checks GitHub for a newer release on startup and installs it with a click (see [Updates](#updates)).
- **Responder (LLMNR/NBT-NS/mDNS)**: shows which hosts could have credentials captured; passive by default (see [Responder](#responder)).

See [`changes.md`](changes.md) for the full version history.

## Requirements

- [Nmap](https://nmap.org/download.html)
- [Rust](https://rustup.rs) and a C/C++ toolchain, only if you build from source (the start scripts can install these for you)

## Install

Get the source (`git clone https://github.com/iamphasm/oculus-dei.git`, or download the ZIP from GitHub and unpack it), then run the start script for your system.

| System | Command |
|---|---|
| Windows 10/11 | double-click `start_windows.bat` |
| Linux | `bash start_linux.sh` |
| macOS | `bash start_macos.sh` |

On the first start the script:

1. Checks for Nmap and Rust and skips whatever is already installed. For anything missing it offers to install it (winget on Windows; apt, dnf, pacman or zypper on Linux; Homebrew on macOS).
2. Builds the app with `cargo build --release`. This takes a few minutes. Build output goes to `setup-last.log`.
3. Opens the app.

Later starts take a few seconds. If a prebuilt `oculus-dei(.exe)` sits next to the start script, it is used directly and nothing is built.

### Windows install and shortcuts

After the first build, the script asks whether to install the app to `%USERPROFILE%\.oculus` and add shortcuts to the Start menu and desktop.

- **Yes:** copies `oculus-dei.exe` to that folder, creates the shortcuts and starts the app. Later rebuilds update the installed copy.
- **No:** opens the build folder (`target\release`) in Explorer. Run `oculus-dei.exe` from there.

The script also asks once for administrator rights, which Nmap needs for OS detection and UDP scans. Use `--no-admin` to skip that.

### Script options

| Option | Effect |
|---|---|
| `--no-run` | prepare and build only, don't open the app (and skip the Windows install question) |
| `--no-admin` | Windows only: don't ask for administrator rights |

> [!NOTE]
> Without root or administrator rights, scans use Nmap's connect scan and skip OS detection and UDP.

### Manual build

```sh
cargo build --release
./target/release/oculus-dei
```

On Linux and macOS the binary stays in `target/release`; the scripts don't install it elsewhere.

### Running a downloaded release binary on macOS

The macOS release binaries (`oculus-dei-macos-aarch64` for Apple Silicon, `oculus-dei-macos-x86_64` for Intel) are not notarized by Apple, so Gatekeeper blocks a freshly downloaded copy. After downloading, clear the quarantine flag and run it from the folder that holds it:

```sh
xattr -d com.apple.quarantine oculus-dei-macos-aarch64   # or -x86_64 on Intel
chmod +x oculus-dei-macos-aarch64
sudo ./oculus-dei-macos-aarch64
```

Alternatively, open **System Settings → Privacy & Security** and press **Open Anyway** after the first blocked launch. `sudo` (root) lets Nmap do OS detection and UDP scans; without it, scans fall back to a TCP connect scan. If Nmap from the official installer isn't picked up, set its path under **Settings → System check** to `/Applications/nmap.app/Contents/MacOS/nmap`.

## Updates

Oculus Dei checks GitHub for a newer release when it starts. If there is one, a banner appears at the top with **Update now** and **Details**. The update is downloaded, checked against the release's `SHA256SUMS` file and installed over the running program; press **Restart now** to use it. You can check by hand, or turn the startup check off, under **Settings → Updates**. The only request sent is the one to `api.github.com`.

For maintainers: pushing a tag such as `v1.1` runs `.github/workflows/release.yml`, which builds Windows, Linux and macOS programs and attaches them with `SHA256SUMS` to the release. The file names (`oculus-dei-<os>-<arch>[.exe]`) must not change, because the updater looks for them. Raise `version` in `Cargo.toml` to match the tag.

## Responder

The **Responder** screen shows which hosts on the network send LLMNR/NBT-NS/mDNS name lookups that an attacker could answer.

> [!WARNING]
> It **defaults to Analyze mode (passive)** — it only listens and reports. Active poisoning (answering lookups to capture sign-in hashes) is opt-in, behind a confirmation, and only for networks you own or are explicitly authorized to assess.

Oculus Dei launches the [external Responder tool](https://github.com/lgandx/Responder) you install; it is not bundled and does no poisoning itself. On the Responder screen, set the path to the program (the **Detect** button looks in the usual places), choose the network interface, leave Analyze mode on, and press **Start**. Run as administrator/root, and on Windows have Npcap installed.

Responder needs administrator/root rights to bind to the privileged ports it listens on. On Windows, if Oculus Dei is not already elevated, starting Responder fails with "requires elevation" — use the **Restart as administrator** button on the Responder screen to relaunch Oculus Dei through a UAC prompt. On Linux/macOS, start Oculus Dei with `sudo`.

## NVD API key

NVD enrichment works without a key but is slow (requests are spaced 6 s apart). With a free key the spacing drops to 0.6 s.

1. Request a key at <https://nvd.nist.gov/developers/request-an-api-key>.
2. In Oculus Dei open **Settings → API keys – NVD** (or click **Set NVD API key** under the NVD enrichment switch).
3. Paste the key, press **Save key**, then **Test key**.

The `NVD_API_KEY` environment variable, when set, overrides the saved key. The key is sent only to `services.nvd.nist.gov`, in the `apiKey` header.

## Your data stays local

Scan results, settings and your NVD API key are stored only in your user folder, never in the project folder:

| System | Location |
|---|---|
| Windows | `%APPDATA%\OculusDei` |
| Linux / macOS | `~/.oculus-dei` |

Set `OCULUS_DEI_DATA` to use a different folder. The key is stored in `state.json` (field `nvd_api_key`).

## Project layout

| Path | Purpose |
|---|---|
| `src/scan.rs` | Nmap scan profiles, XML parsing, scan runner |
| `src/cve.rs` | CVE, KEV and EPSS enrichment |
| `src/classify.rs` | Device type detection |
| `src/bsi.rs` | BSI IT-Grundschutz check and score |
| `src/traffic.rs`, `src/blocklist.rs` | Traffic monitor and IP blocklists |
| `src/responder.rs`, `src/ui_responder.rs` | Responder (LLMNR/NBT-NS/mDNS) screen |
| `src/update.rs`, `src/ui_update.rs` | In-app updater |
| `src/report.rs` | PDF reports |
| `src/core.rs`, `src/model.rs` | Shared state, persistence and data types |
| `src/ui*.rs`, `src/theme.rs` | egui interface |
| `tests/data/` | Sample Nmap XML used by tests |

Run the tests with `cargo test`.

## Credits

Oculus Dei uses, but does not include, Nmap, the NVD API, CIRCL Vulnerability-Lookup, CISA KEV, FIRST EPSS and optional blocklists from FireHOL, Spamhaus and Emerging Threats, each under its own terms. This product uses the NVD API but is not endorsed or certified by the NVD.
