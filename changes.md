# Changes

All notable changes to Oculus Dei. The format is based on [Keep a Changelog](https://keepachangelog.com),
and the project uses [semantic versioning](https://semver.org).

## [1.4.12] - 2026-12-20

### Added
- **Collapsible Scan sidebar (Standard design).** A `«` button in the Scan Configuration header hides
  the sidebar and gives the results (KPI cards, scan log, devices table and CVE details) the full
  window width; a slim rail with a `»` button brings it back. Toggle it any time — before, during or
  after a scan.

## [1.4.11] - 2026-12-20

### Changed
- **Oculus Dei now asks for administrator rights once, at startup (Windows).** Nmap's OS detection
  (`-O`) and UDP scans (`-sU`), and the compiled `Responder.exe`, all need raw sockets through Npcap,
  which a non-elevated process cannot open without Windows raising a UAC/Npcap prompt. Previously that
  prompt appeared **on every host during a scan** (e.g. at the service-detection step) and, when it
  could not elevate, Nmap aborted the host — so STANDARD and HIGH scans reported "Scan failed" with no
  ports. Oculus Dei now relaunches itself elevated once when it starts (a single UAC prompt), so the
  whole session has administrator rights and nothing prompts again. This works however it is launched
  — the Start-menu shortcut included — not only through `start_windows.bat`.

### Fixed
- **A scan no longer fails or prompts per host when run without administrator rights.** If startup
  elevation is declined (or unavailable), Oculus Dei now skips `-O` and `-sU` and runs a plain TCP
  connect scan (`-sT`), which needs no administrator rights and still finds open TCP ports — with a
  single note in the log that OS detection and UDP need administrator rights. The Responder screen's
  "Restart as administrator" button is hidden once the app is already elevated.

## [1.4.10] - 2026-12-18

### Fixed
- **Responder no longer keeps scrolling and counting after it is stopped.** When a run was stopped
  (or flooded, e.g. by a burst of mDNS requests), the console kept pouring out lines and the
  Observed/Poisoned counts kept climbing even though the status read STOPPED — the reader threads
  were still draining the buffered pipe backlog. Each run now carries a generation id; the readers
  stop parsing the instant the run is stopped or a new one starts, so a stopped session can't keep
  driving the UI or bleed into the next run.

## [1.4.9] - 2026-12-18

### Fixed
- **Responder events now stream in live.** The captured/poisoned counters and the Captured
  Credentials table stayed at zero even while Responder was catching hashes, because the compiled
  `Responder.exe` (and `Responder.py`) block-buffers its output when that output is a pipe — only the
  startup banner reached us. Oculus Dei now forces unbuffered output (`PYTHONUNBUFFERED=1`, and `-u`
  for `Responder.py`), so event lines, captures and counts appear as they happen.

### Changed
- The Responder live console is taller and its lines are single-spaced, so streamed output reads as a
  console instead of being double-spaced.

## [1.4.8] - 2026-12-17

### Fixed
- **Responder no longer fails silently with "requires elevation" on Windows.** The compiled
  `Responder.exe` needs administrator rights, and an in-process launch cannot raise a UAC prompt, so
  starting it from a non-elevated Oculus Dei failed with Windows error 740 and no way to elevate.
  That case is now explained in plain language, and the Responder screen has a **Restart as
  administrator** button that relaunches Oculus Dei through a UAC prompt (on Windows).

## [1.4.7] - 2026-12-17

Fixes from macOS (Intel and Apple Silicon) testing against a target VM.

### Fixed
- **STD scans no longer come back empty.** STD passed `--top-ports 1000`, which an upstream Nmap
  7.993 bug rejects (`--top-ports should be an integer between 1 and 65535 QUITTING!`), aborting
  every STD scan. STD now relies on Nmap's default top-1000 TCP scan and DEEP's UDP pass uses
  `-sU -F` instead of `--top-ports 100`, so neither depends on the broken option.
- **A host whose scan failed is no longer shown as "Clean".** When Nmap returns nothing for a host
  (quit, timeout or error) it is now marked **Scan failed** in the devices table and the PDF
  inventory, with its own filter chip, and is kept out of the "Without CVEs" count.
- **Nmap from the official macOS installer is found automatically.** `/Applications/nmap.app/
  Contents/MacOS/nmap` is now on the search path (the installer adds nothing to `PATH`).
- **"Discover networks" works on macOS.** It read the routing table with the Linux-only `ip`
  command; it now reads attached subnets from `ifconfig`, so host-only and VM networks are found.
- **The traffic monitor works on macOS.** It ran the Linux-only `ss`; it now uses `lsof` on macOS
  to list each process's remote connections.
- **The remaining-time estimate is realistic during CVE enrichment.** Enrichment barely moves the
  overall percentage, so the estimate is now driven by the measured time per CVE and how many are
  left, instead of the near-static progress bar.
- **The PDF export is disabled while a scan runs**, so a report can no longer be generated with a
  stale header and unscored CVEs. CVE rows in the report are now ordered by risk (KEV + CVSS +
  EPSS) rather than by text, matching the in-app list.
- **The Export PDF button and the filter field stay reachable.** The devices-table header now keeps
  the exports and search on their own row and wraps the filter chips, and expanded host details are
  forced to wrap so nothing is clipped off the right edge of the vertically scrolling page.

### Notes
- The macOS release binaries are not notarized, so Gatekeeper blocks a downloaded copy. The README
  now documents clearing the quarantine flag (`xattr -d com.apple.quarantine …`) and the correct
  binary names.

## [1.4.6] - 2026-12-07

### Fixed
- **Responder no longer sends the removed `-f` option.** Current Responder (both the cross-platform
  `Responder.py` and the compiled Responder-Windows) has no `-f`/fingerprint option, so starting it
  with that flag failed with `error: no such option: -f`. The obsolete "Fingerprint hosts (-f)"
  checkbox is replaced with **"Force WPAD auth (-F)"** (`--ForceWpadAuth`) — a valid current option
  that forces NTLM/Basic auth on `wpad.dat` retrieval — and `-f` is never sent.

## [1.4.5] - 2026-12-07

### Fixed
- **Expanded host details no longer run off the right edge.** When a host was expanded, the NVD CVE
  column could spill past the window and get clipped — its scores, EPSS/KEV badges and descriptions
  were unreachable with no way to scroll to them. A long row of CVE badges was stretching each card
  wider than its column, which stopped the description from wrapping. CVE cards now keep to their
  column width and wrap their badges and text, and the ports/CVE panels stack into a single column
  on a narrow window instead of being squeezed side by side.

## [1.4.4] - 2026-12-06

### Fixed
- **The UI now fits high-DPI and scaled displays (notably on Linux).** On a display with a scale
  factor above 1 — common on Linux desktops — the window filled the screen but the fixed-width
  layout was handed too few logical points, so the tabs, status pill, KPI cards and side panels
  overflowed and overlapped. Oculus Dei now fits its zoom to the display: it presents the layout at
  a consistent logical width, zooming out on dense/scaled screens so everything stays on screen and
  scaling the whole UI up on large low-DPI screens so it isn't tiny. This replaces the earlier
  window-sizing attempts, which couldn't help because the overflow was a UI-scale problem, not a
  window-size one.
- **The NVD API key now reports when it isn't working.** A rejected or mistyped key used to fail
  silently — the scan quietly fell back to CIRCL and the key appeared to "do nothing". CVE
  enrichment now checks the key once at the start of each scan and writes the result to the
  **Events** tab: a confirmation when the key is accepted (noting whether it came from Settings or
  the `NVD_API_KEY` environment variable), or a warning naming the reason (e.g. HTTP 403) when NVD
  refuses it. NVD request errors during the scan are logged once each, and a warning summarises how
  many CVEs could not be scored (too new/reserved, rate limit or timeout), suggesting a key when
  none is set.

### Changed
- **Scan results are now ordered by risk.** In the device inventory, hosts with CVEs sort to the
  top — highest CVSS first (critical/high red, then medium) — with clean hosts underneath, instead
  of plain address order. On a host, its CVEs list highest-risk first (CISA KEV, then CVSS and EPSS),
  so the most urgent finding is always at the top.

## [1.4.3] - 2026-12-06

### Changed
- **Release workflow actions updated to the Node 24 runtime** to clear GitHub's Node 20 deprecation
  warnings during the Windows/Linux/macOS builds: `actions/checkout@v5`, `actions/upload-artifact@v7`
  and `actions/download-artifact@v8`. CI only; the program itself is unchanged from 1.4.2.

## [1.4.2] - 2026-12-06

### Fixed
- **Window was far too large on multi-monitor setups.** The 1.4.x launch logic sized the window from
  the reported monitor size, which on a multi-monitor desktop (including WSLg/RDP sessions) is the
  combined virtual screen (e.g. 4480×1600 for a 2560×1600 + 1920×1080 pair). 90% of that is wider
  than either physical screen, so the window opened oversized and spilled across both monitors, and
  the window manager's maximize button could not place it. Oculus Dei no longer computes its own
  size: it now asks the window manager to **maximize on launch**, which fits the actual screen the
  window opens on and works correctly across any resolution, HiDPI scaling or monitor layout. If a
  window manager ignores the hint, the window falls back to a centred 1280×820 that fits a 1366×768
  laptop. Screenshot captures keep their fixed size.

## [1.4.1] - 2026-12-06

### Fixed
- **Window now fills high-resolution screens.** The launch size no longer caps at 1600×1050: it
  takes ~90% of the monitor in each direction (centred, down to the 760×560 minimum), so the window
  opens large on big/high-DPI displays instead of staying small. If the monitor size can't be read
  (seen on some Wayland setups), the window now maximises instead of staying at the fallback size,
  and the content column widens so a large window isn't mostly empty margin.
- **Linux self-update no longer produces an unusable binary.** The released Linux build is now
  compiled on Ubuntu 22.04 (glibc 2.35) instead of the latest runner (glibc 2.39), whose binary
  failed to start on older distros after the updater installed and restarted it
  (`GLIBC_2.3x not found`). The download now runs on substantially more Linux systems.

### Added
- **Linux desktop shortcut.** `start_linux.sh` now adds an "Oculus Dei" launcher to the application
  menu and the desktop when run in a graphical (X11 / Wayland) session. It is created once, skips
  headless/server runs, and marks the desktop launcher trusted on GNOME.

## [1.4.0] - 2026-12-06

### Added
- **Responsive window sizing.** The window now opens sized to the screen resolution instead of a
  fixed 1320×900: on launch it fits itself to about 85% of the monitor width and 88% of its height
  (clamped to a sane range) and centres itself, so it opens comfortably on small laptops and large
  displays alike. The minimum window size is lowered to 760×560 so it fits a 1366×768 screen, and
  the Settings panel width now scales with the window rather than being a fixed 480 px.
- **Platform-specific Responder screen.** The Responder tab now matches the build it was compiled
  for. A **Windows build** shows a `WINDOWS BUILD` marker, the Responder-Windows download link, an
  "Interface IP address" field, a `Responder.exe` path hint, and hides the DHCP option (that build's
  `-d` is not DHCP). A **Linux/macOS build** shows a `LINUX / MACOS BUILD` marker, the cross-platform
  Responder download link, a "Network interface" (name, e.g. `eth0`) field, a `Responder.py` path
  hint, and keeps the `Answer DHCP (-d)` option. This makes the screen visibly match what each build
  actually drives, matching the v1.3.1 `-i`/`-I` and `-d` command differences.

## [1.3.1] - 2026-12-06

### Fixed
- **Responder on Windows**: fixed `error: no such option: -I` with the official compiled
  Responder.exe (github.com/lgandx/Responder-Windows). That build's CLI differs from the
  cross-platform `Responder.py`: it binds by local IP with `-i` (lowercase), not by interface name
  with `-I`, and has no `-I` option at all. Oculus Dei now sends `-i` to that binary and leaves its
  DHCP checkbox off for it, since that build's `-d` means something unrelated (NBT-NS domain-suffix
  answers, not DHCP) rather than silently doing something other than asked. A `Responder.py` run
  through `python`/`python3` keeps `-I`/`-d` on every OS, since that one is always the real
  cross-platform script.
- **Responder path set to a folder**: if the saved Responder path is a directory (a common slip,
  e.g. pointing at the Responder-Windows extract/`binaries` folder instead of the `.exe` inside it),
  Oculus Dei now looks inside it for `Responder.exe` / `Responder.py` / `Responder` and uses that
  instead of handing the folder to the OS, which failed on Windows with a bare "Access is denied"
  (os error 5) with no indication why. If nothing recognizable is inside, it now says so plainly
  instead of passing through the raw OS error.

## [1.3.0] - 2026-12-05

### Added
- **Responder screen (LLMNR / NBT-NS / mDNS).** Shows which hosts on the network send name lookups.
  It **defaults to Analyze mode (passive)**: it only listens and reports, and answers nothing. Active
  poisoning - which answers lookups to capture sign-in hashes - is opt-in, behind a confirmation, and is
  for networks you own or are explicitly authorized to assess. Oculus Dei launches the external Responder
  tool you install (https://github.com/lgandx/Responder); it is not bundled and does no poisoning itself.
- Refinements to the **Advanced layout**: the live network map, host inspector and console.

### Changed
- The in-app updater is carried through unchanged and keeps working alongside the new features.

## [1.2.0] - 2026-12-05

### Added
- This changelog (`changes.md`).

### Changed
- README reorganized with a fuller feature list and a pointer to the version history.

## [1.1.0] - 2026-12-01

### Added
- **In-app updates.** Oculus Dei checks GitHub Releases on startup and shows a banner when a newer
  version exists. The update downloads the release binary for your system, verifies it against the
  release's `SHA256SUMS`, installs over the running program and restarts. **Settings -> Updates** checks
  by hand and turns the startup check off. The only request sent is the one to `api.github.com`.
- **Release workflow** (`.github/workflows/release.yml`): each tag builds Windows, Linux and macOS
  (Apple silicon and Intel) programs and attaches them with `SHA256SUMS` to the release.
- **Windows install.** After the first build the start script offers to install the app to
  `%USERPROFILE%\.oculus` with Start-menu and desktop shortcuts.
- **ASCII logo banner** in the start scripts (`ascii.txt`).

### Changed
- **PDF reports** use the horizontal Oculus Dei logo and the logo's colors (cyan and navy).

## [1.0.0] - 2026-11-28

### Added
- **Device discovery and inventory** with Nmap: OS detection, MAC vendor lookup and automatic
  device-type classification.
- **CVE enrichment** from CIRCL Vulnerability-Lookup, NVD, CISA KEV (known exploited) and FIRST EPSS
  (exploit probability).
- **Network map** with a BSI IT-Grundschutz (NET) architecture check and score.
- **Traffic monitor**: which local process talks to which remote address, matched against IP blocklists
  (FireHOL, Spamhaus, Emerging Threats).
- **Events and alerts** for new and changed devices.
- **Scheduler** for interval, daily or weekly scans.
- **PDF reports**: a network security report with inventory per subnet and a CVE action plan, plus an
  events export.
- **Two layouts**, Standard and Advanced, both dark (**Settings -> Design**).
- **NVD API key** support for faster CVE lookups.
- **Clear all previous scans** with a choice of what else to forget (**Settings -> Scan history**).
- **About page** listing every screen and function.
- **Oculus Dei branding**: the eye icon and the horizontal logo.
- **One-click start scripts** for Windows, Linux and macOS that install dependencies, build and launch.
