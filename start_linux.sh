#!/usr/bin/env bash
# ============================================================================
#  Oculus Dei - one-click start for Linux
#  First start: offers to install Nmap, Rust and the build tools, then builds
#  the app (a few minutes). Every later start opens the app in a few seconds.
#  Run it by double-clicking (choose "Run in terminal") or:  bash start_linux.sh
#  Options:  --no-run   prepare and build only, don't open the app
# ============================================================================
set -u
cd "$(dirname "$(readlink -f "$0")")" || exit 1
LOG="$PWD/setup-last.log"
NO_RUN=""
for a in "$@"; do [ "$a" = "--no-run" ] && NO_RUN=1; done

ask() {
    local reply
    read -r -p "  $1 [Y/n] " reply
    case "$reply" in [nN]*) return 1 ;; *) return 0 ;; esac
}
pause() { read -r -p "  Press Enter to close..." _; }

# Add an "Oculus Dei" launcher to the application menu and the desktop, but only in a graphical
# (X11 / Wayland) session and only once - so a headless/server run never creates desktop files and
# later starts don't nag. $EXE must already point at the built program.
create_shortcut() {
    { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; } || return 0
    [ -x "$EXE" ] || return 0
    local apps="$HOME/.local/share/applications"
    local entry="$apps/oculus-dei.desktop"
    [ -f "$entry" ] && return 0

    local icon="$EXE"
    if [ -f "$PWD/assets/icon.png" ]; then
        mkdir -p "$HOME/.local/share/icons" 2>/dev/null
        cp -f "$PWD/assets/icon.png" "$HOME/.local/share/icons/oculus-dei.png" 2>/dev/null \
            && icon="$HOME/.local/share/icons/oculus-dei.png"
    fi

    mkdir -p "$apps" 2>/dev/null || return 0
    cat > "$entry" <<EOF
[Desktop Entry]
Type=Application
Name=Oculus Dei
Comment=Network Assessment Tool
Exec="$EXE"
Icon=$icon
Terminal=false
Categories=Network;Security;System;
StartupNotify=true
EOF
    chmod +x "$entry" 2>/dev/null

    local desk=""
    command -v xdg-user-dir >/dev/null 2>&1 && desk="$(xdg-user-dir DESKTOP 2>/dev/null)"
    [ -z "$desk" ] && desk="$HOME/Desktop"
    if [ -d "$desk" ]; then
        cp -f "$entry" "$desk/oculus-dei.desktop" 2>/dev/null
        chmod +x "$desk/oculus-dei.desktop" 2>/dev/null
        # GNOME marks launchers "untrusted" until this metadata is set.
        command -v gio >/dev/null 2>&1 && gio set "$desk/oculus-dei.desktop" metadata::trusted true 2>/dev/null
        echo "  Added an Oculus Dei shortcut to your desktop and app menu."
    else
        echo "  Added an Oculus Dei shortcut to your app menu."
    fi
}

echo
if [ -f ascii.txt ]; then
    tr -d '\r' < ascii.txt
    echo
    echo "   Network Assesment Tool"
else
    echo "  =============================================="
    echo "   Oculus Dei - Network Assesment Tool"
    echo "  =============================================="
fi
echo

# ---- Package manager ----
SUDO=""
[ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1 && SUDO="sudo"
PM=""
if command -v apt-get >/dev/null 2>&1; then
    PM="apt"
    install_pkgs() { $SUDO apt-get update && $SUDO apt-get install -y "$@"; }
    BUILD_PKGS="build-essential pkg-config curl libxkbcommon-dev libgl1-mesa-dev libegl1-mesa-dev libwayland-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev"
elif command -v dnf >/dev/null 2>&1; then
    PM="dnf"
    install_pkgs() { $SUDO dnf install -y "$@"; }
    BUILD_PKGS="gcc gcc-c++ make pkgconf-pkg-config curl libxkbcommon-devel mesa-libGL-devel mesa-libEGL-devel wayland-devel libX11-devel libXcursor-devel libXrandr-devel libXi-devel"
elif command -v pacman >/dev/null 2>&1; then
    PM="pacman"
    install_pkgs() { $SUDO pacman -S --needed --noconfirm "$@"; }
    BUILD_PKGS="base-devel pkgconf curl libxkbcommon mesa wayland libx11 libxcursor libxrandr libxi"
elif command -v zypper >/dev/null 2>&1; then
    PM="zypper"
    install_pkgs() { $SUDO zypper install -y "$@"; }
    BUILD_PKGS="gcc gcc-c++ make pkg-config curl libxkbcommon-devel Mesa-libGL-devel Mesa-libEGL-devel wayland-devel libX11-devel libXcursor-devel libXrandr-devel libXi-devel"
fi

# ---- Nmap ----
if ! command -v nmap >/dev/null 2>&1; then
    echo "  Nmap is not installed yet. Oculus Dei needs it to scan."
    if [ -n "$PM" ] && ask "Install Nmap now"; then
        install_pkgs nmap
    else
        echo "  Please install Nmap with your package manager (package name: nmap)."
    fi
fi

# ---- The program: a ready-made copy beside this file, or build it with Rust ----
EXE="$PWD/oculus-dei"
if [ ! -x "$EXE" ]; then
    EXE="$PWD/target/release/oculus-dei"
    CARGO="$(command -v cargo 2>/dev/null || true)"
    [ -z "$CARGO" ] && [ -x "$HOME/.cargo/bin/cargo" ] && CARGO="$HOME/.cargo/bin/cargo"
    if [ -z "$CARGO" ] && [ ! -x "$EXE" ]; then
        echo "  Rust and a few build tools are needed once to build Oculus Dei."
        if ask "Install them now"; then
            [ -n "$PM" ] && install_pkgs $BUILD_PKGS
            curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
            CARGO="$HOME/.cargo/bin/cargo"
        else
            echo "  Please install Rust from https://rustup.rs and start again."
            pause
            exit 1
        fi
    fi
    if [ -n "$CARGO" ]; then
        [ ! -x "$EXE" ] && echo "  First start: building Oculus Dei, this takes a few minutes..."
        if ! "$CARGO" build --release >"$LOG" 2>&1; then
            if [ -x "$EXE" ]; then
                echo "  Updating failed - starting the previous build. Details: setup-last.log"
            else
                echo "  Setup failed. Please read the message in setup-last.log and start again."
                pause
                exit 1
            fi
        fi
    fi
fi

# A graphical session: give the user a desktop / app-menu shortcut (once).
create_shortcut

if [ -n "$NO_RUN" ]; then
    echo "  Ready: $EXE"
    exit 0
fi
if [ "$(id -u)" != "0" ]; then
    echo "  Note: without root, scans use Nmap's connect scan; OS detection and UDP are skipped."
fi
echo "  Starting Oculus Dei..."
nohup "$EXE" >/dev/null 2>&1 &
sleep 1
exit 0
