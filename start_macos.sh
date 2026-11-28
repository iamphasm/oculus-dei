#!/usr/bin/env bash
# ============================================================================
#  Oculus Dei - one-click start for macOS
#  First start: offers to install Nmap (via Homebrew), Apple's command line
#  tools and Rust, then builds the app (a few minutes). Every later start opens
#  the app in a few seconds.
#  Run it from Terminal:  bash start_macos.sh   (or rename it to .command and double-click)
#  Options:  --no-run   prepare and build only, don't open the app
# ============================================================================
set -u
cd "$(cd "$(dirname "$0")" && pwd)" || exit 1
LOG="$PWD/setup-last.log"
NO_RUN=""
for a in "$@"; do [ "$a" = "--no-run" ] && NO_RUN=1; done

ask() {
    local reply
    read -r -p "  $1 [Y/n] " reply
    case "$reply" in [nN]*) return 1 ;; *) return 0 ;; esac
}
pause() { read -r -p "  Press Enter to close..." _; }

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

# Homebrew lives in different places on Apple silicon and Intel Macs.
for b in /opt/homebrew/bin /usr/local/bin; do
    [ -x "$b/brew" ] && PATH="$b:$PATH"
done
export PATH

# ---- Nmap ----
if ! command -v nmap >/dev/null 2>&1; then
    echo "  Nmap is not installed yet. Oculus Dei needs it to scan."
    if ! command -v brew >/dev/null 2>&1; then
        if ask "Install Homebrew (the macOS package manager) first"; then
            /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
            for b in /opt/homebrew/bin /usr/local/bin; do [ -x "$b/brew" ] && PATH="$b:$PATH"; done
        fi
    fi
    if command -v brew >/dev/null 2>&1 && ask "Install Nmap now"; then
        brew install nmap
    elif ! command -v nmap >/dev/null 2>&1; then
        echo "  Please install Nmap from https://nmap.org/download.html and start again."
        open "https://nmap.org/download.html" 2>/dev/null
    fi
fi

# ---- The program: a ready-made copy beside this file, or build it with Rust ----
EXE="$PWD/oculus-dei"
if [ ! -x "$EXE" ]; then
    EXE="$PWD/target/release/oculus-dei"
    CARGO="$(command -v cargo 2>/dev/null || true)"
    [ -z "$CARGO" ] && [ -x "$HOME/.cargo/bin/cargo" ] && CARGO="$HOME/.cargo/bin/cargo"
    if [ -z "$CARGO" ] && [ ! -x "$EXE" ]; then
        echo "  Rust and Apple's command line tools are needed once to build Oculus Dei."
        if ask "Install them now"; then
            if ! xcode-select -p >/dev/null 2>&1; then
                xcode-select --install
                echo "  Finish the command line tools installer that just opened, then start again."
                pause
                exit 0
            fi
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
