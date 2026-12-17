//! Runs the external Responder tool (https://github.com/lgandx/Responder-Windows and the cross-platform
//! https://github.com/lgandx/Responder) and reads its console output. Oculus Dei does not implement any
//! LLMNR/NBT-NS/mDNS poisoning itself: it locates, launches and stops the tool the user installed, exactly
//! as it runs Nmap, and shows what Responder prints and captures. The default is Analyze mode (-A), which
//! only observes which hosts send name-resolution queries, without answering them.

use crate::core::Shared;
use crate::model::*;
use crate::netinfo::hidden_command;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[derive(Clone)]
pub struct ResponderOpts {
    pub path: String,
    pub interface: String,
    pub analyze: bool,
    pub wpad: bool,
    pub force_wpad_auth: bool,
    pub dhcp: bool,
    pub verbose: bool,
}

/// The Responder bundled with the app on Linux/macOS, without spawning anything (safe to call from
/// the UI thread). On Linux/macOS the start scripts fetch lgandx/Responder and set OCULUS_RESPONDER,
/// and also place it in a `responder` folder beside the app; both are checked here.
pub fn bundled_responder() -> Option<String> {
    if let Ok(p) = std::env::var("OCULUS_RESPONDER") {
        let p = p.trim();
        if !p.is_empty() && Path::new(p).exists() {
            return Some(p.to_string());
        }
    }
    if cfg!(windows) {
        return None;
    }
    // A `responder/Responder.py` beside the executable, or up from target/<profile>/ to the app folder.
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent().map(|p| p.to_path_buf());
        for _ in 0..4 {
            let Some(d) = dir else { break };
            let cand = d.join("responder").join("Responder.py");
            if cand.exists() {
                return Some(cand.to_string_lossy().to_string());
            }
            dir = d.parent().map(|p| p.to_path_buf());
        }
    }
    None
}

/// If `path` is a folder, look for the Responder program inside it. The common slip is saving the
/// install/extract folder (e.g. `...\Responder-Windows\binaries`) instead of the program itself;
/// spawning a directory on Windows fails with "Access is denied" (os error 5), not "not found".
fn resolve_in_dir(dir: &Path) -> Option<String> {
    for name in ["Responder.exe", "Responder.py", "Responder"] {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand.to_string_lossy().to_string());
        }
    }
    None
}

/// Find the Responder program: the saved path, the bundled copy, then common install folders and PATH.
pub fn find_responder(custom: &str) -> Option<String> {
    let c = custom.trim();
    if !c.is_empty() {
        let p = Path::new(c);
        if p.is_dir() {
            if let Some(found) = resolve_in_dir(p) {
                return Some(found);
            }
        } else if p.exists() {
            return Some(c.to_string());
        }
    }
    if let Some(b) = bundled_responder() {
        return Some(b);
    }
    let mut candidates: Vec<String> = vec![];
    if cfg!(windows) {
        candidates.extend(
            [
                r"C:\Tools\Responder\Responder.exe",
                r"C:\Tools\Responder-Windows\Responder.exe",
                r"C:\Responder\Responder.exe",
                r"C:\Program Files\Responder\Responder.exe",
            ]
            .map(String::from),
        );
    } else {
        candidates.extend(
            [
                "/usr/share/responder/Responder.py",
                "/usr/share/Responder/Responder.py",
                "/opt/Responder/Responder.py",
                "/usr/bin/responder",
            ]
            .map(String::from),
        );
    }
    for c in &candidates {
        if Path::new(c).exists() {
            return Some(c.clone());
        }
    }
    // On PATH
    for name in ["Responder.exe", "responder", "Responder"] {
        let ok = hidden_command(name).arg("-h").stdout(Stdio::null()).stderr(Stdio::null()).stdin(Stdio::null()).spawn();
        if let Ok(mut child) = ok {
            let _ = child.kill();
            let _ = child.wait();
            return Some(name.to_string());
        }
    }
    None
}

/// Where Responder writes its logs: a `logs` folder beside its program.
fn logs_dir(path: &str) -> Option<PathBuf> {
    Path::new(path).parent().map(|p| p.join("logs"))
}

/// Build (program, args, working directory) for the Responder run.
fn command(opts: &ResponderOpts) -> (String, Vec<String>, Option<PathBuf>) {
    command_for(opts, cfg!(windows))
}

/// `command`, with the target OS passed in so both branches are reachable from tests on any host.
///
/// The compiled Windows build we point people to (github.com/lgandx/Responder-Windows, linked from
/// this screen) has a different CLI than the cross-platform `Responder.py`: it binds by local IP
/// address with `-i` (lowercase), not by interface name with `-I`, and it has no `-I` option at all
/// (running with it fails with "no such option: -I"). Its own `-d` also means something else there
/// (NBT-NS domain-suffix answers, not DHCP), so the DHCP checkbox is left off for it rather than
/// silently turning on a different, unrequested behavior. This matches what the "Network interface"
/// field on this screen already tells Windows users to enter (an IP address, not an interface name).
/// A `Responder.py` run through `python`/`python3` is always the cross-platform script, so it keeps
/// `-I` and `-d` on every OS, including Windows.
fn command_for(opts: &ResponderOpts, windows_target: bool) -> (String, Vec<String>, Option<PathBuf>) {
    let dir = Path::new(&opts.path).parent().map(|p| p.to_path_buf());
    let is_py = opts.path.to_lowercase().ends_with(".py");
    let (program, mut args) = if is_py {
        // `-u` forces unbuffered stdout/stderr: without it Python block-buffers when its output is a
        // pipe (as it is here), so event lines never reach our console until the buffer fills or exit.
        (if windows_target { "python".to_string() } else { "python3".to_string() }, vec!["-u".into(), opts.path.clone()])
    } else {
        (opts.path.clone(), vec![])
    };
    let windows_binary = windows_target && !is_py;
    args.push(if windows_binary { "-i" } else { "-I" }.into());
    args.push(opts.interface.clone());
    if opts.analyze {
        // Passive: observe only, never answer a query.
        args.push("-A".into());
    }
    if opts.wpad {
        args.push("-w".into());
    }
    if opts.force_wpad_auth {
        args.push("-F".into());
    }
    if opts.dhcp && !windows_binary {
        args.push("-d".into());
    }
    if opts.verbose {
        args.push("-v".into());
    }
    (program, args, dir)
}

fn console(c: &mut crate::core::Core, text: &str, cls: LogCls) {
    c.responder.console.push(LogLine { t: now_hms(), msg: text.to_string(), cls });
    if c.responder.console.len() > 4000 {
        let cut = c.responder.console.len() - 3000;
        c.responder.console.drain(0..cut);
    }
}

/// Read one Responder output line: colour it, count poison/observe events and collect captured hashes.
fn parse_line(shared: &Shared, line: &str) {
    let raw = strip_ansi(line);
    let l = raw.trim_end();
    if l.is_empty() {
        return;
    }
    let low = l.to_lowercase();
    let mut c = shared.lock().unwrap();
    let cls = if low.contains("poisoned answer sent") {
        c.responder.poison_count += 1;
        LogCls::Warn
    } else if low.contains("[analyze mode") || low.contains(" request by ") || low.contains("would have poisoned") {
        c.responder.observe_count += 1;
        LogCls::Info
    } else if low.contains("error") || low.contains("permission") || low.contains("traceback") || low.contains("npcap") {
        LogCls::Warn
    } else if low.contains("listening") || low.starts_with("[+]") || low.contains("servers started") {
        LogCls::Found
    } else if low.contains("hash") || low.contains("username") || low.contains("ntlm") {
        LogCls::Cve
    } else {
        LogCls::Info
    };
    console(&mut c, l, cls);

    // Capture blocks look like:  [SMB] NTLMv2-SSP Client   : 10.0.0.5
    //                            [SMB] NTLMv2-SSP Username : CORP\jdoe
    //                            [SMB] NTLMv2-SSP Hash     : jdoe::CORP:...
    if let Some((proto, hash_type, field, value)) = capture_field(l) {
        match field {
            "Client" => {
                c.responder.cur_proto = proto;
                c.responder.cur_type = hash_type;
                c.responder.cur_client = value;
                c.responder.cur_user.clear();
            }
            "Username" => c.responder.cur_user = value,
            "Hash" => {
                if c.responder.seen_hashes.insert(value.clone()) {
                    let cap = Capture {
                        time: now_hms(),
                        protocol: if c.responder.cur_proto.is_empty() { proto } else { c.responder.cur_proto.clone() },
                        hash_type,
                        client: c.responder.cur_client.clone(),
                        username: c.responder.cur_user.clone(),
                        hash: value,
                    };
                    let msg = format!("Captured {} {} from {} ({})", cap.protocol, cap.hash_type, cap.username, cap.client);
                    c.responder.captures.push(cap);
                    c.event("critical", "responder", "responder_capture", "", &msg);
                }
            }
            _ => {}
        }
    }
}

/// Parse "[PROTO] HASH-TYPE Field : value"; returns (proto, hash_type, field, value).
fn capture_field(l: &str) -> Option<(String, String, &'static str, String)> {
    let rest = l.trim().strip_prefix('[')?;
    let (proto, rest) = rest.split_once(']')?;
    let rest = rest.trim();
    let (head, value) = rest.split_once(':')?;
    let head = head.trim();
    let value = value.trim().to_string();
    if value.is_empty() {
        return None;
    }
    let field = if head.ends_with("Client") {
        "Client"
    } else if head.ends_with("Username") {
        "Username"
    } else if head.ends_with("Hash") {
        "Hash"
    } else {
        return None;
    };
    let hash_type = head[..head.len() - field.len()].trim().to_string();
    Some((proto.trim().to_string(), hash_type, field, value))
}

/// Remove terminal colour codes Responder prints.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            // skip CSI ... letter
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&c) = chars.peek() {
                    chars.next();
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Relaunch Oculus Dei with administrator rights. On Windows this runs the current executable
/// through `Start-Process -Verb RunAs`, which raises the UAC prompt (the elevation that a plain
/// in-process spawn cannot). Returns Ok once the elevated instance has been launched; the caller
/// should then close this (non-elevated) instance. Blocks briefly while the UAC prompt is answered.
pub fn relaunch_as_admin() -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        // Single-quote the path for PowerShell, doubling any embedded single quotes.
        let exe = exe.to_string_lossy().replace('\'', "''");
        let status = hidden_command("powershell")
            .args([
                "-NoProfile",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &format!("Start-Process -FilePath '{exe}' -Verb RunAs"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("Could not relaunch as administrator: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            // Start-Process throws (non-zero exit) when the user declines the UAC prompt.
            Err("Administrator elevation was declined.".into())
        }
    }
    #[cfg(not(windows))]
    {
        Err("Run Oculus Dei (or Responder) with sudo/root; administrator relaunch is Windows-only.".into())
    }
}

pub fn start(shared: &Shared, opts: ResponderOpts) -> Result<(), String> {
    if shared.lock().unwrap().responder.running {
        return Err("Responder is already running.".into());
    }
    let mut opts = opts;
    let p = Path::new(&opts.path);
    if p.is_dir() {
        match resolve_in_dir(p) {
            Some(found) => opts.path = found,
            None => {
                return Err(format!(
                    "{} is a folder, not the Responder program. Point the path to the .exe (or Responder.py) inside it.",
                    opts.path
                ))
            }
        }
    }
    let (program, args, dir) = command(&opts);
    let mut cmd = hidden_command(&program);
    cmd.args(&args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // Force unbuffered Python I/O so the compiled Responder.exe (and Responder.py) streams its event
    // lines to us as they happen instead of block-buffering them while the output is a pipe. The
    // PyInstaller bootloader honours PYTHONUNBUFFERED for the frozen build too.
    cmd.env("PYTHONUNBUFFERED", "1").env("PYTHONIOENCODING", "UTF-8");
    if let Some(d) = &dir {
        cmd.current_dir(d);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            // Windows error 740 (ERROR_ELEVATION_REQUIRED): the target program's manifest demands
            // administrator rights and we are not elevated. CreateProcess cannot raise a UAC prompt
            // (only an interactive launch can), so explain it and point at the Restart-as-admin button.
            if cfg!(windows) && e.raw_os_error() == Some(740) {
                return Err(
                    "Responder needs administrator rights, and Oculus Dei is not running as administrator. \
                     Press \"Restart as administrator\" below (or close Oculus Dei and start it again with \
                     right-click \u{2192} Run as administrator)."
                        .into(),
                );
            }
            return Err(format!("Could not start Responder ({program}): {e}"));
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let my_gen = {
        let mut c = shared.lock().unwrap();
        c.responder.generation += 1;
        let g = c.responder.generation;
        let r = &mut c.responder;
        r.running = true;
        r.analyze_mode = opts.analyze;
        r.started_at = Some(now_secs());
        r.last_error.clear();
        r.console.clear();
        r.captures.clear();
        r.seen_hashes.clear();
        r.poison_count = 0;
        r.observe_count = 0;
        r.cur_proto.clear();
        r.cur_type.clear();
        r.cur_client.clear();
        r.cur_user.clear();
        r.logs_dir = logs_dir(&opts.path);
        r.child = Some(child);
        let mode = if opts.analyze { "analyze (passive)" } else { "active poisoning" };
        let m = format!("Responder started in {mode} mode on interface {}", opts.interface);
        c.event("info", "responder", "responder_start", "", &m);
        g
    };
    let alive = Arc::new(AtomicUsize::new(2));
    for reader in [stdout.map(ReaderKind::Out), stderr.map(ReaderKind::Err)].into_iter().flatten() {
        let (shared, alive) = (shared.clone(), alive.clone());
        std::thread::spawn(move || {
            // Stop parsing the moment this run is stopped or superseded, so a stopped session's
            // buffered pipe backlog (e.g. an mDNS flood) can't keep driving the counters and console.
            let stale = |shared: &Shared| {
                let c = shared.lock().unwrap();
                !c.responder.running || c.responder.generation != my_gen
            };
            match reader {
                ReaderKind::Out(s) => {
                    for line in BufReader::new(s).lines().map_while(Result::ok) {
                        if stale(&shared) {
                            break;
                        }
                        parse_line(&shared, &line);
                    }
                }
                ReaderKind::Err(s) => {
                    for line in BufReader::new(s).lines().map_while(Result::ok) {
                        if stale(&shared) {
                            break;
                        }
                        parse_line(&shared, &line);
                    }
                }
            }
            if alive.fetch_sub(1, Ordering::SeqCst) == 1 {
                // Both streams closed: the process has ended. Only act if this is still our session.
                let mut c = shared.lock().unwrap();
                if c.responder.generation == my_gen {
                    if let Some(mut ch) = c.responder.child.take() {
                        let _ = ch.wait();
                    }
                    if c.responder.running {
                        c.responder.running = false;
                        c.responder.generation += 1;
                        c.event("info", "responder", "responder_stop", "", "Responder stopped");
                    }
                }
            }
        });
    }
    Ok(())
}

enum ReaderKind {
    Out(std::process::ChildStdout),
    Err(std::process::ChildStderr),
}

pub fn stop(shared: &Shared) {
    let mut c = shared.lock().unwrap();
    // Invalidate the session so the reader threads stop draining any buffered pipe backlog.
    c.responder.generation += 1;
    if let Some(mut child) = c.responder.child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    if c.responder.running {
        c.responder.running = false;
        c.event("info", "responder", "responder_stop", "", "Responder stopped");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Core;
    use std::sync::Mutex;

    fn core() -> Shared {
        Arc::new(Mutex::new(Core::load(std::env::temp_dir().join("oculus-resp-test"))))
    }

    #[test]
    fn parses_capture_block() {
        let s = core();
        s.lock().unwrap().responder = Default::default();
        for line in [
            "[SMB] NTLMv2-SSP Client   : 192.0.2.50",
            "[SMB] NTLMv2-SSP Username : EXAMPLE\\jdoe",
            "[SMB] NTLMv2-SSP Hash     : jdoe::EXAMPLE:1122334455667788:AABBCC:0101000000",
            "[*] [LLMNR]  Poisoned answer sent to 192.0.2.50 for name wpad",
        ] {
            parse_line(&s, line);
        }
        let c = s.lock().unwrap();
        assert_eq!(c.responder.captures.len(), 1);
        let cap = &c.responder.captures[0];
        assert_eq!(cap.protocol, "SMB");
        assert_eq!(cap.hash_type, "NTLMv2-SSP");
        assert_eq!(cap.client, "192.0.2.50");
        assert_eq!(cap.username, "EXAMPLE\\jdoe");
        assert!(cap.hash.starts_with("jdoe::EXAMPLE"));
        assert_eq!(c.responder.poison_count, 1);
        drop(c);
        // Same hash again is not added twice.
        parse_line(&s, "[SMB] NTLMv2-SSP Hash     : jdoe::EXAMPLE:1122334455667788:AABBCC:0101000000");
        assert_eq!(s.lock().unwrap().responder.captures.len(), 1);
    }

    #[test]
    fn counts_observe_in_analyze_mode() {
        let s = core();
        s.lock().unwrap().responder = Default::default();
        parse_line(&s, "[Analyze mode: LLMNR] Request by 192.0.2.9 for wpad, ignoring");
        assert_eq!(s.lock().unwrap().responder.observe_count, 1);
    }

    #[test]
    fn builds_analyze_command() {
        let o = ResponderOpts {
            path: "/opt/Responder/Responder.py".into(),
            interface: "eth0".into(),
            analyze: true,
            wpad: true,
            force_wpad_auth: false,
            dhcp: false,
            verbose: true,
        };
        let (prog, args, dir) = command(&o);
        assert!(prog.contains("python"));
        assert_eq!(args[0], "-u", "python must run unbuffered so output streams: {args:?}");
        assert!(args.iter().any(|a| a.ends_with("Responder.py")));
        assert!(args.contains(&"-I".to_string()) && args.contains(&"eth0".to_string()));
        assert!(args.contains(&"-A".to_string()));
        assert!(args.contains(&"-w".to_string()));
        assert!(args.contains(&"-v".to_string()));
        assert!(dir.is_some());
    }

    #[test]
    fn never_sends_removed_fingerprint_flag_and_force_wpad_is_capital_f() {
        // Modern Responder has no -f option (it was removed); sending it errors with
        // "no such option: -f". -F (--ForceWpadAuth) is the valid flag we expose instead.
        let o = ResponderOpts {
            path: "/opt/Responder/Responder.py".into(),
            interface: "eth0".into(),
            analyze: false,
            wpad: true,
            force_wpad_auth: true,
            dhcp: false,
            verbose: true,
        };
        let (_prog, args, _dir) = command(&o);
        assert!(!args.contains(&"-f".to_string()), "must never send the removed -f flag: {args:?}");
        assert!(args.contains(&"-F".to_string()), "force_wpad_auth should send -F: {args:?}");
    }

    #[test]
    fn windows_binary_uses_lowercase_i_and_drops_dhcp() {
        // github.com/lgandx/Responder-Windows's compiled Responder.exe has no -I option at all
        // ("no such option: -I") and binds by IP with -i instead; its -d means something else.
        let o = ResponderOpts {
            path: r"C:\Tools\Responder-Windows\Responder.exe".into(),
            interface: "192.168.1.50".into(),
            analyze: true,
            wpad: true,
            force_wpad_auth: false,
            dhcp: true,
            verbose: false,
        };
        let (prog, args, _) = command_for(&o, true);
        assert_eq!(prog, o.path);
        assert!(args.contains(&"-i".to_string()) && args.contains(&"192.168.1.50".to_string()));
        assert!(!args.contains(&"-I".to_string()), "must not send -I to the Windows binary: {args:?}");
        assert!(!args.contains(&"-d".to_string()), "must not send -d to the Windows binary: {args:?}");
    }

    #[test]
    fn windows_python_script_keeps_uppercase_i_and_dhcp() {
        // python Responder.py is the cross-platform script even when run on Windows: it supports -I
        // and -d as documented, so neither should be swapped out just because the OS is Windows.
        let o = ResponderOpts {
            path: r"C:\Tools\Responder\Responder.py".into(),
            interface: "eth0".into(),
            analyze: false,
            wpad: false,
            force_wpad_auth: false,
            dhcp: true,
            verbose: false,
        };
        let (prog, args, _) = command_for(&o, true);
        assert_eq!(prog, "python");
        assert!(args.contains(&"-I".to_string()) && args.contains(&"eth0".to_string()));
        assert!(args.contains(&"-d".to_string()));
        assert!(!args.contains(&"-i".to_string()));
    }

    #[test]
    fn active_command_has_no_analyze_flag() {
        let o = ResponderOpts {
            path: "Responder.exe".into(),
            interface: "192.0.2.1".into(),
            analyze: false,
            wpad: false,
            force_wpad_auth: false,
            dhcp: false,
            verbose: false,
        };
        let (prog, args, _) = command(&o);
        assert_eq!(prog, "Responder.exe");
        assert!(!args.contains(&"-A".to_string()));
    }

    #[test]
    fn find_responder_resolves_directory_to_program_inside() {
        let dir = std::env::temp_dir().join("oculus-resp-dir-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Responder.exe"), b"stub").unwrap();
        let found = find_responder(dir.to_string_lossy().as_ref());
        assert_eq!(found, Some(dir.join("Responder.exe").to_string_lossy().to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn start_rejects_directory_without_program_inside() {
        let dir = std::env::temp_dir().join("oculus-resp-empty-dir-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let s = core();
        let o = ResponderOpts {
            path: dir.to_string_lossy().to_string(),
            interface: "eth0".into(),
            analyze: true,
            wpad: false,
            force_wpad_auth: false,
            dhcp: false,
            verbose: false,
        };
        let err = start(&s, o).unwrap_err();
        assert!(err.contains("folder"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Live: run a stand-in "Responder" (a tiny Python that prints capture lines) through
    /// start()/stop() to check the console streams and captures parse. Needs python; run with --ignored.
    #[test]
    #[ignore]
    fn live_stream_stub() {
        let dir = std::env::temp_dir().join("oculus-resp-stub");
        let _ = std::fs::create_dir_all(&dir);
        let script = dir.join("Responder.py");
        std::fs::write(&script, concat!(
            "import sys, time
",
            "print('[+] Listening for events...', flush=True)
",
            "print('[SMB] NTLMv2-SSP Client   : 192.0.2.77', flush=True)
",
            "print('[SMB] NTLMv2-SSP Username : EXAMPLE\\admin', flush=True)
",
            "print('[SMB] NTLMv2-SSP Hash     : admin::EXAMPLE:aabbccddeeff0011:DEAD:0101beef', flush=True)
",
            "time.sleep(20)
",
        )).unwrap();
        let s = core();
        s.lock().unwrap().responder = Default::default();
        let opts = ResponderOpts {
            path: script.to_string_lossy().to_string(),
            interface: "lo".into(),
            analyze: true,
            wpad: false,
            force_wpad_auth: false,
            dhcp: false,
            verbose: true,
        };
        start(&s, opts).expect("start");
        for _ in 0..40 {
            if !s.lock().unwrap().responder.captures.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        {
            let c = s.lock().unwrap();
            assert!(c.responder.running, "should be running");
            assert_eq!(c.responder.captures.len(), 1, "one capture streamed");
            assert_eq!(c.responder.captures[0].client, "192.0.2.77");
            assert!(c.responder.console.len() >= 4, "console lines streamed");
        }
        stop(&s);
        assert!(!s.lock().unwrap().responder.running, "stopped");
    }

    #[test]
    fn env_var_points_to_bundled() {
        let dir = std::env::temp_dir().join("oculus-resp-bundled");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("Responder.py");
        std::fs::write(&f, "# stub").unwrap();
        std::env::set_var("OCULUS_RESPONDER", &f);
        assert_eq!(bundled_responder().as_deref(), Some(f.to_string_lossy().as_ref()));
        std::env::remove_var("OCULUS_RESPONDER");
    }

    #[test]
    fn strips_ansi() {
        assert_eq!(strip_ansi("\u{1b}[1;32m[+] Listening\u{1b}[0m"), "[+] Listening");
    }
}
