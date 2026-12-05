#!/usr/bin/env python3
"""Fake stand-in for Responder, for testing Oculus Dei's Responder live console without the
real tool installed. It prints the kind of lines Responder prints and keeps running until
killed (Stop button), the same way the real one does.

Use it: Settings -> Responder path, set it to the full path of this file, then Start.
On Windows the app runs it as `python <this file> -I <iface> ...`; on Linux/macOS `python3`.
It ignores every argument, so it works whatever options are ticked.

Every ~3s it prints one cycle: an Analyze-mode "request seen" line, then every third cycle
also a full NTLMv2-SSP capture block (Client/Username/Hash), so both counters in the UI
(Observed and Captures) move and the Captures table gets a row.
"""
import sys
import time

print("[+] Listening for events...", flush=True)
print("[+] Fake Responder started - this is NOT the real tool, for UI testing only.", flush=True)

hosts = ["192.0.2.10", "192.0.2.21", "192.0.2.77", "192.0.2.88"]
i = 0
while True:
    host = hosts[i % len(hosts)]
    print(f"[Analyze mode: LLMNR] Request by {host} for wpad, ignoring", flush=True)
    if i % 3 == 2:
        print(f"[SMB] NTLMv2-SSP Client   : {host}", flush=True)
        print(f"[SMB] NTLMv2-SSP Username : EXAMPLE\\user{i}", flush=True)
        print(f"[SMB] NTLMv2-SSP Hash     : user{i}::EXAMPLE:1122334455667788:AABBCC{i:04d}:0101000000", flush=True)
    i += 1
    time.sleep(3)
