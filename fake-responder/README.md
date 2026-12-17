# fake victim

A small, dependency-free Python 3 tool for **testing a Responder-style LLMNR /
NBT-NS / mDNS poisoner on a network you own or are explicitly authorized to
assess.**

It simulates a Windows workstation that is looking for a server which does not
exist. It multicasts/broadcasts name-resolution queries, and when a poisoner
answers them, it connects to the answering host and completes a full NTLM
authentication handshake using **fake** credentials. The poisoner then logs a
Net-NTLMv2 hash, exactly as it would for a real victim — giving you an
end-to-end test of the whole *poison -> capture* pipeline without putting any
real account at risk.

## Authorized use only

LLMNR, NBT-NS and mDNS poisoning is an active attack technique. Run this only on
a lab or a network you own or have written authorization to test. The tool
prints a notice and asks for confirmation before doing anything (skip it with
`-y` once you have confirmed authorization).

## What it does

1. **Acts like a user looking for a server.** Sends name queries for a bogus
   hostname over LLMNR (`224.0.0.252:5355`), NBT-NS (broadcast UDP/137) and mDNS
   (`224.0.0.251:5353`), in the order you choose.
2. **Sends a fake NTLM hash.** On an answer, it authenticates to the responding
   host over HTTP (default) or SMB2, computing a correct NTLMv2 response from the
   fake username / domain / password you supply. Because the response is
   internally consistent, the captured hash cracks back to that fake password —
   handy for also exercising your cracking step.

Nothing real leaves the machine: every credential is made up and passed on the
command line. No third-party packages — standard library only (a pure-Python
MD4 is bundled because OpenSSL 3 usually disables `md4` in `hashlib`).

## Usage

```bash
# One round: query for FILESHARE01, then authenticate over HTTP if poisoned
python3 fake_victim.py

# Loop forever, SMB capture, custom fake identity
python3 fake_victim.py -c 0 -i 10 --auth smb -u alice -d ACME -w Summer2026!

# Only LLMNR, skip the prompt, verbose
python3 fake_victim.py -p llmnr -y -v

# Skip discovery and hit a known poisoner directly (e.g. your Responder box)
python3 fake_victim.py --server-ip 192.168.56.10 --auth http -y
```

Key options:

| Option | Meaning |
| --- | --- |
| `-n, --name` | hostname to look for (should not exist on the LAN) |
| `-p, --protocols` | comma list of `llmnr,nbtns,mdns`, tried in order |
| `-a, --auth` | `http` (default), `smb`, or `none` (discovery only) |
| `--all` | audit mode: probe every protocol and list every responder |
| `--server-ip` | skip discovery, authenticate straight to this IP |
| `-u / -d / -w` | fake username / domain / password |
| `-c / -i` | round count (`0` = forever) / seconds between rounds |
| `-t` | per-step network timeout |
| `-y` | skip the authorization confirmation prompt |
| `-v` | verbose |

## Finding every poisoner (audit mode)

By default the tool stops at the first protocol that answers. Pass `--all` to
turn it into a sweep: it probes LLMNR, NBT-NS and mDNS, listens for the whole
timeout on each so it catches *multiple* responders, and lists every distinct
one:

```bash
python3 fake_victim.py -n NOSUCHSERVER --all --auth none -y   # audit only
python3 fake_victim.py -n NOSUCHSERVER --all -y               # audit + capture
```

```
2 responder(s) answered for 'NOSUCHSERVER' (a host answering a bogus name is poisoning):
  10.0.0.5         via LLMNR,NBTNS
  10.0.0.9         via MDNS       claims->10.0.0.9
```

Each row shows the responder's real source IP, which protocols it answered on,
and (when different) the IP it told the victim to connect to. A host that
answers for a name that does not exist is poisoning the segment. With an auth
mode set, the tool then authenticates to each claimed capture IP, so a hash is
logged per poisoner.

## Testing against Responder

1. Start Responder in active mode on the test box (its HTTP and SMB servers on
   by default).
2. On another host on the same segment, run this tool with `--name` set to a
   host that does not exist.
3. Watch Responder log the Net-NTLMv2 hash for your fake user. Crack it with the
   fake password to confirm the full pipeline.

Run from a second machine (or VM) on the same L2 segment as the poisoner —
queries are link-local multicast/broadcast and will not cross a router.

## Troubleshooting

**SMB capture needs port 445 free on the poisoner.** The `--auth smb` path only
works when the poisoner's own SMB server is listening on 445. If the host OS
holds that port — which is almost always the case on Windows — the native SMB
stack answers and resets the connection, and the tool reports:

```
SMB negotiate reset by <ip>:445 ... port 445 is likely held by the host OS ...
```

That is not a bug in this tool; it is why Responder's SMB capture is a Linux
thing. To exercise it, run Responder on a Linux host with its native SMB
stopped first:

```bash
sudo systemctl stop smbd nmbd 2>/dev/null   # free 445/139
sudo responder -I eth0
```

On Windows, rely on the HTTP path (`--auth http`), which uses an unprivileged
port and works regardless.

**On WSL, responder source IPs collapse to the gateway.** WSL2 uses NAT, so
every response appears to come from the WSL gateway (e.g. `172.27.16.1`)
regardless of which host actually sent it. In `--all` mode this means two real
poisoners can be deduplicated into one by source IP. The *claimed* capture IPs
still come through correctly. To see true per-poisoner source addresses, run
from a bare-metal or bridged host on the segment, or use WSL's *mirrored*
networking mode.
