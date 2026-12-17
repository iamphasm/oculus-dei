#!/usr/bin/env python3
"""Fake victim / name-lookup client for testing a Responder-style poisoner.

AUTHORIZED USE ONLY.

This script simulates a workstation that is looking for a server that does not
exist on the network. It broadcasts/multicasts LLMNR, NBT-NS and mDNS name
queries for a bogus hostname, and when something answers (a poisoner such as
Responder running in active mode), it connects to the answering host and
completes a full NTLM authentication handshake using FAKE credentials. The
poisoner then logs a Net-NTLMv2 hash, exactly as it would for a real victim.

Nothing real is leaked: the username, domain and password are all made up and
supplied on the command line. The computed NTLMv2 response is internally
consistent, so the captured hash "cracks" back to the fake password you chose,
which makes it a tidy end-to-end test of the whole poison -> capture -> crack
pipeline.

Run it only on a network you own or are explicitly authorized to assess.

No third-party dependencies: standard library only (pure-Python MD4 included,
because OpenSSL 3 often disables md4 in hashlib).
"""

import argparse
import base64
import hashlib
import hmac
import os
import socket
import struct
import sys
import time

# ---------------------------------------------------------------------------
# Pure-Python MD4 (needed for the NT hash; modern OpenSSL often drops md4)
# ---------------------------------------------------------------------------

def md4(data: bytes) -> bytes:
    """Return the 16-byte MD4 digest of data (RFC 1320)."""
    try:
        return hashlib.new("md4", data).digest()
    except (ValueError, TypeError):
        pass  # fall through to the pure-Python implementation

    def lrot(x, n):
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    msg = bytearray(data)
    orig_len_bits = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", orig_len_bits)

    for off in range(0, len(msg), 64):
        X = list(struct.unpack("<16I", msg[off:off + 64]))
        aa, bb, cc, dd = a, b, c, d

        def F(x, y, z):
            return (x & y) | (~x & z)

        def G(x, y, z):
            return (x & y) | (x & z) | (y & z)

        def H(x, y, z):
            return x ^ y ^ z

        # Round 1
        for i in range(0, 16, 4):
            a = lrot(a + F(b, c, d) + X[i], 3)
            d = lrot(d + F(a, b, c) + X[i + 1], 7)
            c = lrot(c + F(d, a, b) + X[i + 2], 11)
            b = lrot(b + F(c, d, a) + X[i + 3], 19)
        # Round 2
        for i in range(4):
            a = lrot(a + G(b, c, d) + X[i] + 0x5A827999, 3)
            d = lrot(d + G(a, b, c) + X[i + 4] + 0x5A827999, 5)
            c = lrot(c + G(d, a, b) + X[i + 8] + 0x5A827999, 9)
            b = lrot(b + G(c, d, a) + X[i + 12] + 0x5A827999, 13)
        # Round 3
        for i in (0, 2, 1, 3):
            a = lrot(a + H(b, c, d) + X[i] + 0x6ED9EBA1, 3)
            d = lrot(d + H(a, b, c) + X[i + 8] + 0x6ED9EBA1, 9)
            c = lrot(c + H(d, a, b) + X[i + 4] + 0x6ED9EBA1, 11)
            b = lrot(b + H(c, d, a) + X[i + 12] + 0x6ED9EBA1, 15)

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d)


# ---------------------------------------------------------------------------
# NTLM message construction (Type 1 / Type 2 / Type 3, NTLMv2)
# ---------------------------------------------------------------------------

NTLMSSP_SIG = b"NTLMSSP\x00"

# UNICODE | OEM | REQUEST_TARGET | NTLM | ALWAYS_SIGN | EXTENDED_SESSIONSECURITY
NEG_FLAGS = 0x00088207


def ntlm_type1() -> bytes:
    msg = NTLMSSP_SIG
    msg += struct.pack("<I", 1)            # MessageType = 1
    msg += struct.pack("<I", NEG_FLAGS)    # NegotiateFlags
    msg += struct.pack("<HHI", 0, 0, 0)    # DomainName fields (empty)
    msg += struct.pack("<HHI", 0, 0, 0)    # Workstation fields (empty)
    return msg


def parse_type2(msg: bytes):
    """Extract (server_challenge, target_info) from an NTLM Type 2 message."""
    idx = msg.find(NTLMSSP_SIG)
    if idx < 0:
        raise ValueError("no NTLMSSP signature in challenge")
    blk = msg[idx:]
    server_challenge = blk[24:32]
    ti_len, _ti_max, ti_off = struct.unpack("<HHI", blk[40:48])
    target_info = blk[ti_off:ti_off + ti_len]
    return server_challenge, target_info


def _nt_hash(password: str) -> bytes:
    return md4(password.encode("utf-16-le"))


def _ntlmv2_hash(nt_hash: bytes, user: str, domain: str) -> bytes:
    ident = (user.upper() + domain).encode("utf-16-le")
    return hmac.new(nt_hash, ident, hashlib.md5).digest()


def ntlm_type3(user, domain, password, workstation, server_challenge,
               target_info):
    """Build an NTLM Type 3 (AUTHENTICATE) message carrying an NTLMv2 response."""
    nt_hash = _nt_hash(password)
    v2_hash = _ntlmv2_hash(nt_hash, user, domain)

    client_challenge = os.urandom(8)
    filetime = int((time.time() + 11644473600) * 10_000_000)
    timestamp = struct.pack("<Q", filetime)

    # NTLMv2 "temp" blob
    temp = (b"\x01\x01" + b"\x00" * 6 + timestamp + client_challenge +
            b"\x00" * 4 + target_info + b"\x00" * 4)

    nt_proof = hmac.new(v2_hash, server_challenge + temp, hashlib.md5).digest()
    nt_resp = nt_proof + temp

    # LMv2 response (24 bytes)
    lm_proof = hmac.new(v2_hash, server_challenge + client_challenge,
                        hashlib.md5).digest()
    lm_resp = lm_proof + client_challenge

    dom_b = domain.encode("utf-16-le")
    usr_b = user.encode("utf-16-le")
    ws_b = workstation.encode("utf-16-le")
    session_key = b""

    # Fixed part of the header is 64 bytes; payload follows.
    payload = dom_b + usr_b + ws_b + lm_resp + nt_resp + session_key
    base = 64
    o_dom = base
    o_usr = o_dom + len(dom_b)
    o_ws = o_usr + len(usr_b)
    o_lm = o_ws + len(ws_b)
    o_nt = o_lm + len(lm_resp)
    o_sk = o_nt + len(nt_resp)

    msg = NTLMSSP_SIG
    msg += struct.pack("<I", 3)  # MessageType = 3
    msg += struct.pack("<HHI", len(lm_resp), len(lm_resp), o_lm)
    msg += struct.pack("<HHI", len(nt_resp), len(nt_resp), o_nt)
    msg += struct.pack("<HHI", len(dom_b), len(dom_b), o_dom)
    msg += struct.pack("<HHI", len(usr_b), len(usr_b), o_usr)
    msg += struct.pack("<HHI", len(ws_b), len(ws_b), o_ws)
    msg += struct.pack("<HHI", len(session_key), len(session_key), o_sk)
    msg += struct.pack("<I", NEG_FLAGS)
    assert len(msg) == 64, len(msg)
    msg += payload
    return msg


# ---------------------------------------------------------------------------
# Name-resolution queries (LLMNR / NBT-NS / mDNS)
# ---------------------------------------------------------------------------

LLMNR_ADDR = ("224.0.0.252", 5355)
MDNS_ADDR = ("224.0.0.251", 5353)
NBTNS_PORT = 137


def _dns_qname(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def _parse_dns_a(resp: bytes):
    """Very small DNS answer parser: return the first A record IP, or None."""
    try:
        qd = struct.unpack(">H", resp[4:6])[0]
        an = struct.unpack(">H", resp[6:8])[0]
        if an == 0:
            return None
        off = 12
        for _ in range(qd):  # skip the question section
            while resp[off] != 0:
                off += 1 + resp[off]
            off += 1 + 4  # null + qtype + qclass
        for _ in range(an):
            if resp[off] & 0xC0 == 0xC0:      # compression pointer
                off += 2
            else:
                while resp[off] != 0:
                    off += 1 + resp[off]
                off += 1
            rtype, _rcls, _ttl, rdlen = struct.unpack(">HHIH", resp[off:off + 10])
            off += 10
            rdata = resp[off:off + rdlen]
            off += rdlen
            if rtype == 1 and rdlen == 4:     # A record
                return socket.inet_ntoa(rdata)
    except (IndexError, struct.error):
        return None
    return None


def _nbt_encode(name: str) -> bytes:
    """First-level NetBIOS name encoding (16-byte padded name -> 32 chars)."""
    name = name.upper()[:15].ljust(15)
    netbios = name.encode("ascii") + b"\x00"  # 16th byte = suffix 0x00
    out = bytearray()
    for b in netbios:
        out.append((b >> 4) + ord("A"))
        out.append((b & 0x0F) + ord("A"))
    return bytes(out)


def _parse_nbtns_a(data):
    """Pull the claimed IP out of a positive NBT-NS name query response."""
    if len(data) >= 6:
        try:
            return socket.inet_ntoa(data[-4:])
        except OSError:
            return None
    return None


def _llmnr_packet(name):
    txid = os.urandom(2)
    pkt = txid + struct.pack(">HHHHH", 0x0000, 1, 0, 0, 0)
    pkt += _dns_qname(name) + struct.pack(">HH", 1, 1)  # A, IN
    return pkt


def _mdns_packet(name):
    fqdn = name if name.endswith(".local") else name + ".local"
    pkt = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    pkt += _dns_qname(fqdn) + struct.pack(">HH", 1, 1)
    return pkt


def _nbtns_packet(name):
    txid = os.urandom(2)
    pkt = txid + struct.pack(">H", 0x0110)              # broadcast name query
    pkt += struct.pack(">HHHH", 1, 0, 0, 0)            # 1 question
    pkt += b"\x20" + _nbt_encode(name) + b"\x00"       # encoded name
    pkt += struct.pack(">HH", 0x0020, 0x0001)          # NB, IN
    return pkt


# proto -> (packet builder, destination addr, parser, broadcast?)
def _proto_spec(name, broadcast):
    return {
        "llmnr": (_llmnr_packet(name), LLMNR_ADDR, _parse_dns_a, False),
        "nbtns": (_nbtns_packet(name), (broadcast, NBTNS_PORT),
                  _parse_nbtns_a, True),
        "mdns": (_mdns_packet(name), MDNS_ADDR, _parse_dns_a, False),
    }


def _open_socket(is_broadcast):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if is_broadcast:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    else:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    return s


def query_one(proto, name, timeout, broadcast="255.255.255.255"):
    """Send one query and return the first answering IP, or None."""
    pkt, dst, parse, is_bcast = _proto_spec(name, broadcast)[proto]
    s = _open_socket(is_bcast)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, dst)
        data, src = s.recvfrom(2048)
        return parse(data) or src[0]
    except socket.timeout:
        return None
    finally:
        s.close()


def collect_responders(proto, name, timeout, broadcast="255.255.255.255"):
    """Send one query and collect EVERY responder until the timeout elapses.

    Returns a list of (responder_ip, claimed_ip) tuples -- responder_ip is the
    host that actually replied, claimed_ip is the address it told us to use
    (often the same; for a poisoner, both point at the attacker)."""
    pkt, dst, parse, is_bcast = _proto_spec(name, broadcast)[proto]
    s = _open_socket(is_bcast)
    found = []
    deadline = time.time() + timeout
    try:
        s.sendto(pkt, dst)
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            s.settimeout(remaining)
            try:
                data, src = s.recvfrom(2048)
            except socket.timeout:
                break
            found.append((src[0], parse(data)))
    except OSError:
        pass
    finally:
        s.close()
    return found


# ---------------------------------------------------------------------------
# NTLM authentication over HTTP
# ---------------------------------------------------------------------------

def _read_http_response(sock):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    status = head.split("\r\n", 1)[0]
    ntlm_b64 = None
    for line in head.split("\r\n")[1:]:
        if line.lower().startswith("www-authenticate:") and "NTLM " in line:
            ntlm_b64 = line.split("NTLM ", 1)[1].strip()
    return status, ntlm_b64


def auth_http(ip, user, domain, password, workstation, port, timeout, verbose):
    sock = socket.create_connection((ip, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        t1 = base64.b64encode(ntlm_type1()).decode()
        req = (f"GET / HTTP/1.1\r\nHost: {ip}\r\n"
               f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
               f"Authorization: NTLM {t1}\r\nConnection: keep-alive\r\n\r\n")
        sock.sendall(req.encode())
        status, t2_b64 = _read_http_response(sock)
        if verbose:
            print(f"    HTTP negotiate -> {status}")
        if not t2_b64:
            print("    no NTLM challenge returned (is the HTTP listener on?)")
            return False

        server_challenge, target_info = parse_type2(base64.b64decode(t2_b64))
        t3 = base64.b64encode(
            ntlm_type3(user, domain, password, workstation,
                       server_challenge, target_info)).decode()
        req = (f"GET / HTTP/1.1\r\nHost: {ip}\r\n"
               f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
               f"Authorization: NTLM {t3}\r\nConnection: close\r\n\r\n")
        sock.sendall(req.encode())
        status, _ = _read_http_response(sock)
        status = status or ("(no reply; server closed the connection -- the "
                            "hash is captured on receipt of the Type 3)")
        print(f"    sent NTLMv2 authentication over HTTP -> {status}")
        return True
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# NTLM authentication over SMB2 (wrapped in SPNEGO)
# ---------------------------------------------------------------------------

def _der_len(n):
    if n < 0x80:
        return bytes([n])
    out = b""
    while n:
        out = bytes([n & 0xFF]) + out
        n >>= 8
    return bytes([0x80 | len(out)]) + out


def _tlv(tag, value):
    return bytes([tag]) + _der_len(len(value)) + value


SPNEGO_OID = bytes.fromhex("2b0601050502")        # 1.3.6.1.5.5.2
NTLMSSP_OID = bytes.fromhex("2b06010401823702020a")  # 1.3.6.1.4.1.311.2.2.10


def spnego_init(ntlm_token):
    mech_types = _tlv(0xA0, _tlv(0x30, _tlv(0x06, NTLMSSP_OID)))
    mech_token = _tlv(0xA2, _tlv(0x04, ntlm_token))
    neg_init = _tlv(0xA0, _tlv(0x30, mech_types + mech_token))
    inner = _tlv(0x06, SPNEGO_OID) + neg_init
    return _tlv(0x60, inner)


def spnego_resp(ntlm_token):
    resp_token = _tlv(0xA2, _tlv(0x04, ntlm_token))
    return _tlv(0xA1, _tlv(0x30, resp_token))


def _smb2_header(command, message_id, session_id=0):
    return (b"\xfeSMB" + struct.pack("<H", 64) + struct.pack("<H", 0) +
            struct.pack("<I", 0) + struct.pack("<H", command) +
            struct.pack("<H", 1) + struct.pack("<I", 0) +
            struct.pack("<I", 0) + struct.pack("<Q", message_id) +
            struct.pack("<I", 0) + struct.pack("<I", 0) +
            struct.pack("<Q", session_id) + b"\x00" * 16)


def _smb2_send(sock, payload):
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def _smb2_recv(sock):
    hdr = b""
    while len(hdr) < 4:
        chunk = sock.recv(4 - len(hdr))
        if not chunk:
            raise ConnectionError("SMB connection closed")
        hdr += chunk
    length = struct.unpack(">I", hdr)[0]
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        if not chunk:
            raise ConnectionError("SMB connection closed")
        body += chunk
    return body


def auth_smb(ip, user, domain, password, workstation, port, timeout, verbose):
    sock = socket.create_connection((ip, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        # --- NEGOTIATE ---
        dialects = [0x0202, 0x0210]
        neg = struct.pack("<H", 36) + struct.pack("<H", len(dialects))
        neg += struct.pack("<H", 1) + struct.pack("<H", 0)   # signing enabled
        neg += struct.pack("<I", 0) + os.urandom(16)         # caps + client guid
        neg += struct.pack("<Q", 0)                          # (client start time)
        neg += b"".join(struct.pack("<H", d) for d in dialects)
        try:
            _smb2_send(sock, _smb2_header(0x0000, 1) + neg)
            _smb2_recv(sock)
        except (ConnectionError, OSError) as exc:
            raise ConnectionError(
                f"SMB negotiate reset by {ip}:{port} ({exc}). The TCP port "
                f"is open but no capture-capable SMB server answered -- port "
                f"445 is likely held by the host OS (typical on Windows), not "
                f"the poisoner's SMB listener. The HTTP path (-a http) still "
                f"works in that case.") from exc
        if verbose:
            print("    SMB2 negotiate complete")

        # --- SESSION SETUP (Type 1) ---
        token = spnego_init(ntlm_type1())
        body_fixed = (struct.pack("<H", 25) + b"\x00" + b"\x01" +
                      struct.pack("<I", 0) + struct.pack("<I", 0))
        sec_off = 64 + 24
        body = (body_fixed + struct.pack("<H", sec_off) +
                struct.pack("<H", len(token)) + struct.pack("<Q", 0) + token)
        _smb2_send(sock, _smb2_header(0x0001, 2) + body)
        resp = _smb2_recv(sock)
        session_id = struct.unpack("<Q", resp[40:48])[0]

        server_challenge, target_info = parse_type2(resp)

        # --- SESSION SETUP (Type 3) ---
        t3 = ntlm_type3(user, domain, password, workstation,
                        server_challenge, target_info)
        token = spnego_resp(t3)
        body = (body_fixed + struct.pack("<H", sec_off) +
                struct.pack("<H", len(token)) + struct.pack("<Q", 0) + token)
        _smb2_send(sock, _smb2_header(0x0001, 3, session_id) + body)
        try:
            _smb2_recv(sock)
        except (ConnectionError, socket.timeout):
            pass  # the hash is logged on receipt; the server may just drop us
        print("    sent NTLMv2 authentication over SMB2")
        return True
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def discover(name, protocols, timeout, broadcast, verbose):
    """Return the first answering IP (stops at the first protocol that replies)."""
    for proto in protocols:
        if verbose:
            print(f"    {proto.upper():6} query for '{name}' ...")
        try:
            ip = query_one(proto, name, timeout, broadcast)
        except OSError as exc:
            if verbose:
                print(f"    {proto.upper()} error: {exc}")
            ip = None
        if ip:
            print(f"    {proto.upper()} answered: {name} -> {ip}")
            return ip
    return None


def audit(name, protocols, timeout, broadcast, verbose):
    """Probe EVERY protocol and report every distinct responder.

    Returns a dict: responder_ip -> {"protocols": set, "claimed": set}."""
    responders = {}
    for proto in protocols:
        if verbose:
            print(f"    {proto.upper():6} query for '{name}' "
                  f"(listening {timeout:.0f}s) ...")
        try:
            hits = collect_responders(proto, name, timeout, broadcast)
        except OSError as exc:
            if verbose:
                print(f"    {proto.upper()} error: {exc}")
            hits = []
        for src_ip, claimed in hits:
            entry = responders.setdefault(
                src_ip, {"protocols": set(), "claimed": set()})
            entry["protocols"].add(proto.upper())
            if claimed and claimed != src_ip:
                entry["claimed"].add(claimed)

    if not responders:
        print(f"    no responders -- nothing poisoned '{name}' on this segment")
        return responders

    print(f"    {len(responders)} responder(s) answered for '{name}' "
          f"(a host answering a bogus name is poisoning):")
    for ip in sorted(responders):
        info = responders[ip]
        protos = ",".join(sorted(info["protocols"]))
        claimed = (" claims->" + ",".join(sorted(info["claimed"]))
                   if info["claimed"] else "")
        print(f"      {ip:<16} via {protos}{claimed}")
    return responders


def banner():
    print("=" * 70)
    print(" fake victim / name-lookup client  --  AUTHORIZED USE ONLY")
    print(" Simulates a host looking for a server and sends FAKE NTLM creds.")
    print(" Use only on networks you own or are explicitly authorized to test.")
    print("=" * 70)


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Fake victim for testing a Responder-style poisoner "
                    "(authorized use only).")
    p.add_argument("-n", "--name", default="FILESHARE01",
                   help="hostname to look for (should NOT exist on the LAN)")
    p.add_argument("-p", "--protocols", default="llmnr,nbtns,mdns",
                   help="comma list of query protocols to try, in order")
    p.add_argument("-a", "--auth", choices=["http", "smb", "none"],
                   default="http", help="how to authenticate once poisoned")
    p.add_argument("--server-ip", default=None,
                   help="skip discovery and authenticate straight to this IP")
    p.add_argument("-u", "--username", default="jdoe",
                   help="FAKE username to send")
    p.add_argument("-d", "--domain", default="CORP",
                   help="FAKE domain / workgroup to send")
    p.add_argument("-w", "--password", default="FakePassw0rd!",
                   help="FAKE password the NTLMv2 hash will crack back to")
    p.add_argument("--workstation", default="WKSTN-" + str(os.getpid() % 10000),
                   help="workstation name to advertise")
    p.add_argument("--http-port", type=int, default=80)
    p.add_argument("--smb-port", type=int, default=445)
    p.add_argument("-t", "--timeout", type=float, default=3.0,
                   help="per-step network timeout in seconds")
    p.add_argument("-c", "--count", type=int, default=1,
                   help="number of rounds to run (0 = loop forever)")
    p.add_argument("-i", "--interval", type=float, default=5.0,
                   help="seconds between rounds")
    p.add_argument("-b", "--broadcast", default="255.255.255.255",
                   help="broadcast address for NBT-NS queries")
    p.add_argument("--all", dest="audit", action="store_true",
                   help="audit mode: probe every protocol and list EVERY "
                        "distinct responder instead of stopping at the first")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("-y", "--yes", action="store_true",
                   help="skip the authorization confirmation prompt")
    args = p.parse_args(argv)

    banner()
    if not args.yes:
        try:
            ans = input("Are you authorized to test this network? [y/N] ")
        except EOFError:
            ans = ""
        if ans.strip().lower() not in ("y", "yes"):
            print("Aborted.")
            return 1

    protocols = [x.strip().lower() for x in args.protocols.split(",") if x.strip()]
    bad = [x for x in protocols if x not in ("llmnr", "nbtns", "mdns")]
    if bad:
        p.error(f"unknown protocol(s): {', '.join(bad)}")

    authfn = {"http": auth_http, "smb": auth_smb}.get(args.auth)
    authport = args.smb_port if args.auth == "smb" else args.http_port

    rounds = 0
    try:
        while args.count == 0 or rounds < args.count:
            rounds += 1
            print(f"\n[round {rounds}] "
                  f"{time.strftime('%H:%M:%S')}  looking for '{args.name}'")

            if args.server_ip:
                targets = [args.server_ip]
                print(f"    using fixed server IP {args.server_ip}")
            elif args.audit:
                responders = audit(args.name, protocols, args.timeout,
                                   args.broadcast, args.verbose)
                # Prefer the claimed IP (where a victim would connect); else
                # the responder's own address.
                targets = []
                for ip, info in responders.items():
                    targets.extend(info["claimed"] or [ip])
                targets = sorted(set(targets))
            else:
                ip = discover(args.name, protocols, args.timeout,
                              args.broadcast, args.verbose)
                targets = [ip] if ip else []

            if not targets:
                if not args.audit:
                    print("    no answer (poisoner silent or name resolved "
                          "legitimately)")
            elif args.auth == "none":
                for ip in targets:
                    print(f"    discovery only; would authenticate to {ip}")
            else:
                for ip in targets:
                    print(f"    connecting to {ip}:{authport} as "
                          f"{args.domain}\\{args.username} (fake)")
                    try:
                        authfn(ip, args.username, args.domain, args.password,
                               args.workstation, authport, args.timeout,
                               args.verbose)
                    except (OSError, ValueError) as exc:
                        print(f"    auth failed: {exc}")

            if args.count != 0 and rounds >= args.count:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nInterrupted.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
