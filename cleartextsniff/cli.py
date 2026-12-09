"""CleartextSniff — credentials and sessions that cross the network in clear text, from a capture or a pcap.

Passive only: CleartextSniff listens (or reads a pcap / pcapng from a SPAN port, a hub, Wireshark or tcpdump),
reassembles TCP streams and reports the logins it can read — FTP, Telnet, HTTP Basic and login forms, POP3, IMAP,
SMTP AUTH, LDAP simple binds, SNMP v1/v2c communities — and the cleartext sessions it sees (Telnet, FTP, TFTP, ...).
It never sends a packet. Secrets are masked in every output unless --show-secrets is given."""
from __future__ import annotations

import asyncio
import base64
import binascii
import ipaddress
import json
import re
import struct
from urllib.parse import parse_qsl, unquote_plus

from . import __version__
from . import _core as core
from . import _pcap as pcap

STREAM_CAP = 131072
SMTP_PORTS = (25, 587, 2525)
LDAP_PORTS = (389, 3268)
PASS_KEYS = re.compile(r"pass|pwd|secret|kennwort|sifre|parola", re.I)
USER_KEYS = re.compile(r"user|login|e?mail|uname|account|^name$|^uid$|^id$", re.I)
SEV_SESSION = {"Telnet": "high", "FTP": "medium", "TFTP": "medium", "POP3": "medium", "IMAP": "medium", "rlogin": "high"}


# --------------------------------------------------------------------------- packet decoding

def decode(frame: bytes):
    """Ethernet (+802.1Q) / IPv4 or IPv6 / TCP or UDP -> dict, or None."""
    if len(frame) < 14:
        return None
    et, off = struct.unpack_from(">H", frame, 12)[0], 14
    while et in (0x8100, 0x88A8) and len(frame) >= off + 4:
        et, off = struct.unpack_from(">H", frame, off + 2)[0], off + 4
    if et == 0x0800:
        if len(frame) < off + 20:
            return None
        vihl, _, total, _, frag, _, proto = struct.unpack_from(">BBHHHBB", frame, off)
        if frag & 0x3FFF:                                       # a fragment: ignored
            return None
        ihl = (vihl & 0x0F) * 4
        src, dst = str(ipaddress.IPv4Address(frame[off + 12:off + 16])), str(ipaddress.IPv4Address(frame[off + 16:off + 20]))
        l4, end = off + ihl, off + total if total else len(frame)
    elif et == 0x86DD:
        if len(frame) < off + 40:
            return None
        plen, proto = struct.unpack_from(">HB", frame, off + 4)
        src, dst = str(ipaddress.IPv6Address(frame[off + 8:off + 24])), str(ipaddress.IPv6Address(frame[off + 24:off + 40]))
        l4, end = off + 40, off + 40 + plen
    else:
        return None
    seg = frame[l4:min(end, len(frame))]
    if proto == 6 and len(seg) >= 20:
        sport, dport, seq, _, doff_flags = struct.unpack_from(">HHIIH", seg)
        return {"l4": "tcp", "src": src, "dst": dst, "sport": sport, "dport": dport, "seq": seq,
                "flags": doff_flags & 0x3F, "data": seg[(doff_flags >> 12) * 4:]}
    if proto == 17 and len(seg) >= 8:
        sport, dport = struct.unpack_from(">HH", seg)
        return {"l4": "udp", "src": src, "dst": dst, "sport": sport, "dport": dport, "data": seg[8:]}
    return None


class Stream:
    __slots__ = ("next", "buf", "first")

    def __init__(self, ts):
        self.next, self.buf, self.first = None, bytearray(), ts

    def add(self, seq: int, flags: int, data: bytes):
        if flags & 0x02:                                         # SYN
            self.next = (seq + 1) & 0xFFFFFFFF
            return
        if not data or len(self.buf) >= STREAM_CAP:
            return
        if self.next is None:
            self.next = seq
        d = (seq - self.next) & 0xFFFFFFFF
        if d > 0x7FFFFFFF:                                       # overlap / retransmission: only the new part
            skip = (self.next - seq) & 0xFFFFFFFF
            if skip >= len(data):
                return
            data = data[skip:]
            seq = self.next
        self.buf += data                                         # in order, or after a gap (a lost segment): keep going
        self.next = (seq + len(data)) & 0xFFFFFFFF
        del self.buf[STREAM_CAP:]


def reassemble(frames) -> tuple[dict, list]:
    """-> ({(src, sport, dst, dport): Stream}, [udp packet dicts])"""
    streams, udp = {}, []
    for ts, fr in frames:
        p = decode(fr)
        if not p:
            continue
        if p["l4"] == "udp":
            if p["data"]:
                udp.append(p)
            continue
        k = (p["src"], p["sport"], p["dst"], p["dport"])
        st = streams.get(k)
        if st is None:
            st = streams[k] = Stream(ts)
        st.add(p["seq"], p["flags"], p["data"])
    return streams, udp


# --------------------------------------------------------------------------- helpers

def lines(b: bytes) -> list[str]:
    return [x.decode("utf-8", "replace") for x in re.split(rb"\r?\n|\r\x00?", bytes(b)) if x]


def b64(s: str) -> str:
    try:
        return base64.b64decode(s.strip() + "=" * (-len(s.strip()) % 4), validate=True).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return ""


def sasl_plain(s: str) -> tuple[str, str]:
    parts = b64(s).split("\x00")
    return (parts[1], parts[2]) if len(parts) == 3 else ("", "")


def ev(proto, k, user, secret, kind="credential", **extra):
    src, sport, dst, dport = k
    return dict(proto=proto, client=src, server=dst, port=dport, user=user, secret=secret, kind=kind, **extra)


def until_tls(ls: list[str], verbs=("STARTTLS", "STLS", "AUTH TLS", "AUTH SSL")) -> tuple[list[str], bool]:
    for i, ln in enumerate(ls):
        u = ln.upper().strip()
        if any(u == v or u.endswith(" " + v) for v in verbs):
            return ls[:i], True
    return ls, False


# --------------------------------------------------------------------------- protocol parsers (client -> server stream)

def ftp(k, c2s: bytes, s2c: bytes) -> list:
    ls, tls = until_tls(lines(c2s))
    out, user = [], None
    for ln in ls:
        v, _, arg = ln.partition(" ")
        if v.upper() == "USER":
            user = arg
        elif v.upper() == "PASS" and user is not None:
            if user.lower() in ("anonymous", "ftp"):
                out.append(ev("FTP", k, user, "", "anonymous"))
            else:
                out.append(ev("FTP", k, user, arg, accepted=("230" in "".join(l[:3] for l in lines(s2c))) if s2c else None))
            user = None
    if not out and ls and not tls:
        out.append(ev("FTP", k, "", "", "session"))
    return out


def telnet_text(b: bytes) -> bytes:
    out, i = bytearray(), 0
    while i < len(b):
        c = b[i]
        if c == 0xFF and i + 1 < len(b):
            cmd = b[i + 1]
            if cmd == 0xFF:
                out.append(0xFF)
                i += 2
            elif cmd == 0xFA:                                    # sub-negotiation until IAC SE
                j = b.find(b"\xff\xf0", i + 2)
                i = len(b) if j < 0 else j + 2
            elif 0xFB <= cmd <= 0xFE:
                i += 3
            else:
                i += 2
        else:
            out.append(c)
            i += 1
    return bytes(out)


def telnet(k, c2s: bytes, s2c: bytes) -> list:
    ls = [x.strip() for x in lines(telnet_text(c2s))]
    ls = [x for x in ls if x]
    if len(ls) >= 2 and len(ls[0]) < 64 and " " not in ls[0]:
        return [ev("Telnet", k, ls[0], ls[1], note="first two lines typed (login prompt assumed)")]
    return [ev("Telnet", k, ls[0] if ls else "", "", "session")]


def pop3(k, c2s: bytes, s2c: bytes) -> list:
    ls, tls = until_tls(lines(c2s))
    out, user, plain = [], None, False
    for ln in ls:
        v, _, arg = ln.partition(" ")
        if plain:
            u, pw = sasl_plain(ln)
            if u:
                out.append(ev("POP3", k, u, pw, mech="AUTH PLAIN"))
            plain = False
        elif v.upper() == "USER":
            user = arg
        elif v.upper() == "PASS" and user is not None:
            out.append(ev("POP3", k, user, arg))
        elif v.upper() == "AUTH" and arg.upper().startswith("PLAIN"):
            rest = arg[5:].strip()
            if rest:
                u, pw = sasl_plain(rest)
                if u:
                    out.append(ev("POP3", k, u, pw, mech="AUTH PLAIN"))
            else:
                plain = True
        elif v.upper() == "APOP":
            out.append(ev("POP3", k, arg.split(" ")[0], "", "session", note="APOP (MD5 challenge, not clear text)"))
    if not out and ls and not tls:
        out.append(ev("POP3", k, "", "", "session"))
    return out


IMAP_ARG = r'("(?:[^"\\]|\\.)*"|\S+)'


def imap_unquote(s: str) -> str:
    return re.sub(r"\\(.)", r"\1", s[1:-1]) if len(s) >= 2 and s[0] == '"' and s[-1] == '"' else s


def imap(k, c2s: bytes, s2c: bytes) -> list:
    ls, tls = until_tls(lines(c2s))
    ls = [x for x in ls if not re.match(r"^\S+ STARTTLS$", x, re.I)]
    out, plain = [], None
    resp = lines(s2c)
    for ln in ls:
        if plain:
            u, pw = sasl_plain(ln)
            if u:
                out.append(ev("IMAP", k, u, pw, mech="AUTHENTICATE PLAIN", accepted=ok_tag(resp, plain)))
            plain = None
            continue
        m = re.match(r"^(\S+) LOGIN %s %s" % (IMAP_ARG, IMAP_ARG), ln, re.I)
        if m:
            out.append(ev("IMAP", k, imap_unquote(m.group(2)), imap_unquote(m.group(3)), accepted=ok_tag(resp, m.group(1))))
            continue
        m = re.match(r"^(\S+) AUTHENTICATE PLAIN\s*(\S*)", ln, re.I)
        if m:
            if m.group(2):
                u, pw = sasl_plain(m.group(2))
                if u:
                    out.append(ev("IMAP", k, u, pw, mech="AUTHENTICATE PLAIN", accepted=ok_tag(resp, m.group(1))))
            else:
                plain = m.group(1)
    if not out and ls and not tls:
        out.append(ev("IMAP", k, "", "", "session"))
    return out


def ok_tag(resp: list, tag: str):
    for r in resp:
        if r.startswith(tag + " "):
            return r[len(tag) + 1:].upper().startswith("OK")
    return None


def smtp(k, c2s: bytes, s2c: bytes) -> list:
    ls, _ = until_tls(lines(c2s))
    out, state, user = [], None, None
    accepted = ("235" in [x[:3] for x in lines(s2c)]) if s2c else None
    for ln in ls:
        if state == "plain":
            u, pw = sasl_plain(ln)
            if u:
                out.append(ev("SMTP", k, u, pw, mech="AUTH PLAIN", accepted=accepted))
            state = None
        elif state == "login-user":
            user, state = b64(ln), "login-pass"
        elif state == "login-pass":
            out.append(ev("SMTP", k, user, b64(ln), mech="AUTH LOGIN", accepted=accepted))
            state = None
        else:
            m = re.match(r"^AUTH (PLAIN|LOGIN)\s*(\S*)", ln, re.I)
            if not m:
                continue
            mech, arg = m.group(1).upper(), m.group(2)
            if mech == "PLAIN":
                if arg:
                    u, pw = sasl_plain(arg)
                    if u:
                        out.append(ev("SMTP", k, u, pw, mech="AUTH PLAIN", accepted=accepted))
                else:
                    state = "plain"
            else:
                if arg:
                    user, state = b64(arg), "login-pass"
                else:
                    state = "login-user"
    return out


# ---- LDAP / SNMP (BER)

def ber(b: bytes, off: int):
    """-> (tag, value, next offset); raises ValueError."""
    if off + 2 > len(b):
        raise ValueError("short")
    tag, ln, p = b[off], b[off + 1], off + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or p + n > len(b):
            raise ValueError("length")
        ln, p = int.from_bytes(b[p:p + n], "big"), p + n
    if p + ln > len(b):
        raise ValueError("truncated")
    return tag, b[p:p + ln], p + ln


def ber_items(b: bytes) -> list:
    out, off = [], 0
    while off < len(b):
        t, v, off = ber(b, off)
        out.append((t, v))
    return out


def ldap(k, c2s: bytes, s2c: bytes) -> list:
    results = {}
    try:
        for t, v in ber_items(bytes(s2c)):
            it = ber_items(v)
            if t == 0x30 and len(it) >= 2 and it[1][0] == 0x61:
                res = ber_items(it[1][1])
                results[int.from_bytes(it[0][1], "big")] = int.from_bytes(res[0][1], "big") if res else None
    except ValueError:
        pass
    out = []
    try:
        msgs = ber_items(bytes(c2s))
    except ValueError:
        return out
    for t, v in msgs:
        try:
            it = ber_items(v)
            if t != 0x30 or len(it) < 2 or it[1][0] != 0x60:
                continue
            bind = ber_items(it[1][1])
            name = bind[1][1].decode("utf-8", "replace")
            auth_t, auth = bind[2]
        except (ValueError, IndexError):
            continue
        if auth_t == 0x80 and auth:
            code = results.get(int.from_bytes(it[0][1], "big"))
            out.append(ev("LDAP", k, name, auth.decode("utf-8", "replace"), mech="simple bind",
                          accepted=None if code is None else code == 0))
        elif auth_t == 0x80 and name:
            out.append(ev("LDAP", k, name, "", "session", note="unauthenticated simple bind (name, no password)"))
    return out


def snmp(p) -> list:
    try:
        t, v, _ = ber(p["data"], 0)
        it = ber_items(v) if t == 0x30 else []
        if len(it) < 3 or it[0][0] != 0x02 or it[1][0] != 0x04:
            return []
        ver = int.from_bytes(it[0][1], "big")
        if ver not in (0, 1):
            return []
        pdu = {0xA0: "get", 0xA1: "get-next", 0xA2: "response", 0xA3: "set", 0xA4: "trap", 0xA5: "get-bulk", 0xA6: "inform",
               0xA7: "trap", 0xA8: "report"}.get(it[2][0], "?")
    except ValueError:
        return []
    if pdu == "response":
        return []
    k = (p["src"], p["sport"], p["dst"], p["dport"])
    return [ev("SNMP", k, "", it[1][1].decode("latin-1"), "community", version="v1" if ver == 0 else "v2c", pdu=pdu)]


def tftp(p) -> list:
    d = p["data"]
    if len(d) < 4 or d[:2] not in (b"\x00\x01", b"\x00\x02"):
        return []
    parts = d[2:].split(b"\x00")
    if len(parts) < 2 or parts[1].lower() not in (b"octet", b"netascii", b"mail"):
        return []
    k = (p["src"], p["sport"], p["dst"], p["dport"])
    return [ev("TFTP", k, "", "", "session", note="%s %s" % ("read" if d[1] == 1 else "write", parts[0].decode("latin-1")))]


# ---- HTTP (any port)

HTTP_REQ = re.compile(rb"(?:^|\r\n)(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\S+) HTTP/1\.[01]\r\n")


REQ_LINE = re.compile(rb"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\S+) HTTP/1\.[01]\r\n")


def http_requests(data: bytes):
    """Walks a client stream request by request (Content-Length decides where the next one starts)."""
    pos = 0
    while pos < len(data):
        while data[pos:pos + 2] == b"\r\n":
            pos += 2
        if not REQ_LINE.match(data, pos):
            m = HTTP_REQ.search(data, pos)
            if not m:
                return
            pos = m.start(1)
            continue
        he = data.find(b"\r\n\r\n", pos)
        head = data[pos:he if he >= 0 else len(data)]
        body_at = he + 4 if he >= 0 else len(data)
        hl = head.decode("latin-1").split("\r\n")
        hdrs = {}
        for ln in hl[1:]:
            a, _, b = ln.partition(":")
            hdrs[a.strip().lower()] = b.strip()
        cl = hdrs.get("content-length", "")
        if cl.isdigit():
            end = body_at + int(cl)
        elif hl[0].split(" ")[0] in ("GET", "HEAD", "DELETE", "OPTIONS"):
            end = body_at
        else:
            m = REQ_LINE.search(data, body_at)
            end = m.start() if m else len(data)
        yield hl[0].split(" ")[:2], hdrs, data[body_at:end]
        pos = max(end, pos + 1)


def http(k, c2s: bytes, s2c: bytes) -> list:
    out = []
    for (method, path), hdrs, body in http_requests(bytes(c2s)):
        host = hdrs.get("host", k[2])
        where = "%s %s%s" % (method, host, path.split("?")[0])
        for h in ("authorization", "proxy-authorization"):
            v = hdrs.get(h, "")
            if v[:6].lower() == "basic ":
                u, _, pw = b64(v[6:]).partition(":")
                if u or pw:
                    out.append(ev("HTTP", k, u, pw, mech="Basic" if h == "authorization" else "Proxy Basic", request=where))
        ct = hdrs.get("content-type", "").lower()
        fields = []
        if method == "POST" and "x-www-form-urlencoded" in ct:
            fields = parse_qsl(body.decode("latin-1"), keep_blank_values=True)
        elif method == "POST" and "json" in ct:
            try:
                j = json.loads(body.decode("utf-8", "replace"))
                fields = [(a, str(b)) for a, b in j.items() if isinstance(b, (str, int))] if isinstance(j, dict) else []
            except ValueError:
                fields = []
        if not fields and "?" in path:
            fields = parse_qsl(path.split("?", 1)[1], keep_blank_values=True)
        pw = [(a, b) for a, b in fields if PASS_KEYS.search(a) and b]
        if pw:
            user = next((b for a, b in fields if USER_KEYS.search(a) and not PASS_KEYS.search(a) and b), "")
            out.append(ev("HTTP", k, unquote_plus(user), pw[0][1], mech="form field '%s'" % pw[0][0], request=where))
    return out


# --------------------------------------------------------------------------- analysis

TCP_PARSERS = {21: ftp, 23: telnet, 110: pop3, 143: imap}
TCP_PARSERS.update({p: smtp for p in SMTP_PORTS})
TCP_PARSERS.update({p: ldap for p in LDAP_PORTS})


def analyse(frames) -> list:
    streams, udp = reassemble(frames)
    events = []
    for k, st in streams.items():
        src, sport, dst, dport = k
        if not st.buf:
            continue
        back = streams.get((dst, dport, src, sport))
        s2c = bytes(back.buf) if back else b""
        fn = TCP_PARSERS.get(dport)
        try:
            if fn:
                events += fn(k, bytes(st.buf), s2c)
            elif HTTP_REQ.search(bytes(st.buf[:8192])) or HTTP_REQ.search(bytes(st.buf)):
                events += http(k, bytes(st.buf), s2c)
        except Exception as e:                                     # malformed traffic must not stop the analysis
            core.debug("stream %s: %s" % (k, e))
    for p in udp:
        if p["dport"] in (161, 162):
            events += snmp(p)
        elif p["dport"] == 69:
            events += tftp(p)
    return events


def ip_key(h: str):
    try:
        a = ipaddress.ip_address(h)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


def mask(s: str, show: bool) -> str:
    if show or not s:
        return s
    if len(s) <= 2:
        return "*" * len(s)
    return s[0] + "*" * (len(s) - 2) + s[-1] + " (%d chars)" % len(s)


def aggregate(events: list, show: bool) -> list:
    rows = {}
    for e in events:
        key = (e["proto"], e["server"], e["port"])
        r = rows.setdefault(key, {"protocol": e["proto"], "server": e["server"], "port": e["port"], "clients": set(), "credentials": {},
                                  "communities": {}, "sessions": 0, "notes": set()})
        r["clients"].add(e["client"])
        if e["kind"] == "credential":
            c = r["credentials"].setdefault((e["user"], e["secret"]), {"user": e["user"], "secret": mask(e["secret"], show), "count": 0,
                                                                         "clients": set(), "accepted": None, "mech": e.get("mech", ""),
                                                                         "request": e.get("request", "")})
            c["count"] += 1
            c["clients"].add(e["client"])
            if e.get("accepted") is not None:
                c["accepted"] = bool(c["accepted"]) or e["accepted"]
        elif e["kind"] == "community":
            c = r["communities"].setdefault(e["secret"], {"community": mask(e["secret"], show), "version": e["version"], "pdus": set(),
                                                          "clients": set()})
            c["pdus"].add(e["pdu"])
            c["clients"].add(e["client"])
        else:
            r["sessions"] += 1
            if e.get("note"):
                r["notes"].add(e["note"])
            if e["kind"] == "anonymous":
                r["notes"].add("anonymous login")
    out = []
    for r in rows.values():
        r["clients"] = sorted(r["clients"])
        r["credentials"] = [dict(c, clients=sorted(c["clients"])) for c in r["credentials"].values()]
        r["communities"] = [dict(c, pdus=sorted(c["pdus"]), clients=sorted(c["clients"])) for c in r["communities"].values()]
        r["notes"] = sorted(r["notes"])
        out.append(r)
    return sorted(out, key=lambda r: (r["protocol"], ip_key(r["server"]), r["port"]))


def findings(rows: list, where: str) -> list[core.Finding]:
    out = []
    for r in rows:
        h, p, proto = r["server"], r["port"], r["protocol"]
        for c in r["credentials"]:
            state = {True: " (the server accepted it)", False: " (the server rejected it)"}.get(c["accepted"], "")
            out.append(core.Finding(h, p, "cleartext-credential", "%s credentials in clear text: %s" % (proto, c["user"] or "(no user name)"),
                                    "high", "%s from %s sent %s's password over %s in clear text%s%s, seen %d time(s) in %s. Anyone "
                                    "on the path reads it the same way." % (
                                        proto, ", ".join(c["clients"][:5]), c["user"] or "a user", proto,
                                        " (%s)" % c["mech"] if c["mech"] else "", state, c["count"], where),
                                    {"user": c["user"], "secret": c["secret"], "clients": c["clients"], "mechanism": c["mech"],
                                     "request": c["request"], "accepted": c["accepted"]},
                                    FIX.get(proto, "Use the TLS version of the protocol and change the exposed password.")))
        for c in r["communities"]:
            out.append(core.Finding(h, p, "cleartext-snmp-community", "SNMP %s community in clear text" % c["version"], "high",
                                    "%s queried %s with SNMP %s (%s); the community string %s travels in clear text and is the only "
                                    "credential SNMP v1 / v2c has." % (", ".join(c["clients"][:5]), h, c["version"],
                                                                       ", ".join(c["pdus"]), c["community"]),
                                    {"community": c["community"], "version": c["version"], "pdus": c["pdus"], "clients": c["clients"]},
                                    "Move to SNMPv3 with authPriv; until then use long random communities and restrict SNMP to the "
                                    "management hosts."))
        if not r["credentials"] and not r["communities"] and r["sessions"] and proto in SEV_SESSION:
            out.append(core.Finding(h, p, "cleartext-session", "%s session in clear text" % proto, SEV_SESSION[proto],
                                    "%s session(s) between %s and %s:%d were seen in clear text%s. Everything in them — commands, "
                                    "file contents, passwords typed later — is readable on the path." % (
                                        proto, ", ".join(r["clients"][:5]), h, p, " (%s)" % "; ".join(r["notes"][:3]) if r["notes"] else ""),
                                    {"clients": r["clients"], "notes": r["notes"]},
                                    FIX.get(proto, "Replace the protocol with its encrypted counterpart.")))
    return out


FIX = {"FTP": "Replace FTP with SFTP or FTPS (explicit TLS required); change the exposed password.",
       "Telnet": "Disable Telnet and use SSH; change the exposed password.",
       "HTTP": "Serve the application over HTTPS only (redirect, HSTS); change the exposed password.",
       "POP3": "Require POP3S (995) or STLS before login; change the exposed password.",
       "IMAP": "Require IMAPS (993) or STARTTLS before login (LOGINDISABLED); change the exposed password.",
       "SMTP": "Offer AUTH only after STARTTLS (or on 465 / 587 with TLS required); change the exposed password.",
       "LDAP": "Require LDAPS or StartTLS for simple binds (LDAP signing and channel binding on AD); change the exposed password.",
       "TFTP": "Restrict TFTP to the provisioning network; never keep configurations with secrets on it."}


# --------------------------------------------------------------------------- run

def interesting(fr: bytes) -> bool:
    p = decode(fr)
    if not p:
        return False
    if p["l4"] == "udp":
        return p["dport"] in (69, 161, 162)
    return True


def gather(args) -> tuple[list, str]:
    if args.pcap:
        return [f for f in pcap.read_file(args.pcap) if interesting(f[1])], args.pcap
    iface = args.interface or pcap.default_interface()
    core.info("cleartextsniff: listening on %s for %ds%s (nothing is sent)" % (iface or "?", args.duration,
                                                                                 ", promiscuous" if args.promisc else ""), args.quiet)
    return pcap.capture(iface, args.duration, keep=interesting, promisc=args.promisc), iface


async def run(args) -> int:
    report = core.Report("cleartextsniff", __version__, targets=1)
    try:
        frames, where = await asyncio.to_thread(gather, args)
    except pcap.CaptureError as e:
        raise core.TargetError(str(e))
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s: %s" % (args.pcap, e))
    if args.write:
        n = pcap.write_file(args.write, frames)
        core.info("cleartextsniff: %d frame(s) written to %s" % (n, args.write), args.quiet)
    rows = aggregate(analyse(frames), args.show_secrets)
    report.findings = findings(rows, where)
    for r in rows:
        r["detail"] = "; ".join([("%s:%s%s" % (c["user"] or "-", c["secret"], "" if c["accepted"] is None else " accepted" if c["accepted"] else " rejected"))
                                 for c in r["credentials"]] + ["community %s (%s)" % (c["community"], c["version"]) for c in r["communities"]]
                                + r["notes"]) or ("%d session(s)" % r["sessions"])
        r["client_count"] = len(r["clients"])
    if not rows:
        core.info("cleartextsniff: no cleartext logins or sessions in %d frame(s) from %s" % (len(frames), where), args.quiet)
    report.results = rows
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("protocol", "PROTOCOL"), ("server", "SERVER"), ("port", "PORT"), ("client_count", "CLIENTS"), ("detail", "SEEN")]


def parser():
    p = core.base_parser("cleartextsniff", "Listen (or read a pcap) and report credentials and sessions that cross the network in "
                         "clear text: FTP, Telnet, HTTP Basic and login forms, POP3, IMAP, SMTP AUTH, LDAP simple binds, "
                         "SNMP communities, TFTP. Sends nothing; secrets are masked unless --show-secrets.", __version__,
                         epilog="examples:\n  cleartextsniff --pcap span-port.pcapng -o cleartext.json\n"
                                "  sudo cleartextsniff -i eth0 --duration 600 --promisc\n"
                                "  sudo cleartextsniff -i eth0 --duration 300 --write capture.pcap")
    g = p.add_argument_group("capture")
    g.add_argument("-i", "--interface", default="", help="interface to listen on (Linux; default: the first one that is up)")
    g.add_argument("--duration", type=int, default=300, metavar="SECONDS", help="how long to listen (default %(default)s)")
    g.add_argument("--promisc", action="store_true", help="promiscuous mode: also take traffic for other hosts (SPAN / mirror port, hub)")
    g.add_argument("--pcap", help="read frames from a pcap / pcapng file instead of listening")
    g.add_argument("--write", metavar="FILE", help="also save the relevant frames to a pcap file")
    g.add_argument("--show-secrets", action="store_true", help="print passwords and communities in full (masked by default)")
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
