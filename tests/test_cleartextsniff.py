import base64
import json
import os
import socket
import struct

from cleartextsniff import _pcap as pcap
from cleartextsniff import cli

DATA = os.path.join(os.path.dirname(__file__), "data")
CLIENT, SERVER = "10.0.0.20", "10.0.0.5"


def frame(src, dst, sport, dport, seq, data=b"", flags=0x18, l4="tcp", vlan=None):
    if l4 == "tcp":
        seg = struct.pack(">HHIIHHHH", sport, dport, seq, 0, (5 << 12) | flags, 65535, 0, 0) + data
        proto = 6
    else:
        seg = struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data
        proto = 17
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), 1, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst)) + seg
    eth = b"\x02" * 6 + b"\x04" * 6
    if vlan is not None:
        eth += struct.pack(">HH", 0x8100, vlan)
    return eth + b"\x08\x00" + ip


def conversation(port, c2s_chunks, s2c_chunks=(), sport=40000):
    """Frames for one TCP connection: SYN, then the client chunks and the server chunks."""
    out, cseq, sseq = [(0, frame(CLIENT, SERVER, sport, port, 999, flags=0x02))], 1000, 5000
    out.append((0, frame(SERVER, CLIENT, port, sport, 4999, flags=0x12)))
    for ch in s2c_chunks:
        out.append((0, frame(SERVER, CLIENT, port, sport, sseq, ch)))
        sseq += len(ch)
    for ch in c2s_chunks:
        out.append((0, frame(CLIENT, SERVER, sport, port, cseq, ch)))
        cseq += len(ch)
    return out


def events(frames):
    return cli.analyse(frames)


def test_decode_vlan_and_udp():
    p = cli.decode(frame(CLIENT, SERVER, 5000, 161, 0, b"x", l4="udp", vlan=30))
    assert p["l4"] == "udp" and p["dport"] == 161 and p["src"] == CLIENT and p["data"] == b"x"
    assert cli.decode(b"\x00" * 20) is None


def test_reassembly_out_of_order_and_retransmission():
    f = [(0, frame(CLIENT, SERVER, 1, 21, 99, flags=0x02)), (0, frame(CLIENT, SERVER, 1, 21, 100, b"USER al")),
         (0, frame(CLIENT, SERVER, 1, 21, 100, b"USER al")),                      # retransmitted
         (0, frame(CLIENT, SERVER, 1, 21, 104, b" alice\r\nPA")),                 # overlaps by three bytes
         (0, frame(CLIENT, SERVER, 1, 21, 114, b"SS x\r\n"))]
    streams, _ = cli.reassemble(f)
    assert bytes(streams[(CLIENT, 1, SERVER, 21)].buf) == b"USER alice\r\nPASS x\r\n"


def test_ftp_accepted_and_anonymous():
    e = events(conversation(21, [b"USER backup\r\n", b"PASS S3cret!\r\n"], [b"220 hi\r\n", b"331 pw\r\n", b"230 ok\r\n"]))
    assert e[0]["user"] == "backup" and e[0]["secret"] == "S3cret!" and e[0]["accepted"] is True
    e = events(conversation(21, [b"USER anonymous\r\n", b"PASS a@b\r\n"]))
    assert e[0]["kind"] == "anonymous"


def test_ftp_after_auth_tls_is_ignored():
    assert events(conversation(21, [b"AUTH TLS\r\n", b"\x16\x03\x01\x00\x10garbage"])) == []


def test_telnet_strips_negotiation():
    e = events(conversation(23, [b"\xff\xfd\x01\xff\xfa\x18\x00xterm\xff\xf0", b"a", b"d", b"m", b"\r\n", b"pa ss\r\n"]))
    assert e[0]["proto"] == "Telnet" and e[0]["user"] == "adm" and e[0]["secret"] == "pa ss"


def test_pop3_and_auth_plain():
    plain = base64.b64encode(b"\x00mail\x00pw1").decode()
    e = events(conversation(110, [b"USER bob\r\nPASS hunter2\r\n", ("AUTH PLAIN %s\r\n" % plain).encode()]))
    assert [(x["user"], x["secret"]) for x in e] == [("bob", "hunter2"), ("mail", "pw1")]
    e = events(conversation(110, [b"STLS\r\n", b"\x16\x03\x03"]))
    assert e == []


def test_imap_login_quoted_and_result():
    e = events(conversation(143, [b'a1 LOGIN "help desk" "p\\"w d"\r\n'], [b"* OK ready\r\n", b"a1 NO [AUTHENTICATIONFAILED]\r\n"]))
    assert e[0]["user"] == "help desk" and e[0]["secret"] == 'p"w d' and e[0]["accepted"] is False


def test_smtp_auth_login_and_plain():
    u, p = base64.b64encode(b"scan@x").decode(), base64.b64encode(b"Sc4n").decode()
    e = events(conversation(587, [b"EHLO a\r\n", b"AUTH LOGIN\r\n", (u + "\r\n").encode(), (p + "\r\n").encode()],
                            [b"220 x\r\n", b"250 ok\r\n", b"334 VXNlcm5hbWU6\r\n", b"334 UGFzc3dvcmQ6\r\n", b"235 ok\r\n"]))
    assert e[0]["user"] == "scan@x" and e[0]["secret"] == "Sc4n" and e[0]["accepted"] is True
    plain = base64.b64encode(b"\x00u2\x00p2").decode()
    e = events(conversation(25, [b"EHLO a\r\n", ("AUTH PLAIN %s\r\n" % plain).encode()]))
    assert (e[0]["user"], e[0]["secret"], e[0]["mech"]) == ("u2", "p2", "AUTH PLAIN")
    assert events(conversation(25, [b"EHLO a\r\nSTARTTLS\r\n", b"\x16\x03\x01AUTH PLAIN AHUAcA==\r\n"])) == []


def ber(tag, value):
    return bytes([tag, len(value)]) + value


def test_ldap_simple_bind_with_result():
    bind = ber(0x02, b"\x03") + ber(0x04, b"cn=admin,dc=x") + ber(0x80, b"Secret1")
    req = ber(0x30, ber(0x02, b"\x07") + ber(0x60, bind))
    resp = ber(0x30, ber(0x02, b"\x07") + ber(0x61, ber(0x0A, b"\x00") + ber(0x04, b"") + ber(0x04, b"")))
    e = events(conversation(389, [req], [resp]))
    assert e[0]["user"] == "cn=admin,dc=x" and e[0]["secret"] == "Secret1" and e[0]["accepted"] is True
    sasl = ber(0x30, ber(0x02, b"\x01") + ber(0x60, ber(0x02, b"\x03") + ber(0x04, b"") + ber(0xA3, ber(0x04, b"GSSAPI"))))
    assert events(conversation(389, [sasl])) == []


def test_snmp_and_tftp():
    pdu = ber(0xA0, ber(0x02, b"\x01") + ber(0x02, b"\x00") + ber(0x02, b"\x00") + ber(0x30, b""))
    v1 = ber(0x30, ber(0x02, b"\x00") + ber(0x04, b"private") + ber(0xA3, pdu[2:]))
    resp = ber(0x30, ber(0x02, b"\x01") + ber(0x04, b"public") + ber(0xA2, pdu[2:]))
    f = [(0, frame(CLIENT, SERVER, 5000, 161, 0, v1, l4="udp")), (0, frame(SERVER, CLIENT, 161, 5000, 0, resp, l4="udp")),
         (0, frame(CLIENT, SERVER, 5001, 69, 0, b"\x00\x02startup-config\x00octet\x00", l4="udp"))]
    e = events(f)
    assert [(x["proto"], x.get("version"), x.get("pdu"), x["secret"]) for x in e[:1]] == [("SNMP", "v1", "set", "private")]
    assert e[1]["proto"] == "TFTP" and e[1]["note"] == "write startup-config"


def test_http_basic_form_json_and_query():
    reqs = [b"GET /a HTTP/1.1\r\nHost: cam\r\nAuthorization: Basic " + base64.b64encode(b"admin:12345") + b"\r\n\r\n",
            b"POST /login HTTP/1.1\r\nHost: app\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 30\r\n\r\n"
            b"user=al%40x&pwd=Q%26w&go=1XXXX",
            b'POST /api/auth HTTP/1.1\r\nHost: api\r\nContent-Type: application/json\r\nContent-Length: 37\r\n\r\n{"email":"e@x","password":"J50n!"}   ',
            b"GET /cgi?user=u&passwd=pq HTTP/1.1\r\nHost: dvr\r\n\r\n",
            b"GET /search?q=password HTTP/1.1\r\nHost: wiki\r\n\r\n"]
    e = events(conversation(8080, reqs))
    got = [(x["user"], x["secret"], x["request"]) for x in e]
    assert got == [("admin", "12345", "GET cam/a"), ("al@x", "Q&w", "POST app/login"), ("e@x", "J50n!", "POST api/api/auth"),
                   ("u", "pq", "GET dvr/cgi")]


def test_mask_and_aggregate():
    assert cli.mask("Winter2024", False) == "W********4 (10 chars)" and cli.mask("ab", False) == "**" and cli.mask("x", True) == "x"
    ev = [cli.ev("FTP", (CLIENT, 1, SERVER, 21), "a", "pw12", accepted=None),
          cli.ev("FTP", ("10.0.0.21", 1, SERVER, 21), "a", "pw12", accepted=True),
          cli.ev("Telnet", (CLIENT, 1, SERVER, 23), "", "", "session")]
    rows = cli.aggregate(ev, False)
    ftp = [r for r in rows if r["protocol"] == "FTP"][0]
    assert ftp["credentials"][0]["count"] == 2 and ftp["credentials"][0]["accepted"] is True and ftp["clients"] == [CLIENT, "10.0.0.21"]
    assert "pw12" not in json.dumps(rows)
    f = {x.check: x for x in cli.findings(rows, "test")}
    assert f["cleartext-credential"].severity == "high" and "accepted" in f["cleartext-credential"].detail
    assert f["cleartext-session"].severity == "high" and f["cleartext-session"].port == 23


def test_lab_pcap():
    frames = list(pcap.read_file(os.path.join(DATA, "lab_cleartext.pcap")))
    rows = cli.aggregate(cli.analyse(frames), True)
    seen = {(r["protocol"], c["user"], c["secret"]) for r in rows for c in r["credentials"]}
    assert ("FTP", "backup", "Backup2023!") in seen and ("SMTP", "scanner@lab.local", "Scan-To-Mail1") in seen
    assert ("IMAP", "helpdesk", "Hd-pass 99") in seen and ("Telnet", "root", "toor123") in seen
    assert ("HTTP", "svc_web", "Spring!25") in seen and ("LDAP", "CN=svc_ldap,CN=Users,DC=lab,DC=local", "Ldap!Bind7") in seen
    assert [c["community"] for r in rows for c in r["communities"]] == ["n0c-r3ad"]
    assert {r["protocol"] for r in rows} == {"FTP", "HTTP", "IMAP", "LDAP", "POP3", "SMTP", "SNMP", "TFTP", "Telnet"}


def test_cli_with_pcap(tmp_path, capsys):
    out = tmp_path / "r.json"
    assert cli.main(["--pcap", os.path.join(DATA, "lab_cleartext.pcap"), "--format", "json", "-o", str(out), "-q"]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert "Backup2023!" not in json.dumps(data)
    assert len([f for f in data["findings"] if f["check"] == "cleartext-credential"]) == 8
