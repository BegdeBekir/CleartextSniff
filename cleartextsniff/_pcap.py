"""Passive capture without libpcap: live frames from an AF_PACKET socket (Linux, root / CAP_NET_RAW) and the
classic pcap / pcapng file formats (read both, write pcap). Frames are returned as (timestamp, bytes) with an
Ethernet header; Linux cooked captures (SLL) are rewritten to Ethernet framing on read."""
from __future__ import annotations

import os
import select
import socket
import struct
import time
from typing import Callable, Iterator, Optional

LINK_ETHERNET = 1
LINK_SLL = 113
ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1
PACKET_MR_ALLMULTI = 2


class CaptureError(OSError):
    pass


# --------------------------------------------------------------------------- files

def _sll_to_ether(frame: bytes) -> Optional[bytes]:
    """Linux cooked header (16 bytes) -> Ethernet: destination unknown (zeros), source from the header, then the
    protocol as EtherType, or an 802.3 length field when the payload is 802.2 LLC (protocol 0x0004)."""
    if len(frame) < 16:
        return None
    halen = struct.unpack_from(">H", frame, 4)[0]
    src = frame[6:6 + min(halen, 6)].ljust(6, b"\x00")
    proto = struct.unpack_from(">H", frame, 14)[0]
    body = frame[16:]
    if proto == 0x0004:
        return b"\x00" * 6 + src + struct.pack(">H", len(body)) + body
    return b"\x00" * 6 + src + struct.pack(">H", proto) + body


def _link(frame: bytes, linktype: int) -> Optional[bytes]:
    if linktype == LINK_ETHERNET:
        return frame
    if linktype == LINK_SLL:
        return _sll_to_ether(frame)
    return None


def read_file(path: str) -> Iterator[tuple[float, bytes]]:
    """Frames of a pcap or pcapng file (Ethernet or Linux cooked link types; others are skipped)."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise ValueError("%s: too short for a capture file" % path)
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        yield from _read_pcap(data)
    elif magic == b"\x0a\x0d\x0d\x0a":
        yield from _read_pcapng(data)
    else:
        raise ValueError("%s: not a pcap / pcapng file" % path)


def _read_pcap(data: bytes):
    e = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = data[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack_from(e + "I", data, 20)[0] & 0xFFFF
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack_from(e + "IIII", data, off)
        off += 16
        frame = data[off:off + incl]
        off += incl
        fr = _link(frame, linktype)
        if fr is not None:
            yield sec + frac / (1e9 if nano else 1e6), fr


def _read_pcapng(data: bytes):
    e, links, off = "<", [], 0
    while off + 12 <= len(data):
        btype = struct.unpack_from(e + "I", data, off)[0]
        if btype == 0x0A0D0D0A:
            e = "<" if data[off + 8:off + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            links = []
        blen = struct.unpack_from(e + "I", data, off + 4)[0]
        if blen < 12 or off + blen > len(data):
            break
        body = data[off + 8:off + blen - 4]
        if btype == 1:                                        # interface description
            links.append(struct.unpack_from(e + "H", body)[0])
        elif btype == 6 and len(body) >= 20:                  # enhanced packet
            iface, hi, lo, cap, _ = struct.unpack_from(e + "IIIII", body)
            fr = _link(body[20:20 + cap], links[iface] if iface < len(links) else LINK_ETHERNET)
            if fr is not None:
                yield ((hi << 32) | lo) / 1e6, fr
        elif btype == 3 and len(body) >= 4:                   # simple packet
            fr = _link(body[4:], links[0] if links else LINK_ETHERNET)
            if fr is not None:
                yield 0.0, fr
        off += blen


def write_file(path: str, frames) -> int:
    """Writes (timestamp, frame) pairs as a classic little-endian Ethernet pcap; returns the number written."""
    n = 0
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, LINK_ETHERNET))
        for ts, fr in frames:
            f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(fr), len(fr)) + fr)
            n += 1
    return n


# --------------------------------------------------------------------------- live

def default_interface() -> str:
    """The first interface that is up and not loopback (Linux /sys/class/net)."""
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except OSError:
        return ""
    for n in names:
        if n == "lo":
            continue
        try:
            with open("/sys/class/net/%s/operstate" % n) as f:
                if f.read().strip() in ("up", "unknown"):
                    return n
        except OSError:
            continue
    return ""


def capture(iface: str, seconds: float, keep: Optional[Callable[[bytes], bool]] = None, max_frames: int = 200000,
            stop: Optional[Callable[[], bool]] = None, promisc: bool = False) -> list[tuple[float, bytes]]:
    """Listens on ``iface`` for ``seconds`` and returns the frames ``keep`` accepts (all when None). The interface
    joins all multicast groups (not promiscuous mode) so switch protocols to 01:00:0c:cc:cc:cc / 01:80:c2:00:00:xx
    arrive; with ``promisc`` the interface also takes unicast frames for other hosts (a SPAN / mirror port, a hub,
    a wireless monitor). The membership ends with the socket. Nothing is sent. Raises CaptureError without Linux or without the privilege."""
    if not hasattr(socket, "AF_PACKET"):
        raise CaptureError("live capture needs Linux (AF_PACKET); capture with tcpdump / Wireshark and use --pcap")
    iface = iface or default_interface()
    if not iface:
        raise CaptureError("no network interface found; give one with -i")
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    except PermissionError as e:
        raise CaptureError("raw capture needs root or CAP_NET_RAW (%s)" % e) from e
    out = []
    try:
        s.bind((iface, 0))
        try:
            idx = socket.if_nametoindex(iface)
            s.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, struct.pack("iHH8s", idx, PACKET_MR_ALLMULTI, 0, b""))
            if promisc:
                s.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, struct.pack("iHH8s", idx, PACKET_MR_PROMISC, 0, b""))
        except OSError:
            pass
        end = time.time() + seconds
        while len(out) < max_frames:
            left = end - time.time()
            if left <= 0 or (stop and stop()):
                break
            r, _, _ = select.select([s], [], [], min(left, 1.0))
            if not r:
                continue
            fr, addr = s.recvfrom(65535)
            if addr[2] == socket.PACKET_OUTGOING:
                continue
            if keep is None or keep(fr):
                out.append((time.time(), fr))
    except OSError as e:
        raise CaptureError("%s: %s" % (iface, e)) from e
    finally:
        s.close()
    return out
