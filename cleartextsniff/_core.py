"""Shared core of the BegdeBekir network tools: targets, scope, concurrency, findings and output.

This file is vendored into every tool (as ``_core.py``) so each tool installs and runs on its own.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import inspect
import io
import ipaddress
import json
import os
import socket
import ssl
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Iterable, Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
DEFAULT_MAX_HOSTS = 65536


# --------------------------------------------------------------------------- findings


@dataclass
class Finding:
    """One security finding. ``check`` is a stable machine id, ``title`` a one-line human summary."""

    host: str
    port: Optional[int]
    check: str
    title: str
    severity: str
    detail: str = ""
    evidence: dict = field(default_factory=dict)
    remediation: str = ""

    def __post_init__(self) -> None:
        if self.severity not in _SEV_RANK:
            raise ValueError("unknown severity " + repr(self.severity))
        if not isinstance(self.evidence, dict) or not isinstance(self.remediation, str):
            raise TypeError("Finding(%s): evidence must be a dict and remediation a str" % self.check)


def sev_at_least(sev: str, minimum: str) -> bool:
    return _SEV_RANK[sev] >= _SEV_RANK[minimum]


# --------------------------------------------------------------------------- targets


@dataclass(frozen=True)
class Target:
    host: str
    port: Optional[int] = None
    service: str = ""


class TargetError(ValueError):
    pass


def _expand_range(tok: str) -> list[str]:
    """``10.0.0.1-10.0.0.20`` or ``10.0.0.1-20``."""
    a, b = tok.split("-", 1)
    start = ipaddress.ip_address(a.strip())
    b = b.strip()
    if b.isdigit() and start.version == 4:
        end = ipaddress.ip_address(".".join(str(start).split(".")[:3] + [b]))
    else:
        end = ipaddress.ip_address(b)
    if end.version != start.version or int(end) < int(start):
        raise TargetError("bad range " + tok)
    if int(end) - int(start) >= DEFAULT_MAX_HOSTS * 16:
        raise TargetError("range too large: " + tok)
    return [str(ipaddress.ip_address(i)) for i in range(int(start), int(end) + 1)]


def _split_host_port(tok: str) -> tuple[str, Optional[int]]:
    if tok.startswith("["):  # [v6]:port
        h, _, rest = tok[1:].partition("]")
        return h, int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
    if tok.count(":") == 1:
        h, p = tok.split(":")
        if p.isdigit():
            return h, int(p)
    return tok, None


def expand_token(tok: str) -> list[Target]:
    tok = tok.strip()
    if not tok or tok.startswith("#"):
        return []
    tok = tok.split("#", 1)[0].strip()
    for prefix in ("http://", "https://"):
        if tok.lower().startswith(prefix):
            tok = tok[len(prefix):].split("/", 1)[0]
    if "/" in tok:
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError as e:
            raise TargetError("bad network " + tok) from e
        if net.num_addresses > DEFAULT_MAX_HOSTS * 16:
            raise TargetError("network too large: " + tok)
        hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
        return [Target(str(h)) for h in hosts]
    host, port = _split_host_port(tok)
    if "-" in host and not any(c.isalpha() for c in host.replace("-", "")):
        try:
            return [Target(h, port) for h in _expand_range(host)]
        except ValueError as e:
            raise TargetError(str(e)) from e
    try:
        return [Target(str(ipaddress.ip_address(host)), port)]
    except ValueError:
        pass
    if not all(c.isalnum() or c in "-._" for c in host):
        raise TargetError("not a host, IP, range or network: " + tok)
    return [Target(host.lower().rstrip("."), port)]


def read_lines(path: str) -> list[str]:
    if path == "-":
        return sys.stdin.read().splitlines()
    with open(path, encoding="utf-8-sig") as fh:
        return fh.read().splitlines()


def targets_from_results(path: str, services: Iterable[str] = (), ports: Iterable[int] = ()) -> list[Target]:
    """Targets from another tool's JSON output (``-o x.json``). Rows with a matching service or port are kept;
    with no filter every host is kept once."""
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    rows = doc.get("results", []) if isinstance(doc, dict) else doc
    services = {s.lower() for s in services}
    ports = set(ports)
    out: list[Target] = []
    for r in rows:
        if not isinstance(r, dict) or not r.get("host"):
            continue
        host = str(r["host"])
        if r.get("alive") is False:
            continue
        open_ports = r.get("open_ports")
        if isinstance(open_ports, list):  # HostSweep / PortProbe host summaries
            for p in open_ports:
                pn = p.get("port") if isinstance(p, dict) else p
                sv = (p.get("service", "") if isinstance(p, dict) else "") or ""
                if not services and not ports or (pn in ports or sv.lower() in services):
                    out.append(Target(host, int(pn), sv))
            if not open_ports and not services and not ports:
                out.append(Target(host))
            continue
        port = r.get("port")
        sv = str(r.get("service") or "")
        if not sv and str(r.get("url", "")).lower().startswith(("http://", "https://")):
            sv = "https" if str(r["url"]).lower().startswith("https") else "http"  # WebInventory / PanelHunter rows
        if not services and not ports:
            out.append(Target(host, int(port) if port else None, sv))
        elif (port in ports) or (sv.lower() in services):
            out.append(Target(host, int(port) if port else None, sv))
    return out


def build_targets(args: argparse.Namespace, services: Iterable[str] = (), ports: Iterable[int] = ()) -> list[Target]:
    toks: list[str] = list(getattr(args, "targets", []) or [])
    for f in getattr(args, "input_list", []) or []:
        toks.extend(read_lines(f))
    out: list[Target] = []
    for t in toks:
        out.extend(expand_token(t))
    for f in getattr(args, "from_results", []) or []:
        out.extend(targets_from_results(f, services, ports))
    excluded: list[Any] = []
    for e in getattr(args, "exclude", []) or []:
        for part in e.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                excluded.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                excluded.append(part.lower())
    seen = set()
    final: list[Target] = []
    for t in out:
        if t in seen or _is_excluded(t.host, excluded):
            continue
        seen.add(t)
        final.append(t)
    limit = getattr(args, "max_hosts", DEFAULT_MAX_HOSTS)
    if len({t.host for t in final}) > limit:
        raise TargetError("%d hosts exceed --max-hosts %d (raise it if this is intended)" % (len({t.host for t in final}), limit))
    return final


def _is_excluded(host: str, excluded: list[Any]) -> bool:
    if not excluded:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host.lower() in excluded
    return any(not isinstance(e, str) and ip.version == e.version and ip in e for e in excluded)


def with_ports(targets: list[Target], default_ports: Iterable[int], explicit: Optional[list[int]] = None) -> list[Target]:
    """Gives every target without a port each default port (or the ports given with ``-p``)."""
    ports = list(explicit or default_ports)
    out: list[Target] = []
    seen = set()
    for t in targets:
        for p in ([t.port] if t.port else ports):
            k = (t.host, p)
            if k not in seen:
                seen.add(k)
                out.append(Target(t.host, p, t.service))
    return out


def parse_ports(spec: str) -> list[int]:
    """``22,80,443,8000-8100``."""
    out: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            lo, hi = int(a), int(b)
            if not (0 < lo <= hi < 65536):
                raise TargetError("bad port range " + part)
            out.extend(range(lo, hi + 1))
        else:
            p = int(part)
            if not 0 < p < 65536:
                raise TargetError("bad port " + part)
            out.append(p)
    return sorted(set(out))


# --------------------------------------------------------------------------- concurrency


class RateLimiter:
    """Token bucket shared by all workers: at most ``rate`` new operations per second (0 = unlimited)."""

    def __init__(self, rate: float) -> None:
        self.rate = rate
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        if self.rate <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            if self._next > now:
                await asyncio.sleep(self._next - now)
                now = self._next
            self._next = max(now, self._next) + 1.0 / self.rate


async def run_all(items: list, worker: Callable[[Any], Any], concurrency: int = 64, rate: float = 0,
                  progress: bool = False, label: str = "") -> list:
    """Runs ``worker`` (async, or blocking — then in a thread) for every item; returns results in input order.
    A worker that raises yields ``None`` for its item; errors never stop the run."""
    sem = asyncio.Semaphore(max(1, concurrency))
    limiter = RateLimiter(rate)
    results: list = [None] * len(items)
    done = 0
    is_async = inspect.iscoroutinefunction(worker)
    show = progress and sys.stderr.isatty() and len(items) > 20

    async def one(i: int, item: Any) -> None:
        nonlocal done
        async with sem:
            await limiter.wait()
            try:
                res = await worker(item) if is_async else await asyncio.to_thread(worker, item)
                if inspect.isawaitable(res):  # a lambda that returns a coroutine
                    res = await res
                results[i] = res
            except Exception as e:  # noqa: BLE001 — one bad host must not end the scan
                debug("worker error on %r: %s: %s" % (item, type(e).__name__, e))
            done += 1
            if show and (done % 25 == 0 or done == len(items)):
                sys.stderr.write("\r[%s] %d/%d" % (label, done, len(items)))
                sys.stderr.flush()

    await asyncio.gather(*(one(i, it) for i, it in enumerate(items)))
    if show:
        sys.stderr.write("\n")
    return results


# --------------------------------------------------------------------------- network helpers


async def tcp_open(host: str, port: int, timeout: float, tls: bool = False):
    """Opens a TCP (optionally TLS, no certificate validation) connection or raises ``OSError`` / ``TimeoutError``."""
    ctx = None
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            pass
    return await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=host if tls else None), timeout)


async def close(writer) -> None:
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 2)
    except Exception:  # noqa: BLE001
        pass


async def read_some(reader, timeout: float, limit: int = 65536) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(limit), timeout)
    except (asyncio.TimeoutError, OSError, ConnectionError):
        return b""


async def read_exact(reader, n: int, timeout: float) -> bytes:
    return await asyncio.wait_for(reader.readexactly(n), timeout)


def tcp_exchange(host: str, port: int, data: bytes, timeout: float, read: int = 65536) -> bytes:
    """Blocking helper: connect, send, read one chunk."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        if data:
            s.sendall(data)
        s.settimeout(timeout)
        try:
            return s.recv(read)
        except socket.timeout:
            return b""


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def printable(b: bytes, limit: int = 200) -> str:
    s = b.decode("utf-8", "replace")
    s = "".join(c if c.isprintable() or c in "\t" else "." for c in s)
    return s[:limit]


# --------------------------------------------------------------------------- output

_DEBUG = False


def hostport(host: str, port) -> str:
    """host:port, with IPv6 addresses in brackets; just the host when there is no port."""
    if not port:
        return host
    return ("[%s]:%d" if ":" in host else "%s:%d") % (host, port)


def debug(msg: str) -> None:
    if _DEBUG:
        sys.stderr.write("[debug] " + msg + "\n")


def info(msg: str, quiet: bool = False) -> None:
    if not quiet:
        sys.stderr.write(msg + "\n")


def warn(msg: str) -> None:
    sys.stderr.write("warning: " + msg + "\n")


_COLORS = {"critical": "\033[1;35m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}


def _color(text: str, sev: str, on: bool) -> str:
    return (_COLORS.get(sev, "") + text + "\033[0m") if on else text


def table(rows: list[dict], columns: list[tuple[str, str]], color_key: Optional[str] = None, color: bool = False,
          max_width: int = 60) -> str:
    """Plain-text table. ``columns`` is a list of (key, header)."""
    if not rows:
        return ""

    def cell(r: dict, k: str) -> str:
        v = r.get(k, "")
        if isinstance(v, (list, tuple)):
            v = ", ".join(str(x) for x in v)
        elif isinstance(v, bool):
            v = "yes" if v else "no"
        elif v is None:
            v = ""
        s = str(v).replace("\n", " ")
        return s if len(s) <= max_width else s[: max_width - 1] + "…"

    widths = [max(len(h), *(len(cell(r, k)) for r in rows)) for k, h in columns]
    lines = ["  ".join(h.ljust(w) for (k, h), w in zip(columns, widths)).rstrip(),
             "  ".join("-" * w for w in widths)]
    for r in rows:
        line = "  ".join(cell(r, k).ljust(w) for (k, _), w in zip(columns, widths)).rstrip()
        lines.append(_color(line, str(r.get(color_key, "")), color) if color_key else line)
    return "\n".join(lines)


def findings_table(findings: list[Finding], color: bool = False) -> str:
    rows = [dict(sev=f.severity.upper(), severity=f.severity, target=hostport(f.host, f.port),
                 title=f.title) for f in sorted(findings, key=lambda f: (-_SEV_RANK[f.severity], f.host, f.port or 0))]
    return table(rows, [("sev", "SEVERITY"), ("target", "TARGET"), ("title", "FINDING")], "severity", color, 110)


@dataclass
class Report:
    tool: str
    version: str
    started: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    finished: str = ""
    arguments: list = field(default_factory=list)
    targets: int = 0
    results: list = field(default_factory=list)
    findings: list = field(default_factory=list)

    def finish(self) -> None:
        self.finished = datetime.now(timezone.utc).isoformat(timespec="seconds")

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [asdict(f) if isinstance(f, Finding) else f for f in self.findings]
        d["summary"] = {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}
        return d


def write_report(report: Report, args: argparse.Namespace, columns: list[tuple[str, str]],
                 color_key: Optional[str] = None) -> None:
    """Writes the human table to stdout and, with ``-o``, the chosen format to a file (format from the extension)."""
    report.finish()
    min_sev = getattr(args, "min_severity", "info")
    report.findings = [f for f in report.findings if sev_at_least(f.severity, min_sev)]
    fmt = getattr(args, "format", None)
    color = sys.stdout.isatty() and not getattr(args, "no_color", False) and os.environ.get("NO_COLOR") is None
    if fmt in (None, "table"):
        out = table(report.results, columns, color_key, color) if report.results else ""
        if out and not getattr(args, "findings_only", False):
            print(out)
            print()
        if report.findings:
            print(findings_table(report.findings, color))
        summary = ", ".join("%d %s" % (n, s) for s, n in reversed(list(report.to_dict()["summary"].items())) if n)
        info("%s: %d target(s), %d result(s), %d finding(s)%s" % (report.tool, report.targets, len(report.results),
                                                                  len(report.findings), " — " + summary if summary else ""),
             getattr(args, "quiet", False))
    elif fmt == "json":
        print(json.dumps(report.to_dict(), indent=2, default=str))
    elif fmt == "jsonl":
        for r in report.results:
            print(json.dumps(r, default=str))
    elif fmt == "csv":
        sys.stdout.write(to_csv(report.results, columns))
    for path in getattr(args, "output", []) or []:
        ext = os.path.splitext(path)[1].lower()
        with open(path, "w", encoding="utf-8", newline="") as fh:
            if ext == ".csv":
                fh.write(to_csv(report.results, columns))
            elif ext == ".jsonl":
                fh.writelines(json.dumps(r, default=str) + "\n" for r in report.results)
            elif ext in (".md", ".markdown"):
                fh.write(to_markdown(report, columns))
            else:
                json.dump(report.to_dict(), fh, indent=2, default=str)
        info("wrote " + path, getattr(args, "quiet", False))


def _csv_safe(v: Any) -> str:
    if isinstance(v, (list, tuple)):
        v = "; ".join(str(x) for x in v)
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def to_csv(rows: list[dict], columns: list[tuple[str, str]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([h for _, h in columns])
    for r in rows:
        w.writerow([_csv_safe(r.get(k)) for k, _ in columns])
    return buf.getvalue()


def _md(v: Any) -> str:
    if isinstance(v, (list, tuple)):
        v = ", ".join(str(x) for x in v)
    return ("" if v is None else str(v)).replace("|", "\\|").replace("\n", " ")


def to_markdown(report: Report, columns: list[tuple[str, str]]) -> str:
    out = ["# %s results" % report.tool, "", "%s %s · %s · %d target(s)" % (report.tool, report.version, report.started, report.targets), ""]
    if report.findings:
        out += ["## Findings", "", "| Severity | Target | Finding | Detail |", "|---|---|---|---|"]
        for f in sorted(report.findings, key=lambda f: (-_SEV_RANK[f.severity], f.host)):
            out.append("| %s | %s | %s | %s |" % (f.severity.upper(), _md(hostport(f.host, f.port)), _md(f.title), _md(f.detail)))
        out.append("")
    if report.results:
        out += ["## Results", "", "| " + " | ".join(h for _, h in columns) + " |", "|" + "---|" * len(columns)]
        for r in report.results:
            out.append("| " + " | ".join(_md(r.get(k)) for k, _ in columns) + " |")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- CLI


def base_parser(prog: str, description: str, version: str, epilog: str = "") -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=prog, description=description, epilog=epilog,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    g = p.add_argument_group("targets")
    g.add_argument("targets", nargs="*", metavar="TARGET",
                   help="IP, hostname, CIDR (10.0.0.0/24), range (10.0.0.1-50) or host:port")
    g.add_argument("-iL", "--input-list", action="append", metavar="FILE", help="read targets from a file (one per line, '-' = stdin)")
    g.add_argument("--from", dest="from_results", action="append", metavar="JSON",
                   help="read targets from another tool's JSON output (e.g. portprobe -o scan.json)")
    g.add_argument("--exclude", action="append", metavar="LIST", help="comma-separated IPs / networks / hostnames to skip")
    g.add_argument("--max-hosts", type=int, default=DEFAULT_MAX_HOSTS, help="safety limit on the number of hosts (default %(default)s)")
    t = p.add_argument_group("speed")
    t.add_argument("-c", "--concurrency", type=int, default=64, help="parallel connections (default %(default)s)")
    t.add_argument("--rate", type=float, default=0, help="max new connections per second, 0 = unlimited (default)")
    t.add_argument("-t", "--timeout", type=float, default=3.0, help="network timeout in seconds (default %(default)s)")
    o = p.add_argument_group("output")
    o.add_argument("-o", "--output", action="append", metavar="FILE", help="write results to FILE (.json, .jsonl, .csv or .md); repeatable")
    o.add_argument("--format", choices=("table", "json", "jsonl", "csv"), help="stdout format (default table)")
    o.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide findings below this severity")
    o.add_argument("--findings-only", action="store_true", help="print only findings, not the results table")
    o.add_argument("--no-color", action="store_true", help="disable colours (NO_COLOR is honoured too)")
    o.add_argument("-q", "--quiet", action="store_true", help="no progress or summary on stderr")
    o.add_argument("--debug", action="store_true", help="log per-host errors to stderr")
    p.add_argument("-V", "--version", action="version", version="%(prog)s " + version)
    return p


def main_wrapper(fn: Callable[[argparse.Namespace], Awaitable[int]], parser: argparse.ArgumentParser, argv=None) -> int:
    global _DEBUG
    args = parser.parse_args(argv)
    _DEBUG = bool(getattr(args, "debug", False))
    ok = getattr(args, "no_targets_ok", False)
    ok = ok(args) if callable(ok) else ok  # a tool may run without targets in some modes (e.g. --listen)
    if not (args.targets or args.input_list or args.from_results) and not ok:
        parser.error("no targets — give IPs / networks, -iL FILE or --from results.json")
    if sys.platform == "win32" and sys.version_info < (3, 8):  # pragma: no cover
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    try:
        return asyncio.run(fn(args))
    except TargetError as e:
        parser.error(str(e))
    except KeyboardInterrupt:
        sys.stderr.write("\ninterrupted\n")
        return 130
    return 1
