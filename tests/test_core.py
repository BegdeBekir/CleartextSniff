"""Tests for the shared core (targets, ports, concurrency, output). Generated from net/core — same in every tool."""
import asyncio
import json

import pytest

from cleartextsniff import _core as core
from cleartextsniff.cli import parser


def test_expand_cidr_and_range():
    assert [t.host for t in core.expand_token("10.0.0.0/30")] == ["10.0.0.1", "10.0.0.2"]
    assert [t.host for t in core.expand_token("10.0.0.1-3")] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert core.expand_token("# comment") == []


def test_expand_host_port_and_url():
    t = core.expand_token("10.1.1.1:8443")[0]
    assert (t.host, t.port) == ("10.1.1.1", 8443)
    assert core.expand_token("https://Intranet.Corp.local/x")[0].host == "intranet.corp.local"


def test_bad_target_rejected():
    with pytest.raises(core.TargetError):
        core.expand_token("bad host!")


def test_parse_ports():
    assert core.parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    with pytest.raises(core.TargetError):
        core.parse_ports("70000")


def test_finding_severity_validated():
    with pytest.raises(ValueError):
        core.Finding("h", 1, "c", "t", "urgent")
    assert core.sev_at_least("high", "medium") and not core.sev_at_least("low", "medium")


def test_targets_from_results(tmp_path):
    data = {"results": [{"host": "10.0.0.5", "port": 445, "service": "microsoft-ds"},
                        {"host": "10.0.0.6", "port": 22, "service": "ssh"},
                        {"host": "10.0.0.7", "open_ports": [445, 3389]}]}
    p = tmp_path / "scan.json"
    p.write_text(json.dumps(data))
    hosts = {t.host for t in core.targets_from_results(str(p), ports=(445,))}
    assert hosts == {"10.0.0.5", "10.0.0.7"}


def test_run_all_async_and_sync():
    async def double(x):
        return x * 2
    assert asyncio.run(core.run_all([1, 2, 3], double, 2, 0, False)) == [2, 4, 6]
    assert asyncio.run(core.run_all([1, 2], lambda x: x + 1, 2, 0, False)) == [2, 3]


def test_csv_formula_injection_guard():
    out = core.to_csv([{"a": "=cmd()"}], [("a", "A")])
    assert "'=cmd()" in out


def test_markdown_report():
    r = core.Report("x", "1.0", targets=1, results=[{"host": "h|1"}],
                    findings=[core.Finding("h", 445, "c", "Title", "high", "detail")])
    md = core.to_markdown(r, [("host", "HOST")])
    assert "| HIGH | h:445 | Title | detail |" in md and "h\\|1" in md
    assert r.to_dict()["summary"]["high"] == 1


def test_parser_builds_and_requires_targets():
    p = parser()
    args = p.parse_args(["10.0.0.1", "-o", "x.json"])
    assert args.targets == ["10.0.0.1"]
    if not getattr(p.parse_args([]), "no_targets_ok", False):
        with pytest.raises(SystemExit):
            core.main_wrapper(lambda a: None, parser(), [])
