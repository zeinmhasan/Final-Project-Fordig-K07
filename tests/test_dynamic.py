"""Unit tests untuk Modul 3: Extract & Fake Gateway (Peran B).

Berjalan cepat tanpa memerlukan emulator aktif.
"""
from __future__ import annotations

import json
import re
import socket
import struct
from pathlib import Path

from lab.scripts.fake_dns import _build_dns_response
from modules.common.contracts import HOOK_CATEGORIES, validate_dns_event
from modules.extract.dynamic_runner import HOOKS_JS, resolve_apk_target


def _make_dns_query(domain: str, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", qtype, 1)
    return header + question


def test_fake_dns_answers_a_query_with_internal_ip():
    req = _make_dns_query("evil-c2.example", qtype=1)
    resp, qname, qtype = _build_dns_response(req, "10.0.2.2")
    assert qname == "evil-c2.example"
    assert qtype == 1
    # Last 4 bytes of response must be 10.0.2.2
    assert resp[-4:] == socket.inet_aton("10.0.2.2")
    assert validate_dns_event({
        "ts_utc": "2026-12-13T06:00:00Z",
        "query": qname,
        "answered_ip": "10.0.2.2",
    }) == []


def test_fake_dns_aaaa_returns_no_answer_to_force_ipv4():
    req = _make_dns_query("evil-c2.example", qtype=28)
    resp, qname, qtype = _build_dns_response(req, "10.0.2.2")
    assert qname == "evil-c2.example"
    assert qtype == 28
    ancount = struct.unpack("!H", resp[6:8])[0]
    assert ancount == 0


def test_hooks_js_categories_match_contract():
    text = HOOKS_JS.read_text(encoding="utf-8")
    categories = set(re.findall(r'emit\(\s*"([a-z_]+)"', text))
    assert categories, "hooks.js harus memanggil emit()"
    assert categories <= HOOK_CATEGORIES
    for required in ("network", "dns", "sms", "contacts", "device_id", "location", "file", "prefs", "exec", "dex_load", "crypto"):
        assert required in categories


def test_resolve_apk_target_reads_static_json(tmp_path: Path):
    static_file = tmp_path / "static.json"
    static_file.write_text(json.dumps({
        "package": "com.example.spy",
        "main_activity": "com.example.spy.MainActivity",
    }), encoding="utf-8")
    target = resolve_apk_target(tmp_path / "dummy.apk", static_file)
    assert target.package == "com.example.spy"
    assert target.main_activity == "com.example.spy.MainActivity"
