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
    categories |= set(re.findall(r'hookAll\(\s*"[^"]+"\s*,\s*"[^"]+"\s*,\s*"([a-z_]+)"', text))
    assert categories, "hooks.js harus memanggil emit()/hookAll()"
    assert categories <= HOOK_CATEGORIES
    for required in ("network", "dns", "sms", "contacts", "device_id", "location", "file", "prefs", "exec", "dex_load", "crypto"):
        assert required in categories


def test_hooks_js_covers_in_memory_dex_and_pinning():
    text = HOOKS_JS.read_text(encoding="utf-8")
    assert "dalvik.system.InMemoryDexClassLoader" in text      # payload yang tidak pernah ditulis ke disk
    assert "okhttp3.CertificatePinner" in text                 # bypass certificate pinning
    assert "TrustManagerImpl" in text


def test_resolve_apk_target_reads_static_json(tmp_path: Path):
    static_file = tmp_path / "static.json"
    static_file.write_text(json.dumps({
        "package": "com.example.spy",
        "main_activity": "com.example.spy.MainActivity",
    }), encoding="utf-8")
    target = resolve_apk_target(tmp_path / "dummy.apk", static_file)
    assert target.package == "com.example.spy"
    assert target.main_activity == "com.example.spy.MainActivity"


def test_resolve_apk_target_unreadable_manifest_returns_none(tmp_path: Path):
    # manifest dirusak (BadPack): jangan error, package dibaca dari perangkat setelah install
    target = resolve_apk_target(tmp_path / "missing.apk", None)
    assert target.package is None


def test_backend_selection(monkeypatch, tmp_path: Path):
    from modules.extract import dynamic_runner as dr
    monkeypatch.setenv("SANDBOX_BACKEND", "avd")
    assert dr.select_backend() == "avd"
    monkeypatch.setenv("SANDBOX_BACKEND", "wsl")
    assert dr.select_backend() == "wsl"
    monkeypatch.setenv("SANDBOX_BACKEND", "auto")
    monkeypatch.setenv("FP_LAB_HOME", str(tmp_path))       # lab WSL tidak terpasang -> avd
    assert dr.select_backend() == "avd"
    monkeypatch.setenv("SANDBOX_BACKEND", "vbox")
    import pytest
    with pytest.raises(ValueError):
        dr.select_backend()


def test_no_hardcoded_laptop_paths_without_fallback():
    from modules.extract import dynamic_runner as dr
    src = Path(dr.__file__).read_text(encoding="utf-8")
    # path D:\\ hanya boleh sebagai kandidat terakhir, bukan default env
    assert 'setdefault("ANDROID_SDK_ROOT"' not in src
    assert 'setdefault("ANDROID_AVD_HOME"' not in src


class _FakeAdb:
    """Meniru `adb shell` untuk uji isolasi tanpa emulator."""

    def __init__(self, isolated: bool):
        self.isolated = isolated

    def __call__(self, adb_bin, *args, timeout=30, check=False):
        import subprocess
        cmd = args[-1] if args and args[0] == "shell" else " ".join(args)
        out, rc = "", 0
        if cmd.startswith("iptables -S"):
            out = "-P OUTPUT DROP\n-P OUTPUT DROP\n" if self.isolated else "-P OUTPUT ACCEPT\n-P OUTPUT ACCEPT\n"
        elif cmd.startswith("settings get"):
            out = "10.0.2.2:8080\n" if self.isolated else "null\n"
        elif cmd.startswith("ls /system"):
            rc = 0
        elif cmd.startswith("ping -c 1 -W 2 8.8.8.8"):
            rc = 1 if self.isolated else 0
        elif cmd.startswith("nc -w 3 1.1.1.1"):
            out = "rc=1\n" if self.isolated else "rc=0\n"
        elif cmd.startswith("ping -c 1 -W 1 example.com"):
            out = "PING example.com (10.0.2.2) 56(84) bytes" if self.isolated else "PING example.com (93.184.215.14)"
        elif "nc -w 5" in cmd:
            out = "HTTP/1.1 200 OK\r\nServer: INetSim-Sandbox/1.0\r\n" if self.isolated else "HTTP/1.1 200 OK\r\nServer: ECS\r\n"
        return subprocess.CompletedProcess(args, rc, out, "")


def test_isolation_selftest_pass_and_fail(monkeypatch):
    from modules.extract import dynamic_runner as dr
    monkeypatch.setattr(dr, "_adb", _FakeAdb(isolated=True))
    ok = dr.isolation_selftest("adb")
    assert ok["pass"] and len(ok["tests"]) >= 8

    # cold boot tanpa iptables (dulu: snapshot gagal dimuat = internet terbuka) -> harus GAGAL
    monkeypatch.setattr(dr, "_adb", _FakeAdb(isolated=False))
    bad = dr.isolation_selftest("adb")
    assert not bad["pass"]
    failed = {t["test"] for t in bad["tests"] if not t["pass"]}
    assert {"firewall emulator aktif", "ping 8.8.8.8", "HTTP ke IP publik langsung"} <= failed


def test_report_marks_failed_selftest_as_not_isolated():
    # isolation.json dari selftest dibaca report: log DNS/HTTP yang terlihat bersih tidak cukup
    from modules.report.report_builder import isolation_check
    lab = {"selftest": {"pass": False, "tests": [{"test": "ping 8.8.8.8", "expect": "gagal", "pass": False}]}}
    dns = [(1, {"query": "a.example", "answered_ip": "10.0.2.2"})]
    assert isolation_check(dns, [], "ok", lab)["status"] == "fail"


def test_mitm_addon_blocks_every_upstream_connection(tmp_path: Path, monkeypatch):
    import importlib.util
    import pytest
    pytest.importorskip("mitmproxy")
    monkeypatch.setenv("SANDBOX_EVENTS_PATH", str(tmp_path / "events.jsonl"))
    spec = importlib.util.spec_from_file_location("mitm_addon", Path("lab/scripts/mitm_sandbox_addon.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _Server:
        address = ("203.0.113.7", 443)
        error = None

    class _Data:
        server = _Server()

    data = _Data()
    mod.OfflineSandboxResponder().server_connect(data)
    assert data.server.error                     # koneksi ke luar ditolak
    assert "upstream_blocked" in (tmp_path / "events.jsonl").read_text(encoding="utf-8")


def test_gateway_refuses_when_port_taken(tmp_path: Path, monkeypatch):
    # port proxy dipakai program lain -> mitmdump gagal bind -> harus error, bukan lanjut tanpa sinkhole
    import socket
    import pytest
    pytest.importorskip("mitmproxy")
    from modules.extract import dynamic_runner as dr
    blocker = socket.socket()
    blocker.bind(("127.0.0.1", 0))
    blocker.listen()
    port = blocker.getsockname()[1]
    monkeypatch.setattr(dr, "DEFAULT_PROXY_PORT", port)
    for name in ("DEFAULT_DNS_PORT", "DEFAULT_FAKE_HTTP_PORT", "DEFAULT_TRANSPARENT_PORT"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if name == "DEFAULT_DNS_PORT" else socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        monkeypatch.setattr(dr, name, s.getsockname()[1])
        s.close()
    gw = dr.FakeGateway(tmp_path)
    try:
        with pytest.raises(RuntimeError, match="mitmdump mati"):
            gw.start()
        assert not gw.procs
    finally:
        gw.stop()
        blocker.close()
