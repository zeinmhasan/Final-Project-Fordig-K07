import json
import shutil
from pathlib import Path

from modules.common.custody import log_custody, read_custody
from modules.report import report_builder
from modules.report.report_builder import evidence_href, isolation_check

FIXTURES = Path(__file__).parent / "fixtures"
ALL = ["static.json", "hooks.log", "dns.log", "flows.har", "iocs.json", "rules.yar"]


def _case(tmp_path, files=ALL):
    case = tmp_path / "case"
    case.mkdir()
    for f in files:
        shutil.copyfile(FIXTURES / f, case / f)
    log_custody(case, "test", "hash_input", note="awal")
    (case / "triage_summary.json").write_text(json.dumps({
        "sample": {"sha256": "5d41402abc4b2a76b9719d911017c5925d41402abc4b2a76b9719d911017c592",
                   "md5": "5d41402abc4b2a76b9719d911017c592", "input": "sample.zip"},
        "steps": {"collect": {"status": "ok"}, "extract": {"status": "ok"}},
        "integrity": {"input_unchanged": True},
    }), encoding="utf-8")
    return case


def test_full_report(tmp_path):
    case = _case(tmp_path)
    html = report_builder.run(case, pdf=False).read_text(encoding="utf-8")
    assert "com.example.fakebank" in html
    assert "sample.zip" in html                                       # nama file bukti asli, bukan salinan kerja
    assert 'href="#hooks-5"' in html and 'id="hooks-5"' in html       # bukti tertaut ke lampiran
    assert 'href="#har-0"' in html and 'id="har-0"' in html
    assert "Terisolasi" in html
    assert "Bukan hasil analisis asli" not in html
    assert read_custody(case)[-1]["action"] == "build_report"


def test_static_only_report(tmp_path):
    case = _case(tmp_path, files=["static.json"])
    html = report_builder.run(case, pdf=False).read_text(encoding="utf-8")
    assert "READ_SMS" in html
    assert "Tidak dinilai" in html


def test_empty_case_does_not_crash(tmp_path):
    case = tmp_path / "empty"
    case.mkdir()
    assert report_builder.run(case, pdf=False).is_file()


def test_fixture_banner(tmp_path):
    case = _case(tmp_path)
    summary = json.loads((case / "triage_summary.json").read_text(encoding="utf-8"))
    summary["steps"]["collect"]["status"] = "fixture"
    (case / "triage_summary.json").write_text(json.dumps(summary), encoding="utf-8")
    html = report_builder.run(case, pdf=False).read_text(encoding="utf-8")
    assert "Bukan hasil analisis asli" in html


def test_malware_strings_are_escaped(tmp_path):
    case = _case(tmp_path)
    static = json.loads((case / "static.json").read_text(encoding="utf-8"))
    static["package"] = "<script>alert(1)</script>"
    (case / "static.json").write_text(json.dumps(static), encoding="utf-8")
    html = report_builder.run(case, pdf=False).read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_isolation_fail_on_public_ip():
    dns = [(1, {"query": "evil.example", "answered_ip": "8.8.8.8"})]
    har = [{"serverIPAddress": "10.0.0.1", "request": {"url": "http://x"}}]
    result = isolation_check(dns, har, "ok")
    assert result["status"] == "fail"
    assert result["problems"][0]["ref"] == "dns.log:1"


def test_isolation_pass_on_internal_ips():
    dns = [(1, {"query": "evil.example", "answered_ip": "10.0.0.1"})]
    assert isolation_check(dns, [], "ok")["status"] == "pass"


def test_evidence_href():
    assert evidence_href("hooks.log:7") == "#hooks-7"
    assert evidence_href("flows.har#log.entries[1]") == "#har-1"
    assert evidence_href("static.json#permissions[5]") == "#static"
    assert evidence_href("sesuatu-lain") is None


# ------------------------------------------------------------------ data opsional dari Extract
def test_isolation_selftest_failure_wins():
    """Log DNS/HTTP terlihat bersih, tapi uji isolasi gagal -> tetap GAGAL."""
    lab = {"selftest": {"pass": False, "tests": [
        {"test": "ping 8.8.8.8", "expect": "gagal", "pass": False, "detail": "64 bytes from 8.8.8.8"}]}}
    dns = [(1, {"query": "evil.example", "answered_ip": "10.0.0.1"})]
    r = isolation_check(dns, [], "ok", lab)
    assert r["status"] == "fail" and r["problems"][0]["ref"] == "isolation.json"


def test_isolation_selftest_pass_without_traffic():
    lab = {"selftest": {"pass": True, "tests": [{"test": "ping 8.8.8.8", "expect": "gagal", "pass": True}]}}
    assert isolation_check([], [], "ok", lab)["status"] == "pass"


def test_evidence_href_optional_files():
    assert evidence_href("isolation.json") == "#isolation"
    assert evidence_href("dynamic/dropped/ab.dex") == "#payload"
    assert evidence_href("dynamic/device_package.json#requested_permissions[0]") == "#device-package"


def test_report_attribution_payload_and_device_package(tmp_path):
    case = _case(tmp_path, files=["hooks.log", "rules.yar"])
    (case / "dns.log").write_text("\n".join(json.dumps(x) for x in [
        {"ts_utc": "2026-12-12T01:00:01Z", "query": "ads.background.example", "answered_ip": "10.66.0.1"},
        {"ts_utc": "2026-12-12T01:00:09Z", "query": "panel-c2.xyz", "answered_ip": "10.66.0.1"}]) + "\n",
        encoding="utf-8")
    (case / "isolation.json").write_text(json.dumps({
        "selftest": {"pass": True, "tests": [{"test": "ping 8.8.8.8", "expect": "gagal", "pass": True, "detail": ""}]},
        "packets_blocked_forward": 3, "sample_start_utc": "2026-12-12T01:00:05Z"}), encoding="utf-8")
    dyn = case / "dynamic"
    (dyn / "dropped").mkdir(parents=True)
    (dyn / "dropped" / "aa.dex").write_bytes(b"dex\n035\x00")
    (dyn / "worker.json").write_text(json.dumps({"dropped": [
        {"file": "dropped/aa.dex", "sha256": "aa" * 32, "md5": "bb" * 16, "size": 8, "magic": "6465780a30333500",
         "device_path": "/data/data/x/fp_dump_1.dex", "hooks_line": 1}]}), encoding="utf-8")
    (dyn / "device_package.json").write_text(json.dumps({
        "package": "app.hidden.pkg", "requested_permissions": ["android.permission.READ_SMS"]}), encoding="utf-8")
    (case / "iocs.json").write_text(json.dumps({"sample": {"sha256": "aa" * 32}, "behaviours": [], "iocs": [
        {"type": "domain", "value": "ads.background.example", "source": ["dynamic"], "severity": "low",
         "evidence": ["dns.log:1"], "reason": "latar", "attribution": "background"},
        {"type": "domain", "value": "panel-c2.xyz", "source": ["dynamic"], "severity": "high",
         "evidence": ["dns.log:2"], "reason": "baru", "attribution": "unattributed"},
        {"type": "url", "value": "https://pastebin.com/raw/x", "source": ["dynamic"], "severity": "high",
         "evidence": ["dynamic/dropped/aa.dex"], "reason": "payload", "attribution": "app"},
        {"type": "permission", "value": "android.permission.READ_SMS", "source": ["static"], "severity": "high",
         "evidence": ["dynamic/device_package.json#requested_permissions[0]"], "reason": "x"}]}), encoding="utf-8")
    html = report_builder.run(case, pdf=False).read_text(encoding="utf-8")
    assert "app.hidden.pkg" in html and "Dibaca dari parser Android" in html
    assert 'id="payload"' in html and "aa" * 32 in html and "https://pastebin.com/raw/x" in html
    assert 'id="background"' in html and "1 kejadian DNS/HTTP dari trafik latar" in html
    assert "sampel mulai dijalankan" in html
    assert "Saat dijalankan, aplikasi mencoba menghubungi: panel-c2.xyz." in html
    assert 'id="device-package"' in html


def test_browser_args_windows_browser_from_wsl(monkeypatch):
    """Di WSL, Edge milik Windows butuh path & URI gaya Windows (UNC \\\\wsl.localhost\\...)."""
    fake = {"/home/u/case/report.html": r"\\wsl.localhost\Ubuntu\home\u\case\report.html",
            "/home/u/case/report.pdf": r"\\wsl.localhost\Ubuntu\home\u\case\report.pdf"}
    monkeypatch.setattr(report_builder, "_wsl_to_windows", lambda p: fake[p.as_posix()])
    pdf_arg, uri = report_builder._browser_args(
        "/mnt/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
        Path("/home/u/case/report.html"), Path("/home/u/case/report.pdf"))
    assert pdf_arg == r"\\wsl.localhost\Ubuntu\home\u\case\report.pdf"
    assert uri == "file://wsl.localhost/Ubuntu/home/u/case/report.html"


def test_browser_args_native_browser(tmp_path):
    html, pdf = tmp_path / "report.html", tmp_path / "report.pdf"
    pdf_arg, uri = report_builder._browser_args("/usr/bin/chromium", html, pdf)
    assert pdf_arg == str(pdf.resolve()) and uri == html.resolve().as_uri()
