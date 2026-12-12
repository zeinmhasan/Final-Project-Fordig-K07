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
