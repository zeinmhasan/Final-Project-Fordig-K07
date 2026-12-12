"""Tes end-to-end orkestrator memakai APK palsu (bukan malware)."""
import json
import zipfile

import triage
from modules.common.custody import hash_file, read_custody


def _fake_apk(path):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", "fake manifest")
        zf.writestr("classes.dex", "dex\n035 fake")
    return path


def test_pipeline_with_fixtures(tmp_path):
    apk = _fake_apk(tmp_path / "fake.apk")
    sha, _ = hash_file(apk)
    out = tmp_path / "cases"

    rc = triage.main([str(apk), "--out", str(out), "--fixtures", "--no-pdf"])
    assert rc == 0

    case = out / sha
    summary = json.loads((case / "triage_summary.json").read_text(encoding="utf-8"))
    assert summary["integrity"]["input_unchanged"] is True
    assert summary["custody_chain"]["ok"] is True
    assert (case / "evidence" / f"{sha}.apk").is_file()
    assert (case / "work" / "sample.apk").is_file()

    actions = [e["action"] for e in read_custody(case)]
    assert actions[0] == "receive"
    assert actions.index("hash_input") < actions.index("verify_input")


def test_zip_wrapper_is_unpacked(tmp_path):
    apk = _fake_apk(tmp_path / "inner.apk")
    sha, _ = hash_file(apk)
    wrapper = tmp_path / "sample.zip"
    with zipfile.ZipFile(wrapper, "w") as zf:
        zf.write(apk, f"{sha}.apk")

    rc = triage.main([str(wrapper), "--out", str(tmp_path / "cases"), "--static-only", "--no-pdf"])
    assert rc == 0
    actions = [e["action"] for e in read_custody(tmp_path / "cases" / sha)]
    assert "extract_zip" in actions
