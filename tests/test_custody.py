import hashlib
import json

from modules.common.custody import CUSTODY_FILE, GENESIS, hash_file, log_custody, read_custody, verify_chain


def test_hash_file(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"hello")
    sha, md5 = hash_file(f)
    assert sha == hashlib.sha256(b"hello").hexdigest()
    assert md5 == hashlib.md5(b"hello").hexdigest()


def test_log_auto_hash_and_chain(tmp_path):
    (tmp_path / "static.json").write_text("{}", encoding="utf-8")
    e1 = log_custody(tmp_path, "test", "receive", note="pertama")
    e2 = log_custody(tmp_path, "test", "static_scan", target="static.json")
    assert e1["prev_entry_sha256"] == GENESIS
    assert e2["target"] == "static.json"
    assert e2["sha256"] == hashlib.sha256(b"{}").hexdigest()
    assert e1["ts_utc"].endswith("Z")
    assert len(read_custody(tmp_path)) == 2
    assert verify_chain(tmp_path)["ok"]


def test_unknown_action_rejected(tmp_path):
    try:
        log_custody(tmp_path, "test", "hapus_bukti")
    except ValueError:
        return
    raise AssertionError("action tidak dikenal harus ditolak")


def test_tampering_detected(tmp_path):
    for i in range(3):
        log_custody(tmp_path, "test", "note", note=f"event {i}")
    path = tmp_path / CUSTODY_FILE
    lines = path.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[1])
    entry["note"] = "diubah orang"
    lines[1] = json.dumps(entry, ensure_ascii=False)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = verify_chain(tmp_path)
    assert not result["ok"]
    assert result["broken_at"] == 3


def test_deleted_line_detected(tmp_path):
    for i in range(3):
        log_custody(tmp_path, "test", "note", note=f"event {i}")
    path = tmp_path / CUSTODY_FILE
    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[0]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not verify_chain(tmp_path)["ok"]
