"""Tes antarmuka web: keamanan, alur input, parser progres, dan tampilan awam. Tanpa emulator."""
import io
import json
import shutil
import zipfile
from pathlib import Path

import pytest

flask = pytest.importorskip("flask")

import triage  # noqa: E402
from modules.common.custody import hash_file  # noqa: E402
from webapp import core, friendly  # noqa: E402
from webapp.server import create_app  # noqa: E402


FIXTURES = Path(__file__).parent / "fixtures"


class FakeRunner(core.Runner):
    """Runner tanpa thread: job hanya disimpan, tidak dijalankan."""

    def __init__(self):
        self.jobs, self.order, self.current, self.proc = {}, [], None, None
        import threading
        self.lock = threading.Lock()

    def submit(self, job):
        self.jobs[job.id] = job
        self.order.append(job.id)
        return job


def _fake_apk(path):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", "fake manifest")
        zf.writestr("classes.dex", "dex\n035 fake")
    return path


@pytest.fixture()
def env(tmp_path, monkeypatch):
    cases = tmp_path / "cases"
    monkeypatch.setattr(core, "CASES", cases)
    monkeypatch.setattr(core, "SAMPLES", tmp_path / "samples")
    monkeypatch.setattr(core, "UPLOADS", tmp_path / "samples" / "uploads")
    monkeypatch.setattr(core, "WEBDATA", tmp_path / "web")
    monkeypatch.setattr(core, "RUN", tmp_path / "run")
    apk = _fake_apk(tmp_path / "fake.apk")
    sha, _ = hash_file(apk)
    # statis saja (tanpa emulator), lalu isi data dinamis contoh dari tests/fixtures
    assert triage.main([str(apk), "--out", str(cases), "--static-only", "--fixtures", "--no-pdf"]) == 0
    for name in ("iocs.json", "dns.log", "hooks.log", "flows.har"):
        shutil.copyfile(FIXTURES / name, cases / sha / name)
    runner = FakeRunner()
    app = create_app(runner)
    app.config["TESTING"] = True
    return {"client": app.test_client(), "sha": sha, "case": cases / sha, "runner": runner, "tmp": tmp_path}


def test_index_and_history(env):
    r = env["client"].get("/")
    assert r.status_code == 200
    assert "Periksa aplikasi Android" in r.get_data(as_text=True)
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert env["sha"] in env["client"].get("/cases").get_data(as_text=True)


def test_rejects_foreign_host_and_origin(env):
    c = env["client"]
    assert c.get("/", headers={"Host": "evil.example"}).status_code == 403
    r = c.post("/analyze", data={"mode": "hash", "hash": "a" * 64}, headers={"Origin": "http://evil.example"})
    assert r.status_code == 403
    r = c.post("/analyze", data={"mode": "hash", "hash": "a" * 64},
               headers={"Origin": "null", "Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403
    assert c.post("/analyze", data={"mode": "hash", "hash": "a" * 64}, headers={"Origin": "null"}).status_code == 403


def test_accepts_form_from_own_page(env):
    # seperti browser sungguhan: Origin bisa "null", tetapi Sec-Fetch-Site menyatakan same-origin
    r = env["client"].post("/analyze", data={"mode": "hash", "hash": "c" * 64},
                           headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 302
    r = env["client"].post("/analyze", data={"mode": "hash", "hash": "d" * 64},
                           headers={"Origin": "http://localhost:8765"})
    assert r.status_code == 302


def test_public_host_only_when_configured(env, monkeypatch):
    # demo lewat reverse proxy: hanya hostname di FP_WEB_PUBLIC_HOST yang ditambahkan, host lain tetap ditolak
    host = "fp-demo.eastasia.cloudapp.azure.com"
    assert env["client"].get("/", headers={"Host": host}).status_code == 403
    monkeypatch.setenv("FP_WEB_PUBLIC_HOST", f" {host.upper()} ,")
    c = create_app(FakeRunner()).test_client()
    assert c.get("/", headers={"Host": host}).status_code == 200
    assert c.get("/", headers={"Host": "evil.example"}).status_code == 403
    ok = c.post("/analyze", data={"mode": "hash", "hash": "e" * 64},
                headers={"Host": host, "Origin": f"https://{host}"})
    assert ok.status_code == 302
    bad = c.post("/analyze", data={"mode": "hash", "hash": "e" * 64},
                 headers={"Host": host, "Origin": "https://evil.example"})
    assert bad.status_code == 403


def test_case_page_is_friendly_and_escaped(env):
    iocs_path = env["case"] / "iocs.json"
    iocs = json.loads(iocs_path.read_text(encoding="utf-8"))
    iocs["iocs"].append({"type": "domain", "value": "<script>alert(1)</script>.evil", "severity": "high",
                         "source": ["static"], "evidence": ["static.json#network.domains[0]"], "reason": "x"})
    iocs_path.write_text(json.dumps(iocs), encoding="utf-8")
    page = env["client"].get(f"/case/{env['sha']}").get_data(as_text=True)
    assert "Berbahaya" in page
    assert "Kenapa hasil ini bisa dipercaya" in page
    assert "<script>alert(1)" not in page          # teks dari APK tidak boleh jadi script
    assert "&lt;script&gt;alert(1)" in page


def test_case_files_whitelist(env):
    c, sha = env["client"], env["sha"]
    r = c.get(f"/case/{sha}/file/report.html")
    assert r.status_code == 200 and "script-src 'none'" in r.headers["Content-Security-Policy"]
    assert c.get(f"/case/{sha}/file/iocs.json").mimetype == "text/plain"
    for bad in (f"evidence/{sha}.apk", "work/sample.apk", "../../etc/passwd", "dynamic/dropped/x.dex"):
        assert c.get(f"/case/{sha}/file/{bad}").status_code == 404
    assert c.get("/case/not-a-hash").status_code == 404


def test_upload_creates_job(env):
    c = env["client"]
    data = {"mode": "upload", "seconds": "45", "file": (io.BytesIO(b"PK\x03\x04fake"), "My App.apk")}
    r = c.post("/analyze", data=data, content_type="multipart/form-data")
    assert r.status_code == 302 and "/job/" in r.headers["Location"]
    job = next(iter(env["runner"].jobs.values()))
    assert job.input_path.parent == core.UPLOADS and job.input_path.name.endswith("My_App.apk")
    assert job.seconds == 45 and job.source == "upload"
    api = c.get(f"/api/job/{job.id}").get_json()
    assert api["status"] == "queued" and api["queue_position"] == 1

    bad = {"mode": "upload", "file": (io.BytesIO(b"MZ"), "evil.exe")}
    assert c.post("/analyze", data=bad, content_type="multipart/form-data").status_code == 400


def test_hash_input(env):
    c = env["client"]
    assert c.post("/analyze", data={"mode": "hash", "hash": "xyz"}).status_code == 400
    r = c.post("/analyze", data={"mode": "hash", "hash": env["sha"].upper()})
    assert r.status_code == 302 and f"/case/{env['sha']}" in r.headers["Location"]   # sudah ada: langsung hasil
    r = c.post("/analyze", data={"mode": "hash", "hash": "b" * 32})
    job = next(iter(env["runner"].jobs.values()))
    assert r.status_code == 302 and job.source == "hash" and job.hash_query == "b" * 32


def test_parse_triage_output():
    job = core.Job(id="x", label="x", source="upload")
    cur = None
    for line in ["[*] protect: intake /x.apk", "    case   : /c", "[*] collect ...", "    OK",
                 "[*] extract ...", "    ERROR RuntimeError: sampel gagal di-install", "[*] detect_iocs ...", "    OK"]:
        cur = core.parse_line(job, line, cur)
    assert job.stage_state["protect"] == "ok" and job.stage_state["collect"] == "ok"
    assert job.stage_state["extract"] == "error" and job.stage_state["detect"] == "running"
    assert job.step_status == {"collect": "ok", "extract": "error", "detect_iocs": "ok"}
    assert any("sampel gagal di-install" in x for x in job.log)


def test_live_status_reads_worker_and_hooks(env):
    case = env["case"]
    (case / "dynamic").mkdir(exist_ok=True)
    (case / "dynamic" / "worker_stdout.txt").write_text(
        "[worker] emulator_boot: OK 31 detik\n[worker] install: OK Success\n[worker] frida_spawn: OK pid 1\n",
        encoding="utf-8")
    hooks = [{"ts_utc": "2026-12-13T10:00:01Z", "category": "network", "api": "java.net.Socket.connect",
              "args": {"address": "/217.8.117.30:80"}},
             {"ts_utc": "2026-12-13T10:00:02Z", "category": "network", "api": "libc.connect",
              "args": {"address": "10.66.0.1:443"}},
             {"ts_utc": "2026-12-13T10:00:03Z", "category": "sms", "api": "android.telephony.SmsManager.sendTextMessage"},
             {"ts_utc": "2026-12-13T10:00:04Z", "category": "file", "api": "java.io.File.$init"}]
    (case / "dynamic" / "hooks_live.jsonl").write_text("\n".join(json.dumps(h) for h in hooks), encoding="utf-8")
    job = core.Job(id="j", label="x", source="upload", sha256=env["sha"], status="running", stage="extract", seconds=60)
    live = core.live_status(job)
    assert [s["key"] for s in live["worker_steps"]] == ["emulator_boot", "install", "frida_spawn"]
    assert live["observe"]["seconds"] == 60
    texts = [a["text"] for a in live["actions"]]
    assert "Membuka koneksi ke 217.8.117.30:80" in texts
    assert not any("10.66.0.1" in t for t in texts)      # koneksi ke gateway sandbox disembunyikan
    assert live["action_counts"] == {"jaringan": 1, "sms": 1}


def test_live_status_traffic_after_done_comes_from_case(env):
    # setelah job selesai, file live lab sudah tidak relevan: angka DNS/HTTP diambil dari bukti kasus
    case = env["case"]
    dns = [{"ts_utc": "2026-12-13T09:59:00Z", "query": "lama.example"},          # sebelum job mulai: diabaikan
           {"ts_utc": "2026-12-13T10:00:05.100Z", "query": "c2.example"},
           {"ts_utc": "2026-12-13T10:00:06.200Z", "query": "c2.example"}]
    (case / "dns.log").write_text("\n".join(json.dumps(x) for x in dns), encoding="utf-8")
    har = {"log": {"entries": [{"startedDateTime": "2026-12-13T10:00:07.000Z",
                                "request": {"url": "http://c2.example/poll.php"}}]}}
    (case / "flows.har").write_text(json.dumps(har), encoding="utf-8")
    job = core.Job(id="j", label="x", source="upload", sha256=env["sha"], status="done", stage="report",
                   started_utc="2026-12-13T10:00:00Z")
    live = core.live_status(job)
    assert live["dns"]["total"] == 2 and [r["name"] for r in live["dns"]["recent"]] == ["c2.example"]
    assert live["http"]["total"] == 1 and live["http"]["recent"][0]["url"] == "http://c2.example/poll.php"
    (case / "flows.har").write_text("rusak", encoding="utf-8")
    assert core.live_status(job)["http"]["total"] == 0


def test_friendly_mapping():
    assert friendly.explain_behaviour("Mencegat SMS masuk (misalnya OTP)")[0] == "sms"
    assert friendly.explain_behaviour("Memakai Telegram Bot API (kanal eksfiltrasi umum)")[0] == "kirim"
    assert friendly.explain_behaviour("Sesuatu yang baru")[0] == "lain"
    assert friendly.perm_text("android.permission.READ_SMS") == "Membaca SMS"
    dests = friendly.destinations([
        {"type": "domain", "value": "c2.example", "severity": "medium", "evidence": ["static.json#x"]},
        {"type": "url", "value": "https://c2.example/poll.php", "severity": "high", "reason": "C2",
         "evidence": ["flows.har#log.entries[0]"], "attribution": "unattributed"},
        {"type": "domain", "value": "quiet.example", "severity": "low", "evidence": ["static.json#y"]},
    ])
    assert len(dests) == 1
    d = dests[0]
    assert d["host"] == "c2.example" and d["severity"] == "high" and d["observed"] is True
    assert d["urls"] == ["https://c2.example/poll.php"]


def test_verdict_classification():
    high = {"name": "Membaca SMS", "severity": "high", "basis": "static"}
    med_static = {"name": "Mengambil ID perangkat / nomor telepon", "severity": "medium", "basis": "static"}
    med_static2 = {"name": "Menjalankan perintah shell", "severity": "medium", "basis": "static"}
    med_seen = {"name": "Menjalankan perintah shell", "severity": "medium", "basis": "dynamic", "observed": True}
    server = {"type": "domain", "value": "mirror.example.org", "severity": "medium"}
    assert friendly.classify([], [high])[0] == "danger"
    assert friendly.classify([server], [med_static])[0] == "ok"          # 1 kemampuan di kode + server biasa
    assert friendly.classify([], [med_static, med_static2])[0] == "warn"
    assert friendly.classify([], [med_seen])[0] == "warn"
    assert friendly.classify([{"type": "ip", "value": "217.8.117.30", "severity": "high"}], [])[0] == "danger"
