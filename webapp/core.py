"""Antrean analisis, pembacaan progres live, dan klien MalwareBazaar.

Satu analisis berjalan pada satu waktu (hanya ada satu emulator). Setiap analisis menjalankan
`triage.py` yang sama dengan CLI, jadi hasil web dan CLI identik.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from modules.collect import patterns as P  # noqa: E402
from modules.protect import hasher  # noqa: E402

LAB = Path(os.environ.get("FP_LAB_HOME", Path.home() / "fp-lab"))
SAMPLES = LAB / "samples"
UPLOADS = SAMPLES / "uploads"
CASES = Path(os.environ.get("FP_CASES", LAB / "cases"))
ARCHIVE = LAB / "cases-archive"
WEBDATA = LAB / "web"
RUN = LAB / "run"
MB_KEY = Path.home() / ".config" / "fp-lab" / "mb_key"
MB_API = "https://mb-api.abuse.ch/api/v1/"
DEMO_LIST = REPO / "lab" / "demo_samples.txt"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HASH_RE = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$")
STAGES = ("protect", "collect", "extract", "detect", "report")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ sampel

def apk_sha256(path: Path) -> str:
    """SHA-256 APK yang akan dianalisis (untuk zip: APK di dalamnya), sama seperti intake triage."""
    if hasher.zipfile.is_zipfile(path) and not hasher._looks_like_apk(path):
        with hasher._open_zip(path, "infected") as zf:
            member = hasher._pick_member(zf.namelist())
            h = hashlib.sha256()
            with zf.open(member) as src:
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    h.update(chunk)
            return h.hexdigest()
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def demo_samples() -> list[dict]:
    out = []
    if DEMO_LIST.is_file():
        for line in DEMO_LIST.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = line.split(None, 2)
            if len(parts) >= 2 and SHA256_RE.match(parts[1]):
                out.append({"label": parts[0], "sha256": parts[1], "desc": parts[2].strip() if len(parts) > 2 else ""})
    return out


def find_sample(sha256: str) -> Path | None:
    for f in (SAMPLES / f"{sha256}.zip", SAMPLES / f"{sha256}.apk"):
        if f.is_file() and f.stat().st_size:
            return f
    for f in list(SAMPLES.glob("*.apk")) + list(UPLOADS.glob("*")):
        try:
            if f.is_file() and apk_sha256(f) == sha256:
                return f
        except Exception:
            continue
    return None


def case_dir(sha256: str) -> Path | None:
    if not SHA256_RE.match(sha256 or ""):
        return None
    d = CASES / sha256
    return d if d.is_dir() else None


def archive_case(sha256: str) -> Path | None:
    """Kasus lama TIDAK dihapus saat analisis ulang: dipindah ke arsip (bukti forensik tetap utuh)."""
    d = case_dir(sha256)
    if not d:
        return None
    ARCHIVE.mkdir(parents=True, exist_ok=True)
    dst = ARCHIVE / f"{sha256}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    shutil.move(str(d), dst)
    return dst


# ------------------------------------------------------------------ MalwareBazaar

class MBError(RuntimeError):
    pass


def _mb_post(data: dict, timeout: int = 60) -> bytes:
    if not MB_KEY.is_file():
        raise MBError(f"Auth-Key MalwareBazaar belum ada di {MB_KEY}")
    req = urllib.request.Request(MB_API, data=urllib.parse.urlencode(data).encode(),
                                 headers={"Auth-Key": MB_KEY.read_text().strip(),
                                          "User-Agent": "apk-triage-sandbox"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()
    except OSError as exc:
        raise MBError(f"tidak bisa menghubungi MalwareBazaar: {exc}") from exc


def mb_info(hash_value: str) -> dict:
    """Info sampel dari MalwareBazaar (MD5/SHA-1/SHA-256). Disimpan di ~/fp-lab/web, bukan di folder kasus."""
    raw = _mb_post({"query": "get_info", "hash": hash_value})
    try:
        resp = json.loads(raw)
    except ValueError as exc:
        raise MBError("jawaban MalwareBazaar tidak bisa dibaca") from exc
    if resp.get("query_status") != "ok" or not resp.get("data"):
        raise MBError({"hash_not_found": "hash tidak ditemukan di MalwareBazaar",
                       "illegal_hash": "format hash tidak valid"}.get(resp.get("query_status"),
                                                                      f"MalwareBazaar: {resp.get('query_status')}"))
    d = resp["data"][0]
    info = {k: d.get(k) for k in ("sha256_hash", "md5_hash", "sha1_hash", "file_name", "file_type", "file_size",
                                   "signature", "tags", "first_seen", "reporter")}
    WEBDATA.mkdir(parents=True, exist_ok=True)
    (WEBDATA / f"mb_{info['sha256_hash']}.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    return info


def mb_cached(sha256: str) -> dict | None:
    p = WEBDATA / f"mb_{sha256}.json"
    try:
        return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None
    except ValueError:
        return None


def mb_download(sha256: str) -> Path:
    out = SAMPLES / f"{sha256}.zip"
    if out.is_file() and out.stat().st_size:
        return out
    SAMPLES.mkdir(parents=True, exist_ok=True)
    raw = _mb_post({"query": "get_file", "sha256_hash": sha256}, timeout=300)
    if not raw.startswith(b"PK"):
        try:
            status = json.loads(raw).get("query_status")
        except ValueError:
            status = raw[:100].decode(errors="replace")
        raise MBError(f"unduhan gagal: {status}")
    tmp = out.with_suffix(".part")
    tmp.write_bytes(raw)
    tmp.replace(out)
    return out


# ------------------------------------------------------------------ job

@dataclass
class Job:
    id: str
    label: str
    source: str                      # upload | hash | demo
    input_path: Path | None = None
    hash_query: str | None = None
    sha256: str | None = None
    static_only: bool = False
    seconds: int = 60
    reanalyze: bool = False
    status: str = "queued"           # queued | preparing | running | done | error
    stage: str | None = None
    stage_state: dict = field(default_factory=lambda: {s: "pending" for s in STAGES})
    step_status: dict = field(default_factory=dict)
    message: str = ""
    error: str | None = None
    log: list = field(default_factory=list)
    created: float = field(default_factory=time.time)
    started: float | None = None
    finished: float | None = None
    started_utc: str | None = None
    mb: dict | None = None
    returncode: int | None = None
    observe_from: float | None = None    # saat aplikasi mulai dijalankan di emulator

    def public(self) -> dict:
        return {
            "id": self.id, "label": self.label, "source": self.source, "sha256": self.sha256,
            "status": self.status, "stage": self.stage, "stage_state": self.stage_state,
            "step_status": self.step_status, "message": self.message, "error": self.error,
            "static_only": self.static_only, "seconds": self.seconds,
            "elapsed": round((self.finished or time.time()) - (self.started or self.created)),
            "log_tail": self.log[-25:], "mb": self.mb, "returncode": self.returncode,
        }


# triage.py: "[*] <nama> ..." membuka langkah, baris berikutnya hasilnya
_STEP_STAGE = {"protect: intake": "protect", "collect": "collect", "extract": "extract",
               "detect_iocs": "detect", "detect_yara": "detect", "protect: verify input": "report",
               "report": "report", "protect: hash output": "report"}
_RESULT = {"OK": "ok", "ERROR": "error", "FIXTURE": "fixture", "BELUM": "not_implemented", "SKIPPED": "skipped"}


def parse_line(job: Job, line: str, current_step: str | None) -> str | None:
    """Perbarui status job dari satu baris output triage.py; kembalikan langkah yang sedang berjalan."""
    job.log.append(line)
    if line.startswith("[*] "):
        name = line[4:].replace(" ...", "")
        key = next((k for k in _STEP_STAGE if name.startswith(k)), None)
        if not key:
            return current_step
        stage = _STEP_STAGE[key]
        for s in STAGES[:STAGES.index(stage)]:
            if job.stage_state[s] in ("pending", "running"):
                job.stage_state[s] = "ok"
        if job.stage_state[stage] == "pending":
            job.stage_state[stage] = "running"
        job.stage = stage
        return key if not key.startswith("protect") else None
    res = re.match(r"^\s{4}(OK|ERROR|FIXTURE|BELUM|SKIPPED)\b(.*)", line)
    if res and current_step:
        st = _RESULT[res.group(1)]
        job.step_status[current_step] = st
        stage = _STEP_STAGE.get(current_step)
        if st in ("error", "skipped") and stage:
            job.stage_state[stage] = "error" if st == "error" else "skipped"
        if st == "error":
            job.log.append(f"!! {current_step}: {res.group(2).strip()}")
    return current_step


class Runner:
    def __init__(self, python: str | None = None):
        self.python = python or sys.executable
        self.jobs: dict[str, Job] = {}
        self.order: list[str] = []
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.proc: subprocess.Popen | None = None
        self.current: str | None = None
        threading.Thread(target=self._loop, daemon=True, name="triage-runner").start()

    # ---------------------------------------------------------- api
    def submit(self, job: Job) -> Job:
        with self.lock:
            self.jobs[job.id] = job
            self.order.append(job.id)
        self.wake.set()
        return job

    def new_id(self) -> str:
        return uuid.uuid4().hex[:12]

    def get(self, job_id: str) -> Job | None:
        return self.jobs.get(job_id)

    def queue_position(self, job: Job) -> int:
        with self.lock:
            waiting = [j for j in self.order if self.jobs[j].status == "queued"]
        return waiting.index(job.id) + 1 if job.id in waiting else 0

    def active(self) -> Job | None:
        return self.jobs.get(self.current) if self.current else None

    def recent(self, n: int = 10) -> list[Job]:
        return [self.jobs[j] for j in reversed(self.order[-n:])]

    # ---------------------------------------------------------- loop
    def _next(self) -> Job | None:
        with self.lock:
            for j in self.order:
                if self.jobs[j].status == "queued":
                    return self.jobs[j]
        return None

    def _loop(self):
        while True:
            job = self._next()
            if not job:
                self.wake.wait(2)
                self.wake.clear()
                continue
            self.current = job.id
            try:
                self._run(job)
            except Exception as exc:  # job gagal tidak boleh mematikan antrean
                job.status, job.error = "error", f"{type(exc).__name__}: {exc}"
            finally:
                job.finished = job.finished or time.time()
                self.current = None

    def _prepare(self, job: Job):
        job.status, job.message = "preparing", "menyiapkan sampel"
        if job.source in ("hash", "demo") and not job.input_path:
            q = job.hash_query
            if job.source == "hash" or not job.sha256:
                job.message = "mencari hash di MalwareBazaar"
                job.mb = mb_info(q)
                if (job.mb.get("file_type") or "").lower() != "apk":
                    raise MBError(f"sampel ini bukan APK (tipe: {job.mb.get('file_type')})")
                job.sha256 = job.mb["sha256_hash"]
            else:
                job.mb = mb_cached(job.sha256)
            job.input_path = find_sample(job.sha256)
            if not job.input_path:
                job.message = "mengunduh sampel dari MalwareBazaar (zip berpassword, tidak dibuka di Windows)"
                job.input_path = mb_download(job.sha256)
            if not job.mb:
                try:
                    job.mb = mb_info(job.sha256)
                except MBError:
                    job.mb = None
        if not job.sha256:
            job.message = "menghitung hash"
            job.sha256 = apk_sha256(job.input_path)
            job.mb = mb_cached(job.sha256)
        if case_dir(job.sha256):
            if not job.reanalyze:
                job.status, job.message = "done", "kasus ini sudah pernah dianalisis"
                job.stage_state = {s: "ok" for s in STAGES}
                return False
            archived = archive_case(job.sha256)
            job.log.append(f"kasus lama dipindah ke arsip: {archived}")
        return True

    def _busy_elsewhere(self) -> bool:
        r = subprocess.run(["pgrep", "-f", "triage.py"], capture_output=True, text=True)
        return bool(r.stdout.strip())

    def _run(self, job: Job):
        job.started = time.time()
        if not self._prepare(job):
            return
        if self._busy_elsewhere():
            raise RuntimeError("lab sedang dipakai analisis lain (triage.py dari terminal); tunggu sampai selesai")
        cmd = [self.python, "-u", str(REPO / "triage.py"), str(job.input_path), "--out", str(CASES)]
        if job.static_only:
            cmd.append("--static-only")
        env = {**os.environ, "FP_DYNAMIC_SECONDS": str(job.seconds), "PYTHONUNBUFFERED": "1",
               "SANDBOX_BACKEND": os.environ.get("SANDBOX_BACKEND", "wsl")}
        job.status, job.message, job.started_utc = "running", "analisis berjalan", utc_now()
        current_step = None
        self.proc = subprocess.Popen(cmd, cwd=REPO, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True, bufsize=1, errors="replace")
        for line in self.proc.stdout:
            current_step = parse_line(job, line.rstrip("\n"), current_step)
        job.returncode = self.proc.wait()
        self.proc = None
        for s in STAGES:
            if job.stage_state[s] in ("pending", "running"):
                job.stage_state[s] = "ok" if job.returncode in (0, 2) else "error"
        if job.returncode in (0, 2) and case_dir(job.sha256):
            job.status = "done"
            job.message = "selesai" if job.returncode == 0 else "selesai, tetapi integritas bukti GAGAL"
        else:
            job.status, job.error = "error", f"triage.py berhenti dengan kode {job.returncode}"
        job.finished = time.time()


# ------------------------------------------------------------------ progres live

_WORKER_STEPS = [
    ("emulator_boot", "Menyalakan HP Android virtual"),
    ("root", "Masuk sebagai admin (root)"),
    ("inject_ca", "Memasang sertifikat penyadap HTTPS"),
    ("quiet_background", "Mematikan aplikasi bawaan yang ramai"),
    ("frida_server", "Menyiapkan alat pemantau (Frida)"),
    ("install", "Memasang aplikasi sampel"),
    ("frida_spawn", "Menjalankan aplikasi sambil dipantau"),
    ("stimulus_sms_masuk", "Memancing: kirim SMS palsu"),
    ("stimulus_gps", "Memancing: ubah lokasi GPS"),
    ("stimulus_boot_broadcast", "Memancing: sinyal HP baru menyala"),
    ("pull_dropped", "Mengambil kode tersembunyi yang dibuka aplikasi"),
]


def _read_jsonl(path: Path, since: str | None, key: str) -> list[dict]:
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                if since and str(d.get(key, "")) < since:
                    continue
                out.append(d)
    except OSError:
        pass
    return out


def _read_har(path: Path, since: str | None) -> list[dict]:
    try:
        entries = json.loads(path.read_text(encoding="utf-8", errors="replace"))["log"]["entries"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    return [e for e in entries if isinstance(e, dict) and not (since and str(e.get("startedDateTime", "")) < since)]


def friendly_hook(h: dict) -> tuple[str, str] | None:
    """(kategori_tampilan, kalimat) untuk satu hook Frida; None = terlalu teknis untuk feed."""
    cat, api, args = h.get("category"), h.get("api") or "", h.get("args") or {}
    a = args if isinstance(args, dict) else {}
    short = api.split(".")[-1].replace("$init", "baru")
    if cat == "sms":
        return "sms", f"Mengakses SMS ({short})"
    if cat == "contacts":
        return "privasi", "Membaca daftar kontak"
    if cat == "device_id":
        return "privasi", "Mengambil identitas HP" + (f": {a.get('value')}" if a.get("value") else "")
    if cat == "location":
        return "privasi", "Mengambil lokasi HP"
    if cat == "dex_load":
        return "kode", "Membuka dan memuat kode tersembunyi"
    if cat == "exec":
        cmd = a.get("cmd") or a.get("command") or ""
        return "kode", f"Menjalankan perintah sistem {cmd}".strip()
    if cat == "crypto":
        return "kode", "Mengenkripsi / mendekripsi data"
    if cat == "network":
        target = a.get("url") or a.get("address") or ""
        target = str(target).lstrip("/")
        if target.startswith("10.66.0.1"):      # libc.connect ke gateway sandbox: duplikat Socket.connect
            return None
        if "10.66.0.1" in target and "/" in target:      # "host/10.66.0.1:443" -> host
            target = target.split("/")[0]
        return "jaringan", f"Membuka koneksi ke {target}" if target else "Membuka koneksi jaringan"
    if cat == "dns":
        return "jaringan", f"Mencari alamat server {a.get('host', '')}".strip()
    return None


def live_status(job: Job) -> dict:
    """Data visualisasi saat analisis berjalan: langkah emulator, trafik yang ditangkap, aksi aplikasi."""
    out: dict = {"worker_steps": [], "dns": {"total": 0, "recent": []}, "http": {"total": 0, "recent": []},
                 "actions": [], "action_counts": {}, "custody": 0, "observe": None}
    d = CASES / job.sha256 if job.sha256 else None
    if not d or not d.is_dir():
        return out
    out["custody"] = sum(1 for _ in open(d / "custody.jsonl", encoding="utf-8")) if (d / "custody.jsonl").is_file() else 0

    # langkah worker dari dynamic/worker_stdout.txt
    done = {}
    ws = d / "dynamic" / "worker_stdout.txt"
    if ws.is_file():
        for line in ws.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^\[worker\] ([a-z_]+): (OK|GAGAL)\s*(.*)", line)
            if m:
                done[m.group(1)] = {"ok": m.group(2) == "OK", "detail": m.group(3)[:120]}
    steps = []
    for key, label in _WORKER_STEPS:
        if key in done:
            steps.append({"key": key, "label": label, "state": "ok" if done[key]["ok"] else "error",
                          "detail": done[key]["detail"] if not done[key]["ok"] else ""})
    for key in done:
        if key in ("install_retry", "resign", "install_resigned", "code_check", "package_resolve") and not done[key]["ok"]:
            steps.append({"key": key, "label": {"code_check": "Memeriksa kode aplikasi",
                                                "resign": "Memperbaiki tanda tangan APK",
                                                "install_resigned": "Memasang ulang APK yang diperbaiki"}.get(key, key),
                          "state": "error", "detail": done[key]["detail"]})
    out["worker_steps"] = steps
    if "frida_spawn" in done and done["frida_spawn"]["ok"] and job.stage == "extract":
        # perkiraan sisa waktu observasi, dihitung sejak baris frida_spawn pertama terlihat
        job.observe_from = job.observe_from or time.time()
        out["observe"] = {"seconds": job.seconds,
                          "remaining": max(0, int(job.seconds - (time.time() - job.observe_from)))}

    # trafik yang ditangkap sandbox, hanya sejak job mulai: selama berjalan dari file live lab,
    # setelah selesai dari bukti kasus (dns.log, flows.har) agar angkanya tidak kembali ke 0
    traffic = None
    since = job.started_utc
    if job.status == "running":
        traffic = (_read_jsonl(RUN / "dns.jsonl", since, "ts_utc"),
                   _read_jsonl(RUN / "flows.jsonl", since, "startedDateTime"))
    elif job.status in ("done", "error") and (d / "dns.log").is_file():
        traffic = (_read_jsonl(d / "dns.log", since, "ts_utc"), _read_har(d / "flows.har", since))
    if traffic is not None:
        dns, http = traffic
        out["dns"]["total"] = len(dns)
        seen, recent = set(), []
        for q in reversed(dns):
            name = (q.get("query") or "").lower()
            if name and name not in seen:
                seen.add(name)
                recent.append({"name": name, "os": P.is_os_background(name)})
            if len(recent) >= 14:
                break
        out["dns"]["recent"] = recent
        out["http"]["total"] = len(http)
        out["http"]["recent"] = [{"url": (e.get("request") or {}).get("url", "")[:140],
                                  "os": P.is_os_background(re.sub(r"^\w+://([^/:]+).*", r"\1",
                                                                  (e.get("request") or {}).get("url", "")))}
                                 for e in http[-8:]][::-1]

    # aksi aplikasi dari hook Frida live
    hooks_path = d / "dynamic" / "hooks_live.jsonl"
    if not hooks_path.is_file():
        hooks_path = d / "hooks.log"
    hooks = _read_jsonl(hooks_path, None, "ts_utc")
    counts: dict[str, int] = {}
    feed: list[dict] = []
    for h in hooks:
        fr = friendly_hook(h)
        if not fr:
            continue
        cat, text = fr
        counts[cat] = counts.get(cat, 0) + 1
        if feed and feed[-1]["text"] == text:
            feed[-1]["n"] += 1
        else:
            feed.append({"cat": cat, "text": text[:140], "n": 1, "ts": (h.get("ts_utc") or "")[11:19]})
    out["actions"] = feed[-15:][::-1]
    out["action_counts"] = counts
    out["hooks_total"] = len(hooks)
    return out
