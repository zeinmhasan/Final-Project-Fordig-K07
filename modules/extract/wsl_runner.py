"""Modul 3: Extract, backend `wsl` (dipanggil dynamic_runner.run bila SANDBOX_BACKEND=wsl/auto).

Menjalankan APK di emulator Android di dalam network namespace terisolasi (lihat
lab/SETUP_LAB.md) dan menulis ke case_dir:
  hooks.log   : panggilan API dari Frida (kontrak §4.3)
  dns.log     : query DNS yang dijawab fake DNS (kontrak §4.4)
  flows.har   : request HTTP/HTTPS yang dijawab sinkhole (kontrak §4.4)
  isolation.json : hasil uji isolasi + jumlah paket yang diblokir
  dynamic/    : sandbox.pcap, logcat.txt, emulator.log, worker.json, sandbox_events.jsonl

ATURAN: kalau uji isolasi sebelum analisis gagal, sampel TIDAK dijalankan.

Hanya jalan di WSL2/Linux dengan lab terpasang (lab/scripts/setup_wsl.sh)
dan sudo tanpa password. Di Windows pakai backend `avd` (dynamic_runner.py).
Durasi observasi: argumen duration_sec, atau env FP_DYNAMIC_SECONDS (default 90).
"""
from __future__ import annotations

import getpass
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from modules.common.custody import log_custody

ACTOR = "dynamic_runner"
REPO = Path(__file__).resolve().parents[2]
LAB = Path(os.environ.get("FP_LAB_HOME", Path.home() / "fp-lab"))
RUN = LAB / "run"
NS = "fpsandbox"
GATEWAY = "10.66.0.1"


def _sh(cmd: list[str], timeout: int = 60, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)


def preflight() -> None:
    if not sys.platform.startswith("linux"):
        raise RuntimeError("analisis dinamis hanya bisa dijalankan di WSL2/Linux (lihat lab/SETUP_LAB.md); "
                           "jalankan triage.py dari WSL, atau pakai SANDBOX_BACKEND=avd / --static-only")
    missing = [p for p in (LAB / "android-sdk/emulator/emulator", LAB / "venv/bin/python",
                           LAB / "bin/frida-server") if not p.exists()]
    if missing:
        raise RuntimeError(f"lab belum terpasang ({', '.join(map(str, missing))}); jalankan lab/scripts/setup_wsl.sh")
    if _sh(["sudo", "-n", "true"]).returncode != 0:
        raise RuntimeError("butuh sudo tanpa password di WSL (lihat lab/SETUP_LAB.md)")


def _package_info(static_path: Path | None, apk_path: Path) -> tuple[str, str | None]:
    if static_path and static_path.is_file():
        st = json.loads(static_path.read_text(encoding="utf-8"))
        if st.get("package"):
            return st["package"], st.get("main_activity")
    from loguru import logger
    logger.remove()
    from androguard.core.apk import APK
    a = APK(str(apk_path))
    return a.get_package(), a.get_main_activity()


def lab(action: str) -> subprocess.CompletedProcess:
    script = REPO / "lab" / "scripts" / f"lab_{action}.sh"
    env_keep = f"FP_LAB_HOME={LAB}"
    return _sh(["sudo", "-n", "env", env_keep, "bash", str(script)], timeout=120)


def isolation_selftest() -> dict:
    """Uji dari DALAM namespace bahwa tidak ada jalan ke internet dan semua dijawab sandbox."""
    def ns(*cmd, timeout=15):
        try:
            return _sh(["sudo", "-n", "ip", "netns", "exec", NS, *cmd], timeout=timeout)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(cmd, 124, "", "timeout")

    tests = []

    def check(name, expect, ok, detail):
        tests.append({"test": name, "expect": expect, "pass": bool(ok), "detail": detail.strip()[:300]})

    # uji negatif (ping/TCP harus gagal) hanya bermakna kalau namespace-nya benar ada
    r = ns("ip", "-4", "addr", "show", "dev", "fpsb0")
    check("namespace sandbox aktif", "fpsb0 ber-IP 10.66.0.2", r.returncode == 0 and "10.66.0.2" in r.stdout,
          r.stdout + r.stderr)
    if not tests[0]["pass"]:
        return {"pass": False, "tests": tests}

    r = ns("ping", "-c", "1", "-W", "2", "8.8.8.8")
    check("ping 8.8.8.8", "gagal (tidak ada rute ke internet)", r.returncode != 0, r.stdout + r.stderr)
    r = ns("bash", "-c", "exec 3<>/dev/tcp/1.1.1.1/4444", timeout=8)
    check("TCP 1.1.1.1:4444", "gagal (port non-web ke IP publik ditolak)", r.returncode != 0, r.stderr)
    r = ns("getent", "hosts", "example.com")
    check("DNS example.com", f"dijawab {GATEWAY}", GATEWAY in r.stdout, r.stdout + r.stderr)
    r = ns("curl", "-s", "-m", "6", "-D", "-", "-o", "/dev/null", "http://example.com/")
    check("HTTP example.com", "dijawab sinkhole", "FP-Sandbox" in r.stdout, r.stdout.splitlines()[0] if r.stdout else r.stderr)
    r = ns("curl", "-sk", "-m", "6", "-D", "-", "-o", "/dev/null", "https://example.com/")
    check("HTTPS example.com", "dijawab sinkhole (TLS dibuka mitmproxy)", "FP-Sandbox" in r.stdout,
          r.stdout.splitlines()[0] if r.stdout else r.stderr)
    r = ns("curl", "-s", "-m", "6", "-D", "-", "-o", "/dev/null", "http://93.184.216.34/")
    check("HTTP ke IP publik langsung", "dijawab sinkhole, bukan server asli", "FP-Sandbox" in r.stdout,
          r.stdout.splitlines()[0] if r.stdout else r.stderr)
    return {"pass": all(t["pass"] for t in tests), "tests": tests}


def _reset_logs():
    """Buang jejak uji isolasi supaya log hanya berisi aktivitas sampel."""
    for name in ("dns.jsonl", "flows.jsonl", "events.jsonl"):
        p = RUN / name
        if p.exists():
            _sh(["sudo", "-n", "truncate", "-s", "0", str(p)])


def _read_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return out


def run(apk_path: Path, case_dir: Path, static_path: Path | None = None,
        duration_sec: int | None = None) -> list[Path]:
    """Jalankan apk di sandbox terisolasi dan tulis hooks.log, flows.har, dns.log ke case_dir."""
    preflight()
    case_dir = Path(case_dir).resolve()
    apk_path = Path(apk_path).resolve()
    dyn = case_dir / "dynamic"
    dyn.mkdir(parents=True, exist_ok=True)
    package, activity = _package_info(static_path, apk_path)
    package = package or ""
    # package kosong = manifest dirusak (teknik anti-analisis); worker membacanya dari perangkat
    duration = int(duration_sec or os.environ.get("FP_DYNAMIC_SECONDS", "90"))

    lab("down")
    up = lab("up")
    if up.returncode != 0:
        lab("down")
        raise RuntimeError(f"lab gagal menyala: {(up.stdout + up.stderr)[-300:]}")

    worker_rc, selftest = None, None
    try:
        selftest = isolation_selftest()
        if not selftest["pass"]:
            failed = [t["test"] for t in selftest["tests"] if not t["pass"]]
            raise RuntimeError(f"uji isolasi GAGAL ({', '.join(failed)}); sampel TIDAK dijalankan")
        _reset_logs()
        log_custody(case_dir, ACTOR, "note",
                    note=f"uji isolasi lulus ({len(selftest['tests'])} tes); menjalankan {package} selama {duration} detik")

        cmd = ["sudo", "-n", "ip", "netns", "exec", NS, "sudo", "-n", "-u", getpass.getuser(),
               "env", f"HOME={Path.home()}", f"FP_LAB_HOME={LAB}",
               str(LAB / "venv/bin/python"), "-m", "modules.extract.sandbox_worker",
               "--apk", str(apk_path), "--out", str(dyn), "--package", package, "--duration", str(duration)]
        if activity:
            cmd += ["--activity", activity]
        with open(dyn / "worker_stdout.txt", "w", encoding="utf-8") as out:
            worker_rc = subprocess.run(cmd, cwd=REPO, stdout=out, stderr=subprocess.STDOUT,
                                       timeout=duration + 600).returncode
    finally:
        lab("down")
        (dyn / "hooks_live.jsonl").unlink(missing_ok=True)   # salinan progres web, bukan bukti

    # ---- kumpulkan hasil
    outputs = []
    hooks_src = dyn / "hooks.log"
    if hooks_src.is_file():
        shutil.move(str(hooks_src), case_dir / "hooks.log")
        outputs.append(case_dir / "hooks.log")

    dns = [{"ts_utc": d["ts_utc"], "query": d["query"], "answered_ip": d.get("answered_ip") or "",
            "qtype": d.get("qtype")} for d in _read_jsonl(RUN / "dns.jsonl")]
    (case_dir / "dns.log").write_text("".join(json.dumps(d) + "\n" for d in dns), encoding="utf-8")
    outputs.append(case_dir / "dns.log")

    entries = sorted(_read_jsonl(RUN / "flows.jsonl"), key=lambda e: e.get("startedDateTime", ""))
    har = {"log": {"version": "1.2", "creator": {"name": "apk-triage-sandbox mitm_sinkhole", "version": "1"},
                   "entries": entries}}
    (case_dir / "flows.har").write_text(json.dumps(har, indent=1, ensure_ascii=False), encoding="utf-8")
    outputs.append(case_dir / "flows.har")

    events = _read_jsonl(RUN / "events.jsonl")
    (dyn / "sandbox_events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    if (RUN / "sandbox.pcap").is_file():
        shutil.copyfile(RUN / "sandbox.pcap", dyn / "sandbox.pcap")

    counters = {}
    if (RUN / "counters.json").is_file():
        try:
            counters = json.loads((RUN / "counters.json").read_text())
        except json.JSONDecodeError:
            pass
    worker = {}
    if (dyn / "worker.json").is_file():
        worker = json.loads((dyn / "worker.json").read_text(encoding="utf-8"))

    isolation = {
        "backend": "wsl",
        "selftest": selftest,
        "packets_blocked_forward": counters.get("forward_blocked", 0),
        "mitm_outbound_blocked": counters.get("mitm_outbound_blocked", 0),
        "upstream_connections_blocked": sum(1 for e in events if e.get("event") == "upstream_blocked"),
        "dns_queries": len(dns), "http_requests": len(entries),
        # trafik sebelum waktu ini = baseline OS (dipakai Detect untuk atribusi IOC)
        "sample_start_utc": worker.get("sample_start_utc"),
        "background_packages_removed": ((worker.get("steps") or {}).get("quiet_background") or {}).get("detail"),
        "note": "Semua DNS dijawab 10.66.0.1, semua HTTP/HTTPS dijawab sinkhole; paket lain ke luar di-DROP. "
                "sandbox.pcap merekam seluruh trafik dari namespace (termasuk uji isolasi di awal).",
    }
    (case_dir / "isolation.json").write_text(json.dumps(isolation, indent=2, ensure_ascii=False), encoding="utf-8")
    outputs.append(case_dir / "isolation.json")

    for extra in ("sandbox.pcap", "logcat.txt"):
        if (dyn / extra).is_file():
            log_custody(case_dir, ACTOR, "note", target=f"dynamic/{extra}", note=f"bukti tambahan: {extra}")
    for d in worker.get("dropped") or []:
        if d.get("file") and (dyn / d["file"]).is_file():
            log_custody(case_dir, ACTOR, "note", target=f"dynamic/{d['file']}",
                        note=f"payload yang dimuat dinamis oleh sampel (di-dump dari {d['device_path']}, "
                             f"hooks.log:{d['hooks_line']})")
    if (worker.get("resigned") or {}).get("file") and (dyn / worker["resigned"]["file"]).is_file():
        log_custody(case_dir, ACTOR, "note", target=f"dynamic/{worker['resigned']['file']}",
                    note="APK asli menolak di-install (tanda tangan/zip sengaja dirusak); salinan kerja di-repack "
                         "dan di-sign ulang dengan kunci lab. Bukti asli tidak diubah.")
    for extra in ("device_package.json", "dumpsys_package.txt"):
        if (dyn / extra).is_file():
            log_custody(case_dir, ACTOR, "note", target=f"dynamic/{extra}",
                        note="info paket dari parser Android di emulator")

    steps = worker.get("steps", {})
    log_custody(case_dir, ACTOR, "dynamic_run", target="hooks.log",
                note=f"worker rc={worker_rc}; boot={steps.get('emulator_boot', {}).get('ok')}, "
                     f"install={steps.get('install', {}).get('ok') or steps.get('install_retry', {}).get('ok')}, "
                     f"frida={steps.get('frida_spawn', {}).get('ok')}; {worker.get('hook_events', 0)} hook, "
                     f"{len(dns)} DNS, {len(entries)} HTTP; paket ke luar diblokir: {isolation['packets_blocked_forward']}")

    if worker_rc in (3, 4):
        # trafik yang terekam hanya baseline OS; jangan dilaporkan seolah sampel sudah dianalisis
        last = next((steps[k] for k in ("code_check", "install_resigned", "install_retry", "install", "package_resolve")
                     if k in steps), {})
        what = "gagal di-install di emulator" if worker_rc == 3 else "package tidak bisa ditentukan setelah install"
        raise RuntimeError(f"sampel {what}: {str(last.get('detail', '-'))[-200:]}")
    if worker_rc not in (0, None) and not any(k in steps for k in ("install", "install_retry", "install_resigned")):
        # worker berhenti sebelum sampel dipasang: trafik yang terekam hanya baseline OS
        errs = "; ".join(worker.get("errors") or []) or "lihat dynamic/worker_stdout.txt"
        raise RuntimeError(f"analisis dinamis berhenti sebelum sampel dipasang (worker rc={worker_rc}): {errs[-250:]}")
    if worker_rc not in (0, None) and not worker.get("hook_events") and not dns and not entries:
        raise RuntimeError(f"analisis dinamis gagal (worker rc={worker_rc}); lihat {dyn / 'worker_stdout.txt'}")
    return outputs
