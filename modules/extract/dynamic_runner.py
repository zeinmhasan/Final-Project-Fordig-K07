"""Modul 3: Extract / Dynamic Runner (Peran B).

Menjalankan APK di Android Emulator terisolasi (`sandbox_api30`), menyalakan Fake Gateway
lokal (Fake DNS + Fake HTTP Server + mitmproxy offline), menyuntikkan Frida hooks,
mensimulasikan interaksi pengguna (`adb shell monkey`), lalu menyimpan:
  - `case_dir/hooks.log`  (JSONL, kontrak §4.3)
  - `case_dir/dns.log`    (JSONL, kontrak §4.4)
  - `case_dir/flows.har`  (HAR 1.2, kontrak §4.4)

Kontrak output : PEMBAGIAN_TUGAS.md §4.3 & §4.4
Setup lab      : lab/SETUP_LAB.md

Cek output sebelum push:
    python -m modules.common.contracts cases/<sha256>
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from modules.common.custody import log_custody, utc_now

ACTOR = "dynamic_runner"
REPO_ROOT = Path(__file__).resolve().parents[2]
HOOKS_JS = Path(__file__).resolve().parent / "frida_hooks" / "hooks.js"
LAB_SCRIPTS = REPO_ROOT / "lab" / "scripts"

DEFAULT_AVD = os.environ.get("SANDBOX_AVD", "sandbox_api30")
DEFAULT_SNAPSHOT = os.environ.get("SANDBOX_SNAPSHOT", "clean")
DEFAULT_DURATION_SEC = int(os.environ.get("SANDBOX_DURATION", "25"))
DEFAULT_DNS_PORT = int(os.environ.get("SANDBOX_DNS_PORT", "5353"))
DEFAULT_PROXY_PORT = int(os.environ.get("SANDBOX_PROXY_PORT", "8080"))
DEFAULT_FAKE_HTTP_PORT = int(os.environ.get("SANDBOX_FAKE_HTTP_PORT", "8081"))
DEFAULT_GATEWAY_IP = os.environ.get("SANDBOX_INTERNAL_IP", "10.0.2.2")


@dataclass
class ApkTarget:
    package: str
    main_activity: str | None = None


# ------------------------------------------------------------------ tool discovery
def _find_tool(name: str, extra_candidates: list[Path] | None = None) -> str:
    found = shutil.which(name)
    if found:
        return found
    for cand in extra_candidates or []:
        if cand.is_file():
            return str(cand)
    raise FileNotFoundError(f"Tool '{name}' tidak ditemukan di PATH maupun lokasi SDK standar")


def _find_adb() -> str:
    sdk = Path(os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME") or r"D:\Android\Sdk")
    ext = ".exe" if os.name == "nt" else ""
    return _find_tool("adb", [sdk / "platform-tools" / f"adb{ext}"])


def _find_emulator() -> str:
    sdk = Path(os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME") or r"D:\Android\Sdk")
    ext = ".exe" if os.name == "nt" else ""
    return _find_tool("emulator", [sdk / "emulator" / f"emulator{ext}"])


def _find_mitmdump() -> str:
    venv_dir = Path(sys.executable).resolve().parent
    ext = ".exe" if os.name == "nt" else ""
    return _find_tool("mitmdump", [venv_dir / f"mitmdump{ext}"])


# ------------------------------------------------------------------ APK metadata
def resolve_apk_target(apk_path: Path, static_path: Path | None = None) -> ApkTarget:
    """Ambil package name & main activity dari APK langsung (androguard), fallback ke static.json."""
    if apk_path.is_file():
        try:
            try:
                from loguru import logger  # type: ignore
                logger.remove()
            except ImportError:
                pass
            from androguard.core.apk import APK  # type: ignore

            apk = APK(str(apk_path))
            pkg = apk.get_package()
            if pkg:
                try:
                    main_act = apk.get_main_activity()
                except Exception:
                    main_act = None
                return ApkTarget(package=pkg, main_activity=main_act)
        except Exception:
            pass

    if static_path and static_path.is_file():
        try:
            data = json.loads(static_path.read_text(encoding="utf-8"))
            pkg = data.get("package")
            if isinstance(pkg, str) and pkg.strip():
                return ApkTarget(package=pkg.strip(), main_activity=data.get("main_activity"))
        except (json.JSONDecodeError, OSError):
            pass

    raise ValueError(f"Gagal membaca package name dari {apk_path}")


# ------------------------------------------------------------------ ADB & Emulator helpers
def _adb(adb_bin: str, *args: str, timeout: int = 30, check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        [adb_bin, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=check,
    )


def _emulator_is_online(adb_bin: str) -> bool:
    res = _adb(adb_bin, "devices", timeout=10)
    for line in res.stdout.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0].startswith("emulator-") and parts[1] == "device":
            return True
    return False


def _ensure_emulator_ready(
    adb_bin: str,
    avd_name: str = DEFAULT_AVD,
    snapshot_name: str = DEFAULT_SNAPSHOT,
) -> subprocess.Popen | None:
    """Pastikan emulator berjalan pada snapshot bersih. Kembalikan Popen jika kita yang menyalakannya."""
    _adb(adb_bin, "start-server", timeout=15)
    started_proc: subprocess.Popen | None = None

    if not _emulator_is_online(adb_bin):
        emu_bin = _find_emulator()
        env = os.environ.copy()
        env.setdefault("ANDROID_SDK_ROOT", r"D:\Android\Sdk")
        env.setdefault("ANDROID_HOME", env["ANDROID_SDK_ROOT"])
        env.setdefault("ANDROID_AVD_HOME", r"D:\Android\avd")
        started_proc = subprocess.Popen(
            [
                emu_bin,
                "-avd", avd_name,
                "-snapshot", snapshot_name,
                "-no-snapshot-save",
                "-no-audio",
                "-no-boot-anim",
                "-no-window",
                "-memory", "2048",
                "-cores", "2",
                "-gpu", "swiftshader_indirect",
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _adb(adb_bin, "wait-for-device", timeout=90, check=True)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            bc = _adb(adb_bin, "shell", "getprop", "sys.boot_completed", timeout=10).stdout.strip()
            if bc == "1":
                break
            time.sleep(2)
    else:
        _restore_snapshot(adb_bin, snapshot_name)

    # Pastikan adbd berjalan sebagai root & frida-server hidup
    _adb(adb_bin, "root", timeout=15)
    _adb(adb_bin, "wait-for-device", timeout=30)
    ps_out = _adb(adb_bin, "shell", "ps -A", timeout=10).stdout
    if "frida-server" not in ps_out:
        _adb(adb_bin, "shell", "setsid /data/local/tmp/frida-server -D </dev/null >/dev/null 2>&1 &", timeout=10)
        time.sleep(1.5)
    return started_proc


def _restore_snapshot(adb_bin: str, snapshot_name: str = DEFAULT_SNAPSHOT) -> bool:
    res = _adb(adb_bin, "emu", "avd", "snapshot", "load", snapshot_name, timeout=60)
    ok = res.returncode == 0 and "OK" in res.stdout
    if ok:
        _adb(adb_bin, "wait-for-device", timeout=30)
    return ok


# ------------------------------------------------------------------ Fake Gateway lifecycle
class FakeGateway:
    """Mengelola Fake DNS, Fake HTTP Server, dan mitmproxy offline untuk satu sesi triage."""

    def __init__(self, case_dir: Path) -> None:
        self.case_dir = case_dir
        self.dns_log = case_dir / "dns.log"
        self.har_path = case_dir / "flows.har"
        self.procs: list[subprocess.Popen] = []

    def start(self) -> None:
        # Inisialisasi file kosong yang valid agar kontrak tetap terpenuhi walau tidak ada traffic
        self.dns_log.write_text("", encoding="utf-8")
        self.har_path.write_text(
            json.dumps({"log": {"version": "1.2", "creator": {"name": "mitmproxy-sandbox", "version": "1.0"}, "entries": []}}, indent=2),
            encoding="utf-8",
        )

        py = sys.executable
        mitm = _find_mitmdump()

        env = os.environ.copy()
        env["SANDBOX_HAR_PATH"] = str(self.har_path)
        env["SANDBOX_FAKE_SERVER"] = f"http://127.0.0.1:{DEFAULT_FAKE_HTTP_PORT}"
        env["SANDBOX_INTERNAL_IP"] = DEFAULT_GATEWAY_IP

        self.procs.append(subprocess.Popen(
            [py, str(LAB_SCRIPTS / "fake_dns.py"),
             "--host", "127.0.0.1", "--port", str(DEFAULT_DNS_PORT),
             "--answer-ip", DEFAULT_GATEWAY_IP, "--log", str(self.dns_log)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        self.procs.append(subprocess.Popen(
            [py, str(LAB_SCRIPTS / "fake_server.py"),
             "--host", "127.0.0.1", "--port", str(DEFAULT_FAKE_HTTP_PORT)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        self.procs.append(subprocess.Popen(
            [mitm,
             "--listen-host", "127.0.0.1", "--listen-port", str(DEFAULT_PROXY_PORT),
             "--set", "connection_strategy=lazy",
             "--set", "upstream_cert=false",
             "-s", str(LAB_SCRIPTS / "mitm_sandbox_addon.py")],
            env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        time.sleep(2.0)

    def stop(self) -> None:
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
        for p in self.procs:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        self.procs.clear()


# ------------------------------------------------------------------ Frida instrumentation
def _run_with_frida(
    adb_bin: str,
    target: ApkTarget,
    hooks_log: Path,
    duration_sec: int,
) -> tuple[int, list[str]]:
    """Spawn/attach aplikasi dengan Frida hooks dan jalankan monkey. Kembalikan (jumlah_event, catatan)."""
    import frida  # type: ignore

    notes: list[str] = []
    event_count = 0
    write_lock = threading.Lock()
    hooks_source = HOOKS_JS.read_text(encoding="utf-8")

    hooks_log.write_text("", encoding="utf-8")

    def on_message(message: dict, _data) -> None:
        nonlocal event_count
        if message.get("type") == "send":
            payload = message.get("payload")
            if isinstance(payload, dict) and "category" in payload and "api" in payload:
                payload.setdefault("ts_utc", utc_now())
                payload.setdefault("args", {})
                line = json.dumps(payload, ensure_ascii=False)
                with write_lock:
                    with open(hooks_log, "a", encoding="utf-8", newline="\n") as f:
                        f.write(line + "\n")
                    event_count += 1
        elif message.get("type") == "error":
            notes.append(f"frida script error: {message.get('description', message)}")

    device = frida.get_usb_device(timeout=15)
    session = None
    script = None
    pid = None

    try:
        try:
            pid = device.spawn([target.package])
            session = device.attach(pid)
            script = session.create_script(hooks_source)
            script.on("message", on_message)
            script.load()
            device.resume(pid)
        except Exception as exc:
            # Fallback: buka lewat ADB lalu attach (mis. jika spawn diblokir anti-Frida atau tanpa launcher)
            notes.append(f"frida spawn gagal ({exc}), fallback launch via adb")
            if target.main_activity:
                comp = target.main_activity if "/" in target.main_activity else f"{target.package}/{target.main_activity}"
                _adb(adb_bin, "shell", "am", "start", "-n", comp, timeout=15)
            else:
                _adb(adb_bin, "shell", "monkey", "-p", target.package, "-c",
                     "android.intent.category.LAUNCHER", "1", timeout=15)
            time.sleep(2.0)
            try:
                session = device.attach(target.package)
                script = session.create_script(hooks_source)
                script.on("message", on_message)
                script.load()
            except Exception as attach_exc:
                notes.append(f"frida attach gagal ({attach_exc}); traffic jaringan tetap direkam")

        # Biarkan aplikasi inisialisasi, lalu simulasi interaksi dengan monkey
        time.sleep(min(4, max(1, duration_sec // 5)))
        events = max(15, min(60, duration_sec * 2))
        try:
            _adb(
                adb_bin, "shell", "monkey",
                "-p", target.package,
                "--ignore-crashes", "--ignore-timeouts", "--ignore-security-exceptions",
                "--throttle", "250",
                str(events),
                timeout=max(15, duration_sec),
            )
        except subprocess.TimeoutExpired:
            notes.append("monkey timeout (normal untuk durasi terbatas)")

        # Waktu tunggu singkat agar request jaringan/hook terakhir selesai dicatat
        time.sleep(2.0)
    finally:
        for obj, method in ((script, "unload"), (session, "detach")):
            if obj is not None:
                try:
                    getattr(obj, method)()
                except Exception:
                    pass
        if pid is not None:
            try:
                device.kill(pid)
            except Exception:
                pass

    return event_count, notes


# ------------------------------------------------------------------ Main entrypoint (Kontrak §4.7)
def run(
    apk_path: Path,
    case_dir: Path,
    static_path: Path | None = None,
    duration_sec: int = DEFAULT_DURATION_SEC,
) -> list[Path]:
    """Jalankan apk di sandbox terisolasi dan tulis hooks.log, flows.har, dns.log ke case_dir.

    Args:
        apk_path: salinan kerja apk (`cases/<sha256>/work/sample.apk`).
        case_dir: folder case (`cases/<sha256>/`).
        static_path: static.json dari modul 1 (opsional). Berguna untuk mengambil
            package name & main activity sebelum menjalankan app.
        duration_sec: lama eksekusi dinamis dalam detik (default 25).

    Returns:
        List path file output yang berhasil dibuat (`hooks.log`, `flows.har`, `dns.log`).
    """
    apk_path = Path(apk_path)
    case_dir = Path(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)

    hooks_log = case_dir / "hooks.log"
    flows_har = case_dir / "flows.har"
    dns_log = case_dir / "dns.log"

    target = resolve_apk_target(apk_path, static_path)
    adb_bin = _find_adb()

    gateway = FakeGateway(case_dir)
    started_emu: subprocess.Popen | None = None
    notes: list[str] = []
    hook_events = 0

    try:
        started_emu = _ensure_emulator_ready(adb_bin)
        gateway.start()

        # Install APK (-r replace, -g auto-grant semua runtime permission agar perilaku terpicu)
        inst = _adb(adb_bin, "install", "-r", "-g", str(apk_path), timeout=60)
        if inst.returncode != 0:
            # Fallback tanpa -g jika APK menargetkan SDK lama yang menolak -g
            inst = _adb(adb_bin, "install", "-r", str(apk_path), timeout=60)
        if inst.returncode != 0:
            err = (inst.stderr or inst.stdout).strip()
            hooks_log.write_text("", encoding="utf-8")
            notes.append(f"adb install gagal: {err[:200]}")
        else:
            hook_events, frida_notes = _run_with_frida(adb_bin, target, hooks_log, duration_sec)
            notes.extend(frida_notes)
    finally:
        gateway.stop()
        try:
            restored = _restore_snapshot(adb_bin)
            if not restored:
                notes.append("peringatan: gagal restore snapshot bersih setelah run")
        except Exception as exc:
            notes.append(f"peringatan restore snapshot: {exc}")
        if started_emu is not None and started_emu.poll() is None:
            try:
                _adb(adb_bin, "emu", "kill", timeout=10)
                started_emu.wait(timeout=10)
            except Exception:
                started_emu.kill()

    # Pastikan ketiga file output selalu ada
    if not hooks_log.is_file():
        hooks_log.write_text("", encoding="utf-8")

    note_summary = f"package={target.package}, hooks={hook_events}"
    if notes:
        note_summary += "; " + " | ".join(notes)
    log_custody(case_dir, actor=ACTOR, action="dynamic_run", note=note_summary)

    return [hooks_log, flows_har, dns_log]
