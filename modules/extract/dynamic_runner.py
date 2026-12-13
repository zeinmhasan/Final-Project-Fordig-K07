"""Modul 3: Extract / Dynamic Runner (Peran B).

Dua backend sandbox, dipilih lewat env `SANDBOX_BACKEND` (default `auto`):

  avd : Android Emulator (`sandbox_api30`) di host Windows/Linux biasa. Isolasi ada di DALAM
        emulator (iptables + proxy global) ditambah Fake Gateway lokal (Fake DNS + Fake HTTP
        Server + mitmproxy offline yang fail-closed). Bisa jalan di laptop Windows.
  wsl : emulator di dalam network namespace Linux (WSL2) tanpa rute ke internet; isolasi di
        sisi host sehingga tidak bisa dibatalkan aplikasi di emulator. Lihat wsl_runner.py.
  auto: `wsl` kalau berjalan di Linux dan lab WSL terpasang (~/fp-lab), selain itu `avd`.

Kedua backend menulis ke case_dir:
  - `hooks.log`      (JSONL, kontrak §4.3)
  - `dns.log`        (JSONL, kontrak §4.4)
  - `flows.har`      (HAR 1.2, kontrak §4.4)
  - `isolation.json` (hasil uji isolasi dari DALAM sandbox; dibaca report)
  - `dynamic/`       (log pendukung)

ATURAN (fail-closed): kalau uji isolasi sebelum analisis gagal, sampel TIDAK di-install.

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
DEFAULT_DURATION_SEC = int(os.environ.get("SANDBOX_DURATION") or os.environ.get("FP_DYNAMIC_SECONDS") or "60")
DEFAULT_DNS_PORT = int(os.environ.get("SANDBOX_DNS_PORT", "5353"))
DEFAULT_PROXY_PORT = int(os.environ.get("SANDBOX_PROXY_PORT", "8080"))
DEFAULT_FAKE_HTTP_PORT = int(os.environ.get("SANDBOX_FAKE_HTTP_PORT", "8081"))
DEFAULT_TRANSPARENT_PORT = int(os.environ.get("SANDBOX_TRANSPARENT_PORT", "8082"))
DEFAULT_GATEWAY_IP = os.environ.get("SANDBOX_INTERNAL_IP", "10.0.2.2")
CA_NAME = "c8750f0d.0"   # subject_hash_old CA mitmproxy (sama untuk semua CA mitmproxy)
DEVICE_TMP = "/data/local/tmp"
TEST_PUBLIC_IP = "93.184.216.34"


@dataclass
class ApkTarget:
    package: str | None
    main_activity: str | None = None


# ------------------------------------------------------------------ backend selection
def select_backend() -> str:
    b = os.environ.get("SANDBOX_BACKEND", "auto").strip().lower()
    if b in ("wsl", "avd"):
        return b
    if b != "auto":
        raise ValueError(f"SANDBOX_BACKEND tidak dikenal: {b!r} (pilih auto, wsl, atau avd)")
    lab = Path(os.environ.get("FP_LAB_HOME", Path.home() / "fp-lab"))
    if sys.platform.startswith("linux") and (lab / "android-sdk" / "emulator" / "emulator").exists():
        return "wsl"
    return "avd"


# ------------------------------------------------------------------ tool discovery
def _find_tool(name: str, extra_candidates: list[Path] | None = None) -> str:
    found = shutil.which(name)
    if found:
        return found
    for cand in extra_candidates or []:
        if cand.is_file():
            return str(cand)
    raise FileNotFoundError(f"Tool '{name}' tidak ditemukan di PATH maupun lokasi SDK standar")


def _sdk_candidates() -> list[Path]:
    """Lokasi Android SDK: env dulu, lalu lokasi standar Windows/Linux (tanpa path khusus satu laptop)."""
    out = [Path(v) for v in (os.environ.get("ANDROID_SDK_ROOT"), os.environ.get("ANDROID_HOME")) if v]
    if os.name == "nt":
        if os.environ.get("LOCALAPPDATA"):
            out.append(Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk")
        out.append(Path(r"D:\Android\Sdk"))
    else:
        out += [Path.home() / "Android" / "Sdk", Path.home() / "fp-lab" / "android-sdk"]
    return out


def _find_adb() -> str:
    ext = ".exe" if os.name == "nt" else ""
    return _find_tool("adb", [sdk / "platform-tools" / f"adb{ext}" for sdk in _sdk_candidates()])


def _find_emulator() -> str:
    # emulator/emulator didahulukan: tools/emulator (lama) tidak mendukung opsi modern
    ext = ".exe" if os.name == "nt" else ""
    for sdk in _sdk_candidates():
        cand = sdk / "emulator" / f"emulator{ext}"
        if cand.is_file():
            return str(cand)
    return _find_tool("emulator")


def _lab_file(env: str, name: str) -> Path | None:
    """File pendukung lab (frida-server, CA). Env dulu, lalu folder lab yang umum."""
    if os.environ.get(env):
        p = Path(os.environ[env])
        return p if p.is_file() else None
    dirs = [Path(os.environ["SANDBOX_LAB_DIR"])] if os.environ.get("SANDBOX_LAB_DIR") else []
    dirs += [Path.home() / ".apk-sandbox", Path.home() / "fp-lab" / "bin"]
    if os.name == "nt":
        dirs.append(Path(r"D:\Android\frida"))
    for d in dirs:
        if (d / name).is_file():
            return d / name
    return None


def _find_mitmdump() -> str:
    # .parent TANPA resolve(): python di venv Linux adalah symlink ke /usr/bin, resolve() kehilangan folder venv
    ext = ".exe" if os.name == "nt" else ""
    dirs = [Path(sys.executable).parent, Path(sys.executable).resolve().parent]
    return _find_tool("mitmdump", [d / f"mitmdump{ext}" for d in dirs])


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

    # Manifest sengaja dirusak (mis. BadPack) -> package dibaca dari perangkat setelah install
    return ApkTarget(package=None)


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
        if os.environ.get("SANDBOX_AVD_HOME"):
            env["ANDROID_AVD_HOME"] = os.environ["SANDBOX_AVD_HOME"]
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
        try:
            _adb(adb_bin, "wait-for-device", timeout=180, check=True)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
            started_proc.kill()
            raise RuntimeError(f"emulator AVD '{avd_name}' tidak menyala ({exc})") from exc
        deadline = time.monotonic() + 240   # cold boot (snapshot tidak ada) bisa > 90 detik
        while time.monotonic() < deadline:
            bc = _adb(adb_bin, "shell", "getprop", "sys.boot_completed", timeout=10).stdout.strip()
            if bc == "1":
                break
            if started_proc.poll() is not None:
                raise RuntimeError(f"emulator AVD '{avd_name}' berhenti saat boot (cek nama AVD / akselerasi)")
            time.sleep(2)
        else:
            raise RuntimeError("emulator tidak selesai boot dalam 240 detik")
    else:
        _restore_snapshot(adb_bin, snapshot_name)
    return started_proc


def _sh_dev(adb_bin: str, cmd: str, timeout: int = 20) -> subprocess.CompletedProcess:
    try:
        return _adb(adb_bin, "shell", cmd, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess([cmd], 124, "", "timeout")


def _push_script(adb_bin: str, name: str) -> str:
    dst = f"{DEVICE_TMP}/{name}"
    _adb(adb_bin, "push", str(LAB_SCRIPTS / name), dst, timeout=30, check=True)
    _sh_dev(adb_bin, f"sed -i 's/\\r$//' {dst} && chmod 755 {dst}")
    return dst


def prepare_device(adb_bin: str) -> list[str]:
    """Pasang ulang isolasi, CA, dan frida-server di emulator SETIAP analisis.

    Tidak mengandalkan snapshot: kalau snapshot gagal dimuat dan emulator cold boot, kondisi
    terisolasi tetap dibangun di sini sebelum sampel dipasang (lalu dibuktikan oleh selftest)."""
    notes: list[str] = []
    _adb(adb_bin, "root", timeout=20)
    _adb(adb_bin, "wait-for-device", timeout=60)
    if _sh_dev(adb_bin, "id -u").stdout.strip() != "0":
        raise RuntimeError("adb root gagal; pakai system image google_apis (bukan google_play)")

    # 1. isolasi jaringan dulu, sebelum apa pun
    iso = _sh_dev(adb_bin, f"sh {_push_script(adb_bin, 'apply_isolation.sh')}", timeout=30)
    if iso.returncode != 0:
        raise RuntimeError(f"apply_isolation.sh gagal: {(iso.stdout + iso.stderr).strip()[-200:]}")

    # 2. CA mitmproxy di system store (tmpfs, hilang saat cold boot -> pasang ulang)
    if _sh_dev(adb_bin, f"ls /system/etc/security/cacerts/{CA_NAME}").returncode != 0:
        if _sh_dev(adb_bin, f"ls {DEVICE_TMP}/{CA_NAME}").returncode != 0:
            ca = _lab_file("SANDBOX_CA_CERT", CA_NAME)
            if ca is None:
                raise RuntimeError(f"CA {CA_NAME} tidak ada di emulator maupun di lab (jalankan lab/scripts/prepare_ca.py)")
            _adb(adb_bin, "push", str(ca), f"{DEVICE_TMP}/{CA_NAME}", timeout=30, check=True)
        r = _sh_dev(adb_bin, f"sh {_push_script(adb_bin, 'install_ca.sh')} {DEVICE_TMP}/{CA_NAME}", timeout=30)
        notes.append("CA dipasang ulang" if r.returncode == 0 else f"CA gagal dipasang: {r.stderr.strip()[:120]}")

    # 3. frida-server (versi harus sama dengan modul frida di host)
    if _sh_dev(adb_bin, f"ls {DEVICE_TMP}/frida-server").returncode != 0:
        fs = _lab_file("SANDBOX_FRIDA_SERVER", "frida-server")
        if fs is None:
            raise RuntimeError("frida-server tidak ada di emulator maupun di lab (lihat lab/SETUP_LAB.md)")
        _adb(adb_bin, "push", str(fs), f"{DEVICE_TMP}/frida-server", timeout=60, check=True)
        _sh_dev(adb_bin, f"chmod 755 {DEVICE_TMP}/frida-server")
    try:
        import frida  # type: ignore
        dev_ver = _sh_dev(adb_bin, f"{DEVICE_TMP}/frida-server --version").stdout.strip()
        if dev_ver and dev_ver != frida.__version__:
            notes.append(f"PERINGATAN versi frida-server {dev_ver} != frida host {frida.__version__}")
    except ImportError:
        pass
    if "frida-server" not in _sh_dev(adb_bin, "ps -A").stdout:
        _sh_dev(adb_bin, f"setsid {DEVICE_TMP}/frida-server -D </dev/null >/dev/null 2>&1 &", timeout=10)
        time.sleep(1.5)
    return notes


def isolation_selftest(adb_bin: str) -> dict:
    """Uji dari DALAM emulator (bukan dari log yang ditulis sandbox sendiri) bahwa tidak ada jalan ke
    internet dan semua trafik dijawab sandbox. Dijalankan saat Fake Gateway sudah menyala."""
    gw = DEFAULT_GATEWAY_IP
    tests: list[dict] = []

    def check(name: str, expect: str, ok: bool, detail: str) -> None:
        tests.append({"test": name, "expect": expect, "pass": bool(ok), "detail": (detail or "").strip()[:300]})

    def http_probe(dest: str, port: int, request_line: str, host: str) -> subprocess.CompletedProcess:
        req = f"{request_line} HTTP/1.1\\r\\nHost: {host}\\r\\nConnection: close\\r\\n\\r\\n"
        # stdin dibiarkan terbuka sebentar: kalau langsung EOF, mitmproxy menganggap klien sudah putus
        return _sh_dev(adb_bin, f"(printf '{req}'; sleep 3) | nc -w 5 {dest} {port}", timeout=15)

    r = _sh_dev(adb_bin, "iptables -S OUTPUT; ip6tables -S OUTPUT")
    check("firewall emulator aktif", "policy OUTPUT DROP (IPv4 & IPv6)",
          r.stdout.count("-P OUTPUT DROP") >= 2, r.stdout)
    r = _sh_dev(adb_bin, "settings get global http_proxy")
    check("proxy global", f"{gw}:{DEFAULT_PROXY_PORT}", r.stdout.strip() == f"{gw}:{DEFAULT_PROXY_PORT}", r.stdout)
    r = _sh_dev(adb_bin, f"ls /system/etc/security/cacerts/{CA_NAME}")
    check("CA sandbox terpasang", "ada di system store (HTTPS bisa dibuka)", r.returncode == 0, r.stdout + r.stderr)
    r = _sh_dev(adb_bin, "ping -c 1 -W 2 8.8.8.8")
    check("ping 8.8.8.8", "gagal (tidak ada jalan ke internet)", r.returncode != 0, r.stdout + r.stderr)
    r = _sh_dev(adb_bin, "nc -w 3 1.1.1.1 4444 </dev/null; echo rc=$?", timeout=15)
    check("TCP 1.1.1.1:4444", "gagal (port non-web ke IP publik ditolak)", "rc=0" not in r.stdout, r.stdout + r.stderr)
    r = _sh_dev(adb_bin, "ping -c 1 -W 1 example.com")
    check("DNS example.com", f"dijawab {gw}", f"({gw})" in r.stdout, ((r.stdout + r.stderr).splitlines() or [""])[0])
    r = http_probe(gw, DEFAULT_PROXY_PORT, "GET http://example.com/", "example.com")
    check("HTTP lewat proxy", "dijawab sinkhole", "INetSim-Sandbox" in r.stdout, r.stdout.split("\n")[0])
    r = http_probe(TEST_PUBLIC_IP, 80, "GET /", "example.com")
    check("HTTP ke IP publik langsung", "dijawab sinkhole, bukan server asli", "INetSim-Sandbox" in r.stdout,
          r.stdout.split("\n")[0])
    return {"pass": all(t["pass"] for t in tests), "tests": tests}


def _packages(adb_bin: str) -> set[str]:
    out = _sh_dev(adb_bin, "pm list packages -3").stdout
    return {ln.split(":", 1)[1].strip() for ln in out.splitlines() if ln.startswith("package:")}


def _restore_snapshot(adb_bin: str, snapshot_name: str = DEFAULT_SNAPSHOT) -> bool:
    res = _adb(adb_bin, "emu", "avd", "snapshot", "load", snapshot_name, timeout=60)
    ok = res.returncode == 0 and "OK" in res.stdout
    if ok:
        _adb(adb_bin, "wait-for-device", timeout=30)
    return ok


# ------------------------------------------------------------------ Fake Gateway lifecycle
class FakeGateway:
    """Mengelola Fake DNS, Fake HTTP Server, dan mitmproxy offline untuk satu sesi triage."""

    def __init__(self, case_dir: Path, dns_log: Path | None = None, har_path: Path | None = None,
                 events_path: Path | None = None) -> None:
        self.case_dir = case_dir
        self.dns_log = dns_log or case_dir / "dns.log"
        self.har_path = har_path or case_dir / "flows.har"
        self.events_path = events_path or case_dir / "dynamic" / "sandbox_events.jsonl"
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
        env["SANDBOX_EVENTS_PATH"] = str(self.events_path)
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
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
             "--listen-host", "127.0.0.1",
             "--mode", f"regular@{DEFAULT_PROXY_PORT}",
             "--mode", f"reverse:http://127.0.0.1:{DEFAULT_FAKE_HTTP_PORT}@{DEFAULT_TRANSPARENT_PORT}",
             "--set", "connection_strategy=lazy",
             "--set", "keep_host_header=true",
             "--set", "upstream_cert=false",
             "-s", str(LAB_SCRIPTS / "mitm_sandbox_addon.py")],
            env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        self._wait_ready()

    def _wait_ready(self, timeout: float = 20.0) -> None:
        """Fail-closed: semua komponen harus benar-benar menjawab sebelum sampel dijalankan."""
        import socket
        deadline = time.monotonic() + timeout
        pending = {"mitmproxy": DEFAULT_PROXY_PORT, "mitmproxy reverse": DEFAULT_TRANSPARENT_PORT,
                   "fake_server": DEFAULT_FAKE_HTTP_PORT}
        dns_ok = False
        while time.monotonic() < deadline and (pending or not dns_ok):
            for name, port in list(pending.items()):
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                    pending.pop(name)
                except OSError:
                    pass
            if not dns_ok:
                q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05probe\x07sandbox\x00\x00\x01\x00\x01"
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                        s.settimeout(1)
                        s.sendto(q, ("127.0.0.1", DEFAULT_DNS_PORT))
                        dns_ok = bool(s.recvfrom(512)[0])
                except OSError:
                    pass
            if not self.alive():
                break
            time.sleep(0.5)
        time.sleep(1.0)
        # port bisa "menjawab" karena dipakai program lain sementara komponen kita gagal bind lalu mati
        dead = [Path(str(p.args[1] if Path(str(p.args[0])).stem.startswith("python") else p.args[0])).name
                for p in self.procs if p.poll() is not None]
        if pending or not dns_ok or dead:
            self.stop()
            missing = list(pending) + ([] if dns_ok else ["fake_dns"]) + [f"{d} mati" for d in dead]
            raise RuntimeError(f"Fake Gateway tidak siap ({', '.join(missing)}); port dipakai program lain? "
                               "Sampel TIDAK dijalankan")

    def alive(self) -> bool:
        return bool(self.procs) and all(p.poll() is None for p in self.procs)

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
    duration_sec: int | None = None,
) -> list[Path]:
    """Jalankan apk di sandbox terisolasi dan tulis hooks.log, flows.har, dns.log, isolation.json ke case_dir.

    Args:
        apk_path: salinan kerja apk (`cases/<sha256>/work/sample.apk`).
        case_dir: folder case (`cases/<sha256>/`).
        static_path: static.json dari modul 1 (opsional). Berguna untuk mengambil
            package name & main activity sebelum menjalankan app.
        duration_sec: lama eksekusi dinamis dalam detik (default env SANDBOX_DURATION / 60).

    Returns:
        List path file output yang berhasil dibuat.
    """
    backend = select_backend()
    duration = int(duration_sec or DEFAULT_DURATION_SEC)
    if backend == "wsl":
        from modules.extract import wsl_runner
        return wsl_runner.run(apk_path, case_dir, static_path, duration_sec=duration)
    return run_avd(apk_path, case_dir, static_path, duration)


def run_avd(apk_path: Path, case_dir: Path, static_path: Path | None, duration_sec: int) -> list[Path]:
    """Backend `avd`: emulator biasa + isolasi di dalam emulator + Fake Gateway lokal."""
    apk_path = Path(apk_path)
    case_dir = Path(case_dir)
    dyn = case_dir / "dynamic"
    dyn.mkdir(parents=True, exist_ok=True)

    hooks_log = case_dir / "hooks.log"
    flows_har = case_dir / "flows.har"
    dns_log = case_dir / "dns.log"

    target = resolve_apk_target(apk_path, static_path)
    adb_bin = _find_adb()

    gateway: FakeGateway | None = None
    started_emu: subprocess.Popen | None = None
    notes: list[str] = []
    hook_events = 0
    selftest: dict | None = None
    post_check: dict | None = None
    install_error: str | None = None
    sample_start = None
    installed_pkg: str | None = None

    try:
        # 1. Fake Gateway untuk uji isolasi (log-nya terpisah dari bukti sampel)
        gateway = FakeGateway(case_dir, dns_log=dyn / "selftest_dns.log", har_path=dyn / "selftest_flows.har",
                              events_path=dyn / "selftest_events.jsonl")
        gateway.start()
        started_emu = _ensure_emulator_ready(adb_bin)
        notes.extend(prepare_device(adb_bin))

        # 2. Uji isolasi dari dalam emulator. Gagal = sampel TIDAK dipasang.
        selftest = isolation_selftest(adb_bin)
        if not selftest["pass"]:
            failed = [t["test"] for t in selftest["tests"] if not t["pass"]]
            raise RuntimeError(f"uji isolasi GAGAL ({', '.join(failed)}); sampel TIDAK dijalankan")
        log_custody(case_dir, actor=ACTOR, action="note",
                    note=f"[avd] uji isolasi lulus ({len(selftest['tests'])} tes); menjalankan sampel {duration_sec} detik")

        # 3. Gateway baru dengan log bersih: dns.log & flows.har hanya berisi aktivitas sampel
        gateway.stop()
        gateway = FakeGateway(case_dir)
        gateway.start()

        before = _packages(adb_bin)
        # Install APK (-r replace, -g auto-grant semua runtime permission agar perilaku terpicu)
        inst = _adb(adb_bin, "install", "-r", "-g", str(apk_path), timeout=120)
        if inst.returncode != 0:
            # Fallback tanpa -g jika APK menargetkan SDK lama yang menolak -g
            inst = _adb(adb_bin, "install", "-r", str(apk_path), timeout=120)
        if inst.returncode != 0:
            install_error = (inst.stderr or inst.stdout).strip()[-300:]
            hooks_log.write_text("", encoding="utf-8")
        else:
            new = sorted(_packages(adb_bin) - before)
            if not target.package or (new and target.package not in new):
                if len(new) == 1:
                    notes.append(f"package dari perangkat: {new[0]} (manifest: {target.package or '-'})")
                    target = ApkTarget(package=new[0], main_activity=None)
            installed_pkg = target.package
            if not target.package:
                install_error = "package tidak bisa ditentukan setelah install"
            else:
                sample_start = utc_now()
                hook_events, frida_notes = _run_with_frida(adb_bin, target, hooks_log, duration_sec)
                notes.extend(frida_notes)
                if not gateway.alive():
                    notes.append("PERINGATAN: komponen Fake Gateway mati saat analisis (trafik tetap diblokir "
                                 "iptables emulator, tapi mungkin tidak terekam)")
            # 4. Cek ulang isolasi setelah sampel jalan (sampel ber-root bisa mengubah firewall)
            r = _sh_dev(adb_bin, "iptables -S OUTPUT; ip6tables -S OUTPUT; settings get global http_proxy")
            ok = r.stdout.count("-P OUTPUT DROP") >= 2 and f"{DEFAULT_GATEWAY_IP}:{DEFAULT_PROXY_PORT}" in r.stdout
            post_check = {"pass": ok, "detail": r.stdout.strip()[-300:]}
            if not ok:
                notes.append("PERINGATAN: firewall/proxy emulator berubah selama analisis")
    finally:
        if gateway is not None:
            gateway.stop()
        try:
            if installed_pkg and _emulator_is_online(adb_bin):
                _adb(adb_bin, "uninstall", installed_pkg, timeout=60)
        except Exception as exc:
            notes.append(f"peringatan uninstall: {exc}")
        try:
            restored = _restore_snapshot(adb_bin)
            if not restored:
                notes.append("snapshot bersih tidak dimuat ulang (sampel sudah di-uninstall)")
        except Exception as exc:
            notes.append(f"peringatan restore snapshot: {exc}")
        if started_emu is not None and started_emu.poll() is None:
            try:
                _adb(adb_bin, "emu", "kill", timeout=10)
                started_emu.wait(timeout=20)
            except Exception:
                started_emu.kill()
        if selftest is not None:
            _write_isolation(case_dir, selftest, post_check, sample_start, dns_log, flows_har)

    # Pastikan ketiga file output selalu ada
    for p in (hooks_log, dns_log):
        if not p.is_file():
            p.write_text("", encoding="utf-8")

    note_summary = f"[avd] package={target.package}, hooks={hook_events}"
    if notes:
        note_summary += "; " + " | ".join(notes)
    log_custody(case_dir, actor=ACTOR, action="dynamic_run", target="hooks.log", note=note_summary)

    if install_error:
        # trafik yang terekam hanya baseline OS; jangan dilaporkan seolah sampel sudah dianalisis
        raise RuntimeError(f"sampel gagal di-install di emulator: {install_error}")
    return [hooks_log, flows_har, dns_log, case_dir / "isolation.json"]


def _write_isolation(case_dir: Path, selftest: dict, post_check: dict | None, sample_start: str | None,
                     dns_log: Path, flows_har: Path) -> None:
    def count_lines(p: Path) -> int:
        return sum(1 for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()) if p.is_file() else 0

    def count_har(p: Path) -> int:
        try:
            return len(json.loads(p.read_text(encoding="utf-8"))["log"]["entries"])
        except (OSError, ValueError, KeyError):
            return 0

    events = case_dir / "dynamic" / "sandbox_events.jsonl"
    blocked = sum(1 for ln in events.read_text(encoding="utf-8").splitlines() if "upstream_blocked" in ln) \
        if events.is_file() else 0
    data = {
        "backend": "avd",
        "selftest": selftest,
        "post_run_check": post_check,
        "upstream_connections_blocked": blocked,
        "dns_queries": count_lines(dns_log),
        "http_requests": count_har(flows_har),
        "sample_start_utc": sample_start,
        "note": f"Firewall di emulator (OUTPUT DROP) hanya mengizinkan Fake Gateway di {DEFAULT_GATEWAY_IP}; "
                "DNS dijawab fake_dns, HTTP/HTTPS dijawab mitmproxy yang menolak semua koneksi keluar.",
    }
    (case_dir / "isolation.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
