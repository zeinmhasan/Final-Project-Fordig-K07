"""Worker analisis dinamis (Peran B). Dijalankan DI DALAM network namespace sandbox oleh
dynamic_runner, sehingga emulator, adb, dan frida hanya bisa melihat jaringan sandbox.

Alur:
  1. nyalakan emulator bersih (-wipe-data), system image asli tanpa modifikasi
  2. root, suntik CA mitmproxy saat runtime (tmpfs di atas cacerts), push & jalankan frida-server
  3. install APK (izin runtime langsung diberikan, -g)
  4. spawn aplikasi lewat Frida + hooks.js, lalu resume
  5. pancing perilaku: monkey (sentuhan acak), SMS masuk palsu, lokasi GPS, broadcast boot
  6. tulis hooks.log (JSONL, waktu UTC dari host), logcat.txt, worker.json
  7. matikan emulator (data di-wipe lagi pada run berikutnya)

Manual (di dalam namespace):
    sudo ip netns exec fpsandbox sudo -u $USER ~/fp-lab/venv/bin/python -m modules.extract.sandbox_worker \
        --apk sample.apk --out /tmp/out --package com.example.app
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

LAB = Path(os.environ.get("FP_LAB_HOME", Path.home() / "fp-lab"))
SDK = LAB / "android-sdk"
ADB = str(SDK / "platform-tools" / "adb")
EMULATOR = str(SDK / "emulator" / "emulator")
AVD = "fpsandbox"
SERIAL = "emulator-5554"
GATEWAY = "10.66.0.1"
HOOKS_JS = Path(__file__).parent / "frida_hooks" / "hooks.js"
BUILD_TOOLS = "34.0.0"
# pesan gagal install yang menandakan tanda tangan / struktur zip sengaja dirusak
RESIGN_ERRORS = ("INSTALL_PARSE_FAILED_NO_CERTIFICATES", "INSTALL_PARSE_FAILED_INCONSISTENT_CERTIFICATES",
                 "INSTALL_PARSE_FAILED_UNEXPECTED_EXCEPTION", "INSTALL_FAILED_INVALID_APK",
                 "INSTALL_PARSE_FAILED_CERTIFICATE_ENCODING")
# aplikasi bawaan image google_apis yang terus mengirim trafik iklan/analitik di latar belakang
NOISY_PACKAGES = (
    "com.google.android.youtube", "com.google.android.apps.youtube.music", "com.google.android.apps.maps",
    "com.google.android.apps.photos", "com.google.android.apps.docs", "com.google.android.apps.messaging",
    "com.google.android.gm", "com.google.android.googlequicksearchbox", "com.google.android.apps.wellbeing",
    "com.android.chrome", "com.google.android.videos", "com.google.android.music",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Worker:
    def __init__(self, apk: Path, out: Path, package: str, duration: int, activity: str | None):
        self.apk, self.out, self.package, self.duration, self.activity = apk, out, package, duration, activity
        self.status: dict = {"started_utc": utc_now(), "package": package, "steps": {}, "errors": []}
        self.events: list[dict] = []
        self.collected = False
        self.lock = threading.Lock()
        self.emu: subprocess.Popen | None = None
        self.env = {**os.environ, "ANDROID_SDK_ROOT": str(SDK), "ANDROID_HOME": str(SDK)}

    # ---------------------------------------------------------- helpers
    def adb(self, *args, timeout=60, check=False) -> subprocess.CompletedProcess:
        return subprocess.run([ADB, "-s", SERIAL, *args], capture_output=True, text=True,
                              timeout=timeout, env=self.env, check=check)

    def step(self, name: str, ok: bool, detail: str = ""):
        self.status["steps"][name] = {"ok": ok, "detail": detail[:500], "ts_utc": utc_now()}
        print(f"[worker] {name}: {'OK' if ok else 'GAGAL'} {detail[:200]}", flush=True)

    # ---------------------------------------------------------- emulator
    def start_emulator(self) -> bool:
        subprocess.run([ADB, "start-server"], capture_output=True, env=self.env)
        log = open(self.out / "emulator.log", "w")
        self.emu = subprocess.Popen(
            [EMULATOR, "-avd", AVD, "-port", "5554", "-wipe-data", "-no-snapshot",
             "-no-window", "-no-audio", "-no-boot-anim", "-gpu", "swiftshader_indirect", "-accel", "on",
             "-dns-server", GATEWAY],
            stdout=log, stderr=subprocess.STDOUT, env=self.env)
        deadline = time.time() + 240
        while time.time() < deadline:
            if self.emu.poll() is not None:
                self.step("emulator_boot", False, f"emulator keluar (kode {self.emu.returncode}), lihat emulator.log")
                return False
            r = subprocess.run([ADB, "-s", SERIAL, "shell", "getprop", "sys.boot_completed"],
                               capture_output=True, text=True, env=self.env)
            if r.stdout.strip() == "1":
                self.step("emulator_boot", True, f"{int(240 - (deadline - time.time()))} detik")
                return True
            time.sleep(2)
        self.step("emulator_boot", False, "timeout 240 detik")
        return False

    def stop_emulator(self):
        try:
            self.adb("emu", "kill", timeout=15)
        except Exception:
            pass
        if self.emu:
            try:
                self.emu.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.emu.kill()
        subprocess.run([ADB, "kill-server"], capture_output=True, env=self.env)

    # ---------------------------------------------------------- frida
    def become_root(self) -> bool:
        self.adb("root")
        for _ in range(15):
            time.sleep(1)
            if self.adb("shell", "id", timeout=10).stdout.startswith("uid=0"):
                self.adb("shell", "setenforce 0")
                self.step("root", True)
                return True
        self.step("root", False, "adb root gagal")
        return False

    def inject_ca(self) -> bool:
        """Pasang CA mitmproxy ke system store SAAT RUNTIME (tmpfs di atas cacerts).
        Partisi system tidak diubah, jadi image emulator tetap bersih."""
        ca_hash = (LAB / "bin" / "mitm_ca_hash").read_text().strip()
        self.adb("push", str(LAB / "bin" / f"{ca_hash}.0"), f"/data/local/tmp/{ca_hash}.0")
        script = (
            "set -e; d=/system/etc/security/cacerts; t=/data/local/tmp/cacerts; "
            "rm -rf $t; mkdir -p $t; cp $d/* $t/; cp /data/local/tmp/" + ca_hash + ".0 $t/; "
            "mount -t tmpfs tmpfs $d; cp $t/* $d/; chown root:root $d/*; chmod 644 $d/*; "
            "chcon u:object_r:system_file:s0 $d/*; ls $d/" + ca_hash + ".0")
        r = self.adb("shell", script, timeout=30)
        ok = r.returncode == 0 and ca_hash in r.stdout
        self.step("inject_ca", ok, (r.stdout + r.stderr).strip())
        return ok

    def quiet_background(self):
        """Matikan aplikasi bawaan yang ramai trafik latar (iklan/analitik) supaya log jaringan
        sebisa mungkin hanya berisi aktivitas sampel. Image tetap bersih: --user 0 + -wipe-data."""
        removed, slow = [], []
        for pkg in NOISY_PACKAGES:
            try:
                r = self.adb("shell", "pm", "uninstall", "--user", "0", pkg, timeout=60)
            except subprocess.TimeoutExpired:
                # langkah opsional: emulator lambat tidak boleh menggagalkan seluruh analisis
                slow.append(pkg)
                continue
            if "Success" in r.stdout:
                removed.append(pkg)
        detail = ", ".join(removed) or "tidak ada"
        if slow:
            detail += f" (timeout, dilewati: {', '.join(slow)})"
        self.step("quiet_background", True, detail)

    def start_frida_server(self) -> bool:
        path = "/data/local/tmp/frida-server"
        self.adb("push", str(LAB / "bin" / "frida-server"), path, timeout=120)
        self.adb("shell", f"chmod 755 {path}")
        subprocess.Popen([ADB, "-s", SERIAL, "shell", f"{path} -D"], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=self.env)
        self.adb("forward", "tcp:27042", "tcp:27042")
        for _ in range(20):
            time.sleep(1)
            if "frida-server" in self.adb("shell", "ps -A").stdout:
                self.step("frida_server", True, path)
                return True
        self.step("frida_server", False, "frida-server tidak jalan")
        return False

    def on_message(self, message, data):
        now = utc_now()
        if message.get("type") == "send":
            p = message.get("payload") or {}
            if p.get("type") == "hook":
                ev = {"ts_utc": now, "category": p.get("category"), "api": p.get("api"),
                      "args": p.get("args") or {}, "pid": self.status.get("pid")}
                with self.lock:
                    self.events.append(ev)
                    # salinan live untuk tampilan progres web; dihapus setelah hooks.log final ditulis
                    try:
                        if self.collected:
                            raise OSError("sudah dikumpulkan")
                        with open(self.out / "hooks_live.jsonl", "a", encoding="utf-8") as live:
                            live.write(json.dumps(ev, ensure_ascii=False) + "\n")
                    except OSError:
                        pass
            elif p.get("type") == "ready":
                self.status["hooks_ready_utc"] = now
        elif message.get("type") == "error":
            self.status["errors"].append(f"frida script: {message.get('description')}"[:300])

    # ---------------------------------------------------------- stimulus
    def stimulate(self, deadline: float):
        stims = [
            ("sms_masuk", ["emu", "sms", "send", "5551234", "Kode OTP Anda 482913. Jangan berikan ke siapa pun."]),
            ("gps", ["emu", "geo", "fix", "112.7969", "-7.2819"]),
            ("boot_broadcast", ["shell", "am", "broadcast", "-a", "android.intent.action.BOOT_COMPLETED",
                                "-p", self.package]),
        ]
        time.sleep(5)
        for name, args in stims:
            r = self.adb(*args, timeout=20)
            self.status["steps"][f"stimulus_{name}"] = {"ok": r.returncode == 0, "ts_utc": utc_now()}
        while time.time() < deadline - 5:
            self.adb("shell", "monkey", "-p", self.package, "--throttle", "400", "--pct-syskeys", "0",
                     "-v", "40", timeout=60)
            self.adb("shell", "input", "keyevent", "KEYCODE_ENTER")
            time.sleep(3)

    # ---------------------------------------------------------- main
    def run(self) -> int:
        self.out.mkdir(parents=True, exist_ok=True)
        try:
            if not self.start_emulator():
                return 2
            rooted = self.become_root()
            if rooted:
                self.inject_ca()
            self.quiet_background()
            frida_ok = rooted and self.start_frida_server()

            before = self.third_party()
            r = self.adb("install", "-r", "-g", "-t", str(self.apk), timeout=180)
            ok = r.returncode == 0 and "Success" in (r.stdout + r.stderr)
            self.step("install", ok, (r.stdout + r.stderr).strip())
            if not ok:
                r = self.adb("install", "-r", "-t", str(self.apk), timeout=180)  # tanpa -g (izin)
                ok = r.returncode == 0 and "Success" in (r.stdout + r.stderr)
                self.step("install_retry", ok, (r.stdout + r.stderr).strip())
            if not ok and not self.has_code():
                # tanpa classes*.dex di root (mis. kode terenkripsi di assets/ atau APK tak lengkap)
                # Android menolak menjalankannya; sign ulang tidak akan menolong
                self.step("code_check", False, "APK tidak berisi classes*.dex di root; aplikasi tidak bisa "
                                               "dijalankan di Android, hanya analisis statis yang berlaku")
                return 3
            if not ok and any(k in (r.stdout + r.stderr) for k in RESIGN_ERRORS):
                # sertifikat/struktur zip sengaja dirusak supaya tool analisis gagal memasang:
                # repack + sign ulang SALINAN KERJA (bukti asli tidak disentuh), lalu coba lagi
                resigned = self.resign()
                if resigned:
                    r = self.adb("install", "-r", "-g", "-t", str(resigned), timeout=180)
                    ok = r.returncode == 0 and "Success" in (r.stdout + r.stderr)
                    self.step("install_resigned", ok, (r.stdout + r.stderr).strip())
            if not ok:
                return 3
            new_pkgs = sorted(self.third_party() - before)
            if not self.package:
                # manifest sengaja dirusak (anti-analisis): biarkan Android sendiri yang membacanya
                if len(new_pkgs) != 1:
                    self.step("package_resolve", False, f"paket baru di perangkat: {new_pkgs}")
                    return 4
                self.package = new_pkgs[0]
                self.step("package_resolve", True, f"{self.package} (dibaca dari perangkat, manifest rusak)")
            self.status["package"] = self.package
            self.dump_package()

            # batas baseline: trafik sebelum titik ini berasal dari OS, bukan dari sampel
            self.status["sample_start_utc"] = utc_now()
            session = None
            if frida_ok:
                try:
                    import frida
                    dev = frida.get_device_manager().add_remote_device("127.0.0.1:27042")
                    pid = dev.spawn([self.package])
                    self.status["pid"] = pid
                    session = dev.attach(pid)
                    session.on("detached", lambda reason, crash: self.status.setdefault(
                        "detached", {"ts_utc": utc_now(), "reason": str(reason)}))
                    script = session.create_script(HOOKS_JS.read_text(encoding="utf-8"))
                    script.on("message", self.on_message)
                    script.load()
                    dev.resume(pid)
                    self.step("frida_spawn", True, f"pid {pid}")
                except Exception as exc:
                    self.step("frida_spawn", False, f"{type(exc).__name__}: {exc}")
            if session is None:  # tanpa Frida: tetap jalankan aplikasi supaya trafik jaringan terekam
                start = self.adb("shell", "monkey", "-p", self.package, "-c", "android.intent.category.LAUNCHER", "1")
                self.step("launch_without_frida", start.returncode == 0)

            self.stimulate(time.time() + self.duration)

            r = self.adb("shell", "pidof", self.package)
            self.status["app_alive_at_end"] = r.returncode == 0 and bool(r.stdout.strip())
            return 0
        except Exception as exc:
            self.status["errors"].append(f"{type(exc).__name__}: {exc}")
            return 1
        finally:
            self.collect()
            self.stop_emulator()

    def pull_dropped(self, events: list[dict]):
        """Tarik payload yang di-dump hooks.js (DEX yang dimuat dinamis) ke out/dropped/<sha256>.dex."""
        paths = []
        for n, e in enumerate(events, start=1):
            if e.get("category") != "dex_load":
                continue
            a = e.get("args") or {}
            for d in [a] + list(a.get("dumps") or []):
                if isinstance(d, dict) and d.get("dumped"):
                    paths.append((n, d["dumped"]))
        if not paths:
            return
        dst_dir = self.out / "dropped"
        dst_dir.mkdir(exist_ok=True)
        dropped = []
        for line, dev_path in paths:
            tmp = dst_dir / Path(dev_path).name
            r = self.adb("pull", dev_path, str(tmp), timeout=120)
            if r.returncode != 0 or not tmp.is_file():
                dropped.append({"device_path": dev_path, "hooks_line": line, "error": (r.stderr or r.stdout).strip()[:200]})
                continue
            data = tmp.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            ext = ".dex" if data[:4] == b"dex\n" else ".jar" if data[:2] == b"PK" else ".bin"
            final = dst_dir / f"{sha}{ext}"
            tmp.replace(final)
            dropped.append({"device_path": dev_path, "hooks_line": line, "file": f"dropped/{final.name}",
                            "sha256": sha, "md5": hashlib.md5(data).hexdigest(), "size": len(data),
                            "magic": data[:8].hex()})
        self.status["dropped"] = dropped
        self.step("pull_dropped", any("sha256" in d for d in dropped), f"{len(dropped)} payload")

    def has_code(self) -> bool:
        import zipfile
        try:
            with zipfile.ZipFile(self.apk) as z:
                return any(re.fullmatch(r"classes\d*\.dex", n) for n in z.namelist())
        except (zipfile.BadZipFile, OSError):
            return True                                           # tidak bisa dicek: biarkan resign mencoba

    def resign(self) -> Path | None:
        """Repack zip (buang tanda tangan lama), zipalign, lalu sign dengan kunci uji lab."""
        import zipfile
        bt = LAB / "android-sdk" / "build-tools" / BUILD_TOOLS
        ks = LAB / "bin" / "resign.jks"
        out_dir = self.out / "resign"
        out_dir.mkdir(exist_ok=True)
        repacked, aligned, signed = out_dir / "repacked.apk", out_dir / "aligned.apk", self.out / "resigned.apk"
        try:
            if not ks.is_file():
                subprocess.run(["keytool", "-genkeypair", "-keystore", str(ks), "-storepass", "android",
                                "-keypass", "android", "-alias", "fplab", "-keyalg", "RSA", "-keysize", "2048",
                                "-validity", "3650", "-dname", "CN=fp-lab resign,O=APK Triage Sandbox"],
                               capture_output=True, check=True, timeout=60)
            with zipfile.ZipFile(self.apk) as src, zipfile.ZipFile(repacked, "w") as dst:
                seen = set()
                for info in src.infolist():
                    name = info.filename
                    if name in seen or info.is_dir():
                        continue
                    if name.upper().startswith("META-INF/") and name.upper().endswith(
                            (".SF", ".RSA", ".DSA", ".EC", "MANIFEST.MF")):
                        continue                                  # tanda tangan lama (rusak) dibuang
                    seen.add(name)
                    data = src.read(info)
                    stored = name == "resources.arsc" or name.endswith(".so") or info.compress_type == zipfile.ZIP_STORED
                    dst.writestr(name, data, compress_type=zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED)
            subprocess.run([str(bt / "zipalign"), "-p", "-f", "4", str(repacked), str(aligned)],
                           capture_output=True, check=True, timeout=120)
            subprocess.run([str(bt / "apksigner"), "sign", "--ks", str(ks), "--ks-pass", "pass:android",
                            "--key-pass", "pass:android", "--min-sdk-version", "24", "--out", str(signed), str(aligned)],
                           capture_output=True, check=True, timeout=180)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, zipfile.BadZipFile,
                RuntimeError, ValueError) as exc:
            err = getattr(exc, "stderr", b"") or b""
            self.step("resign", False, f"{type(exc).__name__}: {exc} {err.decode(errors='ignore')[:200]}")
            return None
        finally:
            for p in (repacked, aligned):
                p.unlink(missing_ok=True)
        sha = hashlib.sha256(signed.read_bytes()).hexdigest()
        self.status["resigned"] = {"file": "resigned.apk", "sha256": sha,
                                   "reason": "sertifikat/zip asli dirusak; salinan kerja di-repack & di-sign ulang"}
        self.step("resign", True, f"resigned.apk sha256 {sha}")
        return signed

    def third_party(self) -> set[str]:
        out = self.adb("shell", "pm", "list", "packages", "-3", timeout=30).stdout.split()
        return {p.replace("package:", "").strip() for p in out if p.startswith("package:")}

    def dump_package(self):
        """Info paket versi parser Android (tetap terbaca walau manifest dirusak untuk mengecoh tool statis)."""
        txt = self.adb("shell", "dumpsys", "package", self.package, timeout=30).stdout
        (self.out / "dumpsys_package.txt").write_text(txt, encoding="utf-8")
        requested, granted = _dumpsys_permissions(txt)
        info = {"package": self.package, "requested_permissions": requested, "granted_permissions": granted, "source": "dumpsys package (parser Android)"}
        (self.out / "device_package.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
        self.step("dump_package", True, f"{len(info['requested_permissions'])} permission diminta")

    def collect(self):
        with self.lock:
            events = list(self.events)
            self.collected = True
        with open(self.out / "hooks.log", "w", encoding="utf-8") as f:
            for e in events:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
        (self.out / "hooks_live.jsonl").unlink(missing_ok=True)
        try:
            self.pull_dropped(events)
        except Exception as exc:
            self.status["errors"].append(f"pull_dropped: {type(exc).__name__}: {exc}"[:300])
        try:
            (self.out / "logcat.txt").write_text(self.adb("logcat", "-d", "-v", "UTC", timeout=30).stdout,
                                                 encoding="utf-8")
            pkgs = self.adb("shell", "pm", "list", "packages", "-3").stdout.split()
            self.status["third_party_packages"] = sorted(p.replace("package:", "") for p in pkgs)
        except Exception:
            pass
        self.status.update({"finished_utc": utc_now(), "hook_events": len(events)})
        (self.out / "worker.json").write_text(json.dumps(self.status, indent=2, ensure_ascii=False), encoding="utf-8")


def _dumpsys_permissions(txt: str) -> tuple[list[str], list[str]]:
    """Ambil daftar permission dari output `dumpsys package`. Item sebuah bagian (misalnya
    'requested permissions:') adalah baris di bawahnya yang indentasinya lebih dalam."""
    requested, granted = set(), set()
    section, indent = None, 0
    for line in txt.splitlines():
        if not line.strip():
            continue
        depth = len(line) - len(line.lstrip())
        s = line.strip()
        if section and depth <= indent:
            section = None
        if s in ("requested permissions:", "install permissions:", "runtime permissions:"):
            section, indent = s, depth
            continue
        if section:
            name = s.split(":")[0].strip()
            if section == "requested permissions:":
                requested.add(name)
            elif "granted=true" in s:
                granted.add(name)
    return sorted(requested), sorted(granted)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--package", default="", help="kosong = dibaca dari perangkat setelah install")
    ap.add_argument("--activity")
    ap.add_argument("--duration", type=int, default=90)
    a = ap.parse_args()
    return Worker(Path(a.apk), Path(a.out), a.package, a.duration, a.activity).run()


if __name__ == "__main__":
    sys.exit(main())
