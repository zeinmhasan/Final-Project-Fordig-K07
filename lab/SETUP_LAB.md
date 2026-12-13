# Setup Lab Isolasi (Peran B)

> Panduan lengkap membangun lab sandbox dinamis terisolasi dari nol menggunakan **Android Emulator (AVD Android 11 / API 30 x86_64)** + **Fake Gateway Lokal (Fake DNS + Fake HTTP Server + mitmproxy offline)**.
>
> Desain ini dipilih karena kompatibel dengan laptop Windows yang mengaktifkan Hyper-V / WSL2 / Docker (memanfaatkan akselerasi hardware **WHPX**, tanpa konflik VirtualBox), hemat disk (~4–5 GB), sudah mendukung ARM translation bawaan (API 30), dan mendukung **reset snapshot bersih dalam ~5 detik**.

---

## 1. Arsitektur Isolasi

```
┌─────────────────────────── Host Windows (127.0.0.1) ───────────────────────────┐
│                                                                                │
│  [Android Emulator: sandbox_api30]        [Fake Gateway Lokal — 100% Offline] │
│  - Android 11 (API 30, google_apis x86_64)                                     │
│  - Rooted (adb root)                      1. fake_dns.py (UDP 127.0.0.1:5353) │
│  - frida-server 16.7.19                      └─► semua domain → 10.0.2.2      │
│  - CA mitmproxy (c8750f0d.0) di                  + tulis dns.log (JSONL §4.4) │
│    /system/etc/security/cacerts (tmpfs)                                        │
│  - iptables OUTPUT policy DROP            2. mitmdump (TCP 127.0.0.1:8080)    │
│    • DNS (53) DNAT → 10.0.2.2:5353           ├─► connection_strategy=lazy     │
│    • HTTP/HTTPS proxy → 10.0.2.2:8080        ├─► upstream_cert=false          │
│    • Semua IP lain (8.8.8.8, dll) → DROP     ├─► addon: mitm_sandbox_addon.py │
│    • IPv6 OUTPUT → DROP                      └─► tulis flows.har (HAR 1.2)    │
│                                                                                │
│                                           3. fake_server.py (127.0.0.1:8081)  │
│                                              └─► balas 200 OK lokal (INetSim- │
│                                                  style), TANPA koneksi keluar │
└────────────────────────────────────────────────────────────────────────────────┘
                                   ✗ REAL INTERNET (BLOCKED)
```

**Mengapa tidak ada paket yang bisa keluar ke internet?**
1. **Di dalam Android (`iptables` + `ip6tables`):** Policy `OUTPUT` diset `DROP`. Hanya loopback (`lo`), ADB (`sport 5555`), dan port sandbox pada gateway host (`10.0.2.2`: `5353`, `8080`, `8081`) yang diizinkan. Semua `ping 8.8.8.8`, socket langsung ke IP publik, dan IPv6 diblokir total.
2. **Di sisi Fake DNS (`lab/scripts/fake_dns.py`):** Tidak pernah melakukan forwarding ke DNS publik; setiap query dijawab `10.0.2.2` dan dicatat ke `dns.log`.
3. **Di sisi mitmproxy (`lab/scripts/mitm_sandbox_addon.py`):** Dijalankan dengan `--set connection_strategy=lazy --set upstream_cert=false`. Addon langsung merespons setiap request HTTP/HTTPS secara lokal lewat `fake_server.py` (port `8081`) dan mencatat `serverIPAddress: "10.0.2.2"` di `flows.har`, tanpa pernah membuka koneksi ke server asli.
4. *(Opsional tambahan tingkat OS host)* Blokir proses `qemu-system-x86_64.exe` di Windows Defender Firewall untuk outbound non-loopback agar isolasi berlapis ganda.

---

## 2. Prasyarat & Instalasi dari Nol

### 2.1 Python Environment (di root repo)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt mitmproxy
pytest
```

### 2.2 Android SDK, Emulator, dan System Image (simpan di `D:` agar hemat ruang `C:`)
Pastikan Android SDK (`cmdline-tools`, `platform-tools`) terpasang (contoh: `D:\Android\Sdk`).

```powershell
$env:ANDROID_SDK_ROOT = "D:\Android\Sdk"
$env:ANDROID_AVD_HOME = "D:\Android\avd"
[Environment]::SetEnvironmentVariable("ANDROID_AVD_HOME", "D:\Android\avd", "User")

# Install emulator + system image Android 11 (rooted via adb root + ARM translation)
cmd /c 'echo y | "D:\Android\Sdk\cmdline-tools\latest\bin\sdkmanager.bat" --sdk_root=D:\Android\Sdk "emulator"'
cmd /c 'echo y | "D:\Android\Sdk\cmdline-tools\latest\bin\sdkmanager.bat" --sdk_root=D:\Android\Sdk "system-images;android-30;google_apis;x86_64"'

# Buat AVD bernama sandbox_api30
New-Item -ItemType Directory -Force -Path "D:\Android\avd"
cmd /c 'echo no | "D:\Android\Sdk\cmdline-tools\latest\bin\avdmanager.bat" create avd --force -n sandbox_api30 -k "system-images;android-30;google_apis;x86_64" -d pixel_4'
```

### 2.3 Download `frida-server` (Versi WAJIB Sama dengan `frida` di `.venv`)
```powershell
$ver = .\.venv\Scripts\python.exe -c "import frida; print(frida.__version__)"
# Contoh: 16.7.19 (gunakan Frida 16.x agar Java.perform tersedia bawaan tanpa bundler)
# Unduh https://github.com/frida/frida/releases/download/$ver/frida-server-$ver-android-x86_64.xz
# Ekstrak menjadi D:\Android\frida\frida-server
```

### 2.4 Generate & Siapkan Sertifikat CA mitmproxy
```powershell
# Jalankan mitmdump sebentar untuk generate ~/.mitmproxy/mitmproxy-ca-cert.pem, lalu hentikan
.\.venv\Scripts\mitmdump.exe --listen-host 127.0.0.1 --listen-port 18080

# Konversi ke format system CA Android (<subject_hash_old>.0 → c8750f0d.0)
.\.venv\Scripts\python.exe lab/scripts/prepare_ca.py
```

---

## 3. Provisioning AVD & Membuat Snapshot Bersih (`clean`)

1. Jalankan emulator bersih (tanpa `-writable-system` agar tidak merusak `dm-verity`):
   ```powershell
   D:\Android\Sdk\emulator\emulator.exe -avd sandbox_api30 -wipe-data -no-snapshot-load -no-audio -no-boot-anim -no-window -memory 2048 -cores 2 -gpu swiftshader_indirect
   ```
2. Setelah boot selesai, unggah `frida-server`, sertifikat CA, dan script isolasi:
   ```powershell
   adb wait-for-device
   adb root
   adb wait-for-device

   adb push D:\Android\frida\frida-server /data/local/tmp/frida-server
   adb push D:\Android\frida\c8750f0d.0 /data/local/tmp/c8750f0d.0
   adb push lab/scripts/install_ca.sh /data/local/tmp/install_ca.sh
   adb push lab/scripts/apply_isolation.sh /data/local/tmp/apply_isolation.sh

   adb shell "sed -i 's/\r$//' /data/local/tmp/install_ca.sh /data/local/tmp/apply_isolation.sh && chmod 755 /data/local/tmp/frida-server /data/local/tmp/install_ca.sh /data/local/tmp/apply_isolation.sh"

   # Pasang CA ke system store via tmpfs overlay (Android 10-13)
   adb shell "sh /data/local/tmp/install_ca.sh /data/local/tmp/c8750f0d.0"

   # Terapkan isolasi iptables + proxy
   adb shell "sh /data/local/tmp/apply_isolation.sh"

   # Jalankan frida-server sebagai daemon
   adb shell "setsid /data/local/tmp/frida-server -D </dev/null >/dev/null 2>&1 &"

   # Pastikan Frida terhubung
   .\.venv\Scripts\frida-ps.exe -U
   ```
3. Simpan **snapshot bersih**:
   ```powershell
   adb emu avd snapshot save clean
   ```
   Snapshot `clean` sudah memuat kondisi: rooted, CA mitmproxy aktif di system store, `iptables` isolasi aktif, `frida-server` aktif, dan belum ada malware.

---

## 4. Bukti Isolasi (Terverifikasi 2026-12-13)

Semua uji isolasi telah dijalankan terhadap emulator `sandbox_api30` dengan Fake Gateway lokal:

- [x] **Dari Android: `ping -c 2 -W 2 8.8.8.8` → GAGAL (100% packet loss)** karena `Chain OUTPUT (policy DROP)` di `iptables`.
- [x] **DNS Hijacking:** Query DNS dari Android otomatis di-DNAT ke `10.0.2.2:5353` (`fake_dns.py`), semua domain dijawab `10.0.2.2`, tercatat di `dns.log`, dan lolos validator (`python -m modules.common.contracts` → `OK dns.log`).
- [x] **HTTP & HTTPS Interception:** Request HTTP (`http://evil-c2.example/gate.php`) maupun HTTPS sistem Android (`https://www.google.com/...`, `https://fonts.gstatic.com/...`) berhasil didekripsi dengan CA system store (`c8750f0d.0`), dijawab lokal oleh `INetSim-Sandbox/1.0` (`serverIPAddress: 10.0.2.2`), tercatat di `flows.har`, dan lolos validator (`OK flows.har`).
- [x] **Cek Isolasi Otomatis Laporan (`modules.report.report_builder.isolation_check`):**
  ```json
  {
    "status": "pass",
    "label": "Terisolasi",
    "checked": 10,
    "problems": [],
    "reason": "semua query DNS & request HTTP dijawab server palsu di jaringan internal"
  }
  ```
- [x] **Bukti log tersimpan sementara** di `lab/isolation_proof/` (untuk verifikasi lokal; tidak perlu commit data sampel malware).

---

## 5. Reset ke Kondisi Bersih (< 2 Menit)

Saat emulator berjalan, kembalikan ke kondisi bersih kapan saja dengan satu perintah:
```powershell
adb emu avd snapshot load clean
```
Waktu reset terukur: **~5.16 detik** (`frida-server`, CA mitmproxy, dan aturan `iptables` tetap aktif langsung setelah restore).
