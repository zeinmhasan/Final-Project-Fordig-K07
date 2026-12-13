# Setup Lab Isolasi (Peran B)

Modul Extract punya **dua backend sandbox**. Keduanya menghasilkan file yang sama (`hooks.log`, `dns.log`,
`flows.har`, `isolation.json`, folder `dynamic/`) dan keduanya **fail-closed**: sebelum sampel dipasang,
isolasi diuji dari dalam sandbox. Kalau satu tes gagal, sampel tidak dijalankan sama sekali.

| | Backend `avd` (bagian A) | Backend `wsl` (bagian B) |
|---|---|---|
| Jalan di | Windows (WHPX) atau Linux biasa | WSL2 Ubuntu (KVM) |
| Isolasi utama | iptables + proxy global **di dalam** emulator | network namespace + iptables **di host** |
| Bisa dibatalkan sampel? | Secara teori bisa kalau sampel mendapat root (dicek ulang setelah run) | Tidak, berada di luar emulator |
| Protokol non-HTTP (SMTP, IRC, dll.) | Diblokir (tidak terekam) | Dijawab INetSim + direkam `sandbox.pcap` |
| Disarankan untuk | Uji cepat di laptop Windows | **Malware asli / demo** |

Pilih lewat env `SANDBOX_BACKEND`:
```bash
SANDBOX_BACKEND=auto   # default: wsl kalau di Linux & ~/fp-lab terpasang, selain itu avd
SANDBOX_BACKEND=avd    # paksa emulator biasa
SANDBOX_BACKEND=wsl    # paksa lab WSL
SANDBOX_DURATION=90    # lama observasi (detik), berlaku untuk kedua backend (default 60)
```

---

# A. Backend `avd`: Android Emulator + Fake Gateway lokal

### A.1 Arsitektur

```
┌──────────────────────────── Host (127.0.0.1) ─────────────────────────────┐
│  [Android Emulator: sandbox_api30]       [Fake Gateway lokal, offline]    │
│  - Android 11 (API 30, google_apis)      1. fake_dns.py   udp 5353        │
│  - adb root, frida-server                   semua domain -> 10.0.2.2      │
│  - CA mitmproxy (c8750f0d.0, tmpfs)         + dns.log                     │
│  - iptables OUTPUT policy DROP           2. mitmdump                      │
│    • DNS 53      -> 10.0.2.2:5353           regular@8080 (proxy global)   │
│    • proxy global = 10.0.2.2:8080           reverse@8082 (TCP 80/443 yg   │
│    • TCP 80/443 lain -> 10.0.2.2:8082         mengabaikan proxy)          │
│    • IP/port lain, IPv6 -> DROP             server_connect SELALU ditolak │
│                                             + flows.har                   │
│                                          3. fake_server.py tcp 8081       │
└───────────────────────────────────────────────────────────────────────────┘
                              ✗ INTERNET (BLOCKED)
```

**Lapisan isolasi**
| # | Lapisan | Efek |
|---|---|---|
| 1 | `iptables`/`ip6tables` di emulator, policy `OUTPUT DROP` | Hanya port Fake Gateway di `10.0.2.2` yang boleh; `ping 8.8.8.8`, TCP ke IP publik, IPv6 diblokir |
| 2 | DNAT DNS + TCP 80/443 ke Fake Gateway | App yang mengabaikan proxy / C2 ber-IP tetap dijawab sinkhole dan terekam |
| 3 | `fake_dns.py` | Tidak pernah meneruskan query ke DNS asli |
| 4 | Addon `mitm_sandbox_addon.py` | Respons dibuat lokal; **setiap `server_connect` ditolak** (juga kalau addon error / trafik non-HTTP lewat CONNECT), tercatat `upstream_blocked` di `dynamic/sandbox_events.jsonl` |
| 5 | Isolasi dipasang ulang **setiap analisis** (`prepare_device`) | Tidak bergantung snapshot: kalau snapshot gagal dimuat dan emulator cold boot, isolasi tetap dibangun sebelum sampel dipasang |
| 6 | Uji isolasi dari dalam emulator (`isolation_selftest`) | 8 tes nyata (lihat A.4). Gagal = **sampel tidak dipasang** |
| 7 | Cek ulang setelah sampel jalan | Firewall & proxy diperiksa lagi (`post_run_check`), sampel di-uninstall, snapshot dimuat ulang |

> Lapisan tambahan opsional di Windows: blokir outbound `qemu-system-x86_64.exe` di Windows Defender Firewall.

### A.2 Prasyarat & instalasi (sekali saja)

#### A.2.1 Python Environment (di root repo)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest
```

#### A.2.2 Android SDK, Emulator, dan System Image (contoh di `D:`; lokasi lain cukup set `ANDROID_SDK_ROOT`)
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

#### A.2.3 Download `frida-server` (Versi WAJIB Sama dengan `frida` di `.venv`)
```powershell
$ver = .\.venv\Scripts\python.exe -c "import frida; print(frida.__version__)"
# Contoh: 16.7.19 (gunakan Frida 16.x agar Java.perform tersedia bawaan tanpa bundler)
# Unduh https://github.com/frida/frida/releases/download/$ver/frida-server-$ver-android-x86_64.xz
# Ekstrak menjadi %USERPROFILE%\.apk-sandbox\frida-server (atau set SANDBOX_FRIDA_SERVER)
```

#### A.2.4 Generate & Siapkan Sertifikat CA mitmproxy
```powershell
# Jalankan mitmdump sebentar untuk generate ~/.mitmproxy/mitmproxy-ca-cert.pem, lalu hentikan
.\.venv\Scripts\mitmdump.exe --listen-host 127.0.0.1 --listen-port 18080

# Konversi ke format system CA Android (<subject_hash_old>.0 → c8750f0d.0)
.\.venv\Scripts\python.exe lab/scripts/prepare_ca.py   # -> %USERPROFILE%\.apk-sandbox\c8750f0d.0
```

---


#### A.2.5 Buat snapshot `clean` (opsional, mempercepat boot)
`dynamic_runner` memasang ulang isolasi, CA, dan frida-server setiap analisis, jadi snapshot **tidak wajib**.
Snapshot hanya mempercepat boot:
```powershell
emulator -avd sandbox_api30 -no-audio -no-boot-anim -no-window -gpu swiftshader_indirect
adb wait-for-device
adb emu avd snapshot save clean
```

Lokasi file lab dibaca dari env (semuanya opsional):

| Env | Default |
|---|---|
| `ANDROID_SDK_ROOT` / `ANDROID_HOME` | `%LOCALAPPDATA%\Android\Sdk`, `D:\Android\Sdk`, `~/Android/Sdk` |
| `SANDBOX_AVD`, `SANDBOX_SNAPSHOT`, `SANDBOX_AVD_HOME` | `sandbox_api30`, `clean`, default emulator |
| `SANDBOX_LAB_DIR` | `~/.apk-sandbox` (berisi `frida-server` dan `c8750f0d.0`) |
| `SANDBOX_FRIDA_SERVER`, `SANDBOX_CA_CERT` | path file langsung, kalau tidak di `SANDBOX_LAB_DIR` |

### A.3 Menjalankan analisis
```powershell
$env:SANDBOX_BACKEND = "avd"
.\.venv\Scripts\python.exe triage.py samples\<sampel>.zip --no-pdf
```
Urutan otomatis: Fake Gateway nyala dan dicek benar-benar menjawab → emulator boot / load snapshot →
isolasi + CA + frida-server dipasang → **uji isolasi** → Fake Gateway dinyalakan ulang dengan log bersih →
install sampel (package dibaca dari perangkat kalau manifest dirusak) → Frida + monkey → cek ulang
firewall → uninstall → snapshot dimuat ulang. Gagal install = error jujur, bukan laporan kosong.

### A.4 Bukti isolasi (otomatis, per analisis)
`cases/<sha256>/isolation.json` (`backend: "avd"`) berisi hasil tes dari **dalam emulator**, bukan dari
log yang ditulis sandbox sendiri:

| Tes | Harus |
|---|---|
| firewall emulator aktif | policy `OUTPUT DROP` IPv4 & IPv6 |
| proxy global | `10.0.2.2:8080` |
| CA sandbox terpasang | ada di system store |
| ping 8.8.8.8 | gagal |
| TCP 1.1.1.1:4444 | gagal |
| DNS example.com | dijawab `10.0.2.2` |
| HTTP lewat proxy | dijawab sinkhole |
| HTTP ke IP publik langsung (93.184.216.34:80) | dijawab sinkhole, bukan server asli |

Ditambah `post_run_check` dan jumlah `upstream_connections_blocked`. Trafik uji isolasi disimpan terpisah
di `dynamic/selftest_*` supaya `dns.log` dan `flows.har` hanya berisi aktivitas setelah sampel dipasang.
Report menandai isolasi **GAGAL** kalau satu tes saja tidak lulus.

---

# B. Backend `wsl`: emulator di network namespace WSL2

Sandbox dinamis berjalan **seluruhnya di dalam WSL2 Ubuntu**: emulator Android memakai akselerasi KVM
milik WSL2, dan isolasi jaringan memakai network namespace + iptables Linux. Windows tidak disentuh,
dan sampel malware tidak pernah menyentuh filesystem Windows (Defender tidak mengganggu).

### B.1 Desain

```
WSL2 Ubuntu
├── network namespace "fpsandbox" (10.66.0.2)
│     └── emulator Android 11 (google_apis x86_64, root, frida-server, CA mitmproxy di system store)
│              │  veth = satu-satunya antarmuka ke luar namespace
│              ▼
└── gateway fpgw0 (10.66.0.1)
      ├── fakedns    udp/tcp 53  : SEMUA nama dijawab 10.66.0.1, tanpa upstream   -> dns.log
      ├── mitmproxy  tcp 8080    : HTTP/HTTPS dijawab sinkhole, upstream diblokir   -> flows.har
      ├── INetSim                : SMTP, FTP, IRC, POP3, NTP, dll.
      └── tcpdump                : seluruh trafik namespace                         -> sandbox.pcap
```

#### Lapisan isolasi
| # | Lapisan | Efek |
|---|---|---|
| 1 | Network namespace | Emulator hanya punya satu antarmuka (veth) ke gateway |
| 2 | `FORWARD` → `FPSB_FWD` (DROP, dipasang paling atas, sebelum aturan Docker) | Tidak ada paket dari namespace yang diteruskan ke internet |
| 3 | NAT `PREROUTING` → `FPSB_PRE` | DNS ke IP mana pun → fakedns; port web → mitmproxy; TCP/UDP lain → INetSim |
| 4 | `INPUT` → `FPSB_IN` | Namespace hanya bisa menyentuh port layanan sandbox di gateway |
| 5 | `OUTPUT` → `FPSB_MITM` (owner `fpmitm`) | Walaupun addon gagal, proses mitmproxy secara kernel tidak bisa membuka koneksi keluar |
| 6 | Addon `mitm_sinkhole.py` | Respons dibuat sendiri (`connection_strategy=lazy`), setiap `server_connect` diblokir |
| 7 | Uji isolasi otomatis sebelum setiap analisis | Kalau ada tes yang gagal, **sampel tidak dijalankan** |

### B.2 Prasyarat
- Windows 11 + WSL2 Ubuntu 24.04, dengan `/dev/kvm` tersedia di WSL (`ls -l /dev/kvm`)
- RAM ≥ 12 GB, ruang disk kosong ≥ 10 GB
- sudo tanpa password di WSL (untuk namespace & iptables). Di terminal Ubuntu:
  ```bash
  echo "$USER ALL=(ALL) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/90-fp-lab && sudo chmod 440 /etc/sudoers.d/90-fp-lab
  ```
  Cabut lagi setelah proyek selesai: `sudo rm /etc/sudoers.d/90-fp-lab`

### B.3 Langkah setup (sekali saja)
Dari WSL, di folder repo (misalnya `/mnt/c/.../apk-triage-sandbox`):
```bash
bash lab/scripts/setup_wsl.sh   # paket apt, venv, Android SDK, AVD, frida-server, CA mitmproxy (~2 GB unduhan)
```
Semua file lab ada di `~/fp-lab/` (venv, android-sdk, bin, run, samples, cases).

### B.4 Menjalankan analisis
Selalu dari WSL. Simpan sampel & hasil di filesystem WSL, **bukan** di `/mnt/c`:
```bash
~/fp-lab/venv/bin/python triage.py ~/fp-lab/samples/<sha256>.zip --out ~/fp-lab/cases
FP_DYNAMIC_SECONDS=120 ~/fp-lab/venv/bin/python triage.py ...   # observasi lebih lama
```
`dynamic_runner` (backend `wsl`, lewat `wsl_runner.py`) otomatis: lab up → uji isolasi → jalankan sampel di emulator bersih → lab down.

### B.5 Bukti isolasi (otomatis, per analisis)
`cases/<sha256>/isolation.json` berisi:
- hasil uji isolasi dari dalam namespace: ping 8.8.8.8 **gagal**, TCP ke 1.1.1.1:4444 **gagal**,
  DNS dijawab 10.66.0.1, HTTP/HTTPS ke domain maupun IP publik dijawab **sinkhole**
- jumlah paket yang di-DROP di `FORWARD`, koneksi upstream mitmproxy yang diblokir
- `dynamic/sandbox.pcap`: rekaman seluruh trafik untuk diperiksa ulang di Wireshark

### B.6 Akurasi: atribusi trafik & payload tersembunyi
- **Atribusi.** DNS dan HAR direkam di level jaringan, jadi ikut berisi trafik latar OS/Google Play Services.
  Aplikasi bawaan yang ramai (YouTube, Maps, Chrome, dll.) di-uninstall `--user 0` sebelum sampel dipasang,
  dan worker mencatat `sample_start_utc`. Detect (Peran A) dapat memberi tiap IOC jaringan dinamis label `attribution` (§4.4.1):
  `app` (terbukti dari hook Frida di proses sampel, payload, atau tertanam di APK), `background` (sudah
  muncul di baseline sebelum sampel jalan / domain layanan OS, risiko low), `unattributed` (baru muncul
  setelah sampel jalan, bukan domain OS). Domain Google yang hanya tertanam di APK tidak dianggap bukti,
  karena hampir semua APK membawa library Google.
- **Hook native.** `getaddrinfo` dan `connect` di libc ikut di-hook, jadi koneksi dari kode native (.so) tetap tercatat.
- **Manifest dirusak.** Kalau tool statis tidak bisa membaca package (teknik anti-analisis seperti BadPack),
  worker memasang APK lalu membaca package & permission dari parser Android sendiri
  (`dynamic/device_package.json`, `dynamic/dumpsys_package.txt`).
- **Payload tersembunyi.** DEX yang dimuat lewat `InMemoryDexClassLoader` / `DexClassLoader` / `DexFile` disalin
  oleh hook lalu ditarik ke `dynamic/dropped/<sha256>.dex`. Detect (Peran A) dapat memindai string payload itu (C2, kanal
  eksfiltrasi, secret) untuk IOC & YARA.

### B.7 Reset ke kondisi bersih
Tidak perlu snapshot: setiap analisis menyalakan emulator dengan `-wipe-data`, jadi data dari sampel
sebelumnya hilang. Partisi system **tidak pernah diubah**: setiap run, CA mitmproxy disuntikkan saat runtime
(tmpfs di atas `/system/etc/security/cacerts`) dan frida-server di-push ke `/data/local/tmp`.
Keduanya hilang lagi saat emulator dimatikan.

> Catatan: pendekatan `-writable-system` + `adb remount` sengaja tidak dipakai karena di image
> android-30 google_apis membuat AVD gagal boot (adb tetap `offline`).

### B.8 Manual (untuk debugging)
```bash
sudo bash lab/scripts/lab_up.sh                 # nyalakan jaringan sandbox
sudo ip netns exec fpsandbox curl -sI http://example.com   # harus "Server: FP-Sandbox (sinkhole)"
sudo ip netns exec fpsandbox ping -c1 -W2 8.8.8.8          # harus gagal
sudo bash lab/scripts/lab_down.sh               # matikan & bersihkan
```
