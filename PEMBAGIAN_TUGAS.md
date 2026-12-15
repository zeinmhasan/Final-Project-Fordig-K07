# APK Triage Sandbox: Pembagian Tugas Tim (3 Orang)

> Final Project Digital Forensics (ET234712), Project 6
> **Tujuan:** tool yang mencari tahu apa yang dilakukan APK Android mencurigakan **tanpa membiarkan aplikasi itu menghubungi server aslinya**.
> **Demo Week 16:** dosen memberi APK malware publik secara acak. Kalau ada koneksi ke server asli, isolasi dianggap **gagal**.

Dokumen ini adalah **pegangan bersama**. Setiap kali selesai bekerja, **wajib isi [Log Kerja](#9-log-kerja)** dan perbarui [Status Modul](#8-status-modul--next-step), supaya siapa pun yang melanjutkan tahu kondisi terakhir dan apa langkah berikutnya.

---

## Daftar Isi
1. [Gambaran Tool](#1-gambaran-tool)
2. [Pembagian Peran](#2-pembagian-peran)
3. [Struktur Repo](#3-struktur-repo)
4. [Kontrak Data Antar-Modul (WAJIB DIPATUHI)](#4-kontrak-data-antar-modul-wajib-dipatuhi)
5. [Detail Tugas per Orang](#5-detail-tugas-per-orang)
6. [Timeline](#6-timeline)
7. [Aturan Kerja (Git, Keamanan, Malware)](#7-aturan-kerja)
8. [Status Modul & Next Step](#8-status-modul--next-step)
9. [Log Kerja](#9-log-kerja)

---

## 1. Gambaran Tool

```
APK (zip berpassword "infected")
   │
   ├─► [2 Protect]  Hasher SHA-256 + MD5 (PALING PERTAMA) ──► custody.jsonl
   │
   ├─► [1 Collect]  Static scanner (apktool + androguard) ──► static.json
   │
   └─► [3 Extract]  Emulator Android + Frida hooks ──► hooks.log + flows.har + dns.log
              │     (jaringan terisolasi, TIDAK ADA jalur ke internet)
              └─► Fake DNS ─► Fake server (INetSim + mitmproxy)
                                        │
       [4 Detect]  Indicator builder: gabung statis + dinamis ──► iocs.json + rules.yar
                                        │
       [5 Report]  Behaviour report + timeline UTC ──► report.html (+ report.pdf)
```

Satu perintah menjalankan seluruh alur:

```bash
python triage.py samples/sample.zip --password infected --out cases/
```

---

## 2. Pembagian Peran

Slide mengasumsikan 5 orang (1 orang = 1 modul). Karena tim kita **3 orang**, 5 modul dibagi menjadi 3 peran yang kurang lebih seimbang:

| Peran | Pemegang | Modul | Beban | Ringkasan |
|---|---|---|---|---|
| **A: Static & Detection** | `wscregar` | **1 Collect** + **4 Detect** | ●●●○ | Membedah APK tanpa menjalankannya, lalu mengubah semua temuan menjadi IOC & YARA rule |
| **B: Dynamic Sandbox** | `Cakgemblung` | **3 Extract** (+ lab isolasi) | ●●●● | Membangun lab terisolasi, menjalankan APK di emulator, merekam perilaku via Frida & fake server |
| **C: Integrity, Report & Integrasi** | `zeinmhasan` | **2 Protect** + **5 Report** + `triage.py` | ●●●○ | Hash & custody log, laporan akhir, dan script yang menyambungkan semua modul |

Alasan pembagian:
- **Collect + Detect** sama-sama mengolah data teks/JSON di Python, dan Detect paling banyak memakai output Collect.
- **Extract** jadi peran tersendiri karena paling berat dan paling berisiko (setup emulator, Frida, isolasi jaringan).
- **Protect + Report + orkestrator** adalah "lem" proyek: semua modul memanggil fungsi custody, dan Report membaca output semua modul.

> Saat demo, **setiap orang menjelaskan kode modulnya sendiri**, dan nilai Level of Understanding dihitung **per orang**. Pastikan kamu paham betul setiap baris kode di modulmu.

---

## 3. Struktur Repo

```
apk-triage-sandbox/
├── README.md                 # cara install & menjalankan
├── PEMBAGIAN_TUGAS.md        # dokumen ini
├── requirements.txt
├── pytest.ini
├── triage.py                 # orkestrator (Peran C)
├── modules/
│   ├── common/
│   │   ├── custody.py        # fungsi log_custody() dipakai semua modul (Peran C)
│   │   └── contracts.py      # validator kontrak §4, pakai untuk cek output modulmu
│   ├── collect/              # Peran A
│   │   └── static_scanner.py
│   ├── protect/              # Peran C
│   │   └── hasher.py
│   ├── extract/              # Peran B
│   │   ├── dynamic_runner.py
│   │   └── frida_hooks/
│   │       └── hooks.js
│   ├── detect/               # Peran A
│   │   ├── indicator_builder.py
│   │   └── yara_gen.py
│   └── report/               # Peran C
│       ├── report_builder.py
│       └── templates/report.html.j2
├── lab/                      # Peran B: setup & dokumentasi lab isolasi
│   ├── SETUP_LAB.md
│   ├── inetsim.conf
│   └── scripts/
├── tests/
│   └── fixtures/             # contoh output palsu untuk tes antar-modul
├── samples/                  # ⚠️ DI-.gitignore, JANGAN commit malware
└── cases/                    # ⚠️ DI-.gitignore, hasil analisis per sampel
```

Output per sampel disimpan di `cases/<sha256>/`:

```
cases/<sha256>/
├── evidence/<sha256>.apk     # bukti asli, read-only, JANGAN disentuh
├── work/sample.apk           # salinan kerja, ini yang dianalisis modul
├── triage_summary.json       # status tiap langkah (ditulis triage.py)
├── custody.jsonl
├── static.json
├── hooks.log
├── flows.har
├── dns.log
├── iocs.json
├── rules.yar
├── report.html
└── report.pdf
```

---

## 4. Kontrak Data Antar-Modul (WAJIB DIPATUHI)

Kontrak ini membuat setiap orang bisa bekerja **sendiri-sendiri tanpa saling menunggu**. Selama format output sesuai kontrak, modul pasti bisa digabung.
**Kalau ingin mengubah format, diskusikan dulu dan catat di Log Kerja.**

Aturan umum:
- Semua waktu dalam **UTC ISO-8601**, contoh `"2026-12-11T08:30:00Z"`.
- Semua file JSON memakai encoding UTF-8.
- Setiap temuan harus punya **`evidence`** (bukti: dari file mana dan baris/lokasi mana).

### 4.1 `custody.jsonl` (Peran C). Satu baris = satu event, append-only.

```json
{"ts_utc": "2026-12-11T08:30:00Z", "actor": "triage.py", "action": "hash_input", "target": "sample.apk", "sha256": "ab12...", "md5": "cd34...", "note": "hash sebelum analisis", "prev_entry_sha256": "0000..."}
```

`action` yang dipakai: `receive`, `extract_zip`, `hash_input`, `static_scan`, `dynamic_run`, `build_iocs`, `build_yara`, `build_report`, `verify_input`, `hash_output`, `note`.
`prev_entry_sha256` berisi hash baris sebelumnya, sehingga log berbentuk rantai dan perubahan baris mana pun bisa terdeteksi (`python -m modules.common.custody verify cases/<sha256>`). Field ini diisi otomatis oleh `log_custody()`.

Fungsi yang **dipakai semua modul**:

```python
from modules.common.custody import log_custody
log_custody(case_dir, actor="static_scanner", action="static_scan", target="static.json", note="...")
```

### 4.2 `static.json` (Peran A, Modul 1)

```json
{
  "sample": {"file_name": "sample.apk", "sha256": "...", "size_bytes": 123456},
  "package": "com.example.app",
  "version_name": "1.0", "version_code": 1,
  "min_sdk": 21, "target_sdk": 30,
  "main_activity": "com.example.app.MainActivity",
  "permissions": [
    {"name": "android.permission.READ_SMS", "dangerous": true}
  ],
  "components": {"activities": [], "services": [], "receivers": [], "providers": []},
  "network": {
    "urls":    [{"value": "http://evil.example/gate.php", "evidence": "classes.dex"}],
    "domains": [{"value": "evil.example", "evidence": "classes.dex"}],
    "ips":     [{"value": "1.2.3.4", "evidence": "res/values/strings.xml"}]
  },
  "secrets": [{"type": "telegram_bot_token", "value": "123:ABC", "evidence": "classes2.dex"}],
  "certificate": {"subject": "...", "issuer": "...", "sha256": "...", "valid_from": "...", "valid_to": "..."},
  "native_libs": ["lib/armeabi-v7a/libx.so"],
  "generated_at_utc": "2026-12-11T08:31:00Z"
}
```

- Field di atas **wajib** ada (dicek validator). **Boleh menambah field lain** (misalnya daftar API sensitif atau peringatan parsing), asalkan field wajib tidak diubah.
- `sample.file_name` berisi nama salinan kerja (`sample.apk`). Laporan otomatis menampilkan nama file bukti asli dari `triage_summary.json`, jadi tidak perlu diakali.

### 4.3 `hooks.log` (Peran B, Modul 3). Format JSONL, satu baris = satu panggilan API.

```json
{"ts_utc": "2026-12-11T08:35:12Z", "category": "network", "api": "java.net.URL.openConnection", "args": {"url": "http://evil.example/gate.php"}, "pid": 1234}
```

`category` yang dipakai: `network`, `dns`, `file`, `sms`, `contacts`, `device_id`, `location`, `crypto`, `prefs`, `exec`, `reflection`, `dex_load`.

### 4.4 `flows.har` & `dns.log` (Peran B, Modul 3)
- `flows.har`: format HAR standar dari mitmproxy (`mitmdump --set hardump=flows.har`).
- `dns.log`: JSONL `{"ts_utc": "...", "query": "evil.example", "answered_ip": "10.0.0.1"}`. Isinya diambil dari log fake DNS/INetSim.

#### 4.4.1 Data opsional (tidak wajib; kalau ada, report menampilkannya)
Report tetap jalan tanpa file/field di bawah. Kalau modul menghasilkannya, laporan jadi lebih kuat untuk demo:

| File / field | Dari | Isi | Ditampilkan di report |
|---|---|---|---|
| `isolation.json` | Peran B | `{"selftest": {"pass": bool, "tests": [{"test", "expect", "pass", "detail"}]}, "sample_start_utc": "...", "packets_blocked_forward": n, "upstream_connections_blocked": n, "note": "..."}` | Bagian 6 Isolasi. **Satu tes gagal = status GAGAL**, walau log DNS/HTTP terlihat bersih. `sample_start_utc` jadi penanda di timeline |
| `dynamic/worker.json` → `dropped[]` | Peran B | payload yang di-dump saat runtime: `{"file": "dropped/<sha256>.dex", "sha256", "md5", "size", "device_path", "hooks_line"}` | Bagian "Payload tersembunyi" |
| `dynamic/device_package.json` | Peran B | `{"package", "requested_permissions": [...]}` dari parser Android (untuk APK yang manifest-nya sengaja dirusak) | Package & permission kalau `static.json` kosong |
| `iocs[].attribution` | Peran A | `app` / `background` / `unattributed` | IOC `background` (trafik latar OS, bukan sampel) dipindah ke Lampiran F dan disembunyikan dari timeline |

Evidence untuk file ini: `isolation.json`, `dynamic/dropped/<sha256>.dex`, `dynamic/device_package.json#requested_permissions[i]`.

### 4.5 `iocs.json` (Peran A, Modul 4)

```json
{
  "sample": {"sha256": "...", "md5": "...", "package": "com.example.app"},
  "iocs": [
    {"type": "domain", "value": "evil.example", "source": ["static", "dynamic"],
     "severity": "high", "evidence": ["static.json#network.domains[0]", "dns.log:3", "flows.har#log.entries[0]"],
     "reason": "Domain tertanam di DEX dan benar-benar dihubungi saat runtime"}
  ],
  "behaviours": [
    {"name": "Membaca SMS", "severity": "high", "evidence": ["static.json#permissions[1]", "hooks.log:42"]}
  ],
  "generated_at_utc": "..."
}
```

`type` yang dipakai: `domain`, `ip`, `url`, `hash`, `permission`, `string`, `secret`, `certificate`.
`severity` yang dipakai: `low`, `medium`, `high`. `source` berisi `static` dan/atau `dynamic`.

**Format `evidence` (WAJIB persis seperti ini supaya jadi tautan di laporan):**

| Bukti dari | Tulis sebagai | Contoh |
|---|---|---|
| baris ke-N hooks.log | `hooks.log:N` (N mulai 1) | `hooks.log:42` |
| baris ke-N dns.log | `dns.log:N` | `dns.log:3` |
| request ke-i flows.har | `flows.har#log.entries[i]` (i mulai 0) | `flows.har#log.entries[0]` |
| bagian static.json | `static.json#<path>` | `static.json#permissions[1]` |
| custody log | `custody.jsonl#<action>` | `custody.jsonl#hash_input` |

### 4.6 `rules.yar` (Peran A, Modul 4)
YARA rule yang valid (lolos `yara-python` compile), minimal **1 rule per sampel**, berdasarkan string unik dan hash. Setiap rule punya `meta: author, date, sample_sha256, description`.

> ⚠️ **`classes.dex` di dalam APK terkompresi (deflate).** Rule berbasis string tidak akan pernah match kalau dijalankan langsung ke file APK. Uji rule string ke **file DEX hasil ekstrak** (`zipfile` → baca `classes*.dex` → `rules.match(data=...)`), dan pakai rule hash (`import "hash"`) untuk file APK.

### 4.7 Antarmuka Fungsi & Cara Cek Output

Setiap modul punya satu fungsi `run(...)` yang dipanggil `triage.py`. **Jangan ubah nama & parameternya.** Stub-nya sudah ada di repo.

| Modul | Fungsi | Menulis |
|---|---|---|
| 1 Collect | `modules.collect.static_scanner.run(apk_path, case_dir) -> Path` | `static.json` |
| 3 Extract | `modules.extract.dynamic_runner.run(apk_path, case_dir, static_path=None, duration_sec=None) -> list[Path]` | `hooks.log`, `flows.har`, `dns.log` (+ `isolation.json` opsional) |
| 4 Detect | `modules.detect.indicator_builder.run(case_dir) -> Path` | `iocs.json` |
| 4 Detect | `modules.detect.yara_gen.run(case_dir) -> Path` | `rules.yar` |
| 5 Report | `modules.report.report_builder.run(case_dir, pdf=True) -> Path` | `report.html`, `report.pdf` |

> **Untuk Peran A:** tulis `evidence` persis dengan format `hooks.log:N`, `dns.log:N`, `flows.har#log.entries[i]`, `static.json#...`. Dengan format ini, bukti otomatis jadi tautan yang bisa diklik di laporan (lihat `modules/report/README.md`).

- `apk_path` selalu salinan kerja (`cases/<sha256>/work/sample.apk`), bukan bukti asli.
- Contoh output yang benar ada di `tests/fixtures/`. Selama modul lain belum jadi, kembangkan modulmu memakai file-file itu.
- Cek output sebelum push:
  ```bash
  python -m modules.common.contracts cases/<sha256>              # semua file
  python -m modules.common.contracts cases/<sha256>/static.json  # satu file
  ```
- Jalankan pipeline penuh selama pengembangan (modul yang belum jadi diisi fixture):
  ```bash
  python triage.py samples/<file>.zip --fixtures
  ```

---

## 5. Detail Tugas per Orang

Setiap peran punya: **tugas**, **tools**, **output**, dan **Definition of Done (DoD)**. Sebuah modul dianggap selesai hanya kalau semua checklist DoD tercentang.

### 🅰 Peran A: Static & Detection (Modul 1 + 4)

**Modul 1: Collect (Static Scanner)**
- [ ] Decode APK dengan `apktool d` ke folder kerja (salinan, bukan file asli)
- [ ] Pakai `androguard` untuk mengambil package, versi, SDK, main activity, dan semua komponen
- [ ] Ambil daftar permission dan tandai yang **dangerous** (SMS, CONTACTS, LOCATION, CAMERA, RECORD_AUDIO, READ_PHONE_STATE, SYSTEM_ALERT_WINDOW, BIND_ACCESSIBILITY_SERVICE, REQUEST_INSTALL_PACKAGES, dll.)
- [ ] Ekstrak string dari semua DEX + `res/` + `assets/`, lalu cari URL, domain, dan IP dengan regex
- [ ] Deteksi secret hardcoded: token bot Telegram, Firebase URL, API key Google (`AIza...`), dsb.
- [ ] Ambil info sertifikat penandatangan APK
- [ ] Catat native library (`lib/*/*.so`)
- [ ] Filter domain "noise" (android.com, google.com, schemas.android.com, dll.) memakai allowlist
- [ ] Panggil `log_custody(...)` setelah selesai

**Modul 4: Detect (Indicator Builder + YARA)**
- [ ] Baca `static.json`, `hooks.log`, `flows.har`, `dns.log`
- [ ] Gabungkan menjadi IOC tanpa duplikat; domain yang muncul di statis **dan** dinamis diberi severity lebih tinggi
- [ ] Petakan hook ke perilaku (contoh: `category=sms` → "Membaca/mengirim SMS")
- [ ] Setiap IOC/perilaku **harus** punya `evidence` yang menunjuk ke file + baris/lokasi
- [ ] Generate `rules.yar` dari string unik + hash, lalu **uji** rule-nya ke sampel (harus match) dan ke 1 APK bersih (tidak boleh match)
- [ ] Panggil `log_custody(...)`

**Tools:** `androguard`, `yara-python`, Python `re`, `json` (`apktool` opsional: butuh Java, dan androguard sudah cukup untuk semua checklist)
**Output:** `static.json`, `iocs.json`, `rules.yar`
**DoD:**
- [ ] Jalan di ≥3 APK malware berbeda + 1 APK bersih tanpa error
- [ ] Output lolos validasi format (cocok dengan kontrak §4.2 & §4.5)
- [ ] Modul 4 tetap jalan walau output dinamis kosong/tidak ada (fallback hanya memakai statis)
- [ ] APK bersih **tidak** menghasilkan temuan risiko tinggi (cek false positive)

**Tips teknis (hemat waktu):**
- androguard 4.x: `from androguard.core.apk import APK` dan `from androguard.core.dex import DEX`. Matikan log yang sangat ramai dengan `from loguru import logger; logger.remove()`.
- APK bisa punya banyak DEX (`classes.dex`, `classes2.dex`, ...). Baca semuanya, jangan cuma `get_dex()`.
- Malware sering **sengaja merusak manifest**: `APK()` tidak error, tapi getter seperti `get_androidversion_name()` bisa melempar `KeyError`. Bungkus setiap getter dengan `try/except` supaya scanner tidak berhenti.
- Sumber false positive yang sering muncul:
  - file sertifikat di `assets/` (DER, diawali byte `0x30 0x82`) berisi ratusan URL CRL
  - OID sertifikat seperti `2.5.29.14` terlihat seperti IP
  - nomor versi `1.2.3.4` terlihat seperti IP
  - nama class `android.widget.Space` terlihat seperti domain
  - resource bawaan library (`kotlin/`, `org/bouncycastle/`, `META-INF/`)
- Lalu lintas bawaan Android (misalnya `connectivitycheck.gstatic.com`, `time.android.com`) akan muncul di `dns.log`. Jangan laporkan sebagai IOC.
- APK bersih untuk uji false positive bisa diunduh dari F-Droid.

---

### 🅱 Peran B: Dynamic Sandbox (Modul 3 + Lab)

**Lab isolasi (kerjakan PALING AWAL, karena ini fondasi demo)**
- [x] Pilih desain lab dan dokumentasikan di `lab/SETUP_LAB.md`. Rekomendasi:
  - **VirtualBox, 2 VM di "Internal Network"** (tanpa NAT, tanpa bridged):
    - VM Android: Genymotion / Android-x86 (rooted, supaya frida-server bisa jalan)
    - VM Gateway Linux (REMnux / Ubuntu): menjalankan **fake DNS** (semua nama dijawab dengan IP gateway), **INetSim**, dan **mitmproxy** (transparent mode)
  - Default gateway & DNS di VM Android diarahkan ke VM Gateway
- [x] **Buktikan isolasi:** dari Android, `ping 8.8.8.8` gagal, `nslookup google.com` menjawab IP fake server, dan request HTTP apa pun tercatat di mitmproxy. Simpan screenshot/log sebagai bukti untuk laporan
- [x] Buat **snapshot bersih** VM Android (sudah ada frida-server, belum ada malware)
- [x] Siapkan sertifikat CA mitmproxy di Android (system store) supaya HTTPS bisa terbaca

**Modul 3: Extract (Dynamic Runner)**
- [x] Script `dynamic_runner.py`: restore snapshot → `adb install` → jalankan frida + hooks → buka main activity → simulasi interaksi (`adb shell monkey`) selama N detik → tarik log → uninstall/restore
- [x] `hooks.js` minimal meng-hook:
  - Network: `java.net.URL`, `HttpURLConnection`, `okhttp3`, `java.net.Socket`, `InetAddress.getByName`
  - Data sensitif: `SmsManager`, `TelephonyManager` (IMEI/nomor), `ContentResolver.query` (SMS/kontak), `LocationManager`
  - File & penyimpanan: `FileOutputStream`, `SharedPreferences`
  - Eksekusi & loading: `Runtime.exec`, `DexClassLoader`, `Cipher` (crypto)
- [x] Output hook ditulis sebagai JSONL sesuai kontrak §4.3
- [x] Export traffic mitmproxy ke `flows.har`, log DNS ke `dns.log`
- [x] Timeout & error handling: APK yang crash/gagal install **tidak boleh** membuat seluruh pipeline berhenti (tulis status error di output)
- [x] Panggil `log_custody(...)`

**Tools:** VirtualBox, Genymotion/Android-x86, `adb`, `frida`/`frida-tools`, `mitmproxy`, INetSim, dnsmasq
**Output:** `hooks.log`, `flows.har`, `dns.log`, `lab/SETUP_LAB.md`
**DoD:**
- [x] Bukti isolasi terdokumentasi (tidak ada satu pun paket yang keluar ke internet)
- [x] Jalan di ≥3 APK malware berbeda, menghasilkan log yang tidak kosong
- [x] Lab bisa di-reset ke kondisi bersih dalam < 2 menit
- [x] `SETUP_LAB.md` cukup jelas sehingga anggota lain bisa membangun ulang lab dari nol

**Risiko yang perlu diwaspadai:**
- Malware dengan native lib khusus ARM bisa gagal di emulator x86, jadi siapkan ARM translation atau image yang mendukung
- Malware dengan anti-emulator/anti-Frida: catat sebagai temuan, jangan dianggap kegagalan tool
- Windows Defender akan menghapus APK malware, jadi ekstrak & simpan sampel **di dalam VM Linux**
- Kalau Hyper-V / WSL2 / Docker Desktop aktif di laptopmu, VirtualBox bisa sangat lambat atau gagal start VM. Alternatifnya: emulator Android SDK (AVD), atau emulator di dalam WSL2 (cek `ls /dev/kvm` di WSL; kalau ada, akselerasi KVM tersedia)

---

### 🅲 Peran C: Integrity, Report & Integrasi (Modul 2 + 5 + `triage.py`)

**Modul 2: Protect (Hasher & Custody)**
- [x] `modules/common/custody.py`: fungsi `log_custody()` (append-only, UTC, hash chain). **Selesaikan paling awal (tahap Fondasi)** karena dipakai semua orang
- [x] Buka zip berpassword → **hash SHA-256 + MD5 APK sebelum apa pun** → catat
- [x] Set file APK asli **read-only**; modul lain hanya bekerja pada salinan
- [x] Hash ulang APK setelah semua modul analisis dan **bandingkan dengan hash awal** (`verify_input`). Kalau beda, tandai MERAH di laporan
- [x] Hash semua file output (`hash_output`)
- [x] (Nilai plus) Cek rantai `prev_entry_sha256`: `python -m modules.common.custody verify cases/<sha256>`
- [ ] Uji `intake()` dengan zip AES asli dari MalwareBazaar

**Modul 5: Report (Behaviour Report)**
- [x] Template HTML (Jinja2) berisi:
  1. Identitas sampel (nama, SHA-256, MD5, package, sertifikat)
  2. Ringkasan eksekutif ("Aplikasi ini membaca SMS dan mengirimnya ke evil.example")
  3. Permission berbahaya
  4. **Timeline UTC** gabungan custody + hooks + dns + flows
  5. Daftar IOC & perilaku, **setiap item dengan bukti** (tautan/kutipan baris log)
  6. YARA rule
  7. Bukti isolasi (tidak ada koneksi keluar)
  8. Status integritas (hash awal = hash akhir ✔)
- [x] Export ke PDF (lewat Edge/Chrome headless, tanpa weasyprint)
- [ ] Uji dengan output asli modul A & B

**Integrasi: `triage.py`**
- [x] CLI satu perintah: argumen sample, password, out, `--static-only` (kalau lab bermasalah), `--fixtures`, `--no-pdf`
- [x] Urutan: Protect(hash) → Collect → Extract → Detect → Protect(verify) → Report → Protect(hash output)
- [x] Satu modul gagal tidak menghentikan modul lain; error dicatat dan ditampilkan di laporan
- [x] Buat **fixture palsu** di `tests/fixtures/` (contoh `static.json`, `hooks.log`, dst. sesuai kontrak) supaya Report bisa dikembangkan sebelum modul lain selesai
- [ ] Integrasi dengan modul asli A & B

**Tools:** `hashlib`, `pyzipper`, `Jinja2`, Edge/Chrome headless (PDF), `argparse`
**Output:** `custody.jsonl`, `report.html`, `report.pdf`, `triage.py`
**DoD:**
- [ ] `python triage.py <sample.zip>` jalan end-to-end di ≥3 sampel
- [ ] Hash awal = hash akhir di semua run
- [ ] Laporan bisa dibaca orang awam; setiap temuan punya bukti

---

## 6. Timeline

Urutan tahap pengerjaan. Waktunya fleksibel: tahap berikutnya boleh dimulai begitu tahap sebelumnya cukup jalan. Yang penting **urutannya**, terutama fondasi (kontrak data, `custody.py`, lab isolasi) harus beres duluan.

| Tahap | Target | A | B | C |
|---|---|---|---|---|
| **1. Kick-off** | Repo siap, kontrak data disepakati | Cari & kumpulkan sampel | Desain lab | Buat repo, struktur folder, `.gitignore` |
| **2. Fondasi** | Semua orang bisa mulai coding | Install apktool/androguard, tes 1 APK | Bangun VM gateway + Android | **`custody.py` selesai**, fixture palsu |
| **3. Bangun modul** | Inti tiap modul jalan | Static scanner jalan | **Isolasi terbukti**, frida-server jalan | Hasher + verifikasi, template report |
| **4. Bangun modul** | Modul lengkap | Indicator builder (pakai fixture dinamis) + YARA generator | `hooks.js` + `dynamic_runner.py` + export HAR & DNS log | `triage.py` memanggil modul, report membaca output asli |
| **✔ Checkpoint** | **Setiap modul jalan di data latihan** | ✔ | ✔ | ✔ |
| **5. Integrasi** | `triage.py` jalan end-to-end | Bantu tes end-to-end | Bantu tes end-to-end | Gabung semua di `triage.py` |
| **6. Uji** | Jalan di ≥5 sampel baru | Perbaiki bug | Perbaiki bug | Perbaiki bug, PDF |
| **7. Laporan & gladi** | Siap demo | Bagian laporan modul 1 & 4 | Bagian laporan modul 3 & lab | Gabung laporan akhir |
| **Demo (Week 16)** | Analisis APK baru | Jelaskan modul 1 & 4 | Jelaskan modul 3 & isolasi | Jelaskan modul 2, 5 & integrasi |

**Sumber data latihan:**
- APK bersih (untuk tes awal & tes false positive): F-Droid
- APK malware: MalwareBazaar (filter `file_type:apk`), biasanya dalam zip berpassword `infected`

---

## 7. Aturan Kerja

### Git
- **Commit dengan akun GitHub masing-masing.** Riwayat Git dipakai dosen untuk melihat siapa membuat apa
- Satu branch per peran: `feat/static-detect`, `feat/dynamic`, `feat/protect-report`. Merge ke `main` lewat Pull Request
- Commit kecil dan sering, dengan pesan yang jelas: `collect: tambah ekstraksi domain dari DEX`
- Jangan push langsung ke `main`

### Keamanan Malware ⚠️
- **JANGAN PERNAH** install sampel di HP pribadi atau menjalankannya di luar lab terisolasi
- **JANGAN commit sampel malware ke GitHub.** `samples/` dan `cases/` wajib ada di `.gitignore`
- Simpan sampel tetap dalam zip berpassword; ekstrak hanya di dalam VM
- Selalu restore snapshot bersih setelah menjalankan sampel

### Komunikasi
- Blocker lebih dari setengah hari: tulis di grup + catat di Log Kerja
- Perubahan kontrak data harus disetujui semua anggota

---

## 8. Status Modul & Next Step

> Perbarui tabel ini setiap kali selesai bekerja. Kolom **Next Step** harus cukup jelas untuk dilanjutkan orang lain.

| Modul | Pemegang | Status | Terakhir Diperbarui | Next Step |
|---|---|---|---|---|
| 1 Collect | A | ✅ Selesai (DoD terpenuhi) | 2026-12-15 | `static.json` sesuai kontrak §4.1 (permission + flag dangerous, URL/domain/IP + evidence, secret termasuk token bot Telegram, sertifikat); APK dengan manifest dirusak tetap dipindai string-nya. Diuji di 4 malware + 2 APK bersih |
| 2 Protect | C | ✅ Selesai (DoD terpenuhi) | 2026-12-13 | Intake (APK & zip AES MalwareBazaar), verifikasi hash awal = akhir, hash semua output, custody chain berantai. Diuji dengan sampel malware asli |
| 3 Extract + Lab | B | ✅ Selesai (DoD terpenuhi) | 2026-12-13 | Dua backend (`SANDBOX_BACKEND=avd` untuk emulator di Windows, `wsl` untuk namespace WSL2), keduanya fail-closed dengan uji isolasi dari dalam sandbox sebelum sampel dipasang (`isolation.json`). Diuji: APK bersih (avd, cold boot tanpa snapshot) & malware Cerberus (wsl). Sisa: integrasi dengan Modul A |
| 4 Detect | A | ✅ Selesai (DoD terpenuhi) | 2026-12-15 | `iocs.json` & `rules.yar` sesuai kontrak; C2 yang dihubungi = high, APK bersih 0 high, fallback BadPack dari `device_package.json`, atribusi `app`/`background`/`unattributed`, YARA dari payload yang di-dump. Tes `tests/test_peran_a.py` |
| 5 Report | C | ✅ Selesai (DoD terpenuhi) | 2026-12-13 | HTML + PDF (juga dari WSL), uji isolasi, atribusi trafik, payload tersembunyi (DEX/JAR), permission dari perangkat. Diuji dengan APK bersih & malware asli. Sisa: tampilkan output Modul A begitu tersedia |
| `triage.py` | C | ✅ Selesai (DoD terpenuhi) | 2026-12-13 | Pipeline protect → collect → extract → detect → verifikasi → report → hash output; modul yang belum ada ditandai, pipeline tetap jalan. Sisa: uji ulang setelah Modul A masuk |

Legenda status: ⬜ Belum mulai · 🟨 Dikerjakan · 🟦 Menunggu modul lain · 🟥 Blocked · ✅ Selesai (DoD terpenuhi)

---

## 9. Log Kerja

> **Wajib diisi setiap sesi kerja.** Entri terbaru di **paling atas**. Salin template di bawah.

```markdown
### [YYYY-MM-DD HH:MM WIB] Nama | Modul X
**Dikerjakan:**
- ...
**Hasil / Bukti:** (commit hash, file, screenshot)
- ...
**Masalah / Blocker:**
- ...
**Next Step (untuk diri sendiri / yang melanjutkan):**
- ...
```

<!-- ==== TULIS ENTRI BARU DI BAWAH GARIS INI ==== -->

### [2026-12-15 20:00 WIB] zeinmhasan | Modul 1 Collect + 4 Detect (ambil alih Peran A) + tampilan web
**Dikerjakan:**
- Revisi Peran A di `main` (`932b7fb`) melanggar kontrak sehingga pipeline rusak: `static_scanner.run(case_dir)` tidak cocok dengan `triage.py` (collect selalu `TypeError`), format `static.json` & `behaviours[]` tanpa `name` (report crash `KeyError: 'name'`), format evidence `hooks.log#line:N`, bukti dari `hooks.log` (`args`) tidak terbaca, pola token bot Telegram hilang. Karena waktu demo sudah dekat, modul diganti dengan implementasi yang sesuai kontrak dan sudah diuji
- `static_scanner.py` + `patterns.py`, `indicator_builder.py`, `yara_gen.py`, `tests/test_peran_a.py`
- Tampilan web untuk orang awam (`webapp/`, `bash lab/scripts/demo.sh web`): input file/hash/sampel contoh, progres live, kesimpulan dalam bahasa awam, peta tujuan data, timeline, bukti integritas
**Hasil / Bukti:**
- Uji pipeline penuh (analisis dinamis 60 detik, backend `wsl`) pada 6 sampel; semua langkah `ok`, `contracts` OK, integritas & custody utuh:
  - Cerberus: C2 `217.8.117.30` **high** (menerima POST), payload JAR di-dump, izin SMS high
  - IRATA: C2 `rn.sortv3s9hcjlfag9n.shop` **high**, permission dibaca dari parser Android (manifest dirusak)
  - BankBot: package & permission dari perangkat, payload DEX di-dump, kanal Telegram/Pastebin di payload
  - SmsSpy (tanpa `classes.dex`): 3 token bot Telegram **high** dari analisis statis
  - Binary Eye & F-Droid (bersih): **0 high**
- `pytest` → 89 passed; analisis live lewat web (sampel contoh) selesai, kelima tahap `ok`
- Perbaikan Extract: langkah opsional `quiet_background` tidak lagi menggagalkan analisis saat emulator lambat (timeout `pm uninstall`), dan worker yang berhenti sebelum sampel dipasang sekarang dilaporkan error (bukan `ok` berisi trafik latar OS)
**Masalah / Blocker:**
- Tidak ada
**Next Step:**
- Gladi demo dengan sampel baru dari MalwareBazaar

### [2026-12-13 23:20 WIB]  wscregar | **Peran A: Static & Detection**
- **Selesai (Implementasi Modul 1 & Modul 4)**:
  - Mengimplementasikan `modules/collect/static_scanner.py` untuk ekstraksi penuh metadata APK, sertifikat penandatangan, komponen manifest, library native, URL/domain, serta *hardcoded secrets* lintas seluruh file `classes*.dex` dan mencatatnya ke `custody.jsonl`.
  - Mengimplementasikan `modules/detect/indicator_builder.py` untuk menyusun `iocs.json` dari korelasi data statis (`static.json`) dan dinamis (`hooks.log`, `dns.log`, `flows.har`), lengkap dengan aturan eskalasi *severity* (`medium` $\rightarrow$ `high` jika aktif saat *runtime*), pelabelan atribusi, dan tautan koordinat bukti (`evidence`).
  - Mengimplementasikan `modules/detect/yara_gen.py` untuk menghasilkan `rules.yar` berisi dua rule (`_Indicators` berbasis string untuk *bytecode* DEX dan `_ExactHash` berbasis `hash.sha256` untuk file APK utuh) dengan verifikasi kompilasi dan pencocokan otomatis menggunakan `yara-python`.
- **Selesai (Pengujian & Validasi DoD)**:
  - Menjalankan uji gabungan statis + dinamis (`test_fusion`) serta memastikan seluruh unit test repositori lulus (`pytest`: **34 passed in 3.75s**).
  - Menguji pada **1 APK bersih** F-Droid `com.beemasfincon.cyclicalarms_2026120301.apk` (`ca8418af...4c3a`): menghasilkan 12 permission, 0 URL, 0 secret, 3 IOC dengan **0 temuan risiko `high`**, rantai *custody* utuh (96 entri), dan YARA *match* akurat pada APK maupun DEX.
  - Menguji pada **3 sampel malware berbeda** tanpa *error* serta memvalidasi `contracts`, `custody verify`, dan *cross-check* YARA (hasil `[]` / 0 *false positive* di DEX APK bersih):
    1. `8a9d86ef...067e.zip` (`com.android.trust.provider`, MalwareBazaar): 26 permission, 8 IOC, *custody* utuh (13 entri), 0 *false positive*.
    2. `9dbd7ac5...327c.zip` (`com.readerapp.backup231`, MalwareBazaar): 35 permission, 15 IOC, YARA *match* `['backup231_9dbd7ac5_Indicators']` di DEX malware, *custody* utuh (13 entri), 0 *false positive*.
    3. `DynamicSource1.apk` (`edu.wayne.cs`, DroidBench): 2 permission, 3 IOC, YARA *match* `['cs_c8e041d4_Indicators']` di DEX malware, *custody* utuh (12 entri), 0 *false positive*.
- **Kendala & Solusi Teknis**:
  - *Malware manifest manipulation*: `androguard` kerap melempar `KeyError` saat membaca atribut manifest yang dimodifikasi; diatasi dengan pembungkus `_safe_call()` agar pemindaian tetap berjalan.
  - *False positive domain C2*: byte sertifikat DER (`0x30 0x82`), alamat email, dan simbol Kotlin/Compose sempat tertangkap regex domain; diatasi dengan filter struktur DER dan *allowlist* pola simbol internal.
  - *Ketidakcocokan string YARA pada DEX*: nama *package* bertitik di `AndroidManifest.xml` tidak selalu ada di `classes.dex` (atau tersembunyi pada malware *packed*); diatasi dengan mengonversi descriptor ke format Dalvik (`/`), memverifikasi keberadaan string langsung di byte `classes*.dex`, serta menambahkan *fallback* ekstraksi descriptor kelas non-sistem (`L...;`).

### [2026-12-13 20:40 WIB] zeinmhasan | Peran C: status akhir + panduan demo
**Dikerjakan:**
- Modul 2 Protect, 5 Report, dan `triage.py` ditandai selesai; nama pemegang Peran C diisi
- Report: badge jenis payload yang di-dump (DEX / JAR/ZIP)
- Panduan demo `DEMO.md` + `lab/scripts/demo.sh` (cek kesiapan lab, siapkan & cadangkan case sampel demo, jalankan sampel baru dari dosen, buka report) + `lab/demo_samples.txt`
**Hasil / Bukti:**
- `pytest` lulus; `bash -n lab/scripts/demo.sh` OK
**Masalah / Blocker:**
- Report & demo baru lengkap setelah Modul A (IOC, YARA, permission) masuk
**Next Step:**
- Uji ulang pipeline penuh setelah Modul A di-merge

### [2026-12-13 20:00 WIB] zeinmhasan | Modul 3 Extract: perbaikan isolasi & backend WSL (Peran B)
**Dikerjakan:**
- Backend dipilih lewat `SANDBOX_BACKEND` (`auto`/`avd`/`wsl`); kode emulator yang ada tetap jadi backend `avd`
- `avd`: isolasi, CA, dan frida-server dipasang ulang setiap analisis (tidak lagi bergantung snapshot; cold boot tetap terisolasi), lalu **uji isolasi 8 tes dari dalam emulator** sebelum sampel dipasang. Gagal = sampel tidak dijalankan
- mitmproxy fail-closed: `server_connect` selalu ditolak (juga saat addon error / TCP mentah lewat CONNECT), dicatat `upstream_blocked`; Fake Gateway dicek benar-benar menjawab sebelum dipakai
- TCP 80/443 dari app yang mengabaikan proxy (mis. C2 ber-IP) dialihkan ke sinkhole (mitmproxy reverse :8082), bukan sekadar dibuang
- Status isolasi tidak lagi melingkar: `isolation.json` berisi hasil tes nyata (ping, TCP ke IP publik, DNS, HTTP) + cek ulang firewall setelah sampel jalan; trafik uji isolasi dipisah ke `dynamic/selftest_*`
- Tanpa path khusus satu laptop (`D:\Android`): SDK/AVD/frida/CA dibaca dari env atau lokasi standar
- Sampel gagal install = error jujur (bukan laporan kosong); manifest rusak (BadPack) → package dibaca dari perangkat; sampel di-uninstall setelah run
- `hooks.js`: tambah `InMemoryDexClassLoader`/`DexFile` (dump payload), bypass certificate pinning, hook native `getaddrinfo`/`connect`, reflection
- Backend `wsl` (`wsl_runner.py`, `sandbox_worker.py`, `lab_up.sh`/`lab_down.sh`, `setup_wsl.sh`): emulator di network namespace tanpa rute ke internet, INetSim, `sandbox.pcap`
**Hasil / Bukti:**
- `avd`, APK bersih Binary Eye, cold boot tanpa snapshot: uji isolasi 8/8 lulus, cek ulang lulus, 76 hook, 18 request HTTP semua dijawab `10.0.2.2`. Saat probe proxy sengaja salah, sampel benar-benar tidak dipasang
- `wsl`, malware Cerberus: uji isolasi 7/7, 409 hook, C2 `217.8.117.30` terekam di `flows.har`, payload JAR di-dump, semua trafik dijawab `10.66.0.1`, integritas & custody OK
- `pytest` → semua lulus (tes baru: pemilihan backend, selftest lulus/gagal, mitmproxy menolak upstream, port bentrok → error)
**Masalah / Blocker:**
- `avd` mengandalkan firewall di dalam emulator; untuk malware asli/demo disarankan `wsl` (isolasi di host)
**Next Step:**
- Integrasi dengan Modul A begitu `static.json` tersedia

### [2026-12-13 17:20 WIB] zeinmhasan | Report: PDF otomatis saat jalan di WSL (Peran C)
**Dikerjakan:**
- `export_pdf` mendeteksi WSL dan memakai Edge/Chrome milik Windows (path dikonversi dengan `wslpath`), jadi `report.pdf` ikut dibuat walau WSL tidak punya browser
**Hasil / Bukti:**
- Case malware asli → `report.pdf` (1,2 MB) dibuat dari WSL dalam ~2 detik, tercatat di custody log; `pytest` lulus
**Masalah / Blocker:**
- Tidak ada
**Next Step:**
- Uji pipeline penuh di beberapa APK lain

### [2026-12-13 17:00 WIB] zeinmhasan | Modul 5 Report: data opsional dari Extract (Peran C)
**Dikerjakan:**
- Report membaca data opsional (§4.4.1): hasil uji isolasi (`isolation.json`), payload yang di-dump, info paket dari perangkat, label atribusi IOC
- Status isolasi sekarang ikut uji isolasi: satu tes gagal = GAGAL, walau DNS/HTTP terlihat bersih
- Trafik latar OS dipisah ke Lampiran F dan disembunyikan dari timeline; timeline diberi penanda "sampel mulai dijalankan"
- Bukti duplikat dirapikan, hash panjang di tautan bukti dipersingkat, ringkasan permission konsisten dengan tabel
**Hasil / Bukti:**
- `pytest` → semua lulus (tes report baru untuk uji isolasi gagal, atribusi, payload, device package)
- Dicoba ke case asli: APK bersih → 0 temuan tinggi, 203 kejadian latar disembunyikan; malware → timeline menunjukkan dekripsi payload in-memory, isolasi lulus
**Masalah / Blocker:**
- Tidak ada. Output Peran B tim (tanpa `isolation.json`) tetap tampil seperti sebelumnya
**Next Step:**
- Peran B: pertimbangkan menulis `isolation.json` (uji isolasi sebelum sampel jalan) supaya status isolasi di report punya bukti langsung

### [2026-12-13 13:55 WIB] Cakgemblung | Uji End-to-End 4 APK & Finalisasi Peran B (Modul 3)
**Dikerjakan:**
- Uji end-to-end `triage.py --fixtures --no-pdf` pada 3 APK benchmark perilaku spyware/leak dari DroidBench (`DirectLeak1.zip` terenkripsi AES password `infected`, `PrivateDataLeak1.apk`, `Reflection1.apk`) + 1 APK bersih (`fdroid_clean.apk`)
- Validasi seluruh output dengan `modules.common.contracts` dan `report_builder.isolation_check()`
**Hasil / Bukti:**
- `DirectLeak1.zip` (AES zip): `extract: ok`, `hooks.log` menangkap `TelephonyManager.getDeviceId` + `SmsManager.sendTextMessage (+49 1234)`, `flows.har`: 44 entri, isolasi: `pass - Terisolasi`, integritas & custody chain: `OK`
- `Reflection1.apk`: `extract: ok`, `hooks.log` menangkap `TelephonyManager.getDeviceId` + `SmsManager.sendTextMessage (+49 1234)`, `flows.har`: 14 entri, isolasi: `pass - Terisolasi`, integritas & custody chain: `OK`
- `PrivateDataLeak1.apk`: `extract: ok`, `flows.har`: 11 entri, isolasi: `pass - Terisolasi`, integritas & custody chain: `OK`
- `fdroid_clean.apk`: `extract: ok`, `hooks.log`: 11 event (`okhttp3.OkHttpClient.newCall`, `FileOutputStream`, `InetAddress.getByName`), `flows.har`: 80 entri, isolasi: `pass - Terisolasi`
- Seluruh 4 case lolos `python -m modules.common.contracts` (semua file `OK`), `pytest` → 28 passed
**Masalah / Blocker:**
- Tidak ada
**Next Step:**
- Push branch `feat/dynamic` & buat Pull Request ke `main`, lalu bantu integrasi end-to-end saat Modul A selesai

### [2026-12-13 13:50 WIB] Cakgemblung | Modul 3 Extract (`hooks.js` + `dynamic_runner.py`, Peran B)
**Dikerjakan:**
- Implementasi `modules/extract/frida_hooks/hooks.js`: hook semua kategori wajib (`network`, `dns`, `sms`, `contacts`, `device_id`, `location`, `file`, `prefs`, `exec`, `dex_load`, `crypto`) sesuai kontrak §4.3, dengan `safeHook()` anti-crash dan filter scheme jaringan pada `URL.openConnection`
- Implementasi `modules/extract/dynamic_runner.py`: auto-boot/restore snapshot `clean`, start/stop Fake Gateway (`fake_dns.py`, `fake_server.py`, `mitmdump`), `adb install -r -g`, Frida spawn/attach + fallback ADB, simulasi `monkey`, error/timeout handling, restore snapshot `clean`, dan `log_custody()`
- Pin `frida==16.7.19` + `frida-tools==13.7.1` di `requirements.txt` dan update `frida-server 16.7.19` di snapshot `clean` (Frida 17 memisahkan `Java` bridge)
- Tambah unit test `tests/test_dynamic.py` (4 test baru)
**Hasil / Bukti:**
- `python triage.py samples/fdroid_clean.apk --fixtures --no-pdf` → selesai dalam **46 detik**, exit code 0, `extract: ok`, `hooks.log` (11 event termasuk `okhttp3.OkHttpClient.newCall` & `FileOutputStream`), `flows.har` (80 request terdekripsi), `integritas: OK`, `custody chain: utuh`
- `python -m modules.common.contracts cases/<sha256>` → semua file **OK**
- `pytest` → **28 passed**
**Masalah / Blocker:**
- Sempat menemui `ReferenceError: 'Java' is not defined` pada Frida 17.31.1; teratasi dengan pin ke Frida 16.7.19
**Next Step:**
- Uji `triage.py` di ≥3 APK malware publik dari MalwareBazaar (dalam zip berpassword `infected`) untuk memenuhi DoD terakhir Peran B
- Commit & push branch `feat/dynamic`, lalu buat Pull Request ke `main`

### [2026-12-13 13:27 WIB] Cakgemblung | Lab Isolasi (Peran B, Modul 3)
**Dikerjakan:**
- Branch `feat/dynamic`, setup `.venv` (`frida 17.31.1`, `mitmproxy 12.31`, dll.), `pytest` 24 passed
- Bangun lab isolasi dengan Android Emulator AVD (`sandbox_api30`, Android 11 API 30 x86_64 di `D:\Android\avd`, akselerasi WHPX) + Fake Gateway lokal 100% offline:
  - `lab/scripts/fake_dns.py` (UDP DNS → `10.0.2.2`, tulis `dns.log` sesuai kontrak §4.4)
  - `lab/scripts/fake_server.py` (INetSim-style HTTP responder lokal)
  - `lab/scripts/mitm_sandbox_addon.py` (mitmproxy offline + incremental HAR writer → `flows.har`)
  - `lab/scripts/prepare_ca.py` & `lab/scripts/install_ca.sh` (pasang CA mitmproxy `c8750f0d.0` ke system store via tmpfs overlay)
  - `lab/scripts/apply_isolation.sh` (`iptables` & `ip6tables` OUTPUT DROP + DNAT DNS + proxy)
- Pasang `frida-server 17.31.1`, simpan snapshot bersih `clean`, dan lengkapi dokumentasi di `lab/SETUP_LAB.md`
**Hasil / Bukti:**
- `ping 8.8.8.8` dari Android → 100% packet loss (DROP)
- `dns.log` & `flows.har` (termasuk HTTPS terdekripsi) → `python -m modules.common.contracts` OK semua
- `report_builder.isolation_check()` → `status: "pass"` (`Terisolasi`, 10 koneksi diperiksa, 0 masalah)
- `adb emu avd snapshot load clean` → **5.16 detik** (`frida-server`, CA, & `iptables` langsung aktif)
**Masalah / Blocker:**
- Tidak ada (sempat ada kendala `-writable-system` + `disable-verity`, diselesaikan lebih bersih dengan tmpfs overlay untuk system CA)
**Next Step:**
- Implementasi `modules/extract/frida_hooks/hooks.js` (hook network, DNS, SMS, contacts, device_id, location, file, prefs, exec, dex_load, crypto)
- Implementasi `modules/extract/dynamic_runner.py` dan uji end-to-end dengan APK sampel

### [2026-12-12 07:31 WIB] zeinmhasan | Perbaikan report + pembaruan dokumen (Peran C)
**Dikerjakan:**
- Report: "Nama file" sekarang menampilkan nama file bukti asli, bukan `sample.apk`
- §4.2: field tambahan di static.json diperbolehkan asal field wajib tetap ada
- §4.5: contoh `evidence` diperbaiki ke format yang benar (`flows.har#log.entries[0]`, `static.json#permissions[1]`), plus tabel format bukti
- §4.6: peringatan bahwa DEX di dalam APK terkompresi, jadi rule YARA string harus diuji ke DEX hasil ekstrak
- §5 Peran A: tips teknis androguard, manifest rusak, dan sumber false positive; DoD tambahan "APK bersih tidak menghasilkan temuan risiko tinggi"
- §5 Peran B: alternatif kalau VirtualBox bentrok dengan Hyper-V/WSL2
- §5 Peran C: checklist diperbarui
**Hasil / Bukti:**
- `pytest` → 24 passed
**Masalah / Blocker:**
- Belum ada
**Next Step:**
- **Peran A: baca ulang §4.5 (format evidence) & tips di §5 sebelum mulai coding**
- Peran B: cek dulu apakah VirtualBox jalan normal di laptopmu (lihat risiko di §5)
- Peran C: uji intake dengan zip AES asli

### [2026-12-12 07:07 WIB] zeinmhasan | Modul 5 Report + triage.py (Peran C)
**Dikerjakan:**
- `report_builder.py` + template `report.html.j2`: ringkasan otomatis, identitas sampel, permission, perilaku & IOC dengan **bukti yang bisa diklik** ke lampiran, timeline UTC gabungan, penilaian isolasi otomatis (IP publik = GAGAL), integritas & custody chain, YARA, status modul, lampiran A–E
- Export PDF lewat Edge/Chrome headless (tanpa weasyprint)
- Peringatan merah otomatis kalau laporan memakai data fixture
- Semua string dari APK di-escape, sehingga malware tidak bisa menyisipkan script ke laporan
- `triage.py`: verifikasi hash bukti dipindah sebelum report, ditambah flag `--no-pdf`
**Hasil / Bukti:**
- `pytest` → 24 passed (8 tes baru untuk report)
- `python triage.py <apk> --fixtures` → report.html + report.pdf jadi, integritas OK
**Masalah / Blocker:**
- Belum ada
**Next Step:**
- Peran A: pakai format `evidence` di §4.7 supaya tautan bukti di laporan jalan
- Peran C: uji `intake()` dengan zip AES asli MalwareBazaar; uji report dengan output asli begitu modul A/B masuk

### [2026-12-11 16:14 WIB] zeinmhasan | Inisiasi repo (Peran C)
**Dikerjakan:**
- Struktur repo, `.gitignore` (samples/ & cases/ tidak ikut ter-commit), `requirements.txt`, README
- `modules/common/custody.py`: `log_custody()` append-only + hash chain, `verify_chain()`
- `modules/common/contracts.py`: validator semua format di §4
- `modules/protect/hasher.py`: intake zip/apk → bukti read-only + salinan kerja, verifikasi hash akhir, hash output
- `triage.py`: orkestrator, satu modul gagal tidak menghentikan yang lain, flag `--static-only` & `--fixtures`
- Stub `run()` untuk modul 1, 3, 4, 5 + README per modul
- Fixture contoh di `tests/fixtures/` (semua lolos validator), 16 tes `pytest` lulus
**Hasil / Bukti:**
- `pytest` → 16 passed
- `python triage.py <apk> --fixtures` → integritas OK, custody chain utuh
**Masalah / Blocker:**
- Belum ada
**Next Step:**
- Semua anggota: isi nama di §2, baca §4 (kontrak data) & §4.7 (antarmuka fungsi)
- Setup: `python -m venv .venv` → `pip install -r requirements.txt` → `pytest`
- Peran A: mulai `static_scanner.py` (butuh Java + apktool)
- Peran B: mulai lab isolasi (`lab/SETUP_LAB.md`)
- Peran C: report builder
