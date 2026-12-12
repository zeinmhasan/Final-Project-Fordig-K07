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
| **A: Static & Detection** | `__________` | **1 Collect** + **4 Detect** | ●●●○ | Membedah APK tanpa menjalankannya, lalu mengubah semua temuan menjadi IOC & YARA rule |
| **B: Dynamic Sandbox** | `__________` | **3 Extract** (+ lab isolasi) | ●●●● | Membangun lab terisolasi, menjalankan APK di emulator, merekam perilaku via Frida & fake server |
| **C: Integrity, Report & Integrasi** | `__________` | **2 Protect** + **5 Report** + `triage.py` | ●●●○ | Hash & custody log, laporan akhir, dan script yang menyambungkan semua modul |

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

### 4.3 `hooks.log` (Peran B, Modul 3). Format JSONL, satu baris = satu panggilan API.

```json
{"ts_utc": "2026-12-11T08:35:12Z", "category": "network", "api": "java.net.URL.openConnection", "args": {"url": "http://evil.example/gate.php"}, "pid": 1234}
```

`category` yang dipakai: `network`, `dns`, `file`, `sms`, `contacts`, `device_id`, `location`, `crypto`, `prefs`, `exec`, `reflection`, `dex_load`.

### 4.4 `flows.har` & `dns.log` (Peran B, Modul 3)
- `flows.har`: format HAR standar dari mitmproxy (`mitmdump --set hardump=flows.har`).
- `dns.log`: JSONL `{"ts_utc": "...", "query": "evil.example", "answered_ip": "10.0.0.1"}`. Isinya diambil dari log fake DNS/INetSim.

### 4.5 `iocs.json` (Peran A, Modul 4)

```json
{
  "sample": {"sha256": "...", "md5": "...", "package": "com.example.app"},
  "iocs": [
    {"type": "domain", "value": "evil.example", "source": ["static", "dynamic"],
     "severity": "high", "evidence": ["static.json#network.domains", "dns.log:3", "flows.har#entries[0]"],
     "reason": "Domain tertanam di DEX dan benar-benar dihubungi saat runtime"}
  ],
  "behaviours": [
    {"name": "Membaca SMS", "severity": "high", "evidence": ["static.json#permissions", "hooks.log:42"]}
  ],
  "generated_at_utc": "..."
}
```

`type` yang dipakai: `domain`, `ip`, `url`, `hash`, `permission`, `string`, `secret`, `certificate`.
`severity` yang dipakai: `low`, `medium`, `high`. `source` berisi `static` dan/atau `dynamic`.

### 4.6 `rules.yar` (Peran A, Modul 4)
YARA rule yang valid (lolos `yara-python` compile), minimal **1 rule per sampel**, berdasarkan string unik dan hash. Setiap rule punya `meta: author, date, sample_sha256, description`.

### 4.7 Antarmuka Fungsi & Cara Cek Output

Setiap modul punya satu fungsi `run(...)` yang dipanggil `triage.py`. **Jangan ubah nama & parameternya.** Stub-nya sudah ada di repo.

| Modul | Fungsi | Menulis |
|---|---|---|
| 1 Collect | `modules.collect.static_scanner.run(apk_path, case_dir) -> Path` | `static.json` |
| 3 Extract | `modules.extract.dynamic_runner.run(apk_path, case_dir, static_path=None) -> list[Path]` | `hooks.log`, `flows.har`, `dns.log` |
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

**Tools:** `apktool`, `androguard`, `yara-python`, Python `re`, `json`
**Output:** `static.json`, `iocs.json`, `rules.yar`
**DoD:**
- [ ] Jalan di ≥3 APK malware berbeda + 1 APK bersih tanpa error
- [ ] Output lolos validasi format (cocok dengan kontrak §4.2 & §4.5)
- [ ] Modul 4 tetap jalan walau output dinamis kosong/tidak ada (fallback hanya memakai statis)

---

### 🅱 Peran B: Dynamic Sandbox (Modul 3 + Lab)

**Lab isolasi (kerjakan PALING AWAL, karena ini fondasi demo)**
- [ ] Pilih desain lab dan dokumentasikan di `lab/SETUP_LAB.md`. Rekomendasi:
  - **VirtualBox, 2 VM di "Internal Network"** (tanpa NAT, tanpa bridged):
    - VM Android: Genymotion / Android-x86 (rooted, supaya frida-server bisa jalan)
    - VM Gateway Linux (REMnux / Ubuntu): menjalankan **fake DNS** (semua nama dijawab dengan IP gateway), **INetSim**, dan **mitmproxy** (transparent mode)
  - Default gateway & DNS di VM Android diarahkan ke VM Gateway
- [ ] **Buktikan isolasi:** dari Android, `ping 8.8.8.8` gagal, `nslookup google.com` menjawab IP fake server, dan request HTTP apa pun tercatat di mitmproxy. Simpan screenshot/log sebagai bukti untuk laporan
- [ ] Buat **snapshot bersih** VM Android (sudah ada frida-server, belum ada malware)
- [ ] Siapkan sertifikat CA mitmproxy di Android (system store) supaya HTTPS bisa terbaca

**Modul 3: Extract (Dynamic Runner)**
- [ ] Script `dynamic_runner.py`: restore snapshot → `adb install` → jalankan frida + hooks → buka main activity → simulasi interaksi (`adb shell monkey`) selama N detik → tarik log → uninstall/restore
- [ ] `hooks.js` minimal meng-hook:
  - Network: `java.net.URL`, `HttpURLConnection`, `okhttp3`, `java.net.Socket`, `InetAddress.getByName`
  - Data sensitif: `SmsManager`, `TelephonyManager` (IMEI/nomor), `ContentResolver.query` (SMS/kontak), `LocationManager`
  - File & penyimpanan: `FileOutputStream`, `SharedPreferences`
  - Eksekusi & loading: `Runtime.exec`, `DexClassLoader`, `Cipher` (crypto)
- [ ] Output hook ditulis sebagai JSONL sesuai kontrak §4.3
- [ ] Export traffic mitmproxy ke `flows.har`, log DNS ke `dns.log`
- [ ] Timeout & error handling: APK yang crash/gagal install **tidak boleh** membuat seluruh pipeline berhenti (tulis status error di output)
- [ ] Panggil `log_custody(...)`

**Tools:** VirtualBox, Genymotion/Android-x86, `adb`, `frida`/`frida-tools`, `mitmproxy`, INetSim, dnsmasq
**Output:** `hooks.log`, `flows.har`, `dns.log`, `lab/SETUP_LAB.md`
**DoD:**
- [ ] Bukti isolasi terdokumentasi (tidak ada satu pun paket yang keluar ke internet)
- [ ] Jalan di ≥3 APK malware berbeda, menghasilkan log yang tidak kosong
- [ ] Lab bisa di-reset ke kondisi bersih dalam < 2 menit
- [ ] `SETUP_LAB.md` cukup jelas sehingga anggota lain bisa membangun ulang lab dari nol

**Risiko yang perlu diwaspadai:**
- Malware dengan native lib khusus ARM bisa gagal di emulator x86, jadi siapkan ARM translation atau image yang mendukung
- Malware dengan anti-emulator/anti-Frida: catat sebagai temuan, jangan dianggap kegagalan tool
- Windows Defender akan menghapus APK malware, jadi ekstrak & simpan sampel **di dalam VM Linux**

---

### 🅲 Peran C: Integrity, Report & Integrasi (Modul 2 + 5 + `triage.py`)

**Modul 2: Protect (Hasher & Custody)**
- [ ] `modules/common/custody.py`: fungsi `log_custody()` (append-only, UTC, opsional hash chain). **Selesaikan paling awal (tahap Fondasi)** karena dipakai semua orang
- [ ] Buka zip berpassword → **hash SHA-256 + MD5 APK sebelum apa pun** → catat
- [ ] Set file APK asli **read-only**; modul lain hanya bekerja pada salinan
- [ ] Di akhir pipeline: hash ulang APK dan **bandingkan dengan hash awal** (`verify_input`). Kalau beda, tandai MERAH di laporan
- [ ] Hash semua file output (`hash_output`)
- [ ] (Nilai plus) Script `verify_custody.py` yang mengecek rantai `prev_entry_sha256` dan menunjukkan baris pertama yang rusak

**Modul 5: Report (Behaviour Report)**
- [ ] Template HTML (Jinja2) berisi:
  1. Identitas sampel (nama, SHA-256, MD5, package, sertifikat)
  2. Ringkasan eksekutif ("Aplikasi ini membaca SMS dan mengirimnya ke evil.example")
  3. Permission berbahaya
  4. **Timeline UTC** gabungan custody + hooks + dns + flows
  5. Daftar IOC & perilaku, **setiap item dengan bukti** (tautan/kutipan baris log)
  6. YARA rule
  7. Bukti isolasi (tidak ada koneksi keluar)
  8. Status integritas (hash awal = hash akhir ✔)
- [ ] Export ke PDF (`weasyprint` atau print browser)

**Integrasi: `triage.py`**
- [ ] CLI satu perintah: argumen sample, password, out, `--static-only` (kalau lab bermasalah)
- [ ] Urutan: Protect(hash) → Collect → Extract → Detect → Report → Protect(verify)
- [ ] Satu modul gagal tidak menghentikan modul lain; error dicatat dan ditampilkan di laporan
- [ ] Buat **fixture palsu** di `tests/fixtures/` (contoh `static.json`, `hooks.log`, dst. sesuai kontrak) supaya Report bisa dikembangkan sebelum modul lain selesai

**Tools:** `hashlib`, `pyzipper`, `Jinja2`, `weasyprint`, `argparse`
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
| 1 Collect | A | ⬜ Belum mulai (stub siap) | 2026-12-11 | Implementasi `static_scanner.run()`, cek dengan validator kontrak |
| 2 Protect | C | 🟨 Dikerjakan | 2026-12-11 | Intake, verifikasi hash, hash output, custody chain **sudah jalan & dites**. Sisa: uji dengan zip AES asli dari MalwareBazaar |
| 3 Extract + Lab | B | ⬜ Belum mulai (stub siap) | 2026-12-11 | Bangun lab isolasi dulu (`lab/SETUP_LAB.md`), baru `dynamic_runner.run()` |
| 4 Detect | A | ⬜ Belum mulai (stub siap) | 2026-12-11 | Kembangkan dengan `tests/fixtures/` tanpa menunggu modul 3 |
| 5 Report | C | 🟨 Dikerjakan (inti selesai) | 2026-12-12 | HTML + PDF jalan dan dites dengan fixture. Sisa: uji dengan output asli modul A & B |
| `triage.py` | C | 🟨 Dikerjakan | 2026-12-12 | Urutan baru: verifikasi bukti sebelum report; flag `--no-pdf`. Sisa: integrasi modul asli |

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
