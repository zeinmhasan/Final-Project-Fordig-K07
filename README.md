# APK Triage Sandbox

Final Project Digital Forensics (ET234712), Project 6.

Tool untuk mencari tahu apa yang dilakukan APK Android mencurigakan **tanpa membiarkan aplikasi itu menghubungi server aslinya**: analisis statis, eksekusi di emulator terisolasi dengan fake server, lalu IOC, YARA rule, dan laporan dengan timeline UTC.

Link web : https://fp-k07-sandbox.eastasia.cloudapp.azure.com

📋 **Pembagian tugas, kontrak data, dan log kerja: [PEMBAGIAN_TUGAS.md](PEMBAGIAN_TUGAS.md)**. Baca ini dulu.

| Nama | NRP |
|---|---|
| Zein Muhammad Hasan | 5027241035 |
| Wira Samudra Siregar | 5027231041 |
| Muhammad Hildan Adiwena	5027231077 | 5027231077 |


## Alur

```
sample.zip ─► [2 Protect] hash + custody ─► [1 Collect] static.json
                                          ─► [3 Extract] hooks.log, flows.har, dns.log (sandbox terisolasi)
                                          ─► [4 Detect]  iocs.json, rules.yar
                                          ─► [5 Report]  report.html
                                          ─► [2 Protect] verifikasi hash bukti + hash semua output
```

## Install

```bash
python -m venv .venv
# Windows (PowerShell): .venv\Scripts\Activate.ps1
# Linux/macOS        : source .venv/bin/activate
pip install -r requirements.txt
```

Kebutuhan tambahan per peran:
- **Peran A:** Java 8+ dan [apktool](https://apktool.org/)
- **Peran B:** VirtualBox, Android emulator, `adb`, frida-server. Lihat [lab/SETUP_LAB.md](lab/SETUP_LAB.md)

## Menjalankan

```bash
python triage.py samples/<sha256>.zip                # zip MalwareBazaar (password default: infected)
python triage.py samples/app.apk --static-only       # tanpa analisis dinamis
python triage.py samples/app.apk --fixtures          # modul yang belum jadi diisi data contoh
```

Hasil ada di `cases/<sha256>/`. Ringkasan status tiap langkah ada di `triage_summary.json`.

Tampilan web untuk orang awam (di WSL): `bash lab/scripts/demo.sh web`, lalu buka http://localhost:8765.

Untuk presentasi: lihat [DEMO.md](DEMO.md) (`bash lab/scripts/demo.sh check | prepare | run | open | list | web`).

## Alat bantu

```bash
python -m modules.common.contracts cases/<sha256>    # cek output sesuai kontrak data
python -m modules.common.custody verify cases/<sha256>   # cek rantai custody log
pytest                                               # jalankan semua tes
```

## ⚠️ Aturan Keamanan

- `samples/` dan `cases/` **tidak boleh** di-commit (sudah di `.gitignore`). Jangan pernah push malware ke GitHub.
- Jangan install sampel di HP pribadi. Jalankan hanya di lab terisolasi.
- Windows Defender akan menghapus APK malware. Simpan & ekstrak sampel di dalam VM Linux, atau tambahkan folder kerja ke exclusion Defender **dengan sadar risikonya**.
