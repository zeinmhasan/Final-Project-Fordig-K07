# Panduan Demo: APK Triage Sandbox

Satu analisis live sekitar 2–2,5 menit (terukur 79–144 detik per sampel dengan observasi 60 detik). Sampel lain ditunjukkan dari kasus cadangan yang sudah dibuat sebelumnya,
jadi demo tetap jalan walaupun emulator bermasalah.

Demo memakai backend sandbox `wsl` (lihat [lab/SETUP_LAB.md](lab/SETUP_LAB.md) bagian B). Semua perintah dijalankan di **terminal WSL (Ubuntu)** dari folder repo, **tanpa sudo**:

```bash
cd /mnt/c/<lokasi>/Final-Project-Fordig-K07   # folder clone repo ini
```

## Tampilan web (disarankan untuk penonton awam)

```bash
bash lab/scripts/demo.sh web          # lalu buka http://localhost:8765 di browser Windows
```

- **Beranda:** unggah APK/zip, masukkan hash (MD5/SHA-1/SHA-256; diunduh otomatis dari MalwareBazaar kalau belum
  ada di lab), atau pilih sampel contoh.
- **Halaman progres:** 5 modul menyala bergantian, penghitung permintaan yang ditangkap server palsu, langkah di HP
  virtual, hitung mundur pengamatan, dan aksi aplikasi secara live (misalnya "Membuka koneksi ke 217.8.117.30:80").
- **Halaman hasil:** kesimpulan (Berbahaya / Perlu diwaspadai / Tidak ditemukan indikasi), penjelasan tiap perilaku
  dalam bahasa awam, peta ke mana data mau dikirim, urutan kejadian, dan "Kenapa hasil ini bisa dipercaya"
  (hash, custody, uji isolasi). Laporan teknis lengkap dan PDF tetap bisa dibuka dari halaman ini.
- Server hanya bisa dibuka dari laptop ini (127.0.0.1). File APK/payload tidak pernah bisa diunduh lewat web.
- Hanya satu analisis berjalan pada satu waktu; permintaan berikutnya masuk antrean. Jangan menjalankan
  `demo.sh run` dari terminal bersamaan dengan analisis dari web.
- Analisis ulang file yang sama tidak menghapus hasil lama: folder kasus lama dipindah ke `~/fp-lab/cases-archive`.

## H-1 (sehari sebelum)

- [ ] `git pull`, lalu `~/fp-lab/venv/bin/python -m pytest -q`: semua tes lulus
- [ ] `bash lab/scripts/demo.sh check`: semua baris **OK**, ditutup "Siap demo."
- [ ] `bash lab/scripts/demo.sh prepare`: unduh sampel dan buat kasus cadangan (±10 menit untuk 5 sampel).
      Untuk membuat ulang semua cadangan: `FORCE=1 bash lab/scripts/demo.sh prepare`
- [ ] `bash lab/scripts/demo.sh list`: semua sampel berstatus `sampel+cadangan`
- [ ] Buka tiap cadangan sekali (`demo.sh open <label>`) dan cek report-nya tampil benar
- [ ] Salin `report.pdf` cadangan ke flashdisk/laptop lain (tanpa APK!) sebagai cadangan terakhir

## 30 menit sebelum demo

- [ ] Laptop dicolok ke listrik dan mode hemat daya dimatikan (emulator berat)
- [ ] Tutup aplikasi berat lain (Docker, game, browser dengan banyak tab)
- [ ] `bash lab/scripts/demo.sh check` sekali lagi
- [ ] Jalankan `bash lab/scripts/demo.sh web` di terminal terpisah dan buka http://localhost:8765
- [ ] Siapkan 2 jendela: terminal WSL (font besar) dan browser kosong
- [ ] Wi-Fi boleh tetap nyala: sandbox tidak butuh internet, dan isolasinya justru diuji saat internet tersedia

## Alur demo (±10 menit)

| Menit | Yang dilakukan | Yang ditunjukkan / dijelaskan |
|---|---|---|
| 0–1 | Jelaskan alur: Protect → Collect → Extract → Detect → Report | Diagram di README / slide |
| 1–2 | `bash lab/scripts/demo.sh check` | Lab siap: emulator, Frida, sandbox jaringan |
| 2–5 | `bash lab/scripts/demo.sh run cerberus` | Langkah per modul muncul satu-satu. Sambil menunggu, jelaskan isolasi: uji 7 tes **sebelum** sampel jalan, semua trafik ke sinkhole |
| 5–7 | Report Cerberus terbuka otomatis | Ringkasan eksekutif → IOC C2 `217.8.117.30` (label **app**, dari hook Frida) → payload JAR yang di-dump → YARA → bagian Isolasi (selftest 7/7, 0 koneksi tembus) → Chain of custody |
| 7–8 | `bash lab/scripts/demo.sh open benign` | Pembanding: aplikasi bersih **0 temuan high**, trafik latar OS dipisah ke Lampiran F |
| 8–9 | `bash lab/scripts/demo.sh open bankbot` | Manifest sengaja dirusak (anti-analisis): package dibaca dari parser Android sendiri |
| 9–10 | `bash lab/scripts/demo.sh open smsspy` | Batas alat yang dilaporkan jujur: tanpa `classes.dex` tidak bisa dijalankan, tapi analisis statis tetap menemukan token bot Telegram |

Cadangan lain kalau ada waktu atau pertanyaan: `irata` (C2 domain `.shop`, `poll.php`).

### Yang perlu dikatakan di tiap bagian report

- **Integritas:** hash SHA-256 bukti dihitung saat diterima dan dicek ulang di akhir. Analisis hanya memakai salinan kerja.
- **Chain of custody:** setiap baris memuat hash baris sebelumnya. Satu baris diubah, rantainya putus
  (`python -m modules.common.custody verify <kasus>`).
- **Atribusi trafik:** `app` = terbukti dari hook di proses sampel, `unattributed` = baru muncul setelah sampel
  jalan, `background` = trafik OS (dipisah, tidak dihitung sebagai temuan).
- **Isolasi:** sampel tidak pernah menyentuh internet. DNS dijawab server palsu, HTTP/HTTPS dijawab sinkhole,
  dan firewall men-DROP sisanya. Isolasi diuji otomatis sebelum setiap run; kalau gagal, sampel tidak dijalankan.

## Kalau ada yang gagal saat demo

| Gejala | Tindakan |
|---|---|
| `demo.sh check` GAGAL di satu baris | Ikuti pesan di baris itu. Kalau tidak sempat, langsung pakai cadangan (`demo.sh open ...`) |
| Run live macet > 4 menit | `Ctrl+C`, lalu `demo.sh open cerberus` (hasil yang sama dari cadangan) |
| `extract error` di run live | Tunjukkan pesan error-nya: alat melaporkan gagal dengan jujur, tidak diam-diam "ok". Lalu buka cadangan |
| Report tidak terbuka otomatis | Buka path `report.html` yang tercetak di terminal lewat Explorer (`\\wsl.localhost\Ubuntu\...`) |
| Emulator tertinggal dari run sebelumnya | Run berikutnya mematikannya otomatis. Kalau perlu: `sudo bash lab/scripts/lab_down.sh` |
| Laptop benar-benar bermasalah | Buka `report.pdf` cadangan dari flashdisk |

Mempercepat run live: `FP_DYNAMIC_SECONDS=45 bash lab/scripts/demo.sh run cerberus`. Default demo 60 detik
observasi. Jangan di bawah 45 detik, karena Cerberus baru menghubungi C2 setelah beberapa detik.

## Pertanyaan yang mungkin muncul

- **Kenapa tidak pakai snapshot emulator?** Emulator selalu boot dengan `-wipe-data`. Partisi system tidak
  diubah (CA dan frida-server disuntikkan saat runtime), jadi tiap run mulai dari kondisi bersih tanpa
  bergantung pada snapshot yang bisa rusak.
- **Bagaimana kalau malware mendeteksi emulator?** Bisa terjadi. Itu batas analisis dinamis, dan analisis
  statis tetap berjalan. Report menunjukkan sumber tiap temuan (statis/dinamis).
- **Bagaimana memastikan tidak bocor ke internet?** Ada 7 tes isolasi sebelum sampel jalan, penghitung paket
  yang di-DROP, dan koneksi upstream mitmproxy yang diblokir. Semuanya tercatat di `isolation.json` dan di report.
- **Kenapa SpyNote/SmsSpy tidak jalan di emulator?** APK-nya tidak punya `classes.dex` di root, jadi Android
  sendiri menolak menjalankannya (sudah dicek: tanda tangan diperbaiki pun tetap ditolak).

## Setelah demo

```bash
sudo bash lab/scripts/lab_down.sh      # matikan jaringan sandbox
```

Setelah proyek selesai: hapus `/etc/sudoers.d/90-fp-lab` dan seluruh `~/fp-lab/samples`, `~/fp-lab/cases`,
`~/fp-lab/demo-backup` (berisi malware).
