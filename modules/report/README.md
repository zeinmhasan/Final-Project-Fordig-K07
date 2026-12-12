# Modul 5: Report (Behaviour Report)

**Pemilik:** Peran C
**File:** `report_builder.py` → `run(case_dir, pdf=True) -> Path`, template di `templates/report.html.j2`
**Input:** semua file di `cases/<sha256>/` + `triage_summary.json`. File yang tidak ada dilewati, laporan tetap jadi.
**Output:** `report.html` + `report.pdf` (PDF dibuat lewat Edge/Chrome headless; kalau tidak ada, dilewati)

## Isi laporan
1. Ringkasan otomatis + kartu: jumlah temuan risiko tinggi/sedang, status isolasi, integritas bukti
2. Identitas sampel (nama, package, versi, SDK, SHA-256, MD5, sertifikat)
3. Permission berbahaya
4. Perilaku & IOC. **Setiap bukti adalah tautan** ke baris mentahnya di lampiran
5. Timeline UTC gabungan: custody + hook + DNS + HTTP
6. Isolasi jaringan, dinilai otomatis: jawaban DNS & IP server HTTP harus IP internal. Ada IP publik = **GAGAL**
7. Integritas (hash awal = akhir) & rantai custody + head hash
8. YARA rule
9. Status eksekusi tiap modul
10. Lampiran A–E: hooks.log, dns.log, flows.har, custody.jsonl, detail static.json

Kalau ada langkah yang diisi fixture, laporan menampilkan peringatan merah **"Bukan hasil analisis asli"**.
Semua string dari malware di-escape (autoescape Jinja2), jadi isi APK tidak bisa menyisipkan script ke laporan.

## Buat ulang laporan untuk case yang sudah ada
```bash
python -m modules.report.report_builder cases/<sha256>            # HTML + PDF
python -m modules.report.report_builder cases/<sha256> --no-pdf   # HTML saja
```

## Format bukti (`evidence`) yang dikenali sebagai tautan
| Format | Tertaut ke |
|---|---|
| `hooks.log:N` | baris N di Lampiran A |
| `dns.log:N` | baris N di Lampiran B |
| `flows.har#log.entries[i]` | request ke-i di Lampiran C |
| `custody.jsonl...` | Lampiran D |
| `static.json...` | Lampiran E |
| `rules.yar...` | bagian YARA |
