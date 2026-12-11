# Modul 1: Collect (Static Scanner)

**Pemilik:** Peran A
**File:** `static_scanner.py` → fungsi `run(apk_path, case_dir) -> Path`
**Input:** `cases/<sha256>/work/sample.apk` (salinan kerja)
**Output:** `cases/<sha256>/static.json` (kontrak: PEMBAGIAN_TUGAS.md §4.2)
**Contoh output benar:** [`tests/fixtures/static.json`](../../tests/fixtures/static.json)

Checklist lengkap: PEMBAGIAN_TUGAS.md §5, Peran A.

Cek sebelum push:
```bash
python triage.py samples/<file>.zip --static-only
python -m modules.common.contracts cases/<sha256>/static.json
```
