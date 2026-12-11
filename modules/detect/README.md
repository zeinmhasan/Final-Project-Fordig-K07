# Modul 4: Detect (Indicator Builder + YARA)

**Pemilik:** Peran A
**File:**
- `indicator_builder.py` → `run(case_dir) -> Path` → `iocs.json` (kontrak §4.5)
- `yara_gen.py` → `run(case_dir) -> Path` → `rules.yar` (kontrak §4.6)

**Input:** `static.json`, `hooks.log`, `flows.har`, `dns.log` dari `case_dir`
**Contoh input & output benar:** [`tests/fixtures/`](../../tests/fixtures/)

Selama modul 3 belum jadi, kembangkan dengan fixture:
```bash
python triage.py samples/<file>.zip --fixtures
python -m modules.common.contracts cases/<sha256>
```

Wajib tetap jalan kalau `hooks.log`/`flows.har`/`dns.log` tidak ada (mode `--static-only`).
