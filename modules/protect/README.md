# Modul 2: Protect (Hasher & Custody)

**Pemilik:** Peran C
**File:**
- `hasher.py`: `intake()`, `verify_input()`, `hash_outputs()`
- `../common/custody.py`: `log_custody()`, `verify_chain()` (dipakai semua modul)

**Alur:**
1. `intake()`: terima zip/apk → hash → simpan bukti read-only di `evidence/` → salinan kerja di `work/`
2. modul lain bekerja pada `work/sample.apk`
3. `verify_input()`: hash ulang bukti asli, harus sama dengan hash awal
4. `hash_outputs()`: hash semua file output ke custody log

Cek rantai custody:
```bash
python -m modules.common.custody verify cases/<sha256>
```
