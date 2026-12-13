# Modul 3: Extract (Dynamic Sandbox)

**Pemilik:** Peran B
**File:**
- `dynamic_runner.py` → `run(apk_path, case_dir, static_path=None, duration_sec=None) -> list[Path]`
  (pilih backend lewat `SANDBOX_BACKEND=auto|avd|wsl`; backend `avd` ada di file ini)
- `wsl_runner.py` + `sandbox_worker.py` + `fakedns.py` + `mitm_sinkhole.py` → backend `wsl`
- `frida_hooks/hooks.js` → script Frida (dipakai kedua backend)

**Input:** `cases/<sha256>/work/sample.apk` + `static.json` (opsional, untuk package & main activity)
**Output:** `hooks.log` (kontrak §4.3), `flows.har` & `dns.log` (kontrak §4.4), `isolation.json` (hasil uji isolasi, §4.4.1)
**Contoh output benar:** [`tests/fixtures/`](../../tests/fixtures/)
**Setup lab:** [`lab/SETUP_LAB.md`](../../lab/SETUP_LAB.md)

⚠️ Isolasi adalah syarat lulus demo: **tidak boleh ada satu pun koneksi ke internet sungguhan.**

Cek sebelum push:
```bash
python triage.py samples/<file>.zip
python -m modules.common.contracts cases/<sha256>
```
