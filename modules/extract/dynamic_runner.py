"""Modul 3: Extract / Dynamic Runner (Peran B).

Kontrak output: PEMBAGIAN_TUGAS.md §4.3 (hooks.log) & §4.4 (flows.har, dns.log)
Checklist tugas: PEMBAGIAN_TUGAS.md §5 (Peran B)
Setup lab: lab/SETUP_LAB.md

Cek output sebelum push:
    python -m modules.common.contracts cases/<sha256>
"""
from __future__ import annotations

from pathlib import Path


def run(apk_path: Path, case_dir: Path, static_path: Path | None = None) -> list[Path]:
    """Jalankan apk di sandbox terisolasi dan tulis hooks.log, flows.har, dns.log ke case_dir.

    Args:
        apk_path: salinan kerja apk (`cases/<sha256>/work/sample.apk`).
        case_dir: folder case (`cases/<sha256>/`).
        static_path: static.json dari modul 1 (opsional). Berguna untuk mengambil
            package name & main activity sebelum menjalankan app.

    Returns:
        List path file output yang berhasil dibuat.

    Wajib:
        - Restore snapshot bersih sebelum & sesudah run.
        - Tidak boleh ada koneksi ke internet sungguhan.
        - Di akhir: log_custody(case_dir, actor="dynamic_runner", action="dynamic_run", note="...")
    """
    raise NotImplementedError("Peran B: dynamic runner belum diimplementasikan")
