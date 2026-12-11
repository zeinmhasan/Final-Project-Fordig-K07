"""Modul 1: Collect / Static Scanner (Peran A).

Kontrak output: PEMBAGIAN_TUGAS.md §4.2 (static.json)
Checklist tugas: PEMBAGIAN_TUGAS.md §5 (Peran A)

Cek output sebelum push:
    python -m modules.common.contracts cases/<sha256>/static.json
"""
from __future__ import annotations

from pathlib import Path


def run(apk_path: Path, case_dir: Path) -> Path:
    """Analisis statis apk dan tulis `case_dir/static.json`.

    Args:
        apk_path: salinan kerja apk (`cases/<sha256>/work/sample.apk`). JANGAN ubah file bukti asli.
        case_dir: folder case (`cases/<sha256>/`).

    Returns:
        Path ke static.json.

    Wajib di akhir:
        log_custody(case_dir, actor="static_scanner", action="static_scan", target="static.json")
    """
    raise NotImplementedError("Peran A: static scanner belum diimplementasikan")
