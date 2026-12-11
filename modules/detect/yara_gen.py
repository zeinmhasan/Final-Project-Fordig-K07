"""Modul 4: Detect / YARA Generator (Peran A).

Kontrak output: rules.yar (§4.6)
Input: iocs.json + static.json

Cek output sebelum push:
    python -m modules.common.contracts cases/<sha256>/rules.yar
"""
from __future__ import annotations

from pathlib import Path


def run(case_dir: Path) -> Path:
    """Buat `case_dir/rules.yar` dan uji bahwa rule match ke sampel.

    Wajib di akhir:
        log_custody(case_dir, actor="yara_gen", action="build_yara", target="rules.yar")
    """
    raise NotImplementedError("Peran A: YARA generator belum diimplementasikan")
