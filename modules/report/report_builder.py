"""Modul 5: Report / Behaviour Report (Peran C).

Input : semua file di case_dir + triage_summary.json
Output: report.html (+ report.pdf)
Isi laporan: lihat PEMBAGIAN_TUGAS.md §5 (Peran C, Modul 5)
"""
from __future__ import annotations

from pathlib import Path


def run(case_dir: Path) -> Path:
    """Bangun `case_dir/report.html` dari semua output modul.

    Wajib di akhir:
        log_custody(case_dir, actor="report_builder", action="build_report", target="report.html")
    """
    raise NotImplementedError("Peran C: report builder belum diimplementasikan")
