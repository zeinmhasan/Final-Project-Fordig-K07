"""Modul 4: Detect / Indicator Builder (Peran A).

Kontrak input : static.json (§4.2), hooks.log (§4.3), flows.har & dns.log (§4.4)
Kontrak output: iocs.json (§4.5)

Selama modul 3 belum jadi, kembangkan dengan data contoh di tests/fixtures/.
Modul ini tetap harus jalan kalau output dinamis tidak ada (mode --static-only).

Cek output sebelum push:
    python -m modules.common.contracts cases/<sha256>/iocs.json
"""
from __future__ import annotations

from pathlib import Path


def run(case_dir: Path) -> Path:
    """Gabungkan temuan statis + dinamis menjadi `case_dir/iocs.json`.

    Wajib di akhir:
        log_custody(case_dir, actor="indicator_builder", action="build_iocs", target="iocs.json")
    """
    raise NotImplementedError("Peran A: indicator builder belum diimplementasikan")
