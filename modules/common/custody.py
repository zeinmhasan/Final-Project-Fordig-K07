"""Chain of custody logger, dipakai SEMUA modul.

Kontrak format: PEMBAGIAN_TUGAS.md §4.1

Setiap baris custody.jsonl menyimpan SHA-256 dari baris sebelumnya
(`prev_entry_sha256`), sehingga log membentuk rantai. Kalau ada baris yang
diubah atau dihapus, rantainya putus dan `verify_chain()` menemukannya.

Contoh pemakaian di modul:

    from modules.common.custody import log_custody
    log_custody(case_dir, actor="static_scanner", action="static_scan",
                target="static.json", note="selesai scan statis")

Cek rantai dari terminal:

    python -m modules.common.custody verify cases/<sha256>
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

CUSTODY_FILE = "custody.jsonl"
GENESIS = "0" * 64

VALID_ACTIONS = {
    "receive",       # bukti diterima (file zip/apk dari luar)
    "extract_zip",   # apk dikeluarkan dari zip berpassword
    "hash_input",    # hash apk SEBELUM analisis apa pun
    "static_scan",   # modul 1 selesai
    "dynamic_run",   # modul 3 selesai
    "build_iocs",    # modul 4 (iocs.json) selesai
    "build_yara",    # modul 4 (rules.yar) selesai
    "build_report",  # modul 5 selesai
    "verify_input",  # hash apk diulang di akhir & dibandingkan
    "hash_output",   # hash tiap file output
    "note",          # catatan bebas (error, skip, dsb.)
}


def utc_now() -> str:
    """Waktu sekarang dalam UTC ISO-8601, contoh 2026-12-11T08:30:00Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_file(path: str | os.PathLike, chunk_size: int = 1 << 20) -> tuple[str, str]:
    """Kembalikan (sha256, md5) dari sebuah file, dibaca per potongan."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk_size), b""):
            sha256.update(block)
            md5.update(block)
    return sha256.hexdigest(), md5.hexdigest()


def _line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def _read_lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    with open(path, "r", encoding="utf-8", newline="\n") as f:
        # rstrip CRLF juga: file yang disimpan ulang di editor Windows tetap terbaca sama
        return [ln.rstrip("\r\n") for ln in f if ln.strip()]


def _target_str(target: str | os.PathLike, case_dir: Path) -> tuple[str, Path]:
    p = Path(target)
    abs_p = p if p.is_absolute() else case_dir / p
    try:
        shown = abs_p.resolve().relative_to(case_dir.resolve()).as_posix()
    except ValueError:
        shown = str(abs_p)
    return shown, abs_p


def log_custody(
    case_dir: str | os.PathLike,
    actor: str,
    action: str,
    target: str | os.PathLike | None = None,
    note: str = "",
    sha256: str | None = None,
    md5: str | None = None,
    hash_target: bool = True,
) -> dict:
    """Tambahkan satu event ke custody.jsonl (append-only) dan kembalikan event-nya.

    - `target` relatif dihitung dari `case_dir`.
    - Kalau `target` adalah file dan hash tidak diberikan, file itu otomatis di-hash.
    """
    if action not in VALID_ACTIONS:
        raise ValueError(f"action '{action}' tidak dikenal. Pilih salah satu: {sorted(VALID_ACTIONS)}")

    case_dir = Path(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)

    target_shown = None
    if target is not None:
        target_shown, abs_target = _target_str(target, case_dir)
        if hash_target and sha256 is None and abs_target.is_file():
            sha256, md5 = hash_file(abs_target)

    log_path = case_dir / CUSTODY_FILE
    lines = _read_lines(log_path)
    prev = _line_hash(lines[-1]) if lines else GENESIS

    entry = {
        "ts_utc": utc_now(),
        "actor": actor,
        "action": action,
        "target": target_shown,
        "sha256": sha256,
        "md5": md5,
        "note": note,
        "prev_entry_sha256": prev,
    }
    line = json.dumps(entry, ensure_ascii=False)
    with open(log_path, "a", encoding="utf-8", newline="\n") as f:
        f.write(line + "\n")
        f.flush()
        os.fsync(f.fileno())
    return entry


def read_custody(case_dir: str | os.PathLike) -> list[dict]:
    """Baca semua event custody sebagai list of dict."""
    return [json.loads(ln) for ln in _read_lines(Path(case_dir) / CUSTODY_FILE)]


def verify_chain(case_dir_or_file: str | os.PathLike) -> dict:
    """Periksa rantai custody.jsonl.

    Kembalikan dict:
      ok           : True kalau rantai utuh
      entries      : jumlah baris
      broken_at    : nomor baris (mulai 1) tempat rantai putus, atau None
      message      : penjelasan singkat
      head_sha256  : hash baris terakhir. Catat nilai ini di laporan, karena
                     perubahan pada baris TERAKHIR hanya bisa ketahuan dengan
                     membandingkan nilai ini.
    """
    p = Path(case_dir_or_file)
    log_path = p / CUSTODY_FILE if p.is_dir() else p
    lines = _read_lines(log_path)

    prev = GENESIS
    for i, line in enumerate(lines, start=1):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return {"ok": False, "entries": len(lines), "broken_at": i,
                    "message": f"baris {i} bukan JSON yang valid", "head_sha256": None}
        if entry.get("prev_entry_sha256") != prev:
            where = "baris 1 tidak diawali hash genesis" if i == 1 else \
                f"baris {i} tidak cocok dengan hash baris {i - 1} (baris {i - 1} atau {i} telah diubah/dihapus)"
            return {"ok": False, "entries": len(lines), "broken_at": i,
                    "message": where, "head_sha256": None}
        prev = _line_hash(line)

    return {"ok": True, "entries": len(lines), "broken_at": None,
            "message": "rantai custody utuh", "head_sha256": prev if lines else None}


def _main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "verify":
        print("Pemakaian: python -m modules.common.custody verify <case_dir | custody.jsonl>")
        return 1
    result = verify_chain(argv[1])
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
