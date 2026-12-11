"""Modul 2: Protect (Peran C).

Tugas:
1. Terima bukti (zip berpassword atau apk), hash SEBELUM apa pun.
2. Simpan apk asli di `cases/<sha256>/evidence/` dalam keadaan read-only.
3. Buat salinan kerja di `cases/<sha256>/work/sample.apk` untuk dipakai modul lain.
4. Di akhir: hash ulang apk asli dan bandingkan (verify_input), lalu hash semua output.
"""
from __future__ import annotations

import os
import shutil
import stat
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from modules.common.custody import hash_file, log_custody

ACTOR = "hasher"
OUTPUT_FILES = ["static.json", "hooks.log", "flows.har", "dns.log",
                "iocs.json", "rules.yar", "report.html", "report.pdf"]


@dataclass
class Intake:
    case_dir: Path
    evidence_apk: Path   # apk asli, read-only, JANGAN disentuh modul lain
    work_apk: Path       # salinan kerja untuk dianalisis
    sha256: str
    md5: str


def _open_zip(path: Path, password: str | None):
    """Buka zip, termasuk zip AES (MalwareBazaar). Pakai pyzipper kalau ada."""
    try:
        import pyzipper  # type: ignore
        zf = pyzipper.AESZipFile(path)
    except ImportError:
        zf = zipfile.ZipFile(path)
    if password:
        zf.setpassword(password.encode())
    return zf


def _pick_member(names: list[str]) -> str:
    files = [n for n in names if not n.endswith("/")]
    apks = [n for n in files if n.lower().endswith(".apk")]
    if apks:
        return apks[0]
    if len(files) == 1:  # MalwareBazaar menamai file dengan <sha256>.apk, tapi kadang tanpa ekstensi
        return files[0]
    raise ValueError(f"Tidak ada file .apk di dalam zip: {files}")


def _make_readonly(path: Path) -> None:
    os.chmod(path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)


def intake(sample: str | os.PathLike, out_root: str | os.PathLike = "cases",
           password: str | None = "infected") -> Intake:
    sample = Path(sample).resolve()
    out_root = Path(out_root)
    if not sample.is_file():
        raise FileNotFoundError(sample)

    is_zip = zipfile.is_zipfile(sample) and not _looks_like_apk(sample)
    sample_sha, sample_md5 = hash_file(sample)

    with tempfile.TemporaryDirectory(prefix="triage_") as tmp:
        tmp_apk = Path(tmp) / "sample.apk"
        member = None
        if is_zip:
            with _open_zip(sample, password) as zf:
                member = _pick_member(zf.namelist())
                with zf.open(member) as src, open(tmp_apk, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        else:
            shutil.copyfile(sample, tmp_apk)

        sha256, md5 = hash_file(tmp_apk)
        case_dir = out_root / sha256
        evidence_dir = case_dir / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        evidence_apk = evidence_dir / f"{sha256}.apk"

        # Custody: catat penerimaan bukti sebelum apa pun disimpan
        log_custody(case_dir, ACTOR, "receive", target=sample, sha256=sample_sha, md5=sample_md5,
                    note=f"bukti diterima ({'zip' if is_zip else 'apk'}): {sample.name}")
        if is_zip:
            log_custody(case_dir, ACTOR, "extract_zip", target=sample, sha256=sha256, md5=md5,
                        note=f"apk dikeluarkan dari zip, member '{member}'; hash = hash apk")

        if evidence_apk.exists():
            old_sha, _ = hash_file(evidence_apk)
            if old_sha != sha256:
                raise RuntimeError(f"Bukti di {evidence_apk} berubah! hash {old_sha} != {sha256}")
        else:
            shutil.copyfile(tmp_apk, evidence_apk)
            _make_readonly(evidence_apk)

    log_custody(case_dir, ACTOR, "hash_input", target=evidence_apk,
                note="hash apk SEBELUM analisis; file asli dibuat read-only")

    work_dir = case_dir / "work"
    work_dir.mkdir(exist_ok=True)
    work_apk = work_dir / "sample.apk"
    if work_apk.exists():
        os.chmod(work_apk, stat.S_IWRITE | stat.S_IREAD)
    shutil.copyfile(evidence_apk, work_apk)

    return Intake(case_dir=case_dir, evidence_apk=evidence_apk, work_apk=work_apk, sha256=sha256, md5=md5)


def _looks_like_apk(path: Path) -> bool:
    """APK juga file zip. Bedakan dari zip pembungkus dengan mencari AndroidManifest.xml."""
    try:
        with zipfile.ZipFile(path) as zf:
            return "AndroidManifest.xml" in zf.namelist()
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError):
        return False


def verify_input(case_dir: Path, evidence_apk: Path, expected_sha256: str) -> bool:
    """Hash ulang apk asli di akhir pipeline dan bandingkan dengan hash awal."""
    sha256, md5 = hash_file(evidence_apk)
    ok = sha256 == expected_sha256
    log_custody(case_dir, ACTOR, "verify_input", target=evidence_apk, sha256=sha256, md5=md5,
                note="OK: hash akhir sama dengan hash awal" if ok
                else f"MISMATCH: hash awal {expected_sha256} != hash akhir {sha256}")
    return ok


def hash_outputs(case_dir: Path, names: list[str] | None = None) -> dict[str, str]:
    """Hash setiap file output yang ada dan catat ke custody."""
    out = {}
    for name in names or OUTPUT_FILES:
        p = case_dir / name
        if p.is_file():
            entry = log_custody(case_dir, ACTOR, "hash_output", target=name)
            out[name] = entry["sha256"]
    return out
