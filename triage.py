"""APK Triage Sandbox: orkestrator (Peran C).

Menjalankan seluruh alur dalam satu perintah:

    Protect(hash) -> Collect -> Extract -> Detect -> Protect(verify) -> Report -> Protect(hash output)

Contoh:
    python triage.py samples/sample.zip                      # zip MalwareBazaar, password "infected"
    python triage.py samples/app.apk --static-only           # tanpa sandbox dinamis
    python triage.py samples/app.apk --fixtures              # modul yang belum jadi diisi data contoh

Satu modul gagal TIDAK menghentikan modul lain. Status tiap langkah ditulis ke
cases/<sha256>/triage_summary.json dan dicatat di custody log.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import traceback
from pathlib import Path
from typing import Callable

from modules.collect import static_scanner
from modules.common.custody import log_custody, utc_now, verify_chain
from modules.detect import indicator_builder, yara_gen
from modules.extract import dynamic_runner
from modules.protect import hasher
from modules.report import report_builder

ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / "tests" / "fixtures"

# file contoh yang dipakai kalau sebuah modul belum diimplementasikan dan --fixtures aktif
FIXTURE_FILES = {
    "collect": ["static.json"],
    "extract": ["hooks.log", "flows.har", "dns.log"],
    "detect_iocs": ["iocs.json"],
    "detect_yara": ["rules.yar"],
    "report": [],
}


def _run_step(name: str, fn: Callable[[], object], case_dir: Path, use_fixtures: bool) -> dict:
    print(f"[*] {name} ...", flush=True)
    try:
        out = fn()
        print(f"    OK", flush=True)
        return {"status": "ok", "output": _as_str(out)}
    except NotImplementedError as exc:
        if use_fixtures and FIXTURE_FILES.get(name):
            copied = []
            for f in FIXTURE_FILES[name]:
                shutil.copyfile(FIXTURES / f, case_dir / f)
                copied.append(f)
            log_custody(case_dir, "triage", "note",
                        note=f"{name}: modul belum ada, diisi FIXTURE {copied} (BUKAN hasil analisis asli)")
            print(f"    FIXTURE ({exc})", flush=True)
            return {"status": "fixture", "output": copied, "message": str(exc)}
        print(f"    BELUM ADA ({exc})", flush=True)
        return {"status": "not_implemented", "message": str(exc)}
    except Exception as exc:  # satu modul gagal tidak boleh menghentikan pipeline
        tb = traceback.format_exc()
        log_custody(case_dir, "triage", "note", note=f"{name}: ERROR {type(exc).__name__}: {exc}")
        print(f"    ERROR {type(exc).__name__}: {exc}", flush=True)
        return {"status": "error", "message": f"{type(exc).__name__}: {exc}", "traceback": tb}


def _as_str(out):
    if isinstance(out, Path):
        return out.as_posix()
    if isinstance(out, (list, tuple)):
        return [_as_str(o) for o in out]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="APK Triage Sandbox")
    ap.add_argument("sample", help="file .apk atau .zip berisi apk")
    ap.add_argument("--password", default="infected", help="password zip (default: infected)")
    ap.add_argument("--out", default="cases", help="folder output (default: cases)")
    ap.add_argument("--static-only", action="store_true", help="lewati analisis dinamis (modul 3)")
    ap.add_argument("--fixtures", action="store_true",
                    help="isi modul yang belum diimplementasikan dengan data contoh (untuk pengembangan)")
    ap.add_argument("--no-pdf", action="store_true", help="jangan buat report.pdf (lebih cepat)")
    args = ap.parse_args(argv)

    started = utc_now()
    print(f"[*] protect: intake {args.sample}")
    intake = hasher.intake(args.sample, args.out, args.password)
    case_dir = intake.case_dir
    print(f"    case   : {case_dir}")
    print(f"    sha256 : {intake.sha256}")
    print(f"    md5    : {intake.md5}")

    steps: dict[str, dict] = {"protect_intake": {"status": "ok", "output": intake.evidence_apk.as_posix()}}

    steps["collect"] = _run_step(
        "collect", lambda: static_scanner.run(intake.work_apk, case_dir), case_dir, args.fixtures)

    if args.static_only:
        log_custody(case_dir, "triage", "note", note="extract: dilewati (--static-only)")
        steps["extract"] = {"status": "skipped", "message": "--static-only"}
        print("[*] extract ...\n    SKIPPED (--static-only)")
    else:
        static_path = case_dir / "static.json"
        steps["extract"] = _run_step(
            "extract",
            lambda: dynamic_runner.run(intake.work_apk, case_dir, static_path if static_path.is_file() else None),
            case_dir, args.fixtures)

    steps["detect_iocs"] = _run_step("detect_iocs", lambda: indicator_builder.run(case_dir), case_dir, args.fixtures)
    steps["detect_yara"] = _run_step("detect_yara", lambda: yara_gen.run(case_dir), case_dir, args.fixtures)

    # Bukti diverifikasi setelah semua modul analisis selesai (report tidak menyentuh apk),
    # supaya status integritas bisa ditampilkan di laporan.
    print("[*] protect: verify input")
    integrity_ok = hasher.verify_input(case_dir, intake.evidence_apk, intake.sha256)
    print(f"    {'OK' if integrity_ok else 'MISMATCH'}")

    # Summary ditulis sebelum report supaya report bisa menampilkan status tiap langkah
    summary = {
        "sample": {"input": str(args.sample), "sha256": intake.sha256, "md5": intake.md5,
                   "evidence": intake.evidence_apk.as_posix()},
        "started_utc": started,
        "options": {"static_only": args.static_only, "fixtures": args.fixtures},
        "steps": steps,
        "integrity": {"input_unchanged": integrity_ok},
    }
    summary_path = case_dir / "triage_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    steps["report"] = _run_step("report", lambda: report_builder.run(case_dir, pdf=not args.no_pdf),
                                case_dir, args.fixtures)

    print("[*] protect: hash output")
    output_hashes = hasher.hash_outputs(case_dir)
    chain = verify_chain(case_dir)

    summary.update({
        "finished_utc": utc_now(),
        "integrity": {"input_unchanged": integrity_ok, "output_sha256": output_hashes},
        "custody_chain": chain,
    })
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print("\n=== Ringkasan ===")
    for name, st in steps.items():
        print(f"  {name:<15} {st['status']}")
    print(f"  {'integritas':<15} {'OK (hash awal = hash akhir)' if integrity_ok else 'GAGAL: BUKTI BERUBAH'}")
    print(f"  {'custody chain':<15} {chain['message']}")
    print(f"\nOutput: {case_dir}")
    return 0 if integrity_ok and chain["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
