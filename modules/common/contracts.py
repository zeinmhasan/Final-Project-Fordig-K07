"""Validator kontrak data antar-modul (PEMBAGIAN_TUGAS.md §4).

Pakai ini untuk mengecek apakah output modulmu sudah sesuai format SEBELUM
di-push, supaya saat integrasi semua modul langsung nyambung.

    python -m modules.common.contracts cases/<sha256>          # cek semua file di folder case
    python -m modules.common.contracts cases/<sha256>/static.json   # cek satu file

Tidak butuh library tambahan. Kalau yara-python terpasang, rules.yar juga dicompile.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Callable

ISO_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX32 = re.compile(r"^[0-9a-f]{32}$")

HOOK_CATEGORIES = {"network", "dns", "file", "sms", "contacts", "device_id", "location",
                   "crypto", "prefs", "exec", "reflection", "dex_load"}
IOC_TYPES = {"domain", "ip", "url", "hash", "permission", "string", "secret", "certificate"}
IOC_SOURCES = {"static", "dynamic"}
SEVERITIES = {"low", "medium", "high"}

Errors = list[str]


# ---------------------------------------------------------------- helpers
def _need(d: dict, key: str, types, where: str, errs: Errors) -> bool:
    if not isinstance(d, dict) or key not in d:
        errs.append(f"{where}: field '{key}' tidak ada")
        return False
    if not isinstance(d[key], types):
        errs.append(f"{where}.{key}: tipe salah ({type(d[key]).__name__})")
        return False
    return True


def _ts(d: dict, key: str, where: str, errs: Errors) -> None:
    if _need(d, key, str, where, errs) and not ISO_UTC.match(d[key]):
        errs.append(f"{where}.{key}: '{d[key]}' bukan UTC ISO-8601 (contoh 2026-12-11T08:30:00Z)")


def _hex(d: dict, key: str, pattern: re.Pattern, where: str, errs: Errors, nullable=False) -> None:
    if nullable and d.get(key) is None:
        return
    if _need(d, key, str, where, errs) and not pattern.match(d[key]):
        errs.append(f"{where}.{key}: bukan hash hex huruf kecil yang valid")


def _evidence_list(d: dict, where: str, errs: Errors) -> None:
    if _need(d, "evidence", list, where, errs):
        if not d["evidence"]:
            errs.append(f"{where}.evidence: kosong, setiap temuan WAJIB punya bukti")
        elif not all(isinstance(x, str) and x for x in d["evidence"]):
            errs.append(f"{where}.evidence: isinya harus string tidak kosong")


# ---------------------------------------------------------------- per format
def validate_custody_entry(e: dict, where: str = "custody") -> Errors:
    errs: Errors = []
    _ts(e, "ts_utc", where, errs)
    _need(e, "actor", str, where, errs)
    _need(e, "action", str, where, errs)
    _hex(e, "sha256", HEX64, where, errs, nullable=True)
    _hex(e, "md5", HEX32, where, errs, nullable=True)
    _hex(e, "prev_entry_sha256", HEX64, where, errs)
    return errs


def validate_static(d: dict) -> Errors:
    errs: Errors = []
    w = "static"
    if _need(d, "sample", dict, w, errs):
        _need(d["sample"], "file_name", str, f"{w}.sample", errs)
        _hex(d["sample"], "sha256", HEX64, f"{w}.sample", errs)
    _need(d, "package", str, w, errs)
    if _need(d, "permissions", list, w, errs):
        for i, p in enumerate(d["permissions"]):
            _need(p, "name", str, f"{w}.permissions[{i}]", errs)
            _need(p, "dangerous", bool, f"{w}.permissions[{i}]", errs)
    if _need(d, "components", dict, w, errs):
        for k in ("activities", "services", "receivers", "providers"):
            _need(d["components"], k, list, f"{w}.components", errs)
    if _need(d, "network", dict, w, errs):
        for k in ("urls", "domains", "ips"):
            if _need(d["network"], k, list, f"{w}.network", errs):
                for i, item in enumerate(d["network"][k]):
                    _need(item, "value", str, f"{w}.network.{k}[{i}]", errs)
                    _need(item, "evidence", str, f"{w}.network.{k}[{i}]", errs)
    if _need(d, "secrets", list, w, errs):
        for i, s in enumerate(d["secrets"]):
            for k in ("type", "value", "evidence"):
                _need(s, k, str, f"{w}.secrets[{i}]", errs)
    _ts(d, "generated_at_utc", w, errs)
    return errs


def validate_hook_event(e: dict, where: str = "hooks") -> Errors:
    errs: Errors = []
    _ts(e, "ts_utc", where, errs)
    if _need(e, "category", str, where, errs) and e["category"] not in HOOK_CATEGORIES:
        errs.append(f"{where}.category: '{e['category']}' tidak dikenal, pilih dari {sorted(HOOK_CATEGORIES)}")
    _need(e, "api", str, where, errs)
    _need(e, "args", dict, where, errs)
    return errs


def validate_dns_event(e: dict, where: str = "dns") -> Errors:
    errs: Errors = []
    _ts(e, "ts_utc", where, errs)
    _need(e, "query", str, where, errs)
    _need(e, "answered_ip", str, where, errs)
    return errs


def validate_har(d: dict) -> Errors:
    errs: Errors = []
    if not _need(d, "log", dict, "har", errs):
        return errs
    if _need(d["log"], "entries", list, "har.log", errs):
        for i, ent in enumerate(d["log"]["entries"]):
            w = f"har.log.entries[{i}]"
            _need(ent, "startedDateTime", str, w, errs)
            if _need(ent, "request", dict, w, errs):
                _need(ent["request"], "method", str, f"{w}.request", errs)
                _need(ent["request"], "url", str, f"{w}.request", errs)
    return errs


def validate_iocs(d: dict) -> Errors:
    errs: Errors = []
    w = "iocs"
    if _need(d, "sample", dict, w, errs):
        _hex(d["sample"], "sha256", HEX64, f"{w}.sample", errs)
    if _need(d, "iocs", list, w, errs):
        for i, ioc in enumerate(d["iocs"]):
            wi = f"{w}.iocs[{i}]"
            if _need(ioc, "type", str, wi, errs) and ioc["type"] not in IOC_TYPES:
                errs.append(f"{wi}.type: '{ioc['type']}' tidak dikenal, pilih dari {sorted(IOC_TYPES)}")
            _need(ioc, "value", str, wi, errs)
            if _need(ioc, "source", list, wi, errs) and not set(ioc["source"]) <= IOC_SOURCES:
                errs.append(f"{wi}.source: hanya boleh {sorted(IOC_SOURCES)}")
            if _need(ioc, "severity", str, wi, errs) and ioc["severity"] not in SEVERITIES:
                errs.append(f"{wi}.severity: pilih dari {sorted(SEVERITIES)}")
            _evidence_list(ioc, wi, errs)
            _need(ioc, "reason", str, wi, errs)
    if _need(d, "behaviours", list, w, errs):
        for i, b in enumerate(d["behaviours"]):
            wb = f"{w}.behaviours[{i}]"
            _need(b, "name", str, wb, errs)
            if _need(b, "severity", str, wb, errs) and b["severity"] not in SEVERITIES:
                errs.append(f"{wb}.severity: pilih dari {sorted(SEVERITIES)}")
            _evidence_list(b, wb, errs)
    _ts(d, "generated_at_utc", w, errs)
    return errs


def validate_yara_text(text: str) -> Errors:
    errs: Errors = []
    if not re.search(r"^\s*(private\s+|global\s+)*rule\s+\w+", text, re.MULTILINE):
        errs.append("rules.yar: tidak ada satu pun 'rule'")
    if "meta:" not in text:
        errs.append("rules.yar: rule wajib punya bagian meta (author, date, sample_sha256, description)")
    try:
        import yara  # type: ignore
    except ImportError:
        return errs
    try:
        yara.compile(source=text)
    except Exception as exc:  # yara.SyntaxError dsb.
        errs.append(f"rules.yar: gagal compile: {exc}")
    return errs


# ---------------------------------------------------------------- file level
def _load_json(path: Path, validator: Callable[[dict], Errors]) -> Errors:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return [f"{path.name}: bukan JSON valid ({exc})"]
    return validator(data)


def _load_jsonl(path: Path, validator: Callable[[dict, str], Errors]) -> Errors:
    errs: Errors = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            errs.append(f"{path.name}:{n}: bukan JSON valid")
            continue
        errs.extend(validator(obj, f"{path.name}:{n}"))
    return errs


FILE_VALIDATORS: dict[str, Callable[[Path], Errors]] = {
    "custody.jsonl": lambda p: _load_jsonl(p, validate_custody_entry),
    "static.json": lambda p: _load_json(p, validate_static),
    "hooks.log": lambda p: _load_jsonl(p, validate_hook_event),
    "dns.log": lambda p: _load_jsonl(p, validate_dns_event),
    "flows.har": lambda p: _load_json(p, validate_har),
    "iocs.json": lambda p: _load_json(p, validate_iocs),
    "rules.yar": lambda p: validate_yara_text(p.read_text(encoding="utf-8")),
}


def validate_file(path: str | Path) -> Errors:
    path = Path(path)
    fn = FILE_VALIDATORS.get(path.name)
    if fn is None:
        return [f"{path.name}: tidak ada validator untuk nama file ini ({sorted(FILE_VALIDATORS)})"]
    return fn(path)


def validate_case_dir(case_dir: str | Path) -> dict[str, Errors | None]:
    """Kembalikan {nama_file: daftar_error}. Nilai None berarti file belum ada."""
    case_dir = Path(case_dir)
    out: dict[str, Errors | None] = {}
    for name in FILE_VALIDATORS:
        p = case_dir / name
        out[name] = validate_file(p) if p.is_file() else None
    return out


def _main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("Pemakaian: python -m modules.common.contracts <case_dir | file>")
        return 1
    target = Path(argv[0])
    results = validate_case_dir(target) if target.is_dir() else {target.name: validate_file(target)}
    bad = 0
    for name, errs in results.items():
        if errs is None:
            print(f"  -   {name}: belum ada")
        elif errs:
            bad += 1
            print(f"  X   {name}: {len(errs)} masalah")
            for e in errs:
                print(f"        - {e}")
        else:
            print(f"  OK  {name}")
    return 2 if bad else 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
