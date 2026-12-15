"""Modul 4: Detect / YARA Generator (Peran A).

Membuat rules.yar (kontrak §4.6) dari indikator sampel, lalu MENGUJI rule-nya:
  1. Rule string  : string unik (C2, secret, dsb.) yang dicocokkan ke file DEX.
                    DEX di dalam APK terkompresi, jadi rule ini dijalankan ke DEX hasil
                    ekstrak (cara umum YARA untuk Android), bukan ke file APK mentah.
  2. Rule hash    : SHA-256 file APK, match persis ke sampel.

Hasil uji dicatat di bagian atas rules.yar dan di custody log.

Pakai rule ke APK lain:
    python -m modules.detect.yara_gen scan cases/<sha256>/rules.yar <file.apk> [...]
"""
from __future__ import annotations

import json
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from modules.collect import patterns as P
from modules.common.custody import log_custody

ACTOR = "yara_gen"
MAX_STRINGS = 10
DEX_MAGIC_COND = "uint32(0) == 0x0a786564"  # "dex\n"


def _load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def _yara_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _rule_name(package: str | None, sha256: str, suffix: str) -> str:
    base = re.sub(r"\W", "_", package or "unknown")[:60]
    return f"APK_{base}_{sha256[:8]}_{suffix}"


def dex_blobs(apk_path: Path) -> dict[str, bytes]:
    """Ambil semua file DEX (berdasarkan magic) dari APK."""
    out = {}
    try:
        with zipfile.ZipFile(apk_path) as zf:
            for info in zf.infolist():
                if info.is_dir() or info.file_size > 64 * 1024 * 1024:
                    continue
                try:
                    data = zf.read(info)
                except Exception:
                    continue
                if data[:4] == b"dex\n":
                    out[info.filename] = data
    except zipfile.BadZipFile:
        pass
    return out


def _candidates(static: dict, iocs: dict) -> list[tuple[str, str]]:
    """(string, alasan) berurutan dari yang paling khas untuk sampel ini."""
    cands: list[tuple[str, str]] = []
    for s in static.get("secrets", []):
        cands.append((s["value"], f"secret {s['type']}"))
    # paling khas dulu: risiko tinggi, lalu URL lengkap (unik per kampanye) sebelum IP dan domain
    type_order = {"url": 0, "ip": 1, "domain": 2}
    for ioc in sorted(iocs.get("iocs", []), key=lambda x: ({"high": 0, "medium": 1, "low": 2}[x["severity"]],
                                                           type_order.get(x["type"], 3))):
        if ioc["type"] in ("url", "domain", "ip"):
            host = P.host_of(ioc["value"]) if ioc["type"] == "url" else ioc["value"]
            if host and not P.is_well_known(host):
                cands.append((ioc["value"], f"{ioc['type']} ({ioc['severity']})"))
    for kind in ("urls", "domains", "ips"):
        for item in (static.get("network") or {}).get(kind, []):
            host = P.host_of(item["value"]) if kind == "urls" else item["value"]
            if host and not P.is_well_known(host):
                cands.append((item["value"], f"{kind[:-1]} statis"))
    pkg = static.get("package")
    if pkg:
        cands.append((f"L{pkg.replace('.', '/')}/", "package (class descriptor)"))
    seen, out = set(), []
    for s, why in cands:
        if s and s not in seen and s.isascii() and s.isprintable() and 4 <= len(s) <= 200:
            seen.add(s)
            out.append((s, why))
    return out


def payload_blobs(case_dir: Path) -> dict[str, bytes]:
    """Payload DEX yang di-dump saat runtime (dynamic/dropped/<sha256>.dex)."""
    from modules.collect.static_scanner import dex_members
    d = case_dir / "dynamic" / "dropped"
    out: dict[str, bytes] = {}
    for p in sorted(d.iterdir()) if d.is_dir() else []:
        for member, dex in dex_members(p.read_bytes()):
            out[f"dropped/{p.name}" + (f"!{member}" if member else "")] = dex
    return out


def generate(static: dict, iocs: dict, sha256: str, dex: dict[str, bytes],
             payloads: dict[str, bytes] | None = None) -> tuple[str, list[tuple[str, str]]]:
    """Buat teks rules.yar. Hanya string yang benar-benar ada di DEX yang dipakai."""
    payloads = payloads or {}
    blob = b"\n".join(dex.values())
    chosen = [(s, why) for s, why in _candidates(static, iocs) if s.encode() in blob][:MAX_STRINGS]
    pkg = static.get("package") or (iocs.get("sample") or {}).get("package")
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    rules = ['import "hash"', ""]

    def meta(desc: str) -> list[str]:
        return ["    meta:",
                '        author = "apk-triage-sandbox"',
                f'        date = "{date}"',
                f'        sample_sha256 = "{sha256}"',
                f'        package = "{_yara_escape(pkg or "-")}"',
                f'        description = "{_yara_escape(desc)}"']

    if chosen:
        cond = f"{DEX_MAGIC_COND} and " + ("2 of ($s*)" if len(chosen) >= 3 else "any of ($s*)")
        rules += [f"rule {_rule_name(pkg, sha256, 'dex_strings')}", "{",
                  *meta("String khas sampel di file DEX (jalankan ke classes*.dex hasil ekstrak APK)"),
                  "", "    strings:"]
        for i, (s, why) in enumerate(chosen):
            rules.append(f'        $s{i} = "{_yara_escape(s)}" ascii  // {why}')
        rules += ["", "    condition:", f"        {cond}", "}", ""]

    rules += [f"rule {_rule_name(pkg, sha256, 'apk_hash')}", "{",
              *meta("Match persis file APK berdasarkan SHA-256"),
              "", "    condition:", f'        hash.sha256(0, filesize) == "{sha256}"', "}", ""]

    # payload tersembunyi: string yang HANYA ada di payload (tidak terlihat di APK)
    pblob = b"\n".join(payloads.values())
    if pblob:
        pchosen = [(s, why) for s, why in _candidates(static, iocs)
                   if s.encode() in pblob and s.encode() not in blob][:MAX_STRINGS]
        if pchosen:
            cond = f"{DEX_MAGIC_COND} and " + ("2 of ($p*)" if len(pchosen) >= 3 else "any of ($p*)")
            rules += [f"rule {_rule_name(pkg, sha256, 'payload_strings')}", "{",
                      *meta("String khas payload yang didekripsi saat runtime (jalankan ke dump memori / DEX)"),
                      "", "    strings:"]
            for i, (s, why) in enumerate(pchosen):
                rules.append(f'        $p{i} = "{_yara_escape(s)}" ascii  // {why}')
            rules += ["", "    condition:", f"        {cond}", "}", ""]
            chosen = chosen + [(s, f"payload: {why}") for s, why in pchosen]
        # sha256 file dump (nama file = <sha256>.<ext>, member jar ditulis "<file>!classes.dex")
        hashes = sorted({name.rsplit("/", 1)[-1].split("!")[0].split(".")[0] for name in payloads})
        cond = " or\n        ".join(f'hash.sha256(0, filesize) == "{h}"' for h in hashes)
        rules += [f"rule {_rule_name(pkg, sha256, 'payload_hash')}", "{",
                  *meta("Match persis file payload (DEX/JAR) yang di-dump saat runtime"),
                  "", "    condition:", f"        {cond}", "}", ""]
    return "\n".join(rules), chosen


def test_rules(rules_text: str, apk_path: Path | None, dex: dict[str, bytes]) -> dict:
    """Compile rule lalu jalankan ke DEX dan ke file APK sampel."""
    try:
        import yara  # type: ignore
    except ImportError:
        return {"compiled": None, "message": "yara-python tidak terpasang, rule tidak diuji"}
    try:
        compiled = yara.compile(source=rules_text)
    except Exception as exc:
        return {"compiled": False, "message": f"gagal compile: {exc}"}
    result = {"compiled": True, "dex_matches": {}, "apk_matches": []}
    for name, data in dex.items():
        hits = [m.rule for m in compiled.match(data=data)]
        if hits:
            result["dex_matches"][name] = hits
    if apk_path and apk_path.is_file():
        result["apk_matches"] = [m.rule for m in compiled.match(filepath=str(apk_path))]
    return result


def run(case_dir: Path, apk_path: Path | None = None) -> Path:
    """Buat `case_dir/rules.yar` dan uji bahwa rule match ke sampel."""
    case_dir = Path(case_dir)
    apk_path = Path(apk_path) if apk_path else case_dir / "work" / "sample.apk"
    static = _load_json(case_dir / "static.json") or {}
    iocs = _load_json(case_dir / "iocs.json") or {}
    sha256 = (static.get("sample") or {}).get("sha256") or (iocs.get("sample") or {}).get("sha256") or case_dir.name

    dex = dex_blobs(apk_path) if apk_path.is_file() else {}
    payloads = payload_blobs(case_dir)
    text, chosen = generate(static, iocs, sha256, dex, payloads)
    test = test_rules(text, apk_path, {**dex, **payloads})

    if test.get("compiled"):
        dex_hit = ", ".join(sorted(test["dex_matches"])) or "TIDAK ADA"
        header = [f"// Diuji otomatis: compile OK; rule string match ke DEX: {dex_hit}; "
                  f"rule hash match ke APK: {'ya' if test['apk_matches'] else 'tidak'}"]
    else:
        header = [f"// Tidak diuji: {test.get('message')}"]
    if not chosen:
        header.append("// Tidak ada string khas yang ditemukan di DEX; hanya rule hash yang dibuat.")
    out = case_dir / "rules.yar"
    out.write_text("\n".join(header) + "\n" + text, encoding="utf-8")

    log_custody(case_dir, ACTOR, "build_yara", target="rules.yar",
                note=f"{len(chosen)} string dipilih; " + header[0].lstrip("/ "))
    return out


def _scan_cli(rules_path: str, targets: list[str]) -> int:
    import yara  # type: ignore
    compiled = yara.compile(filepath=rules_path)
    for t in targets:
        p = Path(t)
        hits = {m.rule for m in compiled.match(filepath=str(p))}
        for name, data in dex_blobs(p).items():
            hits |= {f"{m.rule} ({name})" for m in compiled.match(data=data)}
        print(f"{p.name}: {', '.join(sorted(hits)) or 'tidak match'}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "scan":
        sys.exit(_scan_cli(sys.argv[2], sys.argv[3:]))
    print("Pemakaian: python -m modules.detect.yara_gen scan <rules.yar> <file.apk> [...]")
    sys.exit(1)
