from __future__ import annotations

import json
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from modules.common.custody import log_custody

try:
    import yara  # type: ignore
except ImportError:
    yara = None  # type: ignore

_RE_PRINTABLE = re.compile(rb"[\x20-\x7e]{8,120}")

_IGNORED_DEX_PREFIXES = (
    "Ljava/", "Ljavax/", "Landroid/", "Landroidx/", "Ldalvik/",
    "Lkotlin/", "Lkotlinx/", "Lcom/google/", "Lorg/apache/",
    "Lorg/json/", "Lorg/w3c/", "Lorg/xml/", "Lsun/", "Llibcore/",
    "java.", "javax.", "android.", "androidx.", "kotlin.", "kotlinx.",
    "com.google.", "org.apache.", "org.json.",
)

_GENERIC_DEX_NOISE = {
    "AndroidManifest.xml", "resources.arsc", "classes.dex", "META-INF/MANIFEST.MF",
    "UTF-8", "ISO-8859-1", "US-ASCII", "application/json", "application/octet-stream",
    "text/plain", "text/html", "Content-Type", "User-Agent", "Authorization",
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS",
}


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _sanitize_rule_name(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw)
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    if not cleaned:
        cleaned = "Sample"
    if cleaned[0].isdigit():
        cleaned = f"Apk_{cleaned}"
    return cleaned[:48]


def _escape_yara_str(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")


def _read_dex_blobs_from_zip(zip_path: Path | None) -> list[bytes]:
    if zip_path is None or not zip_path.is_file() or not zipfile.is_zipfile(zip_path):
        return []
    blobs: list[bytes] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        for name in zf.namelist():
            if name.endswith(".dex") and "/" not in name:
                try:
                    blobs.append(zf.read(name))
                except Exception:
                    pass
    return blobs


def _read_dropped_payload_blobs(case_dir: Path) -> list[tuple[str, bytes]]:
    """Baca payload hasil dump runtime Peran B dari dynamic/worker.json -> dropped & dynamic/dropped/."""
    blobs: list[tuple[str, bytes]] = []
    seen_paths: set[Path] = set()
    candidate_paths: list[Path] = []

    worker_doc = _load_json(case_dir / "dynamic" / "worker.json")
    dropped_list = worker_doc.get("dropped") if isinstance(worker_doc.get("dropped"), list) else []
    for item in dropped_list:
        rel = ""
        if isinstance(item, str):
            rel = item
        elif isinstance(item, dict):
            rel = str(item.get("path") or item.get("file") or item.get("name") or "")
        if not rel:
            continue
        for base in (case_dir, case_dir / "dynamic", case_dir / "dynamic" / "dropped"):
            cand = (base / rel).resolve()
            if cand.is_file() and cand not in seen_paths:
                seen_paths.add(cand)
                candidate_paths.append(cand)
                break

    dropped_dir = case_dir / "dynamic" / "dropped"
    if dropped_dir.is_dir():
        for p in sorted(dropped_dir.iterdir()):
            rp = p.resolve()
            if p.is_file() and rp not in seen_paths:
                seen_paths.add(rp)
                candidate_paths.append(rp)

    for p in candidate_paths:
        if zipfile.is_zipfile(p):
            for idx, dblob in enumerate(_read_dex_blobs_from_zip(p)):
                blobs.append((f"{p.name}:dex[{idx}]", dblob))
        else:
            try:
                blobs.append((p.name, p.read_bytes()))
            except Exception:
                continue

    return blobs


def _extract_unique_strings_from_blobs(blobs: list[bytes], limit: int = 8) -> list[str]:
    """Ambil string unik non-framework langsung dari bytecode DEX/payload."""
    descriptors: list[str] = []
    general_strings: list[str] = []

    for blob in blobs:
        for m in _RE_PRINTABLE.finditer(blob):
            s = m.group(0).decode("ascii", errors="ignore").strip()
            if not s or len(s) < 8 or len(s) > 120:
                continue
            if s in _GENERIC_DEX_NOISE or s.startswith(_IGNORED_DEX_PREFIXES):
                continue
            if s.startswith("L") and s.endswith(";") and "/" in s and " " not in s:
                clean_desc = s[1:-1]
                if len(clean_desc) >= 8 and clean_desc not in descriptors:
                    descriptors.append(clean_desc)
                continue
            if len(set(s)) >= 5 and "  " not in s and not s.startswith(("res/", "lib/", "META-INF/")):
                if s not in general_strings:
                    general_strings.append(s)

    combined = descriptors[:limit]
    for gs in general_strings:
        if len(combined) >= limit:
            break
        if gs not in combined:
            combined.append(gs)
    return combined[:limit]


def _collect_candidate_strings(
    static_data: dict[str, Any],
    iocs_data: dict[str, Any],
    dex_blobs: list[bytes],
    dropped_blobs: list[tuple[str, bytes]],
) -> list[str]:
    all_target_blobs = list(dex_blobs) + [b for _, b in dropped_blobs]
    selected: list[str] = []

    for item in iocs_data.get("iocs") or []:
        if not isinstance(item, dict):
            continue
        if item.get("attribution") == "background":
            continue
        itype = item.get("type")
        val = str(item.get("value") or "").strip()
        if itype in ("secret", "url", "domain", "ip") and 6 <= len(val) <= 140:
            if not all_target_blobs or any(val.encode("utf-8") in b for b in all_target_blobs):
                if val not in selected:
                    selected.append(val)

    for s in _extract_unique_strings_from_blobs(dex_blobs, limit=8):
        if len(selected) >= 8:
            break
        if s not in selected:
            selected.append(s)

    if dropped_blobs:
        for s in _extract_unique_strings_from_blobs([b for _, b in dropped_blobs], limit=6):
            if len(selected) >= 12:
                break
            if s not in selected:
                selected.append(s)

    if not selected:
        pkg = str(static_data.get("package") or "").strip()
        if pkg:
            selected.append(pkg.replace(".", "/"))
            selected.append(pkg)

    return selected[:12]


def _verify_rules_against_sample(
    yar_text: str,
    apk_path: Path | None,
    dex_blobs: list[bytes],
    dropped_blobs: list[tuple[str, bytes]],
) -> str:
    if yara is None:
        return "yara-python tidak terpasang; lewati verifikasi compile"

    compiled = yara.compile(source=yar_text)
    if apk_path is None or not apk_path.is_file():
        return "rule valid (compile OK); file APK tidak tersedia untuk uji match"

    apk_matches = [m.rule for m in compiled.match(data=apk_path.read_bytes())]

    dex_matches: list[str] = []
    for dex_data in dex_blobs:
        for m in compiled.match(data=dex_data):
            if m.rule not in dex_matches:
                dex_matches.append(m.rule)

    dropped_matches: list[str] = []
    for _, ddata in dropped_blobs:
        for m in compiled.match(data=ddata):
            if m.rule not in dropped_matches:
                dropped_matches.append(m.rule)

    extra = f", match dropped={dropped_matches}" if dropped_blobs else ""
    return f"compile OK; match APK={apk_matches}, match DEX={dex_matches}{extra}"


def run(case_dir: Path) -> Path:
    """Buat `case_dir/rules.yar` dari string DEX & dropped payload, lalu verifikasi kecocokannya."""
    case_dir = Path(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)

    static_data = _load_json(case_dir / "static.json")
    iocs_data = _load_json(case_dir / "iocs.json")

    sample_info = iocs_data.get("sample") if isinstance(iocs_data.get("sample"), dict) else {}
    if not sample_info and isinstance(static_data.get("sample"), dict):
        sample_info = static_data["sample"]

    sha256 = str(sample_info.get("sha256") or case_dir.name)
    package = str(sample_info.get("package") or static_data.get("package") or "unknown_package")
    pkg_token = package.split(".")[-1] if "." in package else package
    rule_prefix = _sanitize_rule_name(f"{pkg_token}_{sha256[:8]}")
    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    work_apk = case_dir / "work" / "sample.apk"
    ev_apk = case_dir / "evidence" / f"{sha256}.apk"
    target_apk = work_apk if work_apk.is_file() else (ev_apk if ev_apk.is_file() else None)

    dex_blobs = _read_dex_blobs_from_zip(target_apk)
    dropped_blobs = _read_dropped_payload_blobs(case_dir)

    strings_list = _collect_candidate_strings(static_data, iocs_data, dex_blobs, dropped_blobs)
    if not strings_list:
        strings_list = [package if package != "unknown_package" else "AndroidManifest.xml"]

    string_lines = [
        f'        $s{idx} = "{_escape_yara_str(s)}" ascii wide'
        for idx, s in enumerate(strings_list, start=1)
    ]

    threshold = "2 of them" if len(strings_list) >= 3 else "any of them"

    yar_blocks = [
        'import "hash"\n',
        f"rule {rule_prefix}_Indicators",
        "{",
        "    meta:",
        '        author = "apk-triage-sandbox"',
        f'        date = "{today_utc}"',
        f'        sample_sha256 = "{_escape_yara_str(sha256)}"',
        f'        description = "Deteksi string unik pada DEX / unpacked payload untuk {_escape_yara_str(package)}"',
        "",
        "    strings:",
        *string_lines,
        "",
        "    condition:",
        f"        {threshold}",
        "}\n",
        f"rule {rule_prefix}_ExactHash",
        "{",
        "    meta:",
        '        author = "apk-triage-sandbox"',
        f'        date = "{today_utc}"',
        f'        sample_sha256 = "{_escape_yara_str(sha256)}"',
        f'        description = "Deteksi persis berdasarkan SHA-256 sampel {_escape_yara_str(package)}"',
        "",
        "    condition:",
        f'        hash.sha256(0, filesize) == "{_escape_yara_str(sha256)}"',
        "}",
    ]
    yar_text = "\n".join(yar_blocks) + "\n"

    verify_note = _verify_rules_against_sample(yar_text, target_apk, dex_blobs, dropped_blobs)

    out_path = case_dir / "rules.yar"
    out_path.write_text(yar_text, encoding="utf-8")

    log_custody(
        case_dir,
        actor="yara_gen",
        action="build_yara",
        target="rules.yar",
        note=f"YARA rule dibuat ({len(strings_list)} strings): {verify_note}",
    )
    return out_path