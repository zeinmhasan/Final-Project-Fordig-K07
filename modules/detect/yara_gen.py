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


def _read_dex_blobs(apk_path: Path | None) -> list[bytes]:
    if apk_path is None or not apk_path.is_file() or not zipfile.is_zipfile(apk_path):
        return []
    blobs: list[bytes] = []
    with zipfile.ZipFile(apk_path, "r") as zf:
        for name in zf.namelist():
            if name.endswith(".dex") and "/" not in name:
                try:
                    blobs.append(zf.read(name))
                except Exception:
                    pass
    return blobs


def _collect_candidate_strings(
    static_data: dict[str, Any],
    iocs_data: dict[str, Any],
    dex_blobs: list[bytes],
) -> list[str]:
    candidates: list[str] = []

    # 1. Prioritaskan indikator unik dari iocs.json (secret, url, domain, ip)
    for item in iocs_data.get("iocs") or []:
        if not isinstance(item, dict):
            continue
        if item.get("attribution") == "background":
            continue
        itype = item.get("type")
        val = str(item.get("value") or "").strip()
        if itype in ("secret", "url", "domain", "ip") and len(val) >= 6:
            candidates.append(val)

    # 2. Tambahkan descriptor Dalvik (format slash) dari package & komponen khas aplikasi
    pkg = str(static_data.get("package") or "").strip()
    if pkg and len(pkg) >= 6:
        candidates.append(pkg.replace(".", "/"))
        candidates.append(pkg)

    components = static_data.get("components") if isinstance(static_data.get("components"), dict) else {}
    for comp_key in ("activities", "services", "receivers"):
        for comp_name in components.get(comp_key) or []:
            cname = str(comp_name).strip()
            if cname.startswith(("androidx.", "android.", "com.google.")):
                continue
            if len(cname) >= 8:
                candidates.append(cname.replace(".", "/"))

    # Deduplikasi sambil menjaga urutan
    ordered: list[str] = []
    for c in candidates:
        if c not in ordered and len(c) <= 160:
            ordered.append(c)

    # 3. Jika file DEX tersedia, pilih string yang benar-benar ada di dalam bytecode DEX
    if dex_blobs:
        in_dex = [
            c for c in ordered
            if any(c.encode("utf-8") in blob for blob in dex_blobs)
        ]
        if in_dex:
            return in_dex[:10]

    return ordered[:10]


def _verify_rules_against_sample(yar_text: str, apk_path: Path | None, dex_blobs: list[bytes]) -> str:
    """Compile YARA rule dan uji match ke file APK (hash) maupun DEX ekstrak (strings)."""
    if yara is None:
        return "yara-python tidak terpasang; lewati verifikasi compile"

    compiled = yara.compile(source=yar_text)
    if apk_path is None or not apk_path.is_file():
        return "rule valid (compile OK); file APK tidak tersedia untuk uji match"

    apk_bytes = apk_path.read_bytes()
    apk_matches = [m.rule for m in compiled.match(data=apk_bytes)]

    dex_matches: list[str] = []
    for dex_data in dex_blobs:
        for m in compiled.match(data=dex_data):
            if m.rule not in dex_matches:
                dex_matches.append(m.rule)

    return f"compile OK; match APK={apk_matches}, match DEX={dex_matches}"


def run(case_dir: Path) -> Path:
    """Buat `case_dir/rules.yar` dan uji bahwa rule match ke sampel."""
    case_dir = Path(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)

    static_data = _load_json(case_dir / "static.json")
    iocs_data = _load_json(case_dir / "iocs.json")

    sample_info = iocs_data.get("sample") if isinstance(iocs_data.get("sample"), dict) else {}
    if not sample_info and isinstance(static_data.get("sample"), dict):
        sample_info = static_data["sample"]

    sha256 = str(sample_info.get("sha256") or "0" * 64)
    package = str(sample_info.get("package") or static_data.get("package") or "unknown.package")
    rule_prefix = _sanitize_rule_name(package.split(".")[-1] + "_" + sha256[:8])
    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    work_apk = case_dir / "work" / "sample.apk"
    ev_apk = case_dir / "evidence" / f"{sha256}.apk"
    target_apk = work_apk if work_apk.is_file() else (ev_apk if ev_apk.is_file() else None)
    dex_blobs = _read_dex_blobs(target_apk)

    strings_list = _collect_candidate_strings(static_data, iocs_data, dex_blobs)
    if not strings_list:
        strings_list = [package if package != "unknown.package" else "AndroidManifest.xml"]

    string_lines = []
    for idx, s in enumerate(strings_list, start=1):
        escaped = _escape_yara_str(s)
        string_lines.append(f'        $s{idx} = "{escaped}" ascii wide')

    threshold = "2 of them" if len(strings_list) >= 3 else "any of them"

    yar_blocks = [
        'import "hash"\n',
        f"rule {rule_prefix}_Indicators",
        "{",
        "    meta:",
        '        author = "apk-triage-sandbox"',
        f'        date = "{today_utc}"',
        f'        sample_sha256 = "{_escape_yara_str(sha256)}"',
        f'        description = "Deteksi string dan indikator unik pada DEX/resource untuk {_escape_yara_str(package)}"',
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

    verify_note = _verify_rules_against_sample(yar_text, target_apk, dex_blobs)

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