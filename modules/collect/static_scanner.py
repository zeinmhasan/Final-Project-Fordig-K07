from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import zipfile
from datetime import timezone
from pathlib import Path
from urllib.parse import urlparse

from modules.common.custody import hash_file, log_custody, utc_now

try:
    from loguru import logger
    logger.remove()
except ImportError:
    pass

try:
    from androguard.core.apk import APK
    from androguard.core.dex import DEX
except ImportError:  # fallback untuk androguard 3.x
    from androguard.core.bytecodes.apk import APK  # type: ignore
    from androguard.core.bytecodes.dvm import DalvikVMFormat as DEX  # type: ignore


# Daftar Android dangerous / high-risk permissions
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_MMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.REQUEST_DELETE_PACKAGES",
    "android.permission.PACKAGE_USAGE_STATS",
    "android.permission.WRITE_SETTINGS",
    "android.permission.RECEIVE_BOOT_COMPLETED",
}

# Domain bawaan framework/SDK/compiler yang menjadi noise jika dilaporkan sebagai IOC
DOMAIN_ALLOWLIST = {
    "android.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "googlesyndication.com",
    "googletagmanager.com",
    "google-analytics.com",
    "goo.gle",
    "jetbrains.com",
    "kotlinlang.org",
    "w3.org",
    "xmlpull.org",
    "apache.org",
    "github.com",
    "example.com",
    "localhost",
}

# Konstanta/simbol Kotlin & Jetpack Compose yang menyerupai nama domain
NOISE_SYMBOL_STRINGS = {
    "dispatchers.io",
    "kotlinx.coroutines.io",
    "filled.info",
    "outlined.info",
    "rounded.info",
    "sharp.info",
    "twotone.info",
}

NOISE_SYMBOL_PREFIXES = (
    "android.",
    "androidx.",
    "java.",
    "javax.",
    "kotlin.",
    "kotlinx.",
    "dalvik.",
    "com.android.",
    "com.google.",
    "org.jetbrains.",
    "lineheightstyle.",
)

# Folder library pihak ketiga yang tidak relevan untuk pemindaian resource/asset
NOISE_PATH_PREFIXES = (
    "META-INF/",
    "kotlin/",
    "kotlinx/",
    "org/bouncycastle/",
    "okhttp3/",
    "androidx/",
    "android/support/",
    "com/google/android/",
)

# Regex indikator jaringan & secret
RE_EMAIL = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
RE_URL = re.compile(r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,}")
RE_IP = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
RE_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|co|xyz|top|online|site|club|vip|info|biz|me|cc|ru|cn|tk|pw|su|in|id|php|app|dev)\b",
    re.IGNORECASE,
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("telegram_bot_token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("firebase_url", re.compile(r"https://[a-z0-9-]+\.firebaseio\.com\b", re.IGNORECASE)),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
]


def _safe_call(fn, default=None):
    """Jalankan getter androguard dengan aman terhadap manifest yang sengaja dirusak."""
    try:
        val = fn()
        return default if val is None else val
    except Exception:
        return default


def _is_noise_domain(domain: str) -> bool:
    d = domain.lower().strip(".")
    if not d or "." not in d:
        return True
    if d in NOISE_SYMBOL_STRINGS or d.startswith(NOISE_SYMBOL_PREFIXES):
        return True
    for allowed in DOMAIN_ALLOWLIST:
        if d == allowed or d.endswith("." + allowed):
            return True
    return False


def _is_valid_public_or_target_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # Abaikan IP loopback/unspecified/broadcast & angka versi kecil
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return False
    if ip_str.startswith("0.") or ip_str.endswith(".0"):
        return False
    return True


def _extract_certificate(apk: APK) -> dict[str, str]:
    empty = {"subject": "", "issuer": "", "sha256": "", "valid_from": "", "valid_to": ""}
    try:
        certs = apk.get_certificates()
        if not certs:
            return empty
        cert = certs[0]
        raw_der = cert.dump()
        sha256 = hashlib.sha256(raw_der).hexdigest()
        subject = getattr(cert.subject, "human_friendly", str(cert.subject))
        issuer = getattr(cert.issuer, "human_friendly", str(cert.issuer))
        validity = cert["tbs_certificate"]["validity"]
        not_before = validity["not_before"].native.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        not_after = validity["not_after"].native.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "subject": subject,
            "issuer": issuer,
            "sha256": sha256,
            "valid_from": not_before,
            "valid_to": not_after,
        }
    except Exception:
        return empty


def _scan_strings_for_indicators(
    strings: list[str],
    evidence_name: str,
    urls_seen: dict[str, str],
    domains_seen: dict[str, str],
    ips_seen: dict[str, str],
    secrets_seen: dict[tuple[str, str], str],
) -> None:
    for s in strings:
        if not s or len(s) < 4:
            continue

        # 1. Ekstrak URL
        for m in RE_URL.findall(s):
            url_clean = m.rstrip(".,;\"')]>}")
            parsed = urlparse(url_clean)
            host = (parsed.hostname or "").lower()
            if host and not _is_noise_domain(host):
                urls_seen.setdefault(url_clean, evidence_name)
                if RE_IP.fullmatch(host):
                    if _is_valid_public_or_target_ip(host):
                        ips_seen.setdefault(host, evidence_name)
                else:
                    domains_seen.setdefault(host, evidence_name)

        # 2. Ekstrak domain berdiri sendiri (abaikan yang sudah tercatat dari URL)
        s_without_emails = RE_EMAIL.sub(" ", s)
        for m in RE_DOMAIN.findall(s_without_emails):
            dom = m.lower().strip(".")
            if not _is_noise_domain(dom):
                domains_seen.setdefault(dom, evidence_name)

        # 3. Ekstrak alamat IP
        for m in RE_IP.findall(s):
            if _is_valid_public_or_target_ip(m):
                ips_seen.setdefault(m, evidence_name)

        # 4. Ekstrak hardcoded secrets
        for secret_type, pattern in SECRET_PATTERNS:
            for m in pattern.findall(s):
                secrets_seen.setdefault((secret_type, m), evidence_name)


def run(apk_path: Path, case_dir: Path) -> Path:
    apk_path = Path(apk_path)
    case_dir = Path(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)

    sha256, _ = hash_file(apk_path)
    size_bytes = apk_path.stat().st_size

    apk = APK(str(apk_path))

    package = str(_safe_call(apk.get_package, ""))
    version_name = str(_safe_call(apk.get_androidversion_name, ""))

    raw_vcode = _safe_call(apk.get_androidversion_code, 0)
    try:
        version_code = int(raw_vcode)
    except (ValueError, TypeError):
        version_code = 0

    raw_min_sdk = _safe_call(apk.get_min_sdk_version, None)
    min_sdk = int(raw_min_sdk) if str(raw_min_sdk).isdigit() else None

    raw_target_sdk = _safe_call(apk.get_target_sdk_version, None)
    target_sdk = int(raw_target_sdk) if str(raw_target_sdk).isdigit() else None

    main_activity = str(_safe_call(apk.get_main_activity, ""))

    raw_perms = _safe_call(apk.get_permissions, []) or []
    permissions = [
        {"name": p, "dangerous": (p in DANGEROUS_PERMISSIONS or "ACCESSIBILITY" in p)}
        for p in sorted(set(raw_perms))
    ]

    components = {
        "activities": sorted(set(_safe_call(apk.get_activities, []) or [])),
        "services": sorted(set(_safe_call(apk.get_services, []) or [])),
        "receivers": sorted(set(_safe_call(apk.get_receivers, []) or [])),
        "providers": sorted(set(_safe_call(apk.get_providers, []) or [])),
    }

    urls_seen: dict[str, str] = {}
    domains_seen: dict[str, str] = {}
    ips_seen: dict[str, str] = {}
    secrets_seen: dict[tuple[str, str], str] = {}
    native_libs: list[str] = []

    with zipfile.ZipFile(apk_path, "r") as zf:
        for entry_name in zf.namelist():
            if entry_name.endswith("/"):
                continue

            # Catat native libraries
            if entry_name.startswith("lib/") and entry_name.endswith(".so"):
                native_libs.append(entry_name)
                continue

            # Pindai semua file DEX (classes.dex, classes2.dex, dst.)
            if entry_name.endswith(".dex") and "/" not in entry_name:
                try:
                    dex_bytes = zf.read(entry_name)
                    dex_obj = DEX(dex_bytes)
                    dex_strings = [str(s) for s in dex_obj.get_strings()]
                    _scan_strings_for_indicators(
                        dex_strings, entry_name, urls_seen, domains_seen, ips_seen, secrets_seen
                    )
                except Exception:
                    pass
                continue

            # Pindai res/ dan assets/ abaikan noise library & sertifikat DER
            if entry_name.startswith(("res/", "assets/")) and not entry_name.startswith(NOISE_PATH_PREFIXES):
                if entry_name.lower().endswith((".png", ".jpg", ".jpeg", ".webp", ".gif", ".ogg", ".mp3", ".ttf")):
                    continue
                try:
                    data = zf.read(entry_name)
                    # Abaikan file sertifikat biner DER
                    if data.startswith(b"\x30\x82"):
                        continue
                    extracted_chunks = [
                        chunk.decode("utf-8", errors="ignore")
                        for chunk in re.findall(rb"[\x20-\x7e]{6,}", data)
                    ]
                    _scan_strings_for_indicators(
                        extracted_chunks, entry_name, urls_seen, domains_seen, ips_seen, secrets_seen
                    )
                except Exception:
                    pass

    result = {
        "sample": {
            "file_name": apk_path.name,
            "sha256": sha256,
            "size_bytes": size_bytes,
        },
        "package": package,
        "version_name": version_name,
        "version_code": version_code,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "main_activity": main_activity,
        "permissions": permissions,
        "components": components,
        "network": {
            "urls": [{"value": v, "evidence": ev} for v, ev in urls_seen.items()],
            "domains": [{"value": v, "evidence": ev} for v, ev in domains_seen.items()],
            "ips": [{"value": v, "evidence": ev} for v, ev in ips_seen.items()],
        },
        "secrets": [
            {"type": stype, "value": sval, "evidence": ev}
            for (stype, sval), ev in secrets_seen.items()
        ],
        "certificate": _extract_certificate(apk),
        "native_libs": sorted(native_libs),
        "generated_at_utc": utc_now(),
    }

    out_path = case_dir / "static.json"
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    log_custody(
        case_dir,
        actor="static_scanner",
        action="static_scan",
        target="static.json",
        note=f"scan statis selesai: {len(permissions)} permission, {len(urls_seen)} URL, {len(secrets_seen)} secret",
    )
    return out_path