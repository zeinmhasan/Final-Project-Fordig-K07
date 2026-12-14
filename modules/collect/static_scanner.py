"""Modul 1: Collect / Static Scanner (Peran A).

Kontrak output: static.json (§4.1)
Input: work/sample.apk (atau evidence/<sha256>.apk)
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, TypeVar

from modules.common.custody import log_custody

try:
    from androguard.core.apk import APK  # type: ignore
except Exception:
    try:
        from androguard.core.bytecodes.apk import APK  # type: ignore
    except Exception:
        APK = None  # type: ignore

T = TypeVar("T")

_VALID_TLDS = {
    "com", "net", "org", "io", "co", "id", "edu", "gov", "mil", "int",
    "info", "biz", "pro", "mobi", "asia", "name", "tel", "aero", "coop",
    "shop", "top", "xyz", "club", "online", "site", "website", "space",
    "tech", "icu", "vip", "cyou", "buzz", "cfd", "sbs", "click", "link",
    "live", "store", "fun", "monster", "rest", "bar", "fit", "work",
    "party", "racing", "date", "faith", "review", "stream", "download",
    "gdn", "men", "mom", "bid", "loan", "win", "pw", "cc", "ws", "su",
    "tk", "ml", "ga", "cf", "gq", "me", "tv", "us", "uk", "de", "fr",
    "jp", "cn", "ru", "br", "in", "au", "ca", "nl", "se", "ch", "es",
    "it", "kr", "sg", "my", "ph", "vn", "th", "tw", "hk", "eu", "app",
    "dev", "cloud", "ai", "gg", "to", "ly", "sh", "vc", "nu", "is",
}

_FILE_EXTENSIONS = {
    "php", "php3", "php4", "php5", "phtml",
    "html", "htm", "xhtml", "shtml",
    "js", "jsx", "ts", "tsx", "mjs", "cjs", "css", "scss", "less",
    "json", "xml", "yaml", "yml", "toml", "ini", "cfg", "conf", "prop", "properties", "env",
    "jar", "dex", "odex", "vdex", "art", "so", "apk", "aab", "apks", "xapk",
    "zip", "rar", "7z", "tar", "gz", "bz2", "xz",
    "txt", "log", "csv", "tsv", "md", "rst",
    "sql", "db", "sqlite", "sqlite3",
    "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp", "tiff",
    "mp3", "mp4", "wav", "ogg", "avi", "mkv", "flv", "webm",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "class", "java", "kt", "kts", "smali", "c", "cpp", "h", "hpp", "py", "sh", "bat", "ps1",
    "exe", "dll", "bin", "dat", "tmp", "bak", "swp",
    "pem", "crt", "cer", "der", "key", "p12", "jks", "bks", "keystore",
    "ttf", "otf", "woff", "woff2", "eot",
}

_IGNORED_DOMAINS = {
    "schemas.android.com",
    "www.w3.org",
    "ns.adobe.com",
    "xml.org",
    "purl.org",
    "apache.org",
    "www.apache.org",
    "example.com",
    "www.example.com",
    "localhost",
}

_IGNORED_CODE_PREFIXES = (
    "android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.",
    "dalvik.", "org.w3c.", "org.xml.", "org.json.", "org.apache.",
    "com.android.", "com.sun.", "sun.", "libcore.",
)

_RE_PRINTABLE = re.compile(rb"[\x20-\x7e]{5,512}")
_RE_URL = re.compile(
    r"""(?i)\b(?:https?|wss?|ftp)://[a-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+"""
)
_RE_DOMAIN_CANDIDATE = re.compile(
    r"""(?i)(?<![a-z0-9_@/\-])([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+)(?![a-z0-9_\-])"""
)
_RE_NET_IP = re.compile(
    r"""(?i)(?:(?:https?|wss?|tcp|udp)://|(?<![0-9.])\b)((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))\b"""
)
_RE_URL_IP = re.compile(
    r"""(?i)\b(?:https?|wss?|tcp|udp)://((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?(?:/|$|\?|#)"""
)
_RE_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("firebase_url", re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com\b", re.I)),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*\b")),
    (
        "hardcoded_secret",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|bot[_-]?token)\b\s*[:=]\s*["']([^"'\s]{8,120})["']"""
        ),
    ),
]


def _safe_call(fn: Callable[[], T], default: T) -> T:
    try:
        res = fn()
        return default if res is None else res
    except Exception:
        return default


def _resolve_file_name(case_dir: Path, work_apk: Path) -> str:
    custody_path = case_dir / "custody.jsonl"
    if custody_path.is_file():
        for raw in custody_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                if entry.get("action") == "receive" and entry.get("target"):
                    return Path(str(entry["target"])).name
            except Exception:
                continue
    return work_apk.name if work_apk.name else "sample.apk"


def _is_valid_public_network_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip_obj.version != 4:
        return False
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    octets = [int(p) for p in ip_str.split(".")]
    if octets[0] == 0:
        return False
    return True


def _is_valid_domain(candidate: str, raw_line: str = "") -> bool:
    host = candidate.strip().lower().rstrip(".")
    if not host or len(host) < 4 or len(host) > 253 or "." not in host:
        return False
    if host in _IGNORED_DOMAINS:
        return False
    if host.startswith(_IGNORED_CODE_PREFIXES):
        return False
    if f"@{host}" in raw_line.lower():
        return False

    parts = host.split(".")
    if len(parts) < 2:
        return False
    tld = parts[-1]
    if tld in _FILE_EXTENSIONS:
        return False
    if tld not in _VALID_TLDS:
        return False

    if all(p.isdigit() for p in parts):
        return False
    if any(p in ("dispatchers", "icons", "filled", "outlined", "rounded", "sharp") for p in parts):
        return False
    return True


def _extract_strings_from_apk(apk_path: Path) -> list[str]:
    strings: list[str] = []
    if not apk_path.is_file() or not zipfile.is_zipfile(apk_path):
        return strings

    with zipfile.ZipFile(apk_path, "r") as zf:
        for name in zf.namelist():
            is_dex = name.endswith(".dex") and "/" not in name
            is_xml_or_res = name in ("AndroidManifest.xml", "resources.arsc") or (
                name.startswith("assets/") and not name.endswith((".png", ".jpg", ".webp", ".mp3", ".mp4"))
            )
            if not (is_dex or is_xml_or_res):
                continue
            try:
                blob = zf.read(name)
            except Exception:
                continue
            if blob.startswith(b"\x30\x82"):
                continue
            for m in _RE_PRINTABLE.finditer(blob):
                s = m.group(0).decode("ascii", errors="ignore").strip()
                if s:
                    strings.append(s)
    return strings


def _extract_native_libs(apk_path: Path) -> list[str]:
    if not apk_path.is_file() or not zipfile.is_zipfile(apk_path):
        return []
    libs: list[str] = []
    with zipfile.ZipFile(apk_path, "r") as zf:
        for name in sorted(zf.namelist()):
            if name.startswith("lib/") and name.endswith(".so"):
                libs.append(name)
    return libs


def _scan_network_and_secrets(strings: list[str]) -> tuple[list[str], list[str], list[str], list[dict[str, str]]]:
    urls_set: set[str] = set()
    domains_set: set[str] = set()
    ips_set: set[str] = set()
    secrets: list[dict[str, str]] = []
    seen_secrets: set[str] = set()

    for line in strings:
        for m in _RE_URL.finditer(line):
            url = m.group(0).rstrip(".,;)\"'\\")
            if len(url) >= 10:
                urls_set.add(url)
                host_part = url.split("://", 1)[1].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
                if "@" in host_part:
                    host_part = host_part.split("@", 1)[1]
                host_only = host_part.split(":", 1)[0].strip("[]").lower()
                if _is_valid_public_network_ip(host_only):
                    ips_set.add(host_only)
                elif _is_valid_domain(host_only, line):
                    domains_set.add(host_only)

        for rx in (_RE_URL_IP, _RE_NET_IP):
            for m in rx.finditer(line):
                ip_cand = m.group(1)
                port_str = m.group(2)
                if port_str is not None:
                    try:
                        port_num = int(port_str)
                        if port_num < 1 or port_num > 65535:
                            continue
                    except ValueError:
                        continue
                if _is_valid_public_network_ip(ip_cand):
                    ips_set.add(ip_cand)

        for m in _RE_DOMAIN_CANDIDATE.finditer(line):
            dom_cand = m.group(1).lower()
            if _is_valid_domain(dom_cand, line):
                domains_set.add(dom_cand)

        for stype, rx in _RE_SECRET_PATTERNS:
            for m in rx.finditer(line):
                val = m.group(1) if m.lastindex else m.group(0)
                val = val.strip()
                if len(val) >= 8 and val not in seen_secrets:
                    seen_secrets.add(val)
                    secrets.append({"type": stype, "value": val[:160]})

    return sorted(urls_set), sorted(domains_set), sorted(ips_set), secrets


def _extract_certificates(apk_obj: Any) -> list[dict[str, str]]:
    certs_out: list[dict[str, str]] = []
    if apk_obj is None:
        return certs_out
    raw_certs = _safe_call(lambda: apk_obj.get_certificates(), [])
    for cert in raw_certs or []:
        try:
            der_bytes = cert.dump()
            sha256_hex = hashlib.sha256(der_bytes).hexdigest()
            subj = getattr(cert.subject, "human_friendly", "") or str(cert.subject)
            iss = getattr(cert.issuer, "human_friendly", "") or str(cert.issuer)
            certs_out.append({
                "subject": subj,
                "issuer": iss,
                "sha256": sha256_hex,
            })
        except Exception:
            continue
    return certs_out


def run(case_dir: Path) -> Path:
    """Jalankan analisis statis pada `case_dir` dan simpan `static.json`."""
    case_dir = Path(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)

    work_apk = case_dir / "work" / "sample.apk"
    if not work_apk.is_file():
        ev_candidates = sorted((case_dir / "evidence").glob("*.apk")) if (case_dir / "evidence").is_dir() else []
        if ev_candidates:
            work_apk = ev_candidates[0]

    file_name = _resolve_file_name(case_dir, work_apk)
    apk_bytes = work_apk.read_bytes() if work_apk.is_file() else b""
    sha256_hex = hashlib.sha256(apk_bytes).hexdigest() if apk_bytes else case_dir.name
    md5_hex = hashlib.md5(apk_bytes).hexdigest() if apk_bytes else ""

    package = ""
    version_name = ""
    version_code = ""
    min_sdk = ""
    target_sdk = ""
    permissions: list[str] = []
    activities: list[str] = []
    services: list[str] = []
    receivers: list[str] = []
    providers: list[str] = []
    certificates: list[dict[str, str]] = []
    parse_warnings: list[str] = []

    apk_obj = None
    if APK is not None and work_apk.is_file():
        try:
            apk_obj = APK(str(work_apk))
        except Exception as exc:
            parse_warnings.append(f"androguard gagal mem-parsing manifest/APK ({type(exc).__name__}: {exc})")
            apk_obj = None

    if apk_obj is not None:
        package = str(_safe_call(lambda: apk_obj.get_package(), "") or "").strip()
        version_name = str(_safe_call(lambda: apk_obj.get_androidversion_name(), "") or "").strip()
        version_code = str(_safe_call(lambda: apk_obj.get_androidversion_code(), "") or "").strip()
        min_sdk = str(_safe_call(lambda: apk_obj.get_min_sdk_version(), "") or "").strip()
        target_sdk = str(_safe_call(lambda: apk_obj.get_target_sdk_version(), "") or "").strip()
        permissions = sorted(set(str(p) for p in (_safe_call(lambda: apk_obj.get_permissions(), []) or []) if p))
        activities = sorted(set(str(x) for x in (_safe_call(lambda: apk_obj.get_activities(), []) or []) if x))
        services = sorted(set(str(x) for x in (_safe_call(lambda: apk_obj.get_services(), []) or []) if x))
        receivers = sorted(set(str(x) for x in (_safe_call(lambda: apk_obj.get_receivers(), []) or []) if x))
        providers = sorted(set(str(x) for x in (_safe_call(lambda: apk_obj.get_providers(), []) or []) if x))
        certificates = _extract_certificates(apk_obj)

    native_libs = _extract_native_libs(work_apk)
    dex_strings = _extract_strings_from_apk(work_apk)
    urls, domains, ips, secrets = _scan_network_and_secrets(dex_strings)

    static_doc: dict[str, Any] = {
        "sample": {
            "file_name": file_name,
            "sha256": sha256_hex,
            "md5": md5_hex,
            "package": package,
        },
        "package": package,
        "version_name": version_name,
        "version_code": version_code,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "certificates": certificates,
        "permissions": permissions,
        "components": {
            "activities": activities,
            "services": services,
            "receivers": receivers,
            "providers": providers,
        },
        "native_libs": native_libs,
        "network": {
            "urls": urls,
            "domains": domains,
            "ips": ips,
        },
        "urls": urls,
        "domains": domains,
        "ips": ips,
        "secrets": secrets,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if parse_warnings:
        static_doc["warnings"] = parse_warnings

    out_path = case_dir / "static.json"
    out_path.write_text(json.dumps(static_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    warn_suffix = f" [warning: {parse_warnings[0]}]" if parse_warnings else ""
    log_custody(
        case_dir,
        actor="static_scanner",
        action="static_scan",
        target="static.json",
        note=f"scan statis selesai: {len(permissions)} permission, {len(urls)} URL, {len(secrets)} secret{warn_suffix}",
    )
    return out_path