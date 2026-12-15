"""Modul 1: Collect / Static Scanner (Peran A).

Membedah APK TANPA menjalankannya, lalu menulis static.json (kontrak §4.2):
manifest (package, versi, SDK, komponen), permission + tanda dangerous, URL/domain/IP
dan secret dari string DEX + resource + native lib, sertifikat penandatangan.

Field tambahan di luar kontrak minimal (dipakai modul Detect):
  api_refs      : API sensitif yang direferensikan kode (petunjuk statis)
  packer_hints  : tanda packer / payload tersembunyi
  warnings      : masalah saat parsing (APK rusak/dimanipulasi)

Cek output:
    python -m modules.common.contracts cases/<sha256>/static.json
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from pathlib import Path

from modules.collect import patterns as P
from modules.common.custody import hash_file, log_custody, utc_now

ACTOR = "static_scanner"
MAX_FILE_BYTES = 30 * 1024 * 1024
SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ogg", ".mp3", ".mp4", ".wav", ".ttf", ".otf", ".9.png",
            # sertifikat / keystore: URL CRL & OID di dalamnya bukan indikator
            ".der", ".cer", ".crt", ".crl", ".p7b", ".p12", ".pfx", ".bks", ".jks", ".keystore", ".ml")
# tanda tangan APK + resource bawaan library pihak ketiga (bukan kode aplikasi)
SKIP_PREFIX = ("META-INF/", "kotlin/", "org/bouncycastle/", "okhttp3/", "org/joda/", "javax/", "org/apache/")


def _is_der(data: bytes) -> bool:
    """Struktur ASN.1 DER (SEQUENCE panjang): isi sertifikat, bukan teks aplikasi."""
    return len(data) > 4 and data[0] == 0x30 and data[1] in (0x82, 0x83, 0x84)
ASCII_RE = re.compile(rb"[\x20-\x7e]{6,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
DEX_NAME_RE = re.compile(r"^classes\d*\.dex$")
MAGIC = {b"dex\n": "dex", b"PK\x03\x04": "zip/jar/apk", b"\x7fELF": "elf"}


def _quiet_androguard():
    try:
        from loguru import logger
        logger.remove()
    except ImportError:
        pass


def _raw_strings(data: bytes) -> list[str]:
    out = [m.group().decode("ascii", "ignore") for m in ASCII_RE.finditer(data)]
    out += [m.group().decode("utf-16-le", "ignore") for m in UTF16_RE.finditer(data)]
    return out


def _dex_strings(data: bytes) -> list[str]:
    try:
        from androguard.core.dex import DEX
        return [s for s in DEX(data).get_strings() if isinstance(s, str)]
    except Exception:
        return _raw_strings(data)  # DEX rusak/terenkripsi: tetap ambil string mentah


class _Collector:
    """Mengumpulkan nilai unik beserta file tempat pertama kali ditemukan."""

    def __init__(self):
        self.urls: dict[str, str] = {}
        self.domains: dict[str, str] = {}
        self.ips: dict[str, str] = {}
        self.secrets: dict[tuple[str, str], str] = {}

    def feed(self, s: str, where: str) -> None:
        if len(s) > 4096:
            s = s[:4096]
        for m in P.URL_RE.finditer(s):
            url = P.clean_url(m.group())
            host = P.host_of(url)
            if not host or not P.is_valid_host(host) or P.is_noise_domain(host):
                continue
            self.urls.setdefault(url, where)
            if P.IPV4_RE.fullmatch(host):
                if P.is_interesting_ip(host):
                    self.ips.setdefault(host, where)
            elif "." in host:
                self.domains.setdefault(host, where)
        for m in P.IPV4_RE.finditer(s):
            if P.is_interesting_ip(m.group()):
                self.ips.setdefault(m.group(), where)
        stripped = s.strip()
        if P.is_bare_domain(stripped) and not P.is_noise_domain(stripped):
            self.domains.setdefault(stripped.lower(), where)
        for kind, rx in P.SECRET_PATTERNS:
            for m in rx.finditer(s):
                self.secrets.setdefault((kind, m.group()), where)

    def as_contract(self) -> tuple[dict, list]:
        def items(d):
            return [{"value": v, "evidence": e} for v, e in sorted(d.items())]
        network = {"urls": items(self.urls), "domains": items(self.domains), "ips": items(self.ips)}
        secrets = [{"type": k, "value": v, "evidence": e} for (k, v), e in sorted(self.secrets.items())]
        return network, secrets


def dex_members(data: bytes) -> list[tuple[str, bytes]]:
    """DEX di dalam sebuah blob: blob itu sendiri kalau DEX, atau classes*.dex di dalam jar/zip/apk."""
    if data[:4] == b"dex\n":
        return [("", data)]
    if data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                return [(n, z.read(n)) for n in z.namelist() if n.endswith(".dex")]
        except (zipfile.BadZipFile, OSError, RuntimeError):
            return []
    return []


def scan_dex_bytes(data: bytes, where: str) -> tuple[dict, list]:
    """Ambil URL/domain/IP/secret dari satu DEX (dipakai juga untuk payload yang di-dump saat runtime)."""
    _quiet_androguard()
    col = _Collector()
    for s in _dex_strings(data):
        col.feed(s, where)
    return col.as_contract()


def _cert_info(apk) -> dict | None:
    try:
        certs = apk.get_certificates()
    except Exception:
        return None
    if not certs:
        return None
    c = certs[0]
    validity = c["tbs_certificate"]["validity"]

    def iso(x):
        return x.native.strftime("%Y-%m-%dT%H:%M:%SZ")

    info = {
        "subject": c.subject.human_friendly,
        "issuer": c.issuer.human_friendly,
        "sha256": hashlib.sha256(c.dump()).hexdigest(),
        "serial": format(c.serial_number, "x"),
        "valid_from": iso(validity["not_before"]),
        "valid_to": iso(validity["not_after"]),
        "self_signed": c.subject == c.issuer,
        "debug_cert": "Android Debug" in c.subject.human_friendly,
    }
    for scheme in ("v1", "v2", "v3"):
        try:
            info[f"signed_{scheme}"] = bool(getattr(apk, f"is_signed_{scheme}")())
        except Exception:
            pass
    return info


def _int_or_none(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def scan(apk_path: Path) -> dict:
    """Analisis statis; kembalikan dict sesuai kontrak static.json."""
    _quiet_androguard()
    apk_path = Path(apk_path)
    sha256, _ = hash_file(apk_path)
    warnings: list[str] = []

    apk = None
    try:
        from androguard.core.apk import APK
        apk = APK(str(apk_path))
    except Exception as exc:
        warnings.append(f"androguard gagal membaca APK ({type(exc).__name__}: {exc}); manifest tidak tersedia")

    # --- isi arsip
    files: dict[str, bytes] = {}
    try:
        if apk is not None:
            for name in apk.get_files():
                try:
                    files[name] = apk.get_file(name)
                except Exception:
                    warnings.append(f"gagal membaca {name}")
        else:
            with zipfile.ZipFile(apk_path) as zf:
                for info in zf.infolist():
                    if not info.is_dir() and info.file_size <= MAX_FILE_BYTES:
                        try:
                            files[info.filename] = zf.read(info)
                        except Exception:
                            warnings.append(f"gagal membaca {info.filename}")
    except zipfile.BadZipFile:
        warnings.append("bukan arsip zip yang valid")

    # --- string dari semua file
    collector = _Collector()
    dex_strings: dict[str, set[str]] = {}
    packer_hints: list[dict] = []
    native_libs: list[str] = []

    for name, data in files.items():
        low = name.lower()
        if not data or len(data) > MAX_FILE_BYTES or low.endswith(SKIP_EXT) or name.startswith(SKIP_PREFIX) \
                or _is_der(data):
            continue
        if low.startswith("lib/") and low.endswith(".so"):
            native_libs.append(name)
            for marker, packer in P.PACKER_HINTS.items():
                if marker.lower() in low:
                    packer_hints.append({"name": packer, "evidence": name})

        kind = MAGIC.get(data[:4])
        if kind == "dex":
            strs = _dex_strings(data)
            dex_strings[name] = set(strs)
            if not DEX_NAME_RE.match(name):
                packer_hints.append({"name": "DEX tambahan di luar classes*.dex (kemungkinan payload)", "evidence": name})
        else:
            strs = _raw_strings(data)
            if low.startswith("assets/") and kind in ("zip/jar/apk", "elf"):
                packer_hints.append({"name": f"File {kind} tersembunyi di assets", "evidence": name})
        for s in strs:
            collector.feed(s, name)

    network, secrets = collector.as_contract()

    # --- API sensitif (class & method sama-sama ada di tabel string DEX)
    api_refs = []
    for category, cls, method in P.SENSITIVE_APIS:
        for dex_name, strs in sorted(dex_strings.items()):
            if cls in strs and method in strs:
                api_refs.append({"category": category, "api": f"{cls[1:-1].replace('/', '.')}.{method}",
                                 "evidence": dex_name})
                break

    # --- manifest (setiap getter dibungkus: malware sering sengaja merusak manifest)
    def get(fn_name, default=None):
        if apk is None:
            return default
        try:
            value = getattr(apk, fn_name)()
            return default if value is None else value
        except Exception as exc:
            warnings.append(f"manifest: {fn_name} gagal ({type(exc).__name__})")
            return default

    perms = sorted({p for p in get("get_permissions", []) if isinstance(p, str)})
    components = {k: sorted(c for c in get(f"get_{k}", []) if isinstance(c, str))
                  for k in ("activities", "services", "receivers", "providers")}
    manifest = {
        "package": get("get_package", "") or "",
        "app_name": get("get_app_name"),
        "version_name": get("get_androidversion_name"),
        "version_code": _int_or_none(get("get_androidversion_code")),
        "min_sdk": _int_or_none(get("get_min_sdk_version")),
        "target_sdk": _int_or_none(get("get_target_sdk_version")),
        "main_activity": get("get_main_activity"),
    }
    if apk is not None and not manifest["package"]:
        warnings.append("manifest tidak terbaca (package kosong)")
    certificate = _cert_info(apk) if apk is not None else None

    return {
        "sample": {"file_name": apk_path.name, "sha256": sha256, "size_bytes": apk_path.stat().st_size},
        **manifest,
        "permissions": [{"name": p, "dangerous": P.is_dangerous(p)} for p in perms],
        "components": components,
        "network": network,
        "secrets": secrets,
        "certificate": certificate,
        "native_libs": sorted(native_libs),
        "api_refs": api_refs,
        "packer_hints": packer_hints,
        "file_count": len(files),
        "dex_files": sorted(dex_strings),
        "warnings": warnings,
        "generated_at_utc": utc_now(),
    }



def run(apk_path: Path, case_dir: Path) -> Path:
    """Analisis statis apk dan tulis `case_dir/static.json`."""
    case_dir = Path(case_dir)
    result = scan(apk_path)
    out = case_dir / "static.json"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    n = result["network"]
    log_custody(case_dir, ACTOR, "static_scan", target="static.json",
                note=f"{len(result['permissions'])} permission, {len(n['urls'])} URL, {len(n['domains'])} domain, "
                     f"{len(n['ips'])} IP, {len(result['secrets'])} secret, {len(result['api_refs'])} API sensitif"
                     + (f"; {len(result['warnings'])} peringatan" if result["warnings"] else ""))
    return out


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        print("Pemakaian: python -m modules.collect.static_scanner <file.apk>  (cetak hasil, tidak menulis file)")
        sys.exit(1)
    print(json.dumps(scan(Path(sys.argv[1])), indent=2, ensure_ascii=False))
