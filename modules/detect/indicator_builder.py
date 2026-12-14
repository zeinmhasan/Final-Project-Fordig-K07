"""Modul 4: Detect / IOC & Behaviour Builder (Peran A).

Kontrak output: iocs.json (§4.5)
Input: static.json + hooks.log + dns.log + flows.har + dynamic/device_package.json + isolation.json
"""
from __future__ import annotations

import ipaddress
import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from modules.common.custody import log_custody

_SUSPICIOUS_TLDS = {
    "shop", "top", "xyz", "icu", "cyou", "buzz", "cfd", "sbs", "click",
    "link", "live", "store", "fun", "monster", "rest", "bar", "fit",
    "work", "party", "racing", "date", "faith", "review", "stream",
    "download", "gdn", "men", "mom", "bid", "loan", "win", "pw", "cc",
    "ws", "su", "tk", "ml", "ga", "cf", "gq", "club", "online", "site",
    "website", "space", "tech", "vip", "pro", "mobi", "biz", "info",
}

_BENIGN_SERVICE_SUFFIXES = (
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "googlevideo.com",
    "googletagmanager.com",
    "google-analytics.com",
    "app-measurement.com",
    "firebaseio.com",
    "firebase.com",
    "firebaseapp.com",
    "crashlytics.com",
    "android.com",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "ggpht.com",
    "youtube.com",
    "ytimg.com",
    "doubleclick.net",
    "googlesyndication.com",
    "admob.com",
    "cloudflare.com",
    "cloudflare-dns.com",
    "fastly.net",
    "akamai.net",
    "akamaized.net",
    "edgekey.net",
    "cloudfront.net",
    "amazonaws.com",
    "azureedge.net",
    "msecnd.net",
    "jsdelivr.net",
    "unpkg.com",
    "github.com",
    "githubusercontent.com",
    "f-droid.org",
    "sentry.io",
    "facebook.com",
    "fbcdn.net",
    "appsflyer.com",
    "adjust.com",
    "branch.io",
    "onesignal.com",
)

_OS_BACKGROUND_HOSTS = {
    "connectivitycheck.gstatic.com",
    "clients1.google.com",
    "clients2.google.com",
    "clients3.google.com",
    "clients4.google.com",
    "clients5.google.com",
    "clients6.google.com",
    "android.clients.google.com",
    "play.googleapis.com",
    "mtalk.google.com",
    "www.googleapis.com",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "time.android.com",
    "time.google.com",
    "pool.ntp.org",
    "android.pool.ntp.org",
    "app-measurement.com",
    "firebaselogging-pa.googleapis.com",
    "safebrowsing.googleapis.com",
    "update.googleapis.com",
    "ota.googlezip.net",
}

_PERMISSION_DESCRIPTIONS: dict[str, str] = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "Dapat membaca layar dan menyimulasikan klik pengguna (Accessibility)",
    "android.permission.BIND_DEVICE_ADMIN": "Dapat meminta hak administrator perangkat untuk mencegah penghapusan",
    "android.permission.BIND_VPN_SERVICE": "Dapat menyadap atau mengarahkan ulang seluruh lalu lintas jaringan VPN",
    "android.permission.SYSTEM_ALERT_WINDOW": "Dapat menampilkan jendela overlay di atas aplikasi lain",
    "android.permission.REQUEST_INSTALL_PACKAGES": "Dapat meminta pemasangan paket APK tambahan",
    "android.permission.RECEIVE_BOOT_COMPLETED": "Dapat berjalan otomatis saat perangkat dinyalakan ulang",
    "android.permission.READ_SMS": "Dapat membaca pesan SMS masuk (risiko pencurian OTP)",
    "android.permission.RECEIVE_SMS": "Dapat mencegat SMS masuk secara real-time",
    "android.permission.SEND_SMS": "Dapat mengirim pesan SMS berbayar atau menyebar tautan",
    "android.permission.READ_CONTACTS": "Dapat membaca daftar kontak pengguna",
    "android.permission.READ_CALL_LOG": "Dapat membaca riwayat panggilan telepon",
    "android.permission.RECORD_AUDIO": "Dapat merekam suara melalui mikrofon",
    "android.permission.CAMERA": "Dapat mengakses kamera perangkat",
    "android.permission.ACCESS_FINE_LOCATION": "Dapat melacak lokasi GPS presisi perangkat",
    "android.permission.ACCESS_COARSE_LOCATION": "Dapat melacak perkiraan lokasi perangkat",
    "android.permission.READ_EXTERNAL_STORAGE": "Dapat membaca berkas pada penyimpanan eksternal",
    "android.permission.WRITE_EXTERNAL_STORAGE": "Dapat menulis berkas pada penyimpanan eksternal",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "Dapat mengakses seluruh berkas pada penyimpanan perangkat",
    "android.permission.QUERY_ALL_PACKAGES": "Dapat memindai seluruh aplikasi terpasang di perangkat",
    "android.permission.PACKAGE_USAGE_STATS": "Dapat memantau aplikasi lain yang sedang aktif",
    "android.permission.CALL_PHONE": "Dapat melakukan panggilan telepon secara langsung",
    "android.permission.ANSWER_PHONE_CALLS": "Dapat menjawab atau memutus panggilan telepon masuk",
}

_BULK_DOMAIN_THRESHOLD = 300


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                rows.append(obj)
        except Exception:
            continue
    return rows


def _extract_str_item(item: Any, keys: tuple[str, ...]) -> str:
    if isinstance(item, str):
        return item.strip()
    if isinstance(item, dict):
        for k in keys:
            val = item.get(k)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def _parse_utc(ts_str: Any) -> datetime | None:
    if not ts_str or not isinstance(ts_str, str):
        return None
    cleaned = ts_str.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _is_internal_or_loopback_ip(host: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _is_benign_service_domain(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h or _is_ip_literal(h):
        return False
    for suffix in _BENIGN_SERVICE_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return True
    return False


def _is_os_background_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    if h in _OS_BACKGROUND_HOSTS or h.endswith("-mtalk.google.com"):
        return True
    if h in ("10.0.2.2", "10.0.2.3", "127.0.0.1"):
        return True
    return False


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_random_looking_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h or _is_ip_literal(h) or _is_benign_service_domain(h):
        return False
    labels = [p for p in h.split(".") if p and p != "www"]
    if len(labels) < 2:
        return False
    for label in labels[:-1]:
        clean = label.replace("-", "")
        if len(clean) < 10:
            continue
        letters = sum(1 for c in clean if c.isalpha())
        digits = sum(1 for c in clean if c.isdigit())
        vowels = sum(1 for c in clean if c in "aeiou")
        ent = _shannon_entropy(clean)
        if letters >= 4 and digits >= 2 and ent >= 3.2:
            return True
        if len(clean) >= 12 and (ent >= 3.6 or (letters >= 10 and vowels / max(letters, 1) < 0.15)):
            return True
    return False


def _suspicious_c2_reasons(host: str, has_post: bool = False) -> list[str]:
    h = host.strip().lower().rstrip(".")
    if not h or _is_benign_service_domain(h):
        return []
    reasons: list[str] = []
    if _is_ip_literal(h) and not _is_internal_or_loopback_ip(h):
        reasons.append("alamat IP literal langsung (tanpa domain)")
    parts = h.split(".")
    if len(parts) >= 2 and parts[-1] in _SUSPICIOUS_TLDS:
        reasons.append(f"TLD berisiko/murah (.{parts[-1]})")
    if _is_random_looking_host(h):
        reasons.append("nama host acak/menyerupai DGA")
    if has_post:
        reasons.append("menerima request HTTP POST")
    return reasons


def _extract_host(url_or_host: str) -> str:
    val = url_or_host.strip()
    if "://" in val:
        parsed = urlparse(val)
        return (parsed.hostname or "").lower()
    return val.split("/", 1)[0].split(":", 1)[0].strip("[]").lower()


def _resolve_sample_start_utc(case_dir: Path) -> datetime | None:
    for rel in ("isolation.json", "dynamic/isolation.json"):
        iso = _load_json(case_dir / rel)
        dt = _parse_utc(iso.get("sample_start_utc"))
        if dt is not None:
            return dt
    return None


def _resolve_device_package(case_dir: Path) -> dict[str, Any]:
    for rel in ("dynamic/device_package.json", "device_package.json"):
        p = case_dir / rel
        if p.is_file():
            data = _load_json(p)
            if data:
                data["_rel_path"] = rel
                return data
    return {}


def run(case_dir: Path) -> Path:
    """Bangun `case_dir/iocs.json` dari korelasi data statis dan dinamis."""
    case_dir = Path(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)

    static_data = _load_json(case_dir / "static.json")
    dev_pkg = _resolve_device_package(case_dir)
    sample_start_dt = _resolve_sample_start_utc(case_dir)

    hooks_rows = _load_jsonl(case_dir / "hooks.log")
    if not hooks_rows:
        hooks_rows = _load_jsonl(case_dir / "dynamic" / "hooks.log")

    dns_rows = _load_jsonl(case_dir / "dns.log")
    if not dns_rows:
        dns_rows = _load_jsonl(case_dir / "dynamic" / "dns.log")

    har_data = _load_json(case_dir / "flows.har")
    if not har_data:
        har_data = _load_json(case_dir / "dynamic" / "flows.har")

    sample_meta = static_data.get("sample") if isinstance(static_data.get("sample"), dict) else {}
    sha256_hex = str(sample_meta.get("sha256") or case_dir.name)
    md5_hex = str(sample_meta.get("md5") or "")
    package = str(sample_meta.get("package") or static_data.get("package") or "").strip()

    # Fallback BadPack: gunakan dynamic/device_package.json jika package/permission statis kosong
    dev_pkg_rel = str(dev_pkg.get("_rel_path") or "dynamic/device_package.json")
    if not package and dev_pkg.get("package"):
        package = str(dev_pkg["package"]).strip()

    static_perms = [
        v for v in (_extract_str_item(p, ("name", "permission", "value")) for p in (static_data.get("permissions") or []))
        if v
    ]
    use_dev_pkg_perms = len(static_perms) == 0 and bool(
        dev_pkg.get("requested_permissions") or dev_pkg.get("granted_permissions")
    )

    net_block = static_data.get("network") if isinstance(static_data.get("network"), dict) else {}
    static_urls = [
        v for v in (_extract_str_item(u, ("url", "value")) for u in (net_block.get("urls") or static_data.get("urls") or []))
        if v
    ]
    static_domains = [
        v.lower() for v in (_extract_str_item(d, ("domain", "host", "value")) for d in (net_block.get("domains") or static_data.get("domains") or []))
        if v
    ]
    static_ips = [
        v for v in (_extract_str_item(ip, ("ip", "address", "value")) for ip in (net_block.get("ips") or static_data.get("ips") or []))
        if v
    ]
    static_secrets = static_data.get("secrets") if isinstance(static_data.get("secrets"), list) else []

    is_bulk_domain_app = len(static_domains) > _BULK_DOMAIN_THRESHOLD or len(static_urls) > _BULK_DOMAIN_THRESHOLD

    # Kumpulkan sinyal dari hooks.log (bukti langsung dari proses sampel)
    hook_hosts: dict[str, list[str]] = {}
    hook_urls: dict[str, list[str]] = {}
    hook_apis: list[tuple[str, str]] = []
    for idx, row in enumerate(hooks_rows, start=1):
        ev_ref = f"hooks.log#line:{idx}"
        api_name = str(row.get("hook") or row.get("api") or row.get("method") or "").strip()
        raw_target = str(
            row.get("url") or row.get("host") or row.get("ip") or row.get("target") or row.get("detail") or ""
        ).strip()
        if api_name:
            hook_apis.append((api_name, ev_ref))
        if raw_target:
            if "://" in raw_target:
                hook_urls.setdefault(raw_target, []).append(ev_ref)
            h = _extract_host(raw_target)
            if h:
                hook_hosts.setdefault(h, []).append(ev_ref)

    # Kumpulkan sinyal dari dns.log
    dns_hosts: dict[str, dict[str, Any]] = {}
    dns_ips: dict[str, dict[str, Any]] = {}
    for idx, row in enumerate(dns_rows, start=1):
        ev_ref = f"dns.log#line:{idx}"
        ev_dt = _parse_utc(row.get("ts_utc") or row.get("timestamp") or row.get("ts"))
        before_start = bool(sample_start_dt and ev_dt and ev_dt < sample_start_dt)
        qname = str(row.get("qname") or row.get("domain") or row.get("query") or "").strip().lower().rstrip(".")
        if qname:
            entry = dns_hosts.setdefault(qname, {"evidence": [], "before_start": True})
            entry["evidence"].append(ev_ref)
            if not before_start:
                entry["before_start"] = False
        answers = row.get("answers") or row.get("ips") or []
        if isinstance(answers, str):
            answers = [answers]
        for ans in answers:
            ip_s = str(ans).strip()
            if _is_ip_literal(ip_s) and not _is_internal_or_loopback_ip(ip_s):
                ip_entry = dns_ips.setdefault(ip_s, {"evidence": [], "before_start": True, "qname": qname})
                ip_entry["evidence"].append(ev_ref)
                if not before_start:
                    ip_entry["before_start"] = False

    # Kumpulkan sinyal dari flows.har
    har_urls: dict[str, dict[str, Any]] = {}
    har_hosts: dict[str, dict[str, Any]] = {}
    har_ips: dict[str, dict[str, Any]] = {}
    entries = ((har_data.get("log") or {}).get("entries") or []) if isinstance(har_data.get("log"), dict) else []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        ev_ref = f"flows.har#entries[{idx}]"
        ev_dt = _parse_utc(entry.get("startedDateTime"))
        before_start = bool(sample_start_dt and ev_dt and ev_dt < sample_start_dt)
        req = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        method = str(req.get("method") or "GET").upper()
        url = str(req.get("url") or "").strip()
        is_post = method in ("POST", "PUT")

        if url:
            u_info = har_urls.setdefault(url, {"evidence": [], "before_start": True, "has_post": False})
            u_info["evidence"].append(ev_ref)
            if not before_start:
                u_info["before_start"] = False
            if is_post:
                u_info["has_post"] = True

            h = _extract_host(url)
            if h:
                h_info = har_hosts.setdefault(h, {"evidence": [], "before_start": True, "has_post": False})
                h_info["evidence"].append(ev_ref)
                if not before_start:
                    h_info["before_start"] = False
                if is_post:
                    h_info["has_post"] = True

        srv_ip = str(entry.get("serverIPAddress") or "").strip()
        if srv_ip and _is_ip_literal(srv_ip) and not _is_internal_or_loopback_ip(srv_ip):
            ip_info = har_ips.setdefault(srv_ip, {"evidence": [], "before_start": True, "has_post": False})
            ip_info["evidence"].append(ev_ref)
            if not before_start:
                ip_info["before_start"] = False
            if is_post:
                ip_info["has_post"] = True

    iocs: list[dict[str, Any]] = []
    seen_ioc_keys: set[tuple[str, str]] = set()

    def _add_ioc(
        itype: str,
        value: str,
        source: list[str],
        severity: str,
        evidence: list[str],
        reason: str,
        attribution: str,
    ) -> None:
        key = (itype, value)
        if key in seen_ioc_keys or not value:
            return
        seen_ioc_keys.add(key)
        iocs.append({
            "type": itype,
            "value": value,
            "source": source,
            "severity": severity,
            "evidence": evidence[:6],
            "reason": reason,
            "attribution": attribution,
        })

    # 1. Permissions (dari static.json atau fallback dynamic/device_package.json)
    if use_dev_pkg_perms:
        req_perms = [str(p) for p in (dev_pkg.get("requested_permissions") or []) if p]
        grant_perms = [str(p) for p in (dev_pkg.get("granted_permissions") or []) if p]
        combined_perms: list[tuple[str, str]] = []
        seen_p: set[str] = set()
        for idx, p in enumerate(req_perms):
            if p not in seen_p:
                seen_p.add(p)
                combined_perms.append((p, f"{dev_pkg_rel}#requested_permissions[{idx}]"))
        for idx, p in enumerate(grant_perms):
            if p not in seen_p:
                seen_p.add(p)
                combined_perms.append((p, f"{dev_pkg_rel}#granted_permissions[{idx}]"))

        for perm, ev in combined_perms:
            if perm in _PERMISSION_DESCRIPTIONS:
                _add_ioc(
                    itype="permission",
                    value=perm,
                    source=["dynamic"],
                    severity="medium",
                    evidence=[ev],
                    reason=f"{_PERMISSION_DESCRIPTIONS[perm]} (terbaca via parser Android karena manifest dirusak)",
                    attribution="app",
                )
    else:
        for idx, perm in enumerate(static_perms):
            if perm in _PERMISSION_DESCRIPTIONS:
                _add_ioc(
                    itype="permission",
                    value=perm,
                    source=["static"],
                    severity="medium",
                    evidence=[f"static.json#permissions[{idx}]"],
                    reason=_PERMISSION_DESCRIPTIONS[perm],
                    attribution="app",
                )

    # 2. Hardcoded secrets
    for idx, sec in enumerate(static_secrets):
        if not isinstance(sec, dict):
            continue
        sval = str(sec.get("value") or "").strip()
        stype = str(sec.get("type") or "secret")
        if sval:
            _add_ioc(
                itype="secret",
                value=sval,
                source=["static"],
                severity="high",
                evidence=[f"static.json#secrets[{idx}]"],
                reason=f"Kredensial/kunci tertanam di dalam APK ({stype})",
                attribution="app",
            )

    # 3. IP Addresses (gabungan statis + dinamis)
    static_ip_map = {ip: f"static.json#network.ips[{i}]" for i, ip in enumerate(static_ips)}
    all_ips = sorted(set(static_ip_map) | set(dns_ips) | set(har_ips) | {h for h in hook_hosts if _is_ip_literal(h)})
    for ip_val in all_ips:
        if _is_internal_or_loopback_ip(ip_val):
            continue
        sources: list[str] = []
        ev_list: list[str] = []
        if ip_val in static_ip_map:
            sources.append("static")
            ev_list.append(static_ip_map[ip_val])
        in_dynamic = False
        before_start = True
        has_post = False
        if ip_val in hook_hosts:
            in_dynamic = True
            before_start = False
            ev_list.extend(hook_hosts[ip_val])
        if ip_val in dns_ips:
            in_dynamic = True
            if not dns_ips[ip_val]["before_start"]:
                before_start = False
            ev_list.extend(dns_ips[ip_val]["evidence"])
        if ip_val in har_ips:
            in_dynamic = True
            if not har_ips[ip_val]["before_start"]:
                before_start = False
            if har_ips[ip_val]["has_post"]:
                has_post = True
            ev_list.extend(har_ips[ip_val]["evidence"])
        if in_dynamic:
            sources.append("dynamic")

        if ip_val in hook_hosts or "static" in sources:
            attr = "app"
        elif before_start:
            attr = "background"
        else:
            attr = "unattributed"

        if in_dynamic:
            sev = "high"
            extra = " dan menerima HTTP POST" if has_post else ""
            rsn = f"Alamat IP literal dihubungi saat runtime{extra}"
        else:
            sev = "low" if is_bulk_domain_app else "medium"
            rsn = "Alamat IP literal ditemukan pada string statis APK"

        _add_ioc("ip", ip_val, sources, sev, ev_list, rsn, attr)

    # 4. Domains (gabungan statis + dinamis)
    static_dom_map = {d: f"static.json#network.domains[{i}]" for i, d in enumerate(static_domains)}
    all_domains = sorted(
        set(static_dom_map)
        | set(dns_hosts)
        | set(har_hosts)
        | {h for h in hook_hosts if not _is_ip_literal(h) and "." in h}
    )
    for dom in all_domains:
        if _is_ip_literal(dom):
            continue
        sources = []
        ev_list = []
        if dom in static_dom_map:
            sources.append("static")
            ev_list.append(static_dom_map[dom])

        in_dynamic = False
        before_start = True
        has_post = False
        if dom in hook_hosts:
            in_dynamic = True
            before_start = False
            ev_list.extend(hook_hosts[dom])
        if dom in dns_hosts:
            in_dynamic = True
            if not dns_hosts[dom]["before_start"]:
                before_start = False
            ev_list.extend(dns_hosts[dom]["evidence"])
        if dom in har_hosts:
            in_dynamic = True
            if not har_hosts[dom]["before_start"]:
                before_start = False
            if har_hosts[dom]["has_post"]:
                has_post = True
            ev_list.extend(har_hosts[dom]["evidence"])
        if in_dynamic:
            sources.append("dynamic")

        benign = _is_benign_service_domain(dom)
        os_bg = _is_os_background_host(dom)

        if dom in hook_hosts:
            attr = "app"
        elif in_dynamic and before_start:
            attr = "background"
        elif os_bg and "static" not in sources:
            attr = "background"
        elif "static" in sources and not os_bg:
            attr = "app"
        else:
            attr = "unattributed"

        c2_reasons = _suspicious_c2_reasons(dom, has_post=has_post)
        if benign:
            sev = "low"
            rsn = "Domain layanan umum / SDK pihak ketiga"
        elif in_dynamic and c2_reasons:
            sev = "high"
            rsn = f"Domain mencurigakan dihubungi saat runtime ({', '.join(c2_reasons)})"
        elif in_dynamic:
            sev = "medium"
            rsn = "Domain eksternal dihubungi saat analisis dinamis"
        else:
            if is_bulk_domain_app:
                sev = "low"
                rsn = "Domain data/konfigurasi statis (aplikasi memuat >300 domain)"
            elif c2_reasons:
                sev = "medium"
                rsn = f"Domain statis dengan ciri mencurigakan ({', '.join(c2_reasons)})"
            else:
                sev = "low" if len(static_domains) > 50 else "medium"
                rsn = "Domain ditemukan dalam string statis APK"

        _add_ioc("domain", dom, sources, sev, ev_list, rsn, attr)

    # 5. URLs (gabungan statis + dinamis)
    static_url_map = {u: f"static.json#network.urls[{i}]" for i, u in enumerate(static_urls)}
    all_urls = sorted(set(static_url_map) | set(har_urls) | set(hook_urls))
    for url_val in all_urls:
        host = _extract_host(url_val)
        sources = []
        ev_list = []
        if url_val in static_url_map:
            sources.append("static")
            ev_list.append(static_url_map[url_val])

        in_dynamic = False
        before_start = True
        has_post = False
        if url_val in hook_urls:
            in_dynamic = True
            before_start = False
            ev_list.extend(hook_urls[url_val])
        if url_val in har_urls:
            in_dynamic = True
            if not har_urls[url_val]["before_start"]:
                before_start = False
            if har_urls[url_val]["has_post"]:
                has_post = True
            ev_list.extend(har_urls[url_val]["evidence"])
        if in_dynamic:
            sources.append("dynamic")

        benign = _is_benign_service_domain(host)
        os_bg = _is_os_background_host(host)

        if url_val in hook_urls:
            attr = "app"
        elif in_dynamic and before_start:
            attr = "background"
        elif os_bg and "static" not in sources:
            attr = "background"
        elif "static" in sources and not os_bg:
            attr = "app"
        else:
            attr = "unattributed"

        c2_reasons = _suspicious_c2_reasons(host, has_post=has_post)
        if benign:
            sev = "low"
            rsn = "URL layanan umum / analitik / CDN"
        elif in_dynamic and (has_post or c2_reasons):
            sev = "high"
            rsn = f"URL mencurigakan dihubungi saat runtime ({', '.join(c2_reasons)})"
        elif in_dynamic:
            sev = "medium"
            rsn = "URL dihubungi saat analisis dinamis"
        else:
            if is_bulk_domain_app:
                sev = "low"
                rsn = "URL konfigurasi/mirror statis (aplikasi memuat >300 endpoint)"
            elif c2_reasons:
                sev = "medium"
                rsn = f"URL statis dengan host mencurigakan ({', '.join(c2_reasons)})"
            else:
                sev = "low"
                rsn = "URL tertanam dalam string statis APK"

        _add_ioc("url", url_val, sources, sev, ev_list, rsn, attr)

    # 6. Sample SHA-256 hash
    _add_ioc(
        itype="hash",
        value=sha256_hex,
        source=["static"],
        severity="low",
        evidence=["custody.jsonl#hash_input"],
        reason="SHA-256 sampel APK yang dianalisis",
        attribution="app",
    )

    # 7. Behaviours (hanya dari bukti runtime nyata di hooks.log, bukan permission statis)
    behaviours: list[dict[str, Any]] = []
    seen_beh: set[str] = set()
    for api_name, ev_ref in hook_apis:
        low_api = api_name.lower()
        cat = ""
        desc = ""
        sev = "medium"
        if "dexclassloader" in low_api or "pathclassloader" in low_api or "loadclass" in low_api:
            cat = "dynamic_code_loading"
            desc = f"Memuat kode/DEX tambahan secara dinamis saat runtime ({api_name})"
            sev = "high"
        elif "sms" in low_api:
            cat = "sms_access"
            desc = f"Mengakses atau mengirim SMS melalui API runtime ({api_name})"
            sev = "high"
        elif "cipher" in low_api or "secretkey" in low_api:
            cat = "crypto_operation"
            desc = f"Melakukan operasi kriptografi saat runtime ({api_name})"
            sev = "medium"
        elif "runtime.exec" in low_api or "processbuilder" in low_api:
            cat = "command_execution"
            desc = f"Menjalankan perintah sistem/shell saat runtime ({api_name})"
            sev = "high"
        if cat and cat not in seen_beh:
            seen_beh.add(cat)
            behaviours.append({
                "category": cat,
                "description": desc,
                "severity": sev,
                "source": ["dynamic"],
                "evidence": [ev_ref],
                "attribution": "app",
            })

    iocs_doc: dict[str, Any] = {
        "sample": {
            "sha256": sha256_hex,
            "md5": md5_hex,
            "package": package,
        },
        "iocs": iocs,
        "behaviours": behaviours,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    out_path = case_dir / "iocs.json"
    out_path.write_text(json.dumps(iocs_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    log_custody(
        case_dir,
        actor="indicator_builder",
        action="build_iocs",
        target="iocs.json",
        note=f"selesai menyusun {len(iocs)} IOC dan {len(behaviours)} perilaku",
    )
    return out_path