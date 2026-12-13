from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from modules.common.custody import hash_file, log_custody, read_custody, utc_now

# Domain latar belakang bawaan Android/Google yang bukan aktivitas aplikasi
BACKGROUND_DOMAINS = {
    "connectivitycheck.gstatic.com",
    "clients3.google.com",
    "clients4.google.com",
    "time.android.com",
    "mtalk.google.com",
    "android.clients.google.com",
    "play.googleapis.com",
    "www.googleapis.com",
    "firebaseinstallations.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    "update.googleapis.com",
    "dl.google.com",
}

# Klasifikasi permission berbahaya
HIGH_RISK_PERMISSIONS = {
    "android.permission.READ_SMS": "Dapat membaca pesan SMS masuk (risiko pencurian OTP)",
    "android.permission.RECEIVE_SMS": "Dapat mencegat SMS masuk secara diam-diam",
    "android.permission.SEND_SMS": "Dapat mengirim SMS berbayar atau menyebar tautan berbahaya",
    "android.permission.RECEIVE_MMS": "Dapat mencegat pesan MMS",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "Accessibility service sering dipakai trojan perbankan untuk overlay & keylogging",
    "android.permission.REQUEST_INSTALL_PACKAGES": "Dapat memasang APK tambahan (dropper) tanpa lewat Play Store",
    "android.permission.READ_CALL_LOG": "Dapat membaca riwayat panggilan telepon",
    "android.permission.PROCESS_OUTGOING_CALLS": "Dapat memantau atau mengalihkan panggilan keluar",
}

MEDIUM_RISK_PERMISSIONS = {
    "android.permission.READ_CONTACTS": "Dapat mengakses daftar kontak pengguna",
    "android.permission.WRITE_CONTACTS": "Dapat memodifikasi daftar kontak pengguna",
    "android.permission.ACCESS_FINE_LOCATION": "Dapat melacak lokasi GPS presisi perangkat",
    "android.permission.ACCESS_COARSE_LOCATION": "Dapat melacak perkiraan lokasi perangkat",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "Dapat melacak lokasi di latar belakang",
    "android.permission.CAMERA": "Dapat mengakses kamera perangkat",
    "android.permission.RECORD_AUDIO": "Dapat merekam suara melalui mikrofon",
    "android.permission.READ_PHONE_STATE": "Dapat membaca IMEI, nomor telepon, dan status jaringan",
    "android.permission.READ_PHONE_NUMBERS": "Dapat membaca nomor telepon perangkat",
    "android.permission.SYSTEM_ALERT_WINDOW": "Dapat menampilkan jendela overlay di atas aplikasi lain",
    "android.permission.RECEIVE_BOOT_COMPLETED": "Dapat berjalan otomatis saat perangkat dinyalakan ulang",
    "android.permission.WRITE_SETTINGS": "Dapat mengubah pengaturan sistem perangkat",
}

RE_IP = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$")


def _is_background_host(host: str) -> bool:
    h = host.lower().strip(".")
    if not h:
        return False
    if h in BACKGROUND_DOMAINS:
        return True
    return h.endswith((".gstatic.com", ".googleapis.com", ".gvt1.com", ".gvt2.com"))


def _load_json_safe(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _load_jsonl_safe(path: Path) -> list[tuple[int, dict[str, Any]]]:
    """Kembalikan list (nomor_baris_1_based, objek_json)."""
    if not path.is_file():
        return []
    rows: list[tuple[int, dict[str, Any]]] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                rows.append((idx, obj))
        except json.JSONDecodeError:
            continue
    return rows


def _resolve_sample_meta(case_dir: Path, static_data: dict[str, Any]) -> dict[str, str]:
    s_info = static_data.get("sample") if isinstance(static_data.get("sample"), dict) else {}
    sha256 = str(s_info.get("sha256") or "")
    package = str(static_data.get("package") or "")
    md5 = ""

    # Cari MD5 dari custody log atau file APK kerja
    for entry in read_custody(case_dir):
        if entry.get("action") in ("hash_input", "extract_zip") and entry.get("md5"):
            md5 = str(entry["md5"])
            if not sha256 and entry.get("sha256"):
                sha256 = str(entry["sha256"])
            break

    work_apk = case_dir / "work" / "sample.apk"
    if (not sha256 or not md5) and work_apk.is_file():
        calc_sha, calc_md5 = hash_file(work_apk)
        sha256 = sha256 or calc_sha
        md5 = md5 or calc_md5

    if not sha256:
        sha256 = "0" * 64
    if not md5:
        md5 = "0" * 32

    return {"sha256": sha256, "md5": md5, "package": package}


def run(case_dir: Path) -> Path:
    """Gabungkan temuan statis + dinamis menjadi `case_dir/iocs.json`."""
    case_dir = Path(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)

    static_data = _load_json_safe(case_dir / "static.json")
    hooks_rows = _load_jsonl_safe(case_dir / "hooks.log")
    dns_rows = _load_jsonl_safe(case_dir / "dns.log")
    har_data = _load_json_safe(case_dir / "flows.har")

    sample_meta = _resolve_sample_meta(case_dir, static_data)

    # Kumpulan IOC unik dengan key (type, value)
    ioc_map: dict[tuple[str, str], dict[str, Any]] = {}

    def add_ioc(
        ioc_type: str,
        value: str,
        source: str,
        evidence: str,
        reason: str,
        base_severity: str = "medium",
        attribution: str = "app",
    ) -> None:
        val = value.strip()
        if not val:
            return
        key = (ioc_type, val)
        if key not in ioc_map:
            ioc_map[key] = {
                "type": ioc_type,
                "value": val,
                "source": [source],
                "severity": base_severity,
                "evidence": [evidence],
                "reason": reason,
                "attribution": attribution,
            }
        else:
            item = ioc_map[key]
            if source not in item["source"]:
                item["source"].append(source)
            if evidence not in item["evidence"]:
                item["evidence"].append(evidence)
            # Eskalasi severity jika terbukti muncul di statis DAN dinamis
            if "static" in item["source"] and "dynamic" in item["source"] and item["attribution"] == "app":
                item["severity"] = "high"
                item["reason"] = f"{item['reason']} (tertanam secara statis dan aktif dihubungi saat runtime)"
            elif base_severity == "high" and item["severity"] != "high":
                item["severity"] = "high"

    # ------------------------------------------------------------------
    # 1. Ekstrak indikator dari static.json
    # ------------------------------------------------------------------
    net_static = static_data.get("network") if isinstance(static_data.get("network"), dict) else {}

    for idx, d_item in enumerate(net_static.get("domains") or []):
        if isinstance(d_item, dict) and d_item.get("value"):
            dom = str(d_item["value"]).lower()
            bg = _is_background_host(dom)
            add_ioc(
                "domain",
                dom,
                "static",
                f"static.json#network.domains[{idx}]",
                "Domain tertanam dalam kode/resource APK",
                base_severity="low" if bg else "medium",
                attribution="background" if bg else "app",
            )

    for idx, u_item in enumerate(net_static.get("urls") or []):
        if isinstance(u_item, dict) and u_item.get("value"):
            url_val = str(u_item["value"])
            host = (urlparse(url_val).hostname or "").lower()
            bg = _is_background_host(host)
            add_ioc(
                "url",
                url_val,
                "static",
                f"static.json#network.urls[{idx}]",
                "URL endpoint tertanam dalam kode/resource APK",
                base_severity="low" if bg else "medium",
                attribution="background" if bg else "app",
            )

    for idx, ip_item in enumerate(net_static.get("ips") or []):
        if isinstance(ip_item, dict) and ip_item.get("value"):
            add_ioc(
                "ip",
                str(ip_item["value"]),
                "static",
                f"static.json#network.ips[{idx}]",
                "Alamat IP hardcoded ditemukan dalam kode/resource APK",
                base_severity="medium",
                attribution="app",
            )

    secrets_static = static_data.get("secrets") or []
    for idx, sec in enumerate(secrets_static):
        if isinstance(sec, dict) and sec.get("value"):
            stype = sec.get("type", "secret")
            add_ioc(
                "secret",
                str(sec["value"]),
                "static",
                f"static.json#secrets[{idx}]",
                f"Kredensial/token hardcoded terdeteksi ({stype})",
                base_severity="high",
                attribution="app",
            )

    perms_static = static_data.get("permissions") or []
    perm_ev_map: dict[str, str] = {}
    for idx, p_item in enumerate(perms_static):
        if not isinstance(p_item, dict) or not p_item.get("name"):
            continue
        pname = str(p_item["name"])
        ev_str = f"static.json#permissions[{idx}]"
        perm_ev_map[pname] = ev_str
        if pname in HIGH_RISK_PERMISSIONS:
            add_ioc("permission", pname, "static", ev_str, HIGH_RISK_PERMISSIONS[pname], base_severity="high")
        elif pname in MEDIUM_RISK_PERMISSIONS:
            add_ioc("permission", pname, "static", ev_str, MEDIUM_RISK_PERMISSIONS[pname], base_severity="medium")

    # ------------------------------------------------------------------
    # 2. Ekstrak indikator dari dns.log, flows.har, dan hooks.log (dinamis)
    # ------------------------------------------------------------------
    for line_no, d_ev in dns_rows:
        query = str(d_ev.get("query") or "").lower().strip(".")
        if not query:
            continue
        bg = _is_background_host(query)
        add_ioc(
            "domain",
            query,
            "dynamic",
            f"dns.log:{line_no}",
            "Domain di-resolve oleh sistem/aplikasi saat eksekusi sandbox"
            if not bg
            else "Trafik DNS latar belakang layanan Android/Google",
            base_severity="low" if bg else "medium",
            attribution="background" if bg else "app",
        )

    har_entries = []
    if isinstance(har_data.get("log"), dict) and isinstance(har_data["log"].get("entries"), list):
        har_entries = har_data["log"]["entries"]

    for idx, ent in enumerate(har_entries):
        if not isinstance(ent, dict):
            continue
        req = ent.get("request") if isinstance(ent.get("request"), dict) else {}
        url_val = str(req.get("url") or "")
        if not url_val:
            continue
        parsed = urlparse(url_val)
        host = (parsed.hostname or "").lower()
        bg = _is_background_host(host)
        ev_har = f"flows.har#log.entries[{idx}]"

        add_ioc(
            "url",
            url_val,
            "dynamic",
            ev_har,
            f"Request HTTP/HTTPS ({req.get('method', 'GET')}) terekam saat runtime"
            if not bg
            else "Request HTTP/HTTPS latar belakang layanan Android/Google",
            base_severity="low" if bg else "medium",
            attribution="background" if bg else "app",
        )
        if host:
            if RE_IP.fullmatch(host):
                add_ioc("ip", host, "dynamic", ev_har, "IP tujuan koneksi saat runtime", base_severity="medium")
            else:
                add_ioc(
                    "domain",
                    host,
                    "dynamic",
                    ev_har,
                    "Domain tujuan koneksi HTTP/HTTPS saat runtime",
                    base_severity="low" if bg else "medium",
                    attribution="background" if bg else "app",
                )

        # Cocokkan jika secret hardcoded ikut terkirim di URL/body request
        post_text = ""
        if isinstance(req.get("postData"), dict):
            post_text = str(req["postData"].get("text") or "")
        for idx_s, sec in enumerate(secrets_static):
            sval = str(sec.get("value") or "")
            if sval and (sval in url_val or sval in post_text):
                add_ioc("secret", sval, "dynamic", ev_har, "Token/secret hardcoded terdeteksi dikirim lewat jaringan", "high")

    # ------------------------------------------------------------------
    # 3. Pemetaan perilaku (behaviours) dari hooks.log + permission statis
    # ------------------------------------------------------------------
    behaviour_map: dict[str, dict[str, Any]] = {}

    def add_behaviour(name: str, severity: str, evidences: list[str]) -> None:
        if not evidences:
            return
        if name not in behaviour_map:
            behaviour_map[name] = {"name": name, "severity": severity, "evidence": list(dict.fromkeys(evidences))}
        else:
            existing = behaviour_map[name]
            for ev in evidences:
                if ev not in existing["evidence"]:
                    existing["evidence"].append(ev)
            if severity == "high":
                existing["severity"] = "high"

    # Perilaku berbasis permission statis penting
    if "android.permission.BIND_ACCESSIBILITY_SERVICE" in perm_ev_map:
        add_behaviour(
            "Meminta akses Accessibility Service (potensi overlay/keylogging)",
            "high",
            [perm_ev_map["android.permission.BIND_ACCESSIBILITY_SERVICE"]],
        )
    if "android.permission.REQUEST_INSTALL_PACKAGES" in perm_ev_map:
        add_behaviour(
            "Memiliki izin menginstal paket APK lain",
            "high",
            [perm_ev_map["android.permission.REQUEST_INSTALL_PACKAGES"]],
        )

    # Perilaku berbasis API hooks saat runtime
    for line_no, h_ev in hooks_rows:
        cat = str(h_ev.get("category") or "")
        api = str(h_ev.get("api") or "")
        args = h_ev.get("args") if isinstance(h_ev.get("args"), dict) else {}
        ev_hook = f"hooks.log:{line_no}"

        if cat == "sms":
            uri = str(args.get("uri") or "")
            related_perm = [perm_ev_map[p] for p in ("android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS") if p in perm_ev_map]
            if "send" in api.lower():
                add_behaviour("Mengirim SMS dari perangkat", "high", related_perm + [ev_hook])
            else:
                label = f"Membaca SMS ({uri})" if uri else "Mengakses database SMS"
                add_behaviour(label, "high", related_perm + [ev_hook])

        elif cat == "contacts":
            related_perm = [perm_ev_map[p] for p in ("android.permission.READ_CONTACTS",) if p in perm_ev_map]
            add_behaviour("Membaca daftar kontak perangkat", "medium", related_perm + [ev_hook])

        elif cat == "device_id":
            related_perm = [perm_ev_map[p] for p in ("android.permission.READ_PHONE_STATE",) if p in perm_ev_map]
            add_behaviour("Mengambil identifier perangkat (IMEI/Device ID)", "medium", related_perm + [ev_hook])

        elif cat == "location":
            related_perm = [perm_ev_map[p] for p in ("android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION") if p in perm_ev_map]
            add_behaviour("Mengakses lokasi geografis perangkat", "medium", related_perm + [ev_hook])

        elif cat == "exec":
            add_behaviour("Menjalankan perintah shell native (Runtime.exec)", "high", [ev_hook])

        elif cat == "dex_load":
            add_behaviour("Memuat kode DEX tambahan secara dinamis (Dynamic Code Loading)", "high", [ev_hook])

        elif cat == "crypto":
            add_behaviour("Menggunakan operasi kriptografi saat runtime", "low", [ev_hook])

        elif cat == "network":
            url_arg = str(args.get("url") or "")
            if url_arg:
                host = (urlparse(url_arg).hostname or "").lower()
                bg = _is_background_host(host)
                add_ioc(
                    "url",
                    url_arg,
                    "dynamic",
                    ev_hook,
                    "URL dipanggil langsung oleh API jaringan aplikasi",
                    base_severity="low" if bg else "medium",
                    attribution="background" if bg else "app",
                )
                for idx_s, sec in enumerate(secrets_static):
                    sval = str(sec.get("value") or "")
                    if sval and sval in url_arg:
                        add_ioc("secret", sval, "dynamic", ev_hook, "Secret hardcoded digunakan pada panggilan API jaringan", "high")
                if "api.telegram.org" in host:
                    add_behaviour("Komunikasi/eksfiltrasi lewat Telegram Bot API", "high", [ev_hook])
                elif not bg:
                    add_behaviour("Melakukan komunikasi jaringan eksternal", "medium", [ev_hook])

        elif cat == "dns":
            host_arg = str(args.get("host") or "").lower()
            if host_arg:
                bg = _is_background_host(host_arg)
                add_ioc(
                    "domain",
                    host_arg,
                    "dynamic",
                    ev_hook,
                    "Resolusi DNS dipicu oleh aplikasi saat runtime",
                    base_severity="low" if bg else "medium",
                    attribution="background" if bg else "app",
                )

    # Tambahkan IOC hash sampel (severity menyesuaikan apakah ada temuan berisiko tinggi lainnya)
    has_high_finding = any(
        item["severity"] == "high" and item.get("attribution") == "app" for item in ioc_map.values()
    ) or any(b["severity"] == "high" for b in behaviour_map.values())

    add_ioc(
        "hash",
        sample_meta["sha256"],
        "static",
        "custody.jsonl#hash_input",
        "SHA-256 sampel APK yang dianalisis",
        base_severity="high" if has_high_finding else "low",
        attribution="app",
    )

    # Urutkan IOC: severity high -> medium -> low
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    sorted_iocs = sorted(
        ioc_map.values(),
        key=lambda x: (sev_rank.get(x["severity"], 3), x["type"], x["value"]),
    )

    result = {
        "sample": sample_meta,
        "iocs": sorted_iocs,
        "behaviours": list(behaviour_map.values()),
        "generated_at_utc": utc_now(),
    }

    out_path = case_dir / "iocs.json"
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    log_custody(
        case_dir,
        actor="indicator_builder",
        action="build_iocs",
        target="iocs.json",
        note=f"selesai menyusun {len(sorted_iocs)} IOC dan {len(behaviour_map)} perilaku",
    )
    return out_path