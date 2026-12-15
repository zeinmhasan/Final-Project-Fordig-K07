"""Mengubah hasil analisis (konteks yang sama dengan laporan teknis) menjadi tampilan untuk orang awam."""
from __future__ import annotations

import re
from pathlib import Path

from modules.report.report_builder import _parse_ts, build_context

# kata kunci nama perilaku (dari Detect) -> (ikon, penjelasan awam)
_EXPLAIN = [
    (("mencegat sms", "otp"), "sms", "Bisa membaca SMS yang masuk, termasuk kode OTP dari bank, lalu memakainya untuk mengambil alih akun."),
    (("membaca sms",), "sms", "Bisa membaca isi SMS di HP: percakapan pribadi dan kode OTP."),
    (("mengirim sms",), "sms", "Bisa mengirim SMS diam-diam, misalnya ke nomor premium (pulsa terkuras) atau menyebarkan dirinya."),
    (("log panggilan",), "privasi", "Bisa melihat riwayat telepon: siapa yang Anda hubungi dan kapan."),
    (("kontak",), "privasi", "Bisa membaca daftar kontak, biasanya untuk menyebarkan penipuan ke teman-teman Anda."),
    (("id perangkat", "nomor telepon"), "privasi", "Mengambil identitas HP (nomor telepon/ID perangkat) untuk melacak korban."),
    (("lokasi",), "privasi", "Bisa mengetahui lokasi HP Anda."),
    (("merekam audio",), "privasi", "Bisa merekam suara lewat mikrofon."),
    (("kamera",), "privasi", "Bisa memakai kamera."),
    (("accessibility",), "kendali", "Bisa membaca layar dan menekan tombol atas nama Anda. Teknik khas trojan perbankan."),
    (("overlay",), "kendali", "Bisa menampilkan halaman login palsu di atas aplikasi bank untuk mencuri kata sandi."),
    (("device admin",), "kendali", "Meminta hak admin agar sulit dihapus dan bisa mengunci HP."),
    (("notifikasi",), "sms", "Bisa membaca semua notifikasi, termasuk kode OTP yang masuk lewat notifikasi."),
    (("memasang / menghapus",), "kendali", "Bisa memasang atau menghapus aplikasi lain tanpa sepengetahuan Anda."),
    (("payload tersembunyi", "mendekripsi"), "kode", "Menyembunyikan kode jahat dalam bentuk terenkripsi dan baru membukanya saat dijalankan, supaya lolos pemeriksaan."),
    (("proteksi/payload",), "kode", "Membawa file tersembunyi yang biasanya berisi kode jahat tahap berikutnya."),
    (("kode secara dinamis",), "kode", "Memuat kode tambahan saat berjalan. Sering dipakai untuk menyembunyikan bagian jahatnya."),
    (("perintah shell",), "kode", "Menjalankan perintah sistem Android secara langsung."),
    (("otomatis saat perangkat menyala",), "kendali", "Otomatis aktif setiap HP dinyalakan."),
    (("enkripsi",), "kode", "Mengenkripsi data, misalnya untuk menyamarkan data yang dikirim."),
    (("telegram", "pastebin", "kanal eksfiltrasi"), "kirim", "Mengirim atau mengambil data lewat layanan umum (Telegram/Pastebin) agar server penjahat sulit dilacak."),
    (("mengirim data perangkat",), "kirim", "Mengirim informasi tentang HP Anda ke server milik penjahat."),
    (("menghubungi",), "kirim", "Mencoba menghubungi beberapa server saat dijalankan."),
]

_PERM_TEXT = {
    "READ_SMS": "Membaca SMS", "RECEIVE_SMS": "Menerima SMS", "SEND_SMS": "Mengirim SMS",
    "READ_CONTACTS": "Membaca kontak", "WRITE_CONTACTS": "Mengubah kontak", "READ_CALL_LOG": "Membaca riwayat telepon",
    "CALL_PHONE": "Menelepon langsung", "READ_PHONE_STATE": "Membaca status & identitas HP",
    "READ_PHONE_NUMBERS": "Membaca nomor telepon", "ACCESS_FINE_LOCATION": "Lokasi akurat (GPS)",
    "ACCESS_COARSE_LOCATION": "Lokasi perkiraan", "ACCESS_BACKGROUND_LOCATION": "Lokasi saat tidak dipakai",
    "RECORD_AUDIO": "Merekam suara", "CAMERA": "Kamera", "SYSTEM_ALERT_WINDOW": "Tampil di atas aplikasi lain",
    "BIND_ACCESSIBILITY_SERVICE": "Mengendalikan layar (Accessibility)", "BIND_DEVICE_ADMIN": "Admin perangkat",
    "REQUEST_INSTALL_PACKAGES": "Memasang aplikasi lain", "REQUEST_DELETE_PACKAGES": "Menghapus aplikasi lain",
    "QUERY_ALL_PACKAGES": "Melihat semua aplikasi terpasang", "READ_EXTERNAL_STORAGE": "Membaca file",
    "WRITE_EXTERNAL_STORAGE": "Menulis file", "MANAGE_EXTERNAL_STORAGE": "Akses penuh semua file",
    "BIND_NOTIFICATION_LISTENER_SERVICE": "Membaca semua notifikasi", "RECEIVE_BOOT_COMPLETED": "Aktif saat HP menyala",
    "GET_ACCOUNTS": "Melihat akun di HP", "READ_CALENDAR": "Membaca kalender", "BODY_SENSORS": "Sensor tubuh",
    "USE_FULL_SCREEN_INTENT": "Layar penuh mendadak", "BIND_VPN_SERVICE": "Membuat VPN (bisa menyadap semua trafik)",
    "FOREGROUND_SERVICE": "Berjalan terus di latar depan", "WAKE_LOCK": "Mencegah HP tidur", "POST_NOTIFICATIONS": "Mengirim notifikasi",
}

_CAT_LABEL = {"sms": "SMS & OTP", "privasi": "Data pribadi", "kendali": "Mengambil alih HP",
              "kode": "Kode tersembunyi", "kirim": "Mengirim data", "lain": "Lainnya"}

_TEST_TEXT = {
    "namespace sandbox aktif": "Ruang jaringan khusus sandbox aktif",
    "ping 8.8.8.8": "Tidak ada jalan ke internet (ping ke 8.8.8.8 gagal)",
    "TCP 1.1.1.1:4444": "Koneksi ke port lain di internet ditolak",
    "DNS example.com": "Semua nama situs dijawab DNS palsu",
    "HTTP example.com": "Akses web dijawab server palsu",
    "HTTPS example.com": "Akses web terenkripsi (HTTPS) juga dijawab server palsu",
    "HTTP ke IP publik langsung": "Menghubungi IP langsung pun tetap dijawab server palsu",
}

_SOURCE_LABEL = {"custody": "Pengamanan bukti", "sandbox": "Sandbox", "hook": "Aksi aplikasi",
                 "dns": "Cari alamat server", "http": "Kirim/ambil data"}


def explain_behaviour(name: str) -> tuple[str, str]:
    low = name.lower()
    for keys, cat, text in _EXPLAIN:
        if any(k in low for k in keys):
            return cat, text
    return "lain", "Perilaku yang ditandai alat analisis sebagai berisiko."


def perm_text(full: str) -> str:
    short = full.split(".")[-1]
    return _PERM_TEXT.get(short, short.replace("_", " ").capitalize())


def _host(v: str) -> str:
    m = re.match(r"^[a-z]+://([^/:?#]+)", v or "", re.I)
    return (m.group(1) if m else v or "").lower()


def _observed(i: dict) -> bool:
    return any(e.startswith(("dns.log", "flows.har", "hooks.log")) for e in i.get("evidence") or [])


def destinations(iocs: list[dict]) -> list[dict]:
    """Tujuan jaringan (domain/IP) beserta URL-nya, untuk peta 'ke mana aplikasi mengirim data'."""
    dests: dict[str, dict] = {}
    order = {"high": 0, "medium": 1, "low": 2}
    for i in iocs:
        if i.get("type") not in ("domain", "ip", "url"):
            continue
        host = _host(i["value"]) if i["type"] == "url" else i["value"].lower()
        d = dests.setdefault(host, {"host": host, "kind": "ip" if re.match(r"^\d+\.\d+\.\d+\.\d+$", host) else "domain",
                                    "severity": "low", "urls": [], "observed": False, "hidden": False,
                                    "attribution": None, "reason": ""})
        if order.get(i.get("severity"), 3) < order.get(d["severity"], 3):
            d["severity"] = i.get("severity")
            d["reason"] = i.get("reason") or d["reason"]
        if i["type"] == "url" and len(d["urls"]) < 5:
            d["urls"].append(i["value"])
        d["observed"] = d["observed"] or _observed(i)
        d["hidden"] = d["hidden"] or bool(i.get("evidence")) and all(
            e.startswith("dynamic/dropped/") for e in i["evidence"])
        d["attribution"] = d["attribution"] or i.get("attribution")
        if not d["reason"]:
            d["reason"] = i.get("reason") or ""
    out = sorted(dests.values(), key=lambda d: (order.get(d["severity"], 3), not d["observed"], d["host"]))
    return [d for d in out if d["severity"] in ("high", "medium") or d["observed"]][:24]


def classify(iocs: list[dict], behaviours: list[dict]) -> tuple[str, list[str]]:
    """Tingkat kesimpulan + alasan. iocs tanpa trafik latar OS.

    danger : ada temuan risiko tinggi
    warn   : ada kemampuan sensitif yang terlihat saat dijalankan, atau >= 2 kemampuan sensitif di kode
    ok     : selain itu (server yang dihubungi tanpa tanda khas penjahat tidak menentukan kesimpulan)
    """
    high = [b["name"] for b in behaviours if b.get("severity") == "high"]
    high += [f"{i['type']} {i['value']}" for i in iocs if i.get("severity") == "high"]
    if high:
        return "danger", high
    medium = [b for b in behaviours if b.get("severity") == "medium"]
    seen = [b for b in medium if b.get("observed") or "dynamic" in (b.get("basis") or "")]
    if seen or len(medium) >= 2:
        return "warn", [b["name"] for b in (seen or medium)]
    return "ok", [b["name"] for b in medium]


def verdict(ctx: dict) -> dict:
    level, reasons = classify(ctx["iocs"], ctx["behaviours"])
    extract = (ctx["steps"].get("extract") or {}).get("status")
    if level == "danger":
        v = {"level": "danger", "title": "Berbahaya",
             "text": "Aplikasi ini menunjukkan perilaku khas malware. Jangan dipasang di HP."}
    elif level == "warn":
        v = {"level": "warn", "title": "Perlu diwaspadai",
             "text": "Tidak ada tanda kuat malware, tetapi aplikasi punya kemampuan sensitif: "
                     + "; ".join(reasons[:4]).lower()
                     + ". Wajar untuk sebagian aplikasi resmi (mis. toko aplikasi); pastikan sumbernya terpercaya."}
    else:
        v = {"level": "ok", "title": "Tidak ditemukan indikasi berbahaya",
             "text": "Dalam waktu pengamatan ini tidak terlihat perilaku berisiko. Ini bukan jaminan aplikasi 100% aman."}
    if extract == "error":
        v["partial"] = "Aplikasi tidak bisa dijalankan di sandbox, jadi hasil hanya dari pemeriksaan isi file (statis)."
    elif extract == "skipped":
        v["partial"] = "Aplikasi tidak dijalankan (mode statis saja)."
    return v


_INTERESTING_HOOKS = {"sms", "contacts", "device_id", "location", "dex_load", "exec", "network", "dns", "crypto"}


def timeline_points(ctx: dict) -> dict:
    """Titik-titik timeline untuk grafik: detik relatif terhadap saat sampel dijalankan."""
    events = [e for e in ctx["timeline"] if e.get("dt")]
    # Grafik hanya menampilkan jendela analisis. Entri custody sesudahnya (mis. laporan dibuat ulang)
    # tetap ada di custody log dan tabel laporan, tetapi akan menarik sumbu waktu berjam-jam ke kanan.
    end = _parse_ts(ctx.get("finished_utc"))
    if end:
        events = [e for e in events if e["dt"] <= end]
    if not events:
        return {"points": [], "lanes": []}
    start = next((e["dt"] for e in events if e.get("kind") == "start"), None)
    t0 = start or events[0]["dt"]
    pts = []
    for e in events:
        if e["source"] == "hook" and e["kind"] not in _INTERESTING_HOOKS:
            continue
        pts.append({"t": round((e["dt"] - t0).total_seconds(), 2), "lane": e["source"], "kind": e["kind"],
                    "text": e["text"][:160], "ts": e["ts"]})
    lanes = [s for s in ("custody", "sandbox", "hook", "dns", "http") if any(p["lane"] == s for p in pts)]
    return {"points": pts[:1500], "lanes": [{"id": s, "label": _SOURCE_LABEL[s]} for s in lanes],
            "start_label": "sampel dijalankan" if start else None}


def case_view(case_dir: Path, mb: dict | None = None) -> dict:
    ctx = build_context(case_dir)
    behaviours = []
    for b in ctx["behaviours"]:
        cat, text = explain_behaviour(b["name"])
        basis = b.get("basis") or ""
        behaviours.append({"name": b["name"], "severity": b.get("severity"), "cat": cat, "cat_label": _CAT_LABEL[cat],
                           "explain": text, "seen_running": "dynamic" in basis or bool(b.get("observed")),
                           "evidence": b.get("evidence") or []})
    groups: dict[str, list] = {}
    for b in behaviours:
        groups.setdefault(b["cat"], []).append(b)

    perms = [{"name": p["name"], "text": perm_text(p["name"])} for p in ctx["dangerous_permissions"]]
    secrets = [i for i in ctx["iocs"] if i.get("type") == "secret"]
    lab = ctx.get("lab") or {}
    st = (lab.get("selftest") or {}) if lab else {}
    tests = [{**x, "friendly": _TEST_TEXT.get(x.get("test"), x.get("test"))} for x in st.get("tests") or []]
    iso = ctx["isolation"]
    steps = ctx["steps"]

    return {
        "ctx": ctx,
        "case_id": ctx["case_id"],
        "sample": ctx["sample"],
        "verdict": verdict(ctx),
        "summary_lines": [ln.replace("dipisahkan ke Lampiran F", "dipisahkan dari temuan")
                          .replace("lihat bagian Payload", "lihat bagian kode tersembunyi")
                          for ln in ctx["summary_lines"]],
        "sev": ctx["sev_count"],
        "behaviours": behaviours,
        "groups": [{"cat": c, "label": _CAT_LABEL[c], "entries": groups[c]}
                   for c in ("sms", "kendali", "kirim", "kode", "privasi", "lain") if c in groups],
        "permissions": perms,
        "other_permission_count": len(ctx["other_permissions"]),
        "destinations": destinations(ctx["iocs"]),
        "background_count": len(ctx["background_iocs"]),
        "secrets": secrets,
        "payloads": ctx["payloads"],
        "timeline": timeline_points(ctx),
        "proof": {
            "sha256": ctx["sample"]["sha256"], "md5": ctx["sample"]["md5"],
            "integrity": (ctx["integrity"] or {}).get("input_unchanged"),
            "chain_ok": ctx["chain"]["ok"], "chain_entries": ctx["chain"]["entries"],
            "chain_msg": ctx["chain"]["message"],
            "selftest_pass": st.get("pass"), "tests": tests,
            "isolation_status": iso["status"], "isolation_label": iso.get("label"),
            "isolation_reason": iso.get("reason"),
            "checked": iso.get("checked"), "upstream_blocked": lab.get("upstream_connections_blocked"),
            "dns_queries": lab.get("dns_queries"), "http_requests": lab.get("http_requests"),
        },
        "steps": [{"name": k, "status": v.get("status"), "message": v.get("message")} for k, v in steps.items()],
        "mb": mb,
        "has_pdf": (case_dir / "report.pdf").is_file(),
        "has_report": (case_dir / "report.html").is_file(),
    }


def case_card(case_dir: Path) -> dict | None:
    """Ringkasan pendek untuk daftar riwayat (tanpa membangun konteks penuh)."""
    import json
    try:
        summ = json.loads((case_dir / "triage_summary.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    try:
        iocs = json.loads((case_dir / "iocs.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        iocs = {}
    fg = [i for i in iocs.get("iocs", []) if i.get("attribution") != "background"]
    beh = iocs.get("behaviours", [])
    high = sum(1 for i in fg + beh if i.get("severity") == "high")
    med = sum(1 for i in fg + beh if i.get("severity") == "medium")
    level, _ = classify(fg, beh)
    return {"sha256": case_dir.name, "package": (iocs.get("sample") or {}).get("package") or "(tidak terbaca)",
            "file": Path((summ.get("sample") or {}).get("input", "")).name,
            "when": summ.get("finished_utc") or summ.get("started_utc") or "",
            "level": level, "title": {"danger": "Berbahaya", "warn": "Perlu diwaspadai", "ok": "Tidak ada indikasi"}[level],
            "high": high, "medium": med,
            "extract": ((summ.get("steps") or {}).get("extract") or {}).get("status")}
