"""Modul 4: Detect / Indicator Builder (Peran A).

Menggabungkan temuan statis (static.json) dan dinamis (hooks.log, dns.log, flows.har)
menjadi iocs.json (kontrak §4.5): daftar IOC + daftar perilaku, masing-masing dengan
tingkat risiko, alasan, dan bukti yang menunjuk ke file + baris/lokasi.

Tetap jalan kalau output dinamis tidak ada (mode --static-only).

Cek output:
    python -m modules.common.contracts cases/<sha256>/iocs.json
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from modules.collect import patterns as P
from modules.common.custody import log_custody, read_custody, utc_now

ACTOR = "indicator_builder"
RANK = {"low": 0, "medium": 1, "high": 2}
PERM_EVIDENCE = ("static.json#permissions", "dynamic/device_package.json#requested_permissions")


# ------------------------------------------------------------------ input
def _load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def _load_jsonl(path: Path) -> list[tuple[int, dict]]:
    if not path.is_file():
        return []
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        try:
            obj = json.loads(line) if line.strip() else None
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            out.append((n, obj))
    return out


def _strings_in(obj) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings_in(v)]
    if isinstance(obj, list):
        return [s for v in obj for s in _strings_in(v)]
    return []


def _is_public_ip(s: str) -> bool:
    try:
        return ipaddress.ip_address(s).is_global
    except ValueError:
        return False


def _parse_ts(s) -> datetime | None:
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------ IOC accumulator
@dataclass
class _Ioc:
    type: str
    value: str
    sources: set = field(default_factory=set)
    evidence: list = field(default_factory=list)
    severity: str = "low"
    reasons: list = field(default_factory=list)
    attribution: str | None = None   # app | background | unattributed (khusus IOC jaringan dinamis)

    def add(self, source: str, ev: str):
        self.sources.add(source)
        if ev not in self.evidence:
            self.evidence.append(ev)

    def raise_to(self, sev: str, reason: str):
        if RANK[sev] > RANK[self.severity]:
            self.severity = sev
        if reason not in self.reasons:
            self.reasons.append(reason)


class _Iocs:
    def __init__(self):
        self.items: dict[tuple[str, str], _Ioc] = {}

    def get(self, type_: str, value: str) -> _Ioc:
        key = (type_, value)
        if key not in self.items:
            self.items[key] = _Ioc(type_, value)
        return self.items[key]

    def export(self) -> list[dict]:
        out = []
        for ioc in self.items.values():
            if not ioc.evidence:
                continue
            item = {"type": ioc.type, "value": ioc.value, "source": sorted(ioc.sources),
                    "severity": ioc.severity, "evidence": ioc.evidence,
                    "reason": "; ".join(ioc.reasons) or "-"}
            if ioc.attribution:
                item["attribution"] = ioc.attribution
            out.append(item)
        out.sort(key=lambda x: (-RANK[x["severity"]], x["type"], x["value"]))
        return out


# ------------------------------------------------------------------ behaviour rules
# Setiap aturan: sinyal statis (permission, api_refs) dan dinamis (kategori hook / pola argumen).
BEHAVIOUR_RULES = [
    {"name": "Membaca SMS", "severity": "high", "perms": {"READ_SMS"},
     "hook": lambda h: h["category"] == "sms" and "content://sms" in _argtext(h)},
    {"name": "Mengirim SMS", "severity": "high", "perms": {"SEND_SMS"},
     "apis": ("sendTextMessage", "sendMultipartTextMessage"),
     "hook": lambda h: h["category"] == "sms" and "send" in h["api"].lower()},
    {"name": "Mencegat SMS masuk (misalnya OTP)", "severity": "high", "perms": {"RECEIVE_SMS"},
     "apis": ("createFromPdu",)},
    {"name": "Membaca kontak", "severity": "medium", "perms": {"READ_CONTACTS"},
     "hook": lambda h: h["category"] == "contacts"},
    {"name": "Membaca log panggilan", "severity": "high", "perms": {"READ_CALL_LOG"},
     "hook": lambda h: "content://call_log" in _argtext(h)},
    {"name": "Mengambil ID perangkat / nomor telepon", "severity": "medium",
     "perms": {"READ_PHONE_STATE", "READ_PHONE_NUMBERS"},
     "apis": ("getDeviceId", "getImei", "getSubscriberId", "getLine1Number", "getSimSerialNumber"),
     "hook": lambda h: h["category"] == "device_id"},
    {"name": "Melacak lokasi", "severity": "medium",
     "perms": {"ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION"},
     "hook": lambda h: h["category"] == "location"},
    {"name": "Merekam audio", "severity": "medium", "perms": {"RECORD_AUDIO"}},
    {"name": "Mengakses kamera", "severity": "low", "perms": {"CAMERA"}},
    {"name": "Menyalahgunakan Accessibility Service", "severity": "high", "perms": {"BIND_ACCESSIBILITY_SERVICE"},
     "apis": ("performGlobalAction",)},
    {"name": "Menampilkan overlay di atas aplikasi lain", "severity": "high", "perms": {"SYSTEM_ALERT_WINDOW"}},
    {"name": "Meminta hak Device Admin", "severity": "high", "perms": {"BIND_DEVICE_ADMIN"}, "apis": ("lockNow",)},
    {"name": "Membaca semua notifikasi (bisa mencuri OTP)", "severity": "high",
     "perms": {"BIND_NOTIFICATION_LISTENER_SERVICE"}},
    # wajar untuk toko aplikasi/browser: hanya izin tanpa bukti kode/runtime -> turun satu tingkat
    {"name": "Memasang / menghapus aplikasi lain", "severity": "high", "perm_only_demote": True,
     "perms": {"REQUEST_INSTALL_PACKAGES", "REQUEST_DELETE_PACKAGES", "INSTALL_PACKAGES", "DELETE_PACKAGES"}},
    {"name": "Memuat kode secara dinamis", "severity": "high",
     "apis": ("DexClassLoader.<init>", "InMemoryDexClassLoader.<init>"),
     "hook": lambda h: h["category"] == "dex_load"},
    {"name": "Menjalankan perintah shell", "severity": "medium", "apis": ("Runtime.exec",),
     "hook": lambda h: h["category"] == "exec"},
    {"name": "Berjalan otomatis saat perangkat menyala", "severity": "low", "perms": {"RECEIVE_BOOT_COMPLETED"}},
    {"name": "Mengenkripsi / mendekripsi data", "severity": "low", "hook": lambda h: h["category"] == "crypto"},
]


def _argtext(h: dict) -> str:
    return " ".join(_strings_in(h.get("args"))).lower()


def _behaviours(static, hooks, perm_index, api_index) -> list[dict]:
    out = []
    for rule in BEHAVIOUR_RULES:
        ev, basis = [], set()
        for perm in sorted(rule.get("perms", ())):
            if perm in perm_index:
                ev.append(perm_index[perm])
                basis.add("static")
        for api_suffix in rule.get("apis", ()):
            for api, idx in api_index.items():
                if api.endswith(api_suffix):
                    ev.append(f"static.json#api_refs[{idx}]")
                    basis.add("static")
        match = rule.get("hook")
        if match:
            for n, h in hooks:
                try:
                    if match({"category": h.get("category", ""), "api": h.get("api", ""), "args": h.get("args")}):
                        ev.append(f"hooks.log:{n}")
                        basis.add("dynamic")
                except Exception:
                    continue
        if ev:
            sev = rule["severity"]
            # hanya izin yang DIMINTA tanpa bukti kode/eksekusi -> turunkan satu tingkat
            only_perm = all(e.startswith(PERM_EVIDENCE) for e in ev)
            if only_perm and sev == "medium":
                sev = "low"
            elif only_perm and sev == "high" and rule.get("perm_only_demote"):
                sev = "medium"
            out.append({"name": rule["name"], "severity": sev, "evidence": ev[:12],
                        "basis": "+".join(sorted(basis)),
                        "observed": "dynamic" in basis})
    return out


# ------------------------------------------------------------------ main logic
def build(case_dir: Path) -> dict:
    case_dir = Path(case_dir)
    static = _load_json(case_dir / "static.json") or {}
    hooks = _load_jsonl(case_dir / "hooks.log")
    dns = _load_jsonl(case_dir / "dns.log")
    har = _load_json(case_dir / "flows.har") or {}
    har_entries = (har.get("log") or {}).get("entries") or []

    iocs = _Iocs()
    behaviours_extra: list[dict] = []

    # ---- baseline: trafik sebelum sampel dijalankan berasal dari OS, bukan sampel
    isolation = _load_json(case_dir / "isolation.json") or {}
    start = _parse_ts(isolation.get("sample_start_utc"))
    baseline_hosts: set[str] = set()
    if start:
        for _, d in dns:
            ts = _parse_ts(d.get("ts_utc"))
            if ts and ts < start and d.get("query"):
                baseline_hosts.add(d["query"].lower().strip("."))
        for e in har_entries:
            ts = _parse_ts(e.get("startedDateTime"))
            host = P.host_of((e.get("request") or {}).get("url") or "")
            if ts and host and ts < start:
                baseline_hosts.add(host)

    # ---- identitas sampel
    custody = read_custody(case_dir)
    hash_entry = next((c for c in custody if c.get("action") == "hash_input"), {})
    sha256 = static.get("sample", {}).get("sha256") or hash_entry.get("sha256") or case_dir.name
    md5 = hash_entry.get("md5")
    for t, v in (("hash", sha256), ("hash", md5)):
        if v:
            i = iocs.get(t, v)
            i.add("static", "custody.jsonl#hash_input")
            i.raise_to("low", "hash sampel (" + ("SHA-256" if len(v) == 64 else "MD5") + ")")

    # ---- statis: jaringan
    for kind, typ in (("domains", "domain"), ("urls", "url"), ("ips", "ip")):
        for idx, item in enumerate((static.get("network") or {}).get(kind, [])):
            iocs.get(typ, item["value"]).add("static", f"static.json#network.{kind}[{idx}]")

    # ---- statis: secret
    secret_sev = {"telegram_bot_token": "high", "discord_webhook": "high", "slack_webhook": "high",
                  "private_key": "high", "aws_access_key": "high", "firebase_url": "medium", "jwt": "medium"}
    for idx, s in enumerate(static.get("secrets", [])):
        i = iocs.get("secret", s["value"])
        i.add("static", f"static.json#secrets[{idx}]")
        i.raise_to(secret_sev.get(s["type"], "low"), f"{s['type']} tertanam di {s.get('evidence', 'APK')}")

    # ---- statis: permission
    perm_index: dict[str, str] = {}
    perms = [(p["name"], bool(p.get("dangerous")), f"static.json#permissions[{idx}]")
             for idx, p in enumerate(static.get("permissions", []))]
    perm_note = "permission berbahaya diminta di manifest"
    device_pkg = _load_json(case_dir / "dynamic" / "device_package.json") or {}
    if not perms and device_pkg.get("requested_permissions"):
        # manifest tidak terbaca oleh tool statis (sengaja dirusak); pakai hasil parser Android
        perm_note = "permission berbahaya diminta (dibaca parser Android di emulator; manifest mengecoh tool statis)"
        perms = [(name, P.is_dangerous(name), f"dynamic/device_package.json#requested_permissions[{idx}]")
                 for idx, name in enumerate(device_pkg["requested_permissions"])]
    for name, dangerous, ev_ref in perms:
        short = P.short_perm(name)
        perm_index[short] = ev_ref
        if dangerous:
            sev = "high" if short in P.HIGH_RISK_PERMISSIONS else "medium" if short in {
                "READ_CONTACTS", "RECORD_AUDIO", "ACCESS_BACKGROUND_LOCATION", "READ_PHONE_STATE",
                "READ_PHONE_NUMBERS", "GET_ACCOUNTS", "QUERY_ALL_PACKAGES", "PACKAGE_USAGE_STATS",
                "MANAGE_EXTERNAL_STORAGE", "WRITE_SETTINGS", "CALL_PHONE",
                "REQUEST_INSTALL_PACKAGES", "REQUEST_DELETE_PACKAGES"} else "low"
            i = iocs.get("permission", name)
            i.add("static", ev_ref)
            i.raise_to(sev, perm_note)
    api_index = {a["api"]: idx for idx, a in enumerate(static.get("api_refs", []))}

    # ---- statis: sertifikat
    cert = static.get("certificate") or {}
    if cert.get("sha256"):
        i = iocs.get("certificate", cert["sha256"])
        i.add("static", "static.json#certificate")
        if cert.get("debug_cert"):
            i.raise_to("medium", "APK ditandatangani sertifikat debug (bukan rilis resmi)")
        else:
            i.raise_to("low", f"sertifikat penandatangan: {cert.get('subject', '-')[:80]}")

    # ---- dinamis: payload tersembunyi yang di-dump hooks.js saat dimuat (dynamic/dropped/*.dex)
    worker = _load_json(case_dir / "dynamic" / "worker.json") or {}
    payload_hosts: set[str] = set()
    payloads = [d for d in worker.get("dropped") or [] if d.get("sha256") and d.get("file")]
    seen_payload = set()
    for d in payloads:
        if d["sha256"] in seen_payload:
            continue
        seen_payload.add(d["sha256"])
        ref = f"dynamic/{d['file']}"
        hook_ref = f"hooks.log:{d['hooks_line']}"
        for algo in ("sha256", "md5"):
            i = iocs.get("hash", d[algo])
            i.add("dynamic", ref)
            i.add("dynamic", hook_ref)
            i.raise_to("high", f"payload tersembunyi ({algo.upper()}) yang didekripsi dan dimuat sampel saat runtime")
        path = case_dir / "dynamic" / d["file"]
        if not path.is_file():
            continue
        from modules.collect.static_scanner import dex_members, scan_dex_bytes
        for _member, dex in dex_members(path.read_bytes()):     # DEX langsung, atau classes*.dex di dalam jar
            network, secrets = scan_dex_bytes(dex, ref)
            for kind, typ in (("domains", "domain"), ("urls", "url"), ("ips", "ip")):
                for item in network[kind]:
                    host = item["value"] if typ != "url" else (P.host_of(item["value"]) or "")
                    if host in P.ANDROID_OS_NOISE:
                        continue
                    iocs.get(typ, item["value"]).add("dynamic", ref)
                    payload_hosts.add(host)
            for s in secrets:
                i = iocs.get("secret", s["value"])
                i.add("dynamic", ref)
                i.raise_to(secret_sev.get(s["type"], "low"), f"{s['type']} tertanam di payload tersembunyi")

    # ---- dinamis: DNS
    for n, d in dns:
        q = (d.get("query") or "").lower().strip(".")
        if q and q not in P.ANDROID_OS_NOISE and not P.is_noise_domain(q):
            iocs.get("domain", q).add("dynamic", f"dns.log:{n}")

    # ---- dinamis: HTTP
    exfil_ev = []
    for idx, e in enumerate(har_entries):
        req = e.get("request") or {}
        url = req.get("url") or ""
        host = P.host_of(url)
        if not host or host in P.ANDROID_OS_NOISE:
            continue
        ref = f"flows.har#log.entries[{idx}]"
        iocs.get("url", url).add("dynamic", ref)
        iocs.get("ip" if P.IPV4_RE.fullmatch(host) else "domain", host).add("dynamic", ref)
        body = ((req.get("postData") or {}).get("text") or "")
        if req.get("method", "").upper() in ("POST", "PUT") and body:
            exfil_ev.append((url, ref))

    # ---- dinamis: hook jaringan
    for n, h in hooks:
        if h.get("category") not in ("network", "dns"):
            continue
        ref = f"hooks.log:{n}"
        for s in _strings_in(h.get("args")):
            for m in P.URL_RE.finditer(s):
                url = P.clean_url(m.group())
                host = P.host_of(url)
                if host and host not in P.ANDROID_OS_NOISE:
                    iocs.get("url", url).add("dynamic", ref)
                    iocs.get("ip" if P.IPV4_RE.fullmatch(host) else "domain", host).add("dynamic", ref)
            if P.HOSTNAME_RE.match(s) and s.lower() not in P.ANDROID_OS_NOISE and not P.is_noise_domain(s):
                iocs.get("domain", s.lower()).add("dynamic", ref)
            for m in P.IPV4_RE.finditer(s):
                if _is_public_ip(m.group()):
                    iocs.get("ip", m.group()).add("dynamic", ref)

    # ---- atribusi: DNS & HAR direkam di level jaringan, jadi bisa berisi trafik OS.
    # app          : terbukti dari proses sampel (hook Frida) atau tertanam di APK
    # background   : sudah terlihat di baseline sebelum sampel jalan, atau domain latar OS/Google
    # unattributed : baru muncul setelah sampel jalan, tidak ada di baseline, bukan domain OS
    static_hosts = {(P.host_of(i.value) if i.type == "url" else i.value) or "" for i in iocs.items.values()
                    if i.type in ("domain", "url", "ip") and "static" in i.sources} - {""}
    hook_hosts = {(P.host_of(i.value) if i.type == "url" else i.value) or "" for i in iocs.items.values()
                  if i.type in ("domain", "url", "ip") and any(e.startswith("hooks.log") for e in i.evidence)} - {""}
    hook_urls = {i.value for i in iocs.items.values()
                 if i.type == "url" and any(e.startswith("hooks.log") for e in i.evidence)}

    def attribution(ioc: _Ioc, host: str) -> str:
        # domain OS/Google juga tertanam di hampir semua APK (library Google), jadi untuk domain
        # semacam itu hanya hook dari proses sampel atau payload tersembunyi yang dianggap bukti.
        # URL ke host OS (mis. firebaseinstallations.googleapis.com) dinilai per URL: Play Services
        # memakai host yang sama untuk project-nya sendiri.
        if ioc.type == "url" and P.is_os_background(host) and ioc.value not in hook_urls:
            return "background"
        if host in hook_hosts or host in payload_hosts:
            return "app"
        if host in baseline_hosts or P.is_os_background(host):
            return "background"
        if host in static_hosts or any(host.endswith("." + h) for h in static_hosts if "." in h):
            return "app"
        return "unattributed"

    post_urls = {u for u, _ in exfil_ev}
    post_hosts = {P.host_of(u) for u in post_urls} - {None, ""}
    # APK yang membawa ratusan domain (mis. Public Suffix List, daftar mirror) bukan berarti memakai
    # semuanya: domain yang hanya tertanam di daftar sebesar itu tidak dinaikkan karena TLD/kanalnya saja
    bulk_static = len((static.get("network") or {}).get("domains") or []) > 300

    # ---- nilai risiko domain / url / ip
    for ioc in iocs.items.values():
        if ioc.type not in ("domain", "url", "ip"):
            continue
        host = ioc.value if ioc.type != "url" else (P.host_of(ioc.value) or "")
        channel = P.exfil_channel(host) if host else None
        dynamic, static_ = "dynamic" in ioc.sources, "static" in ioc.sources
        attr = attribution(ioc, host) if dynamic else None
        ioc.attribution = attr
        if attr == "background":
            ioc.raise_to("low", "trafik latar OS/Google Play Services (terlihat di baseline sebelum sampel "
                                "jalan atau domain layanan OS), tidak terbukti dari proses sampel")
            continue
        if attr == "app" and P.is_os_background(host) and not channel:
            ioc.raise_to("medium", "layanan Google/Firebase standar yang dipanggil aplikasi (SDK umum, "
                                   "bukan server milik pelaku)")
            continue
        only_payload = ioc.evidence and all(e.startswith("dynamic/dropped/") for e in ioc.evidence)
        if only_payload:
            if P.is_well_known(host):
                ioc.raise_to("low", "domain populer di dalam payload tersembunyi")
            else:
                ioc.raise_to("high", "tertanam di payload tersembunyi yang didekripsi saat runtime "
                                     "(disembunyikan dari analisis statis)")
            continue
        if channel and dynamic:
            ioc.raise_to("high", f"kanal eksfiltrasi umum yang dihubungi saat runtime: {channel}")
        elif channel:
            ioc.raise_to("low" if bulk_static else "medium",
                         f"kanal eksfiltrasi umum ({channel}) tertanam di APK, tidak terlihat dihubungi"
                         + (" (bagian dari daftar domain besar di APK)" if bulk_static else ""))
        if ioc.type == "url" and ioc.value in post_urls:
            ioc.raise_to("high", "menerima data dari perangkat (request POST/PUT berisi body)")
        elif ioc.type != "url" and host in post_hosts:
            ioc.raise_to("high", "server ini menerima data dari perangkat (request POST/PUT berisi body)")
        if dynamic:
            # menghubungi server saja wajar (aplikasi sah juga melakukannya); tinggi hanya dengan tanda kuat
            signs = []
            if P.IPV4_RE.fullmatch(host):
                signs.append("alamat IP langsung, tanpa nama domain")
            if P.tld_of(host) in P.SUSPICIOUS_TLDS:
                signs.append(f"TLD .{P.tld_of(host)} sering dipakai infrastruktur malware")
            if P.looks_random(host):
                signs.append("nama domain tampak dibuat acak")
            how = ("tertanam di APK dan dihubungi saat runtime" if static_ else
                   "dihubungi proses sampel saat runtime (tercatat hook Frida)" if attr == "app" else
                   "baru muncul setelah sampel dijalankan dan tidak ada di baseline OS")
            if signs and not P.is_well_known(host):
                ioc.raise_to("high", how + "; " + "; ".join(signs))
            else:
                ioc.raise_to("medium" if not P.is_well_known(host) else "low",
                             how + " (tidak ada tanda khas server penjahat; nilai dari konteks aplikasi)")
        elif ioc.type == "ip":
            ioc.raise_to("medium", "IP publik tertanam di APK")
        elif P.is_well_known(host):
            ioc.raise_to("low", "domain populer, hanya tertanam di APK (tidak dihubungi)")
        elif P.tld_of(host) in P.SUSPICIOUS_TLDS and not bulk_static:
            ioc.raise_to("medium", f"TLD .{P.tld_of(host)} sering dipakai infrastruktur malware")
        else:
            ioc.raise_to("low", "tertanam di APK, tidak terlihat dihubungi"
                         + (" (bagian dari daftar domain besar di APK)" if bulk_static else ""))

    # ---- perilaku
    behaviours = _behaviours(static, hooks, perm_index, api_index)

    channels = sorted({c for i in iocs.items.values() if i.type in ("domain", "url")
                       for c in [P.exfil_channel(P.host_of(i.value) if i.type == "url" else i.value) or ""] if c})
    for ch in channels:
        ev = [e for i in iocs.items.values() if i.type in ("domain", "url")
              and P.exfil_channel(P.host_of(i.value) if i.type == "url" else i.value) == ch for e in i.evidence]
        observed = any(not e.startswith("static") for e in ev)
        behaviours_extra.append({"name": f"Memakai {ch} (kanal eksfiltrasi umum)",
                                 "severity": "high" if observed else "low" if bulk_static else "medium",
                                 "evidence": ev[:12], "basis": "", "observed": observed})
    exfil_refs = [ref for u, ref in exfil_ev
                  if (iocs.items.get(("url", u)) and iocs.items[("url", u)].attribution != "background")
                  and not P.is_os_background(P.host_of(u) or "")]
    if exfil_refs:
        behaviours_extra.append({"name": "Mengirim data perangkat ke server", "severity": "high",
                                 "evidence": exfil_refs[:12], "basis": "dynamic", "observed": True})
    exfil_ev = exfil_refs
    contacted = [i for i in iocs.items.values() if i.type == "domain" and i.attribution != "background"
                 and any(e.startswith(("dns.log", "flows.har", "hooks.log")) for e in i.evidence)]
    if contacted and not exfil_ev:
        behaviours_extra.append({"name": f"Menghubungi {len(contacted)} domain saat runtime", "severity": "low",
                                 "evidence": [e for i in contacted for e in i.evidence if not e.startswith("static")][:12],
                                 "basis": "dynamic", "observed": True})
    if seen_payload:
        behaviours_extra.append({"name": f"Mendekripsi & memuat payload tersembunyi ({len(seen_payload)} DEX di-dump)",
                                 "severity": "high", "basis": "dynamic", "observed": True,
                                 "evidence": [f"dynamic/{d['file']}" for d in payloads][:12]})
    for idx, hint in enumerate(static.get("packer_hints", [])):
        behaviours_extra.append({"name": f"Proteksi/payload tersembunyi: {hint['name']}", "severity": "high",
                                 "evidence": [f"static.json#packer_hints[{idx}]"], "basis": "static", "observed": False})

    all_beh = behaviours + behaviours_extra
    for b in all_beh:
        if not b["basis"]:
            b["basis"] = "+".join(sorted({"dynamic" if not e.startswith("static") else "static" for e in b["evidence"]}))
    all_beh.sort(key=lambda b: (-RANK[b["severity"]], not b["observed"], b["name"]))

    return {
        "sample": {"sha256": sha256, "md5": md5, "package": static.get("package") or device_pkg.get("package")},
        "iocs": iocs.export(),
        "behaviours": all_beh,
        "inputs": {"static": bool(static), "hooks": len(hooks), "dns": len(dns), "http": len(har_entries),
                   "sample_start_utc": isolation.get("sample_start_utc"),
                   "baseline_hosts": len(baseline_hosts),
                   "background_iocs": sum(1 for i in iocs.items.values() if i.attribution == "background")},
        "generated_at_utc": utc_now(),
    }


def run(case_dir: Path) -> Path:
    """Gabungkan temuan statis + dinamis menjadi `case_dir/iocs.json`."""
    case_dir = Path(case_dir)
    result = build(case_dir)
    out = case_dir / "iocs.json"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    high = sum(1 for x in result["iocs"] + result["behaviours"] if x["severity"] == "high")
    inp = result["inputs"]
    log_custody(case_dir, ACTOR, "build_iocs", target="iocs.json",
                note=f"{len(result['iocs'])} IOC, {len(result['behaviours'])} perilaku, {high} risiko tinggi "
                     f"(input: static={inp['static']}, hooks={inp['hooks']}, dns={inp['dns']}, http={inp['http']})")
    return out
