"""Tes modul Peran A: static scanner, indicator builder, YARA generator.

Memakai APK palsu buatan sendiri (zip berisi "DEX" dengan string mencurigakan), BUKAN malware.
"""
import hashlib
import json
import shutil
import zipfile
from pathlib import Path

import pytest

from modules.collect import patterns as P
from modules.collect import static_scanner
from modules.common.contracts import validate_file
from modules.common.custody import hash_file, log_custody
from modules.detect import indicator_builder, yara_gen

FIXTURES = Path(__file__).parent / "fixtures"
TOKEN = "1234567890:AA" + "x" * 33
DEX_STRINGS = [
    "http://evil-c2.xyz/gate.php",
    "Lcom/example/evilapp/MainActivity;",
    TOKEN,
    "45.33.32.156",          # IP publik
    "2.5.29.14",             # OID, bukan IP
    "1.2.3.4",               # nomor versi, bukan IP
    "android.widget.Space",  # nama class, bukan domain
    "http://schemas.android.com/apk/res/android",  # noise
    "Landroid/telephony/SmsManager;", "sendTextMessage",
]


def _fake_apk(path: Path) -> Path:
    dex = b"dex\n035\x00" + b"\x00".join(s.encode() for s in DEX_STRINGS) + b"\x00"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", "bukan manifest biner")
        zf.writestr("classes.dex", dex)
        zf.writestr("assets/payload.bin", b"PK\x03\x04hidden")
    return path


@pytest.fixture
def case(tmp_path):
    case = tmp_path / "case"
    (case / "work").mkdir(parents=True)
    apk = _fake_apk(case / "work" / "sample.apk")
    log_custody(case, "test", "hash_input", target=apk)
    return case


# ------------------------------------------------------------------ patterns
@pytest.mark.parametrize("ip,expected", [
    ("45.33.32.156", True), ("8.8.8.8", True), ("2.5.29.14", False), ("1.3.101.110", False),
    ("1.2.3.4", False), ("10.0.0.1", False), ("192.168.1.1", False), ("999.1.1.1", False),
    ("100.128.0.0", False), ("217.8.117.30", True)])
def test_interesting_ip(ip, expected):
    assert P.is_interesting_ip(ip) is expected


@pytest.mark.parametrize("s,expected", [
    ("evil-c2.xyz", True), ("api.telegram.org", True), ("android.widget.Space", False),
    ("android.widget.space", False), ("com.example.Foo", False), ("hello", False),
    ("com.tencent.mm.xyz", False)])
def test_bare_domain(s, expected):
    assert P.is_bare_domain(s) is expected


# ------------------------------------------------------------------ static scanner
def test_static_scanner_extracts_and_filters(case):
    out = static_scanner.run(case / "work" / "sample.apk", case)
    assert validate_file(out) == []
    d = json.loads(out.read_text(encoding="utf-8"))
    urls = {u["value"] for u in d["network"]["urls"]}
    domains = {x["value"] for x in d["network"]["domains"]}
    ips = {x["value"] for x in d["network"]["ips"]}
    assert "http://evil-c2.xyz/gate.php" in urls
    assert "evil-c2.xyz" in domains
    assert ips == {"45.33.32.156"}                      # OID & nomor versi tersaring
    assert not any("schemas.android.com" in u for u in urls)
    assert "android.widget.space" not in domains
    assert {"type": "telegram_bot_token", "value": TOKEN, "evidence": "classes.dex"} in d["secrets"]
    assert any(a["api"].endswith("SmsManager.sendTextMessage") for a in d["api_refs"])
    assert any(h["evidence"] == "assets/payload.bin" for h in d["packer_hints"])
    assert d["warnings"]                                 # manifest palsu -> dicatat, tidak crash


# ------------------------------------------------------------------ indicator builder
def test_indicators_static_only(case):
    static_scanner.run(case / "work" / "sample.apk", case)
    out = indicator_builder.run(case)
    assert validate_file(out) == []
    d = json.loads(out.read_text(encoding="utf-8"))
    by_val = {(i["type"], i["value"]): i for i in d["iocs"]}
    assert by_val[("secret", TOKEN)]["severity"] == "high"
    assert by_val[("domain", "evil-c2.xyz")]["severity"] == "medium"  # TLD mencurigakan, belum dihubungi
    names = [b["name"] for b in d["behaviours"]]
    assert "Mengirim SMS" in names
    assert any("Proteksi/payload" in n for n in names)


def test_indicators_static_plus_dynamic(tmp_path):
    case = tmp_path / "case"
    case.mkdir()
    for f in ["static.json", "hooks.log", "dns.log", "flows.har"]:
        shutil.copyfile(FIXTURES / f, case / f)
    out = indicator_builder.run(case)
    assert validate_file(out) == []
    d = json.loads(out.read_text(encoding="utf-8"))
    c2 = next(i for i in d["iocs"] if i["type"] == "domain" and i["value"] == "evil-c2.example")
    assert c2["severity"] == "high" and set(c2["source"]) == {"static", "dynamic"}
    assert "dns.log:1" in c2["evidence"]
    beh = {b["name"]: b for b in d["behaviours"]}
    assert beh["Membaca SMS"]["observed"] is True and "hooks.log:2" in beh["Membaca SMS"]["evidence"]
    assert "Mengirim data perangkat ke server" in beh
    assert any("Telegram" in n for n in beh)


def test_os_noise_not_reported(tmp_path):
    case = tmp_path / "case"
    case.mkdir()
    (case / "dns.log").write_text(
        json.dumps({"ts_utc": "2026-12-12T00:00:00Z", "query": "connectivitycheck.gstatic.com",
                    "answered_ip": "10.0.0.1"}) + "\n", encoding="utf-8")
    d = json.loads(indicator_builder.run(case).read_text(encoding="utf-8"))
    assert not any(i["value"] == "connectivitycheck.gstatic.com" for i in d["iocs"])


def _dns(case, rows):
    (case / "dns.log").write_text("".join(
        json.dumps({"ts_utc": ts, "query": q, "qtype": "A", "answered_ip": "10.66.0.1"}) + "\n" for ts, q in rows),
        encoding="utf-8")


def test_attribution_baseline_and_background(tmp_path):
    case = tmp_path / "case"
    case.mkdir()
    (case / "isolation.json").write_text(json.dumps({"sample_start_utc": "2026-12-12T01:00:00Z"}), encoding="utf-8")
    _dns(case, [("2026-12-12T00:59:00Z", "sync.vendor-os.example"),    # sebelum sampel -> baseline
                ("2026-12-12T01:00:05Z", "sync.vendor-os.example"),
                ("2026-12-12T01:00:10Z", "ad.doubleclick.net"),        # domain latar Google
                ("2026-12-12T01:00:20Z", "panel-c2.xyz")])             # baru, bukan OS
    (case / "flows.har").write_text(json.dumps({"log": {"entries": [
        {"startedDateTime": "2026-12-12T01:00:11Z", "request": {"method": "POST",
         "url": "https://app-measurement.com/a", "postData": {"text": "imei=1"}}}]}}), encoding="utf-8")
    d = json.loads(indicator_builder.run(case).read_text(encoding="utf-8"))
    by = {(i["type"], i["value"]): i for i in d["iocs"]}
    assert by[("domain", "sync.vendor-os.example")]["attribution"] == "background"
    assert by[("domain", "sync.vendor-os.example")]["severity"] == "low"
    assert by[("domain", "ad.doubleclick.net")]["severity"] == "low"
    assert by[("url", "https://app-measurement.com/a")]["severity"] == "low"   # POST latar bukan eksfil sampel
    assert by[("domain", "panel-c2.xyz")]["attribution"] == "unattributed"
    assert by[("domain", "panel-c2.xyz")]["severity"] == "high"
    assert "Mengirim data perangkat ke server" not in {b["name"] for b in d["behaviours"]}


def test_attribution_hook_beats_background(tmp_path):
    """Domain Google yang dipanggil langsung oleh proses sampel (misalnya Firebase sebagai C2) tetap dinilai."""
    case = tmp_path / "case"
    case.mkdir()
    _dns(case, [("2026-12-12T01:00:05Z", "evil-proj.firebaseio.com")])
    (case / "hooks.log").write_text(json.dumps({"ts_utc": "2026-12-12T01:00:04Z", "category": "network",
        "api": "java.net.URL.$init", "args": {"url": "https://evil-proj.firebaseio.com/victims.json"}}) + "\n"
        + json.dumps({"ts_utc": "2026-12-12T01:00:06Z", "category": "network", "api": "libc.connect",
                      "args": {"address": "45.33.12.7:7777"}}) + "\n", encoding="utf-8")
    d = json.loads(indicator_builder.run(case).read_text(encoding="utf-8"))
    by = {(i["type"], i["value"]): i for i in d["iocs"]}
    fb = by[("domain", "evil-proj.firebaseio.com")]
    assert fb["attribution"] == "app" and fb["severity"] == "high"
    assert by[("ip", "45.33.12.7")]["severity"] == "high"


def test_google_in_static_is_not_proof(tmp_path):
    """googleapis.com tertanam di hampir semua APK; tanpa hook tetap dianggap trafik latar."""
    case = tmp_path / "case"
    case.mkdir()
    (case / "static.json").write_text(json.dumps({"network": {"domains": [
        {"value": "www.googleapis.com", "evidence": "classes.dex"}], "urls": [], "ips": []}}), encoding="utf-8")
    _dns(case, [("2026-12-12T01:00:05Z", "www.googleapis.com")])
    d = json.loads(indicator_builder.run(case).read_text(encoding="utf-8"))
    g = next(i for i in d["iocs"] if i["value"] == "www.googleapis.com")
    assert g["attribution"] == "background" and g["severity"] == "low"


def test_dropped_payload_iocs(tmp_path):
    case = tmp_path / "case"
    (case / "dynamic" / "dropped").mkdir(parents=True)
    blob = b"dex\n035\x00" + b"\x00" * 32 + b"https://panel.bankc2-hidden.top/gate.php\x00" + b"\x00" * 8
    sha = hashlib.sha256(blob).hexdigest()
    (case / "dynamic" / "dropped" / f"{sha}.dex").write_bytes(blob)
    (case / "dynamic" / "worker.json").write_text(json.dumps({"dropped": [
        {"device_path": "/data/data/x/fp_dump_1.dex", "hooks_line": 1, "file": f"dropped/{sha}.dex",
         "sha256": sha, "md5": hashlib.md5(blob).hexdigest(), "size": len(blob)}]}), encoding="utf-8")
    d = json.loads(indicator_builder.run(case).read_text(encoding="utf-8"))
    by = {(i["type"], i["value"]): i for i in d["iocs"]}
    assert by[("hash", sha)]["severity"] == "high"
    assert by[("domain", "panel.bankc2-hidden.top")]["severity"] == "high"
    assert any(b["name"].startswith("Mendekripsi & memuat payload") for b in d["behaviours"])



# ------------------------------------------------------------------ yara
def test_yara_generated_and_matches(case):
    pytest.importorskip("yara")
    static_scanner.run(case / "work" / "sample.apk", case)
    indicator_builder.run(case)
    out = yara_gen.run(case)
    assert validate_file(out) == []
    text = out.read_text(encoding="utf-8")
    assert "compile OK" in text and "match ke DEX: classes.dex" in text and "match ke APK: ya" in text
    assert "evil-c2.xyz" in text
    sha, _ = hash_file(case / "work" / "sample.apk")
    assert sha in text


def test_yara_without_dex_still_has_hash_rule(tmp_path):
    pytest.importorskip("yara")
    case = tmp_path / "case"
    (case / "work").mkdir(parents=True)
    with zipfile.ZipFile(case / "work" / "sample.apk", "w") as zf:
        zf.writestr("AndroidManifest.xml", "x")
    out = yara_gen.run(case)
    assert validate_file(out) == []
    assert "apk_hash" in out.read_text(encoding="utf-8")


def test_google_sdk_called_by_app_is_medium_and_url_level(tmp_path):
    """Firebase SDK milik aplikasi = medium; URL project Play Services di host yang sama = background."""
    case = tmp_path / "case"
    case.mkdir()
    own = "https://firebaseinstallations.googleapis.com/v1/projects/fir-app/installations"
    gms = "https://firebaseinstallations.googleapis.com/v1/projects/metal-dimension-646/installations"
    (case / "hooks.log").write_text(json.dumps({"ts_utc": "2026-12-12T01:00:04Z", "category": "network",
        "api": "java.net.URL.$init", "args": {"url": own}}) + "\n", encoding="utf-8")
    (case / "flows.har").write_text(json.dumps({"log": {"entries": [
        {"startedDateTime": "2026-12-12T01:00:05Z", "request": {"method": "POST", "url": u, "postData": {"text": "{}"}}}
        for u in (own, gms)]}}), encoding="utf-8")
    d = json.loads(indicator_builder.run(case).read_text(encoding="utf-8"))
    by = {(i["type"], i["value"]): i for i in d["iocs"]}
    assert by[("url", own)]["attribution"] == "app" and by[("url", own)]["severity"] == "medium"
    assert by[("url", gms)]["attribution"] == "background" and by[("url", gms)]["severity"] == "low"
    assert "Mengirim data perangkat ke server" not in {b["name"] for b in d["behaviours"]}


def _hook(host_or_addr, n=0):
    return json.dumps({"ts_utc": f"2026-12-12T01:00:{10 + n:02d}Z", "category": "network",
                       "api": "java.net.Socket.connect", "args": {"address": host_or_addr}})


def test_contacted_server_needs_strong_sign_for_high(tmp_path):
    """Aplikasi sah juga menghubungi server: tinggi hanya untuk IP langsung, TLD/nama domain khas malware."""
    case = tmp_path / "case"
    case.mkdir()
    (case / "static.json").write_text(json.dumps({"package": "org.example.store", "permissions": [
        {"name": "android.permission.REQUEST_INSTALL_PACKAGES", "dangerous": True}],
        "network": {"domains": [{"value": "mirror.example.org", "evidence": "classes.dex"}]}}), encoding="utf-8")
    hosts = ["mirror.example.org", "217.8.117.30", "rn.sortv3s9hcjlfag9n.shop"]
    (case / "hooks.log").write_text("\n".join(
        json.dumps({"ts_utc": f"2026-12-12T01:00:1{n}Z", "category": "dns", "api": "java.net.InetAddress.getAllByName",
                    "args": {"host": h}}) for n, h in enumerate(hosts)) + "\n", encoding="utf-8")
    d = json.loads(indicator_builder.run(case).read_text(encoding="utf-8"))
    sev = {i["value"]: i["severity"] for i in d["iocs"] if i["type"] in ("domain", "ip")}
    assert sev["mirror.example.org"] == "medium"
    assert sev["217.8.117.30"] == "high"
    assert sev["rn.sortv3s9hcjlfag9n.shop"] == "high"
    beh = {b["name"]: b["severity"] for b in d["behaviours"]}
    assert beh["Memasang / menghapus aplikasi lain"] == "medium"     # hanya izin: wajar untuk toko aplikasi
    perm = next(i for i in d["iocs"] if i["type"] == "permission")
    assert perm["severity"] == "medium"


def test_bulk_domain_list_is_not_exfil_channel(tmp_path):
    """APK yang membawa ratusan domain (mis. Public Suffix List) tidak dianggap memakai ngrok/TLD mencurigakan."""
    case = tmp_path / "case"
    case.mkdir()
    domains = [{"value": v, "evidence": "classes.dex"}
               for v in [f"site{n}.example{n}.com" for n in range(400)] + ["eu.ngrok.io", "something.su"]]
    (case / "static.json").write_text(json.dumps({"package": "org.example", "permissions": [],
                                                  "network": {"domains": domains}}), encoding="utf-8")
    d = json.loads(indicator_builder.run(case).read_text(encoding="utf-8"))
    sev = {i["value"]: i["severity"] for i in d["iocs"]}
    assert sev["eu.ngrok.io"] == "low" and sev["something.su"] == "low"
    assert all(b["severity"] != "high" for b in d["behaviours"])


def test_embedded_exfil_channel_without_contact_is_medium(tmp_path):
    case = tmp_path / "case"
    case.mkdir()
    (case / "static.json").write_text(json.dumps({"package": "x", "permissions": [],
                                                  "network": {"domains": [{"value": "api.telegram.org",
                                                                           "evidence": "classes.dex"}]}}), encoding="utf-8")
    d = json.loads(indicator_builder.run(case).read_text(encoding="utf-8"))
    assert {i["value"]: i["severity"] for i in d["iocs"]}["api.telegram.org"] == "medium"
    assert {b["name"]: b["severity"] for b in d["behaviours"]}["Memakai Telegram Bot API (kanal eksfiltrasi umum)"] == "medium"


@pytest.mark.parametrize("host,expected", [
    ("rn.sortv3s9hcjlfag9n.shop", True), ("hmxuxgdngpibkqrlz.com", True),
    ("fdroid.tetaneutral.net", False), ("mirror.level66.services", False), ("firebaseinstallations.googleapis.com", False),
])
def test_looks_random(host, expected):
    assert P.looks_random(host) is expected
