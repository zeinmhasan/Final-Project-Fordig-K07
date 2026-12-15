"""Modul 5: Report / Behaviour Report (Peran C).

Input : semua file di case_dir (static.json, hooks.log, dns.log, flows.har, iocs.json,
        rules.yar, custody.jsonl) + triage_summary.json. File yang tidak ada dilewati.
        Opsional (kalau modul Extract menghasilkannya): isolation.json (uji isolasi),
        dynamic/worker.json (payload yang di-dump), dynamic/device_package.json.
Output: report.html (+ report.pdf kalau Chrome/Edge tersedia)

Setiap temuan di laporan punya tautan ke bukti mentahnya (baris hooks.log, entri
flows.har, dst.) di bagian Lampiran.

Jalankan ulang laporan untuk case yang sudah ada:
    python -m modules.report.report_builder cases/<sha256>
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

from modules.common.custody import log_custody, read_custody, utc_now, verify_chain
from modules.report import specimen

ACTOR = "report_builder"
TEMPLATES = Path(__file__).parent / "templates"
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


# ------------------------------------------------------------------ loading
def _load_json(path: Path):
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def _load_jsonl(path: Path) -> list[tuple[int, dict]]:
    """Kembalikan [(nomor_baris, objek)], nomor baris sesuai file (mulai 1)."""
    if not path.is_file():
        return []
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if line.strip():
            try:
                out.append((n, json.loads(line)))
            except json.JSONDecodeError:
                out.append((n, {"_invalid": line}))
    return out


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _fmt_ts(dt: datetime | None) -> str:
    if dt is None:
        return "-"
    base = dt.strftime("%Y-%m-%d %H:%M:%S")
    return f"{base}.{dt.microsecond // 1000:03d}" if dt.microsecond else base


# ------------------------------------------------------------------ evidence links
_EV_PATTERNS = [
    (re.compile(r"^hooks\.log:(\d+)$"), lambda m: f"#hooks-{m.group(1)}"),
    (re.compile(r"^dns\.log:(\d+)$"), lambda m: f"#dns-{m.group(1)}"),
    (re.compile(r"^flows\.har#log\.entries\[(\d+)\]$"), lambda m: f"#har-{m.group(1)}"),
    (re.compile(r"^static\.json"), lambda m: "#static"),
    (re.compile(r"^custody\.jsonl"), lambda m: "#custody"),
    (re.compile(r"^rules\.yar"), lambda m: "#yara"),
    (re.compile(r"^isolation\.json"), lambda m: "#isolation"),
    (re.compile(r"^dynamic/dropped/"), lambda m: "#payload"),
    (re.compile(r"^dynamic/device_package\.json"), lambda m: "#device-package"),
]


_LONG_HEX = re.compile(r"[0-9a-f]{32,}")


def evidence_label(ref: str) -> str:
    """Teks tautan bukti yang ringkas: hash panjang dipotong (tautan & nilai asli tetap utuh)."""
    return _LONG_HEX.sub(lambda m: m.group()[:10] + "…", ref)


def _dedupe_evidence(items: list[dict]) -> list[dict]:
    return [{**x, "evidence": list(dict.fromkeys(x.get("evidence") or []))} for x in items]


def evidence_href(ref: str) -> str | None:
    for pattern, make in _EV_PATTERNS:
        m = pattern.match(ref)
        if m:
            return make(m)
    return None


# ------------------------------------------------------------------ analysis helpers
def _is_internal(ip: str | None) -> bool | None:
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.strip("[]"))
    except ValueError:
        return None
    return addr.is_private or addr.is_loopback or addr.is_link_local


def isolation_check(dns: list[tuple[int, dict]], har_entries: list[dict], dynamic_status: str | None,
                    lab: dict | None = None) -> dict:
    """Nilai apakah semua koneksi dijawab sandbox (IP internal) dan tidak ada yang keluar.

    `lab` = isolation.json (opsional). Kalau ada, hasil uji isolasi dari dalam sandbox ikut
    menentukan: satu tes gagal = GAGAL, walaupun log DNS/HTTP terlihat bersih."""
    selftest = (lab or {}).get("selftest") or {}
    tests = selftest.get("tests") or []
    failed = [t for t in tests if not t.get("pass")]
    if failed:
        return {"status": "fail", "label": "GAGAL", "checked": len(dns) + len(har_entries), "selftest": tests,
                "problems": [{"ref": "isolation.json", "text": f"uji isolasi gagal: {t.get('test')} "
                                                               f"(harus {t.get('expect')})"} for t in failed],
                "reason": "uji isolasi sebelum analisis tidak lulus"}
    if not dns and not har_entries:
        if tests:
            return {"status": "pass", "label": "Terisolasi", "checked": 0, "problems": [], "selftest": tests,
                    "reason": f"uji isolasi lulus ({len(tests)} tes); sampel tidak membuat koneksi jaringan"}
        reason = "analisis dinamis tidak dijalankan" if dynamic_status in (None, "skipped", "not_implemented", "error") \
            else "tidak ada aktivitas jaringan yang tercatat"
        return {"status": "na", "label": "Tidak dinilai", "reason": reason, "problems": [], "checked": 0}

    problems, checked = [], 0
    for n, d in dns:
        ip = d.get("answered_ip")
        checked += 1
        if _is_internal(ip) is False:
            problems.append({"ref": f"dns.log:{n}", "text": f"{d.get('query')} dijawab IP publik {ip}"})
    for i, e in enumerate(har_entries):
        ip = e.get("serverIPAddress")
        checked += 1
        if _is_internal(ip) is False:
            problems.append({"ref": f"flows.har#log.entries[{i}]",
                             "text": f"{e.get('request', {}).get('url')} terhubung ke IP publik {ip}"})
    if problems:
        return {"status": "fail", "label": "GAGAL", "checked": checked, "problems": problems, "selftest": tests,
                "reason": "ada koneksi yang dijawab alamat di luar sandbox"}
    reason = "semua query DNS & request HTTP dijawab server palsu di jaringan internal"
    if tests:
        reason = f"uji isolasi lulus ({len(tests)} tes) dan " + reason
    return {"status": "pass", "label": "Terisolasi", "checked": checked, "problems": [], "selftest": tests,
            "reason": reason}


def _host(value: str | None) -> str:
    m = re.match(r"(?i)^[a-z]+://(?:[^@/]*@)?(\[[^\]]+\]|[^:/?#]+)", value or "")
    return (m.group(1) if m else (value or "")).lower().strip("[]")


def attribution_index(iocs: list[dict]) -> dict[str, str]:
    """host/url -> label atribusi (app | background | unattributed) dari iocs.json."""
    idx: dict[str, str] = {}
    for i in iocs:
        if i.get("attribution") and i.get("type") in ("domain", "url", "ip"):
            idx[i["value"].lower()] = i["attribution"]
    return idx


def _is_background(idx: dict[str, str], *keys: str | None) -> bool:
    """True kalau trafik ini bukan dari sampel. Kalau iocs.json memuat atribusi, host yang tidak berlabel
    app/unattributed (termasuk noise OS yang sudah dibuang Detect) dianggap latar. Tanpa data atribusi,
    tidak ada yang disembunyikan."""
    if not idx:
        return False
    labels = [idx.get(k.lower()) for k in keys if k]
    if any(lab in ("app", "unattributed") for lab in labels):
        return False
    return True


def build_timeline(custody: list[dict], hooks, dns, har_entries, attr: dict[str, str] | None = None,
                   sample_start: str | None = None) -> tuple[list[dict], int]:
    """Kembalikan (kejadian, jumlah_kejadian_latar_yang_disembunyikan).
    Trafik yang di iocs.json berlabel `background` (trafik OS, bukan sampel) tidak dimasukkan
    ke timeline utama supaya perilaku sampel tidak tenggelam; datanya tetap utuh di lampiran."""
    attr = attr or {}
    events, hidden = [], 0
    if sample_start:
        events.append({"dt": _parse_ts(sample_start), "source": "sandbox", "kind": "start",
                       "text": "sampel mulai dijalankan (trafik sebelum titik ini = baseline OS)", "href": "#isolation",
                       "mark": True})
    for i, c in enumerate(custody):
        events.append({"dt": _parse_ts(c.get("ts_utc")), "source": "custody", "kind": c.get("action", ""),
                       "text": f"{c.get('actor')}: {c.get('note') or c.get('target') or ''}", "href": "#custody"})
    for n, h in hooks:
        args = h.get("args") or {}
        detail = ", ".join(f"{k}={v}" for k, v in args.items()) if isinstance(args, dict) else str(args)
        events.append({"dt": _parse_ts(h.get("ts_utc")), "source": "hook", "kind": h.get("category", "?"),
                       "text": f"{h.get('api', '?')}({detail})", "href": f"#hooks-{n}"})
    for n, d in dns:
        if _is_background(attr, d.get("query")):
            hidden += 1
            continue
        events.append({"dt": _parse_ts(d.get("ts_utc")), "source": "dns", "kind": d.get("qtype") or "dns",
                       "text": f"{d.get('query')} → {d.get('answered_ip') or '(tanpa jawaban)'}", "href": f"#dns-{n}"})
    for i, e in enumerate(har_entries):
        req = e.get("request", {})
        if _is_background(attr, req.get("url"), _host(req.get("url"))):
            hidden += 1
            continue
        events.append({"dt": _parse_ts(e.get("startedDateTime")), "source": "http", "kind": req.get("method", "?"),
                       "text": f"{req.get('url')} → {e.get('response', {}).get('status', '?')}", "href": f"#har-{i}"})
    epoch = datetime.min.replace(tzinfo=timezone.utc)
    events.sort(key=lambda ev: ev["dt"] or epoch)
    for ev in events:
        ev["ts"] = _fmt_ts(ev["dt"])
    return events, hidden


def _executive_summary(static, iocs, isolation, payloads=None, device_pkg=None, dangerous_perms=None) -> list[str]:
    lines = []
    pkg = (static or {}).get("package") or (iocs or {}).get("sample", {}).get("package")
    if static:
        if dangerous_perms is None:
            dangerous_perms = [p for p in static.get("permissions", []) if p.get("dangerous")]
        dangerous = [p["name"].split(".")[-1] for p in dangerous_perms]
        if dangerous:
            lines.append(f"Aplikasi {pkg or '(tanpa nama paket)'} meminta {len(dangerous)} permission berbahaya: "
                         f"{', '.join(dangerous)}.")
        else:
            lines.append(f"Aplikasi {pkg or '(tanpa nama paket)'} tidak meminta permission berbahaya.")
    if iocs:
        high = [b["name"] for b in iocs.get("behaviours", []) if b.get("severity") == "high"]
        if high:
            lines.append("Perilaku berisiko tinggi: " + "; ".join(high) + ".")
        dests = [i["value"] for i in iocs.get("iocs", []) if i.get("type") in ("domain", "ip")
                 and "dynamic" in i.get("source", []) and i.get("attribution") != "background"
                 and any(e.startswith(("dns.log", "flows.har", "hooks.log")) for e in i.get("evidence", []))]
        if dests:
            lines.append("Saat dijalankan, aplikasi mencoba menghubungi: " + ", ".join(dests) + ".")
        bg = sum(1 for i in iocs.get("iocs", []) if i.get("attribution") == "background")
        if bg:
            lines.append(f"{bg} indikator jaringan lain berasal dari trafik latar OS/Google Play Services "
                         f"(bukan dari sampel) dan dipisahkan ke Lampiran F.")
    if payloads:
        hidden = [i["value"] for i in (iocs or {}).get("iocs", []) if i.get("type") in ("domain", "url", "ip")
                  and i.get("evidence") and all(e.startswith("dynamic/dropped/") for e in i["evidence"])
                  and i.get("severity") == "high"]
        line = (f"Sampel mendekripsi dan memuat {len(payloads)} payload tersembunyi saat runtime "
                f"(berhasil di-dump, lihat bagian Payload).")
        if hidden:
            line += " Isinya menyebut alamat yang tidak terlihat oleh analisis statis: " + ", ".join(hidden[:8]) + \
                    (" …" if len(hidden) > 8 else "") + "."
        lines.append(line)
    if isolation["status"] == "pass":
        lines.append(f"Seluruh {isolation['checked']} koneksi tertahan di sandbox; tidak ada yang mencapai server asli.")
    elif isolation["status"] == "fail":
        lines.append("PERINGATAN: ada koneksi yang keluar dari sandbox (lihat bagian Isolasi).")
    if not lines:
        lines.append("Belum ada hasil analisis yang bisa diringkas.")
    return lines


def _har_view(entries: list[dict]) -> list[dict]:
    out = []
    for i, e in enumerate(entries):
        req, resp = e.get("request", {}), e.get("response", {})
        body = (req.get("postData") or {}).get("text") or ""
        out.append({"i": i, "ts": _fmt_ts(_parse_ts(e.get("startedDateTime"))), "method": req.get("method"),
                    "url": req.get("url"), "ip": e.get("serverIPAddress", "-"),
                    "internal": _is_internal(e.get("serverIPAddress")),
                    "status": resp.get("status"), "body": body[:2000], "truncated": len(body) > 2000})
    return out


# ------------------------------------------------------------------ main
def build_context(case_dir: Path) -> dict:
    summary = _load_json(case_dir / "triage_summary.json") or {}
    static = _load_json(case_dir / "static.json")
    iocs = _load_json(case_dir / "iocs.json")
    har = _load_json(case_dir / "flows.har") or {}
    har_entries = (har.get("log") or {}).get("entries") or []
    hooks = _load_jsonl(case_dir / "hooks.log")
    dns = _load_jsonl(case_dir / "dns.log")
    custody = read_custody(case_dir)
    rules_path = case_dir / "rules.yar"
    rules = rules_path.read_text(encoding="utf-8") if rules_path.is_file() else None
    lab = _load_json(case_dir / "isolation.json")
    worker = _load_json(case_dir / "dynamic" / "worker.json") or {}
    device_pkg = _load_json(case_dir / "dynamic" / "device_package.json")

    steps = summary.get("steps", {})
    isolation = isolation_check(dns, har_entries, (steps.get("extract") or {}).get("status"), lab)

    # payload yang di-dump saat runtime (unik per sha256)
    payloads, seen = [], set()
    for d in worker.get("dropped") or []:
        if d.get("sha256") and d["sha256"] not in seen:
            seen.add(d["sha256"])
            magic = str(d.get("magic", ""))
            kind = "DEX" if magic.startswith("6465780a") else "JAR/ZIP" if magic.startswith("504b0304") else None
            payloads.append({**d, "is_dex": kind == "DEX", "kind": kind,
                             "present": (case_dir / "dynamic" / d.get("file", "")).is_file()})

    all_iocs = sorted(_dedupe_evidence((iocs or {}).get("iocs", [])), key=lambda x: SEVERITY_ORDER.get(x.get("severity"), 9))
    ioc_list = [i for i in all_iocs if i.get("attribution") != "background"]
    background_iocs = [i for i in all_iocs if i.get("attribution") == "background"]
    payload_iocs = [i for i in ioc_list if i.get("evidence")
                    and any(e.startswith("dynamic/dropped/") for e in i["evidence"]) and i.get("type") != "hash"]
    attr = attribution_index(all_iocs)
    timeline, hidden_bg = build_timeline(custody, hooks, dns, har_entries, attr, (lab or {}).get("sample_start_utc"))

    # permission: kalau manifest tidak terbaca tool statis, pakai hasil parser Android di emulator
    perm_from_device = False
    dangerous_perms = [p for p in (static or {}).get("permissions", []) if p.get("dangerous")]
    other_perms = [p for p in (static or {}).get("permissions", []) if not p.get("dangerous")]
    if not (static or {}).get("permissions") and (device_pkg or {}).get("requested_permissions"):
        perm_from_device = True
        flagged = {i["value"] for i in all_iocs if i.get("type") == "permission"}
        dangerous_perms = [{"name": n} for n in device_pkg["requested_permissions"] if n in flagged]
        other_perms = [{"name": n} for n in device_pkg["requested_permissions"] if n not in flagged]
    static_pkg = (static or {}).get("package")
    device_name = (device_pkg or {}).get("package")
    behaviours = sorted(_dedupe_evidence((iocs or {}).get("behaviours", [])),
                        key=lambda x: SEVERITY_ORDER.get(x.get("severity"), 9))
    sev_count = {s: sum(1 for x in ioc_list + behaviours if x.get("severity") == s) for s in ("high", "medium", "low")}

    hash_input = next((c for c in custody if c.get("action") == "hash_input"), {})
    sample = summary.get("sample", {})

    return {
        "generated_utc": utc_now(),
        "case_id": case_dir.name,
        "sample": {
            # nama file bukti asli (input triage), bukan nama salinan kerja (sample.apk)
            "file_name": Path(sample["input"]).name if sample.get("input")
            else (static or {}).get("sample", {}).get("file_name") or "-",
            "sha256": sample.get("sha256") or hash_input.get("sha256") or case_dir.name,
            "md5": sample.get("md5") or hash_input.get("md5") or "-",
            "package": static_pkg or (iocs or {}).get("sample", {}).get("package") or device_name or "-",
            "package_from_device": bool(device_name and not static_pkg),
            "version": (static or {}).get("version_name"),
            "sdk": f"{static.get('min_sdk') or '?'} – {static.get('target_sdk') or '?'}"
            if static and (static.get("min_sdk") or static.get("target_sdk")) else None,
        },
        "fixture_steps": [k for k, v in steps.items() if v.get("status") == "fixture"],
        "steps": steps,
        "finished_utc": summary.get("finished_utc"),
        "summary_lines": _executive_summary(static, iocs, isolation, payloads, device_pkg, dangerous_perms),
        "static": static,
        "dangerous_permissions": dangerous_perms,
        "other_permissions": other_perms,
        "perm_from_device": perm_from_device,
        "device_pkg": device_pkg,
        "iocs": ioc_list,
        "background_iocs": background_iocs,
        "payloads": payloads,
        "payload_iocs": payload_iocs,
        "behaviours": behaviours,
        "sev_count": sev_count,
        "timeline": timeline,
        "hidden_background_events": hidden_bg,
        "isolation": isolation,
        "lab": lab,
        "integrity": summary.get("integrity", {}),
        "chain": verify_chain(case_dir),
        "custody": custody,
        "hooks": hooks,
        "dns": dns,
        "har": _har_view(har_entries),
        "rules": rules,
    }


FONTS = Path(__file__).resolve().parents[2] / "webapp" / "static" / "fonts"
_FONT_FACES = (("Plex Sans", 400, "ibm-plex-sans-latin-400-normal.woff2"),
               ("Plex Sans", 500, "ibm-plex-sans-latin-500-normal.woff2"),
               ("Plex Mono", 400, "ibm-plex-mono-latin-400-normal.woff2"),
               ("Plex Condensed", 500, "ibm-plex-sans-condensed-latin-500-normal.woff2"))


def font_css() -> str:
    """@font-face dengan data URI, supaya laporan (HTML mandiri & PDF) memakai huruf yang sama dengan web
    tanpa memuat apa pun dari luar. Kalau file font tidak ada, laporan jatuh ke font sistem."""
    import base64
    rules = []
    for family, weight, name in _FONT_FACES:
        try:
            data = base64.b64encode((FONTS / name).read_bytes()).decode("ascii")
        except OSError:
            continue
        rules.append(f'@font-face {{ font-family: "{family}"; font-weight: {weight}; font-display: swap; '
                     f'src: url(data:font/woff2;base64,{data}) format("woff2"); }}')
    return "\n".join(rules)


def render_html(context: dict) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATES),
                      autoescape=select_autoescape(["html", "j2"], default=True))  # isi malware WAJIB di-escape
    env.filters["evhref"] = evidence_href
    env.filters["evlabel"] = evidence_label
    sha = (context.get("sample") or {}).get("sha256")
    # SVG spesimen hanya berisi angka dan glyph [0-9a-f] dari hash, aman ditandai Markup.
    extra = {"font_css": Markup(font_css()), "specimen_svg": Markup(specimen.svg(sha, 176)),
             "specimen_tag": specimen.tag(sha)}
    return env.get_template("report.html.j2").render(**{**extra, **context})


_WINDOWS_BROWSERS = (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                     r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                     r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                     r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe")


def _is_wsl() -> bool:
    try:
        return "microsoft" in Path("/proc/version").read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return False


def _find_browser() -> str | None:
    for name in ("msedge", "chrome", "google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    for p in _WINDOWS_BROWSERS:
        if os.path.isfile(p):
            return p
    if _is_wsl():
        # di WSL tidak ada browser Linux: pakai Edge/Chrome milik Windows lewat interop
        for p in _WINDOWS_BROWSERS:
            wsl_p = "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")
            if os.path.isfile(wsl_p):
                return wsl_p
    return None


def _wsl_to_windows(path: Path) -> str:
    out = subprocess.run(["wslpath", "-w", str(path.resolve())], capture_output=True, text=True, check=True)
    return out.stdout.strip()


def _browser_args(browser: str, html_path: Path, pdf_path: Path) -> tuple[str, str]:
    """(argumen --print-to-pdf, URI html). Browser Windows dari WSL butuh path gaya Windows."""
    if browser.startswith("/mnt/") and browser.lower().endswith(".exe"):
        w_html, w_pdf = _wsl_to_windows(html_path), _wsl_to_windows(pdf_path)
        if w_html.startswith("\\\\"):                        # \\wsl.localhost\Distro\... -> file://wsl.localhost/...
            uri = "file:" + quote(w_html.replace("\\", "/"), safe="/:")
        else:                                               # C:\... -> file:///C:/...
            uri = "file:///" + quote(w_html.replace("\\", "/"), safe="/:")
        return w_pdf, uri
    return str(pdf_path.resolve()), html_path.resolve().as_uri()


def export_pdf(html_path: Path, pdf_path: Path, timeout: int = 90) -> str | None:
    """Cetak HTML ke PDF lewat Chrome/Edge headless. Kembalikan pesan error, atau None kalau berhasil."""
    browser = _find_browser()
    if not browser:
        return "Chrome/Edge tidak ditemukan, PDF dilewati (cetak report.html dari browser secara manual)"
    if pdf_path.exists():
        pdf_path.unlink()
    try:
        pdf_arg, uri = _browser_args(browser, html_path, pdf_path)
    except (OSError, subprocess.CalledProcessError) as exc:
        return f"gagal menyiapkan path untuk browser: {exc}"
    cmd = [browser, "--headless=new", "--disable-gpu", "--no-first-run", "--no-pdf-header-footer",
           f"--print-to-pdf={pdf_arg}", uri]
    try:
        subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return f"gagal membuat PDF: {exc}"
    return None if pdf_path.is_file() and pdf_path.stat().st_size > 0 else "browser tidak menghasilkan PDF"


def run(case_dir: Path, pdf: bool = True) -> Path:
    """Bangun `case_dir/report.html` (+ report.pdf) dari semua output modul."""
    case_dir = Path(case_dir)
    html_path = case_dir / "report.html"
    html_path.write_text(render_html(build_context(case_dir)), encoding="utf-8")
    log_custody(case_dir, ACTOR, "build_report", target="report.html")

    if pdf:
        err = export_pdf(html_path, case_dir / "report.pdf")
        if err:
            log_custody(case_dir, ACTOR, "note", note=f"report.pdf: {err}")
        else:
            log_custody(case_dir, ACTOR, "build_report", target="report.pdf")
    return html_path


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        print("Pemakaian: python -m modules.report.report_builder <case_dir> [--no-pdf]")
        sys.exit(1)
    out = run(Path(sys.argv[1]), pdf="--no-pdf" not in sys.argv)
    print(f"Laporan: {out}")
