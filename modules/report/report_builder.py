"""Modul 5: Report / Behaviour Report (Peran C).

Input : semua file di case_dir (static.json, hooks.log, dns.log, flows.har, iocs.json,
        rules.yar, custody.jsonl) + triage_summary.json. File yang tidak ada dilewati.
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

from jinja2 import Environment, FileSystemLoader, select_autoescape

from modules.common.custody import log_custody, read_custody, utc_now, verify_chain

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
]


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


def isolation_check(dns: list[tuple[int, dict]], har_entries: list[dict], dynamic_status: str | None) -> dict:
    """Nilai apakah semua koneksi dijawab sandbox (IP internal) dan tidak ada yang keluar."""
    if not dns and not har_entries:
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
        return {"status": "fail", "label": "GAGAL", "checked": checked, "problems": problems,
                "reason": "ada koneksi yang dijawab alamat di luar sandbox"}
    return {"status": "pass", "label": "Terisolasi", "checked": checked, "problems": [],
            "reason": "semua query DNS & request HTTP dijawab server palsu di jaringan internal"}


def build_timeline(custody: list[dict], hooks, dns, har_entries) -> list[dict]:
    events = []
    for i, c in enumerate(custody):
        events.append({"dt": _parse_ts(c.get("ts_utc")), "source": "custody", "kind": c.get("action", ""),
                       "text": f"{c.get('actor')}: {c.get('note') or c.get('target') or ''}", "href": "#custody"})
    for n, h in hooks:
        args = h.get("args") or {}
        detail = ", ".join(f"{k}={v}" for k, v in args.items()) if isinstance(args, dict) else str(args)
        events.append({"dt": _parse_ts(h.get("ts_utc")), "source": "hook", "kind": h.get("category", "?"),
                       "text": f"{h.get('api', '?')}({detail})", "href": f"#hooks-{n}"})
    for n, d in dns:
        events.append({"dt": _parse_ts(d.get("ts_utc")), "source": "dns", "kind": "dns",
                       "text": f"{d.get('query')} → {d.get('answered_ip')}", "href": f"#dns-{n}"})
    for i, e in enumerate(har_entries):
        req = e.get("request", {})
        events.append({"dt": _parse_ts(e.get("startedDateTime")), "source": "http", "kind": req.get("method", "?"),
                       "text": f"{req.get('url')} → {e.get('response', {}).get('status', '?')}", "href": f"#har-{i}"})
    epoch = datetime.min.replace(tzinfo=timezone.utc)
    events.sort(key=lambda ev: ev["dt"] or epoch)
    for ev in events:
        ev["ts"] = _fmt_ts(ev["dt"])
    return events


def _executive_summary(static, iocs, isolation) -> list[str]:
    lines = []
    pkg = (static or {}).get("package") or (iocs or {}).get("sample", {}).get("package")
    if static:
        dangerous = [p["name"].split(".")[-1] for p in static.get("permissions", []) if p.get("dangerous")]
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
                 and "dynamic" in i.get("source", [])]
        if dests:
            lines.append("Saat dijalankan, aplikasi mencoba menghubungi: " + ", ".join(dests) + ".")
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

    steps = summary.get("steps", {})
    isolation = isolation_check(dns, har_entries, (steps.get("extract") or {}).get("status"))

    ioc_list = sorted((iocs or {}).get("iocs", []), key=lambda x: SEVERITY_ORDER.get(x.get("severity"), 9))
    behaviours = sorted((iocs or {}).get("behaviours", []), key=lambda x: SEVERITY_ORDER.get(x.get("severity"), 9))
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
            "package": (static or {}).get("package") or (iocs or {}).get("sample", {}).get("package") or "-",
            "version": (static or {}).get("version_name"),
            "sdk": f"{static.get('min_sdk')} – {static.get('target_sdk')}" if static else None,
        },
        "fixture_steps": [k for k, v in steps.items() if v.get("status") == "fixture"],
        "steps": steps,
        "summary_lines": _executive_summary(static, iocs, isolation),
        "static": static,
        "dangerous_permissions": [p for p in (static or {}).get("permissions", []) if p.get("dangerous")],
        "other_permissions": [p for p in (static or {}).get("permissions", []) if not p.get("dangerous")],
        "iocs": ioc_list,
        "behaviours": behaviours,
        "sev_count": sev_count,
        "timeline": build_timeline(custody, hooks, dns, har_entries),
        "isolation": isolation,
        "integrity": summary.get("integrity", {}),
        "chain": verify_chain(case_dir),
        "custody": custody,
        "hooks": hooks,
        "dns": dns,
        "har": _har_view(har_entries),
        "rules": rules,
    }


def render_html(context: dict) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATES),
                      autoescape=select_autoescape(["html", "j2"], default=True))  # isi malware WAJIB di-escape
    env.filters["evhref"] = evidence_href
    return env.get_template("report.html.j2").render(**context)


def _find_browser() -> str | None:
    for name in ("msedge", "chrome", "google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    for p in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"):
        if os.path.isfile(p):
            return p
    return None


def export_pdf(html_path: Path, pdf_path: Path, timeout: int = 90) -> str | None:
    """Cetak HTML ke PDF lewat Chrome/Edge headless. Kembalikan pesan error, atau None kalau berhasil."""
    browser = _find_browser()
    if not browser:
        return "Chrome/Edge tidak ditemukan, PDF dilewati (cetak report.html dari browser secara manual)"
    if pdf_path.exists():
        pdf_path.unlink()
    cmd = [browser, "--headless=new", "--disable-gpu", "--no-first-run", "--no-pdf-header-footer",
           f"--print-to-pdf={pdf_path.resolve()}", html_path.resolve().as_uri()]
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
