"""Server web lokal (Flask). Hanya mendengarkan di 127.0.0.1.

Aturan keamanan:
- hanya Host localhost/127.0.0.1 yang dilayani (mencegah DNS rebinding dari situs lain)
- POST harus berasal dari halaman ini sendiri (cek Origin/Referer)
- file sampel/bukti (APK, DEX, JAR, salinan kerja) TIDAK PERNAH bisa diunduh lewat web
- semua teks dari APK di-escape oleh Jinja; data ke JavaScript lewat tojson dan textContent
- Content-Security-Policy: tanpa script inline, tanpa sumber luar
"""
from __future__ import annotations

import argparse
import mimetypes
import os
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, send_file, url_for
from werkzeug.utils import secure_filename

from modules.report import specimen
from webapp import core
from webapp.friendly import case_card, case_view

ALLOWED_FILES = {
    "report.html", "report.pdf", "iocs.json", "rules.yar", "static.json", "custody.jsonl", "dns.log",
    "hooks.log", "flows.har", "isolation.json", "triage_summary.json", "dynamic/worker.json",
    "dynamic/device_package.json", "dynamic/dumpsys_package.txt", "dynamic/logcat.txt", "dynamic/sandbox.pcap",
}
TEXT_TYPES = {".json", ".jsonl", ".log", ".har", ".yar", ".txt"}
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; "
       "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
CSP_REPORT = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; script-src 'none'; "
              "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def public_hosts() -> set[str]:
    """Hostname publik dari env FP_WEB_PUBLIC_HOST (dipisah koma), untuk demo lewat reverse proxy
    (mis. Caddy di VM). Server tetap mendengarkan di 127.0.0.1; hanya nama ini yang ditambahkan
    ke daftar Host/Origin yang diterima."""
    raw = os.environ.get("FP_WEB_PUBLIC_HOST", "")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def create_app(runner: core.Runner | None = None) -> Flask:
    app = Flask(__name__)
    allowed_hosts = LOCAL_HOSTS | public_hosts()
    app.config["MAX_CONTENT_LENGTH"] = 300 * 1024 * 1024
    app.jinja_env.trim_blocks = True
    app.jinja_env.lstrip_blocks = True
    app.jinja_env.globals.update(specimen_points=specimen.points, specimen_tag=specimen.tag)
    runner = runner or core.Runner()
    app.config["RUNNER"] = runner

    @app.before_request
    def only_local():
        if urlparse("//" + (request.host or "")).hostname not in allowed_hosts:
            abort(403)
        if request.method == "POST":
            # browser modern mengirim Sec-Fetch-Site: same-origin untuk form dari halaman ini sendiri
            site = request.headers.get("Sec-Fetch-Site")
            if site is not None:
                if site not in ("same-origin", "none"):
                    abort(403)
            else:
                src = request.headers.get("Origin") or request.headers.get("Referer")
                if src and (src == "null" or urlparse(src).hostname not in allowed_hosts):
                    abort(403)

    @app.after_request
    def headers(resp: Response):
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["X-Frame-Options"] = "DENY"
        return resp

    @app.errorhandler(413)
    def too_big(_e):
        return render_template("message.html", title="File terlalu besar",
                               text="Ukuran maksimum 300 MB."), 413

    # ------------------------------------------------------------ halaman
    @app.get("/")
    def index():
        cards = _recent_cases(6)
        return render_template("index.html", demos=core.demo_samples(), cases=cards,
                               active=runner.active(), mb_ready=core.MB_KEY.is_file())

    @app.get("/cases")
    def cases():
        return render_template("cases.html", cases=_recent_cases(200))

    @app.post("/analyze")
    def analyze():
        mode = request.form.get("mode", "upload")
        try:
            seconds = max(30, min(300, int(request.form.get("seconds") or 60)))
        except ValueError:
            seconds = 60
        common = {"static_only": request.form.get("static_only") == "1", "seconds": seconds,
                  "reanalyze": request.form.get("reanalyze") == "1"}
        jid = runner.new_id()
        if mode == "upload":
            f = request.files.get("file")
            if not f or not f.filename:
                return _back("Pilih file APK atau zip terlebih dahulu.")
            name = secure_filename(f.filename) or "sampel"
            if not name.lower().endswith((".apk", ".zip")):
                return _back("Hanya file .apk atau .zip (zip berpassword 'infected') yang diterima.")
            core.UPLOADS.mkdir(parents=True, exist_ok=True)
            dst = core.UPLOADS / f"{jid}_{name}"
            f.save(dst)
            job = core.Job(id=jid, label=f.filename[:80], source="upload", input_path=dst, **common)
        elif mode == "hash":
            h = (request.form.get("hash") or "").strip().lower()
            if not core.HASH_RE.match(h):
                return _back("Hash harus MD5 (32), SHA-1 (40) atau SHA-256 (64 karakter heksadesimal).")
            if len(h) == 64 and core.case_dir(h) and not common["reanalyze"]:
                return redirect(url_for("case", sha=h, note="existing"))
            local = core.find_sample(h) if len(h) == 64 else None
            job = core.Job(id=jid, label=h, source="hash" if not local else "demo", hash_query=h,
                           sha256=h if local else None, input_path=local, **common)
        elif mode == "demo":
            label = request.form.get("sample", "")
            d = next((s for s in core.demo_samples() if s["label"] == label), None)
            if not d:
                return _back("Sampel contoh tidak dikenal.")
            if core.case_dir(d["sha256"]) and not common["reanalyze"]:
                return redirect(url_for("case", sha=d["sha256"], note="existing"))
            job = core.Job(id=jid, label=f"{d['label']} (contoh)", source="demo", hash_query=d["sha256"],
                           sha256=d["sha256"], input_path=core.find_sample(d["sha256"]), **common)
        else:
            abort(400)
        runner.submit(job)
        return redirect(url_for("job_page", job_id=job.id))

    @app.get("/job/<job_id>")
    def job_page(job_id: str):
        job = runner.get(job_id) or abort(404)
        return render_template("job.html", job=job)

    @app.get("/api/job/<job_id>")
    def job_api(job_id: str):
        job = runner.get(job_id) or abort(404)
        data = job.public()
        data["queue_position"] = runner.queue_position(job)
        data["live"] = core.live_status(job) if job.status in ("running", "done", "error") and job.sha256 else None
        data["case_url"] = url_for("case", sha=job.sha256) if job.sha256 and core.case_dir(job.sha256) else None
        return jsonify(data)

    @app.get("/case/<sha>")
    def case(sha: str):
        d = core.case_dir(sha) or abort(404)
        view = case_view(d, core.mb_cached(sha))
        return render_template("case.html", v=view, note=request.args.get("note"))

    @app.get("/case/<sha>/file/<path:name>")
    def case_file(sha: str, name: str):
        d = core.case_dir(sha) or abort(404)
        if name not in ALLOWED_FILES:
            abort(404)
        p = (d / name).resolve()
        if not p.is_file() or d.resolve() not in p.parents:
            abort(404)
        ext = p.suffix.lower()
        if name == "report.html":
            resp = send_file(p, mimetype="text/html")
            resp.headers["Content-Security-Policy"] = CSP_REPORT
            return resp
        if ext in TEXT_TYPES:
            return send_file(p, mimetype="text/plain; charset=utf-8")
        mime = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
        return send_file(p, mimetype=mime, as_attachment=ext not in (".pdf",), download_name=f"{sha[:12]}_{p.name}")

    def _back(msg: str):
        return render_template("message.html", title="Belum bisa dianalisis", text=msg, back=True), 400

    return app


def _recent_cases(n: int) -> list[dict]:
    if not core.CASES.is_dir():
        return []
    dirs = [d for d in core.CASES.iterdir() if d.is_dir() and core.SHA256_RE.match(d.name)]
    cards = [c for c in (case_card(d) for d in dirs) if c]
    cards.sort(key=lambda c: c["when"], reverse=True)
    return cards[:n]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Antarmuka web APK Triage Sandbox (lokal)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1", help="hanya 127.0.0.1 / localhost yang diizinkan")
    args = ap.parse_args(argv)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        ap.error("server ini menerima malware: hanya boleh mendengarkan di loopback (127.0.0.1)")
    app = create_app()
    pub = sorted(public_hosts())
    print(f"\n  APK Triage Sandbox (web) → buka http://localhost:{args.port} di browser\n"
          + (f"  host publik (lewat reverse proxy): {', '.join(pub)}\n" if pub else "")
          + "  Ctrl+C untuk berhenti.\n", flush=True)
    if pub:
        # dibuka ke luar lewat reverse proxy: pakai server WSGI produksi, bukan server bawaan Flask
        from waitress import serve
        serve(app, host=args.host, port=args.port, threads=8, max_request_body_size=app.config["MAX_CONTENT_LENGTH"])
    else:
        app.run(host=args.host, port=args.port, threaded=True, debug=False, use_reloader=False)
    return 0

