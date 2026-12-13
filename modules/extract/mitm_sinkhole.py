"""Addon mitmproxy untuk sandbox (Peran B).

- Setiap request HTTP/HTTPS DIJAWAB SENDIRI oleh sandbox (sinkhole): mitmproxy tidak
  pernah membuka koneksi ke server asli (connection_strategy=lazy + respons dibuat di hook
  `request`).
- Setiap usaha koneksi upstream (misalnya TCP mentah di port 443) DIBLOKIR di hook
  `server_connect` dan dicatat.
- Setiap request dicatat sebagai satu entri HAR per baris (JSONL); dynamic_runner merangkainya
  menjadi flows.har (kontrak §4.4). Tujuan asli yang dituju aplikasi disimpan di
  `_originalDestination`.

Dijalankan oleh lab/scripts/lab_up.sh:
    mitmdump --mode transparent -s modules/extract/mitm_sinkhole.py --set fp_flows=/path/flows.jsonl ...
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone

from mitmproxy import ctx, http

SANDBOX_IP = "10.66.0.1"
MAX_BODY = 64 * 1024
_lock = threading.Lock()


def _iso(ts: float | None) -> str:
    dt = datetime.fromtimestamp(ts or datetime.now().timestamp(), tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _headers(h) -> list[dict]:
    return [{"name": k, "value": v} for k, v in h.items(multi=True)]


def _body(raw: bytes | None) -> dict:
    raw = raw or b""
    text = raw[:MAX_BODY].decode("utf-8", errors="replace")
    out = {"text": text, "_size": len(raw), "_sha256": hashlib.sha256(raw).hexdigest()}
    if len(raw) > MAX_BODY:
        out["_truncated"] = True
    return out


class Sinkhole:
    def load(self, loader):
        loader.add_option("fp_flows", str, "", "File JSONL untuk entri HAR")
        loader.add_option("fp_events", str, "", "File JSONL untuk event blokir/TLS")

    def _write(self, path_opt: str, obj: dict):
        path = getattr(ctx.options, path_opt)
        if not path:
            return
        with _lock, open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")

    # ---- HTTP: jawab sendiri, jangan pernah ke server asli
    def request(self, flow: http.HTTPFlow):
        flow.response = http.Response.make(
            200, b"OK", {"Content-Type": "text/html", "Server": "FP-Sandbox (sinkhole)"})

    def response(self, flow: http.HTTPFlow):
        req, resp = flow.request, flow.response
        dst = flow.server_conn.address if flow.server_conn and flow.server_conn.address else None
        body = _body(req.get_content(strict=False))
        entry = {
            "startedDateTime": _iso(req.timestamp_start),
            "time": 0,
            "serverIPAddress": SANDBOX_IP,
            "_originalDestination": f"{dst[0]}:{dst[1]}" if dst else None,
            "_clientAddress": flow.client_conn.peername[0] if flow.client_conn.peername else None,
            "request": {
                "method": req.method, "url": req.pretty_url, "httpVersion": req.http_version,
                "headers": _headers(req.headers),
                "queryString": [{"name": k, "value": v} for k, v in req.query.items(multi=True)],
                "cookies": [], "headersSize": -1, "bodySize": body["_size"],
                **({"postData": {"mimeType": req.headers.get("content-type", ""), **body}}
                   if body["_size"] else {}),
            },
            "response": {
                "status": resp.status_code, "statusText": resp.reason, "httpVersion": resp.http_version,
                "headers": _headers(resp.headers), "cookies": [],
                "content": {"size": len(resp.content or b""), "mimeType": resp.headers.get("content-type", ""),
                            "text": (resp.content or b"").decode("utf-8", "replace")},
                "redirectURL": "", "headersSize": -1, "bodySize": len(resp.content or b""),
            },
            "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
        }
        self._write("fp_flows", entry)

    # ---- koneksi upstream apa pun: BLOKIR
    def server_connect(self, data):
        addr = data.server.address
        data.server.error = "diblokir sandbox: tidak boleh ada koneksi ke luar"
        self._write("fp_events", {"ts_utc": _iso(None), "event": "upstream_blocked",
                                  "address": f"{addr[0]}:{addr[1]}" if addr else None})

    def tls_failed_client(self, data):
        sni = getattr(data.context.client, "sni", None)
        self._write("fp_events", {"ts_utc": _iso(None), "event": "tls_client_failed", "sni": sni,
                                  "error": str(getattr(data.conn, "error", "") or "")})

    def tcp_start(self, flow):
        dst = flow.server_conn.address
        self._write("fp_events", {"ts_utc": _iso(None), "event": "raw_tcp",
                                  "address": f"{dst[0]}:{dst[1]}" if dst else None})


addons = [Sinkhole()]
