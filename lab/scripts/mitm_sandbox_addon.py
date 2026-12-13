"""mitmproxy addon for 100% offline isolated APK triage (Peran B).

Intercepts EVERY HTTP/HTTPS request from the Android emulator and answers it locally
via the local fake server, NEVER opening an outbound connection to the real internet.

Writes HAR 1.2 entries incrementally to `SANDBOX_HAR_PATH` (env var) on every request so
`flows.har` is always valid and flushed even if mitmdump is terminated on Windows.
Every entry records `serverIPAddress` as the internal sandbox IP (`10.0.2.2`).

Usage:
    set SANDBOX_HAR_PATH=cases/<sha256>/flows.har
    mitmdump --listen-host 127.0.0.1 --listen-port 8080 \
        --set connection_strategy=lazy \
        --set upstream_cert=false \
        -s lab/scripts/mitm_sandbox_addon.py
"""
from __future__ import annotations

import json
import os
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from mitmproxy import http

FAKE_SERVER_URL = os.environ.get("SANDBOX_FAKE_SERVER", "http://127.0.0.1:8081")
SANDBOX_IP = os.environ.get("SANDBOX_INTERNAL_IP", "10.0.2.2")
HAR_PATH_STR = os.environ.get("SANDBOX_HAR_PATH", "")


def _utc_iso_ms() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


class OfflineSandboxResponder:
    def __init__(self) -> None:
        self.entries: list[dict] = []
        self.har_path = Path(HAR_PATH_STR) if HAR_PATH_STR else None
        if self.har_path is not None:
            self.har_path.parent.mkdir(parents=True, exist_ok=True)
            self._flush_har()

    def _flush_har(self) -> None:
        if self.har_path is None:
            return
        har = {
            "log": {
                "version": "1.2",
                "creator": {"name": "mitmproxy-sandbox", "version": "1.0"},
                "entries": self.entries,
            }
        }
        tmp = self.har_path.with_suffix(".har.tmp")
        tmp.write_text(json.dumps(har, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.har_path)

    def request(self, flow: http.HTTPFlow) -> None:
        t0 = time.monotonic()
        started = _utc_iso_ms()

        try:
            flow.server_conn.peername = (SANDBOX_IP, flow.request.port or 80)
        except Exception:
            pass

        body, content_type, status = self._query_fake_server(flow)
        resp_headers = {
            "Content-Type": content_type,
            "Server": "INetSim-Sandbox/1.0",
            "X-Sandbox-Isolated": "true",
        }
        flow.response = http.Response.make(status, body, resp_headers)

        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        req_body = flow.request.get_text(strict=False) or ""
        resp_body = body.decode("utf-8", errors="replace")

        req_obj: dict = {
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "httpVersion": flow.request.http_version or "HTTP/1.1",
            "headers": [{"name": k, "value": v} for k, v in flow.request.headers.items(multi=True)],
            "queryString": [{"name": k, "value": v} for k, v in flow.request.query.items(multi=True)],
            "headersSize": -1,
            "bodySize": len(flow.request.raw_content or b""),
        }
        if req_body:
            req_obj["postData"] = {
                "mimeType": flow.request.headers.get("Content-Type", "application/octet-stream"),
                "text": req_body[:8192],
            }

        entry = {
            "startedDateTime": started,
            "time": elapsed_ms,
            "serverIPAddress": SANDBOX_IP,
            "request": req_obj,
            "response": {
                "status": status,
                "statusText": "OK" if status == 200 else str(status),
                "httpVersion": "HTTP/1.1",
                "headers": [{"name": k, "value": v} for k, v in resp_headers.items()],
                "content": {
                    "size": len(body),
                    "mimeType": content_type,
                    "text": resp_body[:4096],
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": len(body),
            },
            "cache": {},
            "timings": {"send": 0, "wait": elapsed_ms, "receive": 0},
        }
        self.entries.append(entry)
        self._flush_har()

    def _query_fake_server(self, flow: http.HTTPFlow) -> tuple[bytes, str, int]:
        try:
            req = urllib.request.Request(
                f"{FAKE_SERVER_URL}{flow.request.path}",
                data=flow.request.raw_content or None,
                method=flow.request.method,
                headers={
                    "Accept": flow.request.headers.get("Accept", "*/*"),
                    "Content-Type": flow.request.headers.get("Content-Type", "application/octet-stream"),
                },
            )
            with urllib.request.urlopen(req, timeout=2) as resp:
                return resp.read(), resp.headers.get("Content-Type", "text/html"), resp.status
        except Exception:
            path = (flow.request.path or "").lower()
            if "/api" in path or "/bot" in path:
                return (
                    json.dumps({"ok": True, "status": "ok", "result": {"message_id": 1}}).encode("utf-8"),
                    "application/json; charset=utf-8",
                    200,
                )
            return b"<html><body>OK</body></html>", "text/html; charset=utf-8", 200


addons = [OfflineSandboxResponder()]
