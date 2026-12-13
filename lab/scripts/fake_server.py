"""INetSim-style local fake HTTP responder for the isolated sandbox (Peran B).

Responds to every HTTP request locally without ever contacting the internet.
"""
from __future__ import annotations

import argparse
import json
import signal
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:
        return  # quiet; mitmproxy captures full flows.har

    def _respond(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 0:
            self.rfile.read(min(length, 1024 * 1024))

        accept = (self.headers.get("Accept") or "").lower()
        ctype = (self.headers.get("Content-Type") or "").lower()
        path = self.path.lower()

        if "json" in accept or "json" in ctype or "/api" in path or "/bot" in path:
            body = json.dumps({"ok": True, "status": "ok", "result": {"message_id": 1}}).encode("utf-8")
            resp_type = "application/json; charset=utf-8"
        else:
            body = b"<html><head><title>OK</title></head><body>OK</body></html>"
            resp_type = "text/html; charset=utf-8"

        self.send_response(200)
        self.send_header("Server", "INetSim-Sandbox/1.0")
        self.send_header("Content-Type", resp_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _respond
    do_POST = _respond
    do_PUT = _respond
    do_DELETE = _respond
    do_PATCH = _respond
    do_HEAD = _respond
    do_OPTIONS = _respond


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Local Fake HTTP Server (Peran B)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8081)
    args = ap.parse_args(argv)

    server = ThreadingHTTPServer((args.host, args.port), FakeHTTPHandler)

    def _stop(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    print(f"[fake_server] listening on http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        print("[fake_server] stopped", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
