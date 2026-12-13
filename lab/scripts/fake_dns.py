"""Fake DNS server for the isolated APK Triage Sandbox (Peran B).

Answers every DNS A query with a configured internal sandbox IP (default: 10.0.2.2)
and logs every query as JSONL to `dns.log` following PEMBAGIAN_TUGAS.md §4.4:

    {"ts_utc": "2026-12-13T06:15:00Z", "query": "evil.example", "answered_ip": "10.0.2.2"}

Never forwards any query to the real internet.
"""
from __future__ import annotations

import argparse
import json
import signal
import socket
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_qname(data: bytes, offset: int = 12) -> tuple[str, int]:
    labels: list[str] = []
    pos = offset
    length = len(data)
    while pos < length:
        ln = data[pos]
        pos += 1
        if ln == 0:
            break
        if ln & 0xC0:  # compressed pointer (unlikely in question, handle safely)
            pos += 1
            break
        labels.append(data[pos:pos + ln].decode("utf-8", errors="replace"))
        pos += ln
    return ".".join(labels).rstrip(".").lower(), pos


def _build_dns_response(request: bytes, answer_ip: str) -> tuple[bytes, str, int]:
    """Build a minimal valid DNS response answering with `answer_ip` for A queries."""
    if len(request) < 12:
        return b"", "", 0

    txid, flags, qdcount = struct.unpack("!HHH", request[:6])
    if qdcount < 1:
        return b"", "", 0

    qname, end_pos = _parse_qname(request, 12)
    if end_pos + 4 > len(request):
        return b"", qname, 0

    qtype, qclass = struct.unpack("!HH", request[end_pos:end_pos + 4])
    question = request[12:end_pos + 4]

    # Standard response, recursion desired mirrored, recursion available, no error
    rd = flags & 0x0100
    resp_flags = 0x8180 | rd

    # Answer A (1) or ANY (255) with the internal IP; for AAAA (28) etc., return NOERROR empty
    # so clients fall back to IPv4 (A) immediately without leaking.
    if qtype in (1, 255):
        header = struct.pack("!HHHHHH", txid, resp_flags, 1, 1, 0, 0)
        answer = (
            b"\xc0\x0c"                       # pointer to qname at offset 12
            + struct.pack("!HHIH", 1, 1, 60, 4)  # TYPE=A, CLASS=IN, TTL=60, RDLENGTH=4
            + socket.inet_aton(answer_ip)
        )
        return header + question + answer, qname, qtype

    header = struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0)
    return header + question, qname, qtype


def serve(listen_host: str, listen_port: int, answer_ip: str, log_path: Path | None) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((listen_host, listen_port))
    sock.settimeout(0.5)

    running = True

    def _stop(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.touch(exist_ok=True)

    print(f"[fake_dns] listening on {listen_host}:{listen_port} -> {answer_ip}", flush=True)

    try:
        while running:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            resp, qname, qtype = _build_dns_response(data, answer_ip)
            if not resp:
                continue
            try:
                sock.sendto(resp, addr)
            except OSError:
                continue

            if qname and qtype in (1, 28, 255):
                entry = {
                    "ts_utc": _utc_now(),
                    "query": qname,
                    "answered_ip": answer_ip,
                }
                line = json.dumps(entry, ensure_ascii=False)
                if log_path is not None:
                    with open(log_path, "a", encoding="utf-8", newline="\n") as f:
                        f.write(line + "\n")
                        f.flush()
    finally:
        sock.close()
        print("[fake_dns] stopped", flush=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Isolated Fake DNS server (Peran B)")
    ap.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=5353, help="UDP port (default: 5353)")
    ap.add_argument("--answer-ip", default="10.0.2.2", help="internal IP returned for all queries")
    ap.add_argument("--log", type=Path, default=None, help="path to dns.log JSONL output")
    args = ap.parse_args(argv)
    serve(args.host, args.port, args.answer_ip, args.log)
    return 0


if __name__ == "__main__":
    sys.exit(main())
