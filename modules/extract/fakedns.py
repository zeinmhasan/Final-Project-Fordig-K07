"""Fake DNS untuk sandbox (Peran B).

SEMUA nama domain dijawab dengan IP gateway sandbox, jadi aplikasi tidak pernah
mendapat alamat server aslinya. Tidak ada upstream resolver sama sekali.
Setiap query dicatat sebagai JSONL (kontrak dns.log §4.4) dengan waktu UTC.

Dijalankan oleh lab/scripts/lab_up.sh (butuh root untuk port 53):
    python -m modules.extract.fakedns --bind 10.66.0.1 --answer 10.66.0.1 --log /path/dns.jsonl
"""
from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
from datetime import datetime, timezone

from dnslib import AAAA, A, PTR, QTYPE, RR, TXT
from dnslib.server import BaseResolver, DNSLogger, DNSServer


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class SinkholeResolver(BaseResolver):
    def __init__(self, answer_ip: str, log_path: str):
        self.answer_ip = answer_ip
        self.log_path = log_path
        self.lock = threading.Lock()

    def resolve(self, request, handler):
        reply = request.reply()
        qname = request.q.qname
        qtype = QTYPE[request.q.qtype]
        name = str(qname).rstrip(".")
        answered = None
        if qtype in ("A", "ANY"):
            reply.add_answer(RR(qname, QTYPE.A, rdata=A(self.answer_ip), ttl=60))
            answered = self.answer_ip
        elif qtype == "PTR":
            reply.add_answer(RR(qname, QTYPE.PTR, rdata=PTR("sandbox.local."), ttl=60))
        elif qtype == "TXT":
            reply.add_answer(RR(qname, QTYPE.TXT, rdata=TXT("sandbox"), ttl=60))
        # AAAA & lainnya: NOERROR tanpa jawaban -> aplikasi jatuh ke IPv4 (yang kita kontrol)
        entry = {"ts_utc": utc_now(), "query": name, "qtype": qtype,
                 "answered_ip": answered or "", "client": handler.client_address[0]}
        with self.lock, open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        return reply


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="10.66.0.1")
    ap.add_argument("--answer", default="10.66.0.1")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--log", required=True)
    args = ap.parse_args()

    resolver = SinkholeResolver(args.answer, args.log)
    quiet = DNSLogger(log="-request,-reply,-truncated,-error,-recv,-send,-data", prefix=False)
    servers = [DNSServer(resolver, address=args.bind, port=args.port, logger=quiet, tcp=t) for t in (False, True)]
    for s in servers:
        s.start_thread()
    print(f"fakedns: {args.bind}:{args.port} -> semua nama = {args.answer}", flush=True)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    while not stop.is_set():
        time.sleep(0.5)
    for s in servers:
        s.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
