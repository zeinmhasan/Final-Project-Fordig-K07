"""Ringkasan satu kasus untuk ditampilkan di terminal saat demo.

    python lab/scripts/demo_summary.py ~/fp-lab/cases/<sha256>

Hanya membaca file kasus, tidak mengubah apa pun (custody tidak bertambah).
"""
from __future__ import annotations

import collections
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from modules.common.custody import verify_chain  # noqa: E402

COLOR = sys.stdout.isatty()
def c(code: str, s: str) -> str: return f"\033[{code}m{s}\033[0m" if COLOR else s
def head(s: str) -> None: print(c("1", s))
SEV = {"high": "31;1", "medium": "33", "low": "2"}


def load(p: Path) -> dict:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def main(case: Path) -> int:
    if not case.is_dir():
        print(f"kasus tidak ada: {case}")
        return 1
    summ, iocs = load(case / "triage_summary.json"), load(case / "iocs.json")
    iso, worker = load(case / "isolation.json"), load(case / "dynamic" / "worker.json")
    sha = summ.get("sample", {}).get("sha256", case.name)

    head(f"== Kasus {sha}")
    pkg = iocs.get("sample", {}).get("package") or "(tidak terbaca)"
    print(f"package : {pkg}")
    steps = summ.get("steps", {})
    print("langkah : " + "  ".join(
        f"{k}={c('32' if v.get('status') == 'ok' else '31', v.get('status', '?'))}" for k, v in steps.items()))
    for k, v in steps.items():
        if v.get("status") == "error" and v.get("message"):
            print(f"          {k}: {str(v['message'])[:200]}")

    head("\n-- Isolasi")
    st = iso.get("selftest") or {}
    if st:
        tests = st.get("tests", [])
        n_ok = sum(1 for t in tests if t.get("pass"))
        print(f"uji isolasi sebelum sampel jalan : {c('32' if st.get('pass') else '31', f'{n_ok}/{len(tests)} lulus')}")
        print(f"koneksi keluar yang tembus       : {c('32', '0') if not iso.get('upstream_connections_blocked') else iso.get('upstream_connections_blocked')}"
              f"  (paket di-DROP firewall: {iso.get('packets_blocked_forward', 0)})")
        print(f"trafik yang direkam              : {iso.get('dns_queries', 0)} DNS, {iso.get('http_requests', 0)} HTTP")
    else:
        print("tidak ada analisis dinamis (statis saja)")

    head("\n-- Temuan")
    items = iocs.get("iocs", [])
    shown = [i for i in items if i.get("attribution") != "background"]
    cnt = collections.Counter(i.get("severity") for i in shown)
    bg = sum(1 for i in items if i.get("attribution") == "background")
    print("IOC: " + ", ".join(c(SEV.get(s, "0"), f"{cnt.get(s, 0)} {s}") for s in ("high", "medium", "low"))
          + f"   (+{bg} trafik latar OS, dipisah)")
    net = [i for i in shown if i.get("severity") == "high"
           and i.get("type") in ("domain", "url", "ip", "secret", "email", "phone")]
    net.sort(key=lambda i: (i.get("type") == "url", i.get("type") != "ip"))   # ip & domain dulu, url belakangan
    for i in net[:8]:
        attr = i.get("attribution") or "statis"
        print(f"  {c(SEV['high'], 'HIGH')} {i['type']:<7} {i['value'][:90]}  [{attr}]")
    if len(net) > 8:
        print(f"  ... +{len(net) - 8} lainnya (lihat report)")
    beh = [b for b in iocs.get("behaviours", []) if b.get("severity") == "high"]
    if beh:
        print("perilaku berbahaya:")
        for b in beh:
            print(f"  - {b['name']} ({b.get('basis')})")
    dropped = worker.get("dropped") or []
    if dropped:
        print(f"payload tersembunyi di-dump: {len(dropped)} file -> dynamic/dropped/")
    yar = case / "rules.yar"
    if yar.is_file():
        first = yar.read_text(encoding="utf-8").splitlines()[0].lstrip("/ ").strip()
        print(f"YARA: {first[:150]}")

    head("\n-- Bukti")
    ev = case / "evidence" / f"{sha}.apk"
    if ev.is_file():
        now = hashlib.sha256(ev.read_bytes()).hexdigest()
        same = now == sha
        print(f"hash bukti = hash saat diterima : {c('32' if same else '31', 'YA' if same else 'TIDAK')}")
    ch = verify_chain(case)
    print(f"rantai custody ({ch['entries']:>3} entri)  : {c('32' if ch['ok'] else '31', ch['message'])}")
    print(f"laporan : {case / 'report.html'}" + (f"\n          {case / 'report.pdf'}" if (case / 'report.pdf').is_file() else ""))
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)
    sys.exit(main(Path(sys.argv[1]).expanduser()))
