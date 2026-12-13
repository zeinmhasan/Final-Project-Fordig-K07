"""Convert mitmproxy CA PEM into Android system-store `<subject_hash_old>.0` format (Peran B)."""
from __future__ import annotations

import hashlib
import os
import struct
import sys
from pathlib import Path

from cryptography import x509


def android_subject_hash_old(pem_bytes: bytes) -> str:
    """Compute OpenSSL `-subject_hash_old` (first 4 bytes of MD5 of DER-encoded subject, LE)."""
    cert = x509.load_pem_x509_certificate(pem_bytes)
    md5 = hashlib.md5(cert.subject.public_bytes()).digest()
    val = struct.unpack("<I", md5[:4])[0]
    return f"{val:08x}"


def main() -> int:
    ca_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
    out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(
        os.environ.get("SANDBOX_LAB_DIR") or Path.home() / ".apk-sandbox")
    if not ca_path.is_file():
        print(f"CA not found: {ca_path}", file=sys.stderr)
        return 1

    pem = ca_path.read_bytes()
    h = android_subject_hash_old(pem)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"{h}.0"
    out_file.write_bytes(pem)
    print(out_file)
    return 0


if __name__ == "__main__":
    sys.exit(main())
