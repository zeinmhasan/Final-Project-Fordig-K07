#!/system/bin/sh
# Install mitmproxy CA certificate into Android system CA store via tmpfs overlay (Peran B).
# Works on Android 10-13 without disabling dm-verity or modifying /system on disk.
# Persists automatically inside emulator RAM snapshots (`adb emu avd snapshot save clean`).

set -e

CERT_SRC="${1:-/data/local/tmp/c8750f0d.0}"
CERT_NAME="$(basename "$CERT_SRC")"

if [ ! -f "$CERT_SRC" ]; then
    echo "[install_ca] ERROR: certificate not found at $CERT_SRC" >&2
    exit 1
fi

TMP_DIR="/data/local/tmp/cacerts_tmp"
rm -rf "$TMP_DIR"
mkdir -m 700 "$TMP_DIR"

# Copy existing system CAs + mitmproxy CA
cp /system/etc/security/cacerts/* "$TMP_DIR/"
cp "$CERT_SRC" "$TMP_DIR/$CERT_NAME"

# Overlay /system/etc/security/cacerts with tmpfs
mount -t tmpfs tmpfs /system/etc/security/cacerts
mv "$TMP_DIR"/* /system/etc/security/cacerts/
rmdir "$TMP_DIR"

chown root:root /system/etc/security/cacerts/*
chmod 644 /system/etc/security/cacerts/*
chcon u:object_r:system_file:s0 /system/etc/security/cacerts/* 2>/dev/null || true

echo "[install_ca] Installed $CERT_NAME into /system/etc/security/cacerts (total: $(ls /system/etc/security/cacerts | wc -l))"
