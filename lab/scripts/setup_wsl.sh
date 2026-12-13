#!/usr/bin/env bash
# Setup lab APK Triage Sandbox di WSL2 Ubuntu (24.04). Aman dijalankan ulang (idempotent).
#
#   bash lab/scripts/setup_wsl.sh
#
# Yang dipasang (semua di dalam WSL, Windows tidak disentuh):
#   - paket apt  : inetsim, tcpdump, openjdk (untuk sdkmanager), python3-venv, unzip, openssl
#   - venv Python: ~/fp-lab/venv (requirements repo + mitmproxy, dnslib, frida-tools)
#   - Android SDK: ~/fp-lab/android-sdk (platform-tools, emulator, image Android 11 google_apis x86_64)
#   - AVD        : "fpsandbox"
#   - frida-server x86_64 yang versinya SAMA dengan frida di venv
#   - CA mitmproxy (untuk dipasang ke system store emulator)
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LAB="${FP_LAB_HOME:-$HOME/fp-lab}"
SDK="$LAB/android-sdk"
VENV="$LAB/venv"
CMDLINE_ZIP="commandlinetools-linux-17093898_latest.zip"
SYS_IMAGE="system-images;android-30;google_apis;x86_64"
AVD_NAME="fpsandbox"

log() { printf '\n\033[1;34m[setup]\033[0m %s\n' "$*"; }

mkdir -p "$LAB"/{samples,cases,bin,run}

log "1/7 paket apt"
sudo -n true || { echo "Butuh sudo tanpa password (lihat lab/SETUP_LAB.md)"; exit 1; }
sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  inetsim tcpdump openjdk-21-jre-headless python3-venv python3-dev unzip openssl iproute2 iptables >/dev/null
# INetSim dijalankan manual oleh lab_up.sh, bukan sebagai service sistem
sudo systemctl disable --now inetsim >/dev/null 2>&1 || true

log "2/7 grup kvm"
if ! id -nG "$USER" | grep -qw kvm; then sudo usermod -aG kvm "$USER"; fi

log "3/7 venv Python"
[ -d "$VENV" ] || python3 -m venv "$VENV"
"$VENV/bin/pip" install -q --upgrade pip
"$VENV/bin/pip" install -q -r "$REPO/requirements.txt" mitmproxy dnslib
# Frida 17 tidak lagi menyertakan Java bridge untuk script yang dimuat lewat Python API,
# sehingga hooks.js (Java.perform) tidak jalan. Kunci ke Frida 16.
"$VENV/bin/pip" install -q "frida==16.7.19" "frida-tools==13.7.1"

log "4/7 Android SDK"
if [ ! -x "$SDK/cmdline-tools/latest/bin/sdkmanager" ]; then
  tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/cmdline.zip" "https://dl.google.com/android/repository/$CMDLINE_ZIP"
  unzip -q "$tmp/cmdline.zip" -d "$tmp"
  mkdir -p "$SDK/cmdline-tools"
  rm -rf "$SDK/cmdline-tools/latest"
  mv "$tmp/cmdline-tools" "$SDK/cmdline-tools/latest"
  rm -rf "$tmp"
fi
export ANDROID_SDK_ROOT="$SDK" ANDROID_HOME="$SDK"
SDKM="$SDK/cmdline-tools/latest/bin/sdkmanager"
yes | "$SDKM" --licenses >/dev/null 2>&1 || true
"$SDKM" --install "platform-tools" "emulator" "build-tools;34.0.0" "$SYS_IMAGE" | grep -v '^\[' || true

log "5/7 AVD $AVD_NAME"
if ! "$SDK/cmdline-tools/latest/bin/avdmanager" list avd -c | grep -qx "$AVD_NAME"; then
  echo "no" | "$SDK/cmdline-tools/latest/bin/avdmanager" create avd -n "$AVD_NAME" -k "$SYS_IMAGE" -d pixel_4 --force
fi
CFG="$HOME/.android/avd/$AVD_NAME.avd/config.ini"
# RAM 2 GB, tanpa kamera/GPS asli, keyboard hardware
for kv in "hw.ramSize=2048" "hw.keyboard=yes" "hw.camera.back=none" "hw.camera.front=none" \
          "hw.gpu.enabled=yes" "hw.gpu.mode=swiftshader_indirect" "disk.dataPartition.size=4G"; do
  k="${kv%%=*}"; sed -i "/^$k=/d" "$CFG"; echo "$kv" >> "$CFG"
done

log "6/7 frida-server (versi sama dengan frida di venv)"
FRIDA_VER="$("$VENV/bin/python" -c 'import frida; print(frida.__version__)')"
FS="$LAB/bin/frida-server-$FRIDA_VER-android-x86_64"
if [ ! -f "$FS" ]; then
  curl -fsSL "https://github.com/frida/frida/releases/download/$FRIDA_VER/frida-server-$FRIDA_VER-android-x86_64.xz" | xz -d > "$FS"
  chmod +x "$FS"
fi
ln -sf "$FS" "$LAB/bin/frida-server"

log "7/7 CA mitmproxy"
if [ ! -f "$HOME/.mitmproxy/mitmproxy-ca-cert.pem" ]; then
  timeout 8 "$VENV/bin/mitmdump" --listen-host 127.0.0.1 --listen-port 18080 >/dev/null 2>&1 || true
fi
HASH="$(openssl x509 -inform PEM -subject_hash_old -in "$HOME/.mitmproxy/mitmproxy-ca-cert.pem" -noout)"
cp "$HOME/.mitmproxy/mitmproxy-ca-cert.pem" "$LAB/bin/$HASH.0"
echo "$HASH" > "$LAB/bin/mitm_ca_hash"

log "selesai"
echo "  venv        : $VENV"
echo "  Android SDK : $SDK"
echo "  frida       : $FRIDA_VER"
echo "  CA mitmproxy: $LAB/bin/$HASH.0"
echo "Siap. Jalankan analisis: ~/fp-lab/venv/bin/python triage.py <sampel> --out ~/fp-lab/cases"
