#!/usr/bin/env bash
# Alat bantu demo. Jalankan di WSL dari folder repo (TANPA sudo):
#
#   bash lab/scripts/demo.sh check                  # preflight: semua harus OK sebelum demo
#   bash lab/scripts/demo.sh prepare                # unduh sampel di lab/demo_samples.txt + buat kasus cadangan
#   bash lab/scripts/demo.sh run <label|sha256|file> # analisis live (~2-3 menit), ringkasan, buka report
#   bash lab/scripts/demo.sh open <label|sha256>    # buka report kasus cadangan (kalau demo live gagal)
#   bash lab/scripts/demo.sh list                   # daftar sampel demo dan status cadangannya
#   bash lab/scripts/demo.sh web [port]             # tampilan web untuk orang awam: http://localhost:8765
#
# Durasi observasi dinamis: FP_DYNAMIC_SECONDS (default demo 60 detik).
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LAB="${FP_LAB_HOME:-$HOME/fp-lab}"
PY="$LAB/venv/bin/python"
SAMPLES="$LAB/samples"
CASES="$LAB/cases"
BACKUP="$LAB/demo-backup"
LIST="$REPO/lab/demo_samples.txt"
KEY_FILE="$HOME/.config/fp-lab/mb_key"
export FP_DYNAMIC_SECONDS="${FP_DYNAMIC_SECONDS:-60}"
export SANDBOX_BACKEND="${SANDBOX_BACKEND:-wsl}"   # demo memakai lab WSL (isolasi di host)

if [ -t 1 ]; then G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'; else G= R= Y= B= N=; fi
ok()   { printf "  ${G}OK${N}    %s\n" "$*"; }
bad()  { printf "  ${R}GAGAL${N} %s\n" "$*"; FAILS=$((FAILS+1)); }
warn() { printf "  ${Y}CATAT${N} %s\n" "$*"; }
FAILS=0

# label/sha -> baris "label sha256" dari demo_samples.txt
lookup() {
  grep -v '^\s*#' "$LIST" | awk -v k="$1" 'NF>=2 && ($1==k || $2==k) {print $1, $2; exit}'
}

sample_file() {   # sha256 -> path file sampel (zip MalwareBazaar atau apk)
  local sha=$1
  for f in "$SAMPLES/$sha.zip" "$SAMPLES/$sha.apk"; do [ -s "$f" ] && { echo "$f"; return; }; done
  for f in "$SAMPLES"/*.apk; do
    [ -s "$f" ] && [ "$(sha256sum "$f" | cut -d' ' -f1)" = "$sha" ] && { echo "$f"; return; }
  done
}

open_report() {   # buka report.html di browser Windows
  local html=$1
  [ -f "$html" ] || { echo "report tidak ada: $html"; return 1; }
  if command -v wslpath >/dev/null && command -v explorer.exe >/dev/null; then
    explorer.exe "$(wslpath -w "$html")" >/dev/null 2>&1 || true   # explorer.exe selalu exit 1
    echo "report dibuka di browser: $html"
  else
    echo "buka manual: $html"
  fi
}

cmd_check() {
  echo "${B}Preflight demo${N}"
  grep -qi microsoft /proc/version && ok "berjalan di WSL" || warn "bukan WSL (report dibuka manual)"
  [ -x "$PY" ] && ok "venv $PY" || bad "venv tidak ada: jalankan lab/scripts/setup_wsl.sh"
  if "$PY" -c "import androguard, yara, frida, jinja2, pyzipper" 2>/dev/null; then
    ok "paket python (androguard, yara, frida, jinja2, pyzipper)"
  else bad "paket python kurang: $PY -m pip install -r requirements.txt"; fi
  sudo -n true 2>/dev/null && ok "sudo tanpa password" || bad "sudo -n gagal (lihat lab/SETUP_LAB.md)"
  [ -r /dev/kvm ] && [ -w /dev/kvm ] && ok "/dev/kvm bisa diakses" || bad "/dev/kvm tidak bisa diakses (user harus di grup kvm)"
  [ -x "$LAB/android-sdk/emulator/emulator" ] && ok "emulator Android" || bad "emulator tidak ada"
  [ -x "$LAB/android-sdk/platform-tools/adb" ] && ok "adb" || bad "adb tidak ada"
  [ -f "$HOME/.android/avd/fpsandbox.ini" ] && ok "AVD fpsandbox" || bad "AVD fpsandbox belum dibuat"
  [ -x "$LAB/android-sdk/build-tools/34.0.0/apksigner" ] && ok "build-tools 34.0.0 (sign ulang APK rusak)" \
    || warn "build-tools 34.0.0 tidak ada: APK bertanda tangan rusak tidak bisa di-sign ulang"
  local fv; fv=$("$PY" -c "import frida; print(frida.__version__)" 2>/dev/null)
  local fs="$LAB/bin/frida-server" ref="$LAB/bin/frida-server-$fv-android-x86_64"
  if [ -n "$fv" ] && [ -f "$fs" ] && [ -f "$ref" ] && cmp -s "$(readlink -f "$fs")" "$ref"; then
    ok "frida-server cocok dengan frida $fv"
  else bad "frida-server di $LAB/bin tidak cocok dengan frida python ($fv)"; fi
  for t in tcpdump inetsim keytool; do command -v "$t" >/dev/null && ok "$t" || bad "$t tidak ada"; done
  if pgrep -f "qemu-system.*fpsandbox|emulator.*-avd fpsandbox" >/dev/null; then
    warn "emulator masih jalan dari run sebelumnya (akan dimatikan otomatis saat run)"
  else ok "tidak ada emulator yang tertinggal"; fi
  local free; free=$(df -Pk "$LAB" | awk 'NR==2{print int($4/1048576)}')
  [ "${free:-0}" -ge 10 ] && ok "ruang disk bebas ${free} GB" || bad "ruang disk kurang (${free} GB, butuh >= 10)"
  "$PY" -c "import sys; sys.path.insert(0, '$REPO'); from modules.report.report_builder import _find_browser as f; sys.exit(0 if f() else 1)" \
    && ok "browser untuk PDF ditemukan" || warn "browser tidak ditemukan: report.pdf tidak dibuat"
  echo "${B}Sampel demo${N} ($LIST)"
  while read -r label sha _; do
    [ -n "$label" ] || continue
    local f; f=$(sample_file "$sha")
    local b="tanpa cadangan"; [ -f "$BACKUP/$label/report.html" ] && b="cadangan ada"
    [ -n "$f" ] && ok "$label: sampel ada, $b" || bad "$label: sampel belum diunduh (demo.sh prepare)"
  done < <(grep -v '^\s*#' "$LIST")
  echo
  if [ "$FAILS" -eq 0 ]; then echo "${G}${B}Siap demo.${N}"; else echo "${R}${B}$FAILS pemeriksaan gagal.${N}"; fi
  return "$FAILS"
}

download() {   # sha256 -> unduh zip MalwareBazaar ke $SAMPLES
  local sha=$1 out="$SAMPLES/$1.zip"
  [ -s "$out" ] && return 0
  [ -r "$KEY_FILE" ] || { echo "  Auth-Key MalwareBazaar tidak ada di $KEY_FILE"; return 1; }
  mkdir -p "$SAMPLES"
  curl -s -m 180 -H "Auth-Key: $(cat "$KEY_FILE")" \
    --data-urlencode "query=get_file" --data-urlencode "sha256_hash=$sha" \
    https://mb-api.abuse.ch/api/v1/ -o "$out.part"
  if [ "$(head -c 2 "$out.part" 2>/dev/null)" = "PK" ]; then mv "$out.part" "$out"
  else echo "  unduhan gagal: $(head -c 200 "$out.part" 2>/dev/null)"; rm -f "$out.part"; return 1; fi
}

run_triage() {   # file -> jalankan triage, kembalikan sha256 di stdout terakhir
  local f=$1 log=$2
  ( cd "$REPO" && "$PY" triage.py "$f" --out "$CASES" ) < /dev/null > "$log" 2>&1
}

case_sha() {   # file -> sha256 sampel (zip: sha apk di dalamnya = nama zip MalwareBazaar)
  local f=$1 base; base=$(basename "$f"); base=${base%.*}
  if [[ "$base" =~ ^[0-9a-f]{64}$ ]]; then echo "$base"; else sha256sum "$f" | cut -d' ' -f1; fi
}

cmd_prepare() {
  echo "${B}Menyiapkan sampel & kasus cadangan${N} (FP_DYNAMIC_SECONDS=$FP_DYNAMIC_SECONDS)"
  mkdir -p "$BACKUP" "$LAB/run"
  while read -r label sha _; do
    [ -n "$label" ] || continue
    local f; f=$(sample_file "$sha")
    if [ -z "$f" ]; then download "$sha" || { bad "$label: unduh gagal"; continue; }; f=$(sample_file "$sha"); fi
    if [ -f "$BACKUP/$label/report.html" ] && [ "${FORCE:-0}" != 1 ]; then ok "$label: cadangan sudah ada"; continue; fi
    printf "  ...   %s: triage (beberapa menit)\n" "$label"
    rm -rf "${CASES:?}/$sha"
    local t0=$SECONDS
    run_triage "$f" "$LAB/run/demo_$label.log"
    rm -rf "${BACKUP:?}/$label"; cp -a "$CASES/$sha" "$BACKUP/$label"
    ok "$label: cadangan dibuat dalam $((SECONDS-t0)) detik -> $BACKUP/$label"
  done < <(grep -v '^\s*#' "$LIST")
}

cmd_run() {
  local arg=${1:?"pakai: demo.sh run <label|sha256|file>"} label sha f
  if [ -f "$arg" ]; then f=$(realpath "$arg"); sha=$(case_sha "$f"); label=$(basename "$f")
  else
    read -r label sha < <(lookup "$arg")
    [ -n "${sha:-}" ] || { echo "tidak ada di $LIST: $arg"; return 1; }
    f=$(sample_file "$sha"); [ -n "$f" ] || { download "$sha" || return 1; f=$(sample_file "$sha"); }
  fi
  echo "${B}Analisis live: $label${N}  (observasi dinamis ${FP_DYNAMIC_SECONDS} detik)"
  echo "sampel : $f"
  rm -rf "${CASES:?}/$sha"
  mkdir -p "$LAB/run"
  local log="$LAB/run/demo_live.log" t0=$SECONDS
  ( cd "$REPO" && "$PY" triage.py "$f" --out "$CASES" ) < /dev/null 2>&1 | tee "$log" | grep --line-buffered -E '^\[\*\]|ERROR|^  [a-z_]+ +(ok|error|skip)'
  echo "selesai dalam $((SECONDS-t0)) detik"
  echo
  "$PY" "$REPO/lab/scripts/demo_summary.py" "$CASES/$sha"
  open_report "$CASES/$sha/report.html"
}

cmd_open() {
  local arg=${1:?"pakai: demo.sh open <label|sha256>"} label sha
  read -r label sha < <(lookup "$arg")
  local dir="$BACKUP/${label:-$arg}"
  [ -d "$dir" ] || dir="$CASES/${sha:-$arg}"
  "$PY" "$REPO/lab/scripts/demo_summary.py" "$dir"
  open_report "$dir/report.html"
}

cmd_list() {
  grep -v '^\s*#' "$LIST" | while read -r label sha desc; do
    [ -n "$label" ] || continue
    local s="-"; [ -n "$(sample_file "$sha")" ] && s="sampel"
    [ -f "$BACKUP/$label/report.html" ] && s="$s+cadangan"
    printf "  %-10s %-16s %s…  %s\n" "$label" "$s" "${sha:0:12}" "$desc"
  done
}

cmd_web() {
  local port=${1:-8765}
  cd "$REPO" && exec "$PY" -m webapp --port "$port"
}

case "${1:-}" in
  check)   cmd_check ;;
  web)     shift; cmd_web "$@" ;;
  prepare) cmd_prepare ;;
  run)     shift; cmd_run "$@" ;;
  open)    shift; cmd_open "$@" ;;
  list)    cmd_list ;;
  *) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
