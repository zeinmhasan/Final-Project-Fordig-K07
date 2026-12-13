#!/usr/bin/env bash
# Matikan sandbox: hentikan layanan, hapus aturan iptables, hapus namespace.
#   sudo bash lab/scripts/lab_down.sh
# Log di ~/fp-lab/run TIDAK dihapus (dibaca dynamic_runner); kepemilikannya dikembalikan ke user.
set -uo pipefail
[ "$(id -u)" -eq 0 ] || { echo "jalankan dengan sudo"; exit 1; }

U="${SUDO_USER:-$(logname)}"
UH="$(getent passwd "$U" | cut -d: -f6)"
RUN="${FP_LAB_HOME:-$UH/fp-lab}/run"
NS=fpsandbox; GW_IF=fpgw0

# simpan penghitung paket yang diblokir sebelum aturan dihapus
count() { iptables -w -L "$1" -v -x -n 2>/dev/null | awk -v t="$2" '$3==t{print $1; exit}'; }
fwd="$(count FPSB_FWD DROP)"; mitm="$(count FPSB_MITM REJECT)"
[ -d "$RUN" ] && printf '{"forward_blocked": %s, "mitm_outbound_blocked": %s}\n' "${fwd:-0}" "${mitm:-0}" > "$RUN/counters.json"

for svc in mitmdump fakedns inetsim tcpdump; do
  if [ -f "$RUN/$svc.pid" ]; then
    pid="$(cat "$RUN/$svc.pid")"
    pkill -TERM -P "$pid" 2>/dev/null; kill -TERM "$pid" 2>/dev/null
    rm -f "$RUN/$svc.pid"
  fi
done
pkill -TERM -u fpmitm mitmdump 2>/dev/null
sleep 1

ipt() { iptables -w "$@" 2>/dev/null; }
MITM_UID="$(id -u fpmitm 2>/dev/null || echo)"
while ipt -D FORWARD -i "$GW_IF" -j FPSB_FWD; do :; done
while ipt -D FORWARD -o "$GW_IF" -j FPSB_FWD; do :; done
while ipt -D INPUT -i "$GW_IF" -j FPSB_IN; do :; done
[ -n "$MITM_UID" ] && while ipt -D OUTPUT -m owner --uid-owner "$MITM_UID" -j FPSB_MITM; do :; done
while ipt -t nat -D PREROUTING -i "$GW_IF" -j FPSB_PRE; do :; done
for c in FPSB_FWD FPSB_IN FPSB_MITM; do ipt -F "$c"; ipt -X "$c"; done
ipt -t nat -F FPSB_PRE; ipt -t nat -X FPSB_PRE

# hentikan proses apa pun yang masih jalan di namespace (emulator, adb), lalu hapus namespace
if ip netns list | grep -qw "$NS"; then
  for pid in $(ip netns pids "$NS" 2>/dev/null); do kill -TERM "$pid" 2>/dev/null; done
  sleep 1
  for pid in $(ip netns pids "$NS" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null; done
  ip netns del "$NS"
fi
ip link del "$GW_IF" 2>/dev/null
rm -rf "/etc/netns/$NS"

[ -d "$RUN" ] && chown -R "$U" "$RUN"
echo "lab: DOWN"
