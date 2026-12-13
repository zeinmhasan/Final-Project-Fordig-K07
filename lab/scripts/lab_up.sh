#!/usr/bin/env bash
# Nyalakan jaringan sandbox terisolasi. Jalankan sebagai root:
#   sudo bash lab/scripts/lab_up.sh
#
#   namespace "fpsandbox" (10.66.0.2)  ── veth ──  gateway fpgw0 (10.66.0.1)
#     emulator Android jalan di sini                ├─ fakedns   udp/tcp 53   (semua nama -> 10.66.0.1)
#                                                   ├─ mitmproxy tcp 8080     (HTTP/HTTPS sinkhole)
#                                                   ├─ INetSim   smtp/ftp/irc/... (protokol lain)
#                                                   └─ tcpdump   -> sandbox.pcap
#
# Lapisan isolasi:
#   1. FORWARD: SEMUA paket dari/ke namespace di-DROP (dipasang paling atas, sebelum aturan Docker)
#   2. NAT    : DNS -> fakedns, port web -> mitmproxy, TCP/UDP lain -> gateway (INetSim)
#   3. INPUT  : namespace hanya boleh menyentuh port layanan sandbox di gateway
#   4. OUTPUT : mitmproxy jalan sebagai user "fpmitm" yang TIDAK boleh membuka koneksi ke mana pun
#               selain loopback & gateway, walaupun addon-nya gagal
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "jalankan dengan sudo"; exit 1; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
U="${SUDO_USER:-$(logname)}"
UH="$(getent passwd "$U" | cut -d: -f6)"
LAB="${FP_LAB_HOME:-$UH/fp-lab}"
RUN="$LAB/run"
VENV="$LAB/venv"
NS=fpsandbox; GW_IF=fpgw0; SB_IF=fpsb0; GW=10.66.0.1; SB=10.66.0.2
INETSIM_TCP=21,25,110,143,465,990,995,1,7,9,13,17,19,37,79,113,6667
INETSIM_UDP=69,123,514

mkdir -p "$RUN"
rm -f "$RUN"/{dns.jsonl,flows.jsonl,events.jsonl,sandbox.pcap,*.pid,*.out}
rm -rf "$RUN/inetsim"; mkdir -p "$RUN/inetsim"/{log,report}

# ---- user khusus mitmproxy
id fpmitm >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin fpmitm
install -d -o fpmitm -m 700 /var/lib/fpmitm/.mitmproxy
cp "$UH/.mitmproxy/"mitmproxy-ca* /var/lib/fpmitm/.mitmproxy/ 2>/dev/null || true
chown -R fpmitm /var/lib/fpmitm/.mitmproxy
chmod o+x "$UH" "$LAB"                         # fpmitm perlu menembus home -> venv (hanya traverse)
chmod -R o+rX "$VENV"
touch "$RUN/flows.jsonl" "$RUN/events.jsonl"; chown fpmitm "$RUN/flows.jsonl" "$RUN/events.jsonl"
chmod o+x "$RUN"

# ---- network namespace + veth
ip netns list | grep -qw "$NS" || ip netns add "$NS"
if ! ip link show "$GW_IF" >/dev/null 2>&1; then
  ip link add "$GW_IF" type veth peer name "$SB_IF"
  ip link set "$SB_IF" netns "$NS"
fi
ip addr replace "$GW/24" dev "$GW_IF"; ip link set "$GW_IF" up
ip -n "$NS" addr replace "$SB/24" dev "$SB_IF"
ip -n "$NS" link set "$SB_IF" up; ip -n "$NS" link set lo up
ip -n "$NS" route replace default via "$GW"
mkdir -p "/etc/netns/$NS"; echo "nameserver $GW" > "/etc/netns/$NS/resolv.conf"

# ---- iptables
ipt() { iptables -w "$@"; }
for c in FPSB_FWD FPSB_IN FPSB_MITM; do ipt -N "$c" 2>/dev/null || true; ipt -F "$c"; done
ipt -t nat -N FPSB_PRE 2>/dev/null || true; ipt -t nat -F FPSB_PRE

ipt -A FPSB_FWD -m limit --limit 20/s -j LOG --log-prefix "FPSB-BLOCK " --log-level 4
ipt -A FPSB_FWD -j DROP
ipt -C FORWARD -i "$GW_IF" -j FPSB_FWD 2>/dev/null || ipt -I FORWARD 1 -i "$GW_IF" -j FPSB_FWD
ipt -C FORWARD -o "$GW_IF" -j FPSB_FWD 2>/dev/null || ipt -I FORWARD 1 -o "$GW_IF" -j FPSB_FWD

ipt -t nat -A FPSB_PRE -p udp --dport 53 -j DNAT --to-destination "$GW:53"
ipt -t nat -A FPSB_PRE -p tcp --dport 53 -j DNAT --to-destination "$GW:53"
ipt -t nat -A FPSB_PRE -p tcp -m multiport --dports 80,443,8000,8080,8443,8888 -j REDIRECT --to-ports 8080
ipt -t nat -A FPSB_PRE -p tcp -j DNAT --to-destination "$GW"
ipt -t nat -A FPSB_PRE -p udp -j DNAT --to-destination "$GW"
ipt -t nat -C PREROUTING -i "$GW_IF" -j FPSB_PRE 2>/dev/null || ipt -t nat -I PREROUTING 1 -i "$GW_IF" -j FPSB_PRE

ipt -A FPSB_IN -p icmp -j ACCEPT
ipt -A FPSB_IN -p udp --dport 53 -j ACCEPT
ipt -A FPSB_IN -p tcp --dport 53 -j ACCEPT
ipt -A FPSB_IN -p tcp --dport 8080 -j ACCEPT
# satu rule per port (multiport dibatasi maksimal 15 port)
for p in ${INETSIM_TCP//,/ }; do ipt -A FPSB_IN -p tcp --dport "$p" -j ACCEPT; done
for p in ${INETSIM_UDP//,/ }; do ipt -A FPSB_IN -p udp --dport "$p" -j ACCEPT; done
ipt -A FPSB_IN -p tcp -j REJECT --reject-with tcp-reset
ipt -A FPSB_IN -j DROP
ipt -C INPUT -i "$GW_IF" -j FPSB_IN 2>/dev/null || ipt -I INPUT 1 -i "$GW_IF" -j FPSB_IN

MITM_UID="$(id -u fpmitm)"
ipt -A FPSB_MITM -o lo -j ACCEPT
ipt -A FPSB_MITM -d "$GW" -j ACCEPT
ipt -A FPSB_MITM -m state --state ESTABLISHED,RELATED -j ACCEPT
ipt -A FPSB_MITM -j LOG --log-prefix "FPSB-MITM-BLOCK " --log-level 4
ipt -A FPSB_MITM -j REJECT
ipt -C OUTPUT -m owner --uid-owner "$MITM_UID" -j FPSB_MITM 2>/dev/null || \
  ipt -I OUTPUT 1 -m owner --uid-owner "$MITM_UID" -j FPSB_MITM

# ---- layanan
cd "$REPO"
nohup "$VENV/bin/python" -m modules.extract.fakedns --bind "$GW" --answer "$GW" --log "$RUN/dns.jsonl" \
  > "$RUN/fakedns.out" 2>&1 & echo $! > "$RUN/fakedns.pid"

nohup sudo -u fpmitm HOME=/var/lib/fpmitm "$VENV/bin/mitmdump" --mode transparent \
  --listen-host "$GW" --listen-port 8080 --set connection_strategy=lazy --set block_global=false \
  --set confdir=/var/lib/fpmitm/.mitmproxy -s "$REPO/modules/extract/mitm_sinkhole.py" \
  --set fp_flows="$RUN/flows.jsonl" --set fp_events="$RUN/events.jsonl" -q \
  > "$RUN/mitmdump.out" 2>&1 & echo $! > "$RUN/mitmdump.pid"

if command -v inetsim >/dev/null; then
  chown -R inetsim "$RUN/inetsim" 2>/dev/null || true
  nohup inetsim --config "$REPO/lab/inetsim.conf" --log-dir "$RUN/inetsim/log" \
    --report-dir "$RUN/inetsim/report" --bind-address "$GW" > "$RUN/inetsim.out" 2>&1 & echo $! > "$RUN/inetsim.pid"
fi

nohup tcpdump -i "$GW_IF" -n -U -w "$RUN/sandbox.pcap" > "$RUN/tcpdump.out" 2>&1 & echo $! > "$RUN/tcpdump.pid"

# tunggu layanan siap
for i in $(seq 1 40); do
  if ss -lun | grep -q "$GW:53 " && ss -ltn | grep -q "$GW:8080 "; then echo "lab: UP (namespace $NS, gateway $GW)"; exit 0; fi
  sleep 0.25
done
echo "lab: layanan belum siap"; tail -5 "$RUN"/fakedns.out "$RUN"/mitmdump.out; exit 1
