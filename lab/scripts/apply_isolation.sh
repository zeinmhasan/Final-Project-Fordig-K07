#!/system/bin/sh
# Android-side network isolation script (Peran B)
# Run as root inside the Android Emulator AVD before saving the clean snapshot.
#
# Guarantees:
#   - All DNS (UDP/TCP 53) is redirected to host Fake DNS (10.0.2.2:5353)
#   - Global HTTP proxy points to host mitmproxy (10.0.2.2:8080)
#   - Outbound IPv4/IPv6 to ANY real internet IP is DROPPED (ping 8.8.8.8 fails)
#   - Only loopback (lo) and host gateway (10.0.2.2) sandbox ports are allowed

set -e

GATEWAY_IP="10.0.2.2"
DNS_PORT="5353"
PROXY_PORT="8080"
FAKE_HTTP_PORT="8081"

# 1. Set global HTTP proxy so standard HTTP/HTTPS clients hit mitmproxy
settings put global http_proxy "${GATEWAY_IP}:${PROXY_PORT}"

# 2. Flush existing OUTPUT / NAT rules cleanly
iptables -F OUTPUT 2>/dev/null || true
iptables -t nat -F OUTPUT 2>/dev/null || true
ip6tables -F OUTPUT 2>/dev/null || true

# 3. Redirect ALL DNS queries (UDP & TCP port 53) to host Fake DNS
iptables -t nat -A OUTPUT -p udp --dport 53 -j DNAT --to-destination "${GATEWAY_IP}:${DNS_PORT}"
iptables -t nat -A OUTPUT -p tcp --dport 53 -j DNAT --to-destination "${GATEWAY_IP}:${DNS_PORT}"

# 4. Allow loopback and established connections
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# 5. Allow ONLY sandbox services on the host gateway (10.0.2.2)
iptables -A OUTPUT -d "${GATEWAY_IP}" -p udp --dport "${DNS_PORT}" -j ACCEPT
iptables -A OUTPUT -d "${GATEWAY_IP}" -p tcp --dport "${DNS_PORT}" -j ACCEPT
iptables -A OUTPUT -d "${GATEWAY_IP}" -p tcp --dport "${PROXY_PORT}" -j ACCEPT
iptables -A OUTPUT -d "${GATEWAY_IP}" -p tcp --dport "${FAKE_HTTP_PORT}" -j ACCEPT

# 6. Allow local emulator control / ADB traffic (10.0.2.15 <-> 10.0.2.2 ADB port 5555)
iptables -A OUTPUT -p tcp --sport 5555 -j ACCEPT

# 7. DROP everything else (blocks ping 8.8.8.8, raw sockets, hardcoded public IPs, IPv6)
iptables -P OUTPUT DROP
ip6tables -A OUTPUT -o lo -j ACCEPT
ip6tables -P OUTPUT DROP

echo "[isolation] iptables & proxy applied (gateway=${GATEWAY_IP}, dns=${DNS_PORT}, proxy=${PROXY_PORT})"
