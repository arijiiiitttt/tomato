#!/bin/bash
# ══════════════════════════════════════════════════════════════════
#  scripts/client-connect.sh
#  Connect to a Tomato VPN server and route all traffic through it.
#
#  Usage:
#    sudo ./scripts/client-connect.sh <server_ip> <password>
#    sudo ./scripts/client-connect.sh 203.0.113.5 mysecretpass
# ══════════════════════════════════════════════════════════════════
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[+]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[✗]${NC} $*" >&2; exit 1; }

[[ $EUID -ne 0 ]] && error "Run as root: sudo $0 <server_ip> <password>"
[[ $# -lt 2 ]]    && error "Usage: sudo $0 <server_ip> <password>"

SERVER_IP="$1"
PASSWORD="$2"
TOMATO_BIN="$(dirname "$0")/../tomato"

[[ ! -x "$TOMATO_BIN" ]] && error "Build tomato first: cd .. && make"

# ── Save current routing state ─────────────────────────────────────
OLD_GW=$(ip route | awk '/^default/ {print $3; exit}')
OLD_IFACE=$(ip route | awk '/^default/ {print $5; exit}')
STATE_FILE="/tmp/tomato-client-state"

[[ -z "$OLD_GW" ]] && error "No default gateway found"
info "Current gateway: $OLD_GW via $OLD_IFACE"

# Save state for disconnect
echo "OLD_GW=$OLD_GW" > "$STATE_FILE"
echo "OLD_IFACE=$OLD_IFACE" >> "$STATE_FILE"
echo "SERVER_IP=$SERVER_IP" >> "$STATE_FILE"

# ── Start Tomato in background ─────────────────────────────────────
info "Connecting to $SERVER_IP..."
"$TOMATO_BIN" -c "$SERVER_IP" -p "$PASSWORD" &
TOMATO_PID=$!
echo "TOMATO_PID=$TOMATO_PID" >> "$STATE_FILE"

# Wait for TUN to come up
for i in {1..10}; do
    if ip link show tomato0 &>/dev/null; then break; fi
    sleep 0.5
done

if ! ip link show tomato0 &>/dev/null; then
    error "TUN interface tomato0 didn't come up. Check password/server."
fi
info "TUN interface tomato0 is up"

# ── Route all traffic through VPN ─────────────────────────────────
info "Routing all traffic through VPN..."

# Keep VPN server reachable via real gateway
ip route add "$SERVER_IP" via "$OLD_GW" dev "$OLD_IFACE" 2>/dev/null || true

# Replace default route with tunnel
ip route del default 2>/dev/null || true
ip route add default via 10.0.0.1 dev tomato0

info "All traffic is now routed through Tomato VPN"
info "Your public IP should now show as the VPN server's IP"
echo ""
echo "  To disconnect:  sudo $(dirname "$0")/client-disconnect.sh"
echo "  VPN PID:        $TOMATO_PID"
echo ""

# Wait for tomato process
wait $TOMATO_PID 2>/dev/null || true
warn "Tomato process exited — restoring routes..."
"$(dirname "$0")/client-disconnect.sh" 2>/dev/null || true
