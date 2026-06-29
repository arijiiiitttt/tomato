#!/bin/bash
# ══════════════════════════════════════════════════════════════════
#  scripts/client-disconnect.sh
#  Disconnect from Tomato VPN and restore original routing.
#  Automatically called when the VPN process exits.
#
#  Usage:
#    sudo ./scripts/client-disconnect.sh
# ══════════════════════════════════════════════════════════════════
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[+]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }

STATE_FILE="/tmp/tomato-client-state"

# ── Kill tomato process if running ────────────────────────────────
if [[ -f "$STATE_FILE" ]]; then
    source "$STATE_FILE"
    if [[ -n "${TOMATO_PID:-}" ]] && kill -0 "$TOMATO_PID" 2>/dev/null; then
        info "Stopping Tomato VPN (PID $TOMATO_PID)..."
        kill "$TOMATO_PID" 2>/dev/null || true
        sleep 1
    fi
fi

# ── Restore routing ────────────────────────────────────────────────
if [[ -f "$STATE_FILE" ]]; then
    source "$STATE_FILE"

    info "Restoring original routing..."

    # Remove VPN-specific server route
    if [[ -n "${SERVER_IP:-}" ]]; then
        ip route del "$SERVER_IP" 2>/dev/null || true
    fi

    # Remove tunnel default route
    ip route del default via 10.0.0.1 2>/dev/null || true

    # Restore original default route
    if [[ -n "${OLD_GW:-}" && -n "${OLD_IFACE:-}" ]]; then
        ip route add default via "$OLD_GW" dev "$OLD_IFACE" 2>/dev/null || true
        info "Default route restored: via $OLD_GW ($OLD_IFACE)"
    fi

    rm -f "$STATE_FILE"
else
    warn "No saved state found at $STATE_FILE"
    warn "Manually restore your default route if needed:"
    warn "  ip route add default via <your_gateway>"
fi

info "Disconnected from Tomato VPN"
