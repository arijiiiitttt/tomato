#!/bin/bash
# ══════════════════════════════════════════════════════════════════
#  scripts/server-setup.sh
#  Run on a fresh Linux VPS to set up Tomato VPN as a server
#  with full NAT and IP forwarding so clients can browse the internet.
#
#  Usage:
#    chmod +x scripts/server-setup.sh
#    sudo ./scripts/server-setup.sh
# ══════════════════════════════════════════════════════════════════
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[+]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[✗]${NC} $*" >&2; exit 1; }

[[ $EUID -ne 0 ]] && error "Run as root: sudo $0"

# ── Detect internet interface ──────────────────────────────────────
IFACE=$(ip route | awk '/^default/ {print $5; exit}')
[[ -z "$IFACE" ]] && error "Cannot detect default network interface"
info "Internet interface: $IFACE"

# ── Install dependencies ───────────────────────────────────────────
info "Installing build dependencies..."
if command -v apt &>/dev/null; then
    apt-get update -qq
    apt-get install -y -qq build-essential libssl-dev
elif command -v dnf &>/dev/null; then
    dnf install -y -q gcc make openssl-devel
elif command -v pacman &>/dev/null; then
    pacman -Sy --noconfirm gcc make openssl
else
    warn "Unknown package manager — install gcc, make, libssl-dev manually"
fi

# ── Build Tomato ───────────────────────────────────────────────────
info "Building Tomato VPN..."
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_DIR"
make -s
install -m 755 tomato /usr/local/bin/tomato
info "Installed to /usr/local/bin/tomato"

# ── Get password ───────────────────────────────────────────────────
echo ""
echo -n "Enter VPN password (will be stored in service file): "
read -rs VPN_PASS
echo ""
[[ -z "$VPN_PASS" ]] && error "Password cannot be empty"

# ── Enable IP forwarding ───────────────────────────────────────────
info "Enabling IP forwarding..."
sysctl -w net.ipv4.ip_forward=1 >/dev/null
grep -qxF 'net.ipv4.ip_forward=1' /etc/sysctl.conf || \
    echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf

# ── Set up iptables NAT ────────────────────────────────────────────
info "Configuring iptables NAT (interface: $IFACE)..."
iptables -t nat -C POSTROUTING -s 10.0.0.0/24 -o "$IFACE" -j MASQUERADE 2>/dev/null || \
    iptables -t nat -A POSTROUTING -s 10.0.0.0/24 -o "$IFACE" -j MASQUERADE
iptables -C FORWARD -i tomato0 -j ACCEPT 2>/dev/null || \
    iptables -A FORWARD -i tomato0 -j ACCEPT
iptables -C FORWARD -o tomato0 -j ACCEPT 2>/dev/null || \
    iptables -A FORWARD -o tomato0 -j ACCEPT

# Persist iptables rules
if command -v netfilter-persistent &>/dev/null; then
    netfilter-persistent save
elif command -v iptables-save &>/dev/null; then
    mkdir -p /etc/iptables
    iptables-save > /etc/iptables/rules.v4
    info "iptables rules saved to /etc/iptables/rules.v4"
fi

# ── Open firewall port ─────────────────────────────────────────────
if command -v ufw &>/dev/null && ufw status | grep -q active; then
    info "Opening UDP 5555 in UFW..."
    ufw allow 5555/udp >/dev/null
fi

# ── systemd service ────────────────────────────────────────────────
info "Creating systemd service..."
cat > /etc/systemd/system/tomato-vpn.service <<EOF
[Unit]
Description=Tomato VPN Server
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/tomato -s -p ${VPN_PASS}
Restart=on-failure
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
EOF

chmod 600 /etc/systemd/system/tomato-vpn.service
systemctl daemon-reload
systemctl enable tomato-vpn
systemctl restart tomato-vpn

sleep 1
if systemctl is-active --quiet tomato-vpn; then
    info "Tomato VPN service is running!"
else
    warn "Service failed to start. Check: journalctl -u tomato-vpn -e"
fi

# ── Print summary ──────────────────────────────────────────────────
PUB_IP=$(curl -s --max-time 5 https://ifconfig.me 2>/dev/null || echo "<your-server-ip>")
echo ""
echo -e "${GREEN}══════════════════════════════════════════${NC}"
echo -e "${GREEN}  Tomato VPN Server setup complete!${NC}"
echo -e "${GREEN}══════════════════════════════════════════${NC}"
echo ""
echo "  Server IP  : $PUB_IP"
echo "  TUN IP     : 10.0.0.1"
echo "  UDP Port   : 5555"
echo ""
echo "  Connect from a client:"
echo "    sudo ./tomato -c $PUB_IP -p '${VPN_PASS}'"
echo ""
echo "  Service management:"
echo "    sudo systemctl status tomato-vpn"
echo "    sudo journalctl -u tomato-vpn -f"
echo ""
