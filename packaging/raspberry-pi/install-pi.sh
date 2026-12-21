#!/usr/bin/env bash
set -euo pipefail

# Install Kaaval on Raspberry Pi OS as a least-privilege systemd service.
# Uses AmbientCapabilities=CAP_NET_BIND_SERVICE so port 53 works without running as root.

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo:"
  echo "  sudo $0"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_SRC="$SCRIPT_DIR/kaaval"
BIN_DEST="/usr/local/bin/kaaval"
CONF_DIR="/etc/kaaval"
CONF_PATH="$CONF_DIR/kaaval.conf"
DATA_DIR="/var/lib/kaaval"
UNIT_DEST="/etc/systemd/system/kaaval.service"

if [[ ! -x "$BIN_SRC" ]]; then
  echo "Missing kaaval binary next to install-pi.sh." >&2
  exit 1
fi

if ! id -u kaaval >/dev/null 2>&1; then
  useradd --system --user-group --home-dir "$DATA_DIR" --shell /usr/sbin/nologin kaaval
fi

mkdir -p /usr/local/bin /usr/local/share/kaaval "$CONF_DIR" "$DATA_DIR"
install -m755 -o root -g root "$BIN_SRC" "$BIN_DEST"
if [[ -f "$SCRIPT_DIR/helpers/host-dns.sh" ]]; then
  install -m755 -o root -g root "$SCRIPT_DIR/helpers/host-dns.sh" /usr/local/share/kaaval/host-dns.sh
fi
chown -R kaaval:kaaval "$DATA_DIR"

if [[ ! -f "$CONF_PATH" ]]; then
  echo "Initializing default household configuration in $CONF_DIR..."
  TMP_INIT="$(mktemp -d)"
  "$BIN_DEST" init --dir "$TMP_INIT" --household
  mv "$TMP_INIT/kaaval.conf" "$CONF_PATH"
  sed -i "s|$TMP_INIT|$DATA_DIR|g" "$CONF_PATH"
  rm -rf "$TMP_INIT"
  chown root:kaaval "$CONF_PATH"
  chmod 0640 "$CONF_PATH"
else
  echo "Keeping existing configuration at $CONF_PATH."
fi

"$BIN_DEST" check --config "$CONF_PATH"

cat > "$UNIT_DEST" <<EOF
[Unit]
Description=Kaaval local DNS filtering service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=kaaval
Group=kaaval
WorkingDirectory=${DATA_DIR}
ExecStart=${BIN_DEST} start --config ${CONF_PATH}
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable kaaval
systemctl restart kaaval

PI_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
echo ""
echo "Kaaval installed and started!"
echo "  Config: $CONF_PATH"
echo "  Data:   $DATA_DIR"
echo "  Status: sudo systemctl status kaaval"
echo "  Logs:   sudo journalctl -u kaaval -f"
echo "  Dashboard (default loopback): http://127.0.0.1:8080"
if [[ -n "$PI_IP" ]]; then
  echo "  Detected Pi LAN IP: $PI_IP"
  echo "  To serve DNS on your whole home Wi-Fi, set in $CONF_PATH:"
  echo "    dns_listen = ${PI_IP}:53"
  echo "    allow_lan = true"
  echo "    allow_privileged_port = true"
  echo "    allowed_clients = 127.0.0.0/8, 192.168.0.0/16"
  echo "  Then restart: sudo systemctl restart kaaval"
fi
