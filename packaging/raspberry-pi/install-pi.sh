#!/usr/bin/env bash
set -euo pipefail

# Install NetKaaval on Raspberry Pi OS as a least-privilege systemd service.
# Uses AmbientCapabilities=CAP_NET_BIND_SERVICE so port 53 works without running as root.

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo:"
  echo "  sudo $0"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_SRC="$SCRIPT_DIR/netkaaval"
BIN_DEST="/usr/local/bin/netkaaval"
CONF_DIR="/etc/netkaaval"
CONF_PATH="$CONF_DIR/netkaaval.conf"
DATA_DIR="/var/lib/netkaaval"
UNIT_DEST="/etc/systemd/system/netkaaval.service"

if [[ ! -x "$BIN_SRC" ]]; then
  echo "Missing netkaaval binary next to install-pi.sh." >&2
  exit 1
fi

if ! id -u netkaaval >/dev/null 2>&1; then
  useradd --system --user-group --home-dir "$DATA_DIR" --shell /usr/sbin/nologin netkaaval
fi

mkdir -p /usr/local/bin /usr/local/share/netkaaval "$CONF_DIR" "$DATA_DIR"
install -m755 -o root -g root "$BIN_SRC" "$BIN_DEST"
if [[ -f "$SCRIPT_DIR/helpers/host-dns.sh" ]]; then
  install -m755 -o root -g root "$SCRIPT_DIR/helpers/host-dns.sh" /usr/local/share/netkaaval/host-dns.sh
fi
chown -R netkaaval:netkaaval "$DATA_DIR"

if [[ ! -f "$CONF_PATH" ]]; then
  echo "Initializing default configuration in $CONF_DIR..."
  TMP_INIT="$(mktemp -d)"
  "$BIN_DEST" init --dir "$TMP_INIT"
  mv "$TMP_INIT/netkaaval.conf" "$CONF_PATH"
  sed -i "s|$TMP_INIT|$DATA_DIR|g" "$CONF_PATH"
  rm -rf "$TMP_INIT"
  chown root:netkaaval "$CONF_PATH"
  chmod 0640 "$CONF_PATH"
else
  echo "Keeping existing configuration at $CONF_PATH."
fi

"$BIN_DEST" check --config "$CONF_PATH"

cat > "$UNIT_DEST" <<EOF
[Unit]
Description=NetKaaval local DNS filtering service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=netkaaval
Group=netkaaval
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
systemctl enable netkaaval
systemctl restart netkaaval

PI_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
echo ""
echo "NetKaaval installed and started!"
echo "  Config: $CONF_PATH"
echo "  Data:   $DATA_DIR"
echo "  Status: sudo systemctl status netkaaval"
echo "  Logs:   sudo journalctl -u netkaaval -f"
echo "  Dashboard (default loopback): http://127.0.0.1:8080"
if [[ -n "$PI_IP" ]]; then
  echo "  Detected Pi LAN IP: $PI_IP"
  echo "  To serve DNS on your whole home Wi-Fi, set in $CONF_PATH:"
  echo "    dns_listen = ${PI_IP}:53"
  echo "    allow_lan = true"
  echo "    allow_privileged_port = true"
  echo "    allowed_clients = 127.0.0.0/8, 192.168.0.0/16"
  echo "  Then restart: sudo systemctl restart netkaaval"
fi
