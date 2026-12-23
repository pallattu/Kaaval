#!/usr/bin/env bash
set -euo pipefail

# Install Kaaval on Raspberry Pi OS or headless Linux as a least-privilege systemd service.
# Uses AmbientCapabilities=CAP_NET_BIND_SERVICE so port 53 works without running as root.

SYS_ROOT="${KAAVAL_SYS_ROOT:-}"
SYS_ROOT="${SYS_ROOT%/}"

if [[ -z "$SYS_ROOT" && "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo:"
  echo "  sudo $0"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_SRC="$SCRIPT_DIR/kaaval"
BIN_DEST="${SYS_ROOT}/usr/local/bin/kaaval"
SHARE_DIR="${SYS_ROOT}/usr/local/share/kaaval"
CONF_DIR="${SYS_ROOT}/etc/kaaval"
CONF_PATH="${CONF_DIR}/kaaval.conf"
DATA_DIR="${SYS_ROOT}/var/lib/kaaval"
UNIT_DEST="${SYS_ROOT}/etc/systemd/system/kaaval.service"

if [[ ! -x "$BIN_SRC" ]]; then
  echo "Missing kaaval binary next to install-pi.sh." >&2
  exit 1
fi

if [[ -z "$SYS_ROOT" ]]; then
  if ! id -u kaaval >/dev/null 2>&1; then
    useradd --system --user-group --home-dir "$DATA_DIR" --shell /usr/sbin/nologin kaaval
  fi
fi

mkdir -p "${SYS_ROOT}/usr/local/bin" "$SHARE_DIR" "$CONF_DIR" "$DATA_DIR" "${SYS_ROOT}/etc/systemd/system"
if [[ -z "$SYS_ROOT" ]]; then
  install -m755 -o root -g root "$BIN_SRC" "$BIN_DEST"
  if [[ -f "$SCRIPT_DIR/helpers/host-dns.sh" ]]; then
    install -m755 -o root -g root "$SCRIPT_DIR/helpers/host-dns.sh" "$SHARE_DIR/host-dns.sh"
  fi
  if [[ -f "$SCRIPT_DIR/uninstall-pi.sh" ]]; then
    install -m755 -o root -g root "$SCRIPT_DIR/uninstall-pi.sh" "$SHARE_DIR/uninstall-kaaval.sh"
  fi
  chown -R kaaval:kaaval "$DATA_DIR"
else
  install -m755 "$BIN_SRC" "$BIN_DEST"
  if [[ -f "$SCRIPT_DIR/helpers/host-dns.sh" ]]; then
    install -m755 "$SCRIPT_DIR/helpers/host-dns.sh" "$SHARE_DIR/host-dns.sh"
  fi
  if [[ -f "$SCRIPT_DIR/uninstall-pi.sh" ]]; then
    install -m755 "$SCRIPT_DIR/uninstall-pi.sh" "$SHARE_DIR/uninstall-kaaval.sh"
  fi
fi

if [[ ! -f "$CONF_PATH" ]]; then
  echo "Initializing default household configuration in $CONF_DIR..."
  TMP_INIT="$(mktemp -d)"
  "$BIN_DEST" init --dir "$TMP_INIT" --household
  mv "$TMP_INIT/kaaval.conf" "$CONF_PATH"
  sed "s|$TMP_INIT|/var/lib/kaaval|g" "$CONF_PATH" > "${CONF_PATH}.tmp"
  mv "${CONF_PATH}.tmp" "$CONF_PATH"
  rm -rf "$TMP_INIT"
  if [[ -z "$SYS_ROOT" ]]; then
    chown root:kaaval "$CONF_PATH"
  fi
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
WorkingDirectory=/var/lib/kaaval
ExecStart=/usr/local/bin/kaaval start --config /etc/kaaval/kaaval.conf
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/kaaval

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable kaaval
systemctl restart kaaval

if ! systemctl is-active --quiet kaaval; then
  echo "ERROR: kaaval systemd service did not become active after restart." >&2
  echo "Check status and logs with: sudo systemctl status kaaval && sudo journalctl -u kaaval -n 50" >&2
  exit 1
fi

HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
echo ""
echo "Kaaval installed and running!"
echo "  Config:    $CONF_PATH"
echo "  Data:      $DATA_DIR"
echo "  Service:   active (sudo systemctl status kaaval)"
echo "  Logs:      sudo journalctl -u kaaval -f"
echo "  Dashboard: http://127.0.0.1:8080 (loopback by default)"
if [[ -n "$HOST_IP" ]]; then
  echo "  SSH tunnel from your laptop: ssh -L 8080:127.0.0.1:8080 <user>@${HOST_IP}"
  echo "  Detected LAN IP: $HOST_IP"
  echo "  To serve DNS on your home Wi-Fi, edit /etc/kaaval/kaaval.conf:"
  echo "    dns_listen = ${HOST_IP}:53"
  echo "    allow_lan = true"
  echo "    allow_privileged_port = true"
  echo "    allowed_clients = 127.0.0.0/8, 192.168.0.0/16"
  echo "  Then restart: sudo systemctl restart kaaval"
fi
echo "  DNS settings on this host and your router were NOT modified."
echo "  Uninstall: sudo /usr/local/share/kaaval/uninstall-kaaval.sh (add --purge to remove config/data)"
