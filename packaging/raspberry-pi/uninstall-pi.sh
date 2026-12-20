#!/usr/bin/env bash
set -euo pipefail

# Uninstall NetKaaval from Raspberry Pi OS.
# Always restore router/device DNS to Automatic before removing the service.

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo:"
  echo "  sudo $0 [--purge]"
  exit 1
fi

PURGE=0
if [[ "${1:-}" == "--purge" ]]; then
  PURGE=1
fi

systemctl disable --now netkaaval >/dev/null 2>&1 || true
rm -f /etc/systemd/system/netkaaval.service
systemctl daemon-reload
rm -f /usr/local/bin/netkaaval /usr/local/share/netkaaval/host-dns.sh

if [[ "$PURGE" -eq 1 ]]; then
  rm -rf /etc/netkaaval /var/lib/netkaaval
  echo "Removed NetKaaval service, config, and database."
else
  echo "Removed NetKaaval service and binary. Kept /etc/netkaaval and /var/lib/netkaaval (pass --purge to remove)."
fi
