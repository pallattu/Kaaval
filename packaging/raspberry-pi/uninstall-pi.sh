#!/usr/bin/env bash
set -euo pipefail

# Uninstall Kaaval from Raspberry Pi OS.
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

systemctl disable --now kaaval >/dev/null 2>&1 || true
rm -f /etc/systemd/system/kaaval.service
systemctl daemon-reload
rm -f /usr/local/bin/kaaval /usr/local/share/kaaval/host-dns.sh

if [[ "$PURGE" -eq 1 ]]; then
  rm -rf /etc/kaaval /var/lib/kaaval
  echo "Removed Kaaval service, config, and database."
else
  echo "Removed Kaaval service and binary. Kept /etc/kaaval and /var/lib/kaaval (pass --purge to remove)."
fi
