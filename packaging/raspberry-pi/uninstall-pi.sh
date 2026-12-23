#!/usr/bin/env bash
set -euo pipefail

# Uninstall Kaaval from Raspberry Pi OS or headless Linux.
# Always restore router/device DNS to Automatic before removing the service.

SYS_ROOT="${KAAVAL_SYS_ROOT:-}"
SYS_ROOT="${SYS_ROOT%/}"

if [[ -z "$SYS_ROOT" && "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo:"
  echo "  sudo $0 [--purge]"
  exit 1
fi

PURGE=0
if [[ "${1:-}" == "--purge" ]]; then
  PURGE=1
fi

systemctl disable --now kaaval >/dev/null 2>&1 || true
rm -f "${SYS_ROOT}/etc/systemd/system/kaaval.service"
systemctl daemon-reload
rm -f \
  "${SYS_ROOT}/usr/local/bin/kaaval" \
  "${SYS_ROOT}/usr/local/share/kaaval/host-dns.sh" \
  "${SYS_ROOT}/usr/local/share/kaaval/uninstall-kaaval.sh"

if [[ "$PURGE" -eq 1 ]]; then
  rm -rf "${SYS_ROOT}/etc/kaaval" "${SYS_ROOT}/var/lib/kaaval"
  echo "Removed Kaaval service, config, and database."
else
  echo "Removed Kaaval service and binary. Kept /etc/kaaval and /var/lib/kaaval (pass --purge to remove)."
fi
