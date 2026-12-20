#!/usr/bin/env bash
set -euo pipefail

# Separate privileged helper for previewing, saving, applying, verifying, and
# restoring host DNS settings (NK-904, NK-911).
#
# Usage:
#   host-dns.sh preview --service <name> --dns <ip> [--backup-file <path>]
#   host-dns.sh apply   --service <name> --dns <ip> --backup-file <path> [--dry-run]
#   host-dns.sh restore --service <name> --backup-file <path> [--dry-run]

ACTION="${1:-}"
shift || true

SERVICE=""
DNS_IP=""
BACKUP_FILE=""
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --service) SERVICE="${2:-}"; shift 2 ;;
    --dns) DNS_IP="${2:-}"; shift 2 ;;
    --backup-file) BACKUP_FILE="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help)
      sed -n '3,10p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

validate_ip() {
  local ip="$1"
  python3 - "$ip" <<'PY'
import ipaddress, sys
ipaddress.ip_address(sys.argv[1])
PY
}

validate_service() {
  local svc="$1"
  if [[ -z "$svc" || "$svc" =~ [^A-Za-z0-9._\ -] ]]; then
    echo "Invalid network service name: '$svc'" >&2
    exit 2
  fi
}

os_kind() {
  uname -s
}

current_dns() {
  if [[ "$(os_kind)" == "Darwin" ]]; then
    networksetup -getdnsservers "$SERVICE"
  else
    resolvectl dns "$SERVICE" 2>/dev/null || cat /etc/resolv.conf
  fi
}

set_dns_value() {
  local val="$1"
  if [[ "$(os_kind)" == "Darwin" ]]; then
    if [[ "$val" == "AUTO" ]]; then
      networksetup -setdnsservers "$SERVICE" "Empty"
    else
      # shellcheck disable=SC2086
      networksetup -setdnsservers "$SERVICE" $val
    fi
  else
    if [[ "$val" == "AUTO" ]]; then
      resolvectl revert "$SERVICE"
    else
      # shellcheck disable=SC2086
      resolvectl dns "$SERVICE" $val
    fi
  fi
}

case "$ACTION" in
  preview)
    validate_service "$SERVICE"
    validate_ip "$DNS_IP"
    echo "Action: set DNS for '$SERVICE' to $DNS_IP"
    if [[ -n "$BACKUP_FILE" ]]; then
      echo "Backup path: $BACKUP_FILE"
    fi
    echo "Current DNS:"
    current_dns || echo "(unable to read current DNS)"
    echo "Restore command:"
    echo "  sudo $0 restore --service '$SERVICE' --backup-file '${BACKUP_FILE:-/var/lib/netkaaval/dns-backup.txt}'"
    ;;
  apply)
    validate_service "$SERVICE"
    validate_ip "$DNS_IP"
    if [[ -z "$BACKUP_FILE" ]]; then
      echo "--backup-file is required for apply" >&2
      exit 2
    fi
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] Would save current DNS for '$SERVICE' to '$BACKUP_FILE'"
      echo "[dry-run] Would set DNS for '$SERVICE' to '$DNS_IP'"
      echo "[dry-run] Would verify resolution against '$DNS_IP' and roll back on failure"
      exit 0
    fi
    if [[ "$(id -u)" -ne 0 ]]; then
      echo "apply requires elevated privileges (run with sudo)" >&2
      exit 1
    fi
    mkdir -p "$(dirname "$BACKUP_FILE")"
    OLD_DNS="$(current_dns || true)"
    if echo "$OLD_DNS" | grep -qi "There aren't any DNS Servers"; then
      echo "AUTO" > "$BACKUP_FILE"
    else
      echo "$OLD_DNS" | tr '\n' ' ' | sed 's/[[:space:]]*$//' > "$BACKUP_FILE"
    fi
    chmod 600 "$BACKUP_FILE"
    set_dns_value "$DNS_IP"
    if command -v dig >/dev/null 2>&1; then
      if ! dig +time=3 +tries=1 @"$DNS_IP" example.com >/dev/null 2>&1; then
        echo "Verification failed against $DNS_IP; restoring previous DNS..." >&2
        SAVED="$(cat "$BACKUP_FILE")"
        set_dns_value "${SAVED:-AUTO}"
        exit 1
      fi
    fi
    echo "Applied DNS $DNS_IP to '$SERVICE' (backup saved to $BACKUP_FILE)."
    ;;
  restore)
    validate_service "$SERVICE"
    if [[ -z "$BACKUP_FILE" ]]; then
      echo "--backup-file is required for restore" >&2
      exit 2
    fi
    SAVED="AUTO"
    if [[ -f "$BACKUP_FILE" ]]; then
      RAW="$(cat "$BACKUP_FILE")"
      if [[ -n "${RAW// }" ]]; then
        SAVED="$RAW"
      fi
    fi
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] Would restore DNS for '$SERVICE' to: $SAVED"
      exit 0
    fi
    if [[ "$(id -u)" -ne 0 ]]; then
      echo "restore requires elevated privileges (run with sudo)" >&2
      exit 1
    fi
    set_dns_value "$SAVED"
    echo "Restored DNS for '$SERVICE' to: $SAVED"
    ;;
  *)
    echo "Usage: $0 <preview|apply|restore> ..." >&2
    exit 2
    ;;
esac
