#!/usr/bin/env bash
set -euo pipefail

# Independent DNS watchdog for Kaaval (NK-1007).
# Checks whether Kaaval still owns host DNS and distinguishes a local resolver
# failure (hang/stop) from an upstream outage before taking safe recovery action.
# Respects `outage_policy = recover|strict` in kaaval.conf (default: recover).
#
# Usage:
#   dns-watchdog.sh --service <name> --backup-file <path> [--config <kaaval.conf>] [--probe-domain <domain>] [--auto-recover]

SERVICE="${KAAVAL_DNS_SERVICE:-Wi-Fi}"
BACKUP_FILE=""
CONFIG_PATH=""
PROBE_DOMAIN="${KAAVAL_PROBE_DOMAIN:-example.com}"
AUTO_RECOVER=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --service) SERVICE="${2:-}"; shift 2 ;;
    --backup-file) BACKUP_FILE="${2:-}"; shift 2 ;;
    --config) CONFIG_PATH="${2:-}"; shift 2 ;;
    --probe-domain) PROBE_DOMAIN="${2:-}"; shift 2 ;;
    --auto-recover) AUTO_RECOVER=1; shift ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HELPER="${KAAVAL_HOST_DNS_HELPER:-$SCRIPT_DIR/host-dns.sh}"
if [[ ! -x "$HELPER" ]]; then
  echo "Missing executable host-dns.sh helper at '$HELPER'." >&2
  exit 1
fi
if [[ -z "$BACKUP_FILE" ]]; then
  echo "--backup-file is required" >&2
  exit 2
fi

UPSTREAM_IP=""
OUTAGE_POLICY="recover"
if [[ -n "$CONFIG_PATH" && -f "$CONFIG_PATH" ]]; then
  PARSED="$(python3 - "$CONFIG_PATH" <<'PY'
import ipaddress, sys
path = sys.argv[1]
upstream = "-"
policy = "recover"
with open(path, "r", encoding="utf-8") as fh:
    for raw in fh:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = [p.strip() for p in line.split("=", 1)]
        if k == "upstream" and upstream == "-":
            first = v.split(",", 1)[0].strip()
            host = first.rsplit(":", 1)[0].strip().strip("[]") if ":" in first else first
            try:
                ipaddress.ip_address(host)
                upstream = host
            except ValueError:
                pass
        elif k == "outage_policy":
            val = v.lower()
            if val in ("strict", "fail_closed", "keep_filtering"):
                policy = "strict"
            elif val in ("recover", "fail_open", "auto_restore"):
                policy = "recover"
            else:
                sys.stderr.write(f"Invalid outage_policy value '{v}'; expected 'recover' or 'strict'.\n")
                sys.exit(2)
print(f"{upstream} {policy}")
PY
)"
  read -r UPSTREAM_IP OUTAGE_POLICY <<< "$PARSED"
  if [[ "$UPSTREAM_IP" == "-" ]]; then
    UPSTREAM_IP=""
  fi
fi

ARGS=(healthcheck --service "$SERVICE" --backup-file "$BACKUP_FILE" --probe-domain "$PROBE_DOMAIN")
if [[ -n "$UPSTREAM_IP" ]]; then
  ARGS+=(--upstream "$UPSTREAM_IP")
fi
if [[ "$AUTO_RECOVER" -eq 1 && "$OUTAGE_POLICY" != "strict" ]]; then
  ARGS+=(--auto-recover)
fi

RC=0
"$HELPER" "${ARGS[@]}" || RC=$?
if [[ "$RC" -eq 4 && "$AUTO_RECOVER" -eq 1 && "$OUTAGE_POLICY" == "strict" ]]; then
  echo "outage_policy=strict: keeping DNS filtering active; restore manually if needed." >&2
fi
exit "$RC"
