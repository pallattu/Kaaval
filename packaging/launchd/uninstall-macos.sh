#!/usr/bin/env bash
set -euo pipefail

# Safely stop and remove the Kaaval macOS LaunchDaemon without stranding clients (NK-1003).
# Checks active DNS ownership first, restores and verifies managed DNS before unloading,
# and keeps the resolver running if recovery fails.

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Please run with sudo:" >&2
  echo "  sudo $0" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLIST_DEST="${KAAVAL_PLIST_DEST:-/Library/LaunchDaemons/dev.pallattu.kaaval.plist}"
WATCHDOG_PLIST="${KAAVAL_WATCHDOG_PLIST:-/Library/LaunchDaemons/dev.pallattu.kaaval-watchdog.plist}"
BIN_DEST="${KAAVAL_BIN_DEST:-/usr/local/bin/kaaval}"
HOST_DNS_HELPER="${KAAVAL_HOST_DNS_HELPER:-}"
if [[ -z "$HOST_DNS_HELPER" ]]; then
  if [[ -x "$SCRIPT_DIR/host-dns.sh" ]]; then
    HOST_DNS_HELPER="$SCRIPT_DIR/host-dns.sh"
  elif [[ -x "$SCRIPT_DIR/../helpers/host-dns.sh" ]]; then
    HOST_DNS_HELPER="$SCRIPT_DIR/../helpers/host-dns.sh"
  fi
fi

TARGET_USER="${SUDO_USER:-${KAAVAL_USER:-}}"
APP_DIR="${KAAVAL_APP_DIR:-}"
if [[ -z "$APP_DIR" && -n "$TARGET_USER" ]]; then
  TARGET_HOME="$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}' || true)"
  if [[ -n "$TARGET_HOME" && -d "$TARGET_HOME" ]]; then
    APP_DIR="$TARGET_HOME/Library/Application Support/Kaaval"
  fi
fi
if [[ -z "$APP_DIR" ]]; then
  echo "Cannot determine invoking user's Kaaval directory (SUDO_USER/KAAVAL_USER is empty)." >&2
  echo "Keeping Kaaval running so this computer does not lose internet access." >&2
  echo "Re-run with: sudo KAAVAL_USER=<short-username> $0" >&2
  exit 1
fi
BACKUP_FILE=""
if [[ -n "$APP_DIR" ]]; then
  if [[ -f "$APP_DIR/dns-backup.json" ]]; then
    BACKUP_FILE="$APP_DIR/dns-backup.json"
  elif [[ -f "$APP_DIR/dns-backup.txt" ]]; then
    BACKUP_FILE="$APP_DIR/dns-backup.txt"
  fi
fi

PROBE_DOMAIN="${KAAVAL_PROBE_DOMAIN:-example.com}"
DEFAULT_SERVICE="${KAAVAL_DNS_SERVICE:-Wi-Fi}"

# Step 1: Restore and verify any DNS settings still owned by Kaaval BEFORE stopping the resolver.
if [[ -n "$BACKUP_FILE" ]]; then
  if [[ -z "$HOST_DNS_HELPER" || ! -x "$HOST_DNS_HELPER" ]]; then
    echo "Found active DNS backup at '$BACKUP_FILE', but host-dns.sh helper is missing." >&2
    echo "Keeping Kaaval running so this computer does not lose internet access." >&2
    exit 1
  fi
  own_rc=0
  own_state="$("$HOST_DNS_HELPER" is-owned --service "$DEFAULT_SERVICE" --backup-file "$BACKUP_FILE" 2>/dev/null)" || own_rc=$?
  if [[ "$own_rc" -eq 0 && "$own_state" == "owned" ]]; then
    echo "Kaaval currently manages DNS settings; restoring and verifying original DNS before removal..."
    if ! "$HOST_DNS_HELPER" restore-if-owned --service "$DEFAULT_SERVICE" --backup-file "$BACKUP_FILE" --probe-domain "$PROBE_DOMAIN"; then
      echo "Could not verify DNS restoration; keeping Kaaval running so this computer stays online." >&2
      exit 1
    fi
  elif [[ "$own_rc" -eq 10 ]]; then
    echo "Saved DNS backup exists, but active DNS no longer points to Kaaval; leaving current DNS untouched."
  elif [[ "$own_rc" -ne 11 ]]; then
    echo "Unable to verify DNS ownership for '$BACKUP_FILE' (DNS read failed or backup lacks ownership metadata); keeping Kaaval running and backup intact." >&2
    exit 1
  fi
fi

echo "Unloading optional DNS watchdog (if installed)..."
launchctl bootout system/dev.pallattu.kaaval-watchdog >/dev/null 2>&1 || true
rm -f "$WATCHDOG_PLIST"

echo "Stopping and unloading dev.pallattu.kaaval..."
launchctl bootout system/dev.pallattu.kaaval >/dev/null 2>&1 || true

rm -f "$PLIST_DEST" "$BIN_DEST"
echo "Removed LaunchDaemon and $BIN_DEST."
echo "Your config and database in ~/Library/Application Support/Kaaval were kept intact."
echo "Important: if you manually set your router DHCP DNS or another device's DNS to this Mac, switch it back to Automatic now so those devices keep resolving domains."
