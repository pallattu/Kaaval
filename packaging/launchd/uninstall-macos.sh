#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo:"
  echo "  sudo $0"
  exit 1
fi

PLIST_DEST="/Library/LaunchDaemons/dev.pallattu.netkaaval.plist"
BIN_DEST="/usr/local/bin/netkaaval"

echo "Stopping and unloading dev.pallattu.netkaaval..."
launchctl bootout system/dev.pallattu.netkaaval >/dev/null 2>&1 || true

rm -f "$PLIST_DEST" "$BIN_DEST"
echo "Removed LaunchDaemon and $BIN_DEST."
echo "Your config and database in ~/Library/Application Support/NetKaaval were kept intact."
echo "Reminder: restore your router or Mac DNS settings if they still point to this Mac."
