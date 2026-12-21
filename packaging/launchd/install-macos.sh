#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo:"
  echo "  sudo $0"
  exit 1
fi

TARGET_USER="${SUDO_USER:-${NETKAAVAL_USER:-}}"
if [[ -z "$TARGET_USER" ]]; then
  echo "Could not determine invoking user (SUDO_USER/NETKAAVAL_USER is empty)."
  exit 1
fi

TARGET_HOME="$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory | awk '{print $2}')"
if [[ -z "$TARGET_HOME" || ! -d "$TARGET_HOME" ]]; then
  echo "Could not locate home directory for user '$TARGET_USER'."
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
APP_DIR="$TARGET_HOME/Library/Application Support/NetKaaval"
CONFIG_PATH="$APP_DIR/netkaaval.conf"
PLIST_DEST="/Library/LaunchDaemons/dev.pallattu.netkaaval.plist"
BIN_DEST="/usr/local/bin/netkaaval"

if [[ -x "$SCRIPT_DIR/netkaaval" ]]; then
  BIN_SRC="$SCRIPT_DIR/netkaaval"
elif [[ -x "$REPO_ROOT/target/release/netkaaval" ]]; then
  BIN_SRC="$REPO_ROOT/target/release/netkaaval"
elif [[ -x "$REPO_ROOT/target/debug/netkaaval" ]]; then
  BIN_SRC="$REPO_ROOT/target/debug/netkaaval"
else
  echo "No built netkaaval binary found next to this script or in target/release or target/debug."
  exit 1
fi

if [[ ! -f "$CONFIG_PATH" ]]; then
  echo "Initializing default config at '$CONFIG_PATH'..."
  mkdir -p "$APP_DIR"
  chown "$TARGET_USER" "$APP_DIR"
  su - "$TARGET_USER" -c "\"$BIN_SRC\" init --dir \"$APP_DIR\""
fi

echo "Validating config '$CONFIG_PATH'..."
"$BIN_SRC" check --config "$CONFIG_PATH"

echo "Installing binary to $BIN_DEST (with kaaval CLI alias)..."
mkdir -p /usr/local/bin
if [[ -f "$APP_DIR/netkaaval.db" && ! -f "$APP_DIR/netkaaval.db.pre-kaaval.bak" ]]; then
  cp -p "$APP_DIR/netkaaval.db" "$APP_DIR/netkaaval.db.pre-kaaval.bak"
fi
install -m 0755 -o root -g wheel "$BIN_SRC" "$BIN_DEST"
ln -sf netkaaval /usr/local/bin/kaaval

echo "Writing LaunchDaemon plist to $PLIST_DEST..."
cat > "$PLIST_DEST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>dev.pallattu.netkaaval</string>
    <key>ProgramArguments</key>
    <array>
        <string>${BIN_DEST}</string>
        <string>start</string>
        <string>--config</string>
        <string>${CONFIG_PATH}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>WorkingDirectory</key>
    <string>${APP_DIR}</string>
    <key>StandardOutPath</key>
    <string>/var/log/netkaaval.out.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/netkaaval.err.log</string>
    <key>ProcessType</key>
    <string>Background</string>
</dict>
</plist>
EOF
chown root:wheel "$PLIST_DEST"
chmod 0644 "$PLIST_DEST"
plutil -lint "$PLIST_DEST"

echo "Loading LaunchDaemon dev.pallattu.netkaaval..."
launchctl bootout system/dev.pallattu.netkaaval >/dev/null 2>&1 || true
launchctl bootstrap system "$PLIST_DEST"
launchctl kickstart -k system/dev.pallattu.netkaaval

sleep 1
echo "Installed and started! Check status anytime with:"
echo "  sudo $BIN_DEST status --config \"$CONFIG_PATH\""
echo "Dashboard: http://127.0.0.1:8080"
echo "Logs: /var/log/netkaaval.out.log and /var/log/netkaaval.err.log"
echo "To remove later: sudo $SCRIPT_DIR/uninstall-macos.sh"
