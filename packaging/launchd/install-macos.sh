#!/usr/bin/env bash
set -euo pipefail

# Install or upgrade the Kaaval macOS LaunchDaemon with preflight checks,
# live DNS lookup verification, and automatic rollback on failure (NK-1004, NK-1007).

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo:"
  echo "  sudo $0"
  exit 1
fi

MIGRATE_HOUSEHOLD=0
PROBE_DOMAIN="${KAAVAL_PROBE_DOMAIN:-example.com}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --migrate-household) MIGRATE_HOUSEHOLD=1; shift ;;
    --probe-domain) PROBE_DOMAIN="${2:-example.com}"; shift 2 ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

TARGET_USER="${SUDO_USER:-${KAAVAL_USER:-}}"
if [[ -z "$TARGET_USER" ]]; then
  echo "Could not determine invoking user (SUDO_USER/KAAVAL_USER is empty)." >&2
  exit 1
fi

TARGET_HOME="$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory | awk '{print $2}')"
if [[ -z "$TARGET_HOME" || ! -d "$TARGET_HOME" ]]; then
  echo "Could not locate home directory for user '$TARGET_USER'." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
APP_DIR="$TARGET_HOME/Library/Application Support/Kaaval"
CONFIG_PATH="$APP_DIR/kaaval.conf"
PLIST_DEST="/Library/LaunchDaemons/dev.pallattu.kaaval.plist"
BIN_DEST="/usr/local/bin/kaaval"

if [[ -x "$SCRIPT_DIR/kaaval" ]]; then
  BIN_SRC="$SCRIPT_DIR/kaaval"
elif [[ -x "$REPO_ROOT/target/release/kaaval" ]]; then
  BIN_SRC="$REPO_ROOT/target/release/kaaval"
elif [[ -x "$REPO_ROOT/target/debug/kaaval" ]]; then
  BIN_SRC="$REPO_ROOT/target/debug/kaaval"
else
  echo "No built kaaval binary found next to this script or in target/release or target/debug." >&2
  exit 1
fi

if [[ ! -f "$CONFIG_PATH" ]]; then
  echo "Initializing default household config at '$CONFIG_PATH'..."
  mkdir -p "$APP_DIR"
  chown "$TARGET_USER" "$APP_DIR"
  su - "$TARGET_USER" -c "\"$BIN_SRC\" init --dir \"$APP_DIR\" --household"
fi

# Inspect configured listen address and port so local-only (5354) vs household (53) is explicit.
read_listen_info() {
  python3 - "$1" <<'PY'
import sys
path = sys.argv[1]
ip, port = "127.0.0.1", "5354"
with open(path, "r", encoding="utf-8") as fh:
    for raw in fh:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = [p.strip() for p in line.split("=", 1)]
        if k in ("listen", "dns_listen") and ":" in v:
            host, p = v.rsplit(":", 1)
            host = host.strip().strip("[]")
            if host in ("0.0.0.0", "::"):
                host = "127.0.0.1"
            ip, port = host, p.strip()
            break
print(f"{ip} {port}")
PY
}

read -r LISTEN_IP LISTEN_PORT <<< "$(read_listen_info "$CONFIG_PATH")"

if [[ "$LISTEN_PORT" != "53" ]]; then
  echo "Note: '$CONFIG_PATH' currently uses local-only DNS port $LISTEN_PORT (not standard port 53)."
  if [[ "$MIGRATE_HOUSEHOLD" -eq 1 ]]; then
    echo "Migrating config to household mode (0.0.0.0:53, private LAN clients)..."
    cp -p "$CONFIG_PATH" "$CONFIG_PATH.pre-household.bak"
    python3 - "$CONFIG_PATH" <<'PY'
import sys
path = sys.argv[1]
lines = open(path, "r", encoding="utf-8").read().splitlines()
out = []
seen = set()
updates = {
    "listen": "listen = 0.0.0.0:53",
    "allow_lan": "allow_lan = true",
    "allow_privileged_port": "allow_privileged_port = true",
    "allowed_clients": "allowed_clients = 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16",
}
for line in lines:
    stripped = line.strip()
    key = stripped.split("=", 1)[0].strip() if ("=" in stripped and not stripped.startswith("#")) else None
    if key in ("listen", "dns_listen"):
        out.append(updates["listen"])
        seen.add("listen")
    elif key in updates:
        out.append(updates[key])
        seen.add(key)
    else:
        out.append(line)
for k, v in updates.items():
    if k not in seen:
        out.append(v)
open(path, "w", encoding="utf-8").write("\n".join(out) + "\n")
PY
    chown "$TARGET_USER" "$CONFIG_PATH"
    read -r LISTEN_IP LISTEN_PORT <<< "$(read_listen_info "$CONFIG_PATH")"
  else
    echo "Other phones/TVs cannot use port $LISTEN_PORT. Re-run with --migrate-household to switch to port 53."
  fi
fi

echo "Validating config '$CONFIG_PATH'..."
"$BIN_SRC" check --config "$CONFIG_PATH"

verify_live_dns() {
  local ip="$1"
  local port="$2"
  local domain="$3"
  if ! command -v dig >/dev/null 2>&1; then
    echo "Warning: dig not found; skipping live DNS query verification." >&2
    return 0
  fi
  local attempt out rc
  for attempt in $(seq 1 10); do
    rc=0
    out="$(dig +time=2 +tries=1 +noall +comments +answer @"$ip" -p "$port" "$domain" A 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]] && echo "$out" | grep -q "status: NOERROR" && echo "$out" | grep -vE '^(;|$)' >/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  echo "Live DNS verification failed against $ip:$port for $domain." >&2
  return 1
}

# Save rollback snapshot of previous working binary, plist, and config.
ROLLBACK_DIR="$(mktemp -d /tmp/kaaval-install-rollback.XXXXXX)"
chmod 700 "$ROLLBACK_DIR"
HAD_OLD_BIN=0
HAD_OLD_PLIST=0
if [[ -f "$BIN_DEST" ]]; then
  cp -p "$BIN_DEST" "$ROLLBACK_DIR/kaaval"
  HAD_OLD_BIN=1
fi
if [[ -f "$PLIST_DEST" ]]; then
  cp -p "$PLIST_DEST" "$ROLLBACK_DIR/dev.pallattu.kaaval.plist"
  HAD_OLD_PLIST=1
fi
cp -p "$CONFIG_PATH" "$ROLLBACK_DIR/kaaval.conf"

cleanup_rollback() {
  rm -rf "$ROLLBACK_DIR"
}

perform_rollback() {
  echo "Rolling back to previous Kaaval binary and settings..." >&2
  launchctl bootout system/dev.pallattu.kaaval >/dev/null 2>&1 || true
  if [[ "$HAD_OLD_BIN" -eq 1 ]]; then
    install -m 0755 -o root -g wheel "$ROLLBACK_DIR/kaaval" "$BIN_DEST"
  else
    rm -f "$BIN_DEST"
  fi
  if [[ "$HAD_OLD_PLIST" -eq 1 ]]; then
    cp -p "$ROLLBACK_DIR/dev.pallattu.kaaval.plist" "$PLIST_DEST"
  else
    rm -f "$PLIST_DEST"
  fi
  cp -p "$ROLLBACK_DIR/kaaval.conf" "$CONFIG_PATH"
  chown "$TARGET_USER" "$CONFIG_PATH"
  if [[ "$HAD_OLD_PLIST" -eq 1 ]]; then
    launchctl bootstrap system "$PLIST_DEST" >/dev/null 2>&1 || true
    launchctl kickstart -k system/dev.pallattu.kaaval >/dev/null 2>&1 || true
  fi
  cleanup_rollback
}

trap 'echo "Install failed; attempting rollback..." >&2; perform_rollback' ERR

echo "Installing binary to $BIN_DEST..."
mkdir -p /usr/local/bin
install -m 0755 -o root -g wheel "$BIN_SRC" "$BIN_DEST"

echo "Writing LaunchDaemon plist to $PLIST_DEST..."
cat > "$PLIST_DEST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>dev.pallattu.kaaval</string>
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
    <string>/var/log/kaaval.out.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/kaaval.err.log</string>
    <key>ProcessType</key>
    <string>Background</string>
</dict>
</plist>
EOF
chown root:wheel "$PLIST_DEST"
chmod 0644 "$PLIST_DEST"
plutil -lint "$PLIST_DEST"

echo "Loading LaunchDaemon dev.pallattu.kaaval..."
launchctl bootout system/dev.pallattu.kaaval >/dev/null 2>&1 || true
launchctl bootstrap system "$PLIST_DEST"
launchctl kickstart -k system/dev.pallattu.kaaval

echo "Verifying live DNS lookup on ${LISTEN_IP}:${LISTEN_PORT}..."
verify_live_dns "$LISTEN_IP" "$LISTEN_PORT" "$PROBE_DOMAIN"

trap - ERR
cleanup_rollback

if [[ "$LISTEN_PORT" == "53" ]]; then
  echo "Ready (household DNS verified on port 53)!"
else
  echo "Ready (local-only DNS verified on ${LISTEN_IP}:${LISTEN_PORT}; not listening on household port 53)."
fi
echo "Check status anytime with:"
echo "  sudo $BIN_DEST status --config \"$CONFIG_PATH\""
echo "Dashboard: http://127.0.0.1:8080"
echo "Logs: /var/log/kaaval.out.log and /var/log/kaaval.err.log"
echo "To remove later: sudo $SCRIPT_DIR/uninstall-macos.sh"
