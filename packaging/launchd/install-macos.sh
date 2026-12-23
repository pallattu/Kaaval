#!/usr/bin/env bash
set -euo pipefail

# Install or upgrade the Kaaval macOS LaunchDaemon with preflight checks,
# migration preview, live DNS lookup verification, optional watchdog scheduling,
# and automatic rollback on failure (NK-1004, NK-1007).

MIGRATE_HOUSEHOLD=0
PREVIEW_ONLY=0
INSTALL_WATCHDOG=0
USE_SYSTEM_DIR=0
SERVICE_USER=""
DNS_SERVICE="${KAAVAL_DNS_SERVICE:-Wi-Fi}"
PROBE_DOMAIN="${KAAVAL_PROBE_DOMAIN:-example.com}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --migrate-household) MIGRATE_HOUSEHOLD=1; shift ;;
    --preview) PREVIEW_ONLY=1; shift ;;
    --install-watchdog) INSTALL_WATCHDOG=1; shift ;;
    --system-dir) USE_SYSTEM_DIR=1; shift ;;
    --service-user)
      SERVICE_USER="${2:-}"
      if [[ -z "$SERVICE_USER" || ! "$SERVICE_USER" =~ ^[a-zA-Z0-9._-]+$ ]]; then
        echo "Invalid --service-user value." >&2
        exit 2
      fi
      shift 2
      ;;
    --service) DNS_SERVICE="${2:-Wi-Fi}"; shift 2 ;;
    --probe-domain) PROBE_DOMAIN="${2:-example.com}"; shift 2 ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [[ "$PREVIEW_ONLY" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "Please run with sudo:" >&2
  echo "  sudo $0" >&2
  exit 1
fi

TARGET_USER="${SUDO_USER:-${KAAVAL_USER:-$(id -un)}}"
if [[ -z "$TARGET_USER" ]]; then
  echo "Could not determine invoking user (SUDO_USER/KAAVAL_USER is empty)." >&2
  exit 1
fi

APP_DIR="${KAAVAL_APP_DIR:-}"
if [[ -z "$APP_DIR" ]]; then
  if [[ "$USE_SYSTEM_DIR" -eq 1 ]]; then
    APP_DIR="/Library/Application Support/Kaaval"
  else
    TARGET_HOME="$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory | awk '{print $2}')"
    if [[ -z "$TARGET_HOME" || ! -d "$TARGET_HOME" ]]; then
      echo "Could not locate home directory for user '$TARGET_USER'." >&2
      exit 1
    fi
    APP_DIR="$TARGET_HOME/Library/Application Support/Kaaval"
  fi
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CONFIG_PATH="$APP_DIR/kaaval.conf"
PLIST_DEST="${KAAVAL_PLIST_DEST:-/Library/LaunchDaemons/dev.pallattu.kaaval.plist}"
WATCHDOG_PLIST="${KAAVAL_WATCHDOG_PLIST:-/Library/LaunchDaemons/dev.pallattu.kaaval-watchdog.plist}"
BIN_DEST="${KAAVAL_BIN_DEST:-/usr/local/bin/kaaval}"
WATCHDOG_DEST="${KAAVAL_WATCHDOG_DEST:-/usr/local/libexec/kaaval/dns-watchdog.sh}"
HELPER_DEST="${KAAVAL_HELPER_DEST:-/usr/local/libexec/kaaval/host-dns.sh}"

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

if [[ "$PREVIEW_ONLY" -eq 1 ]]; then
  echo "Install preview:"
  echo "  Binary: $BIN_SRC -> $BIN_DEST"
  echo "  Config: $CONFIG_PATH"
  echo "  LaunchDaemon: $PLIST_DEST"
  if [[ "$INSTALL_WATCHDOG" -eq 1 ]]; then
    echo "  Watchdog: $WATCHDOG_PLIST (checks DNS every 60s)"
  fi
  if [[ -f "$CONFIG_PATH" ]]; then
    read -r LISTEN_IP LISTEN_PORT <<< "$(read_listen_info "$CONFIG_PATH")"
    if [[ "$LISTEN_PORT" == "53" ]]; then
      echo "  Mode: household DNS on port 53 (probe ${LISTEN_IP}:${LISTEN_PORT})"
    else
      echo "  Mode: local-only DNS on port $LISTEN_PORT (pass --migrate-household to move to port 53)"
    fi
  else
    echo "  Mode: fresh household config on 0.0.0.0:53"
  fi
  if pgrep -f "kaaval start" >/dev/null 2>&1; then
    echo "  Note: an existing kaaval process is running; quit the menu bar app resolver before switching to the background service to avoid port conflicts."
  fi
  exit 0
fi

if [[ ! -f "$CONFIG_PATH" ]]; then
  echo "Initializing default household config at '$CONFIG_PATH'..."
  mkdir -p "$APP_DIR"
  chmod 0700 "$APP_DIR" 2>/dev/null || true
  if [[ "$USE_SYSTEM_DIR" -eq 1 ]]; then
    "$BIN_SRC" init --dir "$APP_DIR" --household
    if [[ -n "$SERVICE_USER" ]]; then
      chown -R "$SERVICE_USER" "$APP_DIR" 2>/dev/null || true
    else
      chown -R root:wheel "$APP_DIR" 2>/dev/null || true
    fi
  else
    chown "$TARGET_USER" "$APP_DIR" 2>/dev/null || true
    sudo -u "$TARGET_USER" "$BIN_SRC" init --dir "$APP_DIR" --household
  fi
  chmod 0600 "$CONFIG_PATH" 2>/dev/null || true
fi

read -r LISTEN_IP LISTEN_PORT <<< "$(read_listen_info "$CONFIG_PATH")"

if pgrep -f "kaaval start" >/dev/null 2>&1; then
  echo "Note: an existing 'kaaval start' process is running; if it binds the same port, LaunchDaemon verification will roll back safely."
fi

# Save rollback snapshot BEFORE migrating config or replacing binary/plist (NK-1004).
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
    install -m 0755 "$ROLLBACK_DIR/kaaval" "$BIN_DEST"
  else
    rm -f "$BIN_DEST"
  fi
  if [[ "$HAD_OLD_PLIST" -eq 1 ]]; then
    cp -p "$ROLLBACK_DIR/dev.pallattu.kaaval.plist" "$PLIST_DEST"
  else
    rm -f "$PLIST_DEST"
  fi
  cp -p "$ROLLBACK_DIR/kaaval.conf" "$CONFIG_PATH"
  chown "$TARGET_USER" "$CONFIG_PATH" 2>/dev/null || true
  if [[ "$HAD_OLD_PLIST" -eq 1 ]]; then
    launchctl bootstrap system "$PLIST_DEST" >/dev/null 2>&1 || true
    launchctl kickstart -k system/dev.pallattu.kaaval >/dev/null 2>&1 || true
  fi
  cleanup_rollback
}

trap 'echo "Install failed; attempting rollback..." >&2; perform_rollback' ERR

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
    chown "$TARGET_USER" "$CONFIG_PATH" 2>/dev/null || true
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
    echo "UNVERIFIED_NO_DIG"
    return 2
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

echo "Installing binary to $BIN_DEST..."
mkdir -p "$(dirname "$BIN_DEST")"
install -m 0755 "$BIN_SRC" "$BIN_DEST"
chmod 0600 "$CONFIG_PATH" 2>/dev/null || true

PLIST_EXTRA=""
if [[ -n "$SERVICE_USER" ]]; then
  PLIST_EXTRA="${PLIST_EXTRA}    <key>UserName</key>
    <string>${SERVICE_USER}</string>
"
elif [[ "$USE_SYSTEM_DIR" -eq 0 ]]; then
  PLIST_EXTRA="${PLIST_EXTRA}    <key>EnvironmentVariables</key>
    <dict>
        <key>KAAVAL_ALLOW_USER_CONFIG</key>
        <string>1</string>
    </dict>
"
fi

echo "Writing LaunchDaemon plist to $PLIST_DEST..."
mkdir -p "$(dirname "$PLIST_DEST")"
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
    <key>Umask</key>
    <integer>63</integer>
${PLIST_EXTRA}    <key>WorkingDirectory</key>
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
chmod 0644 "$PLIST_DEST"
plutil -lint "$PLIST_DEST"

echo "Loading LaunchDaemon dev.pallattu.kaaval..."
launchctl bootout system/dev.pallattu.kaaval >/dev/null 2>&1 || true
launchctl bootstrap system "$PLIST_DEST"
launchctl kickstart -k system/dev.pallattu.kaaval

echo "Verifying live DNS lookup on ${LISTEN_IP}:${LISTEN_PORT}..."
VERIFY_RC=0
verify_live_dns "$LISTEN_IP" "$LISTEN_PORT" "$PROBE_DOMAIN" || VERIFY_RC=$?
if [[ "$VERIFY_RC" -eq 1 ]]; then
  false
fi

if [[ "$INSTALL_WATCHDOG" -eq 1 ]]; then
  HELPER_SRC=""
  WATCHDOG_SRC=""
  for cand in "$SCRIPT_DIR/host-dns.sh" "$SCRIPT_DIR/../helpers/host-dns.sh"; do
    [[ -x "$cand" ]] && HELPER_SRC="$cand" && break
  done
  for cand in "$SCRIPT_DIR/dns-watchdog.sh" "$SCRIPT_DIR/../helpers/dns-watchdog.sh"; do
    [[ -x "$cand" ]] && WATCHDOG_SRC="$cand" && break
  done
  if [[ -n "$HELPER_SRC" && -n "$WATCHDOG_SRC" ]]; then
    mkdir -p "$(dirname "$WATCHDOG_DEST")" "$(dirname "$HELPER_DEST")"
    install -m 0755 "$HELPER_SRC" "$HELPER_DEST"
    install -m 0755 "$WATCHDOG_SRC" "$WATCHDOG_DEST"
    mkdir -p "$(dirname "$WATCHDOG_PLIST")"
    cat > "$WATCHDOG_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>dev.pallattu.kaaval-watchdog</string>
    <key>ProgramArguments</key>
    <array>
        <string>${WATCHDOG_DEST}</string>
        <string>--service</string>
        <string>${DNS_SERVICE}</string>
        <string>--backup-file</string>
        <string>${APP_DIR}/dns-backup.json</string>
        <string>--config</string>
        <string>${CONFIG_PATH}</string>
        <string>--auto-recover</string>
    </array>
    <key>StartInterval</key>
    <integer>60</integer>
    <key>RunAtLoad</key>
    <false/>
    <key>StandardOutPath</key>
    <string>/var/log/kaaval-watchdog.out.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/kaaval-watchdog.err.log</string>
</dict>
</plist>
EOF
    chmod 0644 "$WATCHDOG_PLIST"
    plutil -lint "$WATCHDOG_PLIST"
    launchctl bootout system/dev.pallattu.kaaval-watchdog >/dev/null 2>&1 || true
    launchctl bootstrap system "$WATCHDOG_PLIST"
    echo "Installed independent DNS watchdog (dev.pallattu.kaaval-watchdog, every 60s)."
  else
    echo "Warning: watchdog helper scripts not found; skipping watchdog LaunchDaemon install." >&2
  fi
fi

trap - ERR
cleanup_rollback

if [[ "$VERIFY_RC" -eq 2 ]]; then
  echo "Installed (live DNS lookup unverified: dig not found)."
elif [[ "$LISTEN_PORT" == "53" ]]; then
  echo "Ready (household DNS verified on port 53)!"
else
  echo "Ready (local-only DNS verified on ${LISTEN_IP}:${LISTEN_PORT}; not listening on household port 53)."
fi
echo "Check status anytime with:"
echo "  sudo $BIN_DEST status --config \"$CONFIG_PATH\""
echo "Dashboard: http://127.0.0.1:8080"
echo "Logs: /var/log/kaaval.out.log and /var/log/kaaval.err.log"
echo "To remove later: sudo $SCRIPT_DIR/uninstall-macos.sh"
