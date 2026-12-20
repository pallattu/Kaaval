#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
APP_DIR="$SCRIPT_DIR/dist/NetKaaval.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
RESOURCES_DIR="$APP_DIR/Contents/Resources"

rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp "$SCRIPT_DIR/Info.plist" "$APP_DIR/Contents/Info.plist"

swiftc -O -parse-as-library \
  -framework AppKit \
  -framework SwiftUI \
  -framework CoreWLAN \
  -framework CoreLocation \
  -framework ServiceManagement \
  -framework WebKit \
  "$SCRIPT_DIR/Sources/NetKaavalMenuBar.swift" \
  -o "$MACOS_DIR/NetKaavalMenuBar"

if [[ -x "$REPO_ROOT/target/release/netkaaval" ]]; then
  cp "$REPO_ROOT/target/release/netkaaval" "$RESOURCES_DIR/netkaaval"
elif [[ -x "$REPO_ROOT/target/debug/netkaaval" ]]; then
  cp "$REPO_ROOT/target/debug/netkaaval" "$RESOURCES_DIR/netkaaval"
fi

for helper in \
  "$REPO_ROOT/packaging/launchd/install-macos.sh" \
  "$REPO_ROOT/packaging/launchd/uninstall-macos.sh" \
  "$REPO_ROOT/packaging/helpers/host-dns.sh"; do
  if [[ -f "$helper" ]]; then
    cp "$helper" "$RESOURCES_DIR/"
    chmod 755 "$RESOURCES_DIR/$(basename "$helper")"
  fi
done

codesign --force --deep --sign - "$APP_DIR" >/dev/null 2>&1 || true

echo "Built $APP_DIR"
