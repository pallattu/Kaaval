#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
APP_DIR="$SCRIPT_DIR/dist/Kaaval.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
RESOURCES_DIR="$APP_DIR/Contents/Resources"

rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp "$SCRIPT_DIR/Info.plist" "$APP_DIR/Contents/Info.plist"

ICONSET_DIR="$SCRIPT_DIR/dist/AppIcon.iconset"
if command -v iconutil >/dev/null 2>&1 && [[ -f "$SCRIPT_DIR/make-icon.swift" ]]; then
  swift "$SCRIPT_DIR/make-icon.swift" "$ICONSET_DIR"
  iconutil -c icns "$ICONSET_DIR" -o "$RESOURCES_DIR/AppIcon.icns"
  rm -rf "$ICONSET_DIR"
fi

TARGET_ARCH="${MACOS_ARCH:-$(uname -m)}"
MIN_MACOS="$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$SCRIPT_DIR/Info.plist" 2>/dev/null || echo 13.0)"
if [[ "$MIN_MACOS" =~ ^[0-9]+$ ]]; then
  MIN_MACOS="${MIN_MACOS}.0"
fi

swiftc -O -parse-as-library \
  -target "${TARGET_ARCH}-apple-macos${MIN_MACOS}" \
  -framework AppKit \
  -framework SwiftUI \
  -framework CoreWLAN \
  -framework CoreLocation \
  -framework ServiceManagement \
  -framework WebKit \
  -framework LocalAuthentication \
  -framework Security \
  "$SCRIPT_DIR/Sources/KaavalMenuBar.swift" \
  -o "$MACOS_DIR/KaavalMenuBar"

if [[ -x "$REPO_ROOT/target/release/kaaval" ]]; then
  cp "$REPO_ROOT/target/release/kaaval" "$RESOURCES_DIR/kaaval"
elif [[ -x "$REPO_ROOT/target/debug/kaaval" ]]; then
  cp "$REPO_ROOT/target/debug/kaaval" "$RESOURCES_DIR/kaaval"
fi

for helper in \
  "$REPO_ROOT/packaging/launchd/install-macos.sh" \
  "$REPO_ROOT/packaging/launchd/uninstall-macos.sh" \
  "$REPO_ROOT/packaging/helpers/host-dns.sh" \
  "$REPO_ROOT/packaging/helpers/dns-watchdog.sh"; do
  if [[ -f "$helper" ]]; then
    cp "$helper" "$RESOURCES_DIR/"
    chmod 755 "$RESOURCES_DIR/$(basename "$helper")"
  fi
done

cp "$REPO_ROOT/LICENSE" "$REPO_ROOT/docs/THIRD_PARTY_NOTICES.md" "$REPO_ROOT/docs/THIRD_PARTY_LICENSES.txt" "$RESOURCES_DIR/"

# Prefer explicit APPLE_SIGN_IDENTITY, then Developer ID Application, then Apple Development, then ad-hoc.
SIGN_ID="${APPLE_SIGN_IDENTITY:-}"
if [[ -z "$SIGN_ID" ]]; then
  SIGN_ID="$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\(Developer ID Application:[^"]*\)".*/\1/p' | head -n1 || true)"
fi
if [[ -z "$SIGN_ID" ]]; then
  SIGN_ID="$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\(Apple Development:[^"]*\)".*/\1/p' | head -n1 || true)"
fi
if [[ -z "$SIGN_ID" ]]; then
  SIGN_ID="-"
fi

SIGN_FLAGS=(--force --sign "$SIGN_ID")
if [[ "$SIGN_ID" != "-" ]]; then
  SIGN_FLAGS+=(--options runtime --timestamp)
fi

if [[ -x "$RESOURCES_DIR/kaaval" ]]; then
  codesign "${SIGN_FLAGS[@]}" "$RESOURCES_DIR/kaaval"
fi
codesign "${SIGN_FLAGS[@]}" --deep "$APP_DIR"
echo "Signed $APP_DIR with identity: $SIGN_ID"

echo "Built $APP_DIR"
