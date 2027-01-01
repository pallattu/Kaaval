#!/usr/bin/env bash
set -euo pipefail

# Build a macOS .dmg installer wrapping Kaaval.app and the launchd service helpers (NK-901, NK-921).
# Set APPLE_SIGN_IDENTITY and NOTARY_PROFILE for release signing and notarization;
# otherwise an ad-hoc unsigned local .dmg is produced.

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="$(grep '^version' "$REPO_ROOT/Cargo.toml" | head -n1 | sed -E 's/.*"([^"]+)".*/\1/')"
ARCH="$(uname -m)"
DIST_DIR="$REPO_ROOT/dist"
STAGE_DIR="$DIST_DIR/dmg-stage"
OUT_DMG="$DIST_DIR/Kaaval-${VERSION}-macos-${ARCH}.dmg"

bash "$REPO_ROOT/apps/macos/build.sh"

rm -rf "$STAGE_DIR" "$OUT_DMG"
mkdir -p "$STAGE_DIR/helpers"
cp -R "$REPO_ROOT/apps/macos/dist/Kaaval.app" "$STAGE_DIR/"
cp "$REPO_ROOT/packaging/launchd/install-macos.sh" "$STAGE_DIR/helpers/"
cp "$REPO_ROOT/packaging/launchd/uninstall-macos.sh" "$STAGE_DIR/helpers/"
cp "$REPO_ROOT/packaging/helpers/host-dns.sh" "$STAGE_DIR/helpers/"
cp "$REPO_ROOT/packaging/helpers/dns-watchdog.sh" "$STAGE_DIR/helpers/"
cp "$REPO_ROOT/LICENSE" "$REPO_ROOT/docs/THIRD_PARTY_NOTICES.md" "$REPO_ROOT/docs/THIRD_PARTY_LICENSES.txt" "$STAGE_DIR/"
ln -s /Applications "$STAGE_DIR/Applications"

if [[ -n "${APPLE_SIGN_IDENTITY:-}" ]]; then
  codesign --force --deep --options runtime --sign "$APPLE_SIGN_IDENTITY" "$STAGE_DIR/Kaaval.app"
fi

hdiutil create -volname "Kaaval" -srcfolder "$STAGE_DIR" -ov -format UDZO "$OUT_DMG"

if [[ -n "${APPLE_SIGN_IDENTITY:-}" ]]; then
  codesign --force --sign "$APPLE_SIGN_IDENTITY" "$OUT_DMG"
fi
if [[ -n "${NOTARY_PROFILE:-}" ]]; then
  xcrun notarytool submit "$OUT_DMG" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$OUT_DMG"
fi

shasum -a 256 "$OUT_DMG" > "${OUT_DMG}.sha256"
rm -rf "$STAGE_DIR"
echo "Created $OUT_DMG"
