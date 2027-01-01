#!/usr/bin/env bash
set -euo pipefail

# Build a ready-to-install Raspberry Pi tarball (NK-504, NK-112, NK-921).
#
# Usage:
#   build-pi-bundle.sh [--target aarch64-unknown-linux-gnu|armv7-unknown-linux-gnueabihf] [--binary /path/to/kaaval]

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="$(grep '^version' "$REPO_ROOT/Cargo.toml" | head -n1 | sed -E 's/.*"([^"]+)".*/\1/')"
TARGET="aarch64-unknown-linux-gnu"
BIN_OVERRIDE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target) TARGET="${2:-}"; shift 2 ;;
    --binary) BIN_OVERRIDE="${2:-}"; shift 2 ;;
    -h|--help)
      sed -n '3,7p' "$0"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$TARGET" in
  aarch64-unknown-linux-gnu) ARCH_LABEL="arm64" ;;
  armv7-unknown-linux-gnueabihf) ARCH_LABEL="armv7" ;;
  *) echo "Unsupported Raspberry Pi target: $TARGET" >&2; exit 2 ;;
esac

if [[ -n "$BIN_OVERRIDE" ]]; then
  BIN_SRC="$BIN_OVERRIDE"
else
  cargo build --release --locked --target "$TARGET" --bin kaaval
  BIN_SRC="$REPO_ROOT/target/$TARGET/release/kaaval"
fi

if [[ ! -x "$BIN_SRC" ]]; then
  echo "Binary not found or not executable: $BIN_SRC" >&2
  exit 1
fi

DIST_DIR="$REPO_ROOT/dist"
BUNDLE_NAME="kaaval-rpi-${VERSION}-${ARCH_LABEL}"
STAGE_DIR="$DIST_DIR/$BUNDLE_NAME"
OUT_TAR="$DIST_DIR/${BUNDLE_NAME}.tar.gz"

rm -rf "$STAGE_DIR" "$OUT_TAR" "${OUT_TAR}.sha256"
mkdir -p "$STAGE_DIR/helpers"

install -m755 "$BIN_SRC" "$STAGE_DIR/kaaval"
install -m755 "$REPO_ROOT/packaging/raspberry-pi/install-pi.sh" "$STAGE_DIR/install-pi.sh"
install -m755 "$REPO_ROOT/packaging/raspberry-pi/uninstall-pi.sh" "$STAGE_DIR/uninstall-pi.sh"
install -m755 "$REPO_ROOT/packaging/helpers/host-dns.sh" "$STAGE_DIR/helpers/host-dns.sh"
install -m644 "$REPO_ROOT/LICENSE" "$STAGE_DIR/LICENSE"
install -m644 "$REPO_ROOT/docs/THIRD_PARTY_NOTICES.md" "$REPO_ROOT/docs/THIRD_PARTY_LICENSES.txt" "$STAGE_DIR/"
install -m644 "$REPO_ROOT/docs/raspberry-pi.md" "$STAGE_DIR/README-PI.md"

tar -czf "$OUT_TAR" -C "$DIST_DIR" "$BUNDLE_NAME"
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$DIST_DIR" && sha256sum "${BUNDLE_NAME}.tar.gz" > "${BUNDLE_NAME}.tar.gz.sha256")
else
  (cd "$DIST_DIR" && shasum -a 256 "${BUNDLE_NAME}.tar.gz" > "${BUNDLE_NAME}.tar.gz.sha256")
fi
rm -rf "$STAGE_DIR"

echo "Created $OUT_TAR"
cat "${OUT_TAR}.sha256"
