#!/usr/bin/env bash
set -euo pipefail

# Build an Ubuntu/Debian .deb package containing the Rust binary, systemd unit,
# host DNS helper, and thin WebKitGTK desktop launcher (NK-901, NK-921).

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="$(grep '^version' "$REPO_ROOT/Cargo.toml" | head -n1 | sed -E 's/.*"([^"]+)".*/\1/')"
ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
BIN_PATH="${1:-$REPO_ROOT/target/release/netkaaval}"

if [[ ! -x "$BIN_PATH" ]]; then
  echo "Binary not found at $BIN_PATH. Build it with: cargo build --release --locked --bin netkaaval" >&2
  exit 1
fi

DIST_DIR="$REPO_ROOT/dist"
PKG_DIR="$DIST_DIR/netkaaval_${VERSION}_${ARCH}"
OUT_DEB="$DIST_DIR/netkaaval_${VERSION}_${ARCH}.deb"

rm -rf "$PKG_DIR" "$OUT_DEB"
mkdir -p \
  "$PKG_DIR/DEBIAN" \
  "$PKG_DIR/usr/local/bin" \
  "$PKG_DIR/usr/local/share/netkaaval" \
  "$PKG_DIR/usr/local/share/applications" \
  "$PKG_DIR/lib/systemd/system"

install -m755 "$BIN_PATH" "$PKG_DIR/usr/local/bin/netkaaval"
ln -sf netkaaval "$PKG_DIR/usr/local/bin/kaaval"
install -m755 "$REPO_ROOT/packaging/helpers/host-dns.sh" "$PKG_DIR/usr/local/share/netkaaval/host-dns.sh"
install -m755 "$REPO_ROOT/apps/linux/netkaaval-desktop.py" "$PKG_DIR/usr/local/share/netkaaval/netkaaval-desktop.py"
install -m644 "$REPO_ROOT/apps/linux/netkaaval.desktop" "$PKG_DIR/usr/local/share/applications/netkaaval.desktop"
if [[ -f "$REPO_ROOT/packaging/systemd/netkaaval.service" ]]; then
  install -m644 "$REPO_ROOT/packaging/systemd/netkaaval.service" "$PKG_DIR/lib/systemd/system/netkaaval.service"
fi

cat > "$PKG_DIR/DEBIAN/control" <<EOF
Package: netkaaval
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Depends: python3, python3-gi, gir1.2-webkit2gtk-4.1
Maintainer: NetKaaval contributors
Description: Local-first household DNS filtering and desktop controls
 Keeps policy decisions, device rules, and threat protection on your own hardware.
EOF

cat > "$PKG_DIR/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1 && [ -f /lib/systemd/system/netkaaval.service ]; then
  systemctl daemon-reload || true
  # Restart only if already running (preserves user settings and avoids duplicate instances).
  systemctl try-restart netkaaval >/dev/null 2>&1 || true
fi
EOF
chmod 755 "$PKG_DIR/DEBIAN/postinst"

cat > "$PKG_DIR/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
# On full package removal only, stop the service (keep running smoothly during upgrades).
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl stop netkaaval >/dev/null 2>&1 || true
fi
EOF
chmod 755 "$PKG_DIR/DEBIAN/prerm"

if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --build --root-owner-group "$PKG_DIR" "$OUT_DEB"
  sha256sum "$OUT_DEB" > "${OUT_DEB}.sha256"
  echo "Created $OUT_DEB"
else
  echo "dpkg-deb not installed on this host; staged package tree at $PKG_DIR"
fi
