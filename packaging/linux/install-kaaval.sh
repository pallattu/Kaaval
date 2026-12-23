#!/usr/bin/env bash
set -euo pipefail
umask 077

# One-command installer for Kaaval on Raspberry Pi OS (64-bit) and headless Linux (x86_64 / arm64).
# Verifies SHA-256 checksum and optional signature/attestation strictly before requesting sudo.
# Preserves existing /etc/kaaval settings and never alters host or router DNS automatically.

KAAVAL_REPO="${KAAVAL_REPO:-pallattu/Kaaval}"
RELEASES_API="${KAAVAL_RELEASES_API:-https://api.github.com/repos/${KAAVAL_REPO}/releases?per_page=10}"
MODEL_FILE="${KAAVAL_DEVICE_MODEL_FILE:-/proc/device-tree/model}"
SUDO_BIN="${KAAVAL_SUDO:-sudo}"
REQUIRE_SIG="${KAAVAL_REQUIRE_SIGNATURE:-0}"
VERIFY_CMD="${KAAVAL_VERIFY_CMD:-}"
REQUESTED_VERSION=""
REQUESTED_PLATFORM="auto"
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: install-kaaval.sh [options]

Options:
  --version <tag>       Install a specific release tag (for example v0.0.5)
  --platform <mode>     Target platform: auto (default), rpi, or linux
  --require-signature   Fail before sudo if signature or provenance cannot be verified
  --dry-run             Download and verify without running the installer or sudo
  -h, --help            Show this help text

Environment overrides (optional):
  KAAVAL_REPO                 GitHub repository owner/name (default: pallattu/Kaaval)
  KAAVAL_VERIFY_CMD           Custom signature verification command run as: <cmd> <tarball>
  KAAVAL_REQUIRE_SIGNATURE    Set to 1 to behave like --require-signature
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      if [[ $# -lt 2 ]]; then
        echo "Error: --version requires a release tag." >&2
        exit 2
      fi
      REQUESTED_VERSION="$2"
      shift 2
      ;;
    --platform)
      if [[ $# -lt 2 ]]; then
        echo "Error: --platform requires auto, rpi, or linux." >&2
        exit 2
      fi
      REQUESTED_PLATFORM="$2"
      shift 2
      ;;
    --require-signature)
      REQUIRE_SIG=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown option '$1'." >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$REQUESTED_PLATFORM" in
  auto|rpi|linux) ;;
  *)
    echo "Error: invalid --platform '$REQUESTED_PLATFORM'. Expected auto, rpi, or linux." >&2
    exit 2
    ;;
esac

OS_NAME="$(uname -s)"
if [[ "$OS_NAME" != "Linux" ]]; then
  echo "Unsupported operating system: ${OS_NAME}." >&2
  echo "This script installs Kaaval on Raspberry Pi OS (64-bit) and headless Linux." >&2
  echo "Download macOS, Windows, or desktop installers at https://kaaval.pallattu.dev/downloads/" >&2
  exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  aarch64|arm64) ARCH_LABEL="arm64" ;;
  x86_64|amd64) ARCH_LABEL="x86_64" ;;
  *)
    echo "Unsupported architecture: ${ARCH_RAW}." >&2
    echo "Supported targets are 64-bit ARM (aarch64/arm64) and 64-bit Intel/AMD (x86_64/amd64)." >&2
    echo "See https://kaaval.pallattu.dev/downloads/ for details." >&2
    exit 1
    ;;
esac

PLATFORM="$REQUESTED_PLATFORM"
if [[ "$PLATFORM" == "auto" ]]; then
  if [[ "$ARCH_LABEL" == "arm64" && -r "$MODEL_FILE" ]] && grep -qi "raspberry pi" "$MODEL_FILE"; then
    PLATFORM="rpi"
  else
    PLATFORM="linux"
  fi
fi

if [[ "$PLATFORM" == "rpi" && "$ARCH_LABEL" != "arm64" ]]; then
  echo "Error: Raspberry Pi bundles require 64-bit ARM (aarch64), detected ${ARCH_RAW}." >&2
  echo "Use --platform linux for x86_64 headless Linux hosts." >&2
  exit 1
fi

fetch_stdout() {
  local url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -H "Accept: application/vnd.github+json" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- --header="Accept: application/vnd.github+json" "$url"
  else
    echo "Error: curl or wget is required to download Kaaval releases." >&2
    exit 1
  fi
}

download_file() {
  local url="$1"
  local dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "Error: curl or wget is required to download Kaaval releases." >&2
    exit 1
  fi
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print tolower($1)}'
  else
    echo "Error: sha256sum or shasum is required to verify the download checksum." >&2
    exit 1
  fi
}

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "Detecting platform: Linux ${ARCH_LABEL} (mode: ${PLATFORM})"
echo "Checking published releases for ${KAAVAL_REPO}..."

META_JSON="$TMP_DIR/releases.json"
if ! fetch_stdout "$RELEASES_API" > "$META_JSON"; then
  echo "Error: failed to fetch release metadata from ${RELEASES_API}." >&2
  exit 1
fi

resolve_release_with_python() {
  python3 - "$META_JSON" "$PLATFORM" "$ARCH_LABEL" "$REQUESTED_VERSION" <<'PY'
import json
import re
import sys

meta_path, platform, arch, req_ver = sys.argv[1:5]
data = json.load(open(meta_path, encoding="utf-8"))
if isinstance(data, dict):
    releases = [data]
else:
    releases = list(data)

if platform == "rpi":
    pat = re.compile(r"^kaaval-rpi-[0-9A-Za-z._-]+-arm64\.tar\.gz$")
else:
    pat = re.compile(rf"^kaaval-linux-{re.escape(arch)}\.tar\.gz$")

for rel in releases:
    if rel.get("draft"):
        continue
    tag = str(rel.get("tag_name") or "")
    if req_ver and tag != req_ver:
        continue
    assets = {str(a.get("name") or ""): str(a.get("browser_download_url") or "") for a in (rel.get("assets") or [])}
    matches = sorted(name for name in assets if pat.match(name))
    for name in matches:
        sha_name = name + ".sha256"
        if sha_name in assets and assets[name] and assets[sha_name]:
            sig_name = ""
            sig_url = ""
            for ext in (".asc", ".sig"):
                cand = name + ext
                if cand in assets and assets[cand]:
                    sig_name = cand
                    sig_url = assets[cand]
                    break
            print(f"{tag}\t{name}\t{assets[name]}\t{assets[sha_name]}\t{sig_name}\t{sig_url}")
            sys.exit(0)

sys.exit(1)
PY
}

resolve_release_with_awk() {
  awk -v platform="$PLATFORM" -v arch="$ARCH_LABEL" -v req_ver="$REQUESTED_VERSION" '
  function match_bundle(name) {
    if (platform == "rpi") {
      return name ~ /^kaaval-rpi-[0-9A-Za-z._-]+-arm64\.tar\.gz$/
    }
    return name == ("kaaval-linux-" arch ".tar.gz")
  }
  {
    line = $0
    if (line ~ /"tag_name"[[:space:]]*:/) {
      sub(/.*"tag_name"[[:space:]]*:[[:space:]]*"/, "", line)
      sub(/".*/, "", line)
      tag = line
    } else if (line ~ /"name"[[:space:]]*:/) {
      sub(/.*"name"[[:space:]]*:[[:space:]]*"/, "", line)
      sub(/".*/, "", line)
      last_name = line
    } else if (line ~ /"browser_download_url"[[:space:]]*:/) {
      sub(/.*"browser_download_url"[[:space:]]*:[[:space:]]*"/, "", line)
      sub(/".*/, "", line)
      if (last_name != "") {
        urls[tag SUBSEP last_name] = line
        if (match_bundle(last_name) && (req_ver == "" || tag == req_ver)) {
          bundle_key = tag SUBSEP last_name
          if (!seen[bundle_key]++) {
            order[++count] = bundle_key
          }
        }
      }
    }
  }
  END {
    for (i = 1; i <= count; i++) {
      split(order[i], parts, SUBSEP)
      t = parts[1]
      n = parts[2]
      u = urls[t SUBSEP n]
      su = urls[t SUBSEP n ".sha256"]
      if (u != "" && su != "") {
        sn = ""
        sigu = ""
        if (urls[t SUBSEP n ".asc"] != "") {
          sn = n ".asc"
          sigu = urls[t SUBSEP n ".asc"]
        } else if (urls[t SUBSEP n ".sig"] != "") {
          sn = n ".sig"
          sigu = urls[t SUBSEP n ".sig"]
        }
        printf "%s\t%s\t%s\t%s\t%s\t%s\n", t, n, u, su, sn, sigu
        exit 0
      }
    }
    exit 1
  }' "$META_JSON"
}

RESOLVED=""
if command -v python3 >/dev/null 2>&1; then
  RESOLVED="$(resolve_release_with_python || true)"
else
  RESOLVED="$(resolve_release_with_awk || true)"
fi

if [[ -z "$RESOLVED" ]]; then
  echo "Error: no compatible published release asset (bundle + .sha256) found for Linux ${ARCH_LABEL} (${PLATFORM})." >&2
  if [[ -n "$REQUESTED_VERSION" ]]; then
    echo "Requested version: ${REQUESTED_VERSION}" >&2
  fi
  echo "Check available assets at https://github.com/${KAAVAL_REPO}/releases" >&2
  exit 1
fi

IFS=$'\t' read -r REL_TAG ASSET_NAME ASSET_URL SHA_URL SIG_NAME SIG_URL <<< "$RESOLVED"

TARBALL="$TMP_DIR/$ASSET_NAME"
SHA_FILE="$TMP_DIR/${ASSET_NAME}.sha256"

echo "Downloading ${ASSET_NAME} (${REL_TAG})..."
download_file "$ASSET_URL" "$TARBALL"
download_file "$SHA_URL" "$SHA_FILE"

echo "Verifying SHA-256 checksum..."
EXPECTED_LINE="$(awk 'NF >= 2 { print $1, $2 }' "$SHA_FILE" | head -n 1)"
EXPECTED_HEX="$(awk '{ print tolower($1) }' <<< "$EXPECTED_LINE")"
EXPECTED_FILE="$(awk '{ sub(/^\*/, "", $2); print $2 }' <<< "$EXPECTED_LINE")"

if [[ ! "$EXPECTED_HEX" =~ ^[0-9a-f]{64}$ ]]; then
  echo "Error: checksum file ${ASSET_NAME}.sha256 is malformed." >&2
  exit 1
fi

EXPECTED_BASE="$(basename "$EXPECTED_FILE")"
if [[ "$EXPECTED_BASE" != "$ASSET_NAME" ]]; then
  echo "Error: checksum file target '${EXPECTED_BASE}' does not match '${ASSET_NAME}'." >&2
  exit 1
fi

ACTUAL_HEX="$(compute_sha256 "$TARBALL")"
if [[ "$ACTUAL_HEX" != "$EXPECTED_HEX" ]]; then
  echo "Error: SHA-256 checksum mismatch for ${ASSET_NAME}." >&2
  echo "  Expected: ${EXPECTED_HEX}" >&2
  echo "  Actual:   ${ACTUAL_HEX}" >&2
  echo "Aborting before installation." >&2
  exit 1
fi
echo "SHA-256 checksum verified: ${ACTUAL_HEX}"

SIG_VERIFIED=0
if [[ -n "$VERIFY_CMD" ]]; then
  echo "Verifying signature using KAAVAL_VERIFY_CMD..."
  if ! sh -c "$VERIFY_CMD \"\$1\"" _ "$TARBALL"; then
    echo "Error: signature verification failed. Aborting before installation." >&2
    exit 1
  fi
  SIG_VERIFIED=1
  echo "Signature verified."
elif [[ -n "${SIG_NAME:-}" && -n "${SIG_URL:-}" ]] && command -v gpg >/dev/null 2>&1; then
  SIG_FILE="$TMP_DIR/$SIG_NAME"
  echo "Downloading and verifying signature ${SIG_NAME}..."
  download_file "$SIG_URL" "$SIG_FILE"
  if ! gpg --verify "$SIG_FILE" "$TARBALL"; then
    echo "Error: GPG signature verification failed. Aborting before installation." >&2
    exit 1
  fi
  SIG_VERIFIED=1
  echo "GPG signature verified."
elif command -v gh >/dev/null 2>&1; then
  echo "Verifying SLSA build provenance with gh attestation verify..."
  if ! gh attestation verify "$TARBALL" --repo "$KAAVAL_REPO"; then
    echo "Error: build provenance verification failed. Aborting before installation." >&2
    exit 1
  fi
  SIG_VERIFIED=1
  echo "Build provenance verified."
fi

if [[ "$SIG_VERIFIED" -eq 0 ]]; then
  if [[ "$REQUIRE_SIG" -eq 1 ]]; then
    echo "Error: signature/provenance verification was required, but no verifier (gh, gpg with signature asset, or KAAVAL_VERIFY_CMD) succeeded." >&2
    echo "Install GitHub CLI (gh) to verify SLSA provenance, or retry without --require-signature after inspecting the release checksum." >&2
    exit 1
  fi
  echo "Note: SHA-256 verified. Build provenance check was skipped because gh is not installed."
fi

echo "Validating archive paths..."
while IFS= read -r entry; do
  if [[ "$entry" == /* || "$entry" == *".."* ]]; then
    echo "Error: refusing archive containing unsafe path entry: ${entry}" >&2
    exit 1
  fi
done < <(tar -tzf "$TARBALL")

EXTRACT_DIR="$TMP_DIR/extracted"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$TARBALL" -C "$EXTRACT_DIR"

INSTALLER="$(find "$EXTRACT_DIR" -maxdepth 2 -type f \( -name 'install-pi.sh' -o -name 'install-systemd.sh' \) | head -n 1 || true)"
if [[ -z "$INSTALLER" ]]; then
  echo "Error: bundle ${ASSET_NAME} does not contain install-pi.sh or install-systemd.sh." >&2
  exit 1
fi
chmod +x "$INSTALLER"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "Dry run complete for ${ASSET_NAME} (${REL_TAG}). Skipping elevation and installation."
  exit 0
fi

echo "Installing Kaaval (${REL_TAG})..."
if [[ "${EUID}" -eq 0 ]]; then
  bash "$INSTALLER"
else
  if [[ -n "${KAAVAL_SYS_ROOT:-}" ]]; then
    "$SUDO_BIN" env "KAAVAL_SYS_ROOT=${KAAVAL_SYS_ROOT}" bash "$INSTALLER"
  else
    "$SUDO_BIN" bash "$INSTALLER"
  fi
fi
