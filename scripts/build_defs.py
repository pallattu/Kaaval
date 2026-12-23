#!/usr/bin/env python3
"""Build a verified KVSIG1 SHA-256 malware definition file and manifest.

Uses Python stdlib only (zero third-party dependencies, per NK-962).
Sources:
  - MIT-licensed romainmarcoux/malicious-hash public SHA-256 list
  - Standard harmless EICAR test file SHA-256 (stored as hash only, never test bytes)
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_URLS = [
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt",
]


def extract_sha256_lines(text: str) -> list[str]:
    out: list[str] = []
    for raw in text.splitlines():
        line = raw.strip().lower()
        if not line or line.startswith("#"):
            continue
        if HEX64_RE.match(line):
            out.append(line)
    return out


def build_kvsig(
    *,
    hashes: list[str],
    revision: int,
    updated_iso: str,
    source_label: str,
    max_hashes: int = 50_000,
    reviewed_hashes: set[str] | None = None,
    retired_hashes: set[str] | None = None,
    expires_days: int | None = None,
) -> tuple[bytes, dict]:
    retired_norm = {h.strip().lower() for h in (retired_hashes or set()) if HEX64_RE.match(h.strip().lower())}
    reviewed_norm = (
        {h.strip().lower() for h in reviewed_hashes if HEX64_RE.match(h.strip().lower())}
        if reviewed_hashes is not None
        else None
    )
    unique = sorted(
        {
            h.strip().lower()
            for h in hashes
            if HEX64_RE.match(h.strip().lower())
        }
    )
    unique = [
        h
        for h in unique
        if h not in retired_norm and (reviewed_norm is None or h in reviewed_norm)
    ]
    if EICAR_SHA256 in unique:
        unique.remove(EICAR_SHA256)
    selected = unique[:max_hashes]

    lines = [
        "KVSIG1",
        f"revision={revision}",
        f"updated={updated_iso}",
        f"source={source_label}",
        f"sha256\tKVL-EICAR-TEST\tlow\tEICAR harmless test file\t{EICAR_SHA256}",
    ]
    for h in selected:
        lines.append(f"h\t{h}")
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    manifest = {
        "format": "KVSIG1",
        "revision": revision,
        "updated": updated_iso,
        "sha256": digest,
        "byteLength": len(payload),
        "ruleCount": 1 + len(selected),
        "source": source_label,
        "license": "MIT",
        "url": "https://kaaval.pallattu.dev/data/kaaval.kvsig",
    }
    if expires_days is not None and expires_days > 0:
        base_dt = dt.datetime.fromisoformat(updated_iso.replace("Z", "+00:00"))
        exp_dt = base_dt + dt.timedelta(days=expires_days)
        manifest["expires"] = exp_dt.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        manifest["expiresUnix"] = int(exp_dt.timestamp())
    return payload, manifest


def manifest_signing_payload(manifest: dict) -> bytes:
    """Canonical payload matching kaaval_updater::UpdateManifest::signing_payload."""
    exp_unix = manifest.get("expiresUnix")
    if exp_unix is not None:
        return (
            f"kaaval-defs-v2\nformat={manifest['format']}\nrevision={manifest['revision']}\n"
            f"sha256={manifest['sha256'].strip().lower()}\nexpires_unix={int(exp_unix)}\n"
        ).encode("utf-8")
    return (
        f"kaaval-defs-v1\nformat={manifest['format']}\nrevision={manifest['revision']}\n"
        f"sha256={manifest['sha256'].strip().lower()}\n"
    ).encode("utf-8")


def sign_manifest_ed25519(manifest: dict, key_pem_path: Path) -> tuple[str, str]:
    """Sign a manifest with an Ed25519 PEM private key via OpenSSL CLI.

    Returns (pubkey_hex, signature_hex) matching RFC 8032 raw byte encodings.
    """
    payload = manifest_signing_payload(manifest)
    with tempfile.TemporaryDirectory(prefix="kaaval-sign-") as tmp:
        msg_path = Path(tmp) / "payload.txt"
        sig_path = Path(tmp) / "sig.bin"
        msg_path.write_bytes(payload)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(key_pem_path), "-rawin", "-in", str(msg_path), "-out", str(sig_path)],
            check=True,
            capture_output=True,
        )
        sig_bytes = sig_path.read_bytes()
        if len(sig_bytes) != 64:
            raise RuntimeError(f"Expected 64-byte Ed25519 signature, got {len(sig_bytes)}")
        pub_der = subprocess.run(
            ["openssl", "pkey", "-in", str(key_pem_path), "-pubout", "-outform", "DER"],
            check=True,
            capture_output=True,
        ).stdout
        if len(pub_der) < 32:
            raise RuntimeError(f"Unexpected Ed25519 public key DER length: {len(pub_der)}")
        pub_bytes = pub_der[-32:]
    return pub_bytes.hex(), sig_bytes.hex()


def write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build KVSIG1 malware hash database.")
    parser.add_argument("--input", type=Path, action="append", help="Offline text file of SHA-256 hashes.")
    parser.add_argument("--live", action="store_true", help="Fetch MIT-licensed public SHA-256 hash lists.")
    parser.add_argument("--revision", type=int, default=1, help="Monotonic database revision number.")
    parser.add_argument("--max-hashes", type=int, default=50_000, help="Maximum feed hashes to embed.")
    parser.add_argument("--reviewed", type=Path, help="Optional allowlist file of reviewed SHA-256 hashes (NK-965).")
    parser.add_argument("--retired", type=Path, help="Optional file of retired/false-positive SHA-256 hashes (NK-965).")
    parser.add_argument("--out-db", type=Path, required=True, help="Output KVSIG1 file path.")
    parser.add_argument("--out-manifest", type=Path, required=True, help="Output JSON manifest path.")
    parser.add_argument("--signing-key", type=Path, help="Optional Ed25519 PEM private key to sign the manifest (NK-952).")
    parser.add_argument("--expires-days", type=int, default=7, help="Days until signed manifest expires (anti-freeze, NK-1043).")
    parser.add_argument("--now", default=None, help="Explicit UTC ISO-8601 timestamp.")
    args = parser.parse_args()

    now_iso = args.now or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    hashes: list[str] = []

    if args.input:
        for path in args.input:
            hashes.extend(extract_sha256_lines(path.read_text(encoding="utf-8", errors="ignore")))
        source_label = "offline-fixture"
    elif args.live:
        for url in DEFAULT_URLS:
            req = urllib.request.Request(url, headers={"User-Agent": "Kaaval-Defs-Builder/0.1"})
            with urllib.request.urlopen(req, timeout=25) as resp:  # nosec B310
                text = resp.read().decode("utf-8", errors="ignore")
            hashes.extend(extract_sha256_lines(text))
        if len(hashes) < 1000:
            print(f"Refusing unexpectedly small hash list: {len(hashes)}", file=sys.stderr)
            return 1
        source_label = "romainmarcoux/malicious-hash (MIT) + EICAR test hash"
    else:
        parser.error("Pass --input <file> or --live")

    reviewed_set = (
        set(extract_sha256_lines(args.reviewed.read_text(encoding="utf-8", errors="ignore")))
        if args.reviewed
        else None
    )
    retired_set = (
        set(extract_sha256_lines(args.retired.read_text(encoding="utf-8", errors="ignore")))
        if args.retired
        else None
    )
    payload, manifest = build_kvsig(
        hashes=hashes,
        revision=args.revision,
        updated_iso=now_iso,
        source_label=source_label,
        max_hashes=args.max_hashes,
        reviewed_hashes=reviewed_set,
        retired_hashes=retired_set,
        expires_days=args.expires_days,
    )
    if args.signing_key:
        pubkey_hex, sig_hex = sign_manifest_ed25519(manifest, args.signing_key)
        manifest["ed25519PublicKey"] = pubkey_hex
        manifest["ed25519Signature"] = sig_hex
    write_atomic(args.out_db, payload)
    write_atomic(args.out_manifest, (json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
    print(
        f"Wrote {manifest['ruleCount']} rules ({manifest['byteLength']} bytes) to {args.out_db} "
        f"(rev={manifest['revision']}, sha256={manifest['sha256']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
