#!/usr/bin/env python3
"""Offline unit tests for scripts/build_defs.py."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_defs  # noqa: E402


class BuildDefsTests(unittest.TestCase):
    def test_filters_deduplicates_includes_eicar_hash_and_computes_sha256(self) -> None:
        h1 = "a" * 64
        h2 = "B" * 64
        raw = "\n".join(["# comment", h1, h1, h2, "not-a-hash", build_defs.EICAR_SHA256])
        extracted = build_defs.extract_sha256_lines(raw)
        self.assertEqual(len(extracted), 4)

        payload, manifest = build_defs.build_kvsig(
            hashes=extracted,
            revision=3,
            updated_iso="2026-12-21T00:00:00Z",
            source_label="synthetic-test",
            max_hashes=10,
        )
        text = payload.decode("utf-8")
        self.assertTrue(text.startswith("KVSIG1\nrevision=3\n"))
        self.assertIn(f"sha256\tKVL-EICAR-TEST\tlow\tEICAR harmless test file\t{build_defs.EICAR_SHA256}", text)
        self.assertEqual(text.count(f"h\t{h1}"), 1)
        self.assertEqual(text.count(f"h\t{h2.lower()}"), 1)
        self.assertEqual(manifest["ruleCount"], 3)
        self.assertEqual(manifest["sha256"], hashlib.sha256(payload).hexdigest())

    def test_excludes_unreviewed_and_retired_hashes_even_when_reviewed(self) -> None:
        keep = "1" * 64
        unreviewed = "2" * 64
        retired_only = "3" * 64
        retired_and_reviewed = "4" * 64

        payload, manifest = build_defs.build_kvsig(
            hashes=[keep, unreviewed, retired_only, retired_and_reviewed],
            revision=4,
            updated_iso="2026-12-21T00:00:00Z",
            source_label="synthetic-review-test",
            reviewed_hashes={keep, retired_and_reviewed},
            retired_hashes={retired_only, retired_and_reviewed},
        )
        text = payload.decode("utf-8")
        self.assertIn(f"h\t{keep}", text)
        self.assertNotIn(f"h\t{unreviewed}", text)
        self.assertNotIn(f"h\t{retired_only}", text)
        self.assertNotIn(f"h\t{retired_and_reviewed}", text)
        self.assertEqual(manifest["ruleCount"], 2)  # EICAR + keep only

    @unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
    def test_signs_manifest_with_ed25519_and_verifies(self) -> None:
        _payload, manifest = build_defs.build_kvsig(
            hashes=["a" * 64],
            revision=5,
            updated_iso="2026-12-22T00:00:00Z",
            source_label="synthetic-sign-test",
            expires_days=7,
        )
        self.assertEqual(manifest["expires"], "2026-12-29T00:00:00Z")
        self.assertEqual(manifest["expiresUnix"], 1798502400)
        signing_bytes = build_defs.manifest_signing_payload(manifest)
        self.assertTrue(signing_bytes.startswith(b"kaaval-defs-v2\n"))
        self.assertIn(b"expires_unix=1798502400\n", signing_bytes)
        with tempfile.TemporaryDirectory(prefix="kaaval-sign-test-") as tmp:
            key = Path(tmp) / "ed25519.pem"
            pub = Path(tmp) / "ed25519.pub"
            msg = Path(tmp) / "msg.txt"
            sig = Path(tmp) / "sig.bin"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub)],
                check=True,
                capture_output=True,
            )
            pubkey_hex, sig_hex = build_defs.sign_manifest_ed25519(manifest, key)
            self.assertEqual(len(pubkey_hex), 64)
            self.assertEqual(len(sig_hex), 128)
            msg.write_bytes(build_defs.manifest_signing_payload(manifest))
            sig.write_bytes(bytes.fromhex(sig_hex))
            subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub), "-rawin", "-in", str(msg), "-sigfile", str(sig)],
                check=True,
                capture_output=True,
            )

    def test_reads_the_keys_built_into_the_app(self) -> None:
        self.assertEqual([len(key) for key in build_defs.app_trusted_keys()], [64])

    def test_release_check_requires_a_matching_unexpired_signature(self) -> None:
        if not shutil.which("openssl"):
            self.skipTest("openssl not available")
        with tempfile.TemporaryDirectory() as tmp:
            db, out, key = (Path(tmp) / n for n in ("db", "manifest", "key.pem"))
            made = subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(key)], capture_output=True
            )
            if made.returncode != 0:
                self.skipTest("openssl lacks Ed25519")
            payload, manifest = build_defs.build_kvsig(
                hashes=["a" * 64],
                revision=7,
                updated_iso="2027-01-01T00:00:00Z",
                source_label="t",
                expires_days=7,
            )
            db.write_bytes(payload)
            expires = manifest["expiresUnix"]

            def problems(now: int = expires - 1, **changes: object) -> list[str]:
                out.write_text(build_defs.json.dumps({**manifest, **changes}), encoding="utf-8")
                return build_defs.verify_release(db, out, now, [manifest.get("ed25519PublicKey", "")])

            self.assertIn("not signed", problems()[0])
            try:
                pub, sig = build_defs.sign_manifest_ed25519(manifest, key)
            except subprocess.CalledProcessError:
                self.skipTest("openssl cannot sign raw Ed25519 input")
            manifest.update(ed25519PublicKey=pub, ed25519Signature=sig)
            self.assertEqual(problems(), [])
            self.assertEqual(
                build_defs.verify_release(db, out, expires - 1),
                ["manifest is signed with a key the app does not trust"],
            )
            self.assertIn("no future expiry", problems(now=expires)[0])
            self.assertIn("signature is invalid", problems(expiresUnix=expires + 1)[0])
            db.write_bytes(payload + b"h\t" + b"b" * 64 + b"\n")
            self.assertIn("sha256", problems()[0])


if __name__ == "__main__":
    unittest.main()
