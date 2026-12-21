#!/usr/bin/env python3
"""Offline unit tests for scripts/build_defs.py."""

from __future__ import annotations

import hashlib
import sys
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


if __name__ == "__main__":
    unittest.main()
