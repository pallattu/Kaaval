#!/usr/bin/env python3
"""Offline unit tests for scripts/check_feeds.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_feeds  # noqa: E402


class CheckFeedsTests(unittest.TestCase):
    def test_reads_every_pack_from_the_rust_catalog(self) -> None:
        source = check_feeds.CATALOG.read_text(encoding="utf-8")
        packs = check_feeds.parse_catalog(source)
        self.assertEqual(len(packs), source.count("    CuratedPack {\n"))
        self.assertTrue(all(p["url"].startswith("https://") for p in packs))
        self.assertTrue(all(p["available"] for p in packs))
        withdrawn = source.replace("unavailable: None", 'unavailable: Some("closed")', 1)
        flags = [p["available"] for p in check_feeds.parse_catalog(withdrawn)]
        self.assertEqual(flags, [False] + [True] * (len(packs) - 1))

    def test_counts_domains_but_not_error_pages(self) -> None:
        text = "# note\n0.0.0.0 ads.example\nunder_score.example\n0.0.0.0 0.0.0.0\n\n"
        self.assertEqual(check_feeds.count_domains(text), 2)
        self.assertEqual(check_feeds.count_domains("<html>\n<p>410 Gone</p>\n</html>"), 0)


if __name__ == "__main__":
    unittest.main()
