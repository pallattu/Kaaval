#!/usr/bin/env python3
"""Offline tests for scripts/build_briefing.py (NK-994)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_briefing  # noqa: E402


class BriefingTests(unittest.TestCase):
    def test_deduplicates_filters_urgent_and_respects_watchlist(self) -> None:
        catalog = json.loads((ROOT / "site" / "data" / "advisories.json").read_text(encoding="utf-8"))
        wl = [{"name": "spring"}, {"name": "react"}]

        first = build_briefing.build_briefing(catalog=catalog, watchlist=wl, seen_ids=set())
        ids = {i["id"] for i in first["items"]}
        self.assertIn("CVE-9999-1001", ids)
        self.assertIn("CVE-9999-1002", ids)
        self.assertNotIn("CVE-9999-1005", ids)  # withdrawn excluded

        # Re-running with seen_ids deduplicates everything.
        second = build_briefing.build_briefing(
            catalog=catalog, watchlist=wl, seen_ids=set(first["newSeenIds"])
        )
        self.assertEqual(second["itemCount"], 0)

        # Urgent-only returns only KEV/critical entries.
        urgent = build_briefing.build_briefing(
            catalog=catalog, watchlist=wl, seen_ids=set(), urgent_only=True
        )
        self.assertEqual([i["id"] for i in urgent["items"]], ["CVE-9999-1001"])


if __name__ == "__main__":
    unittest.main()
