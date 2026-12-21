#!/usr/bin/env python3
"""Offline tests for scripts/build_briefing.py (NK-994)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_briefing  # noqa: E402


class BriefingTests(unittest.TestCase):
    def test_deduplicates_filters_urgent_and_respects_watchlist(self) -> None:
        catalog = {
            "generatedAt": "2026-12-20T20:00:00Z",
            "advisories": [
                {
                    "id": "CVE-9999-1001",
                    "status": "active",
                    "title": "Spring Gateway Auth Bypass",
                    "technology": "spring",
                    "package": "demo-spring-gateway",
                    "vendor": "Demo",
                    "severity": "critical",
                    "kev": True,
                    "fixedVersion": "3.2.7",
                },
                {
                    "id": "CVE-9999-1002",
                    "status": "active",
                    "title": "React Fetch Issue",
                    "technology": "react",
                    "package": "example-react-fetch",
                    "vendor": "Demo",
                    "severity": "medium",
                    "kev": False,
                    "fixedVersion": "1.6.3",
                },
                {
                    "id": "CVE-9999-1005",
                    "status": "withdrawn",
                    "title": "Withdrawn Spring Record",
                    "technology": "spring",
                    "package": "demo-spring-gateway",
                    "vendor": "Demo",
                    "severity": "high",
                    "kev": False,
                    "fixedVersion": None,
                },
            ],
        }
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

    def test_subscription_opt_in_frequency_dedupe_unsubscribe_and_delete(self) -> None:
        catalog = {
            "advisories": [
                {
                    "id": "CVE-9999-2001",
                    "status": "active",
                    "title": "Critical Alert",
                    "technology": "spring",
                    "package": "spring-boot",
                    "severity": "critical",
                    "kev": True,
                    "fixedVersion": "3.2.8",
                },
                {
                    "id": "CVE-9999-2002",
                    "status": "active",
                    "title": "Medium Alert",
                    "technology": "spring",
                    "package": "spring-boot",
                    "severity": "medium",
                    "kev": False,
                    "fixedVersion": "3.2.9",
                },
            ]
        }
        sent: list[tuple[str, dict]] = []
        store = build_briefing.SubscriptionStore()
        store.subscribe("alice", frequency="daily", urgent_only=False, watchlist=[{"name": "spring"}])
        store.subscribe("bob", frequency="weekly", urgent_only=True, watchlist=[{"name": "spring"}])

        # First delivery sends both items to alice, urgent only to bob.
        self.assertEqual(store.deliver_all(catalog=catalog, sender=lambda sid, d: sent.append((sid, d))), 2)
        by_user = dict(sent)
        self.assertEqual(by_user["alice"]["itemCount"], 2)
        self.assertEqual(by_user["alice"]["frequency"], "daily")
        self.assertEqual([i["id"] for i in by_user["bob"]["items"]], ["CVE-9999-2001"])
        self.assertEqual(by_user["bob"]["frequency"], "weekly")

        # Second delivery suppresses duplicates.
        sent.clear()
        self.assertEqual(store.deliver_all(catalog=catalog, sender=lambda sid, d: sent.append((sid, d))), 0)

        # Frequency update + new advisory -> unsubscribing stops delivery, deletion removes record.
        catalog["advisories"].append(
            {
                "id": "CVE-9999-2003",
                "status": "active",
                "title": "New Critical",
                "technology": "spring",
                "package": "spring-boot",
                "severity": "critical",
                "kev": True,
                "fixedVersion": "3.3.0",
            }
        )
        self.assertTrue(store.update_preferences("alice", frequency="hourly"))
        self.assertTrue(store.unsubscribe("bob"))
        sent.clear()
        self.assertEqual(store.deliver_all(catalog=catalog, sender=lambda sid, d: sent.append((sid, d))), 1)
        self.assertEqual(sent[0][0], "alice")
        self.assertEqual(sent[0][1]["frequency"], "hourly")

        self.assertTrue(store.delete("bob"))
        self.assertIsNone(store.get("bob"))


if __name__ == "__main__":
    unittest.main()
