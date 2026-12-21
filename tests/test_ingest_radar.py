#!/usr/bin/env python3
"""Offline unit tests for scripts/ingest_radar.py (NK-984)."""

from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import ingest_radar  # noqa: E402


class IngestRadarTests(unittest.TestCase):
    def test_merges_aliases_separates_kev_and_epss_and_flags_disagreements(self) -> None:
        now = dt.datetime(2026, 12, 20, 20, 0, 0, tzinfo=dt.timezone.utc)
        kev_map, _ = ingest_radar.parse_kev(
            {
                "dateReleased": "2026-12-20T18:00:00Z",
                "vulnerabilities": [
                    {"cveID": "CVE-9999-0100", "dateAdded": "2026-12-19", "vendorProject": "DemoCorp"}
                ],
            }
        )
        epss_map, epss_date = ingest_radar.parse_epss_csv(
            "#model_version:v2025,score_date:2026-12-17T00:00:00+0000\n"
            "cve,epss,percentile\n"
            "CVE-9999-0100,0.88,0.99\n"
            "CVE-9999-0200,0.75,0.95\n"
        )
        self.assertEqual(epss_date, "2026-12-17")

        catalog = ingest_radar.normalize_records(
            raw_advisories=[
                {
                    "id": "GHSA-demo-0100",
                    "aliases": ["CVE-9999-0100", "OSV-DEMO-0100"],
                    "source": "ghsa",
                    "severity_label": "high",
                    "cvss": 8.1,
                    "package": "demo-pkg",
                    "fixedVersion": "2.0.1",
                    "updated": "2026-12-19",
                },
                {
                    "id": "CVE-9999-0100",
                    "aliases": ["GHSA-demo-0100"],
                    "source": "nvd",
                    "severity_label": "critical",
                    "cvss": 9.8,
                    "package": "demo-pkg",
                    "updated": "2026-12-20",
                },
                {
                    "id": "CVE-9999-0200",
                    "aliases": [],
                    "source": "nvd",
                    "severity_label": "high",
                    "package": "predict-only-pkg",
                    "updated": "2026-12-18",
                },
                {
                    "id": "MAL-9999-0300",
                    "aliases": ["OSV-MAL-0300"],
                    "source": "openssf-mal",
                    "package": "evil-demo",
                    "updated": "2026-12-20",
                },
                {
                    "id": "CVE-9999-0400",
                    "aliases": [],
                    "source": "osv",
                    "withdrawn": True,
                    "package": "retracted-pkg",
                    "updated": "2026-12-15",
                },
            ],
            kev_map=kev_map,
            epss_map=epss_map,
            source_meta=[
                {"id": "kev", "name": "CISA KEV", "lastRefresh": "2026-12-20T18:00:00Z", "url": "https://example.invalid/kev"},
                {"id": "epss", "name": "FIRST EPSS", "lastRefresh": "2026-12-17T00:00:00Z", "url": "https://example.invalid/epss"},
            ],
            now=now,
            catalog_mode="synthetic-demo",
            min_active_count=1,
        )

        by_id = {a["id"]: a for a in catalog["advisories"]}
        self.assertEqual(len(by_id), 4)  # GHSA + CVE merged into one record
        merged = by_id["CVE-9999-0100"]
        self.assertEqual(merged["aliases"], ["CVE-9999-0100", "GHSA-demo-0100", "OSV-DEMO-0100"])
        self.assertTrue(merged["kev"])
        self.assertAlmostEqual(merged["epss"]["score"], 0.88)
        self.assertEqual(merged["severity"], "critical")
        self.assertIn("differ", merged["disagreements"])

        # High EPSS prediction must never be flagged as KEV exploitation.
        pred = by_id["CVE-9999-0200"]
        self.assertFalse(pred["kev"])
        self.assertAlmostEqual(pred["epss"]["score"], 0.75)

        # Malicious package stays distinct from CVEs.
        self.assertEqual(by_id["MAL-9999-0300"]["kind"], "malicious_package")

        # Withdrawn record kept with status=withdrawn and kev=False.
        self.assertEqual(by_id["CVE-9999-0400"]["status"], "withdrawn")
        self.assertFalse(by_id["CVE-9999-0400"]["kev"])

        # Stale source detection (>48h for EPSS).
        sources = {s["id"]: s for s in catalog["sources"]}
        self.assertEqual(sources["kev"]["status"], "ok")
        self.assertEqual(sources["epss"]["status"], "stale")

    def test_refuses_truncated_catalog_and_writes_atomically(self) -> None:
        now = dt.datetime(2026, 12, 20, 20, 0, 0, tzinfo=dt.timezone.utc)
        with self.assertRaises(ValueError):
            ingest_radar.normalize_records(
                raw_advisories=[],
                kev_map={},
                epss_map={},
                source_meta=[],
                now=now,
                min_active_count=1,
            )

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "advisories.json"
            digest = ingest_radar.write_atomic(out, {"ok": True})
            self.assertEqual(len(digest), 64)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8")), {"ok": True})


if __name__ == "__main__":
    unittest.main()
