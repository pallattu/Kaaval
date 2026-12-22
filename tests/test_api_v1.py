#!/usr/bin/env python3
"""Offline tests for scripts/api_v1.py (NK-996) and SBOM advisory review (NK-501)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import api_v1  # noqa: E402
import generate_sbom  # noqa: E402


class ApiV1AndSbomTests(unittest.TestCase):
    def test_pagination_has_no_gaps_or_duplicates_and_handles_errors_and_429(self) -> None:
        catalog = {
            "catalogMode": "synthetic-demo",
            "advisories": [
                {
                    "id": f"CVE-9999-000{i}",
                    "aliases": [f"GHSA-demo-000{i}"],
                    "status": "active",
                    "kind": "vulnerability",
                    "ecosystem": "crates.io",
                    "package": f"crate-{i}",
                    "affectedRange": ">=1.0.0,<1.5.0",
                    "affectedVersions": [],
                    "fixedVersion": "1.5.0",
                    "fixAvailable": True,
                    "severity": "high",
                    "updated": f"2026-12-0{i}T00:00:00Z",
                }
                for i in range(1, 6)
            ],
        }

        collected = []
        cursor = None
        pages = 0
        while True:
            status, headers, body = api_v1.query_advisories(catalog, limit=2, cursor=cursor)
            self.assertEqual(status, 200)
            self.assertEqual(headers["X-Kaaval-Schema"], "1.0.0")
            collected.extend(item["id"] for item in body["items"])
            pages += 1
            cursor = body["nextCursor"]
            if cursor is None:
                break
        self.assertEqual(pages, 3)
        self.assertEqual(collected, [f"CVE-9999-000{i}" for i in range(1, 6)])

        # Alias lookup agrees with canonical lookup.
        s1, _, b1 = api_v1.query_advisory_by_id(catalog, "GHSA-demo-0003")
        self.assertEqual(s1, 200)
        self.assertEqual(b1["item"]["id"], "CVE-9999-0003")

        # 404, 400, and 429 envelopes.
        s404, _, b404 = api_v1.query_advisory_by_id(catalog, "CVE-0000-9999")
        self.assertEqual(s404, 404)
        self.assertEqual(b404["error"]["code"], "not_found")
        s400, _, _ = api_v1.query_advisories(catalog, cursor="!!!bad!!!")
        self.assertEqual(s400, 400)
        s429, h429, b429 = api_v1.query_advisories(catalog, remaining_quota=0)
        self.assertEqual(s429, 429)
        self.assertEqual(h429["Retry-After"], "60")
        self.assertEqual(b429["error"]["code"], "rate_limited")

        # Package and change queries.
        sp, _, bp = api_v1.query_packages(catalog, ecosystem="cargo", name="crate-2", version="1.2.0")
        self.assertEqual(sp, 200)
        self.assertEqual([m["id"] for m in bp["matches"]], ["CVE-9999-0002"])
        sp_ok, _, bp_ok = api_v1.query_packages(catalog, ecosystem="cargo", name="crate-2", version="1.5.0")
        self.assertEqual(sp_ok, 200)
        self.assertEqual(bp_ok["matches"], [])

        sc, _, bc = api_v1.query_changes(catalog, since="2026-12-04")
        self.assertEqual(sc, 200)
        self.assertEqual([i["id"] for i in bc["items"]], ["CVE-9999-0004", "CVE-9999-0005"])

    def test_api_snapshot_matches_live_site_catalog(self) -> None:
        site_catalog = json.loads((ROOT / "site" / "data" / "advisories.json").read_text(encoding="utf-8"))
        api_catalog = json.loads((ROOT / "site" / "api" / "v1" / "advisories.json").read_text(encoding="utf-8"))
        self.assertEqual(site_catalog, api_catalog)
        if site_catalog["advisories"]:
            first_id = site_catalog["advisories"][0]["id"]
            status, _, body = api_v1.query_advisory_by_id(api_catalog, first_id)
            self.assertEqual(status, 200)
            self.assertEqual(body["item"], site_catalog["advisories"][0])

    def test_sbom_automated_advisory_review_flags_synthetic_match(self) -> None:
        sbom, disallowed = generate_sbom.build_cyclonedx(
            {
                "packages": [
                    {"name": "demo-crate", "version": "1.2.0", "license": "MIT"},
                    {"name": "bad-lic", "version": "0.1.0", "license": "GPL-3.0-only"},
                ]
            }
        )
        self.assertEqual(len(disallowed), 1)
        catalog = {
            "advisories": [
                {
                    "id": "CVE-9999-5010",
                    "status": "active",
                    "kind": "vulnerability",
                    "ecosystem": "crates.io",
                    "package": "demo-crate",
                    "affectedRange": ">=1.0.0,<1.3.0",
                    "affectedVersions": [],
                    "fixedVersion": "1.3.0",
                }
            ]
        }
        hits = generate_sbom.check_sbom_advisories(sbom, catalog)
        self.assertEqual([h["id"] for h in hits], ["CVE-9999-5010"])

    def test_public_visitor_journey_synthetic_catalog(self) -> None:
        """NK-999: Alias dedupe, KEV vs EPSS, fixed/unaffected version, stale & withdrawn records."""
        import datetime as dt
        import ingest_radar

        now = dt.datetime(2026, 12, 21, 12, 0, 0, tzinfo=dt.timezone.utc)
        catalog = ingest_radar.normalize_records(
            raw_advisories=[
                {
                    "id": "GHSA-visit-1",
                    "aliases": ["CVE-9999-9100"],
                    "source": "ghsa",
                    "ecosystem": "npm",
                    "package": "demo-web",
                    "affectedRange": ">=1.0.0,<1.4.0",
                    "fixedVersion": "1.4.0",
                    "severity_label": "high",
                    "updated": "2026-12-20",
                },
                {
                    "id": "CVE-9999-9100",
                    "aliases": ["GHSA-visit-1"],
                    "source": "nvd",
                    "ecosystem": "npm",
                    "package": "demo-web",
                    "severity_label": "critical",
                    "updated": "2026-12-21",
                },
                {
                    "id": "CVE-9999-9200",
                    "aliases": [],
                    "source": "nvd",
                    "withdrawn": True,
                    "ecosystem": "npm",
                    "package": "demo-web",
                    "updated": "2026-12-19",
                },
            ],
            kev_map={},
            epss_map={"CVE-9999-9100": {"score": 0.65, "percentile": 0.90, "date": "2026-12-15"}},
            source_meta=[
                {"id": "epss", "name": "FIRST EPSS", "lastRefresh": "2026-12-15T00:00:00Z", "url": "https://example.invalid/epss"},
            ],
            now=now,
            catalog_mode="synthetic-demo",
            min_active_count=1,
        )

        # Active total excludes withdrawn and never double-counts merged aliases.
        _, _, active_page = api_v1.query_advisories(catalog, status="active")
        self.assertEqual(active_page["total"], 1)

        # Searching by alias resolves to the single canonical record.
        _, _, by_alias = api_v1.query_advisory_by_id(catalog, "GHSA-visit-1")
        self.assertEqual(by_alias["item"]["id"], "CVE-9999-9100")
        self.assertFalse(by_alias["item"]["kev"])
        self.assertAlmostEqual(by_alias["item"]["epss"]["score"], 0.65)

        # Affected vs unaffected version check.
        _, _, hit = api_v1.query_packages(catalog, ecosystem="npm", name="demo-web", version="1.2.0")
        self.assertEqual([m["id"] for m in hit["matches"]], ["CVE-9999-9100"])
        _, _, miss = api_v1.query_packages(catalog, ecosystem="npm", name="demo-web", version="1.4.0")
        self.assertEqual(miss["matches"], [])

        # Stale source is flagged clearly.
        self.assertEqual(catalog["sources"][0]["status"], "stale")


if __name__ == "__main__":
    unittest.main()
