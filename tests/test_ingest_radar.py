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

        # Malicious package stays distinct from CVEs and unrated severity stays unknown (NK-985).
        self.assertEqual(by_id["MAL-9999-0300"]["kind"], "malicious_package")
        self.assertEqual(by_id["MAL-9999-0300"]["severity"], "unknown")
        self.assertFalse(by_id["MAL-9999-0300"]["kev"])

        # Withdrawn record kept with status=withdrawn and kev=False.
        self.assertEqual(by_id["CVE-9999-0400"]["status"], "withdrawn")
        self.assertFalse(by_id["CVE-9999-0400"]["kev"])

        # Stale source detection (>48h for EPSS).
        sources = {s["id"]: s for s in catalog["sources"]}
        self.assertEqual(sources["kev"]["status"], "ok")
        self.assertEqual(sources["epss"]["status"], "stale")

        # NK-984 & NK-988: Source revisions, missing guidance label, and withdrawal correction history.
        self.assertEqual(merged["sourceRevisions"], {"ghsa": "2026-12-19", "nvd": "2026-12-20"})
        self.assertIn("No interim mitigation", pred["interimMitigation"])
        self.assertEqual(by_id["CVE-9999-0400"]["corrections"][0]["kind"], "withdrawal")

    def test_merges_affected_ranges_versions_fixes_and_revisions_across_aliases(self) -> None:
        now = dt.datetime(2026, 12, 20, 20, 0, 0, tzinfo=dt.timezone.utc)
        catalog = ingest_radar.normalize_records(
            raw_advisories=[
                {
                    "id": "GHSA-merge-0001",
                    "aliases": ["CVE-9999-7777"],
                    "source": "ghsa",
                    "affectedRange": ">=1.0.0,<1.2.0",
                    "affectedVersions": ["1.0.0", "1.1.0"],
                    "fixedVersion": "1.2.0",
                    "sourceLinks": [{"label": "GHSA", "url": "https://example.invalid/ghsa"}],
                    "updated": "2026-12-18",
                },
                {
                    "id": "CVE-9999-7777",
                    "aliases": ["GHSA-merge-0001"],
                    "source": "nvd",
                    "affectedRange": ">=2.0.0,<2.0.3",
                    "affectedVersions": ["2.0.0", "2.0.2"],
                    "fixedVersion": "2.0.3",
                    "interimMitigation": "Disable legacy endpoint until patched.",
                    "sourceLinks": [{"label": "NVD", "url": "https://example.invalid/nvd"}],
                    "updated": "2026-12-20",
                },
            ],
            kev_map={},
            epss_map={},
            source_meta=[],
            now=now,
            min_active_count=1,
        )
        self.assertEqual(len(catalog["advisories"]), 1)
        adv = catalog["advisories"][0]
        self.assertEqual(adv["id"], "CVE-9999-7777")
        self.assertEqual(adv["affectedRange"], ">=1.0.0,<1.2.0; >=2.0.0,<2.0.3")
        self.assertEqual(adv["affectedVersions"], ["1.0.0", "1.1.0", "2.0.0", "2.0.2"])
        self.assertEqual(adv["fixedVersions"], ["1.2.0", "2.0.3"])
        self.assertEqual(adv["sourceRevisions"], {"ghsa": "2026-12-18", "nvd": "2026-12-20"})
        self.assertEqual(len(adv["sourceLinks"]), 2)
        self.assertEqual(adv["interimMitigation"], "Disable legacy endpoint until patched.")

    def test_version_boundaries_prereleases_and_range_gaps(self) -> None:
        adv = {
            "id": "CVE-9999-8888",
            "status": "active",
            "kind": "vulnerability",
            "ecosystem": "npm",
            "package": "widget",
            "affectedRange": ">=1.0.0,<1.2.0; >=2.0.0,<2.1.0",
            "affectedVersions": [],
            "fixedVersion": "2.1.0",
        }
        # Before first introduction -> unaffected.
        self.assertEqual(ingest_radar.evaluate_version_status(adv, "0.9.9"), "unaffected")
        # At introduction boundary -> affected.
        self.assertEqual(ingest_radar.evaluate_version_status(adv, "1.0.0"), "affected")
        # Gap between affected ranges -> unaffected (must NOT flag everything < 2.1.0!).
        self.assertEqual(ingest_radar.evaluate_version_status(adv, "1.2.0"), "unaffected")
        self.assertEqual(ingest_radar.evaluate_version_status(adv, "1.5.0"), "unaffected")
        # Prerelease before fix -> affected.
        self.assertEqual(ingest_radar.evaluate_version_status(adv, "2.1.0-alpha.1"), "affected")
        # At fix boundary -> unaffected.
        self.assertEqual(ingest_radar.evaluate_version_status(adv, "2.1.0"), "unaffected")
        # Different ecosystem with same package name -> no match.
        self.assertEqual(
            ingest_radar.match_package_version([adv], "PyPI", "widget", "1.0.5"),
            [],
        )
        self.assertEqual(
            len(ingest_radar.match_package_version([adv], "npm", "widget", "2.1.0-beta.2")),
            1,
        )

    def test_ai_alert_labels_optional_integration_as_possible_match_without_conditions(self) -> None:
        now = dt.datetime(2026, 12, 20, 20, 0, 0, tzinfo=dt.timezone.utc)
        catalog = ingest_radar.normalize_records(
            raw_advisories=[
                {
                    "id": "GHSA-ai-0001",
                    "source": "osv",
                    "kind": "ai_alert",
                    "ecosystem": "PyPI",
                    "package": "optional-agent-plugin",
                    "aiTools": ["MCP servers"],
                    "affectedRange": ">=0.1.0,<0.3.0",
                    "updated": "2026-12-20",
                },
                {
                    "id": "GHSA-ai-0002",
                    "source": "osv",
                    "kind": "ai_alert",
                    "ecosystem": "npm",
                    "package": "agent-core",
                    "aiTools": ["DemoAgent"],
                    "affectedRange": ">=1.0.0,<1.2.0",
                    "exposureConditions": "Remote MCP transport enabled on untrusted network.",
                    "updated": "2026-12-20",
                },
            ],
            kev_map={},
            epss_map={},
            source_meta=[],
            now=now,
            min_active_count=1,
        )
        by_id = {a["id"]: a for a in catalog["advisories"]}
        self.assertEqual(by_id["GHSA-ai-0001"]["aiMatchConfidence"], "possible_match")
        self.assertIn("does not confirm", by_id["GHSA-ai-0001"]["exposureConditions"])
        self.assertEqual(by_id["GHSA-ai-0002"]["aiMatchConfidence"], "confirmed")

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

    def test_osv_zip_mal_records_and_exact_package_lookup(self) -> None:
        import zipfile

        now = dt.datetime(2026, 12, 20, 20, 0, 0, tzinfo=dt.timezone.utc)
        osv_ghsa = {
            "id": "GHSA-demo-9001",
            "aliases": ["CVE-9999-9001"],
            "summary": "Demo library flaw",
            "published": "2026-12-18T00:00:00Z",
            "modified": "2026-12-19T00:00:00Z",
            "database_specific": {"severity": "HIGH"},
            "affected": [
                {
                    "package": {"ecosystem": "crates.io", "name": "demo-lib"},
                    "versions": ["1.0.0", "1.0.1"],
                    "ranges": [{"events": [{"introduced": "1.0.0"}, {"fixed": "1.0.2"}]}],
                }
            ],
        }
        osv_mal = {
            "id": "MAL-9999-9002",
            "summary": "Malicious demo package release",
            "published": "2026-12-20T00:00:00Z",
            "modified": "2026-12-20T00:00:00Z",
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "evil-helper"},
                    "versions": ["0.9.0"],
                }
            ],
        }
        osv_retracted = {
            "id": "MAL-9999-9003",
            "summary": "Retracted report",
            "withdrawn": "2026-12-20T12:00:00Z",
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "good-helper"},
                    "versions": ["1.0.0"],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "osv_sample.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("GHSA-demo-9001.json", json.dumps(osv_ghsa))
                zf.writestr("MAL-9999-9002.json", json.dumps(osv_mal))
                zf.writestr("MAL-9999-9003.json", json.dumps(osv_retracted))
                zf.writestr("../escape.json", json.dumps({"id": "BAD-1"}))
            parsed = ingest_radar.load_osv_zip(zpath)
            self.assertEqual(len(parsed), 3)

        catalog = ingest_radar.normalize_records(
            raw_advisories=parsed,
            kev_map={},
            epss_map={},
            source_meta=[],
            now=now,
            catalog_mode="synthetic-demo",
            min_active_count=1,
        )
        advs = catalog["advisories"]

        # Exact crate match (ecosystem alias normalized crates.io -> cargo).
        hit = ingest_radar.match_package_version(advs, "cargo", "demo-lib", "1.0.1")
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0]["fixedVersion"], "1.0.2")
        self.assertEqual(hit[0]["fixStatus"], "fixed")

        # Unaffected version & similarly named package must not match.
        self.assertEqual(ingest_radar.match_package_version(advs, "cargo", "demo-lib", "1.0.2"), [])
        self.assertEqual(ingest_radar.match_package_version(advs, "cargo", "demo-lib-extra", "1.0.1"), [])
        self.assertEqual(ingest_radar.match_package_version(advs, "npm", "demo-lib", "1.0.1"), [])

        # Malicious package reports unknown fix status; withdrawn record ignored.
        mal_hit = ingest_radar.match_package_version(advs, "npm", "evil-helper", "0.9.0")
        self.assertEqual(len(mal_hit), 1)
        self.assertEqual(mal_hit[0]["kind"], "malicious_package")
        self.assertEqual(mal_hit[0]["fixStatus"], "unknown")
        self.assertEqual(ingest_radar.match_package_version(advs, "npm", "good-helper", "1.0.0"), [])


if __name__ == "__main__":
    unittest.main()
