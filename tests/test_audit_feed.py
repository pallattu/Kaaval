#!/usr/bin/env python3
"""Offline tests for the supply-chain feed bundle contract and decoupling (NK-1052)."""

from __future__ import annotations

import hashlib
import json
import socket
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import build_audit_feed  # noqa: E402


class TestAuditFeedBundle(unittest.TestCase):
    def test_builds_offline_bundle_with_zero_network_calls(self) -> None:
        snap = ROOT / "site" / "data" / "advisories.json"
        self.assertTrue(snap.is_file(), "expected site/data/advisories.json")

        def fail_network(*args, **kwargs):
            raise AssertionError("network access is forbidden during offline feed build")

        with tempfile.TemporaryDirectory(prefix="kaaval-audit-feed-") as tmp:
            out_dir = Path(tmp) / "cache"
            with mock.patch.object(socket, "socket", side_effect=fail_network):
                rc = build_audit_feed.main(["--input", str(snap), "--out", str(out_dir)])
            self.assertEqual(rc, 0)

            manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
            tsv_bytes = (out_dir / "advisories.tsv").read_bytes()
            self.assertEqual(manifest["bundle_format"], "kaaval-audit-feed-v1")
            self.assertEqual(manifest["schema_version"], "1.0.0")
            self.assertEqual(manifest["advisory_file"], "advisories.tsv")
            self.assertEqual(manifest["advisories_sha256"], hashlib.sha256(tsv_bytes).hexdigest())
            self.assertGreater(manifest["advisory_count"], 0)

            lines = [ln for ln in tsv_bytes.decode("utf-8").splitlines() if ln and not ln.startswith("id\t")]
            self.assertEqual(len(lines), manifest["advisory_count"])
            for ln in lines:
                self.assertEqual(len(ln.split("\t")), 16)

    def test_preserves_separated_kev_epss_mal_and_withdrawn_fields(self) -> None:
        synthetic = {
            "catalogMode": "synthetic-demo",
            "generatedAt": "2026-12-23T00:00:00Z",
            "sources": [{"id": "kev", "name": "CISA KEV", "status": "ok", "lastRefresh": "2026-12-23T00:00:00Z"}],
            "advisories": [
                {
                    "id": "CVE-2026-5001",
                    "aliases": ["GHSA-1111-2222-3333"],
                    "kind": "vulnerability",
                    "status": "active",
                    "ecosystem": "npm",
                    "package": "demo-pkg",
                    "affectedVersions": ["1.0.0"],
                    "fixedVersion": "1.0.1",
                    "severity": "high",
                    "kev": True,
                    "kevDateAdded": "2026-12-20",
                    "epss": {"score": 0.72, "percentile": 0.95, "date": "2026-12-22"},
                    "sources": ["kev", "epss", "osv"],
                    "summary": "Line1\nLine2\tTab",
                },
                {
                    "id": "MAL-2026-0007",
                    "kind": "malicious_package",
                    "status": "active",
                    "ecosystem": "PyPI",
                    "package": "bad-pkg",
                    "affectedVersions": ["*"],
                    "severity": "critical",
                    "kev": False,
                    "sources": ["openssf-mal"],
                    "summary": "Malicious setup hook",
                },
                {
                    "id": "CVE-2026-5002",
                    "kind": "vulnerability",
                    "status": "withdrawn",
                    "ecosystem": "npm",
                    "package": "old-pkg",
                    "affectedVersions": ["0.1.0"],
                    "severity": "low",
                    "kev": False,
                    "sources": ["osv"],
                    "summary": "Withdrawn entry",
                },
            ],
        }
        manifest, tsv = build_audit_feed.build_bundle(synthetic)
        self.assertEqual(manifest["advisory_count"], 3)
        data_lines = [ln.split("\t") for ln in tsv.splitlines() if ln and not ln.startswith("id\t")]
        self.assertEqual(data_lines[0][2], "known_exploited")
        self.assertEqual(data_lines[0][8], "true")
        self.assertEqual(data_lines[0][10], "0.720000")
        self.assertEqual(data_lines[0][12], "2026-12-22")
        self.assertEqual(data_lines[0][15], "Line1\\nLine2\\tTab")
        self.assertEqual(data_lines[1][2], "malicious_package")
        self.assertEqual(data_lines[2][14], "withdrawn")

    def test_kaaval_home_cli_does_not_depend_on_kaaval_intelligence(self) -> None:
        cargo_toml = tomllib.loads((ROOT / "crates" / "cli" / "Cargo.toml").read_text(encoding="utf-8"))
        runtime_deps = cargo_toml.get("dependencies") or {}
        self.assertNotIn(
            "kaaval-intelligence",
            runtime_deps,
            "Kaaval Home binary releases must stay decoupled from kaaval-intelligence (ADR 0008, NK-1052)",
        )


if __name__ == "__main__":
    unittest.main()
