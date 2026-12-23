#!/usr/bin/env python3
"""Offline tests for scripts/ci_summary.py (NK-997)."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import ci_summary  # noqa: E402


class TestCiSummary(unittest.TestCase):
    def test_summarize_matches_active_excludes_withdrawn_and_ignores_clean(self) -> None:
        original_socket = socket.socket

        def forbid_network(*args, **kwargs):
            raise AssertionError("ci_summary must never open network sockets")

        socket.socket = forbid_network
        try:
            catalog = {
                "catalogMode": "synthetic",
                "advisories": [
                    {
                        "id": "CVE-2026-1001",
                        "status": "active",
                        "package": "requests",
                        "kind": "vulnerability",
                        "severity": "high",
                        "fixedVersion": "2.32.4",
                    },
                    {
                        "id": "CVE-2026-1002",
                        "status": "withdrawn",
                        "package": "cleanpkg",
                        "kind": "vulnerability",
                        "severity": "medium",
                        "fixedVersion": None,
                    },
                    {
                        "id": "MAL-2026-9001",
                        "status": "active",
                        "package": "evil-helper",
                        "kind": "malicious_package",
                        "severity": "critical",
                        "fixedVersion": None,
                    },
                ],
            }
            pkgs = ci_summary.parse_packages(
                "# comment\nrequests==2.31.0\ncleanpkg==1.0.0\nevil-helper@0.1.0\n"
            )
            report = ci_summary.summarize(catalog, pkgs)
            self.assertEqual(report["catalogMode"], "synthetic")
            self.assertEqual(report["checkedPackages"], 3)
            self.assertEqual(report["findingCount"], 2)
            ids = {f["advisory"] for f in report["findings"]}
            self.assertEqual(ids, {"CVE-2026-1001", "MAL-2026-9001"})
        finally:
            socket.socket = original_socket

    def test_cli_outputs_valid_json_offline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cat_path = tmp / "advisories.json"
            pkg_path = tmp / "requirements.txt"
            cat_path.write_text(
                json.dumps(
                    {
                        "catalogMode": "synthetic",
                        "advisories": [
                            {
                                "id": "CVE-2026-2001",
                                "status": "active",
                                "package": "demo-lib",
                                "kind": "vulnerability",
                                "severity": "high",
                                "fixedVersion": "1.2.3",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            pkg_path.write_text("demo-lib==1.2.0\nsafe-lib==3.0.0\n", encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "ci_summary.py"),
                    "--catalog",
                    str(cat_path),
                    "--packages",
                    str(pkg_path),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            data = json.loads(proc.stdout)
            self.assertEqual(data["checkedPackages"], 2)
            self.assertEqual(data["findingCount"], 1)
            self.assertEqual(data["findings"][0]["advisory"], "CVE-2026-2001")
            self.assertEqual(data["findings"][0]["fixedVersion"], "1.2.3")


if __name__ == "__main__":
    unittest.main()
