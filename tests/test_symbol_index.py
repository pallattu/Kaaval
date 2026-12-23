#!/usr/bin/env python3
"""Offline tests for scripts/build_symbol_index.py (NK-1054)."""

from __future__ import annotations

import hashlib
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import build_symbol_index  # noqa: E402


class TestSymbolIndexBuilder(unittest.TestCase):
    def test_builds_kvsim1_offline_from_osv_and_diff(self) -> None:
        def fail_network(*args, **kwargs):
            raise AssertionError("network access is forbidden during offline symbol indexing")

        with tempfile.TemporaryDirectory(prefix="kaaval-symidx-") as tmp:
            base = Path(tmp)
            osv_file = base / "osv.json"
            osv_file.write_text(
                json.dumps(
                    {
                        "id": "GO-2026-1010",
                        "affected": [
                            {
                                "package": {"ecosystem": "Go", "name": "example.com/xml"},
                                "ecosystem_specific": {
                                    "imports": [
                                        {"path": "example.com/xml/decoder", "symbols": ["Decode", "NewDecoder"]},
                                        {"path": "example.com/xml/writer"},
                                    ]
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            diff_file = base / "fix.diff"
            diff_file.write_text(
                "diff --git a/src/util.py b/src/util.py\n"
                "--- a/src/util.py\n"
                "+++ b/src/util.py\n"
                "@@ -4,3 +4,3 @@ def sanitize_path(raw):\n"
                "-    return raw\n"
                "+    return raw.strip()\n"
                "diff --git a/tests/test_util.py b/tests/test_util.py\n"
                "--- a/tests/test_util.py\n"
                "+++ b/tests/test_util.py\n"
                "@@ -1,2 +1,2 @@ def test_sanitize():\n"
                "+    assert sanitize_path('x') == 'x'\n",
                encoding="utf-8",
            )
            out_file = base / "symbols.kvsim"
            with mock.patch.object(socket, "socket", side_effect=fail_network):
                rc = build_symbol_index.main(
                    [
                        "--osv",
                        str(osv_file),
                        "--diff",
                        f"CVE-2026-2020:PyPI:util-pkg:{diff_file}",
                        "--out",
                        str(out_file),
                        "--generated-at-unix",
                        "1800000000",
                    ]
                )
            self.assertEqual(rc, 0)
            content = out_file.read_text(encoding="utf-8")
            self.assertTrue(content.startswith("KVSIM1\nschema=1.0.0\ngenerated_at_unix=1800000000\n"))
            self.assertIn("function_symbol\texample.com/xml/decoder\tDecode,NewDecoder\tosv_imports", content)
            self.assertIn("module_only\texample.com/xml/writer\t-\tosv_imports", content)
            self.assertIn("function_symbol\tsrc/util.py\tsanitize_path\tfix_commit_diff", content)
            self.assertNotIn("tests/test_util.py", content)

            sha_line = (base / "symbols.kvsim.sha256").read_text(encoding="utf-8")
            expected_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
            self.assertTrue(sha_line.startswith(expected_sha))


if __name__ == "__main__":
    unittest.main()
