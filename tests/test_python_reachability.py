#!/usr/bin/env python3
"""Offline tests for scripts/py_reachability_ast.py (NK-1056)."""

from __future__ import annotations

import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import py_reachability_ast  # noqa: E402


class TestPythonAstReachability(unittest.TestCase):
    def test_ast_classifies_reachable_unreachable_and_dynamic(self) -> None:
        def fail_network(*args, **kwargs):
            raise AssertionError("network access is forbidden during reachability analysis")

        with tempfile.TemporaryDirectory(prefix="kaaval-py-ast-") as tmp:
            root = Path(tmp)
            (root / "main.py").write_text(
                "from svc import parse_item\n"
                "import safe_mod as sm\n"
                "# unsafe_load('commented')\n"
                "parse_item('raw')\n"
                "sm.safe_call()\n",
                encoding="utf-8",
            )
            (root / "svc.py").write_text(
                "from yaml_loader import unsafe_load as load_it\n"
                "def parse_item(x):\n"
                "    return load_it(x)\n",
                encoding="utf-8",
            )
            targets = [
                {"advisory_id": "PY-1", "package": "yaml-loader", "symbols": ["unsafe_load"]},
                {"advisory_id": "PY-2", "package": "safe-mod", "symbols": ["evil_call"]},
                {"advisory_id": "PY-3", "package": "pytest", "symbols": [], "dev_only": True},
            ]
            with mock.patch.object(socket, "socket", side_effect=fail_network):
                rep = py_reachability_ast.analyze_project(root, targets)

            by_id = {r["advisory_id"]: r for r in rep["results"]}
            self.assertEqual(by_id["PY-1"]["status"], "reachable")
            self.assertIn("svc.py:3", by_id["PY-1"]["chain"])
            self.assertEqual(by_id["PY-2"]["status"], "not_reachable_or_dev_only")
            self.assertEqual(by_id["PY-3"]["status"], "not_reachable_or_dev_only")

            # Dynamic getattr on imported module alias marks finding potentially_reachable.
            (root / "main.py").write_text(
                "import dyn_pkg as dp\n"
                "fn = getattr(dp, user_choice)\n"
                "fn()\n",
                encoding="utf-8",
            )
            dyn_rep = py_reachability_ast.analyze_project(
                root,
                [{"advisory_id": "PY-4", "package": "dyn-pkg", "symbols": ["dangerous"]}],
            )
            self.assertEqual(dyn_rep["results"][0]["status"], "potentially_reachable")


if __name__ == "__main__":
    unittest.main()
