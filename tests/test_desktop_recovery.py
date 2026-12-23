#!/usr/bin/env python3
"""Unit tests for Ubuntu desktop password recovery helpers (NK-1024, NK-1026)."""

import importlib.util
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace


SCRIPT = Path(__file__).resolve().parent.parent / "apps" / "linux" / "kaaval-desktop.py"
SPEC = importlib.util.spec_from_file_location("kaaval_desktop", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
desktop = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(desktop)


class DesktopRecoveryTests(unittest.TestCase):
    def test_parse_reset_password_action(self) -> None:
        self.assertEqual(desktop.parse_desktop_action("kaaval-app://reset-password"), "reset-password")
        self.assertIsNone(desktop.parse_desktop_action("kaaval-app://unknown-action"))
        self.assertIsNone(desktop.parse_desktop_action("https://example.com/reset-password"))

    def test_validate_new_password(self) -> None:
        self.assertIsNotNone(desktop.validate_new_password("", ""))
        self.assertIsNotNone(desktop.validate_new_password("short-1234", "short-1234"))
        self.assertIsNotNone(desktop.validate_new_password("long-password-1", "long-password-2"))
        self.assertIsNone(desktop.validate_new_password("valid-password-123", "valid-password-123"))

    def test_cancel_or_failed_os_verification_never_runs_reset(self) -> None:
        called = False

        def fake_run(*_args, **_kwargs):
            nonlocal called
            called = True
            return SimpleNamespace(returncode=0, stdout="OK", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "kaaval.conf"
            cfg.write_text("web_listen = 127.0.0.1:8080\n", encoding="utf-8")
            ok, msg = desktop.run_local_password_reset(
                "new-secure-pass-123",
                "new-secure-pass-123",
                config_path=cfg,
                binary="/usr/local/bin/kaaval",
                verify_os_admin=lambda: False,
                run_cmd=fake_run,
            )
            self.assertFalse(ok)
            self.assertFalse(called)
            self.assertIn("unchanged", msg.lower())

    def test_reset_passes_password_only_on_stdin(self) -> None:
        recorded: dict[str, object] = {}

        def fake_run(argv, **kwargs):
            recorded["argv"] = argv
            recorded["input"] = kwargs.get("input")
            return SimpleNamespace(returncode=0, stdout="OK password_reset\n", stderr="")

        secret = "super-secret-dashboard-pass"
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "kaaval.conf"
            cfg.write_text("web_listen = 127.0.0.1:8080\n", encoding="utf-8")
            ok, msg = desktop.run_local_password_reset(
                secret,
                secret,
                config_path=cfg,
                binary="/usr/local/bin/kaaval",
                verify_os_admin=lambda: True,
                run_cmd=fake_run,
            )
            self.assertTrue(ok)
            self.assertIn("updated", msg.lower())
            argv = recorded["argv"]
            assert isinstance(argv, list)
            self.assertIn("--password-stdin", argv)
            self.assertFalse(any(secret in part for part in argv))
            self.assertEqual(recorded["input"], f"{secret}\n")

    def test_reset_command_failure_reports_error(self) -> None:
        def fake_run(_argv, **_kwargs):
            return SimpleNamespace(returncode=1, stdout="", stderr="Database error: locked")

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "kaaval.conf"
            cfg.write_text("web_listen = 127.0.0.1:8080\n", encoding="utf-8")
            ok, msg = desktop.run_local_password_reset(
                "valid-password-1234",
                "valid-password-1234",
                config_path=cfg,
                binary="/usr/local/bin/kaaval",
                verify_os_admin=lambda: True,
                run_cmd=fake_run,
            )
            self.assertFalse(ok)
            self.assertIn("locked", msg)
            self.assertIn("unchanged", msg.lower())


if __name__ == "__main__":
    unittest.main()
