#!/usr/bin/env python3
"""Offline simulated tests for packaging/linux/install-kaaval.sh (NK-507, NK-901).

Uses only the Python standard library, a local HTTP server on 127.0.0.1:0,
and temporary PATH shims for uname, sudo, systemctl, hostname, and gh.
Never requires root privileges, external network access, or host DNS changes.
"""

from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import stat
import subprocess
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INSTALL_SCRIPT = ROOT / "packaging" / "linux" / "install-kaaval.sh"
INSTALL_PI = ROOT / "packaging" / "raspberry-pi" / "install-pi.sh"
UNINSTALL_PI = ROOT / "packaging" / "raspberry-pi" / "uninstall-pi.sh"


def make_exec(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def build_bundle_tarball(bundle_name: str, out_path: Path, unsafe_entry: str | None = None) -> str:
    fake_kaaval = """#!/usr/bin/env bash
set -euo pipefail
cmd="${1:-}"
shift || true
if [[ "$cmd" == "init" ]]; then
  dir=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dir) dir="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  mkdir -p "$dir"
  cat > "$dir/kaaval.conf" <<CONF
data_dir = $dir
dns_listen = 127.0.0.1:5354
CONF
  exit 0
elif [[ "$cmd" == "check" ]]; then
  exit 0
fi
exit 0
"""
    with tarfile.open(out_path, "w:gz") as tf:
        def add_bytes(name: str, data: bytes, mode: int = 0o644) -> None:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = mode
            tf.addfile(info, io.BytesIO(data))

        if unsafe_entry:
            add_bytes(unsafe_entry, b"bad", 0o644)
        add_bytes(f"{bundle_name}/kaaval", fake_kaaval.encode("utf-8"), 0o755)
        add_bytes(f"{bundle_name}/install-pi.sh", INSTALL_PI.read_bytes(), 0o755)
        add_bytes(f"{bundle_name}/uninstall-pi.sh", UNINSTALL_PI.read_bytes(), 0o755)
        add_bytes(f"{bundle_name}/helpers/host-dns.sh", b"#!/bin/sh\nexit 0\n", 0o755)
    return hashlib.sha256(out_path.read_bytes()).hexdigest()


class TestInstallScript(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="kaaval-install-test-")
        self.base = Path(self.tmp.name)
        self.bin_dir = self.base / "bin"
        self.bin_dir.mkdir()
        self.www_dir = self.base / "www"
        self.www_dir.mkdir()
        self.sys_root = self.base / "sysroot"
        self.sys_root.mkdir()
        self.log_file = self.base / "events.log"
        self.log_file.write_text("", encoding="utf-8")
        self.model_file = self.base / "model"
        self.model_file.write_text("Raspberry Pi 5 Model B Rev 1.0\n", encoding="utf-8")
        self.requests: list[str] = []

        test_ref = self

        class Handler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=str(test_ref.www_dir), **kwargs)

            def do_GET(self):
                test_ref.requests.append(self.path)
                super().do_GET()

            def log_message(self, format, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def write_shims(
        self,
        os_name: str = "Linux",
        arch: str = "aarch64",
        service_active: bool = True,
        gh_ok: bool | None = True,
    ) -> None:
        make_exec(
            self.bin_dir / "uname",
            f"""#!/usr/bin/env bash
if [[ "${{1:-}}" == "-s" ]]; then echo "{os_name}"; exit 0; fi
if [[ "${{1:-}}" == "-m" ]]; then echo "{arch}"; exit 0; fi
/usr/bin/uname "$@"
""",
        )
        make_exec(
            self.bin_dir / "sudo",
            f"""#!/usr/bin/env bash
echo "SUDO $*" >> "{self.log_file}"
exec "$@"
""",
        )
        active_rc = 0 if service_active else 3
        make_exec(
            self.bin_dir / "systemctl",
            f"""#!/usr/bin/env bash
echo "SYSTEMCTL $*" >> "{self.log_file}"
if [[ "${{1:-}}" == "is-active" ]]; then
  exit {active_rc}
fi
exit 0
""",
        )
        make_exec(
            self.bin_dir / "hostname",
            """#!/usr/bin/env bash
echo "192.0.2.10"
""",
        )
        if gh_ok is not None:
            gh_rc = 0 if gh_ok else 1
            make_exec(
                self.bin_dir / "gh",
                f"""#!/usr/bin/env bash
echo "GH $*" >> "{self.log_file}"
exit {gh_rc}
""",
            )

    def publish_release(
        self,
        tag: str,
        asset_name: str,
        include_sha: bool = True,
        tamper_sha: bool = False,
        include_tarball: bool = True,
        unsafe_entry: str | None = None,
    ) -> None:
        assets = []
        bundle_name = asset_name.removesuffix(".tar.gz")
        if include_tarball:
            tar_path = self.www_dir / asset_name
            digest = build_bundle_tarball(bundle_name, tar_path, unsafe_entry=unsafe_entry)
            assets.append(
                {
                    "name": asset_name,
                    "browser_download_url": f"{self.base_url}/{asset_name}",
                }
            )
            if include_sha:
                sha_hex = ("0" * 64) if tamper_sha else digest
                sha_path = self.www_dir / f"{asset_name}.sha256"
                sha_path.write_text(f"{sha_hex}  {asset_name}\n", encoding="utf-8")
                assets.append(
                    {
                        "name": f"{asset_name}.sha256",
                        "browser_download_url": f"{self.base_url}/{asset_name}.sha256",
                    }
                )
        releases = [
            {
                "tag_name": tag,
                "draft": False,
                "prerelease": True,
                "assets": assets,
            }
        ]
        (self.www_dir / "releases.json").write_text(json.dumps(releases), encoding="utf-8")

    def run_installer(self, *args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = f"{self.bin_dir}:{env.get('PATH', '')}"
        env["KAAVAL_RELEASES_API"] = f"{self.base_url}/releases.json"
        env["KAAVAL_DEVICE_MODEL_FILE"] = str(self.model_file)
        env["KAAVAL_SYS_ROOT"] = str(self.sys_root)
        env["KAAVAL_SUDO"] = str(self.bin_dir / "sudo")
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(INSTALL_SCRIPT), *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_fresh_raspberry_pi_arm64_install_verifies_before_sudo(self) -> None:
        self.write_shims(os_name="Linux", arch="aarch64", service_active=True, gh_ok=True)
        self.publish_release("v0.0.5", "kaaval-rpi-0.0.5-arm64.tar.gz")

        proc = self.run_installer()
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

        events = self.log_file.read_text(encoding="utf-8").splitlines()
        gh_idx = next(i for i, e in enumerate(events) if e.startswith("GH attestation verify"))
        sudo_idx = next(i for i, e in enumerate(events) if e.startswith("SUDO "))
        self.assertLess(gh_idx, sudo_idx, "Verification must run strictly before sudo")

        self.assertTrue((self.sys_root / "usr/local/bin/kaaval").is_file())
        self.assertTrue((self.sys_root / "usr/local/share/kaaval/uninstall-kaaval.sh").is_file())
        self.assertTrue((self.sys_root / "etc/kaaval/kaaval.conf").is_file())
        self.assertIn("http://127.0.0.1:8080", proc.stdout)
        self.assertIn("uninstall-kaaval.sh", proc.stdout)
        self.assertIn("NOT modified", proc.stdout)

    def test_rerun_preserves_existing_config_and_data(self) -> None:
        self.write_shims(os_name="Linux", arch="aarch64", service_active=True, gh_ok=True)
        self.publish_release("v0.0.5", "kaaval-rpi-0.0.5-arm64.tar.gz")
        conf = self.sys_root / "etc/kaaval/kaaval.conf"
        conf.parent.mkdir(parents=True, exist_ok=True)
        original = "dns_listen = 192.0.2.10:53\nallow_lan = true\n"
        conf.write_text(original, encoding="utf-8")

        proc = self.run_installer()
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertEqual(conf.read_text(encoding="utf-8"), original)
        self.assertIn("Keeping existing configuration", proc.stdout)

    def test_headless_linux_x86_64_install(self) -> None:
        self.model_file.write_text("", encoding="utf-8")
        self.write_shims(os_name="Linux", arch="x86_64", service_active=True, gh_ok=True)
        self.publish_release("v0.0.5", "kaaval-linux-x86_64.tar.gz")

        proc = self.run_installer("--platform", "linux")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("kaaval-linux-x86_64.tar.gz", proc.stdout)
        self.assertTrue((self.sys_root / "usr/local/bin/kaaval").is_file())

    def test_unsupported_os_and_arch_fail_before_download_or_sudo(self) -> None:
        self.write_shims(os_name="Darwin", arch="arm64")
        proc = self.run_installer()
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.requests, [])
        self.assertEqual(self.log_file.read_text(encoding="utf-8"), "")

        self.write_shims(os_name="Linux", arch="armv7l")
        proc2 = self.run_installer()
        self.assertNotEqual(proc2.returncode, 0)
        self.assertEqual(self.requests, [])
        self.assertEqual(self.log_file.read_text(encoding="utf-8"), "")

    def test_missing_asset_fails_before_sudo(self) -> None:
        self.write_shims(os_name="Linux", arch="aarch64")
        self.publish_release("v0.0.5", "kaaval-rpi-0.0.5-arm64.tar.gz", include_sha=False)
        proc = self.run_installer()
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("SUDO ", self.log_file.read_text(encoding="utf-8"))

    def test_checksum_mismatch_fails_before_sudo(self) -> None:
        self.write_shims(os_name="Linux", arch="aarch64")
        self.publish_release("v0.0.5", "kaaval-rpi-0.0.5-arm64.tar.gz", tamper_sha=True)
        proc = self.run_installer()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("checksum mismatch", proc.stderr.lower())
        self.assertNotIn("SUDO ", self.log_file.read_text(encoding="utf-8"))

    def test_failed_signature_verification_fails_before_sudo(self) -> None:
        self.write_shims(os_name="Linux", arch="aarch64", gh_ok=False)
        self.publish_release("v0.0.5", "kaaval-rpi-0.0.5-arm64.tar.gz")
        proc = self.run_installer()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("provenance verification failed", proc.stderr.lower())
        self.assertNotIn("SUDO ", self.log_file.read_text(encoding="utf-8"))

        proc2 = self.run_installer(extra_env={"KAAVAL_VERIFY_CMD": "false"})
        self.assertNotEqual(proc2.returncode, 0)
        self.assertNotIn("SUDO ", self.log_file.read_text(encoding="utf-8"))

    def test_inactive_service_after_install_fails_cleanly(self) -> None:
        self.write_shims(os_name="Linux", arch="aarch64", service_active=False, gh_ok=True)
        self.publish_release("v0.0.5", "kaaval-rpi-0.0.5-arm64.tar.gz")
        proc = self.run_installer()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("did not become active", proc.stderr)


if __name__ == "__main__":
    unittest.main()
