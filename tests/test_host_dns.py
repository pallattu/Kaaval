"""Simulated-PATH regression tests for host-dns.sh and dns-watchdog.sh (NK-1000..NK-1003, NK-1007).

Zero host DNS, route, or firewall changes are ever performed. All OS commands
are mocked inside a per-test temporary bin directory prepended to PATH.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HOST_DNS = REPO_ROOT / "packaging" / "helpers" / "host-dns.sh"
WATCHDOG = REPO_ROOT / "packaging" / "helpers" / "dns-watchdog.sh"


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class FakeDnsEnv:
    def __init__(self, tmp: Path, os_name: str = "Darwin") -> None:
        self.tmp = tmp
        self.bin_dir = tmp / "bin"
        self.bin_dir.mkdir()
        self.state_file = tmp / "state.json"
        self.calls_file = tmp / "calls.log"
        self.os_name = os_name
        self.state = {
            "os": os_name,
            "macos_services": {"Wi-Fi": ["192.0.2.53"]},
            "linux_links": {"wlan0": ["192.0.2.53"], "eth0": ["198.51.100.1"]},
            "linux_ifindex": {"wlan0": 3, "eth0": 2},
            "existing_links": ["wlan0", "eth0"],
            "read_fail": False,
            "dig_by_server": {},
            "dig_system": "ok",
            "dig_calls_count": 0,
        }
        self._save()
        self._install_mocks()

    def _save(self) -> None:
        self.state_file.write_text(json.dumps(self.state), encoding="utf-8")

    def update(self, **kwargs) -> None:
        self.state = self.load()
        self.state.update(kwargs)
        self._save()

    def load(self) -> dict:
        return json.loads(self.state_file.read_text(encoding="utf-8"))

    def env(self, omit_dig: bool = False) -> dict[str, str]:
        env = os.environ.copy()
        path_dir = self.bin_dir
        if omit_dig:
            nodig_dir = self.tmp / "bin-nodig"
            nodig_dir.mkdir(exist_ok=True)
            for item in self.bin_dir.iterdir():
                if item.name != "dig":
                    target = nodig_dir / item.name
                    if not target.exists():
                        target.symlink_to(item)
            path_dir = nodig_dir
            env["PATH"] = str(path_dir)
            for tool in ("bash", "python3", "awk", "sed", "grep", "dirname", "mkdir", "rm", "tr", "cat", "chmod", "mktemp", "mv"):
                # Symlink real tools when PATH is restricted so dig stays genuinely missing.
                for d in ("/usr/bin", "/bin", "/opt/homebrew/bin"):
                    cand = Path(d) / tool
                    if cand.exists() and not (nodig_dir / tool).exists():
                        (nodig_dir / tool).symlink_to(cand)
                        break
        else:
            env["PATH"] = f"{path_dir}:{env.get('PATH', '')}"
        env["FAKE_STATE"] = str(self.state_file)
        env["FAKE_CALLS"] = str(self.calls_file)
        return env

    def _install_mocks(self) -> None:
        _write_exec(self.bin_dir / "id", "#!/usr/bin/env bash\necho 0\n")
        _write_exec(
            self.bin_dir / "uname",
            f"#!/usr/bin/env bash\necho {self.os_name}\n",
        )
        _write_exec(
            self.bin_dir / "networksetup",
            """#!/usr/bin/env python3
import json, os, sys
st_path = os.environ["FAKE_STATE"]
calls_path = os.environ["FAKE_CALLS"]
with open(st_path) as f:
    st = json.load(f)
with open(calls_path, "a") as f:
    f.write("networksetup " + " ".join(sys.argv[1:]) + "\\n")
cmd = sys.argv[1]
svc = sys.argv[2]
if cmd == "-getdnsservers":
    if st.get("read_fail"):
        sys.stderr.write("Error reading DNS\\n")
        sys.exit(1)
    servers = st["macos_services"].get(svc, [])
    if not servers:
        print(f"There aren't any DNS Servers set on {svc}.")
    else:
        print("\\n".join(servers))
elif cmd == "-setdnsservers":
    vals = sys.argv[3:]
    if vals == ["Empty"]:
        st["macos_services"][svc] = []
    else:
        st["macos_services"][svc] = vals
    with open(st_path, "w") as f:
        json.dump(st, f)
else:
    sys.exit(2)
""",
        )
        _write_exec(
            self.bin_dir / "resolvectl",
            """#!/usr/bin/env python3
import json, os, sys
st_path = os.environ["FAKE_STATE"]
calls_path = os.environ["FAKE_CALLS"]
with open(st_path) as f:
    st = json.load(f)
with open(calls_path, "a") as f:
    f.write("resolvectl " + " ".join(sys.argv[1:]) + "\\n")
cmd = sys.argv[1]
svc = sys.argv[2]
if cmd == "dns":
    if st.get("read_fail"):
        sys.stderr.write("Failed to get DNS\\n")
        sys.exit(1)
    if svc not in st["existing_links"]:
        sys.stderr.write(f"Unknown interface {svc}\\n")
        sys.exit(1)
    if len(sys.argv) == 3:
        idx = st["linux_ifindex"].get(svc, 9)
        servers = st["linux_links"].get(svc, [])
        print(f"Link {idx} ({svc}): {' '.join(servers)}")
    else:
        st["linux_links"][svc] = sys.argv[3:]
        with open(st_path, "w") as f:
            json.dump(st, f)
elif cmd == "revert":
    if svc not in st["existing_links"]:
        sys.exit(1)
    st["linux_links"][svc] = []
    with open(st_path, "w") as f:
        json.dump(st, f)
elif cmd == "status":
    sys.exit(0 if svc in st["existing_links"] else 1)
else:
    sys.exit(2)
""",
        )
        _write_exec(
            self.bin_dir / "ip",
            """#!/usr/bin/env python3
import json, os, sys
with open(os.environ["FAKE_STATE"]) as f:
    st = json.load(f)
if sys.argv[1:3] == ["link", "show"]:
    svc = sys.argv[3]
    sys.exit(0 if svc in st["existing_links"] else 1)
sys.exit(2)
""",
        )
        _write_exec(
            self.bin_dir / "dig",
            """#!/usr/bin/env python3
import json, os, sys
st_path = os.environ["FAKE_STATE"]
with open(st_path) as f:
    st = json.load(f)
server = ""
for a in sys.argv[1:]:
    if a.startswith("@"):
        server = a[1:]
        break
mode = st.get("dig_by_server", {}).get(server, st.get("dig_system", "ok")) if server else st.get("dig_system", "ok")
if isinstance(mode, list):
    idx = st.get("dig_calls_count", 0)
    st["dig_calls_count"] = idx + 1
    with open(st_path, "w") as f:
        json.dump(st, f)
    mode = mode[min(idx, len(mode) - 1)]
if mode == "ok":
    print(";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1")
    print("example.com. 60 IN A 192.0.2.10")
    sys.exit(0)
elif mode == "servfail":
    print(";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1")
    sys.exit(0)
elif mode == "empty":
    print(";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1")
    sys.exit(0)
elif mode == "timeout":
    print(";; connection timed out; no servers could be reached")
    sys.exit(9)
sys.exit(1)
""",
        )

    def run_helper(self, *args: str, omit_dig: bool = False) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(HOST_DNS), *args],
            env=self.env(omit_dig=omit_dig),
            text=True,
            capture_output=True,
            check=False,
        )

    def run_watchdog(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(WATCHDOG), *args],
            env=self.env(),
            text=True,
            capture_output=True,
            check=False,
        )


class HostDnsRegressionTests(unittest.TestCase):
    def test_nk1000_preserves_original_backup_across_retries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = FakeDnsEnv(tmp, "Darwin")
            backup = tmp / "dns-backup.json"
            r1 = env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup))
            self.assertEqual(r1.returncode, 0, r1.stderr)
            r2 = env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup))
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["127.0.0.1"])

            saved = json.loads(backup.read_text(encoding="utf-8"))
            self.assertEqual(saved["mode"], "manual")
            self.assertEqual(saved["servers"], ["192.0.2.53"])

            rr = env.run_helper("restore", "--service", "Wi-Fi", "--backup-file", str(backup))
            self.assertEqual(rr.returncode, 0, rr.stderr)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["192.0.2.53"])
            self.assertFalse(backup.exists())

    def test_nk1000_handles_auto_dns_and_multiple_manual_ips(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = FakeDnsEnv(tmp, "Darwin")
            env.update(macos_services={"Wi-Fi": []})
            backup = tmp / "dns-backup.json"
            self.assertEqual(env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup)).returncode, 0)
            self.assertEqual(env.run_helper("restore", "--service", "Wi-Fi", "--backup-file", str(backup)).returncode, 0)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], [])

            env.update(macos_services={"Wi-Fi": ["192.0.2.53", "198.51.100.53"]})
            self.assertEqual(env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup)).returncode, 0)
            # Refuses to overwrite backup belonging to a different service.
            diff_svc = env.run_helper("apply", "--service", "Ethernet", "--dns", "127.0.0.1", "--backup-file", str(backup))
            self.assertNotEqual(diff_svc.returncode, 0)
            self.assertEqual(env.run_helper("restore", "--service", "Wi-Fi", "--backup-file", str(backup)).returncode, 0)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["192.0.2.53", "198.51.100.53"])

    def test_nk1001_rejects_servfail_empty_timeout_missing_dig_and_unreadable(self) -> None:
        for bad_mode in ("servfail", "empty", "timeout"):
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                env = FakeDnsEnv(tmp, "Darwin")
                env.update(dig_by_server={"127.0.0.1": bad_mode})
                backup = tmp / "dns-backup.json"
                r = env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup))
                self.assertNotEqual(r.returncode, 0, f"expected failure for {bad_mode}")
                self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["192.0.2.53"])
                self.assertFalse(backup.exists())

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = FakeDnsEnv(tmp, "Darwin")
            backup = tmp / "dns-backup.json"
            r = env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup), omit_dig=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["192.0.2.53"])

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = FakeDnsEnv(tmp, "Darwin")
            env.update(read_fail=True)
            backup = tmp / "dns-backup.json"
            r = env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup))
            self.assertNotEqual(r.returncode, 0)
            self.assertFalse(backup.exists())

    def test_nk1001_rolls_back_when_system_verification_fails_after_apply(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = FakeDnsEnv(tmp, "Darwin")
            # Preflight @127.0.0.1 passes (1st), post-apply @127.0.0.1 passes (2nd),
            # post-apply system lookup fails (3rd), rollback system lookup passes (4th).
            env.update(dig_system=["ok", "ok", "servfail", "ok"])
            backup = tmp / "dns-backup.json"
            r = env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup))
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("Rollback succeeded", r.stderr)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["192.0.2.53"])
            self.assertFalse(backup.exists())

    def test_nk1002_linux_structured_ipv4_ipv6_dhcp_missing_link_and_repeat_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = FakeDnsEnv(tmp, "Linux")
            env.update(linux_links={"wlan0": ["192.0.2.53", "2001:db8::53"], "eth0": ["198.51.100.1"]})
            backup = tmp / "dns-backup.json"
            r = env.run_helper("apply", "--service", "wlan0", "--dns", "127.0.0.1", "--backup-file", str(backup))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(env.load()["linux_links"]["wlan0"], ["127.0.0.1"])
            self.assertEqual(env.load()["linux_links"]["eth0"], ["198.51.100.1"])

            # Restore called with switched default interface eth0 must still restore wlan0 only.
            rr = env.run_helper("restore", "--service", "eth0", "--backup-file", str(backup))
            self.assertEqual(rr.returncode, 0, rr.stderr)
            self.assertEqual(env.load()["linux_links"]["wlan0"], ["192.0.2.53", "2001:db8::53"])
            self.assertEqual(env.load()["linux_links"]["eth0"], ["198.51.100.1"])

            # Repeat restore is a safe no-op and never wipes user DNS.
            rr2 = env.run_helper("restore", "--service", "wlan0", "--backup-file", str(backup))
            self.assertEqual(rr2.returncode, 0, rr2.stderr)
            self.assertEqual(env.load()["linux_links"]["wlan0"], ["192.0.2.53", "2001:db8::53"])

            # Missing original interface leaves other interfaces untouched and keeps backup.
            env.update(linux_links={"wlan0": [], "eth0": ["198.51.100.1"]})
            self.assertEqual(env.run_helper("apply", "--service", "wlan0", "--dns", "127.0.0.1", "--backup-file", str(backup)).returncode, 0)
            env.update(existing_links=["eth0"])
            rmiss = env.run_helper("restore", "--service", "wlan0", "--backup-file", str(backup))
            self.assertNotEqual(rmiss.returncode, 0)
            self.assertTrue(backup.exists())
            self.assertEqual(env.load()["linux_links"]["eth0"], ["198.51.100.1"])

    def test_nk1003_and_nk1007_ownership_and_watchdog_distinguish_upstream_outage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = FakeDnsEnv(tmp, "Darwin")
            backup = tmp / "dns-backup.json"
            self.assertEqual(env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup)).returncode, 0)

            own = env.run_helper("is-owned", "--service", "Wi-Fi", "--backup-file", str(backup))
            self.assertEqual(own.returncode, 0)
            self.assertEqual(own.stdout.strip(), "owned")

            # Upstream outage: both local and upstream fail -> keeps filtering enabled (exit 3).
            env.update(dig_by_server={"127.0.0.1": "timeout", "9.9.9.9": "timeout"})
            cfg = tmp / "kaaval.conf"
            cfg.write_text("upstream = 9.9.9.9:53\n", encoding="utf-8")
            wd_up2 = env.run_watchdog("--service", "Wi-Fi", "--backup-file", str(backup), "--config", str(cfg), "--auto-recover")
            self.assertEqual(wd_up2.returncode, 3)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["127.0.0.1"])

            # Local fault while upstream works -> auto-recovers original DNS.
            env.update(dig_by_server={"127.0.0.1": "timeout", "9.9.9.9": "ok"}, dig_system="ok")
            wd_local = env.run_watchdog("--service", "Wi-Fi", "--backup-file", str(backup), "--config", str(cfg), "--auto-recover")
            self.assertEqual(wd_local.returncode, 0, wd_local.stderr)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["192.0.2.53"])
            self.assertFalse(backup.exists())

            # Manual DNS change after apply -> restore-if-owned leaves it untouched.
            env.update(dig_by_server={}, dig_system="ok")
            self.assertEqual(env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup)).returncode, 0)
            env.update(macos_services={"Wi-Fi": ["198.51.100.77"]})
            rno = env.run_helper("restore-if-owned", "--service", "Wi-Fi", "--backup-file", str(backup))
            self.assertEqual(rno.returncode, 0)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["198.51.100.77"])


if __name__ == "__main__":
    unittest.main()
