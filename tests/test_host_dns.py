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
INSTALL_MACOS = REPO_ROOT / "packaging" / "launchd" / "install-macos.sh"
UNINSTALL_MACOS = REPO_ROOT / "packaging" / "launchd" / "uninstall-macos.sh"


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

    def test_nk1007_watchdog_respects_strict_outage_policy_without_log_spam(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = FakeDnsEnv(tmp, "Darwin")
            backup = tmp / "dns-backup.json"
            cfg = tmp / "kaaval.conf"
            cfg.write_text("upstream = 9.9.9.9:53\noutage_policy = strict\n", encoding="utf-8")
            self.assertEqual(env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup)).returncode, 0)

            # Healthy state must stay quiet even under strict policy.
            wd_ok = env.run_watchdog("--service", "Wi-Fi", "--backup-file", str(backup), "--config", str(cfg), "--auto-recover")
            self.assertEqual(wd_ok.returncode, 0)
            self.assertEqual(wd_ok.stderr, "")

            # Local fault under strict policy keeps filtering active (exit 4).
            env.update(dig_by_server={"127.0.0.1": "timeout", "9.9.9.9": "ok"})
            wd_strict = env.run_watchdog("--service", "Wi-Fi", "--backup-file", str(backup), "--config", str(cfg), "--auto-recover")
            self.assertEqual(wd_strict.returncode, 4)
            self.assertIn("outage_policy=strict", wd_strict.stderr)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["127.0.0.1"])
            self.assertTrue(backup.exists())

            # Invalid outage_policy value must be rejected (exit 2), never silently default to recover.
            bad_cfg = tmp / "bad.conf"
            bad_cfg.write_text("upstream = 9.9.9.9:53\noutage_policy = strcit\n", encoding="utf-8")
            wd_bad = env.run_watchdog("--service", "Wi-Fi", "--backup-file", str(backup), "--config", str(bad_cfg), "--auto-recover")
            self.assertEqual(wd_bad.returncode, 2)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["127.0.0.1"])

    def test_nk1003_uncertain_ownership_unknown_user_and_mixed_servers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = FakeDnsEnv(tmp, "Darwin")
            _write_exec(env.bin_dir / "launchctl", f"#!/usr/bin/env bash\necho \"launchctl $*\" >> '{env.calls_file}'\nexit 0\n")
            _write_exec(env.bin_dir / "dscl", "#!/usr/bin/env bash\nexit 1\n")

            app_dir = tmp / "app"
            app_dir.mkdir()
            plist = tmp / "dev.pallattu.kaaval.plist"
            watchdog_plist = tmp / "dev.pallattu.kaaval-watchdog.plist"
            bin_dest = tmp / "kaaval-bin"
            plist.write_text("plist", encoding="utf-8")
            bin_dest.write_text("bin", encoding="utf-8")
            backup = app_dir / "dns-backup.json"
            self.assertEqual(env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup)).returncode, 0)

            base_env = env.env()
            base_env.update({
                "KAAVAL_APP_DIR": str(app_dir),
                "KAAVAL_PLIST_DEST": str(plist),
                "KAAVAL_WATCHDOG_PLIST": str(watchdog_plist),
                "KAAVAL_BIN_DEST": str(bin_dest),
                "KAAVAL_HOST_DNS_HELPER": str(HOST_DNS),
            })

            # 1. Read DNS failure -> uninstall aborts and keeps service & backup intact.
            env.update(read_fail=True)
            rf = subprocess.run(["bash", str(UNINSTALL_MACOS)], env=base_env, text=True, capture_output=True, check=False)
            self.assertNotEqual(rf.returncode, 0)
            self.assertTrue(plist.exists())
            self.assertTrue(backup.exists())

            # 2. Legacy backup without ownership metadata -> uncertain -> uninstall aborts.
            env.update(read_fail=False)
            legacy = app_dir / "dns-backup.json"
            legacy_txt = app_dir / "dns-backup.txt"
            backup.unlink()
            legacy_txt.write_text("192.0.2.53\n", encoding="utf-8")
            lf = subprocess.run(["bash", str(UNINSTALL_MACOS)], env=base_env, text=True, capture_output=True, check=False)
            self.assertNotEqual(lf.returncode, 0)
            self.assertTrue(plist.exists())
            self.assertTrue(legacy_txt.exists())
            legacy_txt.unlink()

            # 3. Unknown invoking user (no KAAVAL_APP_DIR / SUDO_USER / KAAVAL_USER) -> aborts safely.
            nouser_env = env.env()
            nouser_env.pop("SUDO_USER", None)
            nouser_env.pop("KAAVAL_USER", None)
            nouser_env.pop("KAAVAL_APP_DIR", None)
            nouser_env.update({
                "KAAVAL_PLIST_DEST": str(plist),
                "KAAVAL_WATCHDOG_PLIST": str(watchdog_plist),
                "KAAVAL_BIN_DEST": str(bin_dest),
                "KAAVAL_HOST_DNS_HELPER": str(HOST_DNS),
            })
            nf = subprocess.run(["bash", str(UNINSTALL_MACOS)], env=nouser_env, text=True, capture_output=True, check=False)
            self.assertNotEqual(nf.returncode, 0)
            self.assertTrue(plist.exists())

            # 4. Mixed server list preserves any extra DNS server the user added.
            env.update(macos_services={"Wi-Fi": ["192.0.2.53"]})
            self.assertEqual(env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(legacy)).returncode, 0)
            env.update(macos_services={"Wi-Fi": ["127.0.0.1", "198.51.100.77"]})
            mf = subprocess.run(["bash", str(UNINSTALL_MACOS)], env=base_env, text=True, capture_output=True, check=False)
            self.assertEqual(mf.returncode, 0, mf.stderr)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["192.0.2.53", "198.51.100.77"])

    def test_nk1003_uninstall_restores_before_unload_and_aborts_on_restore_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = FakeDnsEnv(tmp, "Darwin")
            _write_exec(env.bin_dir / "launchctl", f"#!/usr/bin/env bash\necho \"launchctl $*\" >> '{env.calls_file}'\nexit 0\n")
            _write_exec(env.bin_dir / "dscl", "#!/usr/bin/env bash\nexit 1\n")

            app_dir = tmp / "app"
            app_dir.mkdir()
            plist = tmp / "dev.pallattu.kaaval.plist"
            watchdog_plist = tmp / "dev.pallattu.kaaval-watchdog.plist"
            bin_dest = tmp / "kaaval-bin"
            plist.write_text("plist", encoding="utf-8")
            watchdog_plist.write_text("wd", encoding="utf-8")
            bin_dest.write_text("bin", encoding="utf-8")
            backup = app_dir / "dns-backup.json"

            self.assertEqual(env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup)).returncode, 0)
            env.calls_file.write_text("", encoding="utf-8")

            base_env = env.env()
            base_env.update({
                "KAAVAL_APP_DIR": str(app_dir),
                "KAAVAL_PLIST_DEST": str(plist),
                "KAAVAL_WATCHDOG_PLIST": str(watchdog_plist),
                "KAAVAL_BIN_DEST": str(bin_dest),
                "KAAVAL_HOST_DNS_HELPER": str(HOST_DNS),
            })

            # If restore fails, uninstall must abort and leave resolver files intact.
            env.update(dig_system="servfail")
            fail_res = subprocess.run(["bash", str(UNINSTALL_MACOS)], env=base_env, text=True, capture_output=True, check=False)
            self.assertNotEqual(fail_res.returncode, 0)
            self.assertTrue(plist.exists())
            self.assertTrue(bin_dest.exists())
            self.assertNotIn("launchctl bootout system/dev.pallattu.kaaval", env.calls_file.read_text(encoding="utf-8"))

            # When restore succeeds, DNS is restored BEFORE launchctl bootout runs.
            env.update(dig_system="ok", macos_services={"Wi-Fi": ["127.0.0.1"]})
            env.calls_file.write_text("", encoding="utf-8")
            ok_res = subprocess.run(["bash", str(UNINSTALL_MACOS)], env=base_env, text=True, capture_output=True, check=False)
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["192.0.2.53"])
            self.assertFalse(plist.exists())
            self.assertFalse(watchdog_plist.exists())
            self.assertFalse(bin_dest.exists())
            self.assertIn("router DHCP DNS", ok_res.stdout)
            calls = env.calls_file.read_text(encoding="utf-8")
            self.assertLess(calls.index("networksetup -setdnsservers Wi-Fi 192.0.2.53"), calls.index("launchctl bootout system/dev.pallattu.kaaval"))

            # Manual override -> uninstall removes service without clobbering user DNS.
            plist.write_text("plist", encoding="utf-8")
            bin_dest.write_text("bin", encoding="utf-8")
            self.assertEqual(env.run_helper("apply", "--service", "Wi-Fi", "--dns", "127.0.0.1", "--backup-file", str(backup)).returncode, 0)
            env.update(macos_services={"Wi-Fi": ["198.51.100.88"]})
            ov_res = subprocess.run(["bash", str(UNINSTALL_MACOS)], env=base_env, text=True, capture_output=True, check=False)
            self.assertEqual(ov_res.returncode, 0, ov_res.stderr)
            self.assertEqual(env.load()["macos_services"]["Wi-Fi"], ["198.51.100.88"])
            self.assertFalse(bin_dest.exists())

    def test_nk1004_install_preview_migrate_rollback_and_watchdog_plist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = FakeDnsEnv(tmp, "Darwin")
            _write_exec(env.bin_dir / "launchctl", f"#!/usr/bin/env bash\necho \"launchctl $*\" >> '{env.calls_file}'\nexit 0\n")
            _write_exec(env.bin_dir / "plutil", "#!/usr/bin/env bash\nexit 0\n")
            _write_exec(env.bin_dir / "pgrep", "#!/usr/bin/env bash\nexit 1\n")
            _write_exec(env.bin_dir / "chown", "#!/usr/bin/env bash\nexit 0\n")

            stage = tmp / "stage"
            stage.mkdir()
            inst_copy = stage / "install-macos.sh"
            inst_copy.write_text(INSTALL_MACOS.read_text(encoding="utf-8"), encoding="utf-8")
            inst_copy.chmod(0o755)
            fake_bin = stage / "kaaval"
            _write_exec(fake_bin, "#!/usr/bin/env bash\necho NEW_BIN\nexit 0\n")
            (stage / "host-dns.sh").write_text(HOST_DNS.read_text(encoding="utf-8"), encoding="utf-8")
            (stage / "host-dns.sh").chmod(0o755)
            (stage / "dns-watchdog.sh").write_text(WATCHDOG.read_text(encoding="utf-8"), encoding="utf-8")
            (stage / "dns-watchdog.sh").chmod(0o755)

            app_dir = tmp / "app"
            app_dir.mkdir()
            cfg = app_dir / "kaaval.conf"
            cfg.write_text("listen = 127.0.0.1:5354\nweb_listen = 127.0.0.1:8080\nupstream = 9.9.9.9:53\n", encoding="utf-8")
            plist = tmp / "dev.pallattu.kaaval.plist"
            watchdog_plist = tmp / "dev.pallattu.kaaval-watchdog.plist"
            bin_dest = tmp / "kaaval-bin"
            bin_dest.write_text("#!/usr/bin/env bash\necho OLD_BIN\n", encoding="utf-8")
            bin_dest.chmod(0o755)
            plist.write_text("OLD_PLIST", encoding="utf-8")

            inst_env = env.env()
            inst_env.update({
                "KAAVAL_APP_DIR": str(app_dir),
                "KAAVAL_PLIST_DEST": str(plist),
                "KAAVAL_WATCHDOG_PLIST": str(watchdog_plist),
                "KAAVAL_BIN_DEST": str(bin_dest),
                "KAAVAL_WATCHDOG_DEST": str(tmp / "libexec" / "dns-watchdog.sh"),
                "KAAVAL_HELPER_DEST": str(tmp / "libexec" / "host-dns.sh"),
            })

            # Preview flags local-only port 5354 without modifying config.
            prev = subprocess.run(["bash", str(inst_copy), "--preview"], env=inst_env, text=True, capture_output=True, check=False)
            self.assertEqual(prev.returncode, 0, prev.stderr)
            self.assertIn("local-only DNS on port 5354", prev.stdout)
            self.assertIn("127.0.0.1:5354", cfg.read_text(encoding="utf-8"))

            # Failed live DNS probe rolls back binary, plist, and config cleanly.
            env.update(dig_system="servfail")
            fail = subprocess.run(["bash", str(inst_copy), "--migrate-household"], env=inst_env, text=True, capture_output=True, check=False)
            self.assertNotEqual(fail.returncode, 0)
            self.assertIn("Rolling back", fail.stderr)
            self.assertIn("OLD_BIN", bin_dest.read_text(encoding="utf-8"))
            self.assertEqual(plist.read_text(encoding="utf-8"), "OLD_PLIST")
            self.assertIn("127.0.0.1:5354", cfg.read_text(encoding="utf-8"))

            # Successful install with --migrate-household and --install-watchdog verifies port 53 and writes watchdog plist.
            env.update(dig_system="ok")
            ok = subprocess.run(["bash", str(inst_copy), "--migrate-household", "--install-watchdog"], env=inst_env, text=True, capture_output=True, check=False)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("Ready (household DNS verified on port 53)!", ok.stdout)
            self.assertIn("listen = 0.0.0.0:53", cfg.read_text(encoding="utf-8"))
            self.assertTrue((app_dir / "kaaval.conf.pre-household.bak").exists())
            self.assertIn("NEW_BIN", bin_dest.read_text(encoding="utf-8"))
            self.assertTrue(watchdog_plist.exists())
            self.assertIn("dev.pallattu.kaaval-watchdog", watchdog_plist.read_text(encoding="utf-8"))

            # Missing dig must NOT claim live DNS verification succeeded.
            nodig_env = env.env(omit_dig=True)
            nodig_env.update({
                "KAAVAL_APP_DIR": str(app_dir),
                "KAAVAL_PLIST_DEST": str(plist),
                "KAAVAL_WATCHDOG_PLIST": str(watchdog_plist),
                "KAAVAL_BIN_DEST": str(bin_dest),
            })
            for tool in ("install", "launchctl", "plutil", "pgrep", "chown", "cp", "rm", "seq", "sleep"):
                for d in ("/usr/bin", "/bin", "/opt/homebrew/bin"):
                    cand = Path(d) / tool
                    target = tmp / "bin-nodig" / tool
                    if cand.exists() and not target.exists():
                        target.symlink_to(cand)
                        break
            nodig = subprocess.run(["bash", str(inst_copy)], env=nodig_env, text=True, capture_output=True, check=False)
            self.assertEqual(nodig.returncode, 0, nodig.stderr)
            self.assertIn("unverified: dig not found", nodig.stdout)

    def test_nk1039_install_hardens_config_mode_umask_and_service_user(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = FakeDnsEnv(tmp, "Darwin")
            env.update(dig_system="ok")
            _write_exec(env.bin_dir / "launchctl", f"#!/usr/bin/env bash\necho \"launchctl $*\" >> '{env.calls_file}'\nexit 0\n")
            _write_exec(env.bin_dir / "plutil", "#!/usr/bin/env bash\nexit 0\n")
            _write_exec(env.bin_dir / "pgrep", "#!/usr/bin/env bash\nexit 1\n")
            _write_exec(env.bin_dir / "chown", "#!/usr/bin/env bash\nexit 0\n")

            stage = tmp / "stage"
            stage.mkdir()
            inst_copy = stage / "install-macos.sh"
            inst_copy.write_text(INSTALL_MACOS.read_text(encoding="utf-8"), encoding="utf-8")
            inst_copy.chmod(0o755)
            _write_exec(stage / "kaaval", "#!/usr/bin/env bash\nexit 0\n")

            app_dir = tmp / "app"
            app_dir.mkdir()
            cfg = app_dir / "kaaval.conf"
            cfg.write_text("listen = 0.0.0.0:53\nupstream = 9.9.9.9:53\n", encoding="utf-8")
            cfg.chmod(0o644)
            plist = tmp / "dev.pallattu.kaaval.plist"
            bin_dest = tmp / "kaaval-bin"

            inst_env = env.env()
            inst_env.update({
                "KAAVAL_APP_DIR": str(app_dir),
                "KAAVAL_PLIST_DEST": str(plist),
                "KAAVAL_BIN_DEST": str(bin_dest),
            })

            bad_user = subprocess.run(
                ["bash", str(inst_copy), "--service-user", "bad;user"],
                env=inst_env, text=True, capture_output=True, check=False,
            )
            self.assertEqual(bad_user.returncode, 2)

            ok = subprocess.run(
                ["bash", str(inst_copy), "--system-dir", "--service-user", "_kaaval"],
                env=inst_env, text=True, capture_output=True, check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(cfg.stat().st_mode & 0o777, 0o600)
            plist_text = plist.read_text(encoding="utf-8")
            self.assertIn("<key>Umask</key>", plist_text)
            self.assertIn("<integer>63</integer>", plist_text)
            self.assertIn("<key>UserName</key>", plist_text)
            self.assertIn("<string>_kaaval</string>", plist_text)
            self.assertNotIn("KAAVAL_ALLOW_USER_CONFIG", plist_text)

            # Default user-dir install sets migration override explicitly.
            ok_user = subprocess.run(
                ["bash", str(inst_copy)],
                env=inst_env, text=True, capture_output=True, check=False,
            )
            self.assertEqual(ok_user.returncode, 0, ok_user.stderr)
            self.assertIn("KAAVAL_ALLOW_USER_CONFIG", plist.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
