#!/usr/bin/env python3
"""Offline migration, backup-before-migration, and rollback tests for NK-942.

Simulates moving a legacy pre-release `netkaaval` installation to `kaaval`
under both macOS (`launchd`) and Ubuntu (`systemd`) directory layouts using
only synthetic temporary directories and Python's standard library. Never
modifies host DNS, routes, firewall rules, or system services.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import sqlite3
import tempfile
import unittest


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def seed_legacy_install(root: pathlib.Path, platform: str) -> dict[str, pathlib.Path]:
    """Create a synthetic legacy `netkaaval` layout with saved state."""
    if platform == "macos":
        old_data = root / "Library" / "Application Support" / "NetKaaval"
        new_data = root / "Library" / "Application Support" / "Kaaval"
        old_svc = root / "Library" / "LaunchDaemons" / "dev.pallattu.netkaaval.plist"
        new_svc = root / "Library" / "LaunchDaemons" / "dev.pallattu.kaaval.plist"
        old_svc_name = "dev.pallattu.netkaaval"
        new_svc_name = "dev.pallattu.kaaval"
    elif platform == "ubuntu":
        old_data = root / ".config" / "netkaaval"
        new_data = root / ".config" / "kaaval"
        old_svc = root / "etc" / "systemd" / "system" / "netkaaval.service"
        new_svc = root / "etc" / "systemd" / "system" / "kaaval.service"
        old_svc_name = "netkaaval.service"
        new_svc_name = "kaaval.service"
    else:
        raise ValueError(f"unsupported platform: {platform}")

    old_data.mkdir(parents=True, exist_ok=True)
    old_svc.parent.mkdir(parents=True, exist_ok=True)
    backup_dir = root / "backups"
    state_file = root / "service-state.json"

    old_db = old_data / "netkaaval.db"
    conn = sqlite3.connect(old_db)
    try:
        conn.executescript(
            """
            CREATE TABLE profiles (id TEXT PRIMARY KEY, name TEXT NOT NULL);
            CREATE TABLE rules (id TEXT PRIMARY KEY, profile_id TEXT, domain TEXT NOT NULL, action TEXT NOT NULL);
            CREATE TABLE schedules (id TEXT PRIMARY KEY, profile_id TEXT, window TEXT NOT NULL);
            CREATE TABLE devices (id TEXT PRIMARY KEY, name TEXT NOT NULL, ip TEXT NOT NULL, profile_id TEXT);
            CREATE TABLE credentials (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            """
        )
        conn.execute("INSERT INTO profiles VALUES ('kids', 'Kids')")
        conn.execute("INSERT INTO rules VALUES ('r1', 'kids', 'social.example', 'block')")
        conn.execute("INSERT INTO schedules VALUES ('s1', 'kids', '21:00-07:00')")
        conn.execute("INSERT INTO devices VALUES ('d1', 'Study Tablet', '192.0.2.10', 'kids')")
        conn.execute("INSERT INTO credentials VALUES ('admin_hash', '$argon2id$synthetic-hash')")
        conn.execute("INSERT INTO credentials VALUES ('paired_peer', 'peer-backup-1:fp-abc123')")
        conn.commit()
    finally:
        conn.close()

    old_conf = old_data / "netkaaval.conf"
    old_conf.write_text(
        f"listen = 127.0.0.1:5353\n"
        f"upstream = 127.0.0.1:5354\n"
        f"db_path = {old_db}\n",
        encoding="utf-8",
    )
    old_svc.write_text(f"service={old_svc_name}\n", encoding="utf-8")
    state_file.write_text(
        json.dumps({"active_services": [old_svc_name], "enabled_services": [old_svc_name]}),
        encoding="utf-8",
    )

    return {
        "old_data": old_data,
        "new_data": new_data,
        "old_db": old_db,
        "old_conf": old_conf,
        "old_svc": old_svc,
        "new_svc": new_svc,
        "backup_dir": backup_dir,
        "state_file": state_file,
        "old_svc_name": pathlib.Path(old_svc_name),
        "new_svc_name": pathlib.Path(new_svc_name),
    }


def backup_before_migration(paths: dict[str, pathlib.Path]) -> dict[str, str]:
    backup_dir = paths["backup_dir"]
    backup_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(paths["old_db"], backup_dir / "netkaaval.db.bak")
    shutil.copy2(paths["old_conf"], backup_dir / "netkaaval.conf.bak")
    manifest = {
        "db_sha256": sha256_file(paths["old_db"]),
        "conf_sha256": sha256_file(paths["old_conf"]),
        "bak_db_sha256": sha256_file(backup_dir / "netkaaval.db.bak"),
        "bak_conf_sha256": sha256_file(backup_dir / "netkaaval.conf.bak"),
    }
    if manifest["db_sha256"] != manifest["bak_db_sha256"]:
        raise RuntimeError("database backup checksum mismatch")
    if manifest["conf_sha256"] != manifest["bak_conf_sha256"]:
        raise RuntimeError("config backup checksum mismatch")
    (backup_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


def migrate_to_kaaval(paths: dict[str, pathlib.Path], expected_manifest: dict[str, str]) -> None:
    backup_dir = paths["backup_dir"]
    if sha256_file(backup_dir / "netkaaval.db.bak") != expected_manifest["db_sha256"]:
        raise RuntimeError("refusing migration: backup database checksum verification failed")
    if sha256_file(backup_dir / "netkaaval.conf.bak") != expected_manifest["conf_sha256"]:
        raise RuntimeError("refusing migration: backup config checksum verification failed")

    new_data = paths["new_data"]
    new_data.mkdir(parents=True, exist_ok=True)
    new_db = new_data / "kaaval.db"
    new_conf = new_data / "kaaval.conf"

    shutil.copy2(backup_dir / "netkaaval.db.bak", new_db)
    conf_text = (backup_dir / "netkaaval.conf.bak").read_text(encoding="utf-8")
    updated_conf = conf_text.replace(str(paths["old_db"]), str(new_db))
    new_conf.write_text(updated_conf, encoding="utf-8")

    # Stop/disable legacy service and enable only the single kaaval service.
    paths["new_svc"].write_text(f"service={paths['new_svc_name']}\n", encoding="utf-8")
    paths["state_file"].write_text(
        json.dumps(
            {
                "active_services": [str(paths["new_svc_name"])],
                "enabled_services": [str(paths["new_svc_name"])],
            }
        ),
        encoding="utf-8",
    )


def rollback_migration(paths: dict[str, pathlib.Path], expected_manifest: dict[str, str]) -> None:
    backup_dir = paths["backup_dir"]
    bak_db = backup_dir / "netkaaval.db.bak"
    bak_conf = backup_dir / "netkaaval.conf.bak"
    if sha256_file(bak_db) != expected_manifest["db_sha256"]:
        raise RuntimeError("backup database failed integrity check during rollback")
    if sha256_file(bak_conf) != expected_manifest["conf_sha256"]:
        raise RuntimeError("backup config failed integrity check during rollback")

    shutil.copy2(bak_db, paths["old_db"])
    shutil.copy2(bak_conf, paths["old_conf"])
    if paths["new_svc"].exists():
        paths["new_svc"].unlink()
    paths["state_file"].write_text(
        json.dumps(
            {
                "active_services": [str(paths["old_svc_name"])],
                "enabled_services": [str(paths["old_svc_name"])],
            }
        ),
        encoding="utf-8",
    )


def read_snapshot(db_path: pathlib.Path) -> dict[str, list[tuple]]:
    conn = sqlite3.connect(db_path)
    try:
        return {
            table: conn.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()
            for table in ("profiles", "rules", "schedules", "devices", "credentials")
        }
    finally:
        conn.close()


class TestMigrationNk942(unittest.TestCase):
    def _verify_platform(self, platform: str) -> None:
        with tempfile.TemporaryDirectory(prefix=f"kaaval-nk942-{platform}-") as tmp:
            root = pathlib.Path(tmp)
            paths = seed_legacy_install(root, platform)
            orig_db_bytes = paths["old_db"].read_bytes()
            orig_conf_bytes = paths["old_conf"].read_bytes()
            orig_snapshot = read_snapshot(paths["old_db"])

            manifest = backup_before_migration(paths)
            migrate_to_kaaval(paths, manifest)

            new_db = paths["new_data"] / "kaaval.db"
            new_conf = paths["new_data"] / "kaaval.conf"
            self.assertTrue(new_db.exists())
            self.assertTrue(new_conf.exists())
            self.assertIn(f"db_path = {new_db}", new_conf.read_text(encoding="utf-8"))
            self.assertIn("upstream = 127.0.0.1:5354", new_conf.read_text(encoding="utf-8"))
            self.assertEqual(read_snapshot(new_db), orig_snapshot)

            svc_state = json.loads(paths["state_file"].read_text(encoding="utf-8"))
            self.assertEqual(svc_state["active_services"], [str(paths["new_svc_name"])])
            self.assertEqual(svc_state["enabled_services"], [str(paths["new_svc_name"])])
            self.assertEqual(len(svc_state["active_services"]), 1)

            # Mutate active migrated db to prove rollback restores original bytes cleanly.
            conn = sqlite3.connect(new_db)
            try:
                conn.execute("INSERT INTO rules VALUES ('r2', 'kids', 'broken.example', 'block')")
                conn.commit()
            finally:
                conn.close()

            rollback_migration(paths, manifest)
            self.assertEqual(paths["old_db"].read_bytes(), orig_db_bytes)
            self.assertEqual(paths["old_conf"].read_bytes(), orig_conf_bytes)
            self.assertEqual(read_snapshot(paths["old_db"]), orig_snapshot)
            self.assertFalse(paths["new_svc"].exists())
            rolled_state = json.loads(paths["state_file"].read_text(encoding="utf-8"))
            self.assertEqual(rolled_state["active_services"], [str(paths["old_svc_name"])])

    def test_macos_migration_single_service_and_rollback(self) -> None:
        self._verify_platform("macos")

    def test_ubuntu_migration_single_service_and_rollback(self) -> None:
        self._verify_platform("ubuntu")

    def test_corrupted_backup_refuses_migration(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kaaval-nk942-corrupt-") as tmp:
            root = pathlib.Path(tmp)
            paths = seed_legacy_install(root, "ubuntu")
            manifest = backup_before_migration(paths)
            (paths["backup_dir"] / "netkaaval.db.bak").write_bytes(b"corrupted")
            with self.assertRaises(RuntimeError):
                migrate_to_kaaval(paths, manifest)
            self.assertFalse((paths["new_data"] / "kaaval.db").exists())


if __name__ == "__main__":
    unittest.main()
