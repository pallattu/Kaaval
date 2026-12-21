# Migrating from NetKaaval pre-release (`v0.0.1`) to Kaaval

Because Kaaval has not had an official `1.0` release yet, all technical identifiers were cleanly renamed from `netkaaval` to `kaaval` (see [ADR 0006](../specs/adr/0006-kaaval-rebrand-and-compat.md)).

## What changed

| Item | Old (`v0.0.1` pre-release) | New |
| --- | --- | --- |
| GitHub repository | `pallattu/netkaaval` | `pallattu/Kaaval` |
| CLI binary | `netkaaval` | `kaaval` |
| Cargo crates | `netkaaval-*` | `kaaval-*` |
| Config & database | `netkaaval.conf`, `netkaaval.db` | `kaaval.conf`, `kaaval.db` |
| macOS app & LaunchDaemon | `NetKaaval.app`, `dev.pallattu.netkaaval` | `Kaaval.app`, `dev.pallattu.kaaval` |
| macOS data folder | `~/Library/Application Support/NetKaaval` | `~/Library/Application Support/Kaaval` |
| Linux `systemd` unit | `netkaaval.service` | `kaaval.service` |
| Environment variables | `NETKAAVAL_*` | `KAAVAL_*` |

## Clean upgrade steps for `v0.0.1` testers

Existing `NetKaaval` folders and backups are never deleted automatically.

- **macOS:** Uninstall the old `NetKaaval` background service from the old menu bar app (or restore Wi-Fi DNS first), then install the new `Kaaval-*.dmg` and click **Install Background Service…**.
- **Linux / Raspberry Pi:** Stop and disable `netkaaval.service` before installing the new `kaaval` `.deb` or `.tar.gz`, then copy any custom rules from `/etc/netkaaval` if desired.
