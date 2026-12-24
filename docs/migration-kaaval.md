# Kaaval Rename and Fresh-Release Notes (`NK-941`, `NK-942`)

Per [ADR 0006](../specs/adr/0006-kaaval-rebrand-and-compat.md), the project uses **Kaaval** across all crates, binaries, services, config paths, and installers starting with the pre-1.0 releases.

**Tagline:** Kaaval: Open-source cybersecurity for households, developers, and AI-powered systems.

## Current identifiers

| Area | Identifier |
| --- | --- |
| Repository | `https://github.com/pallattu/Kaaval` |
| Public site | `https://kaaval.pallattu.dev` |
| CLI binary | `kaaval` |
| Config and database | `kaaval.conf`, `kaaval.db`, `activity.db` |
| macOS app & LaunchDaemon | `Kaaval.app`, `dev.pallattu.kaaval`, `dev.pallattu.kaaval.menubar`, `dev.pallattu.kaaval.dashboard` |
| macOS data directory | `~/Library/Application Support/Kaaval` |
| Linux service & data | `kaaval.service`, `/etc/kaaval` or `~/.config/kaaval` |
| Desktop action scheme | `kaaval-app://` |
| Environment prefix | `KAAVAL_*` |
| Release artifacts | `Kaaval-<version>-macos-<arch>.dmg`, `kaaval_<version>_<arch>.deb`, `kaaval-rpi-<version>-arm64.tar.gz` |

## Signing identities and update channels

| Area | Current status |
| --- | --- |
| macOS app signing & notarization | Local ad-hoc signing until Developer ID certificate and notarization credentials are configured (`NK-503`, `NK-901`). |
| Linux package & release checksums | SHA-256 checksums published with release artifacts; GPG/cosign signing identity follows `NK-503`. |
| Update channels | Pre-release builds ship through GitHub Releases (`stable` channel planned after `1.0`). Signed definition and app manifests verify Ed25519 signature, version, target, and SHA-256 before activation (`NK-914`). |
| Service ownership | Only one background DNS service should own port 53 at a time: `dev.pallattu.kaaval` on macOS (`launchd`) or `kaaval.service` on Ubuntu (`systemd`). |

## Moving from an older pre-release checkout

No `1.0` release existed under the previous name, so fresh installs use Kaaval paths directly with no legacy aliases retained. If you tested an early pre-release checkout and want to keep your saved settings:

1. Restore your Mac or router DNS to Automatic first and stop the old background service (`dev.pallattu.netkaaval` or `netkaaval.service`).
2. Create a timestamped backup of the old database and config, and record their SHA-256 checksums before changing anything.
3. Verify the backup checksum matches the source, then copy the database into `~/Library/Application Support/Kaaval/kaaval.db` (macOS) or `~/.config/kaaval/kaaval.db` (Ubuntu).
4. Copy your config into `kaaval.conf`, updating any `db_path` reference to `kaaval.db` and verifying `upstream = ...` uses the singular key.
5. Run `kaaval check --config <path>` before starting the Kaaval service.
6. Start only `dev.pallattu.kaaval` (macOS) or `kaaval.service` (Ubuntu). Confirm only one service is active and listening.
7. Keep the original backup copy until you verify filtering, profiles, rules, schedules, credentials, and paired devices match your expectations.

## Single-service ownership and rollback checklist

- Confirm the old service (`netkaaval`) is stopped and disabled before enabling `kaaval`.
- Confirm profiles, rules, schedules, devices, and admin credentials match the pre-migration backup.
- Confirm local DNS checks pass with `kaaval check` and `GET /status` reports the expected policy revision.
- If an upgrade or config move fails:
  1. Restore the original DNS settings to Automatic (or run `host-dns.sh restore`).
  2. Stop `dev.pallattu.kaaval` / `kaaval.service`.
  3. Verify the pre-migration backup SHA-256 checksum matches your recorded value.
  4. Restore the backed-up database and config byte-for-byte into the previous path and re-enable the prior service only after confirming `kaaval` is stopped.
  5. Keep the backup copy untouched until the issue is resolved.

## Automated verification

`tests/test_migration_nk942.py` exercises the offline backup-before-migration, SHA-256 verification, SQLite state preservation (profiles, rules, schedules, devices, credentials), single-service ownership, and byte-for-byte rollback flow for both macOS `launchd` and Ubuntu `systemd` directory layouts using synthetic temporary directories. Physical host verification on live macOS and Ubuntu machines remains tracked under `NK-942`.
