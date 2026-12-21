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

## Moving from an older pre-release checkout

No `1.0` release existed under the previous name, so fresh installs use Kaaval paths directly with no legacy aliases retained. If you tested an early pre-release checkout and want to keep your saved settings:

1. Restore your Mac or router DNS to Automatic first and stop the old background service.
2. Back up the old database file and copy it into `~/Library/Application Support/Kaaval/kaaval.db` (macOS) or `~/.config/kaaval/kaaval.db` (Linux).
3. Copy your config into `kaaval.conf`, updating any `db_path` reference to `kaaval.db` and verifying `upstream = ...` uses the singular key.
4. Run `kaaval check --config <path>` before starting the Kaaval service.
5. Keep the original backup copy until you verify filtering, profiles, and schedules match your expectations.

## Rollback

If an upgrade or config move fails, restore the original DNS settings to Automatic (or run `host-dns.sh restore`), stop `dev.pallattu.kaaval` / `kaaval.service`, and keep your backed-up database untouched until the issue is resolved.
