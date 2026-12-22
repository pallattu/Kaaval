# Changelog

All notable changes to Kaaval are documented here.

## `0.0.4` (Pre-release)

- Added Windows (`x86_64-pc-windows-msvc`) build support with a token-authenticated loopback-only control endpoint (`crates/cli/src/control.rs`) and `USERPROFILE` home-folder fallback for endpoint quick scans.
- Added PowerShell installer, uninstaller, and zip packaging scripts (`packaging/windows/`) plus Windows CI and release artifacts (`kaaval-windows-x86_64.zip` + `.sha256`).
- Fixed macOS `apps/macos/build.sh` to pass `-target <arch>-apple-macos<LSMinimumSystemVersion>` so both Apple Silicon and Intel `.dmg` builds target macOS 13.0+ instead of locking to the build runner OS version.
- Added direct Apple Silicon, Intel Mac, and Windows download links on `kaaval.pallattu.dev/downloads/`.

## `0.0.3` (Pre-release)

- Cleanly renamed crates, CLI binary (`kaaval`), config/database names (`kaaval.conf`, `kaaval.db`), desktop apps (`Kaaval.app`), LaunchDaemon (`dev.pallattu.kaaval`), `systemd` unit (`kaaval.service`), and release artifacts.
- Added `kaaval init --dir <path> --household` and defaulted macOS and Raspberry Pi installers to household LAN/port-53 mode scoped to private subnets.
- Fixed macOS `KaavalMenuBar` `listen` / `0.0.0.0` handling for **Protect This Mac (Wi-Fi DNS)…** and absolute tool paths (`/usr/sbin/netstat`, `/sbin/ifconfig`) for GUI-launched LAN discovery.
- Superseded ADR 0007 for first-party local endpoint protection and removed external ClamAV checks/prompts.
- Added dependency-free local endpoint crates: `kaaval-signatures`, `kaaval-scanner`, `kaaval-intelligence`, `kaaval-updater`, `kaaval-quarantine`, `kaaval-heuristics`, `kaaval-monitor`, and `kaaval-behavior`.
- Added CLI subcommands `kaaval scan`, `kaaval update-defs`, and `kaaval quarantine`, plus authenticated `POST /endpoint/scan` and synthetic quality/rollback harness (`endpoint_quality.rs`).
- Launched multi-route `kaaval.pallattu.dev` static product site and Threat Radar sample preview with strict CSP, responsive navigation, container-query platform matrix, and stdlib feed normalizer (`scripts/ingest_radar.py`).
- Added CI checks enforcing dependency approval (`deps-approved` label) and preventing external antivirus commands in runtime code.

## `0.0.2` (Pre-release)

- Added left-sidebar navigation, 6-capability Home dashboard, `/endpoint`, `/privacy`, and 4-role setup wizard.
- Added SQLite `activity.db` (WAL, `0600` on Unix, 24h retention), **By device** grouping, MAC/vendor/hostname enrichment, and opt-in peer activity API.
- Added zero-config defaults: Quad9 upstream, 4 curated threat feed packs, one-click Kids profile template, and 30-minute false-positive allow.
- Added Shield + `K` icon, Dock visibility, Touch ID Keychain fix, launch-time update prompt, and grouped menu-bar submenus.

## `0.0.1` (Initial pre-release)

- Initial DNS forwarder (UDP/TCP + optional DoT), pure policy engine, SQLite storage, authenticated local dashboard, family profiles, schedules, threat feeds, alerts, macOS menu-bar wrapper, Debian package, and Raspberry Pi bundle.
