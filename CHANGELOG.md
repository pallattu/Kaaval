# Changelog

All notable changes to Kaaval are documented here.

## Unreleased

- Fixed dashboard access control (`NK-1119`, `NK-1120`, `NK-1121`, `NK-1126`, `NK-1145`, `NK-1146`): the two-hour idle limit now applies to every session, revoking a phone ends its dashboard session, phone sessions cannot perform sensitive actions without a password sign-in, issuing enrollment or phone pairing codes needs a sign-in within the last 15 minutes, enrollment fields are validated, and restoring a backup no longer reactivates revoked devices. Everyone must sign in once after upgrading.

## `0.0.6` (Pre-release)

- Completed security hardening (`NK-1036` through `NK-1051`): Argon2id concurrency and brute-force limits, DNS rebinding and Host header guards, quarantine symlink and manifest hardening, LaunchDaemon ownership checks, Touch ID Keychain access control with session idle/step-up limits, WebAuthn ES256 and `ring`-backed crypto, per-device revocable peer credentials, TUF-style manifest expiration and key rotation, deterministic parser fuzz suite, per-client DNS rate limiting and anomaly alerts, local DoT/DoH and Apple `.mobileconfig` export, streaming Aho-Corasick scanning, drop-zone filesystem watcher, offline attack-surface auditing, opt-in LAN hygiene scanning, and Linux `nftables` gateway / WireGuard split-DNS profiles.
- Added offline supply-chain reachability and triage (`NK-1052` through `NK-1061`): feed bundle contract, prod vs dev dependency filtering, CVE-to-symbol index, static reachability for JS/TS, Python, and Rust, Threat Radar urgency triage, OpenVEX v0.2.0 export, `kaaval-audit` CLI and GitHub Action, minimal safe upgrade planner, MCP checks, and the local MIT VS Code extension under `packages/vscode/` (tested in CI).
- Added IoT and smart-home protection (`NK-1062` through `NK-1069`): passive offline fingerprinting, offline hardware EOL and firmware audit correlation, opt-in LAN hygiene checks (including RTSP, ONVIF, MQTT, and local AI/homelab ports), Smart-TV telemetry summaries, LAN-Only IoT mode with expiring firmware-update windows, DoH/DoT bypass badges, zero-cloud family link safety checker, and the guided household hygiene checklist.
- Unified `/downloads/` with verified `install.sh` (SHA-256 and SLSA provenance check before `sudo`), double-click Windows `Install-Kaaval.cmd`, and bundled `install-pi.sh` in Linux release archives.
- Surfaced enrolled peer **Last check-in** and **Health** badges (`Healthy`, `Stale revision`, `Degraded DNS`, `Unreachable`, `Revoked`) on `/status#backup-peer` (`NK-305`) and added multi-node partition, writer-handover, and stale-rejoin rejection tests (`NK-308`).
- Expanded `docs/migration-kaaval.md` with offline macOS/Ubuntu backup-before-migration and rollback tests (`NK-942`), split endpoint/verification dashboard handlers (`NK-1022`), added a synthetic household journey test (`NK-724`), documented household feed redistribution (`NK-997`), and published `docs/endpoint-quality-report.md` (`NK-971`).

## `0.0.5` (Pre-release)

- Added zero-dependency iOS and Android companion app scaffolds with QR pairing (Versions 5-6), `kaaval://` deep links, quick-pause widgets, and a mobile CI workflow for iOS simulator and Android debug builds.
- Added host mDNS advertiser, mobile pairing API, and inline macOS Touch ID login prompt.
- Added local OS-verified password recovery (`NK-1024`, `NK-1026`), `NK-821` pause controls, `NK-903` network preflight checks, Ed25519 update verification, and pinned-TLS peer sync.
- Moved Supply Chain into a tab inside Vulnerabilities on the public site and updated download links for `v0.0.4`.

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
