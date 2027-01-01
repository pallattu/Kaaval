# Changelog

All notable changes to Kaaval are documented here.

## `0.0.7` (Pre-release)

**Before you upgrade:**

- Everyone must sign in again once.
- If you block unknown devices, register any device that uses encrypted DNS (DoH), or it will be blocked.
- If you run a backup DNS computer, its profiles, schedules, devices and related settings are replaced by the main computer's at the first sync.
- If you host your own malware definitions, sign them and set `KAAVAL_DEFS_PUBKEY_HEX`.
- Choose your time zone once on the Schedules page. Until you do, schedules do not follow daylight saving.
- Lists you added yourself now also block subdomains of the names on them. Add an allow rule or a security exception for a subdomain you need.

**Changes:**

- Fixed dashboard access control (`NK-1119`, `NK-1120`, `NK-1121`, `NK-1126`, `NK-1145`, `NK-1146`): the two-hour idle limit now applies to every session, revoking a phone ends its dashboard session, phone sessions cannot perform sensitive actions without a password sign-in, issuing enrollment or phone pairing codes needs a sign-in within the last 15 minutes, enrollment fields are validated, and restoring a backup no longer reactivates revoked devices. Everyone must sign in once after upgrading.
- Fixed protection packs (`NK-1147`, `NK-1150`): the ads and adult content lists load again, the Smart-TV list uses its new address, and a pack without an active list no longer shows as enabled. The malware pack now uses HaGeZi's Threat Intelligence Feeds (mini, GPL-3.0) because abuse.ch closed the public URLhaus download. Installs that had the pack enabled switch automatically. The malware and Smart-TV packs now also block subdomains of listed names, and a security exception for a listed name frees those subdomains too.
- Encrypted DNS (DoH) queries now follow the rules, limits and activity of the device that sent them (`NK-1122`). If you block unknown devices, a device that uses DoH must now be registered.
- Editing a rule keeps the profile it applies to (`NK-1123`).
- The database and backups can be read only by the user that runs Kaaval (`NK-1124`), and downloading a backup needs a sign-in within the last 15 minutes (`NK-1125`). On macOS and Linux, other accounts that read the database file directly lose access.
- Enrollment codes are longer and are cancelled after five wrong guesses (`NK-1127`). Failed sign-in and recovery attempts are counted per device, so one device can no longer lock the administrator out (`NK-1128`).
- The privacy page now lists the connections Kaaval makes to update malware definitions and lists, and installers include all third-party license texts.
- Downloaded malware definitions must now be signed by the project's key and unexpired (`NK-1132`). The advanced remote update takes a manifest address instead of a revision and checksum. If you host your own definitions, set `KAAVAL_DEFS_PUBKEY_HEX` to your public key.
- Fixed DNS answers for names with underscores, other names that are not hostnames, and the DNS root (`NK-1148`, `NK-1161`).
- Backup DNS peers now mirror profiles, the default action, schedules, service groups, devices, local rewrites and Safe Search in one transaction (`NK-1136`, `NK-1149`, `NK-1155`). **The first sync after upgrading replaces these settings on the backup.** Device names and hardware addresses are sent only to backup DNS peers, household admins and the shared cluster token, over the pinned TLS connection.
- Profiles follow a device with a saved hardware address when its IP address changes (`NK-1137`, `NK-1156`).
- The newest pause or exception now replaces an older one (`NK-1152`), a change that cannot be made active is reported (`NK-1158`), and restoring a backup no longer blocks peer sync (`NK-1154`).
- Quarantine keeps the original file if the item cannot be recorded (`NK-1153`), a definition rollback stays in place until a newer revision (`NK-1160`), and peer status shows the revision the peer reported (`NK-1159`).
- Android widget buttons can no longer be triggered by other apps (`NK-1157`).
- Sites that hide behind another name (CNAME) are now blocked if that other name is blocked (`NK-1140`), and lists you add yourself and the adult content pack also block subdomains (`NK-1141`).
- Safe Search now returns working addresses (`NK-1142`), and schedules follow daylight saving once you choose a time zone (`NK-1143`).
- DNS is harder to fool with forged replies (`NK-1139`), and one device can no longer use up all connections (`NK-1144`).
- Setup, recovery codes, enrollment codes and phone pairing codes can be used only once, even by two requests at the same moment (`NK-1129`, `NK-1130`, `NK-1134`).
- Quarantine actions and malware definition changes need a sign-in within the last 15 minutes (`NK-1131`). Restoring a file no longer brings back its setuid or setgid bit and refuses folders replaced by a symbolic link (`NK-1133`).
- Malware scans check the file they opened and cannot hang on special files (`NK-1099`), and a failed scan no longer blocks the next one (`NK-1135`). Bursts of file changes are found wherever they start (`NK-1138`).
- LAN hygiene scans now include local AI and homelab services, run faster and cannot be held up by one slow device (`NK-1097`, `NK-1098`, `NK-1100`).
- Linux gateway rules, which are not connected to the running server yet, now end on time by themselves, survive a restart and report damaged settings (`NK-1084`, `NK-1086`, `NK-1089`, `NK-1092`).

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
