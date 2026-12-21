# ADR 0006: Kaaval rebrand and backwards compatibility

Status: Accepted
Date: 2026-12-20

## Context

The project has expanded beyond DNS filtering into unified household cybersecurity (network security, antivirus/endpoint planning, parental controls, device management, threat detection, and privacy protection). The repository and user-facing product are renaming from **NetKaaval** to **Kaaval** (`pallattu/Kaaval`).

## Decision

1. **Public identity:** Repository is `pallattu/Kaaval`. Product title and tagline are **Kaaval: Open-source cybersecurity for your entire household.** The existing Shield + `K` icon already represents Kaaval cleanly.
2. **Preserve existing technical identifiers for zero-breakage upgrades (`NK-942`):**
   - Keep Cargo crate names, the `netkaaval` binary name, LaunchDaemon label (`dev.pallattu.netkaaval`), systemd unit (`netkaaval.service`), macOS bundle ID (`dev.pallattu.netkaaval.menubar`), Keychain service (`dev.pallattu.netkaaval.dashboard`), and config directories (`~/Library/Application Support/NetKaaval`, `/etc/netkaaval`).
   - Ship a `kaaval` symlink alias next to `netkaaval` in macOS and Debian installers so both CLI names work identically.
   - Create a one-time `netkaaval.db.pre-kaaval.bak` backup during macOS service upgrades when an existing database is present.
3. **Consequences:** Existing installations keep all saved profiles, devices, rules, schedules, Touch ID Keychain trust, and running LaunchDaemon/systemd ownership without duplicate services or broken permissions.
