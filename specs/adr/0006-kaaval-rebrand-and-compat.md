# ADR 0006: Clean pre-release rename from NetKaaval to Kaaval

Status: Accepted (updated for pre-1.0 clean rename)
Date: 2026-12-20

## Context

The project has expanded beyond DNS filtering into unified household cybersecurity (network security, native Rust antivirus/endpoint protection, parental controls, device management, threat detection, privacy protection, and public Threat Radar). Because only an early `v0.0.1` pre-release has been published and no official `1.0` release exists yet, keeping legacy `netkaaval` crate, binary, service, and config names would carry unnecessary debt permanently.

## Decision

1. **Public identity:** Repository is `pallattu/Kaaval`, public site is `https://kaaval.pallattu.dev`, and tagline is **Kaaval: Open-source cybersecurity for households, developers, and AI-powered systems.**
2. **Clean technical rename (pre-1.0):**
   - Cargo workspace crates renamed `netkaaval-*` to `kaaval-*`, CLI package/binary renamed `netkaaval` to `kaaval`.
   - Default database and config names: `kaaval.db`, `kaaval.conf`, `activity.db`, `kaaval.home`.
   - Service/app identifiers: `Kaaval.app`, `KaavalMenuBar`, `dev.pallattu.kaaval`, `dev.pallattu.kaaval.menubar`, `dev.pallattu.kaaval.dashboard`, `kaaval.service`, `kaaval-app://`, `KaavalDesktop/1.0`.
   - Environment variables: `KAAVAL_*`.
   - Release artifacts: `Kaaval-<version>-macos-<arch>.dmg`, `kaaval_<version>_<arch>.deb`, `kaaval-rpi-<version>-arm64.tar.gz`, `kaaval-<os>-<arch>.tar.gz`.
   - Config directories: `~/Library/Application Support/Kaaval` on macOS, `/etc/kaaval` or `~/.config/kaaval` on Linux.
3. **Consequences:** Pre-release `v0.0.1` testers moving to the renamed build perform a clean one-time install under `Kaaval.app` / `kaaval.service` (old `NetKaaval` folders are left untouched so nothing is deleted automatically). See [migration-kaaval.md](../../docs/migration-kaaval.md).
