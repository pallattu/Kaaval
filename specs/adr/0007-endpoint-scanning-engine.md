# ADR 0007: Endpoint scanning engine decision (NK-949, NK-960)

Status: Superseded (external ClamAV option superseded on 2026-12-20 by first-party native Rust engine below)
Date: 2026-12-20

## Context

Kaaval is expanding from DNS-based household network protection into local antivirus and endpoint protection (`NK-949` through `NK-956`, `NK-960` through `NK-971`). The workspace is Apache-2.0 licensed, forbids `unsafe` Rust, and must keep DNS filtering running reliably even if endpoint scanning fails, pauses, or is not configured.

## Historical evaluation (superseded)

Earlier on 2026-12-20, an optional external ClamAV (`clamscan` / `clamd`) subprocess adapter was selected to avoid GPL-2.0 linking and initial signature maintenance. That decision is **superseded** (`NK-960`) so Kaaval owns its full scanning engine, detection logic, and signature database without bundling, invoking, or requiring any external antivirus engine.

## Current decision (native Rust engine, `NK-949`, `NK-960` through `NK-971`)

1. **First-party Rust implementation:** Build Kaaval's scanning engine, signature format, matching logic, and reviewed definition database independently inside this Rust workspace (`kaaval-scanner`, `kaaval-signatures`, `kaaval-intelligence`, `kaaval-updater`, `kaaval-quarantine`, `kaaval-heuristics`, `kaaval-monitor`, `kaaval-behavior`).
2. **Offline-first, no external engines:** Do not copy ClamAV code, bundle or invoke `clamscan`/`clamd`/`freshclam`, require third-party signatures, or upload user files to a scanning service.
3. **DNS isolation invariant (`NK-945`):** Endpoint scanning runs strictly isolated from the DNS forwarder path. A missing, stopped, crashed, or busy scanner never interrupts household DNS filtering.
4. **Honest status reporting (`NK-961`):** Until the native scanner and local definitions are installed and a scan finishes cleanly, Home and `/endpoint` display **Scanning unavailable** and **Not scanned yet**. Never report a device as clean after an incomplete, skipped, or failed scan.
5. **Dependencies (`NK-962`):** Prefer the Rust standard library, existing approved workspace crates, and platform APIs. Explicit repository owner approval is required before adding any new runtime, build, development, or test dependency.
6. **Testing and coexistence:** Automated tests use only harmless synthetic fixtures and never store or execute live malware. Installing or running Kaaval must never alter or disable other antivirus software on the device.

## Permissions and platform scope

- Scans of user-selected folders run unprivileged where possible; elevated access is only requested explicitly when a user chooses broader system paths.
- Target platforms are macOS and Ubuntu/Debian first, optional on Raspberry Pi where RAM allows, and planned for Windows (`NK-925`). Smart TVs, consoles, and other DNS-only devices never report file scans (`NK-948`).
- Signature updates (`kaaval-updater`, `NK-966`) are signed, verified before atomic activation, and updated separately from DNS threat feeds with last-known-good rollback.
