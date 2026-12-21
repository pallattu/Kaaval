# Evaluations and research notes (NK-602, NK-603, NK-604, NK-605)

## Router integrations (NK-602)

- **Scope:** Optional integrations for Wi-Fi radio schedules, client pausing, and VLAN tags on compatible home routers (for example OpenWrt, TP-Link Deco, UniFi).
- **Current recommendation:** Keep Kaaval vendor-neutral first. Rely on standard DHCP DNS assignment and the documented Linux gateway adapter (`nftables`) for enforcement.
- **Fallback behavior:** When no router API integration is configured or reachable, Kaaval continues DNS filtering and labels controls as `Block new lookups` instead of `Pause internet`.
- **Vendor API caveats:** Consumer mesh systems (including Deco) rarely expose stable local read/write APIs and may change firmware authentication without notice. Any future adapter must stay opt-in, least-privilege, and disabled by default.

## Linux VM on macOS and Windows support (NK-603)

- **macOS DNS host:** Supported natively as a LaunchDaemon plus optional SwiftUI menu-bar app (`apps/macos/`).
- **Linux VM gateway on macOS:** Feasible for lab testing with a bridged NIC, but host sleep, lid closing, and macOS power management drop forwarded LAN traffic. For always-on household routing, prefer a dedicated low-power Linux mini PC or Raspberry Pi over a laptop VM.
- **Windows:** Native DNS resolver compilation should be validated separately in CI before promising Windows service support; Hyper-V/WSL2 networking introduces extra NAT boundaries that prevent drop-in LAN gateway mode.

## Local traffic classification and privacy budgets (NK-604)

- **Policy:** Raw packet capture stays disabled by default.
- **Implemented pure building blocks:**
  - `crates/firewall/src/detection.rs`: `IntrusionCorrelator` aggregates denied inbound firewall events without storing packet payloads (`NK-864`).
  - `crates/firewall/src/detection.rs`: `AnomalyDetector` tracks aggregate per-device byte baselines with a learning period, firmware-update suppression, and strict alert-only behavior (`NK-865`).
- **Privacy guarantee:** Aggregate counters and in-memory alerts stay local and are excluded from SQLite backups and peer synchronization.

## Extensible policy providers and managed-device controls (NK-605)

- **DNS limit:** DNS filtering cannot distinguish individual pages/videos on a shared domain, enforce per-app timers on encrypted traffic, or scan downloaded files.
- **Future providers:** Optional integrations (such as OS Screen Time, Family Link, or MDM profiles) require explicit user consent, separate credentials, and clear reporting of which limits come from DNS vs the device itself.
- **Core rule:** Kaaval must remain useful locally without cloud accounts, telemetry, or required companion apps.

## PWA vs. native companion wrapper (NK-601)

- **Decision:** Keep the responsive server-rendered dashboard for phones and browsers, and ship thin native desktop wrappers (`WKWebView` + SwiftUI menu bar on macOS; `WebKitGTK` + `pkexec` on Linux) rather than a required PWA.
- **Why:** Native wrappers integrate directly with `launchd`/`systemd` lifecycle, OS confirmation prompts, local DNS backup/restore, and loopback-only origin restriction (`NK-917`) without a JavaScript build step or service-worker cache staleness.
- **Remote access:** Remains strictly opt-in over user-configured LAN HTTPS (`NK-109`); no cloud account is required.
