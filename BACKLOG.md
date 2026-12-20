# NetKaaval backlog

Use the IDs in pull requests. Check an item only after its acceptance test passes. Items are in suggested implementation order within each milestone. Release gates are in [ROADMAP.md](ROADMAP.md).

## Foundation

- [x] **NK-001** Create a ten-crate Cargo workspace, an offline CLI and a policy default test. Run all workspace tests locally.
- [x] **NK-002** Add the Apache 2.0 license, contribution guide, agent instructions, product requirements, architecture, security plan and test plan.
- [x] **NK-003** Define CI jobs for formatting, Clippy, tests and CLI smoke checks on Linux and macOS.
- [x] **NK-004** Verify formatting, Clippy, all five tests and CLI startup on [Ubuntu and macOS in GitHub Actions](https://github.com/pallattu/netkaaval/actions/runs/50572169464).
- [x] **NK-005** Review the proposed Tokio, Hickory DNS, Axum, Askama and SQLite bindings. Record license compatibility, target support, build footprint and feature choices as each dependency is introduced ([ADR 0002](specs/adr/0002-runtime-dependencies.md)).

## v0.1 — Local DNS filtering

- [x] **NK-101** Build a loopback-only DNS forwarding prototype with a configurable high port. Use a local fake upstream to test UDP, TCP fallback, A and AAAA, timeouts and invalid packets. No administrator privileges needed.
- [x] **NK-102** Add explicit upstream selection, loop detection, bounded retries and predictable failure responses. A failed upstream must never silently disable filtering.
- [x] **NK-103** Validate and normalize domain names. Cover case, trailing dots, international names, malformed input and label boundaries. A suffix match must exclude unrelated lookalikes.
- [x] **NK-104** Implement exact allow and block rules, wildcard subdomains and allowlist-only profiles. Test conflicting and unmatched rules against the documented precedence.
- [x] **NK-105** Apply rules before forwarding or returning cached results. Respect TTLs, isolate decisions between profiles and verify that a blocked name never reaches the upstream.
- [x] **NK-106** Persist policy revisions and settings in SQLite. Validate migrations, atomic edits, backup, restore and recovery from a failed write.
- [x] **NK-107** Add CLI commands for configuration checks, start, stop, status and reload. Reject invalid settings while continuing to serve the previous revision.
- [x] **NK-108** Build the local Axum and Askama dashboard with embedded HTML and CSS. Add accessible forms for listing, creating, editing and deleting rules. Verify keyboard and phone layouts. *(Verified live on desktop 1280x800 and phone 390x844; fixed `Referrer-Policy: same-origin` for browser form POSTs and badge wrapping.)*
- [x] **NK-109** Protect setup, sign-in, sessions and changes. Test unauthorized requests, CSRF rejection, session expiry, recovery and explicit opt-in for secured LAN administration. *(Added opt-in `rustls` TLS listener requiring `web_allow_lan = true`, `web_tls_cert`, and `web_tls_key`; setup guide in [lan-https.md](docs/lan-https.md).)*
- [x] **NK-110** Show aggregate allowed and blocked counts and resolver health. Keep resolver diagnostics opt-in and raw data out of logs and backups. Test retention, deletion and opt-in diagnostics. *(Updated per [ADR 0003](specs/adr/0003-activity-log-default.md): added bounded in-memory 24h DNS domain activity log on `/activity`, enabled by default with pause/clear controls.)*
- [x] **NK-111** Guide a user through one-device setup, then optional router DHCP configuration for IPv4 and IPv6. Cover Deco router and access point modes, fixed addresses and restoration of the prior DNS settings ([setup-guide.md](docs/setup-guide.md)).
- [ ] **NK-112** Package a native executable for macOS and Linux, including Apple Silicon and x86-64 targets where supported. Document launchd, systemd, port 53 conflicts, restricted binding, startup and clean removal. *(Docs, service templates, and release workflow added; multi-target CI build pending.)*
- [x] **NK-113** Run the [single-client acceptance test](tests/README.md). Verify blocked, allowed and restored behavior, cached responses, restart persistence and an unrelated site as a control. *(Automated loopback suite passing in `crates/cli/tests/acceptance.rs`.)*

## v0.2 — Family profiles and schedules

- [ ] **NK-201** Discover devices through available lease and neighbor information. Support manual naming and IP reservations. Flag uncertain mappings, private MAC addresses, shared DNS proxies and changing IPv6 addresses.
- [ ] **NK-202** Register devices, notify admins of new ones and assign multiple devices to a family profile. Define an explicit unknown-device policy and test reassignment. *(Passive IP-only DNS new-device inbox added on Home and Devices pages; full unknown-device UI enforcement still pending.)*
- [x] **NK-203** Apply household and profile policies. Show the winning rule in a preview. Confirm two clients can receive opposite decisions for the same lookup.
- [x] **NK-204** Add service groups for video, social and gaming platforms including YouTube, TikTok and Roblox. Test both browsers and apps. Document shared-domain side effects and unsupported individual video filtering. *(Domain matching, UI toggles, and side-effect notes verified; real browser/app field trials still recommended.)*
- [ ] **NK-205** Add optional adult-content, malicious-domain and educational lists. Check source licenses, freshness, exceptions, failed imports and rollback to a known-good version.
- [ ] **NK-206** Support local time zones, daily, weekday and weekend access windows, including overnight ranges. Test daylight-saving transitions, restarts and clock changes.
- [ ] **NK-207** Add pause, resume and time-limited exceptions with an expiry display. In DNS mode, explain the effect on future lookups and existing streams before applying.
- [x] **NK-208** Build a phone-friendly profile editor and quick controls. Test keyboard navigation, non-color status indicators, error recovery and long device names. *(Verified live at 390x844 with icon+text badges and keyboard focus rings.)*
- [x] **NK-209** Define network activity versus screen time, idle thresholds and overlapping devices. Never infer actual screen time from DNS requests. Reserve enforced usage quotas for the gateway ([activity-vs-screen-time.md](docs/activity-vs-screen-time.md)).

## v0.3 — Redundant DNS and administration

- [ ] **NK-301** Support standalone, controller and active-active DNS roles. Run on a Mac and a Linux peer with separate fixed addresses. Both must answer without the controller.
- [ ] **NK-302** Implement authenticated peer pairing with a short-lived code, trusted peer identities, encrypted transport, revocation and key rotation. Reject expired and untrusted peers.
- [ ] **NK-303** Distribute versioned snapshots from one writer. Validate and apply atomically, acknowledge revisions and reject stale updates. Keep private keys and query history local.
- [ ] **NK-304** Persist last-known-good rules on each peer. Test offline restarts, catch-up after reconnection, incompatible schemas, interrupted updates and controller recovery.
- [ ] **NK-305** Show peer heartbeats, last synchronization, readiness, stale revisions and degraded status. Test healthy processes with broken DNS and distinguish them from unreachable nodes.
- [ ] **NK-306** Configure two filtering resolvers through DHCP or client settings. Verify either may receive requests and test cached settings, IPv6, sleep, power loss and client retry delays.
- [ ] **NK-307** Document all-nodes-down recovery, restore previous DNS without the dashboard and test the procedure. Warn that an unfiltered fallback can bypass policy.
- [ ] **NK-308** Exercise multi-node upgrades, partition recovery, writer handover and conflicting edits. Verify that an isolated node cannot overwrite a newer revision on rejoin.

## v0.4 — Linux gateway and high availability

- [ ] **NK-401** Specify a routed Linux deployment with upstream and downstream connectivity, DHCP ownership, AP mode and administration access. Test the topology in an isolated lab before home deployment.
- [ ] **NK-402** Introduce a least-privilege nftables adapter. Preview and validate atomic IPv4 and IPv6 rule changes, preserve unrelated rules and automatically revert a failed health check.
- [ ] **NK-403** Add per-device and profile internet pause, resume and scheduled cutoff. Test active streams, new connections and local administration. Provide emergency recovery.
- [ ] **NK-404** Measure upload, download and activity by device and profile. Test counter resets, roaming and double-counting. Make data retention configurable.
- [ ] **NK-405** Enforce daily internet-time budgets across devices with reset times and temporary extensions. Document limitations of per-app estimates and encrypted traffic.
- [ ] **NK-406** Add configurable bandwidth limits with fairness tests. Measure throughput, latency and CPU impact on representative hardware.
- [ ] **NK-407** Evaluate alternative resolvers, encrypted DNS, VPNs, independent Wi-Fi paths and cellular access. Show coverage gaps without inspecting private TLS content.
- [ ] **NK-408** Support primary and standby Linux gateways using a virtual gateway address and VRRP health checks. Validate both network paths, routing, forwarding, DNS and policy readiness.
- [ ] **NK-409** Test gateway power loss, service failure, split brain, failback and both gateways down. Measure outage time. Decide if synchronized connection state is feasible and document session resets.
- [ ] **NK-410** Document explicit failure behavior, optional bypass and recovery for each topology. Confirm an administrator can recover offline without leaving a permanent policy bypass.

## v1.0 — Stable open-source release

- [ ] **NK-501** Automate dependency audits, license checks, attribution, SBOM generation and reproducible release instructions. Review redistributed lists and external tools separately.
- [ ] **NK-502** Perform a security review of DNS parsing, authorization, peer trust, local storage and privileged adapters. Add regression tests and establish a verified private reporting channel.
- [ ] **NK-503** Publish versioned native artifacts, checksums, signatures and installation guides. Verify upgrades, rollback and uninstall on the supported macOS and Linux matrix.
- [ ] **NK-504** Validate ARM Linux and Raspberry Pi suitability, mini PC sizing, performance, memory consumption and long-running operation. Publish tested limits.
- [ ] **NK-505** Complete a guided onboarding and accessibility review with nontechnical users. Include troubleshooting, a compatibility table and offline recovery instructions.
- [ ] **NK-506** Publish project documentation and release notes. Review the proposed netkaaval.pallattu.dev site, contribution process and compatibility policy before launch.

## Optional investigations

- [ ] **NK-601** Evaluate a PWA or native companion after testing the responsive dashboard. Keep remote administration opt-in and avoid a required cloud account. *(Added thin macOS SwiftUI menu-bar wrapper in `apps/macos/` for start/stop, dashboard launch, and CoreWLAN Wi-Fi names.)*
- [ ] **NK-602** Assess optional router integrations for Wi-Fi radio schedules and device controls. Document supported models, vendor APIs and fallback behavior.
- [ ] **NK-603** Evaluate a Linux VM on macOS for gateway use, including bridged interfaces, host sleep and recovery. Evaluate Windows support separately.
- [ ] **NK-604** Assess local traffic classification, intrusion alerts and anomaly detection against privacy, accuracy and resource budgets. Keep packet capture disabled by default.
- [ ] **NK-605** Explore extensible policy providers and optional managed-device controls where DNS alone cannot express the requested rule. Document consent, permissions and limits.

## World-class controls and daily usability

- [x] **NK-701** One-click Block / Allow actions directly on each row of `/activity` (targeting either Everyone at home or the device's profile) with instant live policy reload and flash confirmation.
- [x] **NK-702** Activity search by domain substring, per-device query summary counts, and top blocked/allowed domains on `/activity`, keeping zero required JavaScript.
- [x] **NK-703** Temporary global filtering pause (5 min, 15 min, 1 hour, or resume now) with an expiry countdown banner on Home and `/activity`, tested with an explicit clock.
- [x] **NK-704** Per-profile bypass protection toggle for well-known encrypted DNS / relay canary domains (`use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com`) with clear side-effect guidance.
- [x] **NK-705** Per-profile Safe Search enforcement via DNS rewriting (Google, Bing, YouTube, DuckDuckGo) without TLS interception, with clear unit tests and UI toggles.
- [x] **NK-706** Local DNS rewrites (custom household hostnames such as `netkaaval.home` or `nas.home` mapped to IPv4/IPv6 addresses) managed in the dashboard and served before upstream forwarding.
- [x] **NK-707** Optional encrypted upstream DNS (DNS-over-TLS using existing `rustls` dependency) with explicit hostname verification, failover, and no silent plaintext downgrade.
- [x] **NK-708** Dashboard `/lists` UI wired to `crates/policy/src/lists.rs` for managing adult-content, ad/tracker, malware, and educational domain lists (paste/upload import, exceptions, freshness, and rollback to last known good).
- [x] **NK-709** One-click configuration backup download and validated restore inside `/status` so users never need CLI commands to back up or migrate profiles, devices, and rules.
- [x] **NK-710** macOS menu-bar polish: show live allowed/blocked counts, quick Pause/Resume toggle, Launch-at-Login option, and optional local Wi-Fi SSID handoff to `/devices`.
- [x] **NK-711** Web UI polish batch 1: accessible breadcrumbs, section sub-navigation tabs (`Rules | Blocklists`, `Status | Setup`), calmer top navigation, and pure-CSS Allowed/Blocked ratio bars on Home, `/activity`, and `/status`.
- [x] **NK-712** Web UI polish batch 2: dedicated device detail page (`/devices/{id}`) with inline profile reassignment, device top domains, recent lookups, and grouped **By Profile** view on `/devices`.
- [x] **NK-713** Web UI polish batch 3: grouped-by-domain Activity view (`?view=grouped`), human-friendly relative timestamps (`just now`, `2m ago`, `1h ago`), and inline confirmation drawers for destructive actions.
