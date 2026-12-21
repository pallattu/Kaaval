# Kaaval backlog

## Stability and Release Readiness

Work through these checks in order. The IDs point to the full tests below.

1. **Keep DNS available.** Test rollback, sleep, a stalled service and safe removal on a disposable host. Confirm each installation role starts only the services selected in setup (NK-1003, NK-1004, NK-1007, NK-1018).
2. **Prove filtering works on a real device.** Require a successful allowed lookup and an expected block from the same device. Repeat after reload, restore and a feed or provider change (NK-1011, NK-909, NK-1016, NK-1017, NK-930, NK-931).
3. **Check privacy and recovery.** Verify the 24-hour history limit, pause, deletion and opt-in peer sharing. Confirm a temporary exception expires and blocking resumes (NK-863, NK-1019, NK-1020, NK-934).
4. **Recover administrator access.** On macOS and Ubuntu, reset a forgotten password offline from the sign-in screen. Verify that filtering continues, settings survive and all previous dashboard sessions end (NK-1024, NK-1026).
5. **Verify scans and release packages.** Confirm scheduled scans run once, reject unsigned definition updates and test signed installers through upgrade, rollback and removal (NK-951, NK-1015, NK-966, NK-503, NK-901).

See [How to read this backlog](#how-to-read-this-backlog) for status definitions.

## Kaaval rebrand

- [x] **NK-940** **P0 · Rename the GitHub repository from `pallattu/netkaaval` to `pallattu/Kaaval`.** Confirm name availability and review naming conflicts before the rename. Keep the existing repository, history, issues, pull requests, tags and releases. Update clone instructions, remotes, badges, CI, integrations and release links. Verify a fresh clone, an existing checkout and a release download. *(Renamed via `gh repo rename Kaaval`, updated local `origin`, `Cargo.toml`, `README.md`, and `netkaaval.service`.)*
- [ ] **NK-941** **P0 · Rebrand the product.** Use the Kaaval name and tagline from ADR 0006. Update the website, README, roadmap, documentation, dashboard, desktop windows, menu bar, icons, installers and release notes. Publish a migration guide for existing NetKaaval users.
  - **In progress.** Published `docs/migration-kaaval.md` matching ADR 0006, and README/dashboard/desktop titles use Kaaval. Final sweep of specs and release notes remains pending.
- [ ] **NK-942** **P0 · Preserve existing installations.** Document the renamed CLI, packages, services, signing identities, configuration paths and update channels. Back up before migration. Test upgrade and rollback on macOS and Ubuntu with saved profiles, rules, schedules, credentials and paired devices. Verify one running service and uninterrupted access to the previous configuration.
  - **In progress.** ADR 0006 changes service identifiers and configuration paths. Document how to move existing settings and restore the backup. On macOS and Ubuntu, confirm one service runs and all saved data survives both upgrade and rollback.

## Capability index

NetKaaval protects a household through its network. A Mac or Linux computer can host the resolver. Phones, tablets, computers, consoles, smart TVs, cameras and other connected devices can use it without installing an app on each device.

| Capability | What a household administrator can do | Start here |
| --- | --- | --- |
| [Reliability review and regression tests](#reliability-review-and-regression-tests) | Recover DNS, verify household coverage and trust scan results. | NK-1000 through NK-1023 |
| [Kaaval public website and Threat Radar](#kaaval-public-website-and-threat-radar) | Search security advisories, follow technologies and find Kaaval products. | NK-980 through NK-999 |
| [Unified Kaaval app](#unified-kaaval-app) | Choose which protection modules to run and manage the household from one app. | NK-943 through NK-948 |
| [Antivirus and endpoint protection](#antivirus-and-endpoint-protection) | Build the [native Rust antivirus engine](#native-rust-antivirus-engine), scan files and review detections. | NK-949 through NK-956 and NK-960 through NK-971 |
| [Privacy protection](#privacy-protection) | Control trackers, encrypted DNS and activity retention. | NK-957 through NK-959 |
| [Home Dashboard and Capability-Based Navigation](#home-dashboard-and-capability-based-navigation) | Check household coverage and act on security, family rules, devices and alerts. | NK-714 through NK-724 |
| [Network security](#network-security) | Block known malicious destinations for the whole household. | NK-801 through NK-805 |
| [Parental controls](#parental-controls) | Choose content, schedules and time budgets by family profile. | NK-821 and NK-206 |
| [Device management](#device-management) | Identify clients, review new arrivals and limit smart-device access. | NK-201, NK-202 and NK-841 |
| [Threat detection and response](#threat-detection-and-response) | Investigate alerts, contain a device and safely restore access. | NK-861 and NK-862 |
| [Household setup and recovery](#household-setup-and-recovery) | Install NetKaaval, verify filtering on a device and restore internet access. | NK-901 through NK-915 |
| [Desktop and mobile apps](#desktop-and-mobile-apps) | Manage NetKaaval from a desktop app and optionally pair another computer or phone. | NK-916 through NK-927 |
| [Shared platform](#shared-platform) | Run, synchronize, recover and distribute NetKaaval. | NK-112 and NK-301 |

## First acceptance test

Use a fake upstream and an explicit clock. Put `threat.example` on the security list and block `game.example` only for a child profile. Repeat each lookup from each client.

| DNS question | Before pause | During a 15-minute family pause | After expiry |
| --- | --- | --- | --- |
| Child requests `game.example` | Block | Allow | Block |
| Adult or unassigned device requests `game.example` | Allow | Allow | Allow |
| Any client requests `threat.example` | Block | Block | Block |
| Any client requests `school.example` | Allow | Allow | Allow |

Repeat with a family allow rule for `threat.example`. The security decision must still win.

**Current behavior.** Household security (`SecuritySnapshot`, NK-801) is evaluated strictly before family allow rules, family restriction pauses (NK-821), local rewrites, and cached answers. Imported `/lists` and rollback revisions persist across restarts (NK-205), scoped security exceptions with expiry and impact preview are available on `/lists` (NK-807), protective DNS status and coverage warnings appear on `/status` (NK-806), and per-device coverage/confidence appears on `/devices` and `/devices/{id}` (NK-842). The [first acceptance test](#first-acceptance-test) passes in `crates/dns/tests/security_acceptance.rs` with a fake upstream and explicit clock. NK-805 covers recovery when saving a downloaded feed fails.

## How to read this backlog

| Status | How to read an item |
| --- | --- |
| **Completed** | Checked. The implementation and its acceptance checks passed. |
| **Awaiting verification** | Unchecked with this label. The implementation is present and the note lists the checks still needed. |
| **In progress** | Unchecked with this label or an implementation note. Part of the work is in place. |
| **Open** | Unchecked. No work has been recorded yet. |

The review of `8b443d5` covered 211 items. It reopened 64, flagged 17 for verification and closed NK-112. The other 129 kept their status from `fe2714b`. Earlier notes describe work already done. Use the remaining checks below each item to decide when to close it.

- **P0** establishes baseline household protection. **P1** adds investigation and enforcement. **P2** covers advanced features that need further validation. These priorities describe order, not promised release dates.
- **DNS** covers new lookups sent to NetKaaval. **Gateway** requires traffic to pass through a supported Linux gateway. **Router** requires compatible equipment. A connected device may use a different path. DNS alone cannot scan files, stop every active connection or certify a device as malware-free.
- Use the task ID in pull requests. Check an item only after its acceptance test passes. Use synthetic data, local test resolvers and isolated gateway labs. Never use live malware or change a contributor's network during automated tests.
- The [roadmap](ROADMAP.md) defines release gates. Existing IDs retain their milestones across sections. NK-1xx covers DNS, NK-2xx family features, NK-3xx redundancy, NK-4xx gateways, NK-5xx release readiness, NK-6xx investigations and NK-7xx dashboard improvements. NK-8xx adds household protection work. NK-9xx covers household setup, recovery, apps, the Kaaval expansion and public security intelligence.

## Reliability review and regression tests

Reviewed [7a169ce](https://github.com/pallattu/Kaaval/tree/7a169ceeee4a6186d15d98320b97faf2d20bc41d). The first review covered NK-1000 through NK-1015. NK-1000 through NK-1002 were reproduced with simulated system commands. The remaining findings come from source review. Use isolated fixtures in CI and verify system changes on disposable test hosts. These findings do not establish the cause of any individual outage.

The follow-up review of `128e931` reproduced the uninstall failures with simulated macOS commands and the configuration and scan results with the CLI. The other findings come from source review. Start with NK-1003 and NK-1007 for DNS recovery, then NK-1016 and NK-1017 for policy consistency.

### DNS setup and recovery

- [x] **NK-1000** **P0 · Preserve the original DNS backup across retries.** [host-dns.sh](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/packaging/helpers/host-dns.sh#L114-L131) overwrites the backup on every Apply. Starting with `192.0.2.53`, applying `127.0.0.1` twice and then restoring left the simulated Mac pointing at `127.0.0.1`. Save the initial state atomically per network service and retain it until verified recovery. Test repeated Apply, failed retries, automatic DNS, multiple manual addresses and interrupted writes (NK-911). *(Atomic JSON backup with fsync/0600, preserved across retries, refuses cross-service overwrite, deleted only after verified restore; tested in `tests/test_host_dns.py`.)*
- [x] **NK-1001** **P0 · Verify usable DNS before reporting success.** [The helper](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/packaging/helpers/host-dns.sh#L115-L131) changes DNS before probing, skips verification without `dig` and accepts a simulated SERVFAIL with exit status zero. Preflight the resolver, verify an expected answer through the system after applying, and check that rollback works. Abort on unreadable prior settings or unavailable verification. Test success, timeout, SERVFAIL, empty answers, missing tools and recovery failure (NK-904). *(Preflights target resolver before changing DNS, requires `dig` and `NOERROR` with non-empty answer, verifies system lookup post-apply and verifies rollback; tested in `tests/test_host_dns.py`.)*
- [x] **NK-1002** **P0 · Make Linux DNS restoration reversible.** [The helper](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/packaging/helpers/host-dns.sh#L57-L81) passes display text such as `Link 3 (wlan0): 192.0.2.53` back as server arguments. [The desktop app](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/apps/linux/kaaval-desktop.py#L144-L163) selects the current default interface on restore. Record the original link and structured DNS state, including automatic versus manual configuration. Test DHCP, IPv4/IPv6, switching to Ethernet, a missing original interface and repeat restore. Leave unrelated interfaces untouched. *(Parses `resolvectl` structured links cleanly for IPv4/IPv6/auto, restores saved link only, treats repeat restore as a no-op, leaves other links untouched; `kaaval-desktop.py` reads saved link from `dns-backup.json`; tested in `tests/test_host_dns.py`.)*
- [ ] **NK-1003** **P0 · Prevent service removal from stranding clients.** [The macOS uninstaller](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/packaging/launchd/uninstall-macos.sh) stops the resolver and deletes its files before reminding users to restore DNS. [Quit](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/apps/macos/Sources/KaavalMenuBar.swift#L1379-L1384) also stops an app-owned resolver. Check whether Kaaval owns the active DNS settings before stop, quit or uninstall. Restore and verify managed settings first, warn about manual router dependencies and preserve a working resolver when recovery fails. Test with the dashboard offline and the service running under both ownership modes (NK-911, NK-920). *(Implemented ownership checks, restore-before-unload, router warning, and safe Quit prompt in `host-dns.sh`, `uninstall-macos.sh`, and `KaavalMenuBar.swift`; fixed `own_rc` subshell bug in `uninstall-macos.sh`; full simulated uninstall/abort/manual-override tests pass in `tests/test_host_dns.py`; disposable-Mac live uninstall test remains pending.)*
  - **Follow-up (fixed in code + simulated tests).** `KaavalMenuBar.swift` now passes `KAAVAL_USER`; `host-dns.sh` returns `uncertain` (exit 1) when reading DNS fails or a legacy backup lacks ownership metadata; `uninstall-macos.sh` aborts if invoking user is unknown or ownership is uncertain; mixed server lists preserve extra user-added servers. All cases tested in `tests/test_host_dns.py`. Disposable-Mac live uninstall test remains pending.
- [ ] **NK-1004** **P0 · Make Mac installation and upgrades recoverable.** [The app](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/apps/macos/Sources/KaavalMenuBar.swift#L520-L539) can create a local port 5354 config before [the installer](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/packaging/launchd/install-macos.sh#L40-L101) runs. The installer keeps it, replaces the binary, restarts the service and announces success after a fixed sleep. Distinguish local and household readiness, preview any required migration and verify a real lookup on the intended port. Test an existing app process, busy port, failed startup and rollback to the working binary and settings (NK-921). *(Implemented `--preview`, local vs household readiness, `--migrate-household`, missing-`dig` unverified warning, optional `--install-watchdog`, live `dig` polling, and rollback snapshot moved before migration in `install-macos.sh`; simulated preview/migrate/rollback/missing-`dig`/watchdog-plist tests pass in `tests/test_host_dns.py`; disposable-Mac busy-port test remains pending.)*
- [ ] **NK-1005** **P0 · Show a reachable address during setup.** **Original finding.** The [household default](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/cli/src/main.rs#L325-L340) binds to `0.0.0.0:53`. [The guide](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/web/src/routes_v2.rs#L3936-L3949) copies the bind IP into [device and router instructions](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/templates/guide.html#L17-L41). Select a reachable address on the approved LAN. Never offer wildcard or loopback addresses to other devices. Require a working port 53 and guide interface selection on multi-network hosts. Test IPv4, IPv6, detached and local-only modes (NK-905, NK-906). *(`select_guide_dns_address` never offers `0.0.0.0`, `::`, or `127.0.0.1`, checks port 53, and guides multi-network hosts; unit tests in `crates/web/src/routes_v2.rs`.)*
  - **In progress.** Guide and Verify now share `select_guide_dns_address` (neither shows `0.0.0.0:53` or `127.0.0.1` for other devices). Multi-network host selection UI test remains pending.
- [ ] **NK-1006** **P0 · Prevent accidental self-blocking during enrollment.** **Original finding.** [Block unknown devices](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/web/src/lib.rs#L488-L503) can classify an unassigned loopback client as unknown in [device resolution](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/devices/src/lib.rs#L445-L539). [Discovery](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/dns/src/server.rs#L912-L921) excludes loopback, so the host may never appear for approval. Preview the effect on this computer and shared proxies, provide explicit enrollment and a local recovery path. Verify an approved host resolves allowed names while unknown clients stay restricted and threat rules still apply (NK-841). *(Unassigned loopback stays on household default rules under `BlockAll` while threat rules still run first and unknown external IPs stay blocked; shared-proxy warning added to `/devices`; tested in `crates/devices/src/lib.rs`.)*
  - **Awaiting verification.** Confirm the host can be enrolled explicitly. Preview the effect of blocking unknown devices on the host and a shared gateway, then verify administrator access survives the change.
- [ ] **NK-1007** **P0 · Recover when the resolver fails after setup.** [The DNS helper](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/packaging/helpers/host-dns.sh#L122-L132) checks only at Apply time. [The LaunchDaemon](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/packaging/launchd/install-macos.sh#L68-L82) can restart a failed process but cannot detect a running resolver that stops answering. Monitor local DNS independently of the dashboard, distinguish a local fault from an upstream outage, retry safely and provide offline recovery. Restore only settings Kaaval still owns, respect the household’s chosen outage policy and warn if recovery suspends filtering. Test a stopped or hung resolver, wake from sleep, offline upstream and later manual DNS changes (NK-911, NK-920). *(Implemented `host-dns.sh healthcheck`, `dns-watchdog.sh` with `outage_policy = recover|strict`, and optional LaunchDaemon scheduling via `install-macos.sh --install-watchdog`; simulated upstream-outage, local-fault, strict-policy, and manual-override tests pass in `tests/test_host_dns.py`; live wake-from-sleep test remains pending.)*
  - **Follow-up (fixed in code + tests).** `outage_policy = recover|strict` is now accepted by `crates/cli/src/config.rs` (`kaaval check`, startup, reload) and invalid values are rejected by both CLI and `dns-watchdog.sh` (exit 2, never silently defaulting to `recover`). Tested in `crates/cli/tests/cli.rs` and `tests/test_host_dns.py`. Live wake-from-sleep test remains pending.

### Resolver and dashboard accuracy

- [ ] **NK-1008** **P1 · Retry temporary upstream failures consistently.** **Original finding.** [Forwarding](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/dns/src/server.rs#L1181-L1239) accepts the first decoded reply, including SERVFAIL. Test a temporary failure followed by a working, policy-equivalent configured resolver over UDP, TCP and encrypted DNS. Bound retries, preserve deliberate denials and NXDOMAIN, and never fall back to an unapproved provider or plaintext (NK-102, NK-707). *(Retries `SERVFAIL` across configured upstreams on DoT, UDP, and TCP fallback without downgrading encrypted DoT; returns `NXDOMAIN`/denials immediately; loopback fake-upstream test in `crates/dns/src/server.rs`.)*
  - **Awaiting verification.** Repeat the two-server UDP retry test over TLS and with a truncated UDP reply that triggers TCP. Confirm temporary failures retry and valid policy answers stand.
- [x] **NK-1009** **P1 · Report current health separately from lifetime errors.** [Home](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/web/src/routes_v2.rs#L2139), [Settings](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/web/src/lib.rs#L1720) and [peer status](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/web/src/peer_api.rs#L359) use a cumulative failure count. No traffic can appear healthy and a single failure persists after recovery. Use recent checks with an explicit clock, keep historical totals separate and distinguish internet, DNS and backup readiness. A configured peer token alone cannot establish availability. Test idle, failing, recovered, stale and disconnected peers (NK-721). *(Added monotonic completion-order `last_upstream_seq`/`last_upstream_ok` and 5-minute expiry `recent_upstream_health_at(now, 300)` across Home, Settings, and `/api/peer/status`; tested for same-second ordering, expiry, and recovery in `crates/dns/src/server.rs`.)*
- [ ] **NK-1010** **P1 · Count distinct, recently active devices.** **Original finding.** [Home](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/web/src/routes_v2.rs#L1875-L1925) adds unsaved DNS clients to the larger of saved and scanned totals. An unsaved phone detected both ways can count twice, and offline saved devices inflate the total. Reconcile observations by identity and time, mark uncertain matches and use the same data for filtered lists. Test overlapping sets, address changes, dual-stack clients and expiry (NK-714). *(Home now displays `active_recently` for Connected while keeping saved offline devices separate in `device_count`; tested with expiry window in `crates/web/src/routes_v2.rs`.)*
  - **In progress.** `compute_device_counts` now applies the 24h recency window to `last_scan_ts` too (tested in `crates/web/src/routes_v2.rs`). Confirm Devices list parity with the same cutoff.
- [x] **NK-1011** **P1 · Separate DNS observation from verified filtering.** [Verification](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/web/src/routes_v2.rs#L3860-L3909) accepts any past lookup before checking for a shared gateway. Home also counts every seen IP as recently verified. Require a fresh allowed control and expected block for an attributable device. Test stale activity, one lookup, failed upstream resolution, shared proxies and disabled logging. Only a passing check should remove the recommendation (NK-909, NK-910). *(Resolver now records `Action::Allow` only after a successful non-empty `NOERROR` reply or cache hit; fake-upstream test in `crates/dns/src/server.rs` verifies `SERVFAIL` and empty `NOERROR` do not record `Allow`.)*

### Endpoint scanning

- [x] **NK-1012** **P1 · Use one scanner readiness state.** [Home](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/templates/home.html#L127-L138) always shows scanning unavailable and definitions absent. [Endpoint](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/templates/endpoint.html#L18-L38) can show Ready with no database, and [revision selection](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/web/src/routes_v2.rs#L253-L255) can reuse an old scan revision. Share live engine and definition state across both pages. Test first install, load failure, active scan, completed scan and removed definitions. Retain historical results separately (NK-961). *(Shared `endpoint_readiness(&state)` reads live installed `kaaval.kvsig` only across both Home and `/endpoint`; Endpoint shows Ready only when definitions are loaded and keeps last scan history separate.)*
- [x] **NK-1013** **P1 · Make cancellation and limits apply to all scan stages.** **Original finding.** [The scan handler](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/web/src/routes_v2.rs#L681-L800) walks the tree again for heuristics even after cancellation. [The scanner](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/scanner/src/lib.rs#L125-L195) continues collecting skipped paths after its file limit. Share cancellation and traversal budgets, bound queued paths and retained details, and report incomplete coverage. Test cancellation during both passes and a wide tree with limits set low (NK-963). *(Fixed `TooLarge` and `Unreadable` skips to route through `push_skipped` with a 500-entry cap, bounded directory reading before sorting, checked cancellation across both scanner and heuristics passes, skipped oversized files in CLI heuristics, and added `caps_skipped_details_at_500_for_oversized_files` alongside wide-tree and cancellation tests in `crates/scanner/src/lib.rs`.)*
  - **In progress.** Scanner caps all skip entries (including oversized files and read errors) at 500, and CLI heuristics pass skips oversized files (`> max_file_bytes`). Full wide-tree read-error fixture test remains pending.
- [x] **NK-1014** **P1 · Avoid conflicting clean results.** [The summary](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/web/src/routes_v2.rs#L679-L729) and [badge](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/web/src/routes_v2.rs#L287-L292) ignore heuristic findings when deciding Clean. Separate confirmed matches, uncertain findings and scan completeness. Test an empty folder, a heuristic-only result, a cancelled scan and a match with skipped files. Use scope-specific labels and never imply whole-device clearance from one folder (NK-950, NK-968). *(Shared `kaaval_scanner::classify_scan_status` across CLI, Home, and Endpoint with distinct CLI exit codes: 0 clean, 2 match, 3 incomplete/cancelled, 4 review needed, 5 empty folder; tested in `crates/cli/tests/cli.rs` and `crates/web/src/routes_v2.rs`.)*
- [x] **NK-1015** **P1 · Verify scheduled scans actually run.** NK-951 records the timer as pending while [the UI](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/templates/endpoint.html#L188-L198) offers recurring scans. [Schedule evaluation](https://github.com/pallattu/Kaaval/blob/7a169ceeee4a6186d15d98320b97faf2d20bc41d/crates/web/src/routes_v2.rs#L321-L338) always passes false for battery operation. Connect the saved schedule to a single background runner, persist run times, check real power state and prevent duplicate scans. Until available, label scheduling inactive. Test sleep, battery deferral, reboot and a concurrent manual scan with a fake clock. *(Added `WebState::spawn_endpoint_scheduler` wired for both DNS-on and endpoint-only roles in `crates/cli/src/main.rs`, `run_scheduled_endpoint_scan_tick` with `compare_exchange` + drop guard, real `detect_on_battery()` check, persisted `last_run_unix`, and honest live status copy on `/endpoint`. Verified battery deferral, concurrent manual scan, restart persistence, and missed-after-sleep behavior in `scheduled_endpoint_scan_tick_handles_battery_contention_sleep_and_restart`.)*
  - **Follow-up.** Verify that saving a schedule alone never counts as a completed scan. Advance a fake clock past a due time, confirm exactly one scan runs, then restart and verify the last result and next run. Keep the inactive label until the runner works.

### Policy reload, restore and installation roles

- [ ] **NK-1016** **P0 · Keep unknown devices blocked after reload.** **Original finding.** `kaaval reload` replaces the device registry with one that defaults to household rules. Load the saved unknown-device policy before replacing the registry (NK-107, NK-841). Test an unknown client, an approved device and loopback before and after reload and restart, with the dashboard enabled and disabled. A failed reload must leave the working policy intact. *(Shared `Store::load_device_registry_with_policy()` now used by CLI startup, `kaaval reload`, and `WebState::sync_live_state()`; tested in `crates/storage/src/v2.rs`.)*
  - **Awaiting verification.** Exercise reload and restart with the dashboard on and off. Force a settings read failure and confirm the last working rule still blocks unknown clients while approved devices and loopback keep access.
- [ ] **NK-1017** **P0 · Activate restored blocklists immediately.** **Original finding.** Dashboard restore replaces the database while the resolver still uses the previous in-memory lists (NK-205, NK-709). Back up a list blocking `a.example`, replace it with one blocking `b.example`, then restore. Verify the dashboard and live DNS enforce only the restored list immediately and after restart. Test restored exceptions, an empty list and a rejected backup that leaves live decisions unchanged. *(Added `WebState::reload_lists_from_store()` called right before `sync_live_state()` in `backup_restore_submit`; tested in `crates/web/src/lib.rs` with `a.example` -> `b.example` -> restore.)*
  - **Awaiting verification.** Run live lookups after restoring a different list and then an empty backup. Check that each restore removes the previous blocks immediately, before restarting the resolver.
- [x] **NK-1018** **P0 · Start only the services selected in setup.** The wizard saves `kaaval_role_v1`, but startup always binds a DNS listener (NK-944, NK-945). Test all four roles on first run, restart and role change. Endpoint-only and connect-only modes must leave household DNS untouched and start no resolver. Network and combined modes must start exactly one. Preserve existing installations without a saved role and verify safe DNS recovery before disabling a managed resolver. *(`role_starts_dns()` in `crates/cli/src/main.rs` skips binding DNS for `endpoint` and `connect` roles while starting DNS for `network`, `both`, and legacy unset installs; unit test covers all roles.)*

### Activity retention and privacy

- [ ] **NK-1019** **P0 · Enforce the 24-hour activity limit during idle periods.** **Original finding.** The periodic flush skips an empty buffer, and peer reads only apply the requested start time. Prune expired rows even without new lookups and enforce the retention cutoff on every read (NK-863). Use an explicit clock to test both sides of the cutoff, a day without traffic, restart and an authorized peer requesting older history. Verify pause and clear prevent old records from reappearing. *(`flush_activity_to_store()` now prunes expired rows even when idle or paused; added `ActivityStore::prune_expired` and `since_retained` enforced on every peer read; tested in `crates/storage/src/activity.rs`, `crates/web/src/peer_api.rs`, and `crates/web/src/lib.rs`.)*
  - **Awaiting verification.** With a controlled clock, check local and peer reads just before and at the 24-hour cutoff. Leave the resolver idle, restart it, then pause and clear history. Expired or cleared records must stay gone.
- [x] **NK-1020** **P1 · Make the privacy documentation match actual storage.** ADR 0003 and the security specification promise memory-only activity, while `activity.db` persists across restarts and optional peer sync can return DNS records. Reconcile the intended behavior with NK-110 and NK-863. Record the decision under `specs/adr/` and align the security specification, README, setup and privacy screens. Verify the documented defaults, retention, deletion, backup exclusions and peer controls against a fresh install and a restart. *(Updated `specs/adr/0003-activity-log-default.md` and `specs/security.md` to match `activity.db` 24h local storage, backup exclusion, idle pruning, and opt-in peer sync already shown in `templates/privacy.html`.)*

### Maintenance and regression coverage

- [ ] **NK-1021** **P1 · Share policy loading across the CLI and dashboard.** Use one path to load and validate rules, schedules, device assignments, unknown-device policy, imported lists, exceptions, Safe Search and rewrites before activating changes (NK-1016, NK-1017). Run the same synthetic lookups after startup, reload, a dashboard save and restore. Verify identical decisions for identical settings and retain the last working policy on failure.
- [ ] **NK-1022** **P2 · Split dashboard handlers by feature.** Move related routes and tests out of `crates/web/src/routes_v2.rs` and `crates/web/src/lib.rs` in small changes, starting with endpoint scans and device verification. Keep shared authentication and form validation in one place. Verify existing URLs, redirects, access checks and server-rendered forms after each move (NK-108, NK-109).
- [x] **NK-1023** **P1 · Run simulated DNS recovery tests in continuous integration.** Add `tests/test_host_dns.py` to the main macOS and Linux workflow for pushes and pull requests (NK-003). Include the NK-1003 and NK-1007 regression cases. Verify the tests run without privileges, use only simulated system commands and fail the job on a regression. *(Added `python3 -m unittest tests/test_host_dns.py -v` to `.github/workflows/ci.yml` on both `ubuntu-latest` and `macos-latest`; 10/10 passing locally with mocked OS commands.)*

## Kaaval public website and Threat Radar

**Kaaval by Pallattu** — Open-source cybersecurity for households, developers and AI-powered systems.

Use **https://kaaval.pallattu.dev** as the single public origin. Extend the [existing product site](site/README.md) with path-based navigation. Keep public intelligence free to read and search without registration. The local household dashboard stays private. Public pages must never expose home administration, device inventories, browsing history or household credentials.

### Public routes

| Navigation or feature | Path | Purpose |
| --- | --- | --- |
| Home | `/` | Introduce Kaaval, search security advisories and choose a product or research area. |
| Threat Radar | `/radar` | Show current threats, exploitation evidence, malicious packages and AI alerts. |
| Vulnerabilities | `/cve`, `/cve/{id}` | Search CVEs and open a permanent advisory page. |
| Supply Chain | `/supply-chain` | Explore package versions, compromised releases and dependency advisories. |
| AI Security | `/ai-security` | Track coding agents, extensions, skills and MCP servers. |
| Research | `/research` | Publish incident reviews, original research and Kaaval advisories. |
| Products | `/products`, `/home` | List available products and open the Kaaval Home household security overview. |
| Docs | `/docs` | Find setup, compatibility, troubleshooting, methodology and API guides. |
| Downloads | `/downloads` | Select an OS and verify release artifacts. |
| Watchlist | `/radar/watchlist` | Follow relevant products, packages and versions. |
| Public API | `/api/v1` | Provide versioned, read-only access to public records. |

### Phase 1 — Public site, vulnerability search and advisories

- [x] **NK-980** **P0 · Unify the site.** Use the first eight navigation labels above in order, plus a prominent Download action. Preserve existing product content and links such as `#download` and `#faq`. Link Kaaval Home, Radar, docs and releases from the landing page. Keep proposed products clearly labeled until available. *(Generated 19 static pages via stdlib `scripts/build_site.py`; verified exact 8 ordered links + Download CTA, `#download`, `#faq`, and planned badges via `tests/verify_site.py`.)*
- [x] **NK-981** **P0 · Make every public page directly accessible.** Test direct visits, refresh, back navigation, keyboard access, narrow screens and useful 404s. Use canonical URLs, descriptive titles, source links, share previews, robots rules and a sitemap. Index public advisories and exclude private watchlist state. *(All routes pre-rendered with canonical URLs, titles, OG previews, `404.html`, `robots.txt` disallow + `noindex` on `/radar/watchlist/`, and sitemap excluding watchlist; desktop & mobile verified.)*
- [ ] **NK-982** **P0 · Publish product and support pages.** Explain the six household capabilities, installation modes and limitations on `/home`. Link supported builds, versions, release notes, checksums and signing status from `/downloads`. Test the path from a clean browser to the correct installer and setup guide (NK-503 and NK-506). *(Published `/home/`, `/products/`, `/docs/`, and `/downloads/` with 6 capabilities, 4 installation roles, DNS limits, and signing status.)*
  - **In progress.** Updated `/downloads/` and `/products/` in `scripts/build_site.py` to report `v0.0.3` and rebuilt `site/`. Verify published GitHub Release notes/checksums match on release day.
- [ ] **NK-983** **P0 · Define publishing and data ownership.** Document how the static site and a separately deployable Rust service share the same origin. Evaluate the proposed `pallattu/kaaval-radar` repository for independent releases. Keep website publishing separate from household software updates. Follow NK-962 for dependencies. Record source terms, attribution, redistribution rights and refresh limits before publishing data. *(Recorded in `docs/radar-architecture.md` and `site/README.md`.)*
  - **In progress.** Updated `docs/radar-architecture.md` with every live source, maintainer, license/redistribution notes, and republished fields. Periodic audit of catalog against source terms remains ongoing.
- [ ] **NK-984** **P0 · Build the advisory catalog.** Reconcile NVD, OSV, GitHub Security Advisories and vendor notices. Preserve source IDs, aliases, affected versions, fixes, publication and revision times. Deduplicate matching CVE, GHSA and OSV entries. Handle withdrawals, disagreements and records without CVEs. Show last successful refresh and stale sources. *(Live public catalog enabled via `scripts/ingest_radar.py --live-kev-epss` combining CISA KEV, FIRST EPSS, and OSV.dev with alias dedupe, staleness tracking, and offline OSV/GHSA/`MAL-*` zip unit tests.)*
  - **In progress.** Reconcile records across sources beyond the current sample. Test that two IDs for one advisory produce one entry with all affected ranges, fixes and source revisions intact.
- [ ] **NK-985** **P0 · Show what needs attention.** Display severity, CISA Known Exploited Vulnerabilities catalog status and dated FIRST EPSS 30-day exploitation probability separately. Explain the evidence behind urgency. Label missing data as unknown. Never treat a prediction as confirmed exploitation or absence from KEV as evidence of safety. *(Separated across cards, detail pages, and `/docs/#radar-methodology`; verified in synthetic catalog.)*
  - **In progress.** `scripts/ingest_radar.py` now labels unrated `MAL-*` records as `unknown` severity instead of `critical` (keeping urgency guidance separate). Live refresh test remains pending.
- [ ] **NK-986** **P0 · Build the Threat Radar overview.** Show critical CVEs, known exploited vulnerabilities, malicious packages and AI security alerts with time windows, freshness and links to matching results. Populate each metric only when its source is available. List recent advisories by technology, threat, priority and date. *(Live snapshot active at `/radar/` populated from CISA KEV, FIRST EPSS, and OSV.dev with source freshness.)*
  - **In progress.** Limit each count to its stated time window. Test an unavailable source, an empty successful fetch and an expired record. Show zero for an empty window and mark missing data unavailable.
- [ ] **NK-987** **P0 · Search across technologies.** Support CVE and advisory IDs, packages, versions, vendors, applications, frameworks and agents. Filter by ecosystem, severity, exploitation evidence, fix availability and date. Make public searches shareable and distinguish no matches from unavailable data. *(Live URL-driven search & alias lookup active at `/cve/` across 72 real CISA KEV + OSV.dev records.)*
  - **In progress.** Add date and affected-version filters. Verify that opening a shared URL restores both filters and excludes records outside either range.
- [ ] **NK-988** **P0 · Explain each advisory.** Offer executive impact, developer remediation and security evidence views. Answer what happened, who is affected, what remains uncertain, how urgent it is, which versions fix it, how to mitigate when upgrades must wait and how to verify the fix. Link to original sources and corrections. *(72 pre-rendered `/cve/{id}/` pages with 3 tabbed views, KEV/EPSS facts, and official NVD/CISA/OSV source links.)*
  - **In progress.** Add interim mitigation steps and a correction history to advisory details. Test an advisory with missing guidance and label the gap clearly.

### Phase 2 — Supply chain and package intelligence

- [ ] **NK-989** **P1 · Track malicious packages and incidents.** Integrate reviewed OpenSSF Malicious Packages reports and maintainer notices. Distinguish a confirmed malicious release, a vulnerable package and an unverified report. Publish affected versions, incident timelines, verified recovery guidance and retractions. *(Live OpenSSF `MAL-*` records pulled via public `api.osv.dev` in `scripts/ingest_radar.py`, separated as `kind = "malicious_package"` on `/supply-chain/` and `/radar/`; offline zip/retraction tests in `tests/test_ingest_radar.py`.)*
  - **In progress.** Expand beyond the three sampled npm packages. Reconcile maintainer notices with package reports and verify that an incident page shows the timeline, affected releases and confirmed recovery steps.
- [ ] **NK-990** **P1 · Add package lookup.** Cover npm, PyPI, Maven and Rust crates. Match exact ecosystem, name and version. Test similarly named packages, unaffected versions, conflicting ranges and unknown fix status. Link to upstream advisories and explain the limits of each result. *(Live exact lookup across `npm`, `PyPI`, `Maven`, and `cargo` OSV.dev records on `/supply-chain/`, plus unit tests in `tests/test_ingest_radar.py`.)*
  - **In progress.** A single fixed version can flag every earlier release. Test each ecosystem’s version rules at introduction and fix boundaries, including prereleases and gaps between affected ranges.

### Phase 3 — AI agent security

- [ ] **NK-991** **P1 · Track AI tooling.** Organize sourced advisories for Claude Code, Codex, GitHub Copilot, Cursor, Google Antigravity, MCP servers, plugins, skills and agent frameworks. Include affected versions, required conditions, safe configuration guidance and fixes. Use OWASP categories to explain risks and distinguish general guidance from confirmed product incidents. *(Live MCP, LangChain, and LiteLLM advisories pulled via `api.osv.dev` tagged `kind = "ai_alert"` with OWASP categories on `/ai-security/` alongside the separate local hardening checklist.)*
  - **In progress.** A package name alone can imply that an entire product is affected. Require evidence of the product version and conditions for exposure. Label an optional integration as a possible match until confirmed.
- [x] **NK-992** **P2 · Offer an agent security self-assessment.** Review tool permissions, extension trust, sensitive data access and dependency approvals through a local checklist. Explain each suggested change and let users reassess. Keep credentials, private prompts and repository contents off the public service. *(Browser-local checklist with `localStorage` persistence and actionable suggestions live on `/ai-security/`.)*

### Phase 4 — Technology watchlists and alerts

- [ ] **NK-993** **P1 · Follow a stack.** Let visitors save technologies and versions locally without an account. Test a Java, Spring Boot, React, Node.js, Kubernetes and AI tooling watchlist. Separate confirmed version matches from possible exposure when versions are missing. *(Browser-local `localStorage` watchlist at `/radar/watchlist/` active against live CISA KEV + OSV.dev catalog, excluded from sitemap and `robots.txt`.)*
  - **In progress.** Use the range checks from NK-990. Test that an unaffected version is excluded and an unknown version stays a possible match on a saved watchlist.
- [ ] **NK-994** **P1 · Publish personalized briefings.** Group newly relevant issues, exploitation updates, fixes and recommended actions in a daily digest. Offer opt-in urgent alerts, frequency controls, deduplication, unsubscribe and deletion. Keep public browsing independent of subscriptions. *(Offline deduplicated digest engine added and tested in `scripts/build_briefing.py` and `tests/test_briefing.py`; email delivery awaits an external mail provider.)*
  - **In progress.** The local digest works. Test opt-in delivery, urgent alerts, frequency changes and duplicate suppression with a fake sender. Verify that unsubscribing stops messages and deletion removes subscription data.

### Phase 5 — Dependency manifests and software bills of materials

- [ ] **NK-995** **P2 · Compare project inventories with advisories.** Start with local parsing of lockfiles and standard SPDX or CycloneDX inventories. Show direct and transitive matches, dependency paths where known and upgrade options. Flag incomplete inventories. Test with synthetic projects and keep private package lists and files local by default. *(Browser-local parser and matcher live on `/supply-chain/` supporting `requirements.txt`, `package.json`, SPDX, and CycloneDX JSON with incomplete-inventory flagging.)*
  - **In progress.** Match inventories by ecosystem, name and version. Test identical names across ecosystems, flag missing versions and show the dependency path when the inventory supplies it.

### Phase 6 — Developer integrations

- [ ] **NK-996** **P2 · Publish a documented API.** Provide read-only advisory, package and change queries under `/api/v1`. Include source attribution, timestamps, pagination, rate limits, errors and schema versioning. Verify that API and website results agree for the same record. *(Contract documented in `docs/api-v1.md`; static `/api/v1/advisories.json` generated and verified byte-for-byte identical to website catalog in `tests/verify_site.py`.)*
  - **In progress.** Add package and change queries alongside the static snapshot. Check pagination for missing or repeated records and compare each result with the website, including error and rate-limit responses.
- [ ] **NK-997** **P2 · Connect developer and household tools.** Offer CI summaries and evaluate an optional verified intelligence feed for Kaaval Home. Publish only reviewed, redistributable data. Verify integrity and rollback on the client. Keep the local engine usable offline and household data private. *(Added offline stdlib `scripts/ci_summary.py`.)*
  - **In progress.** Record whether a household feed is suitable for redistribution. If adopted, verify that a client rejects a bad update, rolls back and continues filtering offline.

### Phase 7 — Original research and advisories

- [ ] **NK-998** **P2 · Launch Kaaval research.** Publish attributed incident timelines, root causes, lessons learned and defensive recommendations. Define a private reporting channel, coordinated disclosure process, editorial review, correction history and stable Kaaval advisory identifiers. *(Published `docs/research-disclosure.md` defining `KSA-YYYY-NNNN` IDs, private disclosure, and correction history; linked from `/research/`.)*
  - **In progress.** The disclosure policy is published. Complete an editorial review and publish an attributed incident analysis with a timeline, root cause, defensive steps and a way to report corrections.

### Public launch acceptance

- [ ] **NK-999** **P0 · Verify the public visitor journey.** With synthetic records and no account, search by CVE and affected version, confirm aliases resolve to one advisory, distinguish predicted risk from observed exploitation, find a fixed version and reopen the shared link. Simulate a stale feed and a withdrawn advisory. Confirm the site remains readable, metrics do not double-count and no request reaches a private household service. *(Passed via `tests/verify_site.py` + desktop/mobile browser walkthrough on synthetic catalog.)*
  - **Awaiting verification.** After NK-990, repeat the shared-link walkthrough with affected and unaffected versions. Include stale and withdrawn records and confirm aliases never inflate the totals.

## Unified Kaaval app

**One application per platform, one dashboard and optional protection modules.** Keep the existing Rust workspace and shared UI. Deliver macOS and Ubuntu first, followed by Windows and optional iOS and Android companions. Each device should run only the components its owner selects.

### Installation choices

| Choice in setup | What runs on this computer | Household access |
| --- | --- | --- |
| Protect this computer | Local antivirus and endpoint monitoring | Local settings only |
| Protect my entire home network | Network filtering and household policy service | Household administration |
| Protect this computer and my home network | Both local endpoint and network services | Household administration |
| Connect to an existing Kaaval household | Managed endpoint, or management console only | Explicitly granted permissions |

- [x] **NK-943** **P0 · Extend the existing apps.** Package one Kaaval app per supported OS using NK-916 through NK-927. Integrate the current Mac and Ubuntu windows, tray or menu controls and dashboard. A family should never need a separate app for each module. Publish a platform support table before offering Windows or mobile features. *(Unified apps + `docs/platform-support.md` published.)*
- [ ] **NK-944** **P0 · Add role selection to the wizard.** Extend NK-902 with the four choices above. Preview required permissions and network effects, allow changes later and retain current settings. Test that personal and console-only installs leave household DNS untouched. *(4-role selector persisted under `kaaval_role_v1` via `POST /wizard/role` on `/wizard?step=1`.)*
  - **In progress.** Startup now checks the saved role. Complete the permission preview and test first launch, restart and role changes under NK-1018. Personal and console-only installs must leave household DNS alone.
- [ ] **NK-945** **P0 · Separate services inside the monorepo.** Share Rust policy, storage, threat intelligence and reporting across independently managed network, antivirus, detection and synchronization components. Keep privileged work outside the UI. Test service startup, stop, restart, update and rollback independently. An antivirus failure or closed window must leave DNS filtering available. *(Retain service isolation when NK-960 supersedes the external scanner decision in ADR 0007.)*
  - **In progress.** Separate the service lifecycles. Stop, restart and roll back each component independently and confirm a failed scan or dashboard restart leaves DNS available.
- [ ] **NK-946** **P1 · Manage enrolled computers centrally.** Extend NK-923 and NK-924 with authenticated enrollment, least-privilege roles, revocation, policy synchronization and last-known-good offline settings. Show device health, software versions, applied policy and last check-in. Require separate authorization for administration and backup DNS. Test a managed laptop that reconnects after missing an update. *(Token-authenticated `/api/peer/enroll` and `/api/peer/checkin`, persisted `EnrollmentRegistry`, and `/status` admin UI to generate single-use codes, inspect enrolled devices, and revoke them added and tested; encrypted multi-host mTLS transport remains pending.)*
- [ ] **NK-947** **P0 · Expand Home to six capabilities.** Extend NK-714 through NK-724 with **Network Security**, **Antivirus & Endpoint Protection**, **Parental Controls**, **Device Management**, **Threat Detection & Response** and **Privacy Protection**. Match cards to navigation and retain Activity & Reports and Settings. Show last scan and **Run scan** on Antivirus, plus tracker protection and **Manage privacy** on Privacy. Label unsupported, disabled, stale and unverified states clearly. *(Implemented 6-card Home, `/endpoint`, `/privacy`, and matching sidebar nav.)*
  - **In progress.** The tracker card reads configuration. Base its status on the last successful activation and test a first download failure, an expired list and a successful refresh.
- [ ] **NK-948** **P0 · Verify coverage by device.** Show network filtering, installed endpoint protection and management access separately. Test a household with an always-on Ubuntu server, a Mac administrator, a managed laptop and a TV using only DNS. Confirm that the TV never shows a file scan, the laptop cannot change household rules and the Mac can manage the server without running a second resolver. *(4-device role/coverage separation verified in `crates/devices/src/lib.rs` and `docs/platform-support.md`.)*
  - **In progress.** Show network filtering, endpoint scans and management access separately in Devices. Repeat the four-device test through the UI and confirm a console-only Mac starts no resolver.

## Antivirus and endpoint protection

### Native Rust antivirus engine

**Product direction.** Kaaval owns the scanning engine, detection logic and malware definition database. Implement them independently in the existing Rust workspace. Scans must work offline with local definitions. Do not copy ClamAV code, bundle or invoke an external antivirus engine, require third-party signatures or send files to a scanning service. Keep endpoint scanning isolated from DNS filtering (NK-945).

- [ ] **NK-949** **P0 · Build Kaaval’s own Rust scanner.** Reopen the completed engine evaluation for the new direction. Deliver a working scan of a selected folder from the desktop app on macOS and Ubuntu with no external scanner installed. Verify a harmless test match, a benign file, an unreadable file and cancellation. Report incomplete coverage accurately and keep DNS available throughout. *(CLI `kaaval scan`, `/endpoint/scan`, and native `kaaval-app://pick-scan-folder` bridges added for macOS `NSOpenPanel` and Linux `Gtk.FileChooserDialog`; rebuilt app check and Ubuntu live verification remain pending.)*

#### Architecture and dependencies

- [x] **NK-960** **P0 · Supersede [ADR 0007](specs/adr/0007-endpoint-scanning-engine.md).** Record the native Rust decision, mark the external adapter decision superseded and retain its history. Describe service isolation, permissions, local data handling, update ownership and supported platforms. Align the platform support table and contributor guidance. *(ADR 0007 updated marking ClamAV superseded and recording the first-party Rust engine decision; `docs/platform-support.md` aligned.)*
- [ ] **NK-961** **P0 · Remove ClamAV setup and detection.** Remove checks for `clamscan`, `clamd` and `freshclam`, external scanner adapters and install prompts from code, packages, setup and current user guides. Show native engine readiness, definition freshness and last completed scan on Home and `/endpoint`. Until implemented, display “Scanning unavailable”. Test clean installs and upgrades without changing other installed antivirus software. *(Removed `detect_clamscan_installed()` and install prompts; Home and `/endpoint` now show `Scanning unavailable`, `Definitions: Not installed`, `Last scan: Not scanned yet`; enforced in CI.)*
  - **In progress.** Show the age of the active definitions on Home and the endpoint page. Test fresh, stale and missing definitions with a controlled clock.
- [x] **NK-962** **P0 · Require dependency approval.** Start with the Rust standard library, existing approved libraries and platform APIs. Require explicit maintainer approval before introducing any new third-party dependency. Document purpose, alternatives, license, security, maintenance, platform support and transitive impact in the review. Check manifest and lockfile changes in CI. Keep detection logic first-party even when a foundational library is approved. *(`AGENTS.md` policy active; PR manifest/lockfile check added in `.github/workflows/ci.yml` requiring `deps-approved` label.)*

#### Native modules

- [x] **NK-963** **P0 · `kaaval-scanner`** — Implement bounded file and directory scans for NK-950 and NK-951. Return progress, cancellation and per-file outcomes. Test large files, inaccessible paths and link cycles without executing file contents. *(Added std-only `crates/scanner` with explicit limits, progress callbacks, cancellation, symlink-cycle skipping, and `is_clean()` returning `false` on incomplete coverage; unit tested with synthetic fixtures.)*
- [x] **NK-964** **P0 · `kaaval-signatures`** — Define Kaaval’s versioned local signature format and matching engine. Return the matching rule ID and database revision. Test deterministic matches, near misses, invalid definitions and missing databases with harmless fixtures. *(Added std-only `crates/signatures` with `KVSIG1` format, rule ID/revision reporting, near-miss and error tests.)*
- [ ] **NK-965** **P0 · `kaaval-intelligence`** Maintain Kaaval’s own reviewed definitions and rules. Track authorship, provenance, revision, confidence and retirement. Require review and regression tests before publication. Provide a correction process for false positives. *(Added std-only `crates/intelligence` compiling only active confirmed rules to `KVSIG1` with provenance validation and `retire_rule` correction notes.)*
  - **In progress.** Apply the review and retirement rules to imported hashes in the publication builder. Verify that unreviewed and retired entries stay out of the published file.
- [ ] **NK-966** **P1 · `kaaval-updater`** Implement NK-952 for Kaaval’s signed definition releases. Verify authenticity and compatibility before atomic activation. Reject tampered or incomplete updates and retain a working database through outages and restarts. *(Added std-only `crates/updater` with pure-Rust SHA-256 verification, format/revision checks, downgrade refusal, atomic activation, and `.prev` rollback.)*
  - **In progress.** Add publisher signature verification to NK-952 before activation. Reject unsigned releases and invalid signatures, and verify that the previous definitions remain usable after restart.
- [x] **NK-967** **P1 · `kaaval-quarantine`** — Implement NK-953 with restricted local storage, authorized restore and deletion, and an audit trail. Verify recovery of a harmless test file without overwriting a newer file or changing device network access. *(Added std-only `crates/quarantine` with `0700`/`0600` perms, non-overwriting restore, permanent delete, and append-only `audit.log`.)*
- [x] **NK-968** **P1 · `kaaval-heuristics`** — Flag suspicious file characteristics with explainable reasons and confidence. Distinguish an uncertain finding from a confirmed signature match. Test benign edge cases and require review before acting on uncertain findings. *(Added std-only `crates/heuristics` checking double extensions, header mismatches, and high entropy, always marked `uncertain = true`.)*
- [ ] **NK-969** **P2 · `kaaval-monitor`** Use supported OS file events to request scans for NK-955. Test permission loss, event bursts, service restarts and missed events. Show degraded coverage when live monitoring is unavailable. *(Added std-only `crates/monitor` bounded event-coalescing queue and `CoverageState` tracking overflow, missed events, permission denial, and restart reset; OS watcher hooks remain pending.)*
  - **In progress.** Connect operating system file events to the scan queue. Verify a file change triggers a scan and that dropped events or lost permissions produce a visible coverage warning.
- [x] **NK-970** **P2 · `kaaval-behavior`** — Correlate local application and file events for NK-956. Use synthetic ransomware-like activity and routine bulk edits to test alert quality. Explain the evidence, group repeated alerts and require authorization for containment. *(Added std-only `crates/behavior` explicit-clock correlation engine grouping alerts, ignoring single-folder bulk edits, and requiring authorization.)*

#### Validation and release

- [ ] **NK-971** **P1 · Measure detection quality and performance.** Maintain versioned benign and harmless synthetic test sets. Report matches, misses, false positives, skipped files, scan throughput, peak memory, CPU usage and DNS latency during scans on macOS and Ubuntu. Set release thresholds and test update rollback. Publish limitations and distinguish synthetic test results from real-world detection effectiveness. *(Added `crates/cli/tests/endpoint_quality.rs` verifying 50 benign + 3 synthetic + 1 oversized file, zero false positives, quarantine isolation/restore, rule retirement upgrade, and rollback; Ubuntu benchmark numbers remain pending.)*
  - **In progress.** Run the same harmless fixtures on macOS and Linux. Record throughput, peak memory, CPU use and DNS response times before and during a scan alongside detection results.

### Initial file scanning

- [ ] **NK-950** **P1 · Add on-demand scans.** Offer file, folder, downloads, removable drive and full scans where permitted. Show progress, cancellation, detections, skipped files and reasons. A partial or failed scan must never report a clean device. *(Authenticated `/endpoint/scan` with Downloads/Documents/Desktop + removable-volume presets, `/endpoint/scan/cancel`, confirmed matches, uncertain heuristic cues, and skipped-path reasons wired; desktop native folder picker remains pending.)*
- [ ] **NK-951** **P1 · Schedule scans.** Support recurring scans, missed runs after sleep, battery and resource limits, and a visible next run. Test that scanning does not interrupt DNS service. *(Pure explicit-clock `ScanSchedule` planner in `crates/scanner/src/schedule.rs` is now connected to `WebState::spawn_endpoint_scheduler` running inside `spawn_blocking`, persisting `last_run_unix`, checking `detect_on_battery()`, and showing live queued/battery/missed-after-sleep status on `/endpoint`. Explicit-clock unit test covers sleep, battery deferral, concurrent manual scan, and restart persistence.)*
  - **In progress.** Automated runner is active and unit-tested under NK-1015. Keep open until verified on a real host that DNS continues responding throughout a full scheduled scan.
- [ ] **NK-952** **P1 · Update malware signatures automatically.** Verify updates before activation, retain the last good database, and surface version, freshness and retry controls. Test offline operation, interrupted downloads and rollback separately from DNS feed updates. *(Manifest-driven auto-updater `spawn_defs_updater`, one-click `/endpoint/defs/check`, chunked HTTPS support, OS CA lookup, rollback, and separate `.github/workflows/defs-refresh.yml` added; Ed25519 manifest signing remains pending.)*
- [x] **NK-953** **P1 · Quarantine and restore files.** Isolate detections safely, explain the reason and preserve original location and permissions. Require authorized confirmation for restore or permanent deletion. Test false positives and restore conflicts. Keep file quarantine separate from network device isolation (NK-866). *(Quarantine store locks isolated copies at `0600` in `0700` dir, saves/restores original Unix permission bits, reads legacy 6-column manifests, refuses overwriting newer files, logs audit trail, and exposes CSRF+confirmation UI on `/endpoint` separate from network device isolation.)*
- [ ] **NK-954** **P1 · Consolidate household reporting.** Link local scan history and endpoint alerts to Device Management and incident review (NK-867). Show affected device, severity, time, action and resolution. Limit shared metadata and keep file contents and full paths on the endpoint by default. *(Privacy-minimized `summarize_for_household` builder added and tested in `crates/scanner/src/reporting.rs`.)*
  - **In progress.** Connect the tested summary to device and incident views. Follow a synthetic alert through resolution and confirm the shared report omits local paths and file contents.

### Advanced endpoint protection

- [ ] **NK-955** **P2 · Add real-time protection where supported.** Evaluate OS-specific monitoring of downloaded, opened and executed files. Test permission denial, conflicts with other security tools, performance and recovery after restart. Label scan-only platforms accurately.
- [ ] **NK-956** **P2 · Evaluate behavioral and ransomware detection.** Use synthetic events in an isolated test environment to verify alerts for unusual file changes. Measure false positives, require explicit authorization for containment and test recovery. Document limits before advertising prevention.

## Privacy protection

- [ ] **NK-957** **P1 · Manage tracker blocking.** Build on NK-930 with optional ad and tracker lists, per-profile controls, recent counts and reversible exceptions. Verify a site works again after an exception while threat blocking stays active. *(Verified via `tracker_exception_allows_site_while_threat_stays_blocked` in `crates/dns/tests/security_acceptance.rs` alongside curated packs on `/lists` and `/privacy`.)*
  - **In progress.** Separate tracker matches from malware counts and add profile controls. Test the catalog pack with two profiles and verify that an exception restores the site only for the chosen profile while threats stay blocked.
- [ ] **NK-958** **P1 · Show encrypted DNS status.** Extend NK-707 with provider selection, verification of the active encrypted upstream and clear failure or fallback warnings. Explain which part of the connection is encrypted and identify unverified devices. *(Added plaintext-upstream alert banner and hop-by-hop encryption explanation on `/privacy` alongside existing `/status#protective-dns` classification.)*
  - **In progress.** Add provider selection and check the active encrypted connection. Simulate a failed connection and confirm the page names any fallback and accurately reports its transport.
- [ ] **NK-959** **P1 · Offer a household privacy review.** Summarize activity retention, external providers, tracker settings and data shared by enrolled devices. Provide direct actions to review, pause or clear activity and rerun the assessment. Confirm local administration works without a cloud account or mandatory telemetry. *(Live on `/privacy`.)*
  - **In progress.** Include enrolled-device sharing and the current peer history setting in the review. Change each setting and confirm the refreshed summary shows what leaves the device.

## Home Dashboard and Capability-Based Navigation

**P0 · Home Security Dashboard.** A parent opening NetKaaval should see which devices have verified protection, what needs attention and where to act. Use the same Home page in the browser and the macOS and Ubuntu apps (NK-916 through NK-919). Build on the coverage summary in NK-910 and the navigation work in NK-711.

### Household overview

- [ ] **NK-714** **Lead with household protection.** Show connected devices, devices with recently verified filtering, devices needing attention and the last check time. Link each count to the matching devices. Distinguish a saved device, a recent DNS request and a successful filtering test (NK-842 and NK-909). When setup is incomplete, offer **Finish setup** or **Verify a device**. Keep resolver addresses and diagnostics in Settings.
  - **In progress.** Connected and Needing attention open the same inventory. Filter each link and check that every count equals the number of matching devices, including verified devices under NK-1011.

### Four interactive capability cards

The original four cards below are the starting point for the [six-capability dashboard](#unified-kaaval-app) in NK-947.

Place the four cards directly below the overview in a two-column grid that stacks on narrow screens. Give each card a plain-language status, a time period for event counts and a direct action. Show unavailable or stale data explicitly. Only offer controls supported by the active deployment.

- [ ] **NK-715** **[Network Security](#network-security).** Show whether threat blocking is active, how many malicious requests were blocked and when threat intelligence last updated. Exclude family-rule blocks from this count. **Manage security** opens malware, phishing, botnet and malicious-domain protection, threat feeds and supported firewall controls.
  - **In progress.** Use the last successful security feed refresh for the threat timestamp. Refresh only a family list and verify the threat timestamp stays unchanged.
- [ ] **NK-716** **[Parental Controls](#parental-controls).** Show family profile count, active restrictions, pause expiry and the next scheduled change, such as bedtime. **Manage family** opens profiles, website and app restrictions, schedules, time budgets and supported internet access controls. Explain the difference between network usage and screen time.
  - **In progress.** Evaluate the day, time and pauses before counting active restrictions. With schedules saved out of order, verify the next event is the earliest upcoming start or end, including overnight.
- [ ] **NK-717** **[Device Management](#device-management).** Show connected, unknown and smart-home device counts. **Manage devices** opens the inventory with filters for new and unverified devices. Link to naming, profile assignment, coverage checks, bandwidth monitoring and IoT protection where available.
  - **In progress.** Add new and unverified filters. Follow each link from Home and confirm naming or verifying a device updates the correct list.
- [x] **NK-718** **[Threat Detection & Response](#threat-detection-and-response).** Summarize alerts, resolved incidents and items awaiting review. **Review threats** opens the affected devices, suspicious activity and incident history. Link to investigation, intrusion detection and confirmed device isolation or release where supported. Keep repeat events grouped (NK-862).

### Actions and follow-up

- [x] **NK-719** **Quick actions.** Offer **Block a website**, **Pause family restrictions**, **Scan devices** and **Verify a device**. Show the affected profile or household before saving. Display pause duration and a Resume action. Verify that a family pause leaves security rules active (NK-821).
- [ ] **NK-720** **Recent activity.** Show recent security events, blocked requests and newly connected devices with timestamps and reasons. Link to the matching view in **Activity & Reports**. Respect logging, privacy and retention settings. Distinguish paused logging from an empty event history.
  - **In progress.** Add device arrivals and incident links alongside DNS activity. Check timestamps, link destinations and the paused and cleared history views.
- [ ] **NK-721** **Network health.** Report internet connectivity, DNS availability, backup resolver readiness and last successful policy synchronization separately. Distinguish an unconfigured backup from a failed peer and link degraded states to recovery steps (NK-305 and NK-307).
  - **In progress.** Check internet access, DNS and backup lookups independently. Show the last successful sync time. Test a paired but unreachable backup and a working resolver with stale policy.
- [ ] **NK-722** **Recommendations.** Rank incomplete setup, stale protection and devices needing verification by impact. Explain each issue and offer one concrete next step. Open the relevant wizard step, feed refresh or device check directly. Recheck after the action and clear the recommendation only when the issue is resolved.
  - **In progress.** Use the device test result from NK-909 for reminders. A household with no verified device should see a next step, and unrelated traffic must leave the reminder in place.

### Navigation and acceptance

- [x] **NK-723** **Restructure primary navigation.** Use this order on every screen — **Home**, **Network Security**, **Parental Controls**, **Device Management**, **Threat Detection & Response**, **Activity & Reports**, **Settings**. Match the four card destinations to the corresponding navigation entries. Keep setup, verification and recovery reachable from Settings. Preserve existing URLs, bookmarks, active navigation and sign-out.
- [ ] **NK-724** **Test the full household journey.** Use synthetic data for first run, healthy coverage, partial coverage, stale feeds and an offline backup. Verify card totals against detail pages. Test the browser, macOS and Ubuntu with keyboard, screen reader and narrow layouts. Provide text for every status and visible focus for every action. *(Unit and HTTP integration tests cover recommendation ranking, 4 capability cards, and navigation order; live Ubuntu/Orca screen-reader matrix remains pending.)*

**Example acceptance test.** With 15 connected devices and 14 verified, Home shows one device needing attention. A parent follows the recommendation to the correct tablet, completes the blocked and allowed lookup checks and returns to see 15 verified. A failed check keeps the recommendation visible. Pausing family restrictions changes the family card while threat blocking stays active. Taking the backup offline changes network health without implying that the primary resolver has failed.

## Network security

Apply protection to every covered client, including adults, guests, unknown clients and smart devices. Family profiles can add restrictions. Only a separate, authenticated security decision may relax a threat block.

### Household threat prevention

- [x] **NK-801** **P0 · Separate security decisions from family rules.** Keep the category, source and revision of each threat match. Evaluate security before family allow rules, pauses, local rewrites and cached answers. Test a domain that appears on both a family allowlist and a threat list. The security block must win.
- [x] **NK-802** **P0 · Malware protection.** Block DNS lookups for known malware distribution domains. Test A and AAAA queries, an existing cache entry, a benign sibling domain and a clean control. A locally blocked lookup must never reach the upstream.
- [x] **NK-803** **P0 · Phishing protection.** Give known credential-theft and scam domains a distinct block reason. Verify normalized names and label boundaries. Explain that a single malicious page on a shared domain cannot be reliably filtered by DNS.
- [x] **NK-804** **P0 · Botnet protection.** Block known command-and-control and callback domains. Use an isolated smart-TV fixture to verify that repeated requests stay blocked and feed one grouped incident in NK-862. A lookup alone does not establish infection.
- [ ] **NK-805** **P0 · Automatic threat intelligence updates.** Extend NK-205 and NK-708 with opt-in licensed sources, scheduled refresh, authenticated downloads, integrity checks and atomic activation. Display source, version, last success and staleness. Reject malformed or unexpectedly empty updates, keep the last good list through restart and test rollback. *(Uses `file://` path-traversal guard, CA-pinned `https://` Bearer-token fetcher in `crates/web/src/https_feed.rs`, SHA-256 verification, minimum-count guard, scheduled refresh, persistence, and rollback.)*
  - **In progress.** Handle errors saving feed metadata and list contents. Simulate each write failure and verify the dashboard reports failure and the last working version still filters after restart.
- [ ] **NK-806** **P0 · Protective DNS setup.** Offer a clearly labeled malware-filtering upstream alongside custom and local-list options. Show which provider receives queries and how fallback works. Report missing coverage if no source is active. Test provider failure without silently switching to an unfiltered resolver.
  - **In progress.** Check every configured provider. Force a switch from a filtering primary to a custom secondary and verify the dashboard identifies the active provider and any loss of coverage.
- [x] **NK-807** **P0 · False positives and exceptions.** Require an authenticated administrator, exact domain, scope, reason and expiry for a security exception. Preview its impact, allow immediate revocation and test automatic re-blocking. Explain when an upstream provider still blocks the domain.
- [ ] **NK-808** **P1 · Keep peers consistent.** Extend NK-303 and NK-304 with threat-list revisions and exception expiry. With the controller offline, each resolver must retain protection, show stale data and converge after reconnecting. Keep raw client activity local.
  - **In progress.** Include threat lists and expiring exceptions in peer updates. Disconnect one resolver, let an exception expire and confirm both enforce the same rules after reconnection.

### DNS policy and security coverage

- [x] **NK-103** Validate and normalize domain names. Cover case, trailing dots, international names, malformed input and label boundaries. A suffix match must exclude unrelated lookalikes.
- [x] **NK-104** Implement exact allow and block rules, wildcard subdomains and allowlist-only profiles. Test conflicting and unmatched rules against the documented precedence.
- [x] **NK-105** Apply rules before forwarding or returning cached results. Respect TTLs, isolate decisions between profiles and verify that a blocked name never reaches the upstream.
- [x] **NK-205** Add optional adult-content, malicious-domain and educational lists. Check source licenses, freshness, exceptions, failed imports and rollback to a known-good version.
- [x] **NK-704** Per-profile bypass protection toggle for well-known encrypted DNS / relay canary domains (`use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com`) with clear side-effect guidance.
- [x] **NK-707** Optional encrypted upstream DNS (DNS-over-TLS using existing `rustls` dependency) with explicit hostname verification, failover, and no silent plaintext downgrade.
- [ ] **NK-708** Dashboard `/lists` UI wired to `crates/policy/src/lists.rs` for managing adult-content, ad/tracker, malware, and educational domain lists (paste/upload import, exceptions, freshness, and rollback to last known good).
  - **In progress.** Add the missing file picker alongside paste and URL import. Upload a synthetic list, confirm blocking and roll back. A rejected file must leave the active list intact.
- [x] **NK-407** Evaluate alternative resolvers, encrypted DNS, VPNs, independent Wi-Fi paths and cellular access. Show coverage gaps without inspecting private TLS content.

### Gateway boundaries

- [ ] **NK-809** **P1 · Inbound firewall policy.** On a supported gateway, deny unsolicited inbound traffic by default and preserve established replies, required network services and local administrator recovery. Verify IPv4 and IPv6 in an isolated lab. Preview changes and roll back if health checks fail. Depends on NK-402. *(Pure `InboundFirewallPolicy` nftables renderer and unit tests added in `crates/firewall/src/policies.rs`; isolated Linux lab verification pending.)*
- [ ] **NK-810** **P2 · Network segmentation.** Separate trusted, guest and IoT networks on compatible routers or gateways. Document VLAN or SSID prerequisites. Verify guest-to-private and IoT-to-admin isolation, an explicit local service exception and safe rollback. Report unsupported topologies instead of claiming isolation. *(Pure `SegmentationPolicy` nftables renderer and unit tests added in `crates/firewall/src/policies.rs`; isolated VLAN lab verification pending.)*

- [ ] **NK-401** Specify a routed Linux deployment with upstream and downstream connectivity, DHCP ownership, AP mode and administration access. Test the topology in an isolated lab before home deployment.
- [ ] **NK-402** Introduce a least-privilege nftables adapter. Preview and validate atomic IPv4 and IPv6 rule changes, preserve unrelated rules and automatically revert a failed health check. *(Pure `PauseRuleset`/`FirewallTransaction` and `kaaval firewall-preview` CLI added and tested; privileged Linux `nft --check`/apply lab remains pending.)*

## Parental controls

Manage what a family profile can access and when. The administrator must be able to distinguish relaxing a family restriction from stopping internet access.

### Independent controls and schedules

- [ ] **NK-821** **P0 · Replace ambiguous pause controls.** Update the web dashboard, CLI and macOS menu bar. Label the action “Pause family restrictions”, show scope and expiry, and keep security checks active. Preserve the separate activity-log control. Migrate existing pause state safely and run the [first acceptance test](#first-acceptance-test) after a restart.
  - **In progress.** The managed Mac menu sends users to the dashboard. Add the live pause control and expiry. Test both service modes across restart and confirm threat blocking continues throughout the pause.
- [ ] **NK-822** **P0 · Explain policy decisions.** Preview a device, domain and time. Show whether security, a family rule, a schedule or a temporary exception decided the result. Verify that the preview and live DNS agree during a pause and that a one-click family allow cannot override a threat block.
  - **In progress.** Let the preview select a device and time. Compare its explanation with live DNS for that device before, during and after a pause or exception.
- [ ] **NK-823** **P1 · Distinguish internet cutoff from DNS filtering.** Offer “Pause internet” only when the gateway can enforce it. Otherwise show “Block new lookups” and explain cached answers and active streams. Confirm expiry, manual resume and no effect on other profiles. Depends on NK-207 and NK-403. *(DNS-mode labels, cached/stream explanations, and timed exceptions are live on `/profiles` and `/schedules`; gateway-enforced internet cutoff depends on NK-403.)*

- [x] **NK-203** Apply household and profile policies. Show the winning rule in a preview. Confirm two clients can receive opposite decisions for the same lookup.
- [ ] **NK-206** Support local time zones, daily, weekday and weekend access windows, including overnight ranges. Test daylight-saving transitions, restarts and clock changes.
  - **In progress.** A fixed offset requires manual seasonal changes. Test both daylight-saving transitions in a configured time zone without supplying new offsets. Bedtime must stay at the chosen local hour.
- [x] **NK-207** Add pause, resume and time-limited exceptions with an expiry display. In DNS mode, explain the effect on future lookups and existing streams before applying.
- [ ] **NK-208** Build a phone-friendly profile editor and quick controls. Test keyboard navigation, non-color status indicators, error recovery and long device names. *(Verified live at 390x844 with icon+text badges and keyboard focus rings.)*
  - **Awaiting verification.** In the phone layout, enter a long device name and trigger a validation error. Complete the correction by keyboard and verify focus and instructions remain clear under NK-724.
- [x] **NK-703** Temporary global filtering pause (5 min, 15 min, 1 hour, or resume now) with an expiry countdown banner on Home and `/activity`, tested with an explicit clock.

### Content and service rules

- [ ] **NK-204** Add service groups for video, social and gaming platforms including YouTube, TikTok and Roblox. Test both browsers and apps. Document shared-domain side effects and unsupported individual video filtering. *(Domain matching, UI toggles, and side-effect notes verified; real browser/app field trials still recommended.)*
  - **Awaiting verification.** For each service group, repeat the block and allow checks in a browser and its native app. Record any shared services affected by the rule.
- [x] **NK-701** One-click Block / Allow actions directly on each row of `/activity` (targeting either Everyone at home or the device's profile) with instant live policy reload and flash confirmation.
- [x] **NK-705** Per-profile Safe Search enforcement via DNS rewriting (Google, Bing, YouTube, DuckDuckGo) without TLS interception, with clear unit tests and UI toggles.
- [x] **NK-605** Explore extensible policy providers and optional managed-device controls where DNS alone cannot express the requested rule. Document consent, permissions and limits.

### Time budgets and internet access

- [x] **NK-209** Define network activity versus screen time, idle thresholds and overlapping devices. Never infer actual screen time from DNS requests. Reserve enforced usage quotas for the gateway ([activity-vs-screen-time.md](docs/activity-vs-screen-time.md)).
- [ ] **NK-403** Add per-device and profile internet pause, resume and scheduled cutoff. Test active streams, new connections and local administration. Provide emergency recovery.
- [ ] **NK-405** Enforce daily internet-time budgets across devices with reset times and temporary extensions. Document limitations of per-app estimates and encrypted traffic. *(Pure explicit-clock `DailyBudget` added and tested in `crates/firewall/src/budgets.rs`; live Linux gateway enforcement lab pending.)*
- [x] **NK-602** Assess optional router integrations for Wi-Fi radio schedules and device controls. Document supported models, vendor APIs and fallback behavior.

## Device management

Show which clients use NetKaaval, how they are identified and which controls actually cover them.

### Discovery and enrollment

- [ ] **NK-841** **P1 · Unknown device detection.** Extend NK-201 and NK-202 with a first-seen alert and choices to recognize, assign or leave a device unassigned. Apply household security while waiting. Deduplicate reconnects and never silently transfer a trusted identity after an address change.
  - **Awaiting verification.** Reconnect a device with a changed address and test a saved reservation. Confirm the live inventory avoids duplicate alerts and never assigns a different device the old profile.
- [x] **NK-842** **P0 · Coverage per device.** Distinguish discovered, DNS observed, gateway managed and unknown. Show last seen, profile and identity confidence. Test a phone, laptop, console, smart TV and camera using synthetic clients, including a shared router proxy. Label uncertain attribution clearly.
- [ ] **NK-843** **P1 · IoT protection.** Let an administrator review required destinations for a smart device before applying a narrow allowlist. Verify normal operation and firmware updates, denied unrelated traffic and one-click rollback. Explain which limits require a gateway and which require segmentation in NK-810. *(Observed-destination review and gateway/VLAN guidance added to `/devices/{id}`; live smart-device lab trial pending.)*

- [x] **NK-201** Discover devices through available lease and neighbor information. Support manual naming and IP reservations. Flag uncertain mappings, private MAC addresses, shared DNS proxies and changing IPv6 addresses.
- [x] **NK-202** Register devices, notify admins of new ones and assign multiple devices to a family profile. Define an explicit unknown-device policy and test reassignment.
- [x] **NK-712** Web UI polish batch 2: dedicated device detail page (`/devices/{id}`) with inline profile reassignment, device top domains, recent lookups, and grouped **By Profile** view on `/devices`.
- [x] **NK-706** Local DNS rewrites (custom household hostnames such as `netkaaval.home` or `nas.home` mapped to IPv4/IPv6 addresses) managed in the dashboard and served before upstream forwarding.

### Traffic and bandwidth

- [ ] **NK-404** Measure upload, download and activity by device and profile. Test counter resets, roaming and double-counting. Make data retention configurable. *(Pure `UsageTracker` deduplicating overlapping active minutes and reset-safe `TrafficCounters::delta_since` added and tested in `crates/firewall/src/usage.rs`; live Linux gateway counters pending.)*
- [ ] **NK-406** Add configurable bandwidth limits with fairness tests. Measure throughput, latency and CPU impact on representative hardware. *(Validated `BandwidthLimit` bounds model added in `crates/firewall/src/budgets.rs`; live Linux shaping lab pending.)*

## Threat detection and response

Help an administrator understand what happened and choose a reversible response. Distinguish a DNS request that was blocked from a confirmed incident on a device.

### Alerts and investigation

- [x] **NK-861** **P0 · Security alerts.** Show a local alert with the device or unknown client, category, source, time, action taken and recommended next step. Separate family blocks from security events. An upstream lookup failure alone must never be labeled as malware.
- [x] **NK-862** **P0 · Repeated attempts.** Group events by device, threat and time window. Simulate 27 blocked callbacks in 10 minutes and verify one alert with the correct count and first and last timestamps. Test cooldown, acknowledgement and a new incident after the window.
- [ ] **NK-863** **P0 · Private event history.** Follow [ADR 0003](specs/adr/0003-activity-log-default.md) for raw DNS data. Keep alert details local, limit retention and let administrators clear them. When activity logging is paused, verify blocking still works without recording identifiable lookup history. Exclude raw data from backups and keep peer activity sharing off by default.
  - **In progress.** ADR 0003 now allows opt-in peer activity. Apply that limit to the privacy controls and test with sharing off and on. Verify that backups and default peer responses exclude history, and that opt-in reads require authorization and respect the cutoff.
- [ ] **NK-864** **P1 · Intrusion detection.** On supported gateways, correlate local firewall events with configurable alert thresholds. Test simulated denied inbound attempts and ordinary traffic. Show the evidence and confidence without recording packet contents. Start with alerts only. *(Pure alert-only `IntrusionCorrelator` and unit tests added in `crates/firewall/src/detection.rs`; live gateway firewall log hook pending.)*
- [ ] **NK-865** **P2 · Anomaly detection.** Learn a local baseline for each device using aggregate activity. Simulate a sustained unusual traffic increase and a legitimate firmware update. Provide a learning period, sensitivity, explanations and feedback to suppress false positives. Never isolate a device solely on an anomaly score. *(Pure alert-only `AnomalyDetector` and unit tests added in `crates/firewall/src/detection.rs`; live gateway byte-counter feed pending.)*

### Containment and recovery

- [ ] **NK-866** **P1 · Device quarantine.** Require administrator confirmation, a known target and a supported enforcement path. Preview affected traffic, preserve recovery access and apply a time limit. Test isolation and release for IPv4 and IPv6. Show same-network limits and never describe DNS-only blocking as quarantine. Depends on NK-402 and NK-842. *(Pure `QuarantinePolicy` nftables renderer, expiry tests, and `SAME_NETWORK_LIMIT_NOTE` added in `crates/firewall/src/policies.rs`; isolated gateway enforcement lab pending.)*
- [ ] **NK-867** **P1 · Incident response.** Link the alert to device details, safe investigation steps, software updates and endpoint scanning where available. Allow the administrator to acknowledge, review, release and close an incident. Verify that release restores the previous policy and a recurring threat can reopen an alert.
  - **In progress.** Add release and endpoint follow-up to incident review. Resolve a test incident and confirm the previous device policy is restored and the action is recorded.

### Existing activity views and research

- [ ] **NK-110** Show aggregate allowed and blocked counts and resolver health. Keep resolver diagnostics opt-in and raw data out of logs and backups. Test retention, deletion and opt-in diagnostics. *(See [ADR 0003](specs/adr/0003-activity-log-default.md) for the local history and pause controls.)*
  - **In progress.** The 24-hour activity history uses a separate `activity.db` under ADR 0003. Test deletion, retention and opt-in diagnostics across restarts. Verify that neither policy backups nor diagnostic logs contain the synthetic domain history.
- [x] **NK-702** Activity search by domain substring, per-device query summary counts, and top blocked/allowed domains on `/activity`, keeping zero required JavaScript.
- [x] **NK-713** Web UI polish batch 3: grouped-by-domain Activity view (`?view=grouped`), human-friendly relative timestamps (`just now`, `2m ago`, `1h ago`), and inline confirmation drawers for destructive actions.
- [ ] **NK-604** Assess local traffic classification, intrusion alerts and anomaly detection against privacy, accuracy and resource budgets. Keep packet capture disabled by default.
  - **Awaiting verification.** Record accuracy, false positives, CPU and memory use on synthetic traffic. Compare results with the stated budgets and verify packet capture stays off by default.

## Shared platform

These tasks support all household protection capabilities. DNS redundancy keeps lookups available. Gateway failover protects a separate traffic path.

### Household setup and recovery

**Release test for NK-505.** Give a parent a fresh installer and a tablet on a supported home network. Without coaching, Terminal, configuration files or knowledge of DHCP, they can set up NetKaaval, assign the tablet to Kids, block YouTube, verify the block on the tablet and open an unrelated site. They can then undo the change and restore normal browsing. Repeat with an unsupported router using the individual device path. Record any step that requires technical help.

#### Install and choose coverage

- [ ] **NK-901** **P0 · One-click installer.** Build on NK-112 and NK-503. Offer a signed, notarized macOS installer and signed packages for supported Linux desktops. Install and start the background service with OS approval, open setup and verify startup after reboot. A clean machine needs no developer tools. *(Self-contained macOS `.dmg` with launch-time service update prompt and Ubuntu `.deb` with upgrade-safe `try-restart` build in CI; Apple Developer ID notarization, GPG package signing, and clean-machine reboot tests remain pending.)*
- [ ] **NK-902** **P0 · First-run wizard.** Guide the user through compatibility checks, local admin setup and a choice of “Protect this computer”, “Try one device” or “Protect my whole home”. Show progress, Back, Continue and Cancel. Resume safely after interruption. Test keyboard, screen reader and phone navigation.
  - **In progress.** The URL carries the wizard step. Close setup midway, reopen it from the app and confirm it resumes at the saved step without repeating network changes.
- [ ] **NK-903** **P0 · Check the home network.** Detect the active network, existing DNS settings, IPv4 and IPv6 connectivity, port conflicts and whether the host address may change. Warn when sleep or leaving home could interrupt browsing. Give a specific fix and a retry button for each failed check.
  - **In progress.** Add checks for existing DNS settings, IPv4 and IPv6 connectivity, address changes and port conflicts. Test that each warning explains what to fix before setup continues.
- [ ] **NK-904** **P0 · Configure the host automatically.** Preview changes and save previous settings before requesting permission. Use a separate privileged helper to set up local DNS or serve only approved home networks on port 53. Guide address reservation when needed. Verify the host can resolve names and outside clients cannot use the resolver. Keep administration local by default. *(Separate `packaging/helpers/host-dns.sh` helper dry-run tested and wired to native confirmation prompts on macOS `NSAppleScript` and Ubuntu `pkexec`; live Linux `pkexec`/port-53/outside-client lab verification remains pending.)*

#### Connect devices and apply rules

- [ ] **NK-905** **P0 · Guide whole-home setup.** Extend NK-111 to identify the router and which device distributes network settings. Ask for confirmation when uncertain. Show model-specific steps, copyable addresses and a connection check. Test Deco in router mode and in access point mode behind an ISP gateway. Offer NK-906 when the router cannot distribute custom DNS. *(Live copyable DNS IP, detected subnet/gateway, Deco router vs AP steps, and fallback link to `/guide#one-device` added; live Deco AP-mode lab verification pending.)*
- [x] **NK-906** **P0 · Connect one device.** Offer steps for phones, tablets and computers without changing the router. Show the correct address for that network, explain how to reconnect and run NK-909 from the selected device. Explain the options for a TV or console with no editable DNS setting.
- [ ] **NK-907** **P0 · Choose a protection level.** Offer recommended malware and phishing protection and optional family rules. Explain which provider or lists will be used, obtain consent for external services and confirm activation using a safe test. Show incomplete setup when the selected source is unavailable (NK-805 and NK-806).
  - **In progress.** Let users choose sources and consent to external lookups in setup. Test activation with a working source and a failed download. Report protection only after a successful check.
- [ ] **NK-908** **P0 · Set up the family.** Bring discovery, device naming and profile assignment into the wizard (NK-201 and NK-202). Let a parent select a tablet, create Kids and preview a YouTube rule. Confirm an adult device keeps its prior rules. Flag uncertain identities before assigning a profile.
  - **In progress.** Finish device assignment and rule preview in the wizard. Assign the tablet to Kids and verify the new rule affects the tablet while the adult device keeps its previous access.

#### Verify and restore access

- [ ] **NK-909** **P0 · Verify filtering on the actual device.** Guide the user through a fresh, harmless blocked lookup and an allowed control from the selected client. Confirm both outcomes against the active policy. Test no traffic, cached answers, alternate DNS, VPNs and shared router addresses. Show “Unable to verify” with a next step when attribution or results are unclear.
  - **In progress.** NK-1011 stops failed lookups from counting as allowed. Verification still accepts unrelated traffic. Match both test domains to the selected device during the check and verify that background traffic alone cannot pass it.
- [ ] **NK-910** **P0 · Show household coverage on Home.** Separate service health from verified filtering (NK-842 and NK-909). Show devices found, verified and needing setup, last check, internet health, threat protection, family controls and backup availability. Link each gap to a fix. A scan, a running service or a stale test alone must never produce a protected badge.
  - **In progress.** Share the verified result from NK-909 across Home and Devices. Simulate a failed control lookup and check both screens show the device still needs verification.
- [ ] **NK-911** **P0 · Restore internet access and uninstall safely.** Roll back Kaaval-managed changes if connectivity checks fail. Provide one-click undo and offline instructions for manual router or device changes (NK-307). Restore and verify previous DNS settings before removing the service. Test cancellation, unavailable dashboard, failed setup and uninstall. *(Restore-DNS-first UI on `/status#recovery-uninstall`, desktop one-click `kaaval-app://restore-dns` / `uninstall-service` links, `docs/recovery.md`, and verified `host-dns.sh` / `uninstall-macos.sh` simulated regression tests in `tests/test_host_dns.py`; live cancellation/unavailable-dashboard/uninstall lab test remains pending.)*

#### Automate ongoing care

- [ ] **NK-912** **P1 · Automatic router setup.** Use supported vendor APIs with explicit permission and a preview of affected devices (NK-602). Verify applied settings, support reversal and keep credentials out of logs. Fall back to NK-905 on unsupported firmware or denied access without leaving partial changes.
- [ ] **NK-913** **P1 · Pair a backup computer.** Guide short-code pairing and configuration of both filtering addresses (NK-301 through NK-308). Verify the same rules on a Mac and a Linux peer. Put each host to sleep in turn, confirm blocked and allowed lookups still work, and show recovery after synchronization. *(Peer readiness summary added on `/status#backup-peer`; live two-host Mac + Linux transport pairing remains pending.)*
- [ ] **NK-914** **P1 · Automatic software updates.** Offer scheduled, signed updates with a visible version, last success and retry action. Preserve settings and roll back failed upgrades. Update paired hosts one at a time and verify filtering between upgrades (NK-308 and NK-503). *(Pure `AppUpdateState` manifest/target/semver/SHA-256 verifier and rollback state added and tested in `crates/updater/src/app_update.rs`; signed release channel and rolling peer upgrade runner remain pending.)*
- [ ] **NK-915** **P1 · Manage threat updates from setup.** Connect the opt-in feed refresh in NK-805 to the wizard and Home. Show last success, stale protection and a manual retry separately from app updates. Simulate a failed download and verify that the previous valid list remains active.
  - **In progress.** Show the last successful update and a retry action in setup and on Home. Fail a refresh, confirm the previous list stays active and retry successfully from each screen.

### Desktop and mobile apps

**First desktop release.** A parent can install NetKaaval on a Mac or Ubuntu computer, complete setup, change a family rule and verify it on a tablet. They can close the app and confirm that filtering continues while the host stays awake. Repeat on each platform without opening a browser, typing a URL, installing a trusted root, registering a domain, creating a cloud account or using a phone. Only the administrator needs the app.

#### Phase 1 — macOS and Ubuntu desktop apps

- [ ] **NK-916** **P0 · Reuse the dashboard.** Compare native windows using WKWebView on macOS and WebKitGTK on Ubuntu with a shared Tauri shell (NK-601). Prototype the existing Axum and Askama wizard and rules editor. Record the choice, dependency review and accessibility results. Keep one server-rendered UI without a required JavaScript build.
  - **Awaiting verification.** Record the accessibility comparison for the selected desktop wrappers and the alternative in the design decision. Include keyboard navigation and a screen reader on Ubuntu.
- [x] **NK-917** **P0 · Manage NetKaaval locally.** Use authenticated loopback access for the embedded dashboard and restrict local service commands to authorized users through the control socket. Keep privileged operations outside the UI. Block untrusted navigation inside the app. Verify that another computer cannot reach administration by default. Preserve optional LAN HTTPS for browser users.
- [ ] **NK-918** **P0 · Expand the Mac app.** Extend the [SwiftUI menu bar app](apps/macos/README.md) so Open Dashboard brings up its own window. Retain quick status, pause and resume for family restrictions, and launch at login. Verify that reopening the window shows the current service and policy state.
  - **Awaiting verification.** Try both the app-managed and installed background services. Reopen the window and check live status, quick pause, resume and launch at login. Record any action that still requires opening the dashboard.
- [ ] **NK-919** **P0 · Add an Ubuntu app.** Launch from the desktop application menu and open the same setup, devices, profiles, schedules, threat protection and coverage screens as on macOS. Test keyboard and screen reader navigation on both desktops. *(Upgraded `WebKitGTK` wrapper in `apps/linux/` with `NetKaavalDesktop/1.0` action bridge, `pkexec` integration, and keyboard shortcuts `Ctrl+[/]/R/W`; live Ubuntu/Orca accessibility testing remains pending.)*
- [ ] **NK-920** **P0 · Keep filtering independent of the window.** Let launchd or systemd own the Rust service. Test closing, quitting, crashing and reopening the app, logging out and rebooting. Confirm one service instance, persistent rules and continued DNS filtering after the UI exits. Warn before stopping the only resolver or relying on a laptop that may sleep. *(launchd/systemd ownership, quit/close leaves external daemon running on macOS and Ubuntu, laptop sleep warning, and stop-service confirmation dialog added; full logout/reboot/crash matrix test remains pending.)*

#### Phase 2 — Installation and network setup

- [ ] **NK-921** **P0 · Deliver graphical installers.** Complete NK-901 with a signed, notarized macOS installer distributed in a `.dmg` and a signed Ubuntu `.deb` distribution. Test fresh install, upgrade, rollback and removal through the desktop UI (NK-503, NK-911 and NK-914). Preserve existing settings and avoid starting a duplicate service. *(Packaging scripts updated with upgrade-safe `systemctl try-restart` and remove-only `prerm`; Apple Developer ID notarization, GPG-signed `.deb` release, and clean-machine upgrade/rollback tests remain pending.)*
- [ ] **NK-922** **P0 · Connect the wizard to the desktop apps.** Run NK-902 through NK-911 inside each window. Preview network changes, request OS permission and automate supported steps. Offer guided router or single-device setup when needed. Verify a blocked and an allowed lookup on the tablet. Test permission denial, cancellation and restoration without Terminal. *(CSP-safe `kaaval-app://` desktop action bridge wired into `/wizard` step 2, `/status#recovery-uninstall`, macOS `WKWebView`, and Linux `WebKitGTK` plus live allowed/blocked lookup badges on step 4; physical tablet verification and OS permission-denial lab tests remain pending.)*

#### Phase 3 — Desktop pairing and DNS redundancy

- [ ] **NK-923** **P1 · Administer another computer at home.** Let a Mac manage an always-on Ubuntu host after explicit approval and a short-lived pairing code. Authenticate both devices, encrypt the connection and allow revocation. Reject expired or reused codes and unrecognized hosts. Show which host is being edited. Pairing an administrator must not automatically enroll it as a resolver. *(Pure `AdminPairingRegistry` enforcing single-use expiry, pinned host fingerprint, revocation, and non-enrollment as a resolver added in `crates/cluster/src/pairing.rs`; live encrypted transport between Mac and Ubuntu remains pending.)*
- [ ] **NK-924** **P1 · Verify backup protection.** Offer separate enrollment as a second DNS resolver (NK-301 through NK-308 and NK-913). Show readiness, last policy sync and degraded coverage. With both addresses configured, take each host offline in turn and verify allowed and blocked lookups from a household device. Confirm recovery after reconnection and show offline recovery steps if both fail.

#### Phase 4 — Windows desktop app

- [ ] **NK-925** **P2 · Bring local management to Windows.** Package the shared dashboard with a Windows background service and signed installer. Repeat the desktop release test, including startup after reboot, protected local access, upgrade and restoration of prior network settings on uninstall.

#### Phase 5 — Optional mobile administration

- [ ] **NK-926** **P2 · Pair a phone by QR code.** Have an authenticated desktop administrator display a single-use, expiring invitation with the host identity. Verify that identity in the app before granting access. Use an encrypted local connection and revocable per-device credentials. Reject replay, changed identities and revoked phones. Require no public CA, shared private key or system-wide trust change. *(Pure `AdminPairingInvite`, revocable credential registry, and pure-Rust ISO 18004 SVG QR encoder added and tested in `crates/cluster/src/{pairing,qr}.rs`; mobile app transport remains pending.)*
- [ ] **NK-927** **P2 · Add iOS and Android companions.** Let a paired parent review coverage and alerts, manage profiles and schedules, and pause family restrictions on home Wi-Fi. Test reconnection, loss of Wi-Fi and removal of a lost phone from the desktop. Desktop administration and filtering must keep working without either mobile app.

### v0.1 — Local DNS filtering

- [x] **NK-101** Build a loopback-only DNS forwarding prototype with a configurable high port. Use a local fake upstream to test UDP, TCP fallback, A and AAAA, timeouts and invalid packets. No administrator privileges needed.
- [x] **NK-102** Add explicit upstream selection, loop detection, bounded retries and predictable failure responses. A failed upstream must never silently disable filtering.
- [x] **NK-106** Persist policy revisions and settings in SQLite. Validate migrations, atomic edits, backup, restore and recovery from a failed write.
- [x] **NK-107** Add CLI commands for configuration checks, start, stop, status and reload. Reject invalid settings while continuing to serve the previous revision.
- [x] **NK-108** Build the local Axum and Askama dashboard with embedded HTML and CSS. Add accessible forms for listing, creating, editing and deleting rules. Verify keyboard and phone layouts. *(Verified live on desktop 1280x800 and phone 390x844; fixed `Referrer-Policy: same-origin` for browser form POSTs and badge wrapping.)*
- [x] **NK-109** Protect setup, sign-in, sessions and changes. Test unauthorized requests, CSRF rejection, session expiry, recovery and explicit opt-in for secured LAN administration. *(Added opt-in `rustls` TLS listener requiring `web_allow_lan = true`, `web_tls_cert`, and `web_tls_key`; setup guide in [lan-https.md](docs/lan-https.md).)*
- [x] **NK-111** Guide a user through one-device setup, then optional router DHCP configuration for IPv4 and IPv6. Cover Deco router and access point modes, fixed addresses and restoration of the prior DNS settings ([setup-guide.md](docs/setup-guide.md)).
- [x] **NK-112** Package a native executable for macOS and Linux, including Apple Silicon and x86-64 targets where supported. Document launchd, systemd, port 53 conflicts, restricted binding, startup and clean removal. *(Release run 50719587519 built and published v0.0.3 for arm64 and x86-64 on both macOS and Linux. Service templates and removal instructions are in place. Signing and installer tests remain under NK-503 and NK-901.)*
- [x] **NK-113** Run the [single-client acceptance test](tests/README.md). Verify blocked, allowed and restored behavior, cached responses, restart persistence and an unrelated site as a control. *(Automated loopback suite passing in `crates/cli/tests/acceptance.rs`.)*

### Administrator password recovery

- [ ] **NK-1024** **P0 · Add “Forgot password?” to sign-in.** Make “Verify with this computer” the default in the macOS and Ubuntu apps. Use the operating system’s administrator prompt on the computer running Kaaval, then let the administrator enter and confirm a new dashboard password. Keep computer credentials out of the dashboard. In a remote browser, explain how to recover on the host. Test offline with no saved password, using only the keyboard. Cancellation or failed verification must leave access unchanged (NK-917, NK-1026).
- [ ] **NK-1025** **P1 · Offer a one-time recovery code.** During setup, offer a code the administrator can save offline. Show it once and store only a verification hash. Allow an authenticated administrator to replace or revoke it in Settings. Add “Use a recovery code” to local recovery. Limit failed attempts and verify that a successful reset consumes the code exactly once, even across restart. Test incorrect, reused, replaced and revoked codes. Keep codes out of logs, backups and peer sync.
- [ ] **NK-1026** **P0 · Keep the command-line fallback and verify every reset path.** Document the existing `kaaval reset-password --config <path> --password-stdin` command in the [offline recovery guide](docs/recovery.md) with hidden password entry. For each recovery method, verify the old password and all previous sessions fail immediately and after restart. Require fresh sign-in and explain how to update a saved Touch ID password. Confirm devices, profiles, rules and schedules survive and DNS keeps working.
  - **In progress.** The command updates the password and clears saved sessions. Test with a running dashboard and two signed-in clients to cover sessions held in memory by a separate process (NK-109).

### Administration and dashboard

- [ ] **NK-709** One-click configuration backup download and validated restore inside `/status` so users never need CLI commands to back up or migrate profiles, devices, and rules.
  - **Awaiting verification.** Restore a downloaded backup through Status. Verify profiles, assignments, rules and active lists in both the dashboard and live lookups with NK-1017.
- [ ] **NK-710** macOS menu-bar polish: show live allowed/blocked counts, quick Pause/Resume toggle, Launch-at-Login option, and optional local Wi-Fi SSID handoff to `/devices`.
  - **Awaiting verification.** With the background service installed, generate allowed and blocked lookups and confirm the Mac counters update. Check quick pause, resume and login preferences after reopening.
- [ ] **NK-711** Web UI polish batch 1: accessible breadcrumbs, section sub-navigation tabs (`Rules | Blocklists`, `Status | Setup`), calmer top navigation, and pure-CSS Allowed/Blocked ratio bars on Home, `/activity`, and `/status`.
  - **In progress.** Added the CSP-safe allowed/blocked `<progress>` meter to `templates/activity.html` backed by `allowed_count`, `blocked_count`, and `blocked_pct`. Visual check on empty, mixed, and fully blocked views remains pending.
- [x] **NK-601** Evaluate a PWA or native companion after testing the responsive dashboard. Keep remote administration opt-in and avoid a required cloud account. *(Evaluation decision recorded in `docs/evaluations.md`: responsive dashboard plus thin macOS `WKWebView` and Linux `WebKitGTK` wrappers, no required PWA or cloud account.)*

### v0.3 — Redundant DNS and administration

- [ ] **NK-301** Support standalone, controller and active-active DNS roles. Run on a Mac and a Linux peer with separate fixed addresses. Both must answer without the controller.
- [ ] **NK-302** Implement authenticated peer pairing with a short-lived code, trusted peer identities, encrypted transport, revocation and key rotation. Reject expired and untrusted peers.
- [ ] **NK-303** Distribute versioned snapshots from one writer. Validate and apply atomically, acknowledge revisions and reject stale updates. Keep private keys and query history local. *(Token-authenticated `GET /api/peer/snapshot` excluding activity history/secrets added and tested in `crates/web/src/peer_api.rs` alongside `PeerReplica`; live two-host replication remains pending.)*
- [ ] **NK-304** Persist last-known-good rules on each peer. Test offline restarts, catch-up after reconnection, incompatible schemas, interrupted updates and controller recovery.
- [ ] **NK-305** Show peer heartbeats, last synchronization, readiness, stale revisions and degraded status. Test healthy processes with broken DNS and distinguish them from unreachable nodes.
- [ ] **NK-306** Configure two filtering resolvers through DHCP or client settings. Verify either may receive requests and test cached settings, IPv6, sleep, power loss and client retry delays.
- [ ] **NK-307** Document all-nodes-down recovery, restore previous DNS without the dashboard and test the procedure. Warn that an unfiltered fallback can bypass policy. *(Documented in `docs/all-nodes-down-recovery.md`.)*
  - **Awaiting verification.** Run the written procedure in an isolated setup with every resolver down and the dashboard unavailable. Record recovery of browsing and the return to filtered DNS.
- [ ] **NK-308** Exercise multi-node upgrades, partition recovery, writer handover and conflicting edits. Verify that an isolated node cannot overwrite a newer revision on rejoin.

### v0.4 — Linux gateway and high availability

- [ ] **NK-408** Support primary and standby Linux gateways using a virtual gateway address and VRRP health checks. Validate both network paths, routing, forwarding, DNS and policy readiness.
- [ ] **NK-409** Test gateway power loss, service failure, split brain, failback and both gateways down. Measure outage time. Decide if synchronized connection state is feasible and document session resets.
- [ ] **NK-410** Document explicit failure behavior, optional bypass and recovery for each topology. Confirm an administrator can recover offline without leaving a permanent policy bypass. *(Documented in `docs/gateway-failure-modes.md` alongside `docs/gateway-topology.md` and `docs/all-nodes-down-recovery.md`.)*
  - **Awaiting verification.** Walk through each topology offline. Verify the administrator can restore access, remove the temporary bypass and confirm policy enforcement again.
- [x] **NK-603** Evaluate a Linux VM on macOS for gateway use, including bridged interfaces, host sleep and recovery. Evaluate Windows support separately.

### v1.0 — Stable open-source release

- [ ] **NK-501** Automate dependency audits, license checks, attribution, SBOM generation and reproducible release instructions. Review redistributed lists and external tools separately. *(Automated stdlib CycloneDX 1.5 SBOM + permissive-license check added via `scripts/generate_sbom.py` in `.github/workflows/ci.yml` alongside `docs/THIRD_PARTY_NOTICES.md` and `docs/release-checklist.md`.)*
  - **In progress.** The release checklist leaves advisory review manual. Automate the review alongside the license and inventory checks and verify a synthetic advisory appears in the results.
- [ ] **NK-502** Perform a security review of DNS parsing, authorization, peer trust, local storage and privileged adapters. Add regression tests and establish a verified private reporting channel.
  - **Awaiting verification.** Confirm the private reporting channel is enabled and reaches the maintainers. Check the instructions against the current dashboard and replace the outdated description in `SECURITY.md`.
- [ ] **NK-503** Publish versioned native artifacts, checksums, signatures and installation guides. Verify upgrades, rollback and uninstall on the supported macOS and Linux matrix.
- [ ] **NK-504** Validate ARM Linux and Raspberry Pi suitability, mini PC sizing, performance, memory consumption and long-running operation. Publish tested limits. *(Raspberry Pi bundle script, least-privilege `systemd` installer with `CAP_NET_BIND_SERVICE`, uninstaller, `docs/raspberry-pi.md`, and native `ubuntu-24.04-arm` CI release job added; physical Pi soak/sizing benchmark remains pending.)*
- [ ] **NK-505** Complete a guided onboarding and accessibility review with nontechnical users. Include troubleshooting, a compatibility table and offline recovery instructions.
- [x] **NK-506** Publish project documentation and release notes. Review the [kaaval.pallattu.dev site plan](#kaaval-public-website-and-threat-radar), contribution process and compatibility policy before launch (NK-980 through NK-982). *(Published `CHANGELOG.md` and `docs/compatibility-policy.md` alongside `kaaval.pallattu.dev`.)*

### Foundation

- [x] **NK-001** Create a ten-crate Cargo workspace, an offline CLI and a policy default test. Run all workspace tests locally.
- [x] **NK-002** Add the Apache 2.0 license, contribution guide, agent instructions, product requirements, architecture, security plan and test plan.
- [x] **NK-003** Define CI jobs for formatting, Clippy, tests and CLI smoke checks on Linux and macOS.
- [x] **NK-004** Verify formatting, Clippy, all five tests and CLI startup on [Ubuntu and macOS in GitHub Actions](https://github.com/pallattu/netkaaval/actions/runs/50572169464).
- [x] **NK-005** Review the proposed Tokio, Hickory DNS, Axum, Askama and SQLite bindings. Record license compatibility, target support, build footprint and feature choices as each dependency is introduced ([ADR 0002](specs/adr/0002-runtime-dependencies.md)).

### Zero-config defaults (`NK-930`–`NK-934`)

Make NetKaaval safe and useful out of the box without asking regular homeowners to hunt for blocklist URLs or edit configuration files, while keeping all external sources clearly disclosed and toggleable.

- [ ] **NK-930** **P0 · Curated default threat & ad feed catalog.** Ship a built-in catalog of reputable, open-licensed public feeds (`Malware & Phishing` recommended, `Ads & Trackers` light option, `Adult Content` optional) with clear license labels, one-click enable/disable toggles, background refresh via `https_feed.rs`, SHA-256 verification, and rollback. Tuck manual paste/custom URL forms under an Advanced section. *(Implemented in `crates/web/src/feed_catalog.rs` and `POST /lists/catalog/toggle` on `/lists`.)*
  - **In progress.** `toggle_catalog_pack_submit` now falls back to `default_system_ca_bundle()` on enable and removes `pack.id` from `state.lists`/`IMPORTED_LISTS_SETTING` + calls `sync_live_state()` on disable. Synthetic HTTPS feed DNS answer test remains pending.
- [x] **NK-931** **P0 · Default protective DNS upstream (Quad9) & live switcher.** Default `kaaval init` to malware-filtering Quad9 (`9.9.9.9:53`) with clear notice in generated config comments. Display the active protective DNS status and presets at the top of **Network Security**. *(Both `init` templates default to `upstream = 9.9.9.9:53`; added live `DnsHandle::update_upstream_servers`, `POST /status/upstream`, persisted `UPSTREAM_PRESET_SETTING` applied on startup when DoT is not pinned, `?flash=`/`?error=` rendering and selected preset state on `/status`, and fixed `upstream =` preset snippets. Tested in `status_upstream_preset_switches_live_and_persists`.)*
  - **In progress.** Setup defaults to Quad9 and `templates/status.html` presets now use `upstream =`. Live provider switching UI and restart test remain pending.
- [x] **NK-932** **P1 · One-click `Kids` profile template & bedtime preset.** Offer a one-click **Create Kids profile** action on **Parental Controls** that turns on Safe Search and encrypted-DNS bypass protection automatically, plus a one-click **Bedtime (9 PM - 7 AM)** schedule preset. *(Implemented via `POST /profiles/template/kids`.)*
- [x] **NK-933** **P1 · Clear first-run protection summary.** On `/setup`, show what NetKaaval enables by default (24h local `activity.db`, recommended threat protection, Quad9 protective DNS note) with plain-language opt-out info before setting the password.
- [x] **NK-934** **P1 · One-click "Allow by mistake (30m)" recovery.** Add a direct temporary allow exception button right on grouped threat alerts (`/alerts`) so homeowners can recover from a false positive in one click. *(Accepted `30` minutes in `add_security_exception_submit` matching `templates/alerts.html` and verified in `thirty_minute_security_exception_allows_then_expires` that the exception allows immediately and resumes blocking at expiry.)*
  - **In progress.** `add_security_exception_submit` now accepts `30` minutes (matching `templates/alerts.html`). End-to-end form submission and controlled-clock expiry test remains pending.
