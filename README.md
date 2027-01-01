# Kaaval

**Open-source cybersecurity for your entire household.**

Kaaval is an open-source, local-first home cybersecurity and network control project written in Rust. Households can block threats, manage family access, inspect devices, and keep settings and recent activity at home with no required cloud account, subscription, or proprietary appliance.

**Status: active pre-release; see GitHub Releases for published versions (macOS LAN/loopback tested, Linux and Windows CI tested).** The binary provides a UDP/TCP DNS forwarder (with optional DNS-over-TLS upstreams), pure policy engine, SQLite storage, and an authenticated local dashboard (with optional LAN HTTPS). Core modules for device discovery, family profiles, schedules, service groups, Safe Search, local DNS rewrites, threat feeds, security exceptions, cluster pairing/replication, and `nftables` ruleset generation are implemented and tested. Automated tests leave host network settings unchanged.

## Download prebuilt installers

Pre-release downloads (with SHA-256 checksums) are published on [GitHub Releases](https://github.com/pallattu/Kaaval/releases):

- **macOS (Apple Silicon):** `Kaaval-<version>-macos-arm64.dmg` (or CLI `kaaval-macos-arm64.tar.gz`)
- **macOS (Intel, x86_64):** `Kaaval-<version>-macos-x86_64.dmg` (or CLI `kaaval-macos-x86_64.tar.gz`)
  Open the `.dmg`, drag **Kaaval.app** to **Applications**, and launch it. No Terminal commands are required: use the menu-bar shield icon to open the dashboard and click **Install Background Service…** (or **Update Background Service…**) to enable always-on port 53 protection using the standard macOS password prompt.
  *(The menu-bar app targets macOS 13.0+; the standalone `x86_64` CLI binary supports macOS 10.12+.)*
- **Windows (64-bit, x86_64):** `kaaval-windows-x86_64.zip`
  Extract and run `install-windows.ps1` from an Administrator PowerShell window to install `kaaval.exe` and register the startup background task (does not alter DNS settings automatically). Remove with `uninstall-windows.ps1`.
- **Raspberry Pi (64-bit OS):** `kaaval-rpi-<version>-arm64.tar.gz` (see [Raspberry Pi guide](docs/raspberry-pi.md))
- **Ubuntu / Debian:** `kaaval_<version>_<arch>.deb`
- **Standalone Linux / macOS archives:** `kaaval-<os>-<arch>.tar.gz`

> macOS builds are currently ad-hoc signed until Developer ID notarization is configured. On first open, allow Kaaval in System Settings > Privacy & Security (or right-click > Open).

## macOS app highlights

The bundled SwiftUI/AppKit app (`apps/macos/`) wraps the local dashboard into a standalone desktop experience:

- **Menu-bar shield icon:** Light green outline when running, amber when paused, monochrome when stopped.
- **Clean dashboard window:** No permanent browser toolbar. Standard macOS shortcuts work (`Cmd+[`, `Cmd+]`, `Cmd+R`, `Cmd+W`).
- **Touch ID / Mac password sign-in:** Saves your dashboard password in the macOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) and shows **Unlock with Touch ID** only on the sign-in screen.
- **In-app service management:** **Install Background Service…**, **Update Background Service…**, **Uninstall Background Service…**, and **Protect This Mac (Wi-Fi DNS)…** / **Restore Previous Wi-Fi DNS…** all run through the standard macOS password prompt.
- **Live Wi-Fi discovery:** Shares `CoreWLAN` Wi-Fi names into **Devices** after Location permission is granted.

## Dashboard highlights

Organized around a compact left sidebar on desktop (collapsing to a single row on phones) with zero required JavaScript build toolchain:

- **Home:** Live protection status, quick global pause (`5m`, `15m`, `1h`, or resume), allowed/blocked summary, and honest coverage status.
- **Activity (`Lookups`, `By domain`, `Alerts`):**
  - Default-on domain log stored in a separate local SQLite file (`activity.db`, WAL mode, `0600` permissions on Unix, 24h retention / 10,000-row cap) so restarts keep recent history while **policy backups (`kaaval.db`) never include browsing history**.
  - Deduplicated per node (`node_id`) for optional multi-node sync.
  - Grouped **Security alerts** (10-minute window) with workflow statuses (`New`, `Acknowledged`, `Investigating`, `Closed`). Upstream DNS failures are never labeled as malware.
- **Devices (`All devices`, `Profiles`, `Schedules`):**
  - Local network scanner, passive DNS new-device inbox, **My device** badge, coverage attribution flags (private MAC, missing MAC, changing IPv6, shared proxy), and unknown-device policy controls.
  - Family profiles with timed allow exceptions and per-device detail pages (`/devices/{id}`).
  - Timezone-aware schedules (daily, weekdays, weekends, overnight windows) with temporary overrides and automatic daylight saving.
- **Protection (`Rules & hostnames`, `Blocklists`):**
  - Explicit allow/block rules, wildcard rules, Safe Search enforcement, service groups (YouTube, TikTok, Roblox, encrypted DNS & relay bypass), and local DNS rewrites (`nas.home`, `kaaval.home`).
  - Bulk blocklist imports and opt-in threat feed sources (`file://` and CA-pinned `https://` with optional Bearer token env var), SHA-256 checks, automatic background refresh, rollback revisions, and scoped expiring security exceptions.
- **Setup (`Device guide`, `Setup wizard`, `Verify device`):**
  - Guided 4-step setup wizard, per-OS one-device instructions, Deco router/AP guidance, and a device verification tool that checks whether DNS lookups are actually reaching Kaaval.
- **Settings (`Health & DNS`, `Privacy & backups`, `Sign-in & sync`, `Recovery`):**
  - Resolver counters, protective DNS upstream classification and presets (Quad9, Cloudflare Security/Family), opt-in local diagnostics, backup download (`.db`) and validated restore, safe DNS rollback/uninstall steps, and WebAuthn passkeys management.
  - **Device sign-in & passkeys:** Foundation in `crates/web/src/passkeys.rs` (ADR 0005) with RP host eligibility checks, single-use challenges, SQLite storage, and revocation on **Settings**. Password sign-in stays enabled as a recovery fallback.
  - **Opt-in peer API:** `GET /api/peer/status` (aggregate health only) and `GET /api/peer/activity` (incremental JSON delta sync). Both return `404` unless `KAAVAL_PEER_TOKEN` is set; `/api/peer/activity` additionally requires `activity_sync_enabled = true` in local settings.
- **Optional LAN HTTPS:** See [docs/lan-https.md](docs/lan-https.md) to access the dashboard safely from a phone on your home Wi-Fi.

## Build from source (developers)

Install stable Rust with Cargo. From the repository root:

```sh
cargo run --locked -- --help
cargo run --locked -- --version
cargo test --workspace --locked
```

Run a loopback-only instance without `sudo` (DNS on `127.0.0.1:5354`, dashboard on `http://127.0.0.1:8080`):

```sh
cargo build --locked --bin kaaval
./target/debug/kaaval init --dir "$HOME/Library/Application Support/Kaaval"
./target/debug/kaaval start --config "$HOME/Library/Application Support/Kaaval/kaaval.conf"
```

Test DNS filtering without changing your system DNS:

```sh
dig @127.0.0.1 -p 5354 example.com
```

Build the macOS app and `.dmg` locally:

```sh
cargo build --release --locked -p kaaval
bash packaging/macos/build-dmg.sh
```

CLI subcommands include `init`, `check`, `start`, `status`, `reload`, `pause`, `stop`, `backup`, `restore`, and `reset-password`.

For headless Linux (`systemd`), see [packaging/systemd/kaaval.service](packaging/systemd/kaaval.service) and [docs/packaging.md](docs/packaging.md). For manual macOS LaunchDaemon commands, see [packaging/launchd/install-macos.sh](packaging/launchd/install-macos.sh).

## Choose a deployment model

| Mode | Where it runs | What it can do |
| --- | --- | --- |
| DNS filtering | One Mac, Linux PC, or Raspberry Pi | Apply domain rules to clients that use its resolver. Begin with one test device. |
| Redundant DNS | Two or more reachable computers | Serve the same policy from each peer. `kaaval sync-peer` copies rules, profiles, schedules, service groups, devices, local rewrites, Safe Search and threat lists from the primary and replaces those settings on the backup, so make changes on the primary. Temporary pauses are not copied. Clients may use either server. |
| Gateway | Linux on the traffic path | Enforce internet pauses and quotas for traffic routed through it. |
| Redundant gateway | Two wired Linux gateways | Move the gateway address to a healthy peer. Some connections may need to reconnect. |

DNS rules affect new lookups. Cached answers, encrypted DNS, VPNs, and existing streams can limit enforcement. A gateway can pause internet access while devices remain connected to Wi-Fi. Turning off the radio depends on the access point.

## Documentation and contributing

- [Roadmap](ROADMAP.md) and [complete backlog](BACKLOG.md)
- [Product requirements](specs/product-requirements.md), [architecture](specs/architecture.md), and [ADRs](specs/adr/)
- [Threat model](specs/security.md), [security review](docs/security-review.md), and [private reporting guidance](SECURITY.md)
- [Raspberry Pi guide](docs/raspberry-pi.md), [LAN HTTPS guide](docs/lan-https.md), and [bypass paths](docs/bypass-paths.md)
- [Contributing](CONTRIBUTING.md) and [agent instructions](AGENTS.md)

## License

[Apache License 2.0](LICENSE)

## Safety, consent, and limitations

Kaaval is a personal, noncommercial open-source project operated by Jacob George (not a registered legal entity), licensed under Apache-2.0 and provided **"AS IS"** without warranty of any kind.

- **Network disruption and emergency-calling warning:** Changing DNS, DHCP, firewall rules, or gateway routing can interrupt household internet access if Kaaval stops, sleeps, or fails to start. Connectivity loss can disrupt Wi-Fi Calling, VoIP phones, and smart-home alerts, including emergency calling. Save or print the offline recovery steps ([`docs/all-nodes-down-recovery.md`](docs/all-nodes-down-recovery.md) and [`docs/recovery.md`](docs/recovery.md)) before enabling household-wide filtering.
- **Household monitoring and consent notice:** Enabling local DNS activity logging (`activity.db`), device discovery, family/parental controls, or opt-in peer sharing records domain lookup metadata for connected devices. Network administrators are responsible for informing household members and complying with local privacy and monitoring laws.
- **Internet connections Kaaval makes:** A running Kaaval server contacts `kaaval.pallattu.dev` shortly after it starts and every six hours to update malware definitions. It sends no browsing history, device names or settings, but the website and its host (Cloudflare) can see your home's internet address. Protection packs and feeds you turn on are downloaded from their publishers in the same way. Allowed DNS lookups go to the DNS provider you choose.
- **Security limitations:** DNS filtering and endpoint scanning cannot block all malware, phishing, trackers, or bypass paths such as hardcoded DNS, encrypted DNS (DoH/DoT/DoQ), VPNs, or cellular data ([`docs/bypass-paths.md`](docs/bypass-paths.md)). Kaaval does not replace OS updates or professional security services. Use only on networks you own or have permission to administer.

## Accessibility

See the [accessibility statement](ACCESSIBILITY.md) for our accessibility target and how to report barriers.
