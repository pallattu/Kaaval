# NetKaaval

**Your network. Your rules.**

NetKaaval is an open-source project for households that want to choose which websites their devices can reach and when they can go online. The goal is to keep settings and activity data at home, with no required cloud account, subscription or proprietary appliance.

**Status: active prototype (loopback and macOS LAN tested).** The CLI provides `init`, `check`, `start`, `status`, `reload`, `pause`, `stop`, `backup`, `restore`, and `reset-password` backed by a UDP/TCP DNS forwarder (with optional DNS-over-TLS upstreams), pure policy engine, SQLite storage, and an authenticated local Axum/Askama dashboard (with optional LAN HTTPS). Core logic modules for devices, schedules, service groups (YouTube, TikTok, Roblox, encrypted DNS & relay bypass), Safe Search, local DNS rewrites, blocklists, cluster replication, and `nftables` ruleset generation are implemented and tested. Running automated tests leaves host network settings unchanged.

## Download prebuilt installers

Pre-release downloads (with SHA-256 checksums) are published on [GitHub Releases](https://github.com/pallattu/netkaaval/releases):

- **macOS (Apple Silicon & Intel):** `NetKaaval-<version>-macos-<arch>.dmg`
- **Raspberry Pi (64-bit OS):** `netkaaval-rpi-<version>-arm64.tar.gz` (see [Raspberry Pi guide](docs/raspberry-pi.md))
- **Ubuntu / Debian:** `netkaaval_<version>_<arch>.deb`
- **Standalone Linux / macOS archives:** `netkaaval-<os>-<arch>.tar.gz`

> macOS builds are currently ad-hoc signed until Developer ID notarization is configured. On first open, allow NetKaaval in System Settings → Privacy & Security (or right-click → Open).

## Try the workspace

Install stable Rust with Cargo. From the repository root, run these commands as a regular user:

```sh
cargo run --locked -- --help
cargo run --locked -- --version
cargo test --workspace --locked
```

## Quick start (local loopback, no sudo)

Create a default safe config (DNS on `127.0.0.1:5354`, dashboard on `http://127.0.0.1:8080`) and start it:

```sh
cargo build --locked --bin netkaaval
./target/debug/netkaaval init --dir "$HOME/Library/Application Support/NetKaaval"
./target/debug/netkaaval start --config "$HOME/Library/Application Support/NetKaaval/netkaaval.conf"
```

Open `http://127.0.0.1:8080`, set a local password, and test DNS filtering without touching your system DNS:

```sh
dig @127.0.0.1 -p 5354 example.com
```

## Run as a background service (macOS, port 53)

To serve real LAN devices (such as a phone or router DHCP on port `53`), configure `listen = <your-lan-ip>:53`, `allow_lan = true`, `allow_privileged_port = true`, and `allowed_clients` in `~/Library/Application Support/NetKaaval/netkaaval.conf`, then install the LaunchDaemon:

```sh
# Install (or restart after rebuilding) the background LaunchDaemon
sudo ./packaging/launchd/install-macos.sh

# Check status
sudo /usr/local/bin/netkaaval status --config "$HOME/Library/Application Support/NetKaaval/netkaaval.conf"

# View logs
tail -f /var/log/netkaaval.out.log /var/log/netkaaval.err.log

# Uninstall (keeps your config and database intact)
sudo ./packaging/launchd/uninstall-macos.sh
```

For Linux (`systemd`), see [packaging/systemd/netkaaval.service](packaging/systemd/netkaaval.service) and [docs/packaging.md](docs/packaging.md).

## Optional macOS menu-bar app

A thin SwiftUI menu-bar wrapper (`apps/macos/`) starts/stops the loopback service, shows status with a colored outline shield (light green when running, amber when paused, monochrome when stopped), opens the dashboard, toggles Launch at Login, and shares live `CoreWLAN` Wi-Fi names into `/devices` after Location permission is granted.

```sh
cargo build --release --locked --bin netkaaval
./apps/macos/build.sh
open apps/macos/dist/NetKaaval.app
```

When NetKaaval runs as a root LaunchDaemon or via `sudo`, the menu-bar app detects it automatically via `http://127.0.0.1:8080` and turns green; quitting the menu-bar app leaves the background LaunchDaemon running.

## Dashboard highlights

- **Home & Status:** Allowed/Blocked ratio bars, quick global pause (`5m`, `15m`, `1h`, or resume), backup download (`.db`), and validated restore.
- **Activity:** Default-on in-memory domain log (24h max, `1,000` entries, never written to disk or backups), **All lookups** and **Grouped by domain** views, relative timestamps, domain search, and one-click **Block site / Allow site** (covering subdomains with `*.`).
- **Devices:** Local network scanner, passive DNS new-device inbox, **My device** badge for the host Mac, profile grouping, and dedicated `/devices/{id}` detail pages.
- **Profiles, Rules & Blocklists:** Family profiles, Safe Search enforcement, YouTube/TikTok/Roblox and encrypted DNS bypass toggles, local DNS rewrites (`nas.home`, `netkaaval.home`), and `/lists` import with rollback.
- **Optional LAN HTTPS:** See [docs/lan-https.md](docs/lan-https.md) to access the dashboard safely from a phone on your home Wi-Fi.

## Choose a deployment model

| Planned mode | Where it runs | What it can do |
| --- | --- | --- |
| DNS filtering | One Mac or Linux computer | Apply domain rules to clients that use its resolver. Begin with one test device. |
| Redundant DNS | Two or more reachable computers | Serve the same rules from each peer. Clients may use either server. |
| Gateway | Linux on the traffic path | Enforce internet pauses and quotas for traffic routed through it. |
| Redundant gateway | Two wired Linux gateways | Move the gateway address to a healthy peer. Some connections may need to reconnect. |

DNS rules affect new lookups. Cached answers, encrypted DNS, VPNs and existing streams can limit enforcement. A gateway can pause internet access while devices remain connected to Wi-Fi. Turning off the radio depends on the access point.

## Start contributing

The first milestone is a resolver that can block a test domain and restore it without changing household-wide settings. Start with [NK-101 in the backlog](BACKLOG.md#v01--local-dns-filtering) and follow the [test plan](tests/README.md).

- [Roadmap](ROADMAP.md) and [complete backlog](BACKLOG.md)
- [Product requirements](specs/product-requirements.md) and [architecture](specs/architecture.md)
- [Threat model](specs/security.md) and [private reporting guidance](SECURITY.md)
- [Contributing](CONTRIBUTING.md) and [agent instructions](AGENTS.md)

## License

[Apache License 2.0](LICENSE)
