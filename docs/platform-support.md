# Kaaval Platform Support Matrix

One unified Kaaval app and shared server-rendered dashboard per platform (`NK-943`, `NK-945`, `NK-948`).

| Platform | Status | Network DNS | Desktop window | Menu / tray | Service manager | Endpoint file scan |
| --- | --- | --- | --- | --- | --- | --- |
| **macOS (Apple Silicon & Intel)** | Pre-release (`v0.0.2`+) | Supported (LAN & loopback) | `WKWebView` + Touch ID | Menu bar shield + submenus | `launchd` | In design (native Rust, `NK-949`) |
| **Ubuntu / Debian (x86-64 & ARM64)** | Pre-release (`.deb` in CI) | Supported (LAN & loopback) | `WebKitGTK` + `pkexec` | Desktop launcher | `systemd` | In design (native Rust, `NK-949`) |
| **Raspberry Pi (64-bit OS)** | Pre-release (`.tar.gz` in CI) | Supported (`CAP_NET_BIND_SERVICE`) | Headless web dashboard | N/A | `systemd` | Optional when RAM allows |
| **Windows** | Planned (`NK-925`) | Not yet packaged | Planned | Planned | Planned | Planned |
| **iOS & Android companions** | Planned (`NK-927`) | DNS client only (no server) | Planned | N/A | N/A | N/A |

## Service isolation (`NK-945`)

- **Network filtering service** (`kaaval`) owns DNS resolution and local policy enforcement independently of the desktop window.
- **Endpoint scanning** (first-party native Rust engine per [ADR 0007](../specs/adr/0007-endpoint-scanning-engine.md), `NK-960` through `NK-971`) will run strictly isolated from DNS so scanner errors or restarts never interrupt household DNS. Until implemented, `/endpoint` shows **Scanning unavailable**.
- **Coverage separation (`NK-948`):** A smart TV or console pointed at Kaaval DNS shows **DNS coverage only** (never file scans). A computer connected in **endpoint-only** or **console-only** mode leaves household DNS settings untouched.
