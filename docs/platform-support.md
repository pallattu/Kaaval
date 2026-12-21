# Kaaval Platform Support Matrix

One unified Kaaval app and shared server-rendered dashboard per platform (`NK-943`, `NK-945`, `NK-948`).

| Platform | Status | Network DNS | Desktop window | Menu / tray | Service manager | Endpoint file scan |
| --- | --- | --- | --- | --- | --- | --- |
| **macOS (Apple Silicon & Intel)** | Pre-release (`v0.0.2`+) | Supported (LAN & loopback) | `WKWebView` + Touch ID | Menu bar shield + submenus | `launchd` | Engine adapter staged (`NK-949` ADR accepted) |
| **Ubuntu / Debian (x86-64 & ARM64)** | Pre-release (`.deb` in CI) | Supported (LAN & loopback) | `WebKitGTK` + `pkexec` | Desktop launcher | `systemd` | Engine adapter staged (`NK-949` ADR accepted) |
| **Raspberry Pi (64-bit OS)** | Pre-release (`.tar.gz` in CI) | Supported (`CAP_NET_BIND_SERVICE`) | Headless web dashboard | N/A | `systemd` | Optional when RAM allows |
| **Windows** | Planned (`NK-925`) | Not yet packaged | Planned | Planned | Planned | Planned |
| **iOS & Android companions** | Planned (`NK-927`) | DNS client only (no server) | Planned | N/A | N/A | N/A |

## Service isolation (`NK-945`)

- **Network filtering service** (`netkaaval` / `kaaval`) owns DNS resolution and local policy enforcement independently of the desktop window.
- **Endpoint scanning** (optional ClamAV external subprocess per [ADR 0007](../specs/adr/0007-endpoint-scanning-engine.md)) runs strictly out-of-process so scanner errors or restarts never interrupt household DNS.
- **Coverage separation (`NK-948`):** A smart TV or console pointed at Kaaval DNS shows **DNS coverage only** (never file scans). A computer connected in **endpoint-only** or **console-only** mode leaves household DNS settings untouched.
