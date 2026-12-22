# Compatibility, Hardware Sizing, and Troubleshooting

## Platform support matrix

| Platform | DNS filtering (v0.1+) | Redundant DNS (v0.3) | Routed gateway (v0.4) |
| --- | --- | --- | --- |
| macOS (Apple Silicon) | Primary target | Supported peer | Not supported natively (Linux only) |
| macOS (Intel) | Supported target | Supported peer | Not supported natively (Linux only) |
| Linux (x86-64) | Primary target | Supported peer | Primary target (`nftables`) |
| Linux (ARM64 / Raspberry Pi 4 or 5) | Primary target | Supported peer | Supported with dual NICs |
| Windows (x86-64) | Pre-release (`kaaval.exe`, CI tested) | Supported peer | Not supported natively (Linux only) |

End users download a self-contained native binary for their OS and architecture. No Rust, Node.js, or system SQLite install is required.

## Hardware sizing guidance (targets to benchmark in NK-504)

- **DNS-only mode (typical home, 10 to 80 devices):**
  - Any always-on Mac mini, Intel/AMD mini PC, Linux VM, or Raspberry Pi 4/5 with 512 MB+ free RAM and wired Ethernet.
  - Prefer wired Ethernet over Wi-Fi for predictable latency and stable MAC/DHCP reservations.
- **Routed Linux gateway mode (planned v0.4):**
  - Two physical Ethernet interfaces (WAN + LAN) rated for your ISP speed.
  - An x86-64 mini PC with Intel/Realtek dual NICs handles gigabit routing comfortably; benchmark throughput and CPU impact on your exact hardware before deploying household-wide.

## Quick troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| Device still reaches a blocked site | Cached DNS record, open connection, browser DoH, OS Private DNS, or IPv6 DNS bypassing IPv4 | Flush device DNS cache, close/reopen the app, check IPv6 DNS in router DHCP, or disable browser Secure DNS for the test |
| `address already in use` on port 53 (Linux) | `systemd-resolved` stub listener on `127.0.0.53:53` | Bind Kaaval to your specific LAN IP or follow [packaging.md](packaging.md) |
| Reload failed | Syntax error, non-loopback bind, or upstream loop in config | Fix the reported line; the running service stays on its previous valid revision |
| Router shows no per-device traffic | TP-Link Deco in Router Mode or upstream NAT hiding clients | Configure DHCP on the upstream router or switch Deco to Access Point mode ([setup-guide.md](setup-guide.md)) |
| Forgot dashboard password | No unauthenticated web reset exists by design | Run `kaaval reset-password --config <path> --password-stdin` locally on the host |
