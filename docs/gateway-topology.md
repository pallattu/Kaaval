# Linux Gateway Topology Specification (v0.4)

This document specifies the planned routed Linux gateway deployment for enforced internet pauses, bandwidth limits, and usage budgets. **Do not apply these network changes on a live household network before validating in an isolated lab (network namespaces or disposable VLAN).**

## Reference topology

```mermaid
flowchart LR
    ISP[ISP Modem / WAN] --> GW[Linux Gateway - NetKaaval + nftables]
    GW --> SW[LAN Switch]
    SW --> AP[Wi-Fi Access Points in AP Mode]
    AP --> DEV[Household Devices]
    SW --> ADMIN[Wired Admin Device]
```

## Required design properties

1. **Upstream and downstream separation:** The gateway uses distinct WAN (upstream) and LAN (downstream) interfaces. IPv4 and IPv6 forwarding are enabled only on the routed gateway host.
2. **DHCP ownership:** The gateway owns LAN DHCP (and IPv6 RA/DHCPv6 where used). Downstream Wi-Fi access points (such as TP-Link Deco) run in **Access Point Mode** so devices remain visible by real IP and MAC address.
3. **Preserved administration access:** Firewall pause rules apply only to forwarded WAN traffic. Local LAN access to the gateway's administration interface and SSH recovery remains permitted even when a device or profile is paused.
4. **Least-privilege firewall adapter:** The portable `web` and `dns` components remain unprivileged. All `nftables` mutations flow through the isolated Linux-only `netkaaval-firewall` adapter, which:
   - Manages a dedicated NetKaaval `nftables` table (`inet netkaaval`) without overwriting unrelated host firewall rules.
   - Previews and validates rulesets (`nft --check`) before atomic replacement.
   - Automatically reverts if a post-change health check fails.

## Failure behavior and recovery per topology

| Topology | Failure | Expected behavior | Offline recovery |
| --- | --- | --- | --- |
| Single DNS node | Node offline | New lookups fail until restored | Restore prior DHCP DNS on router ([recovery.md](recovery.md)) |
| Redundant DNS pair | One node offline | Clients fail over to healthy peer using last-known-good revision | Restart failed peer; confirm revision sync |
| Redundant DNS pair | Both nodes offline | New lookups fail | Restore prior DHCP DNS on router |
| Single Linux gateway | Service crash | Firewall retains last-known-good rules; DNS/routing stay up if host is up | Connect locally, inspect `nft list table inet netkaaval`, flush only `inet netkaaval` if emergency bypass is needed |
| Redundant Linux gateway (VRRP) | Primary offline | Virtual gateway address moves to standby after health checks (routing, forwarding, DNS, policy readiness) | Plug directly into standby or swap Ethernet to ISP router |
| Redundant Linux gateway | Both offline | Routed internet stops | Move AP/switch uplink directly to ISP router temporarily; avoid leaving a permanent bypass |

## Optional bypass policy

Any emergency bypass must be explicit, logged locally, and easy to revert once the underlying fault is fixed. NetKaaval never silently disables filtering on error.
