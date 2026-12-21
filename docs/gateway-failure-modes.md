# Gateway Failure Modes and Recovery

This document defines explicit failure behavior, optional bypass handling, and offline recovery for each supported Kaaval topology. Any emergency bypass must be temporary, logged locally, and easy to remove so a household does not remain unprotected by accident.

## Failure Matrix

| Topology | Failure scenario | Expected behavior | Safe offline recovery |
| --- | --- | --- | --- |
| Single DNS resolver | Process crash or host asleep | New DNS lookups fail; cached entries continue until TTL expires. | Restore previous router DHCP DNS or device DNS ([all-nodes-down-recovery.md](all-nodes-down-recovery.md)). |
| Redundant DNS pair | One peer offline | Clients retry and fail over to the healthy peer using its last-known-good snapshot. | Bring the offline peer back up and confirm revision convergence in Status. |
| Redundant DNS pair | Both peers offline | New DNS lookups fail. | Switch router DHCP DNS to prior upstream temporarily, then restore Kaaval once healthy. |
| Single Linux gateway | Kaaval DNS/web stopped, OS forwarding up | Last-known-good `inet kaaval` firewall rules remain enforced; local admin and SSH remain reachable. | Connect on LAN, inspect `sudo nft list table inet kaaval`, fix the service, and restart. |
| Single Linux gateway | Host power loss or NIC fault | Routed internet stops completely. | Plug the LAN switch or access point uplink directly into the ISP router until hardware is restored. |
| Primary + standby gateway (VRRP) | Primary offline | Standby claims the virtual gateway IP after health checks pass (routing, forwarding, DNS, policy readiness). Existing long-lived TCP streams may reset if conntrack is not synced. | Repair primary; verify failback does not occur until health checks stay green. |
| Primary + standby gateway (VRRP) | Split brain | Both peers claim the virtual IP until VRRP resolves ownership. | Check link health between gateways, fence or power off the degraded peer, verify policy revision. |
| Primary + standby gateway | Both gateways offline | Routed internet stops. | Bypass physically to the ISP router temporarily and record the bypass end condition. |

## Optional Emergency Bypass Rules

1. **Explicit opt-in only.** Kaaval never silently disables threat blocking or switches to an unfiltered upstream on error.
2. **Scope narrowly.** When flushing firewall rules for emergency recovery, target only the dedicated Kaaval table (`nft delete table inet kaaval`), leaving unrelated host firewall rules untouched.
3. **Avoid permanent bypass.** After hardware or service recovery, verify:
   - Kaaval DNS answers both allowed and blocked test domains.
   - Policy revision matches across paired peers.
   - Physical cabling or router DHCP DNS is returned to Kaaval.
   - A local recovery note is recorded for the incident.

## Related Documents

- [Linux gateway topology](gateway-topology.md)
- [All-nodes-down DNS recovery](all-nodes-down-recovery.md)
- [Standard uninstall and DNS restore](recovery.md)
