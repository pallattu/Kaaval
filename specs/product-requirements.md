# Product requirements

NetKaaval helps a household decide which domains a device may resolve and, on supported gateways, when that device may use the internet. A local administrator should be able to explain and undo every decision from a phone or computer.

## Core journeys

1. **Try safely.** Run the resolver on one computer. Point a single client at it, add an example rule, verify the effect and restore the original settings.
2. **Set family rules.** Name a device, assign a profile, allow education domains and limit an entertainment group to weekends. Preview the reason and next change before saving.
3. **Stay available.** Pair another machine, confirm the same revision on both, then put one to sleep. Each peer can evaluate its local rules independently.
4. **Pause internet.** On a supported gateway, interrupt a profile's routed traffic until a chosen time. Preserve the administrator's recovery path.

## Acceptance boundaries

| Area | Expected behavior |
| --- | --- |
| Privacy | Settings stay local. No account, remote telemetry or raw query history is required. Show which upstream handles allowed lookups. |
| Identification | Show an unknown client when a router hides individual clients. Explain ambiguous or changing identifiers. |
| Policy | Display rule, scope, effective time zone and explanation. Clearly distinguish a DNS block from a gateway pause. |
| Reliability | Show the last applied revision on each node, allow local recovery and warn about stale peers. |
| Portability | Prioritize macOS and Linux for DNS. Separate Linux gateway capabilities from the portable application. |
| Accessibility | Support keyboard, screen reader and touch navigation and avoid color-only feedback. |

A domain filter cannot selectively control paths or individual videos on the same host. Network activity measures approximate usage. Radio power, unmanaged links and off-network devices are outside the base gateway's control. The [backlog](../BACKLOG.md) tracks these limits and optional integrations.
