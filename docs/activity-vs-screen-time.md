# Network Activity vs. Screen Time

NetKaaval tracks **network behavior**, not actual human attention or device screen time. Clear terminology prevents misleading reports for families.

## Definitions

| Metric | What it actually measures | Where it is supported |
| --- | --- | --- |
| **DNS lookup count** | Aggregate count of allowed/blocked domain resolution requests | DNS filtering mode (v0.1+) |
| **Network activity** | Approximate active minutes derived from routed traffic bytes above an idle threshold | Linux gateway mode (v0.4+) |
| **Internet-time budget** | Daily cap on routed internet access across a profile's devices | Linux gateway mode (v0.4+) |
| **Screen time** | Time a person actually looked at or interacted with an app or screen | **Not measurable from DNS or network packets** |

## Why DNS requests must never be reported as screen time

- Modern phones, browsers, and smart TVs send background DNS lookups while the screen is locked and nobody is using them (updates, push notifications, telemetry, prefetching).
- Long video streams or games often make only a few DNS lookups up front and then stay active for hours with no further DNS traffic.
- Cached answers skip the resolver completely.

Because of this, NetKaaval's dashboard reports DNS counts strictly as **Allowed queries** and **Blocked queries**, never as "minutes online" or "screen time".

## Gateway activity accounting rules (v0.4)

When the routed Linux gateway is introduced:

1. **Idle threshold:** An activity interval counts as active only when routed traffic exceeds a configurable minimum packet/byte threshold within a short bucket (default 60 seconds), avoiding keepalive noise from looking like continuous usage.
2. **Overlapping devices:** If two devices assigned to the same profile are both active during the same minute (for example, a tablet and a laptop), that overlapping minute counts **once** toward the profile's daily budget rather than double-counting.
3. **Resets and extensions:** Daily budgets reset at the configured local time zone boundary. Temporary extensions override the cutoff until their explicit expiry timestamp.
4. **Enforced quotas:** Only the routed gateway enforces hard internet-time budgets and bandwidth limits. DNS mode limits future domain lookups and does not enforce byte or time quotas.
