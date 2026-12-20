# Architecture

The current workspace builds an offline CLI. This document describes the intended runtime. See [ADR 0001](adr/0001-local-first.md) for the initial choices.

## Planned request path

```mermaid
flowchart TD
    A[Client lookup] --> B[DNS listener]
    B --> C[Resolve device and profile]
    C --> D[Evaluate active rules]
    E[Local policy snapshot] --> D
    D -->|Block| F[Local response]
    D -->|Allow| G[Cache or upstream]
    H[Admin dashboard] --> I[Validate and persist changes]
    I --> E
    I --> J[Replicate to paired peers]
```

## Cargo workspace

All crates live under `crates/`. Only the policy crate currently uses another workspace crate. Wire other dependencies when a feature uses them.

| Directory | Planned responsibility |
| --- | --- |
| core | Shared data types, identifiers and actions |
| policy | Pure decisions against a selected snapshot |
| devices | Device observations, confidence and profile mapping |
| scheduler | Time zones, active windows and expiry |
| dns | DNS protocol, bounded forwarding and cache |
| storage | Local SQLite migrations and configuration revisions |
| web | Axum handlers, Askama forms and embedded assets |
| cluster | Peer identity, health checks and revision distribution |
| firewall | Optional privileged Linux enforcement adapter |
| cli | Configuration, lifecycle and service composition |

## Proposed decision order

Resolve a client to its assigned or unknown profile. Apply a valid temporary override within its scope, then an active schedule restriction, then matching profile rules, then household rules, then the configured default. Within a scope prefer the most specific matching domain and exact over wildcard. Reject conflicting rules of equal rank at save time. An override cannot grant administration rights. Test these choices before exposing them in the UI.

## Availability

Start with a single writer and independent resolvers. Commit changes locally before distribution. Each peer validates a complete snapshot and atomically activates it. Advertise the revision, not just process liveness. Never merge independent SQLite files. A disconnected peer continues using its last valid revision and local clock. An unavailable writer delays edits.

DNS clients may select any advertised resolver. Two DNS addresses do not provide router failover. For routed enforcement both gateways require upstream and downstream reachability. A virtual gateway address moves only after health checks. Policy replication, gateway election and connection-state synchronization are distinct concerns.

## Proposed operating profiles

A standalone instance serves its own rules. A controller manages configuration for paired resolvers. An active-active DNS pair answers independently. A Linux gateway may later run as primary or standby. The portable web process should remain unprivileged in all profiles.
