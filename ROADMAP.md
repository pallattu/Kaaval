# Roadmap

Each milestone ends in an observable test. Release numbers indicate order, without calendar commitments. Use [BACKLOG.md](BACKLOG.md) to track work.

| Milestone | Scope | Exit test |
| --- | --- | --- |
| Foundation | Cargo workspace, CLI, documentation, CI | Build from a clean checkout and run the offline tests. |
| 0.1 | Local DNS filtering and administration | A single test client can block, allow and restore a domain. The configuration survives a restart. |
| 0.2 | Family controls | Two profiles receive different decisions for the same domain. Temporary exceptions expire at the correct local time. |
| 0.3 | Redundant DNS | Either of two synchronized nodes can go offline while the other answers with the last applied policy. |
| 0.4 | Linux gateway | An internet pause stops routed IPv4 and IPv6 traffic while preserving local administration. Test takeover separately. |
| 1.0 | Distribution, security and recovery | Install, upgrade and undo a release on every advertised platform. Publish test results and known gaps. |

The [first architecture decision](specs/adr/0001-local-first.md) explains why DNS comes first. Optional integrations remain separate from the core release path.
