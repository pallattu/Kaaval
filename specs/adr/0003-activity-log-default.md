# ADR 0003: In-memory DNS activity log enabled by default

**Status:** Accepted
**Backlog:** NK-110

## Context

Earlier drafts in [specs/security.md](../security.md) kept all DNS request history disabled by default. During hands-on setup, the primary home-admin workflow requires seeing which domains each device requested and whether rules or schedules allowed or blocked them without first hunting for a hidden diagnostics toggle.

## Decision

Enable a bounded, **in-memory only** DNS domain activity log by default on the DNS resolver, exposed on the authenticated `/activity` page.

Guardrails:

1. **In-memory only:** Entries are never written to SQLite, stdout/stderr logs, backups, exports, or test fixtures. Restarting the service clears the buffer.
2. **Bounded memory and short retention:** Hold at most `1,000` entries and automatically prune anything older than `24 hours`.
3. **Domain metadata only:** Store timestamp, client IP, matched profile, domain name, and decision (`Allowed`, `Blocked by rule`, `Blocked by schedule`). Never capture full URLs, search terms, TLS contents, or page bodies.
4. **Immediate opt-out and clear:** Administrators can pause (which clears buffered entries immediately) or clear the log with one CSRF-protected action on `/activity`. The enabled/paused boolean persists in SQLite `settings` as `activity_log_enabled` (default `true`).
5. **Separate resolver diagnostics:** `DiagnosticsStore` stays opt-in and off by default for troubleshooting metadata.

## Consequences

- Fresh installs immediately show recent per-device domain lookups on `/activity` once clients send DNS traffic to NetKaaval.
- Raw browsing data remains absent from disk logs, backups, and exports.
- The UI notes that DNS lookups include background traffic and do not represent full URLs or screen time, and that Private Relay, encrypted DNS (DoH/DoT), VPNs, and cellular bypass DNS filtering.
