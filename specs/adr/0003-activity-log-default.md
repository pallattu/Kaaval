# ADR 0003: Bounded local DNS activity log (24h retention)

**Status:** Accepted (updated for NK-863 and NK-1020)
**Backlog:** NK-110, NK-863, NK-1019, NK-1020

## Context

Earlier drafts in [specs/security.md](../security.md) kept all DNS request history disabled by default, and the first version of this ADR kept the buffer strictly in memory. Because restarting the service during upgrades wiped recent household activity, the runtime now persists bounded domain metadata in a separate local file (`activity.db`) while keeping backups, exports, and logs free of browsing history.

## Decision

Enable a bounded, local-only DNS domain activity log by default on the DNS resolver, exposed on the authenticated `/activity` page and persisted in a separate `activity.db` file next to `kaaval.db`.

Guardrails:

1. **Separate local file (excluded from backups and logs):** Entries are stored in `activity.db`, never in `kaaval.db`, policy backups, exports, stdout/stderr logs, or test fixtures.
2. **Bounded storage and 24-hour retention:** Keep at most `1,000` entries in memory and enforce a `24-hour` cutoff in `activity.db` on writes, idle flushes, and every read (including peer sync).
3. **Domain metadata only:** Store timestamp, client IP, matched profile, domain name, and decision (`Allowed`, `Blocked by rule`, `Blocked by schedule`). Never capture full URLs, search terms, TLS contents, or page bodies.
4. **Immediate opt-out and clear:** Administrators can pause (which clears buffered entries immediately) or clear the log with one CSRF-protected action on `/activity`. The enabled/paused boolean persists in SQLite `settings` as `activity_log_enabled` (default `true`).
5. **Opt-in peer sync only:** `/api/peer/activity` requires both a configured Bearer token and the explicit `activity_sync_enabled = true` setting (disabled by default), and enforces the 24-hour retention cutoff on every response.
6. **Separate resolver diagnostics:** `DiagnosticsStore` stays opt-in and off by default for troubleshooting metadata.

## Consequences

- Fresh installs immediately show recent per-device domain lookups on `/activity` once clients send DNS traffic to Kaaval, and recent 24-hour activity survives daemon restarts.
- Policy backups (`kaaval.db`), exports, and console logs remain free of browsing history.
- The UI notes that DNS lookups include background traffic and do not represent full URLs or screen time, and that Private Relay, encrypted DNS (DoH/DoT), VPNs, and cellular bypass DNS filtering.
