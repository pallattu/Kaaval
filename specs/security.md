# Security design targets

No listener or privileged service ships in this scaffold. Treat the following as requirements to test before enabling the relevant capability.

| Risk | Planned control | Verification |
| --- | --- | --- |
| Unintended network exposure | Bind to loopback initially. Require explicit trusted LAN interfaces and client ranges for DNS. Avoid public recursion. | Confirm an out-of-scope test client cannot query or administer the service. |
| Unauthorized policy changes | Local setup, authenticated administration, secure transport for LAN access, expiring sessions, origin and CSRF validation | Reject unauthenticated, expired and cross-origin writes. |
| Untrusted input | Bound parser and cache resources, validate settings, escape templates and avoid interpolated shell commands. | Test malformed input and rejected configuration without disrupting the last good revision. |
| Excessive privileges | Isolate privileged network operations. Limit web and DNS service permissions. | Verify the dashboard runs without system administration rights. |
| Sensitive metadata | Keep the DNS domain activity log in a separate local `activity.db` excluded from policy backups and exports (24h max with idle pruning, 1,000-entry buffer, pause and clear controls, opt-in peer sync off by default; see [ADR 0003](adr/0003-activity-log-default.md)). Keep resolver diagnostics opt-in and off by default. Redact diagnostics, protect credentials and separate peer secrets. | Inspect fresh logs, exports, snapshots and backups for sensitive records. |
| Peer impersonation or stale state | Pair explicitly, authenticate both peers, revoke trust and check snapshot revisions. | Reject untrusted peers and replayed updates. Test recovery after downtime. |
| Loss of connectivity | Preserve last good rules, preflight changes and provide independent rollback. | Restore original DNS and routing after a failed update using offline instructions. |

Document external upstream DNS and opt-in list downloads. Do not require TLS interception. A network address is an observation, never an administrator credential. Report issues through [SECURITY.md](../SECURITY.md).
