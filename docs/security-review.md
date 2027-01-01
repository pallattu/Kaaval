# Security review (NK-502)

Date: 2026-12-20
Scope: Workspace commit series through `841293f`.
Policy: `unsafe_code = "forbid"` across all workspace crates.

## Areas reviewed

| Boundary | Controls verified | Regression tests |
| --- | --- | --- |
| DNS parsing and forwarding | Explicit upstream allowlist (no silent OS fallback), client CIDR allowlist (`Refused` for disallowed clients), loop detection, bounded retries, UDP 512-byte truncation and TCP fallback, FormErr on malformed packets. | `crates/dns/tests/forwarder.rs`, `crates/dns/tests/security_acceptance.rs` |
| Household security precedence | `SecuritySnapshot` evaluated strictly before unknown-device BlockAll, local rewrites, family restriction pauses, schedules, family allow rules, cache, and upstream. One-click family allow refuses security-blocked domains. | `crates/dns/tests/security_acceptance.rs`, `crates/web/src/lib.rs` |
| Authentication, sessions, CSRF | Argon2id password hashing, constant-time token comparison, sign-in and recovery limits per client address, `HttpOnly` + `SameSite=Lax` cookies, `Referrer-Policy: same-origin`, Origin/Host + CSRF token enforcement on all POST mutations, explicit LAN opt-in requiring TLS (`web_allow_lan = true`, `web_tls_cert`, `web_tls_key`). | `crates/web/src/lib.rs` (`session_expiry_csrf_and_password_recovery`, `web_config_requires_explicit_opt_in_and_tls_for_lan`) |
| Peer trust and replication | Short-lived single-use pairing and enrollment codes with constant-time compare that are cancelled after five wrong guesses, revoked peer rejection, strict schema check, monotonic revision and writer epoch checks, no raw browsing data or private keys in `SnapshotEnvelope`. | `crates/cluster/src/lib.rs` |
| Local storage and feeds | Database and backups readable only by their owner on macOS and Linux, recent sign-in for backup download, atomic SQLite edits, integrity-checked backup/restore, lossless line escaping for `settings`, `file://` feed reader rejects non-file URLs, relative paths, `..` traversal components, and files over 8 MiB; pure-Rust SHA-256 verified against NIST vectors. | `crates/storage/src/lib.rs`, `crates/web/src/security_store.rs`, `crates/web/src/routes_v2.rs` |
| Privileged adapters | Pure `nftables` script rendering validates interface names against injection characters, scopes rules to dedicated `kaaval*` tables, never emits `flush ruleset`, and reverts automatically on failed health check. | `crates/firewall/src/lib.rs`, `crates/firewall/src/policies.rs` |

## Reporting channel

See [SECURITY.md](../SECURITY.md). Use **Security -> Report a vulnerability** on GitHub if enabled, or open a minimal issue asking for a private contact channel without posting exploit details, credentials, addresses, or browsing records.

## Known pre-release limits

- Live Linux `nftables` execution and multi-node mTLS transport are not yet wired or lab-tested.
- Automated remote HTTPS threat-feed fetching is intentionally disabled in the zero-dependency offline build.
- Self-signed LAN HTTPS certificates trigger an expected browser trust warning until users trust the local CA/certificate on their device.
