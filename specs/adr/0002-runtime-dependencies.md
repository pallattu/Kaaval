# ADR 0002: Runtime dependency review and feature policy

**Status:** Accepted (living record updated as each dependency is introduced)
**Backlog:** NK-005

## Context

[ADR 0001](0001-local-first.md) proposes five runtime dependency families for Kaaval: Tokio, Hickory DNS, Axum, Askama, and SQLite bindings. Kaaval is licensed under Apache-2.0, forbids `unsafe` in workspace crates, and targets native binaries on macOS (Apple Silicon and x86-64) and Linux (x86-64 and ARM/Raspberry Pi). Before adding any crate to `Cargo.toml`, we need to verify license compatibility, target support, build footprint, and minimal feature sets.

## Decision

Introduce each dependency only in the crate and milestone that requires it, never enable catch-all features (such as `tokio/full`), and keep `core`, `policy`, and `scheduler` free of network and database dependencies.

### Summary matrix

| Dependency | Planned crate(s) | License | Apache-2.0 compatible | Target support | Build footprint | Planned feature choices | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `tokio` | `dns`, `web`, `cluster`, `cli` | MIT | Yes | macOS, Linux (x86-64, ARM64) | Moderate; modularized behind feature flags | Explicit features only: `rt-multi-thread`, `net`, `time`, `sync`, `signal`, `io-util`, `macros`. Avoid `full`. | Added in `crates/dns`, `crates/web`, `crates/cli` (`1`) |
| `hickory-proto` (and optionally `hickory-server`) | `dns` | MIT OR Apache-2.0 | Yes | macOS, Linux (x86-64, ARM64) | Low for `hickory-proto`; heavier if DNSSEC/TLS/DoH/DoQ features are enabled | Start with `hickory-proto` (`default-features = false`) for wire parsing, serialization, and bounded UDP/TCP forwarding in NK-101. Add `hickory-server` or encrypted-upstream features only when needed. | Added in `crates/dns` (`0.26`, NK-101) |
| `axum` | `web` | MIT | Yes | macOS, Linux (x86-64, ARM64) | Moderate (pulls `hyper`, `tower`, `http`) | `default-features = false`, enable `http1`, `tokio`, `form`, `query`, `matched-path` as needed. Avoid unused JSON/WebSocket/HTTP2 features initially. | Added in `crates/web` (`0.8`, NK-108) |
| `askama` | `web` | MIT OR Apache-2.0 | Yes | Platform-independent proc-macro | Compile-time code generation; very small runtime footprint and zero JS build chain | Default HTML auto-escaping enabled. Keep templates in `templates/` with no runtime template parser. | Added in `crates/web` (`0.16`, NK-108) |
| `rusqlite` (`libsqlite3-sys`) | `storage` | MIT (wrapper) + Public Domain (SQLite C source) | Yes | macOS, Linux (x86-64, ARM64); requires a C compiler at build time for `bundled` | Moderate compile time due to SQLite C amalgamation; zero external runtime shared-library dependency | Prefer `rusqlite` with `features = ["bundled", "backup"]` over `sqlx` to keep the dependency graph smaller, avoid async database complexity for low-volume local config writes, and get direct access to SQLite's online backup API. Run blocking calls off the async executor via `spawn_blocking`. | Added in `crates/storage` (`0.44`, NK-106) |
| `idna` | `core` | MIT OR Apache-2.0 | Yes | Platform-independent pure Rust | Low; Servo/unicode-rs standard UTS-46 normalization | Default features for `domain_to_ascii_strict` to canonicalize internationalized domain names safely. | Added in `crates/core` (`1.1`, NK-103) |
| `argon2` | `web` | MIT OR Apache-2.0 | Yes | Platform-independent pure Rust (RustCrypto) | Low; includes `password-hash` and `OsRng` for PHC salted Argon2id hashing | Default features for local admin password hashing and verification. | Added in `crates/web` (`0.5`, NK-109) |
| `serde` | `web` | MIT OR Apache-2.0 | Yes | Platform-independent | Very low | `features = ["derive"]` for Axum form deserialization only. | Added in `crates/web` (`1.0.230`, NK-108) |
| `rand_core` | `web` | MIT OR Apache-2.0 | Yes | Platform-independent | Very low (uses `getrandom`) | `version = "0.6", features = ["getrandom"]` for `OsRng` compatible with `argon2 0.5` / `password-hash 0.5` and random session/CSRF tokens. | Added in `crates/web` (`0.6.4`, NK-109) |
| `tokio-rustls`, `rustls`, `rustls-pki-types`, `hyper`, `hyper-util` | `web` | MIT OR Apache-2.0 (`MIT` for `hyper`/`hyper-util`) | Yes | macOS, Linux (x86-64, ARM64); pure Rust TLS + `ring`, no OpenSSL or CMake/NASM system dependency | Moderate | `default-features = false`, `features = ["ring", "tls12"]` (plus `std` on `rustls`), `hyper` `http1`/`server`, `hyper-util` `service`/`tokio` for opt-in LAN HTTPS dashboard access with PEM cert/key loading. `ring` is chosen over `aws-lc-rs` for portable cross-platform builds. | Added in `crates/web` (`tokio-rustls 0.26.6`, `rustls 0.23.49`, `rustls-pki-types 1.16.0`, NK-109) |
| `ring` (direct reuse) | `signatures`, `updater`, `web` | ISC / OpenSSL / BoringSSL-style permissive (already in `Cargo.lock`) | Yes | macOS, Linux, Windows | Already compiled for `rustls`; zero new external crates | `default-features = false`, `features = ["alloc", "std"]` for SHA-256, SHA-512, Ed25519 verification, and WebAuthn ES256 assertion verification (replacing custom crypto code). | Reused directly in `NK-1041` (`0.17.14`) |

### Key rationale

1. **Pure Rust vs. bundled C SQLite:** `rusqlite` with `bundled` compiles the SQLite C amalgamation statically via `libsqlite3-sys`. This avoids version drift and missing system libraries on older Linux distributions and macOS, while keeping SQLite's public-domain licensing clean. It requires a standard C compiler (`cc`/`clang`/`gcc`) in build environments (already present on GitHub Actions `ubuntu-latest` and `macos-latest`).
2. **Why `rusqlite` over `sqlx`:** Kaaval's `storage` crate handles local configuration revisions, atomic migrations, and backups rather than high-concurrency multi-database queries. `rusqlite` has a smaller dependency graph, no compile-time database connection requirement, and direct bindings for SQLite's backup and pragma APIs.
3. **Why `hickory-proto` first:** Starting NK-101 with `hickory-proto` (wire-format parsing and message building) over `tokio::net::{UdpSocket, TcpListener, TcpStream}` keeps packet bounds, timeouts, loop detection, and policy hooks explicit and easy to audit. We can adopt `hickory-server` later if its server abstractions reduce maintenance without widening the attack surface.
4. **MSRV and CI alignment:** Recent versions of `hickory-*`, `askama`, and `rusqlite` track recent stable Rust releases (1.88+). CI installs `stable` via `rustup`, which matches the workspace's stable-Rust policy.

## Consequences

- Each crate's `Cargo.toml` must list minimal, justified features when a dependency is first added.
- Any new runtime dependency outside this list requires a review in the pull request (per [CONTRIBUTING.md](../../CONTRIBUTING.md)) and an update to this ADR or a new ADR.
- Because `workspace.lints.rust` sets `unsafe_code = "forbid"`, all FFI or low-level I/O stays encapsulated inside audited upstream crates (`tokio`, `rusqlite`/`libsqlite3-sys`).
- When `NK-101`, `NK-106`, and `NK-108` land, update the Status column and record exact pinned versions and enabled features here.
