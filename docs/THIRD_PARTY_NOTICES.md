# Third-party runtime dependencies

NetKaaval is licensed under the Apache License 2.0 (`LICENSE`). No external blocklists or proprietary tools are bundled in this repository.

## Direct runtime crates

| Crate | Purpose | Review notes |
| --- | --- | --- |
| `argon2` (`0.5`) | Administrator password hashing (Argon2id). | Dual MIT/Apache-2.0. Pure Rust. |
| `askama` (`0.16`) | Compile-time HTML template rendering with escaping. | Dual MIT/Apache-2.0. No runtime JS toolchain. |
| `axum` (`0.8`) | Local dashboard HTTP routing and form handling. | MIT. Minimal features (`form`, `http1`, `matched-path`, `query`, `tokio`). |
| `hickory-proto` (`0.26`) | Wire-format DNS message parsing and encoding. | Dual MIT/Apache-2.0. |
| `hyper` (`1`) / `hyper-util` (`0.1`) | HTTP/1.1 server transport used with Axum and TLS. | MIT. |
| `idna` (`1.1`) | Unicode/Punycode domain normalization. | Dual MIT/Apache-2.0. |
| `rand_core` (`0.6`) | CSPRNG traits for session tokens and password salts. | Dual MIT/Apache-2.0 (`getrandom`). |
| `rusqlite` (`0.44`) | Embedded SQLite storage and online backup API. | MIT (`bundled` SQLite, public domain). |
| `rustls` (`0.23`) / `tokio-rustls` (`0.26`) / `rustls-pki-types` (`1`) | Optional LAN dashboard HTTPS and DNS-over-TLS upstream transport. | Apache-2.0/ISC/MIT (`ring` backend to avoid CMake/NASM build requirements). |
| `serde` (`1`) | Form and query deserialization (`derive`). | Dual MIT/Apache-2.0. |
| `tokio` (`1`) | Async runtime for UDP/TCP DNS and dashboard listeners. | MIT. |

See [ADR 0002](../specs/adr/0002-runtime-dependencies.md) for feature rationale and alternatives.

## Blocklists and external tools

- NetKaaval does not redistribute third-party blocklists. Any list imported via `/lists` must carry an explicit source license recorded alongside the list metadata.
- Platform packaging templates reference OS-provided tools only (`launchd`, `systemd`, `nftables`, `CoreWLAN`).
