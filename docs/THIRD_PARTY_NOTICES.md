# Third-party runtime dependencies

Kaaval is licensed under the Apache License 2.0 (`LICENSE`). No proprietary tools or domain blocklists are bundled in this repository. The published malware definitions contain a third-party hash list, described below.

The license texts of every included crate are in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt). Run `python3 scripts/build_third_party_licenses.py` after changing `Cargo.lock`. Installers include both files.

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
| `ring` (`0.17`) | Ed25519 and ES256 signature checks, SHA-256. | Apache-2.0 AND ISC. Includes code from BoringSSL and fiat-crypto. |
| `rusqlite` (`0.44`) | Embedded SQLite storage and online backup API. | MIT (`bundled` SQLite, public domain). |
| `rustls` (`0.23`) / `tokio-rustls` (`0.26`) / `rustls-pki-types` (`1`) | Optional LAN dashboard HTTPS and DNS-over-TLS upstream transport. | Apache-2.0/ISC/MIT (`ring` backend to avoid CMake/NASM build requirements). |
| `serde` (`1`) | Form and query deserialization (`derive`). | Dual MIT/Apache-2.0. |
| `tokio` (`1`) | Async runtime for UDP/TCP DNS and dashboard listeners. | MIT. |

See [ADR 0002](../specs/adr/0002-runtime-dependencies.md) for feature rationale and alternatives.

## Blocklists and external tools

- Kaaval does not redistribute third-party domain blocklists. Protection packs are downloaded by each installation from their publishers. Any list imported via `/lists` must carry an explicit source license recorded alongside the list metadata.
- Platform packaging templates reference OS-provided tools only (`launchd`, `systemd`, `nftables`, `CoreWLAN`).

## Malware definitions

`site/data/kaaval.kvsig`, which Kaaval downloads from `kaaval.pallattu.dev`, contains SHA-256 hashes from [romainmarcoux/malicious-hash](https://github.com/romainmarcoux/malicious-hash), used under this license:

```text
MIT License

Copyright (c) 2025 Romain MARCOUX

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
