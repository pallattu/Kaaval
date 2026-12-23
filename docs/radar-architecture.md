# External Intelligence Publishing Policy and Architecture (`NK-983`)

`https://kaaval.pallattu.dev` serves the static Kaaval product site and Threat Radar snapshot. The local household dashboard runs strictly on the user's own computer (`127.0.0.1:8080` or opt-in LAN HTTPS) and never acts as a backend for the public website.

## Origin layout and ownership

| Path prefix | Owner | Hosting model | Notes |
| --- | --- | --- | --- |
| `/`, `/radar/`, `/cve/`, `/supply-chain/`, `/ai-security/`, `/research/`, `/products/`, `/home/`, `/docs/`, `/downloads/`, `/radar/watchlist/` | This repository (`site/`) | Cloudflare Workers Static Assets (`kaaval` Worker) | Zero-build static HTML/CSS/JS, strict CSP, no cookies or third-party scripts. |
| `/data/kaaval-defs.json`, `/data/kaaval.kvsig` | This repository (`.github/workflows/defs-refresh.yml`) | Static assets on `kaaval.pallattu.dev` | Daily SHA-256 verified endpoint hash definitions. Separate from website catalog deploys and app releases. |
| `/api/v1/*` (planned, `NK-996`) | Proposed `pallattu/kaaval-radar` Rust service | Separate Worker or origin | Read-only public advisory, package, and change queries. |
| Local household dashboard | End user's own Kaaval installation | Strictly local (`kaaval`) | Public pages never expose home devices, rules, or credentials. |

## Separation from household software updates

- Website content and Threat Radar deploys are completely decoupled from `kaaval` desktop and server releases (`v0.0.x`).
- Updating `site/` never pushes binary updates, policy changes, or DNS rules to household installations.
- Endpoint hash definitions (`kaaval.kvsig`) update on their own daily workflow and are verified by SHA-256 checksum before activation, with automatic rollback if verification fails.
- Developer supply-chain reachability tooling (`NK-1052` through `NK-1061`, [ADR 0008](../specs/adr/0008-supply-chain-reachability-triage.md)) consumes the versioned offline bundle documented in [supply-chain-feed-contract.md](supply-chain-feed-contract.md) and stays excluded from `Kaaval Home` household binaries (`crates/cli`).

## Live intelligence sources, licenses, and republished fields

| Source | Maintainer | License / terms | Republished fields | Refresh cadence |
| --- | --- | --- | --- | --- |
| **CISA KEV** | CISA (US Government) | Public domain (attribute CISA KEV) | CVE ID, vendor/product, title, summary, `dateAdded`, `dueDate`, known ransomware flag, source URL | Daily via `.github/workflows/radar-refresh.yml` |
| **FIRST EPSS** | FIRST.org | Public CSV download (attribute FIRST) | 30-day exploitation probability score and percentile, score date | Daily |
| **OSV.dev API** | Google / OpenSSF / ecosystem maintainers | CC-BY-4.0 (preserve upstream IDs & links) | Advisory ID, aliases, ecosystem, package name, affected/fixed versions, published/modified dates, source links | Daily |
| **OpenSSF Malicious Packages (`MAL-*`)** | OpenSSF / ecosystem security teams | Apache-2.0 / OSV format (preserve withdrawals) | Advisory ID, ecosystem, package name, affected versions, summary, source URL, retraction status | Daily |
| **Malicious SHA-256 hashes** (`romainmarcoux/malicious-hash`) | Romain Marcoux (GitHub) | MIT license | File SHA-256 digests only (compiled into `kaaval.kvsig`, plus synthetic EICAR test hash) | Daily via `.github/workflows/defs-refresh.yml` |

Missing severity ratings are reported as `unknown` (never artificially elevated). EPSS probabilities are always dated and shown separately from confirmed exploitation (KEV).

## Privacy and security invariants

- Public browsing and search require **no account, no login, and no cookies**.
- `/radar/watchlist/` stores watched technologies strictly in browser `localStorage` and sets `noindex` plus `robots.txt` disallow.
- Public pages enforce strict CSP (`default-src 'self'`, `script-src 'self'`, `style-src 'self'`, `img-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`).
- Raw household browsing data, device inventories, and credentials must never be submitted to or served from `kaaval.pallattu.dev`.
