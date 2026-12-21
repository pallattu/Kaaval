# Kaaval Public Website & Threat Radar Architecture (`NK-983`)

`https://kaaval.pallattu.dev` serves both the static Kaaval product site and, in future phases, the read-only Threat Radar API (`/api/v1/*`) from a single public origin.

## Origin layout and ownership

| Path prefix | Owner | Hosting model | Notes |
| --- | --- | --- | --- |
| `/`, `/radar/`, `/cve/`, `/supply-chain/`, `/ai-security/`, `/research/`, `/products/`, `/home/`, `/docs/`, `/downloads/`, `/radar/watchlist/` | This repository (`site/`) | Cloudflare Workers Static Assets (`kaaval` Worker) | Zero-build static HTML/CSS/JS, strict CSP, no cookies or third-party scripts. |
| `/api/v1/*` (planned, `NK-996`) | Proposed `pallattu/kaaval-radar` Rust service | Separate Worker or origin mounted on `/api/v1/*` | Read-only public advisory, package, and change queries with independent releases and rate limits. |
| Local household dashboard (`127.0.0.1:8080` / LAN HTTPS) | End user's own Kaaval installation | Strictly local (`netkaaval` / `kaaval`) | Never linked as a backend dependency from `kaaval.pallattu.dev`; public pages never reach private home devices. |

## Separation from household software updates

- Website content and Radar catalog deploys are completely decoupled from `netkaaval` / `kaaval` desktop and server releases (`v0.0.x`).
- Updating `site/` never pushes binary updates, policy changes, or DNS rules to household installations.
- An optional, signed, redistributable intelligence feed for Kaaval Home (`NK-997`) will require separate client verification and rollback before activation.

## Proposed repository split (`pallattu/kaaval-radar`)

Keeping static marketing/docs pages in `pallattu/Kaaval/site/` lets docs stay tightly coupled with the Rust code. Moving scheduled feed ingestion, deduplication, and `/api/v1` serving into a dedicated `pallattu/kaaval-radar` Rust repository is recommended before live polling begins so that:

- Feed ingestion schedules, source credentials (if any), and outage retries cannot affect household release CI.
- Public API traffic and rate limits scale independently of desktop packaging.
- Any future third-party dependencies still follow `NK-962` (explicit owner approval before adding).

## External intelligence sources, attribution, and refresh limits

No live external polling is active in this static snapshot. The current catalog (`site/data/advisories.json`) uses **synthetic sample records** labeled clearly in the UI. Before activating live ingestion (`NK-984`), confirm each source's terms, redistribution rights, and rate limits:

| Source | Role | Attribution & license notes | Planned refresh cadence |
| --- | --- | --- | --- |
| **NVD (NIST)** | CVE records, CVSS scores, CPE ranges | Public domain (US Government). Attribute NIST NVD; respect API key rate limits (`50 req / 30s` with key, lower without). | Hourly incremental (`lastModStartDate`) |
| **OSV.dev** | Ecosystem vulnerability ranges & aliases | CC-BY-4.0 (per OSV docs; confirm per-source upstream license before redistributing). | Hourly bulk/delta dumps |
| **GitHub Security Advisories (GHSA)** | Reviewed/unreviewed package advisories | Check CC-BY-4.0 / source terms per advisory; preserve GHSA IDs and upstream links. | Hourly GraphQL/API delta |
| **CISA KEV** | Known Exploited Vulnerabilities catalog | Public domain (US Government). Attribute CISA KEV; record `dateAdded` and `dueDate`. | Every 6 hours |
| **FIRST EPSS** | 30-day exploitation probability prediction | Publicly downloadable CSV with attribution to FIRST. Always display score date and distinguish from confirmed exploitation. | Daily |
| **OpenSSF Malicious Packages** | Confirmed malicious package reports | Apache-2.0 / OSV format (confirm per repo notice). Always preserve retractions and withdrawals. | Hourly |

## Privacy and security invariants

- Public browsing and search require **no account, no login, and no cookies**.
- `/radar/watchlist/` stores watched technologies strictly in the visitor's browser `localStorage` and sets `noindex` + `robots.txt` disallow.
- Public pages enforce strict CSP (`default-src 'self'`, `script-src 'self'`, `style-src 'self'`, `img-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`).
- Raw household browsing data, device inventories, and credentials must never be submitted to or served from `kaaval.pallattu.dev`.
