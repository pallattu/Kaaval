# Threat Radar Feed Ingestion Spec (`NK-984`)

Concrete plan for replacing the synthetic sample catalog in `site/data/advisories.json` with a live, attributed, read-only public advisory pipeline under the proposed `pallattu/kaaval-radar` repository (or a scheduled GitHub Action before splitting repos).

## Zero-dependency start (`NK-962`)

Start with a deterministic normalizer written in **Rust stdlib** or **Python stdlib** (`urllib.request`, `json`, `csv`, `gzip`, `zipfile`, `hashlib`, `datetime`) before approving any third-party HTTP/parsing crates.

## Ingestion sources and exact endpoints

| Source | Endpoint / artifact | Format | Refresh cadence | Key fields kept |
| --- | --- | --- | --- | --- |
| **CISA KEV** | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | JSON | Every 6 hours | `cveID`, `vendorProject`, `product`, `dateAdded`, `dueDate`, `knownRansomwareCampaignUse` |
| **FIRST EPSS** | `https://epss.cyentia.com/epss_scores-current.csv.gz` | Gzipped CSV | Daily | `cve`, `epss`, `percentile`, model date header comment |
| **OSV.dev** | Ecosystem bulk zips (`npm`, `PyPI`, `Maven`, `crates.io`) | JSON (OSV schema) | Hourly / daily | `id`, `aliases`, `modified`, `published`, `withdrawn`, `summary`, `affected`, `references`, `database_specific` |
| **OpenSSF Malicious Packages** | OSV `MAL-*` entries from `ossf/malicious-packages` | JSON (OSV schema) | Hourly / daily | `id`, `aliases`, `withdrawn`, `affected`, `summary`, `references` |
| **NVD (NIST)** | NVD 2.0 REST API (`lastModStartDate` / `lastModEndDate`) | JSON | Hourly (with API key) | `id`, `vulnStatus`, `metrics` (CVSS), `descriptions`, `weaknesses`, `configurations` |
| **GitHub Security Advisories** | GitHub Advisory Database API / `github/advisory-database` | JSON (OSV schema) | Hourly delta | `ghsa_id`, `cve_id`, `severity`, `vulnerabilities`, `withdrawn_at` |

## Normalization and deduplication rules

1. **Alias union-find:** Build connected components across `id` and every entry in `aliases[]` (`CVE-*`, `GHSA-*`, `OSV-*`, `MAL-*`). Pick canonical ID in priority order: `CVE-*`, then `MAL-*`, then `GHSA-*`, then `OSV-*`.
2. **Evidence separation (`NK-985`):**
   - `severity` / `cvss` come from NVD/GHSA/OSV with disagreement notes preserved when sources differ.
   - `kev` is `true` **only** when the canonical ID or an alias appears in the latest CISA KEV catalog.
   - `epss` stores `{ score, percentile, date }` verbatim from FIRST EPSS; never convert EPSS into KEV or "exploited".
   - Missing fields stay `null` and render as **Unknown** in the UI.
3. **Withdrawals and retractions:** If an upstream record carries `withdrawn` / `withdrawn_at` / `vulnStatus: Rejected`, set `status: "withdrawn"`, exclude it from active Threat Radar metrics, and keep its `/cve/{id}/` page reachable with a withdrawal notice.
4. **Malicious package distinction (`NK-989`):** Records starting with `MAL-` or sourced from OpenSSF Malicious Packages set `kind: "malicious_package"` (never counted as ordinary CVEs).

## Freshness, failure safety, and atomic publishing

- Validate schema, count floor (never publish a near-empty catalog on upstream truncation), and SHA-256 of the output bundle before swapping `advisories.json` atomically.
- Retain the last good snapshot for any source that returns an HTTP error, timeout, or invalid payload.
- Mark a source `status: "stale"` when `now - lastRefresh` exceeds `2x` its cadence (e.g., `>48h` for daily EPSS, `>12h` for 6-hour KEV).
- Never embed API keys, tokens, or household data in the published static catalog or logs.

## Rollout milestones

1. Build deterministic offline normalizer + golden synthetic tests for alias merging, KEV/EPSS separation, disagreements, withdrawals, and stale-source fallback.
2. Enable **CISA KEV + FIRST EPSS + OSV** read-only snapshot generation first (no API keys required, public attribution verified).
3. Add **NVD** (with optional API key secret) and **GHSA**, then wire live `/api/v1` search (`NK-996`) once catalog size outgrows static JSON.
