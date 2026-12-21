# Kaaval Threat Radar Public API v1 (`NK-996`)

Read-only, versioned public API design mounted under `https://kaaval.pallattu.dev/api/v1`. Requires no account or cookies and never accesses private household data.

## Static snapshot parity

While the live backend (`pallattu/kaaval-radar`) is staged, `/api/v1/advisories.json` serves the exact same catalog snapshot as `site/data/advisories.json`. `tests/verify_site.py` verifies both match byte-for-byte so website and API responses never disagree.

## Planned endpoints

| Endpoint | Method | Query params | Description |
| --- | --- | --- | --- |
| `/api/v1/advisories` | `GET` | `q`, `eco`, `sev`, `kev`, `fix`, `status`, `limit`, `cursor` | Paginated advisory list with canonical IDs, merged aliases, source timestamps, and evidence fields. |
| `/api/v1/advisories/{id}` | `GET` | None | Lookup a single advisory by canonical ID or alias (`CVE-*`, `GHSA-*`, `OSV-*`, `MAL-*`). |
| `/api/v1/packages` | `GET` | `ecosystem`, `name`, `version` | Exact package and version check distinguishing malicious releases, vulnerable ranges, unaffected versions, and unknown fixes. |
| `/api/v1/changes` | `GET` | `since` (ISO-8601 UTC), `limit` | Incremental delta feed for CI summaries and optional verified client consumers. |

## Standard envelope & errors

- **Headers:** `Content-Type: application/json`, `Cache-Control: public, max-age=300`, `X-Kaaval-Schema: 1.0.0`.
- **Rate limits:** Planned per-IP limit of `60 req/min` on dynamic search endpoints, returning `429 Too Many Requests` with `Retry-After`.
- **Error body:** `{ "error": { "code": "not_found", "message": "Advisory not found" }, "schemaVersion": "1.0.0" }`.
- **Attribution:** Every record lists contributing `sources[]`, `published`, `updated`, and `catalogMode` (`live` vs `synthetic-demo`).
