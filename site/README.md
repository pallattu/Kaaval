# Kaaval Public Website & Threat Radar (`kaaval.pallattu.dev`)

Zero-build static site served by Cloudflare Workers Static Assets (`kaaval` Worker). No Node build toolchain, no third-party scripts, no accounts, and no tracking cookies.

## Routes

- `/`: Landing page, advisory search, product areas, `#download`, and `#faq`
- `/radar/`: Threat Radar overview (metrics, source freshness, stale-source notice, recent advisories)
- `/cve/`: Search and filter across CVEs, aliases, packages, versions, ecosystems, severity, KEV, and fix status
- `/cve/{id}/`: Pre-rendered permanent advisory pages with Executive, Developer, and Security Evidence views
- `/supply-chain/`: Package version lookup and malicious release tracking preview
- `/ai-security/`: AI coding agent, MCP server, and tooling advisories preview
- `/research/`: Editorial policy and private disclosure (`SECURITY.md`)
- `/products/`: Kaaval product lineup (available pre-release vs planned)
- `/home/`: Kaaval Home household security overview (6 capabilities, 4 installation roles, honest DNS limits)
- `/docs/`: Setup guides, compatibility matrix, Radar methodology, and architecture notes
- `/downloads/`: Installers, SHA-256 checksum links, ad-hoc signing status, and loopback source commands
- `/radar/watchlist/`: Browser-local `localStorage` watchlist (`noindex`, disallowed in `robots.txt`)
- `/api/v1/advisories.json`, `/api/v1/changes.json`, `/api/v1/packages.json`: Static read-only JSON snapshots generated from `site/data/advisories.json`
- `/404.html`: Helpful fallback page with search

## Regenerating pages (stdlib Python only)

HTML pages under `site/` are committed directly so Cloudflare deploys with no build command. After editing `scripts/build_site.py` or `site/data/advisories.json`, run:

```sh
python3 scripts/build_site.py
python3 tests/verify_site.py
```

## Local preview

```sh
python3 -m http.server 8081 --bind 127.0.0.1 --directory site
```

## Architecture & source policy

See [docs/radar-architecture.md](../docs/radar-architecture.md) for how this static site shares `https://kaaval.pallattu.dev` with the planned `pallattu/kaaval-radar` `/api/v1` service, how website publishing stays separate from household software updates, and external source attribution/licensing notes (`NK-983`).

`site/data/advisories.json` currently runs in `live` mode with automated snapshots from CISA KEV, FIRST EPSS, and OSV.dev, while retaining `synthetic-demo` support for offline testing.

## Privacy and informational notice

This static site is operated by Jacob George as a personal, noncommercial initiative under Apache-2.0. It uses no accounts, tracking cookies, or third-party analytics scripts. Cloudflare hosts the site and processes standard network metadata (IP address, time, path, status) for delivery and security. Threat Radar and CVE summaries are informational only and provided as-is without warranty.