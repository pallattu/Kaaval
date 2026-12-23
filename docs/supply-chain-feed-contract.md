# Supply-Chain Offline Feed Bundle Contract (`kaaval-audit-feed-v1`)

This document specifies the offline cache format used by Kaaval's local-first supply-chain triage engine (`NK-1052`, [ADR 0008](../specs/adr/0008-supply-chain-reachability-triage.md)).

## Goals and privacy invariants

- **Zero source-code upload:** Developers point the triage engine at a local cache directory. Source files, lockfiles, and call graphs never leave the machine.
- **Offline execution:** Once populated, triage runs with zero network access and reports feed freshness honestly using an explicit clock.
- **Signal separation:** OSV/CVE vulnerability data, CISA KEV confirmed exploitation, dated FIRST EPSS probability scores, OpenSSF `MAL-*` malicious packages, and AI Security advisories remain strictly separate fields.
- **Atomic, verified activation:** Consumers verify the SHA-256 digest and advisory count before parsing or replacing a working cache. Corrupted or path-traversal manifests are rejected while keeping the last known good cache intact.

## Directory layout

A local cache directory contains two regular files (symlinks are rejected):

```text
<cache-dir>/
  manifest.json
  advisories.tsv
```

`manifest.json` must reference `advisories.tsv` (or another single-segment filename containing no `/`, `\`, or `..`).

## `manifest.json` schema (`1.0.0`)

```json
{
  "bundle_format": "kaaval-audit-feed-v1",
  "schema_version": "1.0.0",
  "catalog_mode": "live",
  "generated_at_unix": 1797835673,
  "stale_after_secs": 604800,
  "expires_at_unix": 1799045273,
  "advisory_file": "advisories.tsv",
  "advisory_count": 82,
  "advisories_sha256": "<64 lowercase hex chars>",
  "sources": [
    {
      "id": "kev",
      "name": "CISA KEV",
      "status": "ok",
      "last_refresh": "2026-12-18T19:46:51.5617Z"
    }
  ]
}
```

### Freshness states

Evaluated strictly against an explicit caller-supplied `now_unix`:

- **`Expired`:** `expires_at_unix` is set and `now_unix > expires_at_unix`.
- **`Stale`:** `now_unix - generated_at_unix > stale_after_secs` (default `604800`, 7 days).
- **`Fresh`:** Otherwise.

Consumers must surface `Stale` and `Expired` states explicitly instead of silently treating old data as current.

## `advisories.tsv` schema (16 columns)

UTF-8, Unix line endings (`\n`), optional `#` comment lines and header row starting with `id\t`. Tab, newline, carriage return, and backslash characters inside fields are escaped as `\t`, `\n`, `\r`, and `\\`.

| Index | Column | Description |
| --- | --- | --- |
| 0 | `id` | Canonical advisory identifier (e.g. `CVE-...`, `GHSA-...`, `MAL-...`). |
| 1 | `aliases` | Comma-separated alternate identifiers. |
| 2 | `kind` | `vulnerability`, `known_exploited`, `malicious_package`, or `ai_security`. |
| 3 | `severity` | `critical`, `high`, `medium`, `low`, or `unknown`. |
| 4 | `ecosystem` | Package ecosystem (`npm`, `PyPI`, `crates.io`, `Maven`, `generic`, etc.). |
| 5 | `package` | Package or product name. |
| 6 | `affected_versions` | Comma-separated explicit affected versions (empty when range-only/unknown). |
| 7 | `fixed_version` | First known fixed version, or `-` when unknown. |
| 8 | `kev` | `true` or `false` (CISA KEV confirmed exploitation). |
| 9 | `kev_date_added` | ISO date when added to CISA KEV, or `-`. |
| 10 | `epss_score` | FIRST EPSS probability (`0.0` to `1.0`), or `-`. |
| 11 | `epss_percentile` | FIRST EPSS percentile (`0.0` to `1.0`), or `-`. |
| 12 | `epss_date` | Date of the FIRST EPSS score, or `-`. |
| 13 | `sources` | Comma-separated upstream source IDs (`kev`, `epss`, `osv`, `openssf-mal`, etc.). |
| 14 | `status` | `active` or `withdrawn` (withdrawn records are excluded from active correlation). |
| 15 | `summary` | Short plain-language advisory summary. |

## Building a local cache offline

Using only the Python standard library:

```sh
python3 scripts/build_audit_feed.py \
  --input site/data/advisories.json \
  --out ./target/audit-feed-cache
```

The builder reads only the specified local snapshot (matching `https://kaaval.pallattu.dev/api/v1/advisories.json`), computes SHA-256 over the generated `advisories.tsv`, and atomically writes `advisories.tsv` and `manifest.json` via temporary files.

## CVE-to-symbol mapping index (`KVSIM1`, `NK-1054`)

Optional offline symbol reachability mappings are stored in a versioned `KVSIM1` file (for example `symbols.kvsim` alongside `symbols.kvsim.sha256`). When function-level data is unavailable for an advisory, consumers fall back explicitly to `module_only` reachability instead of assuming safety.

```text
KVSIM1
schema=1.0.0
generated_at_unix=1800000000
map	<advisory_id>	<ecosystem>	<package>	<function_symbol|module_only>	<module_path>	<symbols_csv_or_->	<osv_imports|fix_commit_diff|curated_manual>
```

Build a local index offline from OSV JSON records and/or unified fix diffs:

```sh
python3 scripts/build_symbol_index.py \
  --osv ./osv-record.json \
  --diff CVE-2026-2020:PyPI:util-pkg:./fix.diff \
  --out ./target/audit-feed-cache/symbols.kvsim
```
