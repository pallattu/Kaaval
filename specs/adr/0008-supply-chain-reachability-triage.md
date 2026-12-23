# ADR 0008: Supply-chain reachability triage architecture (NK-1052)

Status: Accepted
Date: 2026-12-23

## Context

Kaaval is adding local-first supply-chain vulnerability triage for developers and small teams (`NK-1052` through `NK-1061`): production vs dev dependency filtering, offline CVE-to-symbol indexing, static reachability analysis for JavaScript/TypeScript, Python, and Rust, Threat Radar urgency prioritization (KEV, EPSS, and `MAL-*`), OpenVEX export, a CI CLI/GitHub Action, safe-upgrade checks, and a VS Code extension under publisher `Pallattu`.

At the same time, `docs/radar-architecture.md` requires keeping public Threat Radar intelligence and developer tooling decoupled from `Kaaval Home` household binary releases (`crates/cli`). Household users should never receive extra developer-only surface area or release churn.

## Decision

1. **Repository ownership and boundaries:**
   - Dedicated sibling repository **`pallattu/kaaval-audit`** owns standalone developer releases: the standalone CLI binary, GitHub Action, and MIT-licensed VS Code extension (`Pallattu`).
   - **`pallattu/kaaval-radar`** remains dedicated to the public read-only Threat Radar web and `/api/v1/*` origin (`https://kaaval.pallattu.dev`).
   - **Pure engine incubation inside `crates/intelligence`:** While the core analysis modules (`NK-1052` through `NK-1060`) are developed and verified with synthetic fixtures in this workspace, they live strictly inside `kaaval-intelligence` (standard library plus `kaaval-signatures` only).
2. **Hard decoupling from `Kaaval Home`:**
   - `crates/cli/Cargo.toml` must **never** add `kaaval-intelligence` under `[dependencies]` (it may appear only under `[dev-dependencies]` for synthetic test harnesses). An automated check in `tests/test_audit_feed.py` enforces this boundary in CI.
   - `Kaaval Home` household binaries and installers (`v0.0.x`) remain untouched by developer audit releases.
3. **Offline-first privacy invariants:**
   - Analysis runs strictly against a local verified `kaaval-audit-feed-v1` cache bundle (`docs/supply-chain-feed-contract.md`).
   - Source code, lockfiles, ASTs, call graphs, and private repository paths are never uploaded.
   - Staleness and expiry are evaluated against an explicit clock so deterministic offline tests cover `Fresh`, `Stale`, and `Expired` states.
4. **Honest signal separation:**
   - Static reachability (`Reachable`, `Potentially Reachable`, `Not Reachable / Dev-Only`), CISA KEV confirmed exploitation, dated FIRST EPSS probability scores, and OpenSSF `MAL-*` malicious releases remain distinct fields.
   - Withdrawn advisories are retained in the canonical feed for auditability and excluded from active correlation catalogs.
5. **Dependencies (`NK-962`):**
   - Prefer the Rust and Python standard libraries plus existing approved workspace crates (`kaaval-signatures`). No new third-party dependencies are authorized without explicit owner approval.

## Consequences

- Developers can consume a single versioned offline feed built from `kaaval.pallattu.dev/api/v1/advisories.json` (or `site/data/advisories.json`) with zero network calls during triage.
- Household installers stay minimal and independent of developer audit features.
- When `pallattu/kaaval-audit` is split out for standalone distribution, `kaaval-intelligence`'s pure feed/audit modules and `docs/supply-chain-feed-contract.md` move cleanly with no runtime coupling to `kaaval-dns`, `kaaval-web`, or `kaaval-storage`.
