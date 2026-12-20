# ADR 0001 · Local administration and DNS-first delivery

**Status** — Accepted for the scaffold. Individual runtime dependencies remain proposals.

## Context

Home users want to reuse existing computers and keep browsing data local. Many access points cannot expose the same controls. Starting with a routed gateway would require network changes before the first test.

## Decision

Build a Rust Cargo workspace with one deployable command per supported platform. Begin with a local DNS forwarder. Plan for Tokio and Hickory DNS, SQLite configuration, and server-rendered Axum and Askama pages with embedded CSS and minimal optional JavaScript. Keep filtering independent of the web interface. Add Linux routing and firewall integration behind a separate boundary.

## Consequences

A single-device trial requires no household-wide cutover. DNS offers limited control over existing sessions. Full cutoff requires a routed deployment. The design avoids a mandatory frontend build chain or cloud service. If the UI needs complex local state, record that evidence before introducing another framework.
