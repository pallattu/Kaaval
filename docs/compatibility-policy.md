# Compatibility & Versioning Policy (`NK-506`)

Kaaval follows Semantic Versioning (`MAJOR.MINOR.PATCH`).

## Pre-release (`0.0.x`)

- Current line: `0.0.3` pre-release.
- Configuration keys, CLI flags, and database schemas may evolve between `0.0.x` builds while early features stabilize.
- Policy databases (`kaaval.db`) stay separate from local browsing history (`activity.db`). Policy backups never contain browsing history.
- Releases ship with SHA-256 checksums for every installer and archive.

## Stability commitments starting at `1.0.0`

- Backwards-compatible settings and automatic SQLite migrations with rollback backups before upgrading.
- Explicit deprecation notice at least one minor release before removing a CLI flag or configuration key.
- Security fixes backported to the current minor release with clear upgrade and rollback notes.
- Platform support tiers remain documented in [platform-support.md](platform-support.md).
