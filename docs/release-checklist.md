# Release and reproducibility checklist (NK-501, NK-503)

## Local verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --locked --bin kaaval
```

## Checksums and SBOM

- SHA-256 checksums are generated automatically by `.github/workflows/release.yml` for each platform archive (`linux-x86_64`, `linux-arm64`, `macos-arm64`, `macos-x86_64`, `windows-x86_64`).
- To generate a local dependency manifest or SBOM before tagging a release:
  ```sh
  cargo metadata --locked --format-version 1 > kaaval-deps.json
  # Optional when cargo-audit / cargo-deny / cargo-cyclonedx are installed:
  cargo audit
  cargo deny check licenses advisories
  cargo cyclonedx --format json
  ```

## Reproducibility notes

- Always build with `--locked` using `Cargo.lock` committed in git.
- Keep `unsafe_code = "forbid"` enabled in the workspace root `Cargo.toml`.
- Review any license change in `docs/THIRD_PARTY_NOTICES.md` and `specs/adr/0002-runtime-dependencies.md`.
- Before stable release: enable artifact signing/notarization on macOS (`NK-901`) and publish checksums alongside release notes (`NK-506`).

## Legal, licensing, and notices

- Verify Apache-2.0 `LICENSE` and `docs/THIRD_PARTY_NOTICES.md` are included and current in release packages.
- Confirm network-disruption, offline recovery, household monitoring consent, and security limitation notices remain accurate in `README.md`, `templates/privacy.html`, and `docs/recovery.md`.
- Run through `RELEASE-CHECKLIST.md` in `pallattu/pallattu-governance` before publishing stable releases.