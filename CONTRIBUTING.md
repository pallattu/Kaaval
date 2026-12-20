# Contributing

Pick a task from [BACKLOG.md](BACKLOG.md). Describe the expected result and use synthetic fixtures. Start with a small focused change, include a regression test and update affected documentation.

## Local checks

Install stable Rust, rustfmt and Clippy. Run from the repository root.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run --locked -- --help
```

The default tests run offline without elevated privileges. See [the test plan](tests/README.md) for integration checks. Keep local configuration, real client data and credentials out of commits.

## Pull requests

Link the backlog ID, explain user impact and list checks run, platforms covered and remaining limits. Describe migration and rollback for persistent changes. Document why new runtime dependencies are needed, their license, alternatives and enabled features. Commit any intentional Cargo.lock updates. Follow [SECURITY.md](SECURITY.md) for confidential reports.
