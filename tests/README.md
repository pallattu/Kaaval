# Verification plan

The current tests are in the policy crate and [CLI integration suite](../crates/cli/tests/cli.rs). Run `cargo test --workspace --locked`. Cargo discovers integration tests under individual crates. Keep shared test plans and synthetic fixtures in this directory.

## Single-client acceptance test for 0.1

Perform after the resolver is implemented. Begin in a lab with one test client and a local upstream that serves synthetic records.

1. Save the previous DNS settings and offline restoration steps. Leave the router untouched.
2. Configure the test client to use NetKaaval. Confirm both `video.example` and `school.example` resolve via the fixture.
3. Deny `video.example`. Check a fresh lookup, confirm no upstream request and verify that `school.example` still resolves.
4. Restart the service. Confirm the rule persists. Remove it and repeat after clearing the test cache or waiting for expiry.
5. Optionally test an entertainment service such as YouTube in a browser and app on an authorized test device. Record cached sessions and related domains separately.
6. Restore the original settings and confirm the client works with NetKaaval stopped.

## Later gates

- **Profiles** — query the same name from two simulated clients. Test midnight, daylight-saving boundaries and override expiry with a fake clock.
- **Redundancy** — verify equal revisions, query each peer, then stop each in turn. Test stale-node recovery and restoration with both down.
- **Gateway** — use isolated Linux network namespaces or a disposable lab. Exercise routed IPv4 and IPv6, active sessions, local administration, failed updates and rollback. Keep privileged tests out of the default suite.
