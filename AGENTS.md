# NetKaaval contributor instructions

- Read README.md, BACKLOG.md and the relevant specifications before editing. Keep work scoped to the selected backlog IDs.
- Keep policy decisions pure and test clock-dependent behavior with an explicit time source. Keep privileged networking outside the dashboard.
- Prefer stable Rust and the existing workspace. Follow the dependency policy below. Record architectural decisions under specs/adr/.
- Preserve local operation, minimal permissions, backwards-compatible settings and authenticated administration. Keep raw browsing data and secrets out of logs and fixtures.
- Keep the UI accessible and server-rendered. Avoid a required JavaScript build toolchain.
- Use loopback, synthetic domains and fake upstreams in automated tests. Do not modify a developer's DNS, routes or firewall as part of a build or test.
- Run the commands in CONTRIBUTING.md. Report anything untested. Update the backlog and user documentation when the acceptance criteria pass.
- After every push, check the triggered GitHub Actions runs (for example with `gh run list` and `gh run watch`) and wait until all checks complete and pass. If a workflow fails, inspect the logs, fix the root cause, push again, and verify the new run succeeds.

## Third-party dependencies

**Do not introduce any new third-party dependency without explicit prior approval from the repository owner.** This applies to runtime, build, development and test dependencies, including external tools, vendored code and new transitive packages introduced by upgrades or feature changes.

1. Prefer the standard library, platform APIs, existing workspace code and already approved dependencies.
2. If a new dependency is needed, explain its name, version, purpose, alternatives, license, security and maintenance risks, platform support and transitive impact. Ask the owner for confirmation and wait before installing, adding or using it.
3. Without approval, continue with a dependency-free approach where possible. A feature request alone does not authorize a new dependency.
4. After approval, use only the required features and review manifest and lockfile changes for unexpected additions. Follow [ADR 0002](specs/adr/0002-runtime-dependencies.md) and [NK-962](BACKLOG.md#architecture-and-dependencies).
