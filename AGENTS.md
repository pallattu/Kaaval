# NetKaaval contributor instructions

- Read README.md, BACKLOG.md and the relevant specifications before editing. Keep work scoped to the selected backlog IDs.
- Keep policy decisions pure and test clock-dependent behavior with an explicit time source. Keep privileged networking outside the dashboard.
- Prefer stable Rust and the existing workspace. Review new runtime dependencies for license, maintenance, security, portability and purpose. Record architectural decisions under specs/adr/.
- Preserve local operation, minimal permissions, backwards-compatible settings and authenticated administration. Keep raw browsing data and secrets out of logs and fixtures.
- Keep the UI accessible and server-rendered. Avoid a required JavaScript build toolchain.
- Use loopback, synthetic domains and fake upstreams in automated tests. Do not modify a developer's DNS, routes or firewall as part of a build or test.
- Run the commands in CONTRIBUTING.md. Report anything untested. Update the backlog and user documentation when the acceptance criteria pass.
