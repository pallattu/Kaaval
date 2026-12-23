# Security policy

Kaaval is pre-release. There is no supported production version yet. The current workspace includes a UDP/TCP/DoT/DoH DNS resolver, an authenticated local dashboard (with optional LAN HTTPS), a native Rust endpoint scanner and quarantine store, opt-in peer synchronization, and nftables gateway policy tooling.

## Confidential reports

Use **Security → Report a vulnerability** on GitHub if the option is enabled. If unavailable, open a minimal issue asking the maintainers for a private contact channel. Keep technical details private until a channel is established.

In private, include the commit, platform, expected behavior, observed impact and a minimal example using synthetic data. Remove credentials, addresses, device identifiers and browsing records. Avoid testing on networks you do not administer.

Read the [security design targets](specs/security.md) before changing a network or privilege boundary.
