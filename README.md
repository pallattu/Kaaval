# NetKaaval

**Your network. Your rules.**

NetKaaval is an open-source project for households that want to choose which websites their devices can reach and when they can go online. The goal is to keep settings and activity data at home, with no required cloud account, subscription or proprietary appliance.

**Status · v0.1 prototype (loopback verified).** The CLI provides `check`, `start`, `status`, `reload`, `stop`, `backup`, `restore`, and `reset-password` backed by a loopback-only UDP/TCP DNS forwarder, pure policy engine, SQLite storage, and an authenticated local Axum/Askama dashboard. Core logic modules for devices, schedules, service groups, lists, cluster replication, and `nftables` ruleset generation are implemented and unit-tested. Live LAN/router testing, multi-node replication transport, and privileged Linux gateway enforcement remain planned. Running automated tests leaves host network settings unchanged.

## Try the workspace

Install stable Rust with Cargo. From the repository root, run these commands as a regular user.

```sh
cargo run --locked -- --help
cargo run --locked -- --version
cargo test --workspace --locked
```

## Choose a deployment model

| Planned mode | Where it runs | What it can do |
| --- | --- | --- |
| DNS filtering | One Mac or Linux computer | Apply domain rules to clients that use its resolver. Begin with one test device. |
| Redundant DNS | Two or more reachable computers | Serve the same rules from each peer. Clients may use either server. |
| Gateway | Linux on the traffic path | Enforce internet pauses and quotas for traffic routed through it. |
| Redundant gateway | Two wired Linux gateways | Move the gateway address to a healthy peer. Some connections may need to reconnect. |

DNS rules affect new lookups. Cached answers, encrypted DNS, VPNs and existing streams can limit enforcement. A gateway can pause internet access while devices remain connected to Wi-Fi. Turning off the radio depends on the access point.

## Start contributing

The first milestone is a resolver that can block a test domain and restore it without changing household-wide settings. Start with [NK-101 in the backlog](BACKLOG.md#v01--local-dns-filtering) and follow the [test plan](tests/README.md).

- [Roadmap](ROADMAP.md) and [complete backlog](BACKLOG.md)
- [Product requirements](specs/product-requirements.md) and [architecture](specs/architecture.md)
- [Threat model](specs/security.md) and [private reporting guidance](SECURITY.md)
- [Contributing](CONTRIBUTING.md) and [agent instructions](AGENTS.md)

## License

[Apache License 2.0](LICENSE)
