# Kaaval Supply Chain Audit (VS Code Extension)

Local, offline-first VS Code extension by Pallattu for reachability-gated dependency triage and workspace MCP config checks.

## Features

- Inline diagnostics on offending `import` or call lines reported by `kaaval-audit`.
- Sidebar **Reachable Findings** tree view with expandable, clickable call-chain hops.
- Sidebar **MCP & Plugin Checks** tree view extending `NK-1049` checks (remote `http://`, wildcard permissions, unpinned `npx -y`/`@latest`, shell command wrappers, `autoApprove`, and hardcoded secrets with redacted values).
- One-click **Kaaval: Export OpenVEX Statements** command.
- One-click **Kaaval: Preview Minimal Safe Upgrades** command.

## Requirements

- Local `kaaval-audit` binary on `PATH` (or set `kaavalAudit.binaryPath`).
- Verified local `kaaval-audit-feed-v1` cache directory configured via `kaavalAudit.feedPath`.

No source code is uploaded and no telemetry or cloud calls are made.

## Commands

- `Kaaval: Run Offline Supply Chain Audit` (`kaavalAudit.scanWorkspace`)
- `Kaaval: Export OpenVEX Statements` (`kaavalAudit.exportOpenVex`)
- `Kaaval: Preview Minimal Safe Upgrades` (`kaavalAudit.previewSafeUpgrades`)

## License

MIT.
