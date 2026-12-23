# Kaaval VS Code Extension Notes

## Layout

- `package.json`: Extension manifest (`Pallattu`, MIT, `#0f172a` dark banner, `media/icon.png`).
- `src/core.js`: Pure Node.js helpers for call-chain parsing, diagnostic mapping, offline MCP config checks, and `kaaval-audit` execution via `execFile`.
- `src/extension.js`: Thin VS Code integration (inline diagnostics, sidebar tree views, OpenVEX export, safe-upgrade preview).
- `test/core.test.js`: Offline tests using Node's built-in `node:test` and `node:assert`.
- `scripts/make_icon.py`: Stdlib PNG generator for `media/icon.png` (128x128).
- `scripts/package_vsix.py`: Stdlib VSIX packager honoring `.vscodeignore`.

## Commands

- Run tests: `node --test test/core.test.js`
- Regenerate icon: `python3 scripts/make_icon.py`
- Build local VSIX: `python3 scripts/package_vsix.py` (or `npx --yes @vscode/vsce package --no-dependencies` when publishing from a release machine)

## Guardrails

- Zero third-party npm runtime or dev dependencies without explicit owner approval (NK-962).
- Keep the extension strictly local, offline-first, deterministic, and MCP-free.
- Never invoke shell interpolation when running `kaaval-audit`; use `execFile`.
- Never log or display raw secret values found in workspace config files.

## Publishing Workflow

1. Bump `version` in `package.json` and document changes in `CHANGELOG.md`.
2. Run `node --test test/core.test.js`.
3. Package and inspect the `.vsix` archive (`kaaval-audit-<version>.vsix`).
4. Publish via `vsce publish` / `ovsx publish` under publisher `Pallattu`.
