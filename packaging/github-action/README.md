# Kaaval Supply Chain Audit GitHub Action

This composite action runs `kaaval-audit` strictly offline against a local `kaaval-audit-feed-v1` cache bundle. No source code is uploaded and the CLI makes no outbound network requests.

## Exit codes

- `0`: No blocking findings.
- `1`: CLI usage, IO, parse, or feed cache integrity error.
- `2`: At least one blocking finding (reachable high or critical vulnerability, CISA KEV advisory, or confirmed malicious `MAL-*` package in any scope).

## Example workflow

```yaml
name: Supply chain audit

on:
  pull_request:

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4

      - name: Run kaaval-audit
        uses: ./packaging/github-action
        with:
          project: .
          feed: ./feed-cache
          symbols: ./feed-cache/symbols.kvsim
          product-id: pkg:github/example/service
          comment-pr: "true"
```

## Outputs

- `exit-code`: Exact numeric exit code returned by `kaaval-audit`.
- `vex-path`: Path to the generated OpenVEX v0.2.0 JSON document (uploaded as a workflow artifact).
- `summary-path`: Path to the generated Markdown summary appended to the job summary.
