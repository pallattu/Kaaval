# ADR 0007: Endpoint scanning engine evaluation (NK-949)

Status: Accepted
Date: 2026-12-20

## Context

Kaaval is expanding from DNS-based household network protection into optional local antivirus and file scanning (`NK-949` through `NK-956`). The workspace is Apache-2.0 licensed, forbids `unsafe` Rust, and must keep DNS filtering running reliably even if endpoint scanning fails or is disabled.

## Options evaluated

| Option | License | Platforms | Privileges | Strengths | Limits |
| --- | --- | --- | --- | --- | --- |
| **ClamAV (external `clamscan` / `clamd` subprocess)** | GPL-2.0 (separate process, not linked into Kaaval) | macOS, Linux, Raspberry Pi, Windows | Unprivileged for user folders; elevated only for system paths | Mature open-source signatures, offline/scheduled scans, `freshclam` updates, cross-platform CLI output | High RAM if `clamd` runs continuously (1+ GB); weaker real-time heuristics than OS-native AV |
| **OS-native integrations (macOS XProtect, Windows Defender `MpCmdRun`)** | Proprietary OS built-in | macOS / Windows only | Managed by OS | Zero extra signature RAM, native coexistence, already trusted by OS | No unified Linux/Pi coverage; limited third-party APIs on macOS |
| **Custom signature engine in Rust** | Apache-2.0 | All | Unprivileged | Full control | Prohibitive maintenance to curate, update, and verify malware definitions safely |

## Decision

1. **Do not statically link GPL-2.0 scanning code into the Apache-2.0 Rust workspace** and do not add heavy antivirus crates to `Cargo.lock`.
2. **Use an optional, isolated external adapter** (`clamscan` subprocess first, with optional OS-native status reporting where available) executed out-of-process with bounded CPU/memory limits and explicit cancellation.
3. **DNS isolation invariant (`NK-945`):** Endpoint scanning runs strictly outside the DNS forwarder path. A missing, stalled, or failed scan engine never interrupts DNS filtering and **never reports a device as "Clean"** when a scan did not complete.
4. **Testing:** Automated tests use only harmless synthetic fixtures (for example the standard EICAR test string generated in memory or temp files). Never store or test live malware in the repository.

## Next steps

- Detect installed `clamscan` / `freshclam` versions safely on `/endpoint`.
- Implement on-demand folder/downloads scanning (`NK-950`), scheduling (`NK-951`), verified signature updates (`NK-952`), and separate file quarantine (`NK-953`).
