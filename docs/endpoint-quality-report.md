# Synthetic Endpoint Detection Quality and Latency Report (`NK-971`)

This report records reproducible baseline measurements from `crates/cli/tests/endpoint_quality.rs`. The harness runs offline using harmless synthetic markers, temporary directories, and a loopback DNS server with a fake upstream.

## Test Suites and Fixtures

1. **Suite & rollback check (`measures_synthetic_quality_throughput_quarantine_and_rollback`)**
   - 50 benign text files (`benign-00.txt` through `benign-49.txt`)
   - 3 harmless synthetic marker files containing `KAAVAL-QA-MARKER-V1`
   - 1 oversized binary file (4,096 bytes, above the test limit of 1,024 bytes) to confirm skipped-file reporting sets `incomplete = true`
   - Quarantine isolate and restore round-trip on one matched file
   - Definition upgrade (retiring `KVL-QA-001` from revision 1 to revision 2) confirming 0 matches, followed by rollback to revision 1 confirming all 3 matches return
2. **Concurrent DNS responsiveness check (`dns_latency_stays_responsive_during_synthetic_endpoint_scan`)**
   - 250 benign binary files (~8 KiB each)
   - 5 harmless synthetic marker files containing `KAAVAL-PERF-MARKER-V1`
   - 20 baseline loopback DNS `A` queries before scanning
   - 40 loopback DNS `A` queries issued concurrently while `scan_path` runs on the blocking pool

## Release Thresholds Enforced by the Harness

| Metric | Threshold |
| --- | --- |
| Matches on synthetic markers | 100% (`3/3` in suite check, `5/5` in latency check) |
| False positives on benign files | `0` |
| Oversized file handling | Reported as skipped with `incomplete = true` |
| Suite scan elapsed time | `< 5,000 ms` |
| Concurrent DNS P50 latency during scan | `< 250 ms` |
| Concurrent DNS max latency during scan | `< 1,000 ms` |
| Definition update and rollback | `0` matches after retiring rule; `3/3` matches after rollback |

## Measured Baseline (macOS `arm64`, macOS 27.0, debug build)

Command run:

```sh
cargo test -p kaaval --test endpoint_quality -- --nocapture
```

| Test | Files scanned | Matches | Misses | False positives | Skipped | Scan elapsed | Throughput |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `measures_synthetic_quality_throughput_quarantine_and_rollback` | 53 | 3 | 0 | 0 | 1 | 1.31 ms | 40,501.8 files/s |
| `dns_latency_stays_responsive_during_synthetic_endpoint_scan` | 255 | 5 | 0 | 0 | 0 | 92.01 ms | 2,771.5 files/s |

### Loopback DNS Latency (baseline vs concurrent scan)

| Window | Queries | P50 | P99 | Max |
| --- | ---: | ---: | ---: | ---: |
| Baseline (idle) | 20 | 0.193 ms | 0.524 ms | not separately reported |
| During synthetic scan | 40 | 0.175 ms | 0.206 ms | 0.221 ms |

Both tests are also executed automatically in GitHub Actions across `ubuntu-latest`, `macos-latest`, and `windows-latest` as part of `cargo +stable test --workspace --locked`.

## Limitations and Pending Work

- **Synthetic markers are not real malware.** Passing 100% of synthetic marker checks and 0 false positives on small synthetic text/binary files only validates engine correctness, completeness reporting, quarantine round-trips, rollback, and DNS responsiveness. It does not measure real-world detection rates against packed, obfuscated, or novel malware.
- **Unoptimized debug build.** Measurements above came from `cargo test` without `--release`; release-mode throughput will differ.
- **Peak memory and CPU profiling remain pending.** Sustained RSS memory and CPU utilization measurements across larger multi-gigabyte corpora on both macOS and Ubuntu hosts remain open under `NK-971`.
- **Single-run snapshot.** Latency figures reflect one local loopback run and can vary with host load, filesystem cache warmth, and OS scheduler noise.
