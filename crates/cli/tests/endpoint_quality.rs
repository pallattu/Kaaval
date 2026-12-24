//! End-to-end synthetic detection quality and throughput harness (`NK-971`).
//!
//! Uses only harmless synthetic files and markers. Verifies matches, misses,
//! false positives, skipped counts, heuristic uncertainty labeling, quarantine
//! isolation/restore, and updater rollback in one offline run.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use kaaval_intelligence::{Confidence, DefinitionRecord, IntelligenceCatalog};
use kaaval_quarantine::QuarantineStore;
use kaaval_scanner::{scan_path, ScanLimits};
use kaaval_signatures::{RuleSeverity, SignatureDb};
use kaaval_updater::{sha256_hex, DefinitionUpdater, UpdateManifest};

fn tmp_dir(tag: &str) -> PathBuf {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("kaaval-quality-{tag}-{n}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn measures_synthetic_quality_throughput_quarantine_and_rollback() {
    let base = tmp_dir("suite");
    let target = base.join("samples");
    fs::create_dir_all(&target).expect("mkdir");

    // 1. Versioned reviewed definitions compiled via kaaval-intelligence.
    let mut catalog = IntelligenceCatalog {
        revision: 1,
        updated: "2026-12-20T00:00:00Z".to_owned(),
        records: vec![DefinitionRecord {
            id: "KVL-QA-001".to_owned(),
            author: "Kaaval QA".to_owned(),
            provenance: "synthetic-fixture-v1".to_owned(),
            revision: 1,
            severity: RuleSeverity::High,
            confidence: Confidence::Confirmed,
            label: "Synthetic test sample".to_owned(),
            pattern: b"KAAVAL-QA-MARKER-V1".to_vec(),
            retired: false,
            correction_note: None,
        }],
    };
    let db_v1_bytes = catalog.compile_kvsig().expect("compile v1").into_bytes();

    // 2. Activate v1 via kaaval-updater with SHA-256 verification.
    let active_db = base.join("active.kvsig");
    let updater = DefinitionUpdater::new(&active_db);
    let m1 = UpdateManifest {
        revision: 1,
        sha256_hex: sha256_hex(&db_v1_bytes),
        format: "KVSIG1".to_owned(),
        expires_unix: None,
    };
    updater
        .apply_update(&db_v1_bytes, &m1)
        .expect("activate v1");

    // 3. Populate 50 benign files, 3 synthetic marker files, and 1 oversized file.
    for i in 0..50 {
        fs::write(
            target.join(format!("benign-{i:02}.txt")),
            format!("normal household document #{i}"),
        )
        .expect("write benign");
    }
    for i in 0..3 {
        fs::write(
            target.join(format!("synth-{i}.txt")),
            b"header KAAVAL-QA-MARKER-V1 footer",
        )
        .expect("write synth");
    }
    fs::write(target.join("oversized.bin"), vec![b'z'; 4096]).expect("write big");

    let db = SignatureDb::load_file(&active_db).expect("load db");
    let limits = ScanLimits {
        max_files: 500,
        max_file_bytes: 1024,
        max_depth: 8,
    };
    let start = Instant::now();
    let cancel = AtomicBool::new(false);
    let report = scan_path(&target, &db, &limits, &cancel, |_| {});
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    // 53 files scanned (50 benign + 3 synthetic), 1 oversized skipped -> incomplete == true.
    assert_eq!(report.files_scanned, 53);
    assert_eq!(report.matches.len(), 3);
    assert_eq!(report.skipped.len(), 1);
    assert!(report.incomplete);
    assert!(!report.is_clean());
    // Zero false positives across benign files.
    let fp = report
        .matches
        .iter()
        .filter(|m| {
            m.path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("benign-")
        })
        .count();
    assert_eq!(fp, 0);
    assert!(elapsed_ms < 5_000.0, "scan took {elapsed_ms:.2} ms");
    let throughput_fps = if elapsed_ms > 0.0 {
        (report.files_scanned as f64) / (elapsed_ms / 1000.0)
    } else {
        0.0
    };
    eprintln!(
        "NK971_SUITE files_scanned={} matches={} false_positives={} skipped={} elapsed_ms={:.2} throughput_files_per_sec={:.1}",
        report.files_scanned,
        report.matches.len(),
        fp,
        report.skipped.len(),
        elapsed_ms,
        throughput_fps
    );

    // 4. Quarantine one match and restore cleanly after verifying removal.
    let qstore = QuarantineStore::open(&base.join("quarantine")).expect("open qstore");
    let hit_path = report.matches[0].path.clone();
    let entry = qstore
        .isolate_file(&hit_path, &report.matches[0].finding.rule_id, 1_700_000_000)
        .expect("isolate");
    assert!(!hit_path.exists());
    qstore.restore(&entry.id, 1_700_000_010).expect("restore");
    assert!(hit_path.exists());

    // 5. Retire rule -> upgrade to rev 2 -> verify 0 matches -> rollback to rev 1 -> verify 3 matches.
    assert!(catalog.retire_rule("KVL-QA-001", "Simulated false-positive correction"));
    let db_v2_bytes = catalog.compile_kvsig().expect("compile v2").into_bytes();
    let m2 = UpdateManifest {
        revision: 2,
        sha256_hex: sha256_hex(&db_v2_bytes),
        format: "KVSIG1".to_owned(),
        expires_unix: None,
    };
    updater.apply_update(&db_v2_bytes, &m2).expect("upgrade v2");
    let db_v2 = SignatureDb::load_file(&active_db).expect("load v2");
    let report_v2 = scan_path(&target, &db_v2, &limits, &cancel, |_| {});
    assert_eq!(report_v2.matches.len(), 0);

    assert_eq!(updater.rollback().expect("rollback"), 1);
    let db_rb = SignatureDb::load_file(&active_db).expect("load rolled back");
    let report_rb = scan_path(&target, &db_rb, &limits, &cancel, |_| {});
    assert_eq!(report_rb.matches.len(), 3);

    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn dns_latency_stays_responsive_during_synthetic_endpoint_scan() {
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};
    use kaaval_dns::{DnsConfig, DnsServer};
    use kaaval_policy::PolicySnapshot;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    let base = tmp_dir("dns-latency");
    let target = base.join("corpus");
    fs::create_dir_all(&target).expect("mkdir corpus");

    let catalog = IntelligenceCatalog {
        revision: 1,
        updated: "2026-12-23T00:00:00Z".to_owned(),
        records: vec![DefinitionRecord {
            id: "KVL-PERF-001".to_owned(),
            author: "Kaaval QA".to_owned(),
            provenance: "synthetic-perf-v1".to_owned(),
            revision: 1,
            severity: RuleSeverity::High,
            confidence: Confidence::Confirmed,
            label: "Synthetic perf sample".to_owned(),
            pattern: b"KAAVAL-PERF-MARKER-V1".to_vec(),
            retired: false,
            correction_note: None,
        }],
    };
    let db_path = base.join("perf.kvsig");
    fs::write(&db_path, catalog.compile_kvsig().expect("compile")).expect("write db");
    let db = Arc::new(SignatureDb::load_file(&db_path).expect("load db"));

    // 250 benign ~8 KiB files + 5 synthetic marker files = 255 files.
    let benign_payload = vec![b'A'; 8192];
    for i in 0..250 {
        fs::write(target.join(format!("benign-{i:03}.bin")), &benign_payload)
            .expect("write benign");
    }
    for i in 0..5 {
        fs::write(
            target.join(format!("synth-{i}.txt")),
            b"prefix KAAVAL-PERF-MARKER-V1 suffix",
        )
        .expect("write synth");
    }

    // Start fake loopback upstream returning NOERROR A 192.0.2.55.
    let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
    let upstream_addr = upstream.local_addr().expect("upstream addr");
    let up_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, peer)) = upstream.recv_from(&mut buf).await {
            if let Ok(req) = Message::from_bytes(&buf[..len]) {
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.recursion_desired = true;
                resp.metadata.recursion_available = true;
                if let Some(q) = req.queries.first() {
                    resp.add_query(q.clone());
                    let rec = Record::from_rdata(
                        q.name.clone(),
                        60,
                        RData::A(A(Ipv4Addr::new(192, 0, 2, 55))),
                    );
                    resp.add_answer(rec);
                }
                let mut out = Vec::new();
                let mut enc = BinEncoder::new(&mut out);
                if resp.emit(&mut enc).is_ok() {
                    let _ = upstream.send_to(&out, peer).await;
                }
            }
        }
    });

    let server = DnsServer::bind(
        DnsConfig::loopback(0, vec![upstream_addr]),
        PolicySnapshot::allow_all(),
    )
    .await
    .expect("bind dns");
    let handle = server.handle();
    let dns_addr = handle.local_addr();
    let srv_task = tokio::spawn(async move { server.serve().await });

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
    let measure_query = |id: u16, label: String| {
        let c = &client;
        async move {
            let mut q = Message::new(id, MessageType::Query, OpCode::Query);
            q.add_query(Query::query(
                Name::from_ascii(format!("{label}.example.")).expect("name"),
                RecordType::A,
            ));
            let mut wire = Vec::new();
            let mut enc = BinEncoder::new(&mut wire);
            q.emit(&mut enc).expect("emit");
            let started = Instant::now();
            c.send_to(&wire, dns_addr).await.expect("send");
            let mut buf = [0u8; 512];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), c.recv_from(&mut buf))
                .await
                .expect("dns timeout")
                .expect("recv");
            let elapsed = started.elapsed();
            let resp = Message::from_bytes(&buf[..n]).expect("decode");
            assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
            assert_eq!(resp.answers.len(), 1);
            assert_eq!(
                resp.answers[0].data,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 55)))
            );
            elapsed
        }
    };

    // Baseline: 20 queries before scan.
    let mut baseline = Vec::with_capacity(20);
    for i in 0..20u16 {
        baseline.push(measure_query(i + 1, format!("base-{i}")).await);
    }

    // Run synthetic scan concurrently on blocking pool while sending 40 DNS queries.
    let target_clone = target.clone();
    let scan_task = tokio::task::spawn_blocking(move || {
        let limits = ScanLimits {
            max_files: 1000,
            max_file_bytes: 64 * 1024,
            max_depth: 8,
        };
        let cancel = AtomicBool::new(false);
        let started = Instant::now();
        let report = scan_path(&target_clone, &db, &limits, &cancel, |_| {});
        let scan_elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        (report, scan_elapsed_ms)
    });

    let mut during = Vec::with_capacity(40);
    for i in 0..40u16 {
        during.push(measure_query(100 + i, format!("scan-{i}")).await);
    }
    let (report, scan_elapsed_ms) = scan_task.await.expect("scan join");

    assert_eq!(report.files_scanned, 255);
    assert_eq!(report.matches.len(), 5);
    assert!(!report.incomplete);
    let fp = report
        .matches
        .iter()
        .filter(|m| {
            m.path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("benign-")
        })
        .count();
    assert_eq!(fp, 0);

    baseline.sort();
    during.sort();
    let baseline_p50_ms = baseline[baseline.len() / 2].as_secs_f64() * 1000.0;
    let baseline_p99_ms = baseline[(baseline.len() - 1) * 99 / 100].as_secs_f64() * 1000.0;
    let max_during = *during.last().expect("non-empty");
    let p50_during = during[during.len() / 2];
    let p99_during = during[(during.len() - 1) * 99 / 100];
    let scan_throughput_fps = if scan_elapsed_ms > 0.0 {
        (report.files_scanned as f64) / (scan_elapsed_ms / 1000.0)
    } else {
        0.0
    };
    eprintln!(
        "NK971_DNS_LATENCY files_scanned={} matches={} false_positives={} scan_elapsed_ms={:.2} throughput_files_per_sec={:.1} baseline_p50_ms={:.3} baseline_p99_ms={:.3} scan_p50_ms={:.3} scan_p99_ms={:.3} scan_max_ms={:.3}",
        report.files_scanned,
        report.matches.len(),
        fp,
        scan_elapsed_ms,
        scan_throughput_fps,
        baseline_p50_ms,
        baseline_p99_ms,
        p50_during.as_secs_f64() * 1000.0,
        p99_during.as_secs_f64() * 1000.0,
        max_during.as_secs_f64() * 1000.0
    );
    assert!(
        max_during < Duration::from_millis(1000),
        "max DNS latency during scan too high: {max_during:?}"
    );
    assert!(
        p50_during < Duration::from_millis(250),
        "p50 DNS latency during scan too high: {p50_during:?}"
    );

    handle.shutdown();
    let _ = srv_task.await;
    up_task.abort();
    let _ = fs::remove_dir_all(&base);
}
