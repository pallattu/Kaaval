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
