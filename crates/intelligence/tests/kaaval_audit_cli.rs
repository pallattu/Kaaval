//! Offline integration tests for the `kaaval-audit` CLI (`NK-1059`).

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use kaaval_intelligence::audit::{AdvisoryKind, AdvisorySeverity};
use kaaval_intelligence::feed_bundle::{
    serialize_radar_advisories_tsv, write_local_cache, AdvisoryStatus, FeedManifest,
    FeedSourceStatus, RadarAdvisory, FEED_BUNDLE_FORMAT, FEED_SCHEMA_VERSION,
};
use kaaval_intelligence::symbol_index::{
    ReachabilityGranularity, SymbolIndex, SymbolMapping, SymbolMappingSource,
};
use kaaval_signatures::sha256_hex;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_dir(label: &str) -> PathBuf {
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("kaaval-audit-cli-{label}-{nanos}-{seq}"));
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn write_feed(dir: &std::path::Path, advisories: Vec<RadarAdvisory>) {
    let tsv = serialize_radar_advisories_tsv(&advisories);
    let sha = sha256_hex(tsv.as_bytes());
    let manifest = FeedManifest {
        bundle_format: FEED_BUNDLE_FORMAT.to_owned(),
        schema_version: FEED_SCHEMA_VERSION.to_owned(),
        catalog_mode: "synthetic".to_owned(),
        generated_at_unix: 1_766_000_000,
        stale_after_secs: 86_400,
        expires_at_unix: Some(1_767_000_000),
        advisory_file: "advisories.tsv".to_owned(),
        advisory_count: advisories.len(),
        advisories_sha256: sha,
        sources: vec![FeedSourceStatus {
            id: "osv".to_owned(),
            name: "OSV synthetic".to_owned(),
            status: "ok".to_owned(),
            last_refresh: "2026-12-18T00:00:00Z".to_owned(),
        }],
    };
    write_local_cache(dir, &manifest, &tsv).expect("write cache");
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kaaval-audit")
}

#[test]
fn exits_zero_for_unreachable_and_dev_only_and_writes_openvex_and_summary() {
    let root = unique_dir("pass");
    let feed = root.join("feed");
    let proj = root.join("project");
    let vex_out = root.join("out.openvex.json");
    let summary_out = root.join("summary.md");
    fs::create_dir_all(proj.join("src")).expect("src dir");

    write_feed(
        &feed,
        vec![
            RadarAdvisory {
                id: "CVE-2026-5001".to_owned(),
                aliases: vec![],
                kind: AdvisoryKind::Vulnerability,
                severity: AdvisorySeverity::High,
                ecosystem: "npm".to_owned(),
                package: "safe-lib".to_owned(),
                affected_versions: vec!["1.0.0".to_owned()],
                fixed_version: Some("1.0.1".to_owned()),
                kev: false,
                kev_date_added: None,
                epss_score: Some(0.12),
                epss_percentile: Some(0.5),
                epss_date: Some("2026-12-18".to_owned()),
                sources: vec!["osv".to_owned()],
                status: AdvisoryStatus::Active,
                summary: "Issue in unused helper".to_owned(),
            },
            RadarAdvisory {
                id: "CVE-2026-5002".to_owned(),
                aliases: vec![],
                kind: AdvisoryKind::Vulnerability,
                severity: AdvisorySeverity::Critical,
                ecosystem: "npm".to_owned(),
                package: "dev-linter".to_owned(),
                affected_versions: vec!["2.0.0".to_owned()],
                fixed_version: Some("2.0.1".to_owned()),
                kev: false,
                kev_date_added: None,
                epss_score: None,
                epss_percentile: None,
                epss_date: None,
                sources: vec!["osv".to_owned()],
                status: AdvisoryStatus::Active,
                summary: "Dev-only tool flaw".to_owned(),
            },
        ],
    );

    let symbols = SymbolIndex::new(
        1_766_000_000,
        vec![SymbolMapping {
            advisory_id: "CVE-2026-5001".to_owned(),
            ecosystem: "npm".to_owned(),
            package: "safe-lib".to_owned(),
            granularity: ReachabilityGranularity::FunctionSymbol,
            module_path: "safe-lib".to_owned(),
            symbols: vec!["unsafeEval".to_owned()],
            source: SymbolMappingSource::OsvImports,
        }],
    );
    let sym_path = root.join("symbols.kvsim");
    symbols.write_verified(&sym_path).expect("write symbols");

    fs::write(
        proj.join("package.json"),
        r#"{"name":"demo","main":"src/index.js","dependencies":{"safe-lib":"1.0.0"},"devDependencies":{"dev-linter":"2.0.0"}}"#,
    )
    .expect("package.json");
    fs::write(
        proj.join("package-lock.json"),
        r#"{
          "name": "demo",
          "lockfileVersion": 3,
          "packages": {
            "": {"name": "demo", "dependencies": {"safe-lib": "1.0.0"}, "devDependencies": {"dev-linter": "2.0.0"}},
            "node_modules/safe-lib": {"version": "1.0.0"},
            "node_modules/dev-linter": {"version": "2.0.0", "dev": true}
          }
        }"#,
    )
    .expect("package-lock");
    fs::write(
        proj.join("src/index.js"),
        "import { formatText } from 'safe-lib';\nconsole.log(formatText('ok'));\n",
    )
    .expect("index.js");

    let output = Command::new(cli_bin())
        .args([
            "--project",
            proj.to_str().unwrap(),
            "--feed",
            feed.to_str().unwrap(),
            "--symbols",
            sym_path.to_str().unwrap(),
            "--vex-out",
            vex_out.to_str().unwrap(),
            "--summary-out",
            summary_out.to_str().unwrap(),
            "--now-unix",
            "1766003600",
            "--timestamp",
            "2026-12-18T01:00:00Z",
            "--product-id",
            "pkg:npm/demo@1.0.0",
        ])
        .output()
        .expect("run kaaval-audit");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("0 Reachable, 0 Needs Review, 2 Unreachable"),
        "unexpected stdout: {stdout}"
    );

    let vex_raw = fs::read_to_string(&vex_out).expect("read vex");
    assert!(vex_raw.contains("https://openvex.dev/ns/v0.2.0"));
    assert!(vex_raw.contains("\"status\": \"not_affected\""));
    assert!(vex_raw.contains("\"vulnerable_code_not_in_execute_path\""));
    assert!(vex_raw.contains("\"component_not_present\""));
    assert!(vex_raw.contains("pkg:npm/safe-lib@1.0.0"));
    assert!(vex_raw.contains("pkg:npm/dev-linter@2.0.0"));

    let md = fs::read_to_string(&summary_out).expect("read summary");
    assert!(md.contains("0 Reachable, 0 Needs Review, 2 Unreachable"));
    assert!(md.contains("Pass (0 blocking findings)"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn exits_two_for_reachable_high_vulnerability_with_call_chain() {
    let root = unique_dir("reachable");
    let feed = root.join("feed");
    let proj = root.join("project");
    fs::create_dir_all(proj.join("src")).expect("src dir");

    write_feed(
        &feed,
        vec![RadarAdvisory {
            id: "CVE-2026-6001".to_owned(),
            aliases: vec![],
            kind: AdvisoryKind::Vulnerability,
            severity: AdvisorySeverity::High,
            ecosystem: "npm".to_owned(),
            package: "parse-kit".to_owned(),
            affected_versions: vec!["3.1.0".to_owned()],
            fixed_version: Some("3.1.1".to_owned()),
            kev: false,
            kev_date_added: None,
            epss_score: None,
            epss_percentile: None,
            epss_date: None,
            sources: vec!["osv".to_owned()],
            status: AdvisoryStatus::Active,
            summary: "Prototype issue in parseUnsafe".to_owned(),
        }],
    );

    let symbols = SymbolIndex::new(
        1_766_000_000,
        vec![SymbolMapping {
            advisory_id: "CVE-2026-6001".to_owned(),
            ecosystem: "npm".to_owned(),
            package: "parse-kit".to_owned(),
            granularity: ReachabilityGranularity::FunctionSymbol,
            module_path: "parse-kit".to_owned(),
            symbols: vec!["parseUnsafe".to_owned()],
            source: SymbolMappingSource::OsvImports,
        }],
    );
    let sym_path = root.join("symbols.kvsim");
    symbols.write_verified(&sym_path).expect("write symbols");

    fs::write(
        proj.join("package.json"),
        r#"{"name":"app","main":"src/index.js","dependencies":{"parse-kit":"3.1.0"}}"#,
    )
    .expect("package.json");
    fs::write(
        proj.join("package-lock.json"),
        r#"{
          "name": "app",
          "lockfileVersion": 3,
          "packages": {
            "": {"name": "app", "dependencies": {"parse-kit": "3.1.0"}},
            "node_modules/parse-kit": {"version": "3.1.0"}
          }
        }"#,
    )
    .expect("package-lock");
    fs::write(
        proj.join("src/index.js"),
        "import { parseUnsafe } from 'parse-kit';\nexport const out = parseUnsafe('{}');\n",
    )
    .expect("index.js");

    let output = Command::new(cli_bin())
        .args([
            "--project",
            proj.to_str().unwrap(),
            "--feed",
            feed.to_str().unwrap(),
            "--symbols",
            sym_path.to_str().unwrap(),
            "--now-unix",
            "1766003600",
            "--json",
        ])
        .output()
        .expect("run kaaval-audit");

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"blocking_count\": 1"), "stdout: {stdout}");
    assert!(stdout.contains("\"reachability\": \"reachable\""));
    assert!(stdout.contains("src/index.js:2 (parse-kit.parseUnsafe)"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn exits_two_for_unimported_dev_only_malicious_package() {
    let root = unique_dir("malicious");
    let feed = root.join("feed");
    let proj = root.join("project");
    fs::create_dir_all(proj.join("src")).expect("src dir");

    write_feed(
        &feed,
        vec![RadarAdvisory {
            id: "MAL-2026-7777".to_owned(),
            aliases: vec![],
            kind: AdvisoryKind::MaliciousPackage,
            severity: AdvisorySeverity::Critical,
            ecosystem: "npm".to_owned(),
            package: "evil-dev-tool".to_owned(),
            affected_versions: vec!["*".to_owned()],
            fixed_version: None,
            kev: false,
            kev_date_added: None,
            epss_score: None,
            epss_percentile: None,
            epss_date: None,
            sources: vec!["openssf-mal".to_owned()],
            status: AdvisoryStatus::Active,
            summary: "Malicious install hook".to_owned(),
        }],
    );

    fs::write(
        proj.join("package.json"),
        r#"{"name":"app","main":"src/index.js","devDependencies":{"evil-dev-tool":"0.1.0"}}"#,
    )
    .expect("package.json");
    fs::write(
        proj.join("package-lock.json"),
        r#"{
          "name": "app",
          "lockfileVersion": 3,
          "packages": {
            "": {"name": "app", "devDependencies": {"evil-dev-tool": "0.1.0"}},
            "node_modules/evil-dev-tool": {"version": "0.1.0", "dev": true}
          }
        }"#,
    )
    .expect("package-lock");
    fs::write(proj.join("src/index.js"), "console.log('clean');\n").expect("index.js");

    let output = Command::new(cli_bin())
        .args([
            "--project",
            proj.to_str().unwrap(),
            "--feed",
            feed.to_str().unwrap(),
            "--now-unix",
            "1766003600",
        ])
        .output()
        .expect("run kaaval-audit");

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("MAL-2026-7777"), "stdout: {stdout}");
    assert!(stdout.contains("MALICIOUS (dev_only scope)"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn exits_one_on_tampered_feed_cache() {
    let root = unique_dir("tampered");
    let feed = root.join("feed");
    let proj = root.join("project");
    fs::create_dir_all(&proj).expect("proj dir");

    write_feed(
        &feed,
        vec![RadarAdvisory {
            id: "CVE-2026-8001".to_owned(),
            aliases: vec![],
            kind: AdvisoryKind::Vulnerability,
            severity: AdvisorySeverity::Low,
            ecosystem: "npm".to_owned(),
            package: "tiny".to_owned(),
            affected_versions: vec!["0.1.0".to_owned()],
            fixed_version: None,
            kev: false,
            kev_date_added: None,
            epss_score: None,
            epss_percentile: None,
            epss_date: None,
            sources: vec!["osv".to_owned()],
            status: AdvisoryStatus::Active,
            summary: "Minor issue".to_owned(),
        }],
    );

    let tsv_path = feed.join("advisories.tsv");
    let mut raw = fs::read_to_string(&tsv_path).expect("read tsv");
    raw.push_str("# tampered\n");
    fs::write(&tsv_path, raw).expect("write tampered tsv");

    let output = Command::new(cli_bin())
        .args([
            "--project",
            proj.to_str().unwrap(),
            "--feed",
            feed.to_str().unwrap(),
            "--now-unix",
            "1766003600",
        ])
        .output()
        .expect("run kaaval-audit");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("integrity check failed"),
        "unexpected stderr: {stderr}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn prints_minimal_upgrade_plan_with_upgrades_flag() {
    let root = unique_dir("upgrades");
    let feed = root.join("feed");
    let proj = root.join("project");
    fs::create_dir_all(proj.join("src")).expect("src dir");

    write_feed(
        &feed,
        vec![RadarAdvisory {
            id: "CVE-2026-9100".to_owned(),
            aliases: vec![],
            kind: AdvisoryKind::Vulnerability,
            severity: AdvisorySeverity::High,
            ecosystem: "npm".to_owned(),
            package: "parse-kit".to_owned(),
            affected_versions: vec!["1.2.0".to_owned()],
            fixed_version: Some("1.2.1".to_owned()),
            kev: false,
            kev_date_added: None,
            epss_score: None,
            epss_percentile: None,
            epss_date: None,
            sources: vec!["osv".to_owned()],
            status: AdvisoryStatus::Active,
            summary: "Fix available in 1.2.1".to_owned(),
        }],
    );

    fs::write(
        proj.join("package.json"),
        r#"{"name":"app","main":"src/index.js","dependencies":{"parse-kit":"1.2.0"}}"#,
    )
    .expect("package.json");
    fs::write(
        proj.join("package-lock.json"),
        r#"{
          "name": "app",
          "lockfileVersion": 3,
          "packages": {
            "": {"name": "app", "dependencies": {"parse-kit": "1.2.0"}},
            "node_modules/parse-kit": {"version": "1.2.0"}
          }
        }"#,
    )
    .expect("package-lock");
    fs::write(
        proj.join("src/index.js"),
        "import { parse } from 'parse-kit';\nconsole.log(parse('{}'));\n",
    )
    .expect("index.js");

    let output = Command::new(cli_bin())
        .args([
            "--project",
            proj.to_str().unwrap(),
            "--feed",
            feed.to_str().unwrap(),
            "--now-unix",
            "1766003600",
            "--upgrades",
        ])
        .output()
        .expect("run kaaval-audit --upgrades");

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Upgrade plan (1 item(s))"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("parse-kit@1.2.0 -> 1.2.1 (patch)"),
        "stdout: {stdout}"
    );

    let _ = fs::remove_dir_all(&root);
}
