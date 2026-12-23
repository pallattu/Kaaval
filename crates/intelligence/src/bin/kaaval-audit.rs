//! Offline supply-chain and reachability-gated audit CLI (`NK-1059`).
//!
//! Runs strictly offline against a verified `kaaval-audit-feed-v1` cache
//! directory and optional `KVSIM1` symbol index. Never uploads source code
//! or contacts the network.
//!
//! Exit codes:
//! - `0`: no blocking findings
//! - `1`: CLI usage, IO, parse, or cache integrity error
//! - `2`: blocking findings (reachable high/critical, CISA KEV, or confirmed
//!   malicious package in any scope)

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use kaaval_intelligence::audit::{AdvisorySeverity, MAX_AUDIT_FILE_BYTES};
use kaaval_intelligence::dep_context::{
    correlate_scoped_inventory, parse_cargo_lock_scoped, parse_package_lock_scoped,
    parse_pnpm_lock_scoped, parse_requirements_scoped, parse_uv_lock_scoped,
    parse_yarn_lock_scoped, ScopedPackage,
};
use kaaval_intelligence::feed_bundle::{load_local_cache, FeedFreshness};
use kaaval_intelligence::openvex::{generate_openvex, OpenVexOptions};
use kaaval_intelligence::reachability::{
    analyze_js_ts_reachability, ReachabilityReport, ReachabilityStatus,
};
use kaaval_intelligence::reachability_multi::{
    analyze_python_reachability, analyze_rust_reachability,
};
use kaaval_intelligence::symbol_index::SymbolIndex;
use kaaval_intelligence::triage::{prioritize_findings, PrioritizedFinding, TriageReport};
use kaaval_intelligence::upgrade::{build_upgrade_plans, render_upgrade_plans_text};

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
];
const MAX_LOCKFILE_DEPTH: usize = 6;
const MAX_LOCKFILES: usize = 64;

#[derive(Debug)]
struct CliOptions {
    project_dir: PathBuf,
    feed_dir: PathBuf,
    symbols_path: Option<PathBuf>,
    vex_out: Option<PathBuf>,
    vex_all: bool,
    summary_out: Option<PathBuf>,
    product_id: Option<String>,
    author: String,
    now_unix: Option<i64>,
    timestamp: Option<String>,
    json: bool,
    upgrades: bool,
}

fn print_usage() {
    eprintln!(
        "Usage: kaaval-audit --feed <cache_dir> [options]\n\
         \n\
         Options:\n\
           --project <dir>        Project directory to analyze (default: .)\n\
           --feed <cache_dir>     Local kaaval-audit-feed-v1 cache directory (required)\n\
           --symbols <file.kvsim> Optional offline KVSIM1 symbol index\n\
           --vex-out <path>       Write OpenVEX v0.2.0 JSON document to <path>\n\
           --vex-all              Include affected/under_investigation statements in OpenVEX\n\
           --summary-out <path>   Write Markdown PR summary to <path>\n\
           --product-id <purl>    Product identifier for OpenVEX output\n\
           --author <name>        Author name for OpenVEX output (default: kaaval-audit)\n\
           --now-unix <i64>       Explicit Unix timestamp for feed freshness evaluation\n\
           --timestamp <rfc3339>  Explicit RFC 3339 timestamp for OpenVEX output\n\
           --upgrades             Print minimal safe upgrade and override recommendations\n\
           --json                 Print structured JSON report to stdout\n\
           -h, --help             Show this help message\n\
           --version              Show version information\n\
         \n\
         Exit codes:\n\
           0  No blocking findings\n\
           1  Usage, IO, parse, or cache integrity error\n\
           2  Blocking findings (reachable high/critical, KEV, or malicious package)"
    );
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Option<CliOptions>, String> {
    let mut project_dir = PathBuf::from(".");
    let mut feed_dir: Option<PathBuf> = None;
    let mut symbols_path: Option<PathBuf> = None;
    let mut vex_out: Option<PathBuf> = None;
    let mut vex_all = false;
    let mut summary_out: Option<PathBuf> = None;
    let mut product_id: Option<String> = None;
    let mut author = "kaaval-audit".to_owned();
    let mut now_unix: Option<i64> = None;
    let mut timestamp: Option<String> = None;
    let mut json = false;
    let mut upgrades = false;

    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--version" => {
                println!("kaaval-audit {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--project" => {
                let v = it
                    .next()
                    .ok_or_else(|| "missing value for --project".to_owned())?;
                project_dir = PathBuf::from(v);
            }
            "--feed" => {
                let v = it
                    .next()
                    .ok_or_else(|| "missing value for --feed".to_owned())?;
                feed_dir = Some(PathBuf::from(v));
            }
            "--symbols" => {
                let v = it
                    .next()
                    .ok_or_else(|| "missing value for --symbols".to_owned())?;
                symbols_path = Some(PathBuf::from(v));
            }
            "--vex-out" => {
                let v = it
                    .next()
                    .ok_or_else(|| "missing value for --vex-out".to_owned())?;
                vex_out = Some(PathBuf::from(v));
            }
            "--vex-all" => {
                vex_all = true;
            }
            "--summary-out" => {
                let v = it
                    .next()
                    .ok_or_else(|| "missing value for --summary-out".to_owned())?;
                summary_out = Some(PathBuf::from(v));
            }
            "--product-id" => {
                let v = it
                    .next()
                    .ok_or_else(|| "missing value for --product-id".to_owned())?;
                product_id = Some(v);
            }
            "--author" => {
                let v = it
                    .next()
                    .ok_or_else(|| "missing value for --author".to_owned())?;
                author = v;
            }
            "--now-unix" => {
                let v = it
                    .next()
                    .ok_or_else(|| "missing value for --now-unix".to_owned())?;
                let parsed = v
                    .parse::<i64>()
                    .map_err(|_| format!("invalid integer for --now-unix: '{v}'"))?;
                now_unix = Some(parsed);
            }
            "--timestamp" => {
                let v = it
                    .next()
                    .ok_or_else(|| "missing value for --timestamp".to_owned())?;
                timestamp = Some(v);
            }
            "--upgrades" => {
                upgrades = true;
            }
            "--json" => {
                json = true;
            }
            other => {
                return Err(format!("unknown argument '{other}' (try --help)"));
            }
        }
    }

    let feed_dir = feed_dir.ok_or_else(|| "missing required flag --feed <cache_dir>".to_owned())?;
    Ok(Some(CliOptions {
        project_dir,
        feed_dir,
        symbols_path,
        vex_out,
        vex_all,
        summary_out,
        product_id,
        author,
        now_unix,
        timestamp,
        json,
        upgrades,
    }))
}

fn read_bounded(path: &Path) -> Result<String, String> {
    let meta =
        fs::metadata(path).map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    if meta.len() > MAX_AUDIT_FILE_BYTES {
        return Err(format!(
            "'{}' exceeds maximum size of {} bytes",
            path.display(),
            MAX_AUDIT_FILE_BYTES
        ));
    }
    let mut file =
        File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let mut buf = String::new();
    file.read_to_string(&mut buf)
        .map_err(|e| format!("failed to read '{}' as UTF-8: {e}", path.display()))?;
    Ok(buf)
}

fn write_text_file(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
        }
    }
    fs::write(path, content.as_bytes())
        .map_err(|e| format!("failed to write '{}': {e}", path.display()))
}

fn unix_to_rfc3339(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days conversion (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn rel_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn is_requirements_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "requirements.txt" || (lower.starts_with("requirements") && lower.ends_with(".txt"))
}

fn is_lockfile_name(name: &str) -> bool {
    matches!(
        name,
        "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" | "uv.lock" | "Cargo.lock"
    ) || is_requirements_file(name)
}

fn collect_lockfiles(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = fs::read_dir(&dir)
            .map_err(|e| format!("failed to read directory '{}': {e}", dir.display()))?;
        let mut children: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
        children.sort();
        for path in children {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if path.is_dir() {
                if depth < MAX_LOCKFILE_DEPTH && !SKIP_DIRS.contains(&name) {
                    stack.push((path, depth + 1));
                }
            } else if path.is_file() && is_lockfile_name(name) {
                found.push(path);
                if found.len() >= MAX_LOCKFILES {
                    return Ok(found);
                }
            }
        }
    }
    found.sort();
    Ok(found)
}

fn read_optional_sibling(lockfile: &Path, sibling_name: &str) -> Option<String> {
    let parent = lockfile.parent()?;
    let sib = parent.join(sibling_name);
    if sib.is_file() {
        read_bounded(&sib).ok()
    } else {
        None
    }
}

fn parse_project_packages(
    project_root: &Path,
) -> Result<(Vec<ScopedPackage>, Vec<String>), String> {
    let lockfiles = collect_lockfiles(project_root)?;
    let mut packages = Vec::new();
    let mut sources = Vec::new();

    for path in lockfiles {
        let rel = rel_display(project_root, &path);
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let content = read_bounded(&path)?;
        let parsed = match name {
            "package-lock.json" => {
                let manifest = read_optional_sibling(&path, "package.json");
                parse_package_lock_scoped(&content, manifest.as_deref(), &rel)
            }
            "pnpm-lock.yaml" => parse_pnpm_lock_scoped(&content, &rel),
            "yarn.lock" => {
                let manifest = read_optional_sibling(&path, "package.json");
                parse_yarn_lock_scoped(&content, manifest.as_deref(), &rel)
            }
            "uv.lock" => {
                let manifest = read_optional_sibling(&path, "pyproject.toml");
                parse_uv_lock_scoped(&content, manifest.as_deref(), &rel)
            }
            "Cargo.lock" => {
                let manifest = read_optional_sibling(&path, "Cargo.toml");
                parse_cargo_lock_scoped(&content, manifest.as_deref(), &rel)
            }
            other if is_requirements_file(other) => parse_requirements_scoped(&content, &rel),
            _ => Vec::new(),
        };
        sources.push(rel);
        packages.extend(parsed);
    }

    Ok((packages, sources))
}

fn is_blocking_finding(f: &PrioritizedFinding) -> bool {
    f.malicious.confirmed_malicious
        || f.exploitation.kev_confirmed
        || (f.reachability == ReachabilityStatus::Reachable
            && matches!(
                f.severity,
                AdvisorySeverity::High | AdvisorySeverity::Critical
            ))
}

fn freshness_label(freshness: FeedFreshness) -> String {
    match freshness {
        FeedFreshness::Fresh => "fresh".to_owned(),
        FeedFreshness::Stale { age_secs } => format!("stale ({age_secs}s old)"),
        FeedFreshness::Expired { expired_by_secs } => {
            format!("expired ({expired_by_secs}s past expiry)")
        }
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn render_json_report(
    report: &TriageReport,
    reach: &ReachabilityReport,
    freshness: FeedFreshness,
    lockfiles: &[String],
    blocking_count: usize,
    exit_code: u8,
) -> String {
    let mut out = String::from("{\n");
    let _ = writeln!(
        out,
        "  \"summary\": \"{}\",",
        json_escape(&report.render_pr_summary_line())
    );
    let _ = writeln!(out, "  \"reachable_count\": {},", report.reachable_count);
    let _ = writeln!(
        out,
        "  \"potentially_reachable_count\": {},",
        report.potentially_reachable_count
    );
    let _ = writeln!(
        out,
        "  \"not_reachable_count\": {},",
        report.not_reachable_count
    );
    let _ = writeln!(out, "  \"malicious_count\": {},", report.malicious_count);
    let _ = writeln!(out, "  \"kev_count\": {},", report.kev_count);
    let _ = writeln!(out, "  \"blocking_count\": {blocking_count},");
    let _ = writeln!(out, "  \"exit_code\": {exit_code},");
    let _ = writeln!(
        out,
        "  \"feed_freshness\": \"{}\",",
        json_escape(&freshness_label(freshness))
    );
    let _ = writeln!(out, "  \"files_analyzed\": {},", reach.files_analyzed);

    out.push_str("  \"lockfiles\": [");
    for (i, lf) in lockfiles.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "\"{}\"", json_escape(lf));
    }
    out.push_str("],\n");

    out.push_str("  \"entrypoints\": [");
    for (i, ep) in reach.entrypoints.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "\"{}\"", json_escape(ep));
    }
    out.push_str("],\n");

    out.push_str("  \"findings\": [");
    if !report.findings.is_empty() {
        out.push('\n');
    }
    for (i, f) in report.findings.iter().enumerate() {
        let ver_json = match &f.version {
            Some(v) => format!("\"{}\"", json_escape(v)),
            None => "null".to_owned(),
        };
        let fix_json = match &f.fixed_version {
            Some(v) => format!("\"{}\"", json_escape(v)),
            None => "null".to_owned(),
        };
        let epss_json = match f.exploitation.epss_score {
            Some(s) if s.is_finite() => format!("{s:.6}"),
            _ => "null".to_owned(),
        };
        let epss_date_json = match &f.exploitation.epss_date {
            Some(d) => format!("\"{}\"", json_escape(d)),
            None => "null".to_owned(),
        };
        out.push_str("    {\n");
        let _ = writeln!(
            out,
            "      \"advisory_id\": \"{}\",",
            json_escape(&f.advisory_id)
        );
        let _ = writeln!(
            out,
            "      \"ecosystem\": \"{}\",",
            json_escape(&f.ecosystem)
        );
        let _ = writeln!(out, "      \"package\": \"{}\",", json_escape(&f.package));
        let _ = writeln!(out, "      \"version\": {ver_json},");
        let _ = writeln!(out, "      \"fixed_version\": {fix_json},");
        let _ = writeln!(out, "      \"severity\": \"{}\",", f.severity.as_str());
        let _ = writeln!(out, "      \"urgency\": \"{}\",", f.urgency.as_str());
        let _ = writeln!(
            out,
            "      \"reachability\": \"{}\",",
            f.reachability.as_str()
        );
        let _ = writeln!(
            out,
            "      \"granularity\": \"{}\",",
            f.granularity.as_str()
        );
        let _ = writeln!(out, "      \"blocking\": {},", is_blocking_finding(f));
        let _ = writeln!(
            out,
            "      \"kev_confirmed\": {},",
            f.exploitation.kev_confirmed
        );
        let _ = writeln!(out, "      \"epss_score\": {epss_json},");
        let _ = writeln!(out, "      \"epss_date\": {epss_date_json},");
        let _ = writeln!(
            out,
            "      \"confirmed_malicious\": {},",
            f.malicious.confirmed_malicious
        );
        let _ = writeln!(out, "      \"scope\": \"{}\",", f.malicious.scope.as_str());
        let _ = writeln!(
            out,
            "      \"call_chain\": \"{}\",",
            json_escape(&f.formatted_chain)
        );
        let _ = writeln!(
            out,
            "      \"reason\": \"{}\",",
            json_escape(&f.urgency_reason)
        );
        let _ = writeln!(
            out,
            "      \"remediation\": \"{}\"",
            json_escape(&f.remediation)
        );
        let comma = if i + 1 < report.findings.len() {
            ","
        } else {
            ""
        };
        let _ = writeln!(out, "    }}{comma}");
    }
    if report.findings.is_empty() {
        out.push_str("]\n");
    } else {
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
    out
}

fn render_markdown_summary(
    report: &TriageReport,
    freshness: FeedFreshness,
    lockfiles: &[String],
    blocking_count: usize,
) -> String {
    let status_line = if blocking_count > 0 {
        format!("**Result:** Blocked ({blocking_count} blocking finding(s))")
    } else {
        "**Result:** Pass (0 blocking findings)".to_owned()
    };
    let mut out = format!(
        "## Kaaval Supply Chain Audit\n\n\
         **{}**\n\n\
         {status_line} | Feed: `{}` | Malicious: {} | KEV: {} | Lockfiles: {}\n\n",
        report.render_pr_summary_line(),
        freshness_label(freshness),
        report.malicious_count,
        report.kev_count,
        lockfiles.len()
    );

    if report.findings.is_empty() {
        out.push_str("No matching advisories found against the local offline feed.\n");
        return out;
    }

    out.push_str(
        "| Urgency | Advisory | Package | Scope | Reachability | Signals | Evidence / Action |\n\
         | --- | --- | --- | --- | --- | --- | --- |\n",
    );
    for f in &report.findings {
        let ver = f.version.as_deref().unwrap_or("unpinned");
        let mut signals = Vec::new();
        if f.malicious.confirmed_malicious {
            signals.push("MAL".to_owned());
        }
        if f.exploitation.kev_confirmed {
            signals.push("KEV".to_owned());
        }
        if let Some(score) = f.exploitation.epss_score {
            let label = match &f.exploitation.epss_date {
                Some(d) => format!("EPSS {:.1}% ({d})", score * 100.0),
                None => format!("EPSS {:.1}%", score * 100.0),
            };
            signals.push(label);
        }
        let sig_cell = if signals.is_empty() {
            "-".to_owned()
        } else {
            signals.join(", ")
        };
        let evidence = if f.formatted_chain.is_empty() {
            f.remediation.clone()
        } else {
            format!("`{}`<br>{}", f.formatted_chain, f.remediation)
        };
        let _ = writeln!(
            out,
            "| {} | `{}` | `{}@{}` | {} | {} | {} | {} |",
            f.urgency.display_label(),
            f.advisory_id,
            f.package,
            ver,
            f.malicious.scope.as_str(),
            f.reachability.display_label(),
            sig_cell,
            evidence.replace('|', "\\|")
        );
    }
    out
}

fn run(opts: CliOptions) -> Result<ExitCode, String> {
    if !opts.project_dir.is_dir() {
        return Err(format!(
            "project directory '{}' does not exist or is not a directory",
            opts.project_dir.display()
        ));
    }

    let now_unix = match opts.now_unix {
        Some(ts) => ts,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("system clock error: {e}"))?
            .as_secs() as i64,
    };

    let loaded_feed = load_local_cache(&opts.feed_dir, now_unix)?;
    let symbol_index = match &opts.symbols_path {
        Some(p) => SymbolIndex::load_verified(p, None)?,
        None => SymbolIndex::default(),
    };

    let (packages, lockfiles) = parse_project_packages(&opts.project_dir)?;
    let direct_packages: BTreeSet<(String, String)> = packages
        .iter()
        .filter(|p| p.direct)
        .map(|p| {
            (
                p.ecosystem.to_ascii_lowercase(),
                p.name.to_ascii_lowercase(),
            )
        })
        .collect();
    let scoped = correlate_scoped_inventory(&loaded_feed.advisories, &packages);

    // Keep dev-only findings so MAL-* stays Critical and OpenVEX records component_not_present.
    let mut all_scoped = scoped.production_findings;
    all_scoped.extend(scoped.dev_only_findings);

    let js = analyze_js_ts_reachability(&opts.project_dir, &[], &all_scoped, &symbol_index)?;
    let py = analyze_python_reachability(&opts.project_dir, &[], &all_scoped, &symbol_index)?;
    let rs = analyze_rust_reachability(&opts.project_dir, &[], None, &all_scoped, &symbol_index)?;

    let mut entry_set = BTreeSet::new();
    for ep in js
        .entrypoints
        .into_iter()
        .chain(py.entrypoints)
        .chain(rs.entrypoints)
    {
        entry_set.insert(ep);
    }
    let mut merged_findings = js.findings;
    merged_findings.extend(py.findings);
    merged_findings.extend(rs.findings);

    let merged_reach = ReachabilityReport {
        findings: merged_findings,
        files_analyzed: js.files_analyzed + py.files_analyzed + rs.files_analyzed,
        entrypoints: entry_set.into_iter().collect(),
    };

    let triage = prioritize_findings(&all_scoped, &merged_reach, &loaded_feed.advisories);
    let blocking_count = triage
        .findings
        .iter()
        .filter(|f| is_blocking_finding(f))
        .count();
    let exit_code: u8 = if blocking_count > 0 { 2 } else { 0 };

    if let Some(ref vex_path) = opts.vex_out {
        let project_name = opts
            .project_dir
            .canonicalize()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "project".to_owned());
        let product_id = opts
            .product_id
            .clone()
            .unwrap_or_else(|| format!("pkg:generic/{project_name}"));
        let timestamp_rfc3339 = opts
            .timestamp
            .clone()
            .unwrap_or_else(|| unix_to_rfc3339(now_unix));
        let vex_doc = generate_openvex(
            &triage,
            &OpenVexOptions {
                document_id: format!("urn:kaaval:openvex:{project_name}:{now_unix}"),
                author: opts.author.clone(),
                role: "Document Creator".to_owned(),
                product_id,
                timestamp_rfc3339,
                include_all_findings: opts.vex_all,
            },
        )?;
        write_text_file(vex_path, &vex_doc.to_json())?;
    }

    if let Some(ref summary_path) = opts.summary_out {
        let md =
            render_markdown_summary(&triage, loaded_feed.freshness, &lockfiles, blocking_count);
        write_text_file(summary_path, &md)?;
    }

    if opts.json {
        print!(
            "{}",
            render_json_report(
                &triage,
                &merged_reach,
                loaded_feed.freshness,
                &lockfiles,
                blocking_count,
                exit_code
            )
        );
    } else {
        println!("{}", triage.render_text_summary().trim_end());
        println!(
            "Feed: {} | Lockfiles: {} | Files analyzed: {} | Blocking: {}",
            freshness_label(loaded_feed.freshness),
            lockfiles.len(),
            merged_reach.files_analyzed,
            blocking_count
        );
        if opts.upgrades {
            let plans = build_upgrade_plans(&triage, &BTreeMap::new(), &direct_packages);
            print!("{}", render_upgrade_plans_text(&plans));
        }
    }

    Ok(ExitCode::from(exit_code))
}

fn main() -> ExitCode {
    match parse_args(env::args().skip(1)) {
        Ok(Some(opts)) => match run(opts) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("kaaval-audit: error: {err}");
                ExitCode::from(1)
            }
        },
        Ok(None) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("kaaval-audit: {err}");
            ExitCode::from(1)
        }
    }
}
