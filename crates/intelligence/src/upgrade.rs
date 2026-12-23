//! Verified minimal safe upgrade and lockfile patch checks (`NK-1060`).
//!
//! Recommends the smallest non-breaking version bump or lockfile override for
//! reachable advisories, applies candidate edits strictly inside an isolated
//! temporary copy of the project, runs the repository's test command, and
//! reports whether the upgrade builds and passes cleanly without touching the
//! original workspace. Confirmed malicious packages (`MAL-*`) always recommend
//! removal and credential rotation rather than a version bump.
//!
//! Uses only the Rust standard library (`NK-962`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::reachability::ReachabilityStatus;
use crate::triage::{PrioritizedFinding, TriageReport};

const MAX_COPY_FILES: usize = 2_000;
const MAX_COPY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_OUTPUT_TAIL_CHARS: usize = 1_024;
const COPY_SKIP_DIRS: &[&str] = &[".git", "target", ".venv", "__pycache__"];

static ISOLATED_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl SemVer {
    /// Parse a simple `major.minor[.patch][-prerelease]` version string.
    /// Accepts an optional leading `v` or `V`.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().trim_start_matches(['v', 'V', '=', '^', '~']);
        if trimmed.is_empty() {
            return None;
        }
        let no_build = trimmed.split('+').next()?;
        let (core, prerelease) = match no_build.split_once('-') {
            Some((c, pre)) if !pre.is_empty() => (c, Some(pre.to_owned())),
            _ => (no_build, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() < 2 || parts.len() > 3 {
            return None;
        }
        let major = parts[0].parse::<u64>().ok()?;
        let minor = parts[1].parse::<u64>().ok()?;
        let patch = if parts.len() == 3 {
            parts[2].parse::<u64>().ok()?
        } else {
            0
        };
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    /// Return true when upgrading from `self` to `target` is non-breaking
    /// under standard SemVer rules (`0.x` locks minor; `>=1.0` locks major).
    pub fn is_compatible_non_breaking(&self, target: &Self) -> bool {
        if target <= self {
            return false;
        }
        if self.major == 0 {
            target.major == 0 && target.minor == self.minor
        } else {
            target.major == self.major
        }
    }

    pub fn format_canonical(&self) -> String {
        match &self.prerelease {
            Some(pre) => format!("{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => format!("{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                // A release without prerelease tag ranks higher than a prerelease.
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeKind {
    Patch,
    Minor,
    Major,
    LockfileOverride,
    NoneAvailable,
}

impl UpgradeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Minor => "minor",
            Self::Major => "major",
            Self::LockfileOverride => "lockfile_override",
            Self::NoneAvailable => "none_available",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeAction {
    BumpVersion,
    OverrideTransitive,
    RemovePackage,
    ManualReview,
}

impl UpgradeAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BumpVersion => "bump_version",
            Self::OverrideTransitive => "override_transitive",
            Self::RemovePackage => "remove_package",
            Self::ManualReview => "manual_review",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradePlan {
    pub advisory_id: String,
    pub ecosystem: String,
    pub package: String,
    pub current_version: Option<String>,
    pub recommended_version: Option<String>,
    pub upgrade_kind: UpgradeKind,
    pub action: UpgradeAction,
    pub is_breaking: bool,
    pub fallback_major_version: Option<String>,
    pub patch_hint: String,
    pub reason: String,
}

fn format_patch_hint(
    ecosystem: &str,
    package: &str,
    target_version: &str,
    is_direct: bool,
) -> String {
    let eco = ecosystem.to_ascii_lowercase();
    match eco.as_str() {
        "npm" => {
            if is_direct {
                format!("package.json: \"{package}\": \"{target_version}\"")
            } else {
                format!(
                    "package.json overrides: \"overrides\": {{ \"{package}\": \"{target_version}\" }}"
                )
            }
        }
        "pypi" => format!("requirements.txt: {package}=={target_version}"),
        "crates.io" | "cargo" => {
            if is_direct {
                format!("Cargo.toml: {package} = \"={target_version}\"")
            } else {
                format!("cargo update -p {package} --precise {target_version}")
            }
        }
        _ => format!("Pin {package} to {target_version}"),
    }
}

fn classify_bump(current: &SemVer, target: &SemVer, is_direct: bool) -> (UpgradeKind, bool) {
    if !is_direct {
        return (
            UpgradeKind::LockfileOverride,
            !current.is_compatible_non_breaking(target),
        );
    }
    if target.major != current.major {
        (UpgradeKind::Major, true)
    } else if current.major == 0 && target.minor != current.minor {
        (UpgradeKind::Minor, true)
    } else if target.minor != current.minor {
        (UpgradeKind::Minor, false)
    } else {
        (UpgradeKind::Patch, false)
    }
}

/// Build the minimal safe upgrade plan for a single prioritized finding.
pub fn build_upgrade_plan(
    finding: &PrioritizedFinding,
    extra_fixed_versions: &[String],
    is_direct: bool,
) -> UpgradePlan {
    if finding.malicious.confirmed_malicious {
        return UpgradePlan {
            advisory_id: finding.advisory_id.clone(),
            ecosystem: finding.ecosystem.clone(),
            package: finding.package.clone(),
            current_version: finding.version.clone(),
            recommended_version: None,
            upgrade_kind: UpgradeKind::NoneAvailable,
            action: UpgradeAction::RemovePackage,
            is_breaking: false,
            fallback_major_version: None,
            patch_hint: format!("Remove {} and rotate exposed credentials", finding.package),
            reason: "Confirmed malicious package cannot be remediated by a version bump."
                .to_owned(),
        };
    }

    let mut raw_candidates: BTreeSet<String> = BTreeSet::new();
    if let Some(ref fixed) = finding.fixed_version {
        let trimmed = fixed.trim();
        if !trimmed.is_empty() {
            raw_candidates.insert(trimmed.to_owned());
        }
    }
    for v in extra_fixed_versions {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            raw_candidates.insert(trimmed.to_owned());
        }
    }

    if raw_candidates.is_empty() {
        return UpgradePlan {
            advisory_id: finding.advisory_id.clone(),
            ecosystem: finding.ecosystem.clone(),
            package: finding.package.clone(),
            current_version: finding.version.clone(),
            recommended_version: None,
            upgrade_kind: UpgradeKind::NoneAvailable,
            action: UpgradeAction::ManualReview,
            is_breaking: false,
            fallback_major_version: None,
            patch_hint: format!("No fixed version published for {}", finding.advisory_id),
            reason: "Review vendor guidance or apply interim mitigation.".to_owned(),
        };
    }

    let current_sv = finding.version.as_deref().and_then(SemVer::parse);
    let mut parsed_candidates: Vec<(SemVer, String)> = raw_candidates
        .iter()
        .filter_map(|raw| SemVer::parse(raw).map(|sv| (sv, raw.clone())))
        .collect();
    parsed_candidates.sort_by(|a, b| a.0.cmp(&b.0));

    if let Some(cur) = current_sv {
        let mut compatible: Vec<&(SemVer, String)> = Vec::new();
        let mut breaking: Vec<&(SemVer, String)> = Vec::new();
        for item in &parsed_candidates {
            if item.0 <= cur {
                continue;
            }
            if cur.is_compatible_non_breaking(&item.0) {
                compatible.push(item);
            } else {
                breaking.push(item);
            }
        }

        if let Some((target_sv, target_raw)) = compatible.first() {
            let (kind, is_breaking) = classify_bump(&cur, target_sv, is_direct);
            let fallback_major = breaking.first().map(|(_, s)| s.clone());
            let action = if is_direct {
                UpgradeAction::BumpVersion
            } else {
                UpgradeAction::OverrideTransitive
            };
            return UpgradePlan {
                advisory_id: finding.advisory_id.clone(),
                ecosystem: finding.ecosystem.clone(),
                package: finding.package.clone(),
                current_version: finding.version.clone(),
                recommended_version: Some(target_raw.clone()),
                upgrade_kind: kind,
                action,
                is_breaking,
                fallback_major_version: fallback_major,
                patch_hint: format_patch_hint(
                    &finding.ecosystem,
                    &finding.package,
                    target_raw,
                    is_direct,
                ),
                reason: format!(
                    "Smallest non-breaking upgrade from {} to {}.",
                    cur.format_canonical(),
                    target_sv.format_canonical()
                ),
            };
        }

        if let Some((target_sv, target_raw)) = breaking.first() {
            let (kind, _) = classify_bump(&cur, target_sv, is_direct);
            let action = if is_direct {
                UpgradeAction::BumpVersion
            } else {
                UpgradeAction::OverrideTransitive
            };
            return UpgradePlan {
                advisory_id: finding.advisory_id.clone(),
                ecosystem: finding.ecosystem.clone(),
                package: finding.package.clone(),
                current_version: finding.version.clone(),
                recommended_version: Some(target_raw.clone()),
                upgrade_kind: kind,
                action,
                is_breaking: true,
                fallback_major_version: Some(target_raw.clone()),
                patch_hint: format_patch_hint(
                    &finding.ecosystem,
                    &finding.package,
                    target_raw,
                    is_direct,
                ),
                reason: format!(
                    "No non-breaking fix available; smallest upgrade is breaking bump {} -> {}.",
                    cur.format_canonical(),
                    target_sv.format_canonical()
                ),
            };
        }
    }

    // Fallback when current or candidate version is non-SemVer.
    let chosen = raw_candidates
        .iter()
        .next()
        .cloned()
        .expect("non-empty candidates");
    let action = if is_direct {
        UpgradeAction::BumpVersion
    } else {
        UpgradeAction::OverrideTransitive
    };
    let kind = if is_direct {
        UpgradeKind::Patch
    } else {
        UpgradeKind::LockfileOverride
    };
    UpgradePlan {
        advisory_id: finding.advisory_id.clone(),
        ecosystem: finding.ecosystem.clone(),
        package: finding.package.clone(),
        current_version: finding.version.clone(),
        recommended_version: Some(chosen.clone()),
        upgrade_kind: kind,
        action,
        is_breaking: false,
        fallback_major_version: None,
        patch_hint: format_patch_hint(&finding.ecosystem, &finding.package, &chosen, is_direct),
        reason: "Recommended published fixed version (SemVer compatibility could not be proven)."
            .to_owned(),
    }
}

/// Build upgrade plans for all actionable (reachable, potentially reachable, or
/// malicious) findings in a `TriageReport`.
pub fn build_upgrade_plans(
    report: &TriageReport,
    extra_fixed_versions: &BTreeMap<(String, String), Vec<String>>,
    direct_packages: &BTreeSet<(String, String)>,
) -> Vec<UpgradePlan> {
    let mut plans = Vec::new();
    for f in &report.findings {
        if !f.malicious.confirmed_malicious
            && f.reachability == ReachabilityStatus::NotReachableOrDevOnly
        {
            continue;
        }
        let key = (
            f.ecosystem.to_ascii_lowercase(),
            f.package.to_ascii_lowercase(),
        );
        let extra = extra_fixed_versions
            .get(&key)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let is_direct = direct_packages.contains(&key);
        plans.push(build_upgrade_plan(f, extra, is_direct));
    }
    plans
}

/// Format upgrade plans into plain, readable text lines.
pub fn render_upgrade_plans_text(plans: &[UpgradePlan]) -> String {
    if plans.is_empty() {
        return "Upgrade plan: no reachable or malicious findings require patches.\n".to_owned();
    }
    let mut out = format!("Upgrade plan ({} item(s)):\n", plans.len());
    for p in plans {
        let cur = p.current_version.as_deref().unwrap_or("unpinned");
        let target = p.recommended_version.as_deref().unwrap_or("none");
        let breaking_tag = if p.is_breaking { " [breaking]" } else { "" };
        let _ = writeln!(
            out,
            "- {} {}@{} -> {} ({}{breaking_tag}) | {}",
            p.advisory_id,
            p.package,
            cur,
            target,
            p.upgrade_kind.as_str(),
            p.patch_hint
        );
        let _ = writeln!(out, "  Note: {}", p.reason);
    }
    out
}

// ---------------------------------------------------------------------------
// Isolated patch verification runner
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchEdit {
    pub relative_path: PathBuf,
    pub old_text: String,
    pub new_text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeVerificationStatus {
    Passed,
    Failed,
    Skipped,
}

impl UpgradeVerificationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeVerificationResult {
    pub advisory_id: String,
    pub package: String,
    pub target_version: String,
    pub is_breaking: bool,
    pub status: UpgradeVerificationStatus,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub output_tail: String,
    pub patch_applied: bool,
    pub summary: String,
}

fn validate_safe_relative(rel: &Path) -> Result<(), String> {
    if rel.is_absolute() || rel.as_os_str().is_empty() {
        return Err(format!("patch path '{}' must be relative", rel.display()));
    }
    for comp in rel.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir) {
            return Err(format!(
                "patch path '{}' escapes project root",
                rel.display()
            ));
        }
    }
    Ok(())
}

fn unique_isolated_dir(tag: &str) -> PathBuf {
    let seq = ISOLATED_DIR_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("kaaval-upgrade-{tag}-{nanos}-{seq}"))
}

fn copy_tree_bounded(src: &Path, dst: &Path) -> Result<(), String> {
    let mut files_copied = 0usize;
    let mut bytes_copied = 0u64;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];

    while let Some((cur_src, cur_dst)) = stack.pop() {
        fs::create_dir_all(&cur_dst)
            .map_err(|e| format!("failed creating '{}': {e}", cur_dst.display()))?;
        let entries = fs::read_dir(&cur_src)
            .map_err(|e| format!("failed reading '{}': {e}", cur_src.display()))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| format!("dir entry error: {e}"))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .map_err(|e| format!("file type error on '{}': {e}", path.display()))?;
            if file_type.is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let target = cur_dst.join(&name);
            if file_type.is_dir() {
                if COPY_SKIP_DIRS.contains(&name_str.as_ref()) {
                    continue;
                }
                stack.push((path, target));
            } else if file_type.is_file() {
                files_copied += 1;
                if files_copied > MAX_COPY_FILES {
                    return Err(format!(
                        "isolated copy exceeded {MAX_COPY_FILES} file limit"
                    ));
                }
                let meta = entry
                    .metadata()
                    .map_err(|e| format!("metadata error on '{}': {e}", path.display()))?;
                bytes_copied = bytes_copied.saturating_add(meta.len());
                if bytes_copied > MAX_COPY_BYTES {
                    return Err(format!(
                        "isolated copy exceeded {MAX_COPY_BYTES} byte limit"
                    ));
                }
                fs::copy(&path, &target).map_err(|e| {
                    format!(
                        "failed copying '{}' to '{}': {e}",
                        path.display(),
                        target.display()
                    )
                })?;
            }
        }
    }
    Ok(())
}

fn truncate_tail(text: &str) -> String {
    let total = text.chars().count();
    if total <= MAX_OUTPUT_TAIL_CHARS {
        return text.trim().to_owned();
    }
    let skip = total - MAX_OUTPUT_TAIL_CHARS;
    let tail: String = text.chars().skip(skip).collect();
    tail.trim().to_owned()
}

/// Copy `project_root` into an isolated temp directory, apply `edit`, run
/// `test_program test_args...`, capture output/status, and clean up the copy.
/// Never modifies `project_root`.
#[allow(clippy::too_many_arguments)]
pub fn verify_upgrade_in_isolated_copy(
    project_root: &Path,
    advisory_id: &str,
    package: &str,
    target_version: &str,
    is_breaking: bool,
    edit: &PatchEdit,
    test_program: &str,
    test_args: &[&str],
) -> Result<UpgradeVerificationResult, String> {
    if !project_root.is_dir() {
        return Err(format!(
            "project directory '{}' does not exist",
            project_root.display()
        ));
    }
    validate_safe_relative(&edit.relative_path)?;

    let isolated = unique_isolated_dir("check");
    copy_tree_bounded(project_root, &isolated)?;

    let result = (|| {
        let target_file = isolated.join(&edit.relative_path);
        if !target_file.is_file() {
            return Ok(UpgradeVerificationResult {
                advisory_id: advisory_id.to_owned(),
                package: package.to_owned(),
                target_version: target_version.to_owned(),
                is_breaking,
                status: UpgradeVerificationStatus::Skipped,
                exit_code: None,
                duration_ms: 0,
                output_tail: format!("target file '{}' not found", edit.relative_path.display()),
                patch_applied: false,
                summary: format!(
                    "Skipped {package}@{target_version}: '{}' missing in isolated copy.",
                    edit.relative_path.display()
                ),
            });
        }

        let original = fs::read_to_string(&target_file)
            .map_err(|e| format!("failed reading '{}': {e}", target_file.display()))?;
        if !original.contains(&edit.old_text) {
            return Ok(UpgradeVerificationResult {
                advisory_id: advisory_id.to_owned(),
                package: package.to_owned(),
                target_version: target_version.to_owned(),
                is_breaking,
                status: UpgradeVerificationStatus::Skipped,
                exit_code: None,
                duration_ms: 0,
                output_tail: "expected patch pattern not found".to_owned(),
                patch_applied: false,
                summary: format!(
                    "Skipped {package}@{target_version}: expected entry not found in '{}'.",
                    edit.relative_path.display()
                ),
            });
        }
        let patched = original.replacen(&edit.old_text, &edit.new_text, 1);
        fs::write(&target_file, patched.as_bytes())
            .map_err(|e| format!("failed writing patched '{}': {e}", target_file.display()))?;

        let started = Instant::now();
        let output = Command::new(test_program)
            .args(test_args)
            .current_dir(&isolated)
            .output()
            .map_err(|e| format!("failed running test command '{test_program}': {e}"))?;
        let duration_ms = started.elapsed().as_millis() as u64;

        let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.trim().is_empty() {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(&stderr);
        }

        let status = if output.status.success() {
            UpgradeVerificationStatus::Passed
        } else {
            UpgradeVerificationStatus::Failed
        };
        let summary = match status {
            UpgradeVerificationStatus::Passed => {
                format!("{package}@{target_version} built and passed isolated tests.")
            }
            UpgradeVerificationStatus::Failed => {
                format!(
                    "{package}@{target_version} failed isolated tests (exit {:?}).",
                    output.status.code()
                )
            }
            UpgradeVerificationStatus::Skipped => unreachable!(),
        };

        Ok(UpgradeVerificationResult {
            advisory_id: advisory_id.to_owned(),
            package: package.to_owned(),
            target_version: target_version.to_owned(),
            is_breaking,
            status,
            exit_code: output.status.code(),
            duration_ms,
            output_tail: truncate_tail(&combined),
            patch_applied: true,
            summary,
        })
    })();

    let _ = fs::remove_dir_all(&isolated);
    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateCheck {
    pub target_version: String,
    pub is_breaking: bool,
    pub edit: PatchEdit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateVerificationReport {
    pub recommended_verified: Option<UpgradeVerificationResult>,
    pub attempts: Vec<UpgradeVerificationResult>,
}

/// Evaluate candidate upgrades in order (minimal non-breaking first) and
/// record whether each passes the isolated repository test suite.
pub fn verify_candidates_minimal_first(
    project_root: &Path,
    advisory_id: &str,
    package: &str,
    candidates: &[CandidateCheck],
    test_program: &str,
    test_args: &[&str],
) -> Result<CandidateVerificationReport, String> {
    let mut attempts = Vec::with_capacity(candidates.len());
    let mut recommended_verified = None;

    for cand in candidates {
        let res = verify_upgrade_in_isolated_copy(
            project_root,
            advisory_id,
            package,
            &cand.target_version,
            cand.is_breaking,
            &cand.edit,
            test_program,
            test_args,
        )?;
        if recommended_verified.is_none() && res.status == UpgradeVerificationStatus::Passed {
            recommended_verified = Some(res.clone());
        }
        attempts.push(res);
    }

    Ok(CandidateVerificationReport {
        recommended_verified,
        attempts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AdvisorySeverity;
    use crate::dep_context::DependencyScope;
    use crate::symbol_index::ReachabilityGranularity;
    use crate::triage::{ExploitationSignal, MaliciousSignal, TriageUrgency};

    fn finding(
        id: &str,
        eco: &str,
        pkg: &str,
        ver: &str,
        fixed: Option<&str>,
        malicious: bool,
    ) -> PrioritizedFinding {
        PrioritizedFinding {
            advisory_id: id.to_owned(),
            ecosystem: eco.to_owned(),
            package: pkg.to_owned(),
            version: Some(ver.to_owned()),
            fixed_version: fixed.map(ToOwned::to_owned),
            severity: AdvisorySeverity::High,
            urgency: if malicious {
                TriageUrgency::Critical
            } else {
                TriageUrgency::High
            },
            reachability: ReachabilityStatus::Reachable,
            granularity: ReachabilityGranularity::FunctionSymbol,
            call_chain: Vec::new(),
            formatted_chain: String::new(),
            exploitation: ExploitationSignal::default(),
            malicious: MaliciousSignal {
                confirmed_malicious: malicious,
                scope: DependencyScope::Production,
            },
            summary: "Synthetic advisory".to_owned(),
            urgency_reason: "test".to_owned(),
            remediation: "upgrade".to_owned(),
        }
    }

    #[test]
    fn selects_smallest_non_breaking_bump_and_respects_zero_major_rules() {
        let f = finding(
            "CVE-2026-9001",
            "npm",
            "demo-lib",
            "1.2.0",
            Some("2.0.0"),
            false,
        );
        let plan = build_upgrade_plan(
            &f,
            &["1.3.0".to_owned(), "1.2.1".to_owned(), "1.1.9".to_owned()],
            true,
        );
        assert_eq!(plan.recommended_version.as_deref(), Some("1.2.1"));
        assert_eq!(plan.upgrade_kind, UpgradeKind::Patch);
        assert!(!plan.is_breaking);
        assert_eq!(plan.fallback_major_version.as_deref(), Some("2.0.0"));
        assert!(plan.patch_hint.contains("\"demo-lib\": \"1.2.1\""));

        // 0.x minor bump is treated as breaking in SemVer.
        let f0 = finding(
            "CVE-2026-9002",
            "npm",
            "alpha-lib",
            "0.4.1",
            Some("0.5.0"),
            false,
        );
        let p0 = build_upgrade_plan(&f0, &[], true);
        assert_eq!(p0.recommended_version.as_deref(), Some("0.5.0"));
        assert!(p0.is_breaking);
        assert_eq!(p0.upgrade_kind, UpgradeKind::Minor);
    }

    #[test]
    fn generates_override_hints_and_never_bumps_malicious_packages() {
        let npm_tr = finding(
            "CVE-2026-9003",
            "npm",
            "sub-pkg",
            "2.1.0",
            Some("2.1.3"),
            false,
        );
        let p_npm = build_upgrade_plan(&npm_tr, &[], false);
        assert_eq!(p_npm.action, UpgradeAction::OverrideTransitive);
        assert_eq!(p_npm.upgrade_kind, UpgradeKind::LockfileOverride);
        assert!(p_npm.patch_hint.contains("\"overrides\""));

        let cargo_tr = finding(
            "RUSTSEC-2026-0001",
            "crates.io",
            "tiny-codec",
            "1.0.0",
            Some("1.0.4"),
            false,
        );
        let p_cargo = build_upgrade_plan(&cargo_tr, &[], false);
        assert_eq!(
            p_cargo.patch_hint,
            "cargo update -p tiny-codec --precise 1.0.4"
        );

        let mal = finding(
            "MAL-2026-0101",
            "npm",
            "evil-pkg",
            "1.0.0",
            Some("1.0.1"),
            true,
        );
        let p_mal = build_upgrade_plan(&mal, &[], true);
        assert_eq!(p_mal.action, UpgradeAction::RemovePackage);
        assert!(p_mal.recommended_version.is_none());
    }

    #[test]
    fn isolated_check_passes_minimal_bump_and_fails_breaking_major_bump() {
        let proj = unique_isolated_dir("synthetic-src");
        fs::create_dir_all(&proj).expect("mkdir");
        let manifest_path = proj.join("package.json");
        let original = r#"{"name":"demo","dependencies":{"demo-lib":"1.2.0"}}"#;
        fs::write(&manifest_path, original).expect("write package.json");

        let candidates = vec![
            CandidateCheck {
                target_version: "1.2.1".to_owned(),
                is_breaking: false,
                edit: PatchEdit {
                    relative_path: PathBuf::from("package.json"),
                    old_text: "\"demo-lib\":\"1.2.0\"".to_owned(),
                    new_text: "\"demo-lib\":\"1.2.1\"".to_owned(),
                },
            },
            CandidateCheck {
                target_version: "2.0.0".to_owned(),
                is_breaking: true,
                edit: PatchEdit {
                    relative_path: PathBuf::from("package.json"),
                    old_text: "\"demo-lib\":\"1.2.0\"".to_owned(),
                    new_text: "\"demo-lib\":\"2.0.0\"".to_owned(),
                },
            },
        ];

        // Synthetic test suite accepts compatible 1.2.x patch and rejects breaking 2.0.0.
        #[cfg(unix)]
        let (prog, args): (&str, Vec<&str>) = ("sh", vec!["-c", "grep -q '1.2.1' package.json"]);
        #[cfg(windows)]
        let (prog, args): (&str, Vec<&str>) =
            ("cmd", vec!["/C", "findstr /C:\"1.2.1\" package.json"]);

        let report = verify_candidates_minimal_first(
            &proj,
            "CVE-2026-9001",
            "demo-lib",
            &candidates,
            prog,
            &args,
        )
        .expect("verify candidates");

        assert_eq!(report.attempts.len(), 2);
        assert_eq!(report.attempts[0].status, UpgradeVerificationStatus::Passed);
        assert_eq!(report.attempts[0].target_version, "1.2.1");
        assert!(!report.attempts[0].is_breaking);
        assert_eq!(report.attempts[1].status, UpgradeVerificationStatus::Failed);
        assert_eq!(report.attempts[1].target_version, "2.0.0");
        assert!(report.attempts[1].is_breaking);

        let rec = report
            .recommended_verified
            .expect("minimal verified upgrade");
        assert_eq!(rec.target_version, "1.2.1");

        // Original project manifest must remain untouched.
        assert_eq!(fs::read_to_string(&manifest_path).expect("read"), original);
        let _ = fs::remove_dir_all(&proj);
    }

    #[test]
    fn rejects_parent_traversal_in_patch_edit() {
        let proj = unique_isolated_dir("traversal");
        fs::create_dir_all(&proj).expect("mkdir");
        let err = verify_upgrade_in_isolated_copy(
            &proj,
            "CVE-2026-9999",
            "demo-lib",
            "1.0.1",
            false,
            &PatchEdit {
                relative_path: PathBuf::from("../escape.json"),
                old_text: "a".to_owned(),
                new_text: "b".to_owned(),
            },
            "sh",
            &["-c", "true"],
        )
        .expect_err("must reject parent traversal");
        assert!(err.contains("escapes project root"));
        let _ = fs::remove_dir_all(&proj);
    }
}
