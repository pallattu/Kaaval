//! Unified reachability and Threat Radar urgency prioritization (`NK-1057`).
//!
//! Keeps static reachability, CISA KEV confirmed exploitation, dated FIRST EPSS
//! probability scores, and OpenSSF `MAL-*` malicious releases strictly separated.
//! Confirmed malicious packages installed in any scope (including dev or build
//! hooks) always surface as `Critical` urgency regardless of call reachability.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::audit::{AdvisoryKind, AdvisorySeverity};
use crate::dep_context::{DependencyScope, ScopedAdvisoryFinding};
use crate::feed_bundle::RadarAdvisory;
use crate::reachability::{CallChainStep, ReachabilityReport, ReachabilityStatus};
use crate::symbol_index::ReachabilityGranularity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TriageUrgency {
    Critical,
    High,
    Review,
    Low,
}

impl TriageUrgency {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Review => "review",
            Self::Low => "low",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::Critical => "Critical",
            Self::High => "High",
            Self::Review => "Needs Review",
            Self::Low => "Low",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExploitationSignal {
    pub kev_confirmed: bool,
    pub kev_date_added: Option<String>,
    pub epss_score: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub epss_date: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaliciousSignal {
    pub confirmed_malicious: bool,
    pub scope: DependencyScope,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PrioritizedFinding {
    pub advisory_id: String,
    pub ecosystem: String,
    pub package: String,
    pub version: Option<String>,
    pub fixed_version: Option<String>,
    pub severity: AdvisorySeverity,
    pub urgency: TriageUrgency,
    pub reachability: ReachabilityStatus,
    pub granularity: ReachabilityGranularity,
    pub call_chain: Vec<CallChainStep>,
    pub formatted_chain: String,
    pub exploitation: ExploitationSignal,
    pub malicious: MaliciousSignal,
    pub summary: String,
    pub urgency_reason: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TriageReport {
    pub findings: Vec<PrioritizedFinding>,
    pub reachable_count: usize,
    pub potentially_reachable_count: usize,
    pub not_reachable_count: usize,
    pub malicious_count: usize,
    pub kev_count: usize,
}

impl TriageReport {
    /// Concise CI / PR summary count line (NK-1057, NK-1059).
    pub fn render_pr_summary_line(&self) -> String {
        format!(
            "{} Reachable, {} Needs Review, {} Unreachable",
            self.reachable_count, self.potentially_reachable_count, self.not_reachable_count
        )
    }

    /// Render a plain-language report keeping reachability, KEV, EPSS, and MAL-* distinct.
    pub fn render_text_summary(&self) -> String {
        let mut out = format!(
            "Summary: {} ({} malicious, {} KEV)\n",
            self.render_pr_summary_line(),
            self.malicious_count,
            self.kev_count
        );
        for f in &self.findings {
            let ver = f.version.as_deref().unwrap_or("unpinned");
            let kev_label = if f.exploitation.kev_confirmed {
                match &f.exploitation.kev_date_added {
                    Some(d) => format!("KEV confirmed ({d})"),
                    None => "KEV confirmed".to_owned(),
                }
            } else {
                "KEV: no".to_owned()
            };
            let epss_label = match (f.exploitation.epss_score, &f.exploitation.epss_date) {
                (Some(score), Some(date)) => format!("EPSS: {:.1}% ({date})", score * 100.0),
                (Some(score), None) => format!("EPSS: {:.1}% (undated)", score * 100.0),
                (None, _) => "EPSS: unavailable".to_owned(),
            };
            let mal_label = if f.malicious.confirmed_malicious {
                format!("MALICIOUS ({} scope)", f.malicious.scope.as_str())
            } else {
                "malicious: no".to_owned()
            };
            let _ = writeln!(
                out,
                "[{}] {} {}@{} ({}) | Reachability: {} | {} | {} | {}",
                f.urgency.display_label(),
                f.advisory_id,
                f.package,
                ver,
                f.ecosystem,
                f.reachability.display_label(),
                kev_label,
                epss_label,
                mal_label
            );
            let _ = writeln!(out, "  Reason: {}", f.urgency_reason);
            if !f.formatted_chain.is_empty() {
                let _ = writeln!(out, "  Call chain: {}", f.formatted_chain);
            }
            let _ = writeln!(out, "  Action: {}", f.remediation);
        }
        out
    }
}

/// Combine scoped findings, static reachability results, and Threat Radar metadata.
pub fn prioritize_findings(
    scoped_findings: &[ScopedAdvisoryFinding],
    reachability: &ReachabilityReport,
    advisories: &[RadarAdvisory],
) -> TriageReport {
    let adv_by_id: BTreeMap<String, &RadarAdvisory> = advisories
        .iter()
        .map(|a| (a.id.to_ascii_uppercase(), a))
        .collect();
    let reach_by_key: BTreeMap<(String, String, String), _> = reachability
        .findings
        .iter()
        .map(|r| {
            (
                (
                    r.advisory_id.to_ascii_uppercase(),
                    r.ecosystem.to_ascii_lowercase(),
                    r.package.to_ascii_lowercase(),
                ),
                r,
            )
        })
        .collect();

    let mut combined = Vec::with_capacity(scoped_findings.len());
    let mut reachable_count = 0usize;
    let mut potentially_reachable_count = 0usize;
    let mut not_reachable_count = 0usize;
    let mut malicious_count = 0usize;
    let mut kev_count = 0usize;

    for sf in scoped_findings {
        let key = (
            sf.advisory_id.to_ascii_uppercase(),
            sf.ecosystem.to_ascii_lowercase(),
            sf.package.to_ascii_lowercase(),
        );
        let reach_opt = reach_by_key.get(&key).copied();
        let adv_opt = adv_by_id.get(&sf.advisory_id.to_ascii_uppercase()).copied();

        let (reach_status, granularity, call_chain, formatted_chain) = match reach_opt {
            Some(r) => (
                r.status,
                r.granularity,
                r.call_chain.clone(),
                r.formatted_chain.clone(),
            ),
            None => (
                if sf.scope == DependencyScope::DevOnly {
                    ReachabilityStatus::NotReachableOrDevOnly
                } else {
                    ReachabilityStatus::PotentiallyReachable
                },
                ReachabilityGranularity::ModuleOnly,
                Vec::new(),
                String::new(),
            ),
        };

        let confirmed_malicious =
            sf.kind == AdvisoryKind::MaliciousPackage || sf.advisory_id.starts_with("MAL-");
        let kev_confirmed = sf.kev || adv_opt.is_some_and(|a| a.kev);
        let kev_date_added = adv_opt.and_then(|a| a.kev_date_added.clone());
        let epss_score = sf.epss_score.or_else(|| adv_opt.and_then(|a| a.epss_score));
        let epss_percentile = adv_opt.and_then(|a| a.epss_percentile);
        let epss_date = sf
            .epss_date
            .clone()
            .or_else(|| adv_opt.and_then(|a| a.epss_date.clone()));

        if confirmed_malicious {
            malicious_count += 1;
        }
        if kev_confirmed {
            kev_count += 1;
        }
        match reach_status {
            ReachabilityStatus::Reachable => reachable_count += 1,
            ReachabilityStatus::PotentiallyReachable => potentially_reachable_count += 1,
            ReachabilityStatus::NotReachableOrDevOnly => not_reachable_count += 1,
        }

        let (urgency, urgency_reason) = if confirmed_malicious {
            (
                TriageUrgency::Critical,
                format!(
                    "Confirmed malicious package in {} scope; install hooks and tooling can execute regardless of runtime call reachability.",
                    sf.scope.as_str()
                ),
            )
        } else if reach_status == ReachabilityStatus::Reachable
            && (kev_confirmed || sf.severity == AdvisorySeverity::Critical)
        {
            (
                TriageUrgency::Critical,
                if kev_confirmed {
                    "Statically reachable and confirmed actively exploited in CISA KEV.".to_owned()
                } else {
                    "Statically reachable critical vulnerability.".to_owned()
                },
            )
        } else if reach_status == ReachabilityStatus::Reachable
            && (sf.severity == AdvisorySeverity::High || epss_score.is_some_and(|s| s >= 0.5))
        {
            (
                TriageUrgency::High,
                "Statically reachable high-severity or elevated-EPSS vulnerability.".to_owned(),
            )
        } else if reach_status == ReachabilityStatus::Reachable
            || reach_status == ReachabilityStatus::PotentiallyReachable
            || kev_confirmed
        {
            let why = if reach_status == ReachabilityStatus::PotentiallyReachable {
                "Uncertain static reachability (dynamic or transitive path); review before dismissing.".to_owned()
            } else if kev_confirmed {
                "Not statically reachable, but listed in CISA KEV; verify deployment context."
                    .to_owned()
            } else {
                "Statically reachable medium/low/unknown severity advisory.".to_owned()
            };
            (TriageUrgency::Review, why)
        } else {
            (
                TriageUrgency::Low,
                "Not reachable from analyzed entrypoints (or dev-only) with no KEV or malicious flag."
                    .to_owned(),
            )
        };

        combined.push(PrioritizedFinding {
            advisory_id: sf.advisory_id.clone(),
            ecosystem: sf.ecosystem.clone(),
            package: sf.package.clone(),
            version: sf.version.clone(),
            fixed_version: sf.fixed_version.clone(),
            severity: sf.severity,
            urgency,
            reachability: reach_status,
            granularity,
            call_chain,
            formatted_chain,
            exploitation: ExploitationSignal {
                kev_confirmed,
                kev_date_added,
                epss_score,
                epss_percentile,
                epss_date,
            },
            malicious: MaliciousSignal {
                confirmed_malicious,
                scope: sf.scope,
            },
            summary: sf.summary.clone(),
            urgency_reason,
            remediation: sf.remediation.clone(),
        });
    }

    combined.sort_by(|a, b| {
        a.urgency
            .cmp(&b.urgency)
            .then_with(|| {
                b.malicious
                    .confirmed_malicious
                    .cmp(&a.malicious.confirmed_malicious)
            })
            .then_with(|| {
                b.exploitation
                    .kev_confirmed
                    .cmp(&a.exploitation.kev_confirmed)
            })
            .then_with(|| a.reachability.cmp(&b.reachability))
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.advisory_id.cmp(&b.advisory_id))
    });

    TriageReport {
        findings: combined,
        reachable_count,
        potentially_reachable_count,
        not_reachable_count,
        malicious_count,
        kev_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed_bundle::AdvisoryStatus;
    use crate::reachability::ReachabilityFinding;

    fn mk_scoped(
        id: &str,
        pkg: &str,
        kind: AdvisoryKind,
        sev: AdvisorySeverity,
        kev: bool,
        epss: Option<f64>,
        scope: DependencyScope,
    ) -> ScopedAdvisoryFinding {
        ScopedAdvisoryFinding {
            advisory_id: id.to_owned(),
            kind,
            severity: sev,
            kev,
            epss_score: epss,
            epss_date: epss.map(|_| "2026-12-20".to_owned()),
            ecosystem: "npm".to_owned(),
            package: pkg.to_owned(),
            version: Some("1.0.0".to_owned()),
            fixed_version: Some("1.0.1".to_owned()),
            scope,
            scope_reason: "test".to_owned(),
            source_path: "package-lock.json".to_owned(),
            summary: format!("Issue in {pkg}"),
            remediation: format!("Fix {pkg}"),
            uncertain_version: false,
        }
    }

    fn mk_reach(id: &str, pkg: &str, status: ReachabilityStatus) -> ReachabilityFinding {
        ReachabilityFinding {
            advisory_id: id.to_owned(),
            ecosystem: "npm".to_owned(),
            package: pkg.to_owned(),
            version: Some("1.0.0".to_owned()),
            scope: DependencyScope::Production,
            status,
            granularity: ReachabilityGranularity::FunctionSymbol,
            call_chain: vec![],
            formatted_chain: String::new(),
            reason: "test".to_owned(),
        }
    }

    #[test]
    fn malicious_dev_only_always_surfaces_critical_and_signals_stay_separated() {
        let scoped = vec![
            mk_scoped(
                "CVE-LOW",
                "unused-lib",
                AdvisoryKind::Vulnerability,
                AdvisorySeverity::Medium,
                false,
                Some(0.01),
                DependencyScope::Production,
            ),
            mk_scoped(
                "MAL-2026-0001",
                "evil-dev-hook",
                AdvisoryKind::MaliciousPackage,
                AdvisorySeverity::Critical,
                false,
                None,
                DependencyScope::DevOnly,
            ),
            mk_scoped(
                "CVE-KEV",
                "edge-router",
                AdvisoryKind::KnownExploited,
                AdvisorySeverity::High,
                true,
                Some(0.83),
                DependencyScope::Production,
            ),
            mk_scoped(
                "CVE-DYN",
                "dynamic-lib",
                AdvisoryKind::Vulnerability,
                AdvisorySeverity::High,
                false,
                Some(0.20),
                DependencyScope::Production,
            ),
        ];

        let reach = ReachabilityReport {
            findings: vec![
                mk_reach(
                    "CVE-LOW",
                    "unused-lib",
                    ReachabilityStatus::NotReachableOrDevOnly,
                ),
                mk_reach(
                    "MAL-2026-0001",
                    "evil-dev-hook",
                    ReachabilityStatus::NotReachableOrDevOnly,
                ),
                mk_reach("CVE-KEV", "edge-router", ReachabilityStatus::Reachable),
                mk_reach(
                    "CVE-DYN",
                    "dynamic-lib",
                    ReachabilityStatus::PotentiallyReachable,
                ),
            ],
            files_analyzed: 4,
            entrypoints: vec!["src/index.ts".to_owned()],
        };

        let advs = vec![RadarAdvisory {
            id: "CVE-KEV".to_owned(),
            aliases: vec![],
            kind: AdvisoryKind::KnownExploited,
            severity: AdvisorySeverity::High,
            ecosystem: "npm".to_owned(),
            package: "edge-router".to_owned(),
            affected_versions: vec!["1.0.0".to_owned()],
            fixed_version: Some("1.0.1".to_owned()),
            kev: true,
            kev_date_added: Some("2026-12-19".to_owned()),
            epss_score: Some(0.83),
            epss_percentile: Some(0.99),
            epss_date: Some("2026-12-20".to_owned()),
            sources: vec!["kev".to_owned(), "epss".to_owned()],
            status: AdvisoryStatus::Active,
            summary: "Actively exploited".to_owned(),
        }];

        let report = prioritize_findings(&scoped, &reach, &advs);
        assert_eq!(report.findings[0].advisory_id, "MAL-2026-0001");
        assert_eq!(report.findings[0].urgency, TriageUrgency::Critical);
        assert!(report.findings[0].malicious.confirmed_malicious);
        assert_eq!(report.findings[1].advisory_id, "CVE-KEV");
        assert_eq!(report.findings[1].urgency, TriageUrgency::Critical);
        assert_eq!(report.findings[2].advisory_id, "CVE-DYN");
        assert_eq!(report.findings[2].urgency, TriageUrgency::Review);
        assert_eq!(report.findings[3].advisory_id, "CVE-LOW");
        assert_eq!(report.findings[3].urgency, TriageUrgency::Low);

        let text = report.render_text_summary();
        assert!(text.contains("MALICIOUS (dev_only scope)"));
        assert!(text.contains("KEV confirmed (2026-12-19)"));
        assert!(text.contains("EPSS: 83.0% (2026-12-20)"));
        assert_eq!(
            report.render_pr_summary_line(),
            "1 Reachable, 1 Needs Review, 2 Unreachable"
        );
    }
}
