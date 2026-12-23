//! Audit-ready OpenVEX v0.2.0 statement export (`NK-1058`).
//!
//! Generates standards-compliant OpenVEX JSON documents recording `not_affected`
//! justifications (`component_not_present` for dev-only dependencies,
//! `vulnerable_code_not_in_execute_path` for unreachable production code)
//! without exposing proprietary source code snippets.
//!
//! Uses only the Rust standard library (`NK-962`).

use std::fmt::Write as _;

use crate::dep_context::DependencyScope;
use crate::reachability::ReachabilityStatus;
use crate::triage::{PrioritizedFinding, TriageReport};

pub const OPENVEX_CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenVexStatus {
    NotAffected,
    Affected,
    UnderInvestigation,
    Fixed,
}

impl OpenVexStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAffected => "not_affected",
            Self::Affected => "affected",
            Self::UnderInvestigation => "under_investigation",
            Self::Fixed => "fixed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenVexJustification {
    ComponentNotPresent,
    VulnerableCodeNotPresent,
    VulnerableCodeNotInExecutePath,
    VulnerableCodeCannotBeControlledByAdversary,
    InlineMitigationsAlreadyExist,
}

impl OpenVexJustification {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ComponentNotPresent => "component_not_present",
            Self::VulnerableCodeNotPresent => "vulnerable_code_not_present",
            Self::VulnerableCodeNotInExecutePath => "vulnerable_code_not_in_execute_path",
            Self::VulnerableCodeCannotBeControlledByAdversary => {
                "vulnerable_code_cannot_be_controlled_by_adversary"
            }
            Self::InlineMitigationsAlreadyExist => "inline_mitigations_already_exist",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVexStatement {
    pub vulnerability_name: String,
    pub timestamp: String,
    pub product_id: String,
    pub subcomponent_purl: String,
    pub status: OpenVexStatus,
    pub justification: Option<OpenVexJustification>,
    pub impact_statement: Option<String>,
    pub status_notes: Option<String>,
    pub action_statement: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVexDocument {
    pub context: String,
    pub id: String,
    pub author: String,
    pub role: String,
    pub timestamp: String,
    pub version: u64,
    pub tooling: String,
    pub statements: Vec<OpenVexStatement>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVexOptions {
    pub document_id: String,
    pub author: String,
    pub role: String,
    pub product_id: String,
    pub timestamp_rfc3339: String,
    pub include_all_findings: bool,
}

/// Build a canonical Package URL (PURL) for a dependency.
/// Encodes `@` in scoped npm package names as `%40`.
pub fn build_purl(ecosystem: &str, package: &str, version: Option<&str>) -> String {
    let eco_lower = ecosystem.trim().to_ascii_lowercase();
    let eco_type = match eco_lower.as_str() {
        "npm" => "npm",
        "pypi" => "pypi",
        "crates.io" | "cargo" => "cargo",
        "go" | "golang" => "golang",
        "maven" => "maven",
        other => other,
    };
    let encoded_name = if eco_type == "npm" {
        package.trim().replace('@', "%40")
    } else if eco_type == "pypi" {
        package.trim().to_ascii_lowercase().replace('_', "-")
    } else {
        package.trim().to_owned()
    };
    match version.map(str::trim).filter(|v| !v.is_empty()) {
        Some(ver) => format!("pkg:{eco_type}/{encoded_name}@{ver}"),
        None => format!("pkg:{eco_type}/{encoded_name}"),
    }
}

fn is_plausible_rfc3339(ts: &str) -> bool {
    let bytes = ts.as_bytes();
    bytes.len() >= 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && (bytes[10] == b'T' || bytes[10] == b't')
        && bytes[13] == b':'
        && bytes[16] == b':'
        && (ts.ends_with('Z')
            || ts.ends_with('z')
            || ts.contains('+')
            || bytes[19..].contains(&b'-'))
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

fn map_statement(finding: &PrioritizedFinding, opts: &OpenVexOptions) -> Option<OpenVexStatement> {
    let subcomponent_purl = build_purl(
        &finding.ecosystem,
        &finding.package,
        finding.version.as_deref(),
    );

    // Confirmed malicious packages in ANY scope (including dev_only) must never
    // be exported as `not_affected`.
    let (status, justification, impact_statement, status_notes, action_statement) = if finding
        .malicious
        .confirmed_malicious
    {
        if !opts.include_all_findings {
            return None;
        }
        (
            OpenVexStatus::Affected,
            None,
            None,
            Some(format!(
                "Confirmed malicious package in {} scope (install hooks/tooling risk).",
                finding.malicious.scope.as_str()
            )),
            Some(finding.remediation.clone()),
        )
    } else {
        match finding.reachability {
            ReachabilityStatus::NotReachableOrDevOnly => {
                let (just, impact) = if finding.malicious.scope == DependencyScope::DevOnly {
                    (
                            OpenVexJustification::ComponentNotPresent,
                            format!(
                                "Package '{}' is classified as dev/test/build-only and is not shipped in the production artifact.",
                                finding.package
                            ),
                        )
                } else {
                    (
                            OpenVexJustification::VulnerableCodeNotInExecutePath,
                            format!(
                                "Static call-graph analysis found no path from application entrypoints to the vulnerable code in '{}' (granularity: {}).",
                                finding.package,
                                finding.granularity.as_str()
                            ),
                        )
                };
                let notes = if finding.exploitation.kev_confirmed {
                    Some("Note: advisory is listed in CISA KEV; verify deployment assumptions before relying solely on static analysis.".to_owned())
                } else {
                    Some(finding.urgency_reason.clone())
                };
                (
                    OpenVexStatus::NotAffected,
                    Some(just),
                    Some(impact),
                    notes,
                    None,
                )
            }
            ReachabilityStatus::PotentiallyReachable => {
                if !opts.include_all_findings {
                    return None;
                }
                let notes = if finding.formatted_chain.is_empty() {
                    finding.urgency_reason.clone()
                } else {
                    format!(
                        "{} Path: {}",
                        finding.urgency_reason, finding.formatted_chain
                    )
                };
                (
                    OpenVexStatus::UnderInvestigation,
                    None,
                    None,
                    Some(notes),
                    None,
                )
            }
            ReachabilityStatus::Reachable => {
                if !opts.include_all_findings {
                    return None;
                }
                let notes = if finding.formatted_chain.is_empty() {
                    finding.urgency_reason.clone()
                } else {
                    format!(
                        "{} Path: {}",
                        finding.urgency_reason, finding.formatted_chain
                    )
                };
                (
                    OpenVexStatus::Affected,
                    None,
                    None,
                    Some(notes),
                    Some(finding.remediation.clone()),
                )
            }
        }
    };

    Some(OpenVexStatement {
        vulnerability_name: finding.advisory_id.clone(),
        timestamp: opts.timestamp_rfc3339.clone(),
        product_id: opts.product_id.clone(),
        subcomponent_purl,
        status,
        justification,
        impact_statement,
        status_notes,
        action_statement,
    })
}

/// Generate a validated OpenVEX v0.2.0 document from a `TriageReport`.
pub fn generate_openvex(
    report: &TriageReport,
    opts: &OpenVexOptions,
) -> Result<OpenVexDocument, String> {
    if opts.document_id.trim().is_empty() {
        return Err("OpenVEX document_id must not be empty".to_owned());
    }
    if opts.author.trim().is_empty() {
        return Err("OpenVEX author must not be empty".to_owned());
    }
    if opts.product_id.trim().is_empty() {
        return Err("OpenVEX product_id must not be empty".to_owned());
    }
    if !is_plausible_rfc3339(&opts.timestamp_rfc3339) {
        return Err(format!(
            "OpenVEX timestamp must be valid RFC 3339, got '{}'",
            opts.timestamp_rfc3339
        ));
    }

    let statements: Vec<OpenVexStatement> = report
        .findings
        .iter()
        .filter_map(|f| map_statement(f, opts))
        .collect();

    let doc = OpenVexDocument {
        context: OPENVEX_CONTEXT.to_owned(),
        id: opts.document_id.trim().to_owned(),
        author: opts.author.trim().to_owned(),
        role: if opts.role.trim().is_empty() {
            "Document Creator".to_owned()
        } else {
            opts.role.trim().to_owned()
        },
        timestamp: opts.timestamp_rfc3339.trim().to_owned(),
        version: 1,
        tooling: format!("kaaval-intelligence/{}", env!("CARGO_PKG_VERSION")),
        statements,
    };
    validate_openvex_document(&doc)?;
    Ok(doc)
}

/// Validate OpenVEX v0.2.0 structural invariants.
pub fn validate_openvex_document(doc: &OpenVexDocument) -> Result<(), String> {
    if doc.context != OPENVEX_CONTEXT {
        return Err(format!("invalid @context '{}'", doc.context));
    }
    if doc.id.trim().is_empty() || doc.author.trim().is_empty() {
        return Err("OpenVEX document requires non-empty @id and author".to_owned());
    }
    if !is_plausible_rfc3339(&doc.timestamp) {
        return Err(format!("invalid document timestamp '{}'", doc.timestamp));
    }
    if doc.version < 1 {
        return Err("OpenVEX version must be >= 1".to_owned());
    }
    for (idx, st) in doc.statements.iter().enumerate() {
        if st.vulnerability_name.trim().is_empty() || st.product_id.trim().is_empty() {
            return Err(format!(
                "statement {idx} missing vulnerability name or product id"
            ));
        }
        if !is_plausible_rfc3339(&st.timestamp) {
            return Err(format!("statement {idx} has invalid timestamp"));
        }
        if st.status == OpenVexStatus::NotAffected
            && (st.justification.is_none()
                || st
                    .impact_statement
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty()))
        {
            return Err(format!(
                "statement {idx} ('not_affected') requires justification and impact_statement"
            ));
        }
        if st.status == OpenVexStatus::Affected
            && st
                .action_statement
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            return Err(format!(
                "statement {idx} ('affected') requires action_statement"
            ));
        }
    }
    Ok(())
}

impl OpenVexDocument {
    /// Serialize the OpenVEX document to formatted JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\n");
        let _ = writeln!(out, "  \"@context\": \"{}\",", json_escape(&self.context));
        let _ = writeln!(out, "  \"@id\": \"{}\",", json_escape(&self.id));
        let _ = writeln!(out, "  \"author\": \"{}\",", json_escape(&self.author));
        let _ = writeln!(out, "  \"role\": \"{}\",", json_escape(&self.role));
        let _ = writeln!(
            out,
            "  \"timestamp\": \"{}\",",
            json_escape(&self.timestamp)
        );
        let _ = writeln!(out, "  \"version\": {},", self.version);
        let _ = writeln!(out, "  \"tooling\": \"{}\",", json_escape(&self.tooling));
        out.push_str("  \"statements\": [");
        if !self.statements.is_empty() {
            out.push('\n');
        }
        for (idx, st) in self.statements.iter().enumerate() {
            out.push_str("    {\n");
            let _ = writeln!(
                out,
                "      \"vulnerability\": {{ \"@id\": \"{}\" }},",
                json_escape(&st.vulnerability_name)
            );
            let _ = writeln!(
                out,
                "      \"timestamp\": \"{}\",",
                json_escape(&st.timestamp)
            );
            out.push_str("      \"products\": [\n");
            out.push_str("        {\n");
            let _ = writeln!(
                out,
                "          \"@id\": \"{}\",",
                json_escape(&st.product_id)
            );
            out.push_str("          \"subcomponents\": [\n");
            let _ = writeln!(
                out,
                "            {{ \"@id\": \"{}\" }}",
                json_escape(&st.subcomponent_purl)
            );
            out.push_str("          ]\n");
            out.push_str("        }\n");
            out.push_str("      ],\n");
            let mut optional_fields: Vec<String> = Vec::new();
            if let Some(j) = st.justification {
                optional_fields.push(format!("\"justification\": \"{}\"", j.as_str()));
            }
            if let Some(ref impact) = st.impact_statement {
                optional_fields.push(format!("\"impact_statement\": \"{}\"", json_escape(impact)));
            }
            if let Some(ref notes) = st.status_notes {
                optional_fields.push(format!("\"status_notes\": \"{}\"", json_escape(notes)));
            }
            if let Some(ref action) = st.action_statement {
                optional_fields.push(format!("\"action_statement\": \"{}\"", json_escape(action)));
            }
            if optional_fields.is_empty() {
                let _ = writeln!(out, "      \"status\": \"{}\"", st.status.as_str());
            } else {
                let _ = writeln!(out, "      \"status\": \"{}\",", st.status.as_str());
                for (fi, line) in optional_fields.iter().enumerate() {
                    let comma = if fi + 1 < optional_fields.len() {
                        ","
                    } else {
                        ""
                    };
                    let _ = writeln!(out, "      {line}{comma}");
                }
            }
            let obj_comma = if idx + 1 < self.statements.len() {
                ","
            } else {
                ""
            };
            let _ = writeln!(out, "    }}{obj_comma}");
        }
        if !self.statements.is_empty() {
            out.push_str("  ]\n");
        } else {
            out.push_str("]\n");
        }
        out.push_str("}\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AdvisorySeverity;
    use crate::symbol_index::ReachabilityGranularity;
    use crate::triage::{ExploitationSignal, MaliciousSignal, TriageUrgency};

    fn sample_report() -> TriageReport {
        TriageReport {
            findings: vec![
                PrioritizedFinding {
                    advisory_id: "MAL-2026-0009".to_owned(),
                    ecosystem: "npm".to_owned(),
                    package: "@scope/evil".to_owned(),
                    version: Some("1.0.0".to_owned()),
                    fixed_version: None,
                    severity: AdvisorySeverity::Critical,
                    urgency: TriageUrgency::Critical,
                    reachability: ReachabilityStatus::NotReachableOrDevOnly,
                    granularity: ReachabilityGranularity::ModuleOnly,
                    call_chain: vec![],
                    formatted_chain: String::new(),
                    exploitation: ExploitationSignal::default(),
                    malicious: MaliciousSignal {
                        confirmed_malicious: true,
                        scope: DependencyScope::DevOnly,
                    },
                    summary: "Malicious postinstall".to_owned(),
                    urgency_reason: "Confirmed malicious".to_owned(),
                    remediation: "Remove immediately".to_owned(),
                },
                PrioritizedFinding {
                    advisory_id: "CVE-2026-1001".to_owned(),
                    ecosystem: "npm".to_owned(),
                    package: "unused-prod".to_owned(),
                    version: Some("2.1.0".to_owned()),
                    fixed_version: Some("2.1.1".to_owned()),
                    severity: AdvisorySeverity::High,
                    urgency: TriageUrgency::Low,
                    reachability: ReachabilityStatus::NotReachableOrDevOnly,
                    granularity: ReachabilityGranularity::FunctionSymbol,
                    call_chain: vec![],
                    formatted_chain: String::new(),
                    exploitation: ExploitationSignal::default(),
                    malicious: MaliciousSignal {
                        confirmed_malicious: false,
                        scope: DependencyScope::Production,
                    },
                    summary: "Unreachable helper".to_owned(),
                    urgency_reason: "No path from entrypoint".to_owned(),
                    remediation: "Upgrade to 2.1.1".to_owned(),
                },
                PrioritizedFinding {
                    advisory_id: "CVE-2026-1002".to_owned(),
                    ecosystem: "PyPI".to_owned(),
                    package: "pytest_mock".to_owned(),
                    version: Some("3.0.0".to_owned()),
                    fixed_version: Some("3.1.0".to_owned()),
                    severity: AdvisorySeverity::Medium,
                    urgency: TriageUrgency::Low,
                    reachability: ReachabilityStatus::NotReachableOrDevOnly,
                    granularity: ReachabilityGranularity::ModuleOnly,
                    call_chain: vec![],
                    formatted_chain: String::new(),
                    exploitation: ExploitationSignal::default(),
                    malicious: MaliciousSignal {
                        confirmed_malicious: false,
                        scope: DependencyScope::DevOnly,
                    },
                    summary: "Dev-only test helper".to_owned(),
                    urgency_reason: "Dev-only".to_owned(),
                    remediation: "Upgrade to 3.1.0".to_owned(),
                },
            ],
            reachable_count: 0,
            potentially_reachable_count: 0,
            not_reachable_count: 3,
            malicious_count: 1,
            kev_count: 0,
        }
    }

    #[test]
    fn exports_valid_openvex_and_never_marks_malicious_not_affected() {
        let report = sample_report();
        let opts_na = OpenVexOptions {
            document_id: "https://example.org/vex/run-1".to_owned(),
            author: "security@example.org".to_owned(),
            role: "Document Creator".to_owned(),
            product_id: "pkg:generic/demo-app@1.0.0".to_owned(),
            timestamp_rfc3339: "2026-12-23T12:00:00Z".to_owned(),
            include_all_findings: false,
        };
        let doc_na = generate_openvex(&report, &opts_na).expect("generate not_affected");
        assert_eq!(doc_na.statements.len(), 2); // MAL-2026-0009 excluded from not_affected!
        assert_eq!(
            doc_na.statements[0].justification,
            Some(OpenVexJustification::VulnerableCodeNotInExecutePath)
        );
        assert_eq!(
            doc_na.statements[1].justification,
            Some(OpenVexJustification::ComponentNotPresent)
        );
        assert_eq!(
            doc_na.statements[1].subcomponent_purl,
            "pkg:pypi/pytest-mock@3.0.0"
        );

        let opts_all = OpenVexOptions {
            include_all_findings: true,
            ..opts_na
        };
        let doc_all = generate_openvex(&report, &opts_all).expect("generate all");
        assert_eq!(doc_all.statements.len(), 3);
        assert_eq!(doc_all.statements[0].status, OpenVexStatus::Affected);
        assert_eq!(
            doc_all.statements[0].subcomponent_purl,
            "pkg:npm/%40scope/evil@1.0.0"
        );

        let json_str = doc_all.to_json();
        let check = std::process::Command::new("python3")
            .arg("-c")
            .arg(
                "import json, sys; d = json.loads(sys.stdin.read()); assert d['@context'] == 'https://openvex.dev/ns/v0.2.0'; assert len(d['statements']) == 3; assert d['statements'][0]['status'] == 'affected'; assert d['statements'][1]['justification'] == 'vulnerable_code_not_in_execute_path'; assert d['statements'][2]['justification'] == 'component_not_present'",
            )
            .stdin(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                child.stdin.as_mut().unwrap().write_all(json_str.as_bytes())?;
                child.wait()
            })
            .expect("validate json with python3");
        assert!(check.success());
    }
}
