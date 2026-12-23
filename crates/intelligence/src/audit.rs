//! Offline household and developer attack-surface auditing (`NK-1049`).
//!
//! Correlates installed software components and developer lockfiles (`Cargo.lock`,
//! `package-lock.json`, `requirements.txt`) against an offline Threat Radar
//! advisory catalog (CISA KEV, OpenSSF `MAL-*`, and agent/MCP advisories).
//! Also provides pure, opt-in checks for risky MCP server configs and local
//! dev servers bound to wildcard interfaces (`0.0.0.0` or `::`).
//!
//! Uses only the Rust standard library (`NK-962`). Never contacts the network
//! and never records raw secret values in findings.

use std::fs::{self, File};
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

/// Maximum bytes read from any single lockfile or advisory file (4 MiB).
pub const MAX_AUDIT_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Common local dev and model-serving ports that should normally stay on loopback.
pub const COMMON_DEV_PORTS: &[u16] = &[3000, 3001, 4173, 5173, 8000, 8080, 8888, 9229, 11434];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisoryKind {
    MaliciousPackage,
    KnownExploited,
    Vulnerability,
    AiSecurity,
}

impl AdvisoryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MaliciousPackage => "malicious_package",
            Self::KnownExploited => "known_exploited",
            Self::Vulnerability => "vulnerability",
            Self::AiSecurity => "ai_security",
        }
    }

    pub(crate) fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "malicious_package" | "malicious" | "mal" => Self::MaliciousPackage,
            "known_exploited" | "kev" => Self::KnownExploited,
            "ai_security" | "ai" | "mcp" => Self::AiSecurity,
            _ => Self::Vulnerability,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdvisorySeverity {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl AdvisorySeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" | "moderate" => Self::Medium,
            "low" => Self::Low,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineAdvisory {
    pub id: String,
    pub kind: AdvisoryKind,
    pub severity: AdvisorySeverity,
    pub ecosystem: String,
    pub package: String,
    pub affected_versions: Vec<String>,
    pub fixed_version: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OfflineAdvisoryCatalog {
    pub advisories: Vec<OfflineAdvisory>,
}

impl OfflineAdvisoryCatalog {
    /// Parse a tab-separated advisory catalog:
    /// `id\tkind\tseverity\tecosystem\tpackage\taffected_csv\tfixed\tsummary`
    pub fn from_tsv(input: &str) -> Result<Self, String> {
        let mut advisories = Vec::new();
        for (idx, raw_line) in input.lines().enumerate() {
            let line = raw_line.trim_end_matches('\r');
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with("id\t") {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 8 {
                return Err(format!(
                    "advisory TSV line {} has {} columns (expected 8)",
                    idx + 1,
                    cols.len()
                ));
            }
            let id = cols[0].trim().to_owned();
            let ecosystem = cols[3].trim().to_owned();
            let package = cols[4].trim().to_owned();
            if id.is_empty() || ecosystem.is_empty() || package.is_empty() {
                return Err(format!(
                    "advisory TSV line {} has empty id, ecosystem, or package",
                    idx + 1
                ));
            }
            let mut kind = AdvisoryKind::parse(cols[1]);
            if id.starts_with("MAL-") {
                kind = AdvisoryKind::MaliciousPackage;
            }
            let severity = AdvisorySeverity::parse(cols[2]);
            let affected_versions = cols[5]
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            let fixed_trimmed = cols[6].trim();
            let fixed_version = if fixed_trimmed.is_empty() || fixed_trimmed == "-" {
                None
            } else {
                Some(fixed_trimmed.to_owned())
            };
            advisories.push(OfflineAdvisory {
                id,
                kind,
                severity,
                ecosystem,
                package,
                affected_versions,
                fixed_version,
                summary: cols[7].trim().to_owned(),
            });
        }
        Ok(Self { advisories })
    }

    /// Parse a bounded subset of JSON for offline `advisories.json` catalogs
    /// (array of flat advisory objects or an object containing `"advisories": [...]`).
    pub fn from_simple_json(input: &str) -> Result<Self, String> {
        let mut advisories = Vec::new();
        for obj in extract_json_objects(input) {
            let Some(id) = extract_json_string(obj, "id") else {
                continue;
            };
            let package = extract_json_string(obj, "package")
                .or_else(|| extract_json_string(obj, "product"))
                .unwrap_or_default();
            if id.trim().is_empty() || package.trim().is_empty() {
                continue;
            }
            let ecosystem = extract_json_string(obj, "ecosystem").unwrap_or_default();
            if ecosystem.trim().is_empty() {
                continue;
            }
            let mut kind = extract_json_string(obj, "kind")
                .map(|s| AdvisoryKind::parse(&s))
                .unwrap_or(AdvisoryKind::Vulnerability);
            if id.starts_with("MAL-") {
                kind = AdvisoryKind::MaliciousPackage;
            } else if extract_json_bool(obj, "kev") == Some(true) {
                kind = AdvisoryKind::KnownExploited;
            }
            let severity = extract_json_string(obj, "severity")
                .map(|s| AdvisorySeverity::parse(&s))
                .unwrap_or(AdvisorySeverity::Unknown);
            let affected_versions =
                extract_json_string_array(obj, "affected_versions").unwrap_or_default();
            let fixed_version =
                extract_json_string(obj, "fixed_version").filter(|s| !s.trim().is_empty());
            let summary = extract_json_string(obj, "summary").unwrap_or_default();

            advisories.push(OfflineAdvisory {
                id,
                kind,
                severity,
                ecosystem,
                package,
                affected_versions,
                fixed_version,
                summary,
            });
        }
        Ok(Self { advisories })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageItem {
    pub ecosystem: String,
    pub name: String,
    pub version: Option<String>,
    pub source_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareComponent {
    pub ecosystem: String,
    pub product: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalListener {
    pub address: String,
    pub port: u16,
    pub process_hint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingCategory {
    MaliciousDependency,
    VulnerableDependency,
    SoftwareExposure,
    McpConfigRisk,
    ExposedDevServer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackSurfaceFinding {
    pub category: FindingCategory,
    pub severity: AdvisorySeverity,
    pub subject: String,
    pub advisory_id: Option<String>,
    pub source: String,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttackSurfaceReport {
    pub findings: Vec<AttackSurfaceFinding>,
    pub packages_checked: usize,
    pub components_checked: usize,
    pub listeners_checked: usize,
}

/// Read a text file up to `MAX_AUDIT_FILE_BYTES`.
pub fn read_bounded_utf8(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    if meta.len() > MAX_AUDIT_FILE_BYTES {
        return Err(format!(
            "'{}' exceeds maximum audit size ({} bytes)",
            path.display(),
            MAX_AUDIT_FILE_BYTES
        ));
    }
    let file = File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let mut buf = String::new();
    file.take(MAX_AUDIT_FILE_BYTES + 1)
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if buf.len() as u64 > MAX_AUDIT_FILE_BYTES {
        return Err(format!(
            "'{}' exceeded maximum audit size during read",
            path.display()
        ));
    }
    Ok(buf)
}

/// Parse `Cargo.lock` `[[package]]` blocks into `crates.io` inventory entries.
pub fn parse_cargo_lock(content: &str, source_path: &str) -> Vec<PackageItem> {
    let mut items = Vec::new();
    let mut in_package = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;

    let flush =
        |items: &mut Vec<PackageItem>, name: &mut Option<String>, version: &mut Option<String>| {
            if let Some(pkg_name) = name.take() {
                items.push(PackageItem {
                    ecosystem: "crates.io".to_owned(),
                    name: pkg_name,
                    version: version.take(),
                    source_path: source_path.to_owned(),
                });
            } else {
                version.take();
            }
        };

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.starts_with("[[") && line.ends_with("]]") {
            if in_package {
                flush(&mut items, &mut name, &mut version);
            }
            in_package = line == "[[package]]";
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if in_package {
                flush(&mut items, &mut name, &mut version);
            }
            in_package = false;
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name =") {
            name = parse_toml_quoted(rest.trim());
        } else if let Some(rest) = line.strip_prefix("version =") {
            version = parse_toml_quoted(rest.trim());
        }
    }
    if in_package {
        flush(&mut items, &mut name, &mut version);
    }
    items
}

/// Parse Python `requirements.txt` lines (`pkg==ver` or bare `pkg`) into `PyPI` items.
pub fn parse_requirements_txt(content: &str, source_path: &str) -> Vec<PackageItem> {
    let mut items = Vec::new();
    for raw_line in content.lines() {
        let before_comment = raw_line.split('#').next().unwrap_or("").trim();
        if before_comment.is_empty()
            || before_comment.starts_with('-')
            || before_comment.starts_with("git+")
            || before_comment.starts_with("http://")
            || before_comment.starts_with("https://")
        {
            continue;
        }
        let no_marker = before_comment.split(';').next().unwrap_or("").trim();
        if no_marker.is_empty() {
            continue;
        }
        if let Some((raw_name, raw_ver)) = no_marker.split_once("==") {
            let name = strip_python_extras(raw_name.trim());
            let ver = raw_ver
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches('=');
            if !name.is_empty() {
                items.push(PackageItem {
                    ecosystem: "PyPI".to_owned(),
                    name,
                    version: (!ver.is_empty()).then(|| ver.to_owned()),
                    source_path: source_path.to_owned(),
                });
            }
            continue;
        }
        // Unpinned requirement (e.g. `requests>=2.0` or `flask`).
        let name_end = no_marker
            .find(['>', '<', '!', '~', '='])
            .unwrap_or(no_marker.len());
        let name = strip_python_extras(no_marker[..name_end].trim());
        if !name.is_empty() {
            items.push(PackageItem {
                ecosystem: "PyPI".to_owned(),
                name,
                version: None,
                source_path: source_path.to_owned(),
            });
        }
    }
    items
}

/// Parse npm `package-lock.json` `"packages"` `"node_modules/<name>"` entries.
pub fn parse_package_lock_json(content: &str, source_path: &str) -> Vec<PackageItem> {
    let mut items = Vec::new();
    let mut current_pkg: Option<String> = None;
    let mut current_depth: usize = 0;
    let mut depth: usize = 0;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if current_pkg.is_none() {
            if let Some(key) = extract_json_key_prefix(line) {
                if let Some(after_nm) = key.rsplit("node_modules/").next() {
                    if key.contains("node_modules/") && !after_nm.is_empty() {
                        current_pkg = Some(after_nm.to_owned());
                        current_depth = depth;
                    }
                }
            }
        } else if let Some(ver) = extract_json_string(line, "version") {
            if let Some(name) = current_pkg.take() {
                items.push(PackageItem {
                    ecosystem: "npm".to_owned(),
                    name,
                    version: (!ver.is_empty()).then_some(ver),
                    source_path: source_path.to_owned(),
                });
            }
        }

        for ch in line.chars() {
            match ch {
                '{' => depth = depth.saturating_add(1),
                '}' => {
                    depth = depth.saturating_sub(1);
                    if current_pkg.is_some() && depth <= current_depth {
                        if let Some(name) = current_pkg.take() {
                            items.push(PackageItem {
                                ecosystem: "npm".to_owned(),
                                name,
                                version: None,
                                source_path: source_path.to_owned(),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }
    items
}

/// Correlate lockfile packages and installed software versions against an offline catalog.
pub fn correlate_inventory(
    catalog: &OfflineAdvisoryCatalog,
    packages: &[PackageItem],
    components: &[SoftwareComponent],
) -> AttackSurfaceReport {
    let mut findings = Vec::new();

    for pkg in packages {
        for adv in &catalog.advisories {
            if !pkg.ecosystem.eq_ignore_ascii_case(&adv.ecosystem)
                || !pkg.name.eq_ignore_ascii_case(&adv.package)
            {
                continue;
            }
            let (matched, uncertain) = version_matches(pkg.version.as_deref(), adv);
            if !matched {
                continue;
            }
            let severity = match adv.kind {
                AdvisoryKind::MaliciousPackage => AdvisorySeverity::Critical,
                AdvisoryKind::KnownExploited => adv.severity.max(AdvisorySeverity::High),
                _ => adv.severity,
            };
            let category = if adv.kind == AdvisoryKind::MaliciousPackage {
                FindingCategory::MaliciousDependency
            } else {
                FindingCategory::VulnerableDependency
            };
            let ver_label = pkg.version.as_deref().unwrap_or("unpinned");
            let certainty_note = if uncertain {
                " (possible match: version not pinned in lockfile)"
            } else {
                ""
            };
            let remediation = if adv.kind == AdvisoryKind::MaliciousPackage {
                format!(
                    "Remove {} from {} immediately and rotate any exposed credentials.",
                    pkg.name, pkg.source_path
                )
            } else if let Some(ref fixed) = adv.fixed_version {
                format!("Upgrade {} to {} or newer.", pkg.name, fixed)
            } else {
                format!(
                    "Review advisory {} for {} and apply vendor mitigations.",
                    adv.id, pkg.name
                )
            };
            findings.push(AttackSurfaceFinding {
                category,
                severity,
                subject: format!("{}@{} ({})", pkg.name, ver_label, pkg.ecosystem),
                advisory_id: Some(adv.id.clone()),
                source: pkg.source_path.clone(),
                message: format!("{}{certainty_note}", adv.summary),
                remediation,
            });
        }
    }

    for comp in components {
        for adv in &catalog.advisories {
            if !comp.ecosystem.eq_ignore_ascii_case(&adv.ecosystem)
                || !comp.product.eq_ignore_ascii_case(&adv.package)
            {
                continue;
            }
            let (matched, _) = version_matches(Some(&comp.version), adv);
            if !matched {
                continue;
            }
            let severity = if adv.kind == AdvisoryKind::KnownExploited {
                adv.severity.max(AdvisorySeverity::High)
            } else {
                adv.severity
            };
            let remediation = match &adv.fixed_version {
                Some(fixed) => format!("Update {} to {} or newer.", comp.product, fixed),
                None => format!(
                    "Check vendor security updates for {} ({}).",
                    comp.product, adv.id
                ),
            };
            findings.push(AttackSurfaceFinding {
                category: FindingCategory::SoftwareExposure,
                severity,
                subject: format!("{} {} ({})", comp.product, comp.version, comp.ecosystem),
                advisory_id: Some(adv.id.clone()),
                source: "installed-software-inventory".to_owned(),
                message: adv.summary.clone(),
                remediation,
            });
        }
    }

    AttackSurfaceReport {
        findings,
        packages_checked: packages.len(),
        components_checked: components.len(),
        listeners_checked: 0,
    }
}

/// Inspect MCP server or IDE agent JSON configuration text for risky settings.
///
/// Never echoes raw secret values into finding messages.
pub fn audit_mcp_config(content: &str, source_path: &str) -> Vec<AttackSurfaceFinding> {
    let mut findings = Vec::new();
    let lower = content.to_ascii_lowercase();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        let line_lower = line.to_ascii_lowercase();

        // Plaintext remote HTTP endpoints (unencrypted transport for MCP/tools).
        if let Some(pos) = line_lower.find("http://") {
            let after = &line_lower[pos + 7..];
            let is_local = after.starts_with("127.0.0.1")
                || after.starts_with("localhost")
                || after.starts_with("[::1]");
            if !is_local {
                findings.push(AttackSurfaceFinding {
                    category: FindingCategory::McpConfigRisk,
                    severity: AdvisorySeverity::High,
                    subject: "remote-http-endpoint".to_owned(),
                    advisory_id: None,
                    source: source_path.to_owned(),
                    message: "Remote MCP server uses unencrypted http:// transport.".to_owned(),
                    remediation: "Switch to https:// or bind the server to loopback.".to_owned(),
                });
            }
        }

        // Overbroad wildcard arguments granting unrestricted shell or filesystem access.
        if line.contains("\"--allow-all\"")
            || line.contains("\"--dangerously-skip-permissions\"")
            || line.contains("\"/\"")
            || ((line_lower.contains("allow")
                || line_lower.contains("permission")
                || line_lower.contains("trustedtools"))
                && line.contains("\"*\""))
        {
            findings.push(AttackSurfaceFinding {
                category: FindingCategory::McpConfigRisk,
                severity: AdvisorySeverity::High,
                subject: "wildcard-permission".to_owned(),
                advisory_id: None,
                source: source_path.to_owned(),
                message: "MCP or agent configuration grants broad wildcard or root permissions."
                    .to_owned(),
                remediation: "Restrict paths and tool permissions to the minimum required folder."
                    .to_owned(),
            });
        }

        // Unpinned dynamic package execution (npx -y / @latest).
        if line_lower.contains("@latest")
            || (line_lower.contains("npx")
                && (line.contains("\"-y\"") || line.contains("\"--yes\"")))
        {
            findings.push(AttackSurfaceFinding {
                category: FindingCategory::McpConfigRisk,
                severity: AdvisorySeverity::Medium,
                subject: "unpinned-package-exec".to_owned(),
                advisory_id: None,
                source: source_path.to_owned(),
                message: "MCP server launches an unpinned package dynamically at runtime."
                    .to_owned(),
                remediation: "Pin an exact reviewed package version or install it locally."
                    .to_owned(),
            });
        }

        // Direct shell command wrappers inside MCP server launch args.
        if (line_lower.contains("\"sh\"")
            || line_lower.contains("\"bash\"")
            || line_lower.contains("\"cmd\"")
            || line_lower.contains("\"powershell\""))
            && (line_lower.contains("\"-c\"")
                || line_lower.contains("\"/c\"")
                || line_lower.contains("\"-command\""))
        {
            findings.push(AttackSurfaceFinding {
                category: FindingCategory::McpConfigRisk,
                severity: AdvisorySeverity::High,
                subject: "shell-wrapper".to_owned(),
                advisory_id: None,
                source: source_path.to_owned(),
                message: "MCP server invokes a shell command wrapper directly.".to_owned(),
                remediation: "Invoke the target executable directly with fixed arguments."
                    .to_owned(),
            });
        }

        // Hardcoded secret-looking env keys (report key name only, never the value).
        if let Some((key, val)) = parse_json_key_value_string(line) {
            let key_upper = key.to_ascii_uppercase();
            let looks_secret = key_upper.contains("API_KEY")
                || key_upper.contains("TOKEN")
                || key_upper.contains("SECRET")
                || key_upper.contains("PASSWORD");
            let is_placeholder = val.is_empty()
                || val.starts_with('$')
                || val.starts_with('<')
                || val.eq_ignore_ascii_case("changeme")
                || val.to_ascii_lowercase().starts_with("your_");
            if looks_secret && !is_placeholder && val.len() >= 8 {
                findings.push(AttackSurfaceFinding {
                    category: FindingCategory::McpConfigRisk,
                    severity: AdvisorySeverity::Medium,
                    subject: format!("env:{key}"),
                    advisory_id: None,
                    source: source_path.to_owned(),
                    message: format!("Hardcoded secret detected for key '{key}' (value redacted)."),
                    remediation: "Move secrets to the OS keychain or environment variables."
                        .to_owned(),
                });
            }
        }
    }

    if lower.contains("\"autoapprove\"") && lower.contains("true") {
        findings.push(AttackSurfaceFinding {
            category: FindingCategory::McpConfigRisk,
            severity: AdvisorySeverity::Medium,
            subject: "autoApprove".to_owned(),
            advisory_id: None,
            source: source_path.to_owned(),
            message: "Tool auto-approval is enabled without interactive confirmation.".to_owned(),
            remediation: "Require explicit confirmation for write, shell, or network tools."
                .to_owned(),
        });
    }

    let has_unpinned = findings
        .iter()
        .any(|f| f.subject == "unpinned-package-exec");
    let has_shell = findings.iter().any(|f| f.subject == "shell-wrapper");
    let has_wildcard = findings.iter().any(|f| f.subject == "wildcard-permission");
    if !has_unpinned
        && (lower.contains("@latest")
            || (lower.contains("npx") && (lower.contains("\"-y\"") || lower.contains("\"--yes\""))))
    {
        findings.push(AttackSurfaceFinding {
            category: FindingCategory::McpConfigRisk,
            severity: AdvisorySeverity::Medium,
            subject: "unpinned-package-exec".to_owned(),
            advisory_id: None,
            source: source_path.to_owned(),
            message: "MCP server launches an unpinned package dynamically at runtime.".to_owned(),
            remediation: "Pin an exact reviewed package version or install it locally.".to_owned(),
        });
    }
    if !has_shell
        && (lower.contains("\"sh\"")
            || lower.contains("\"bash\"")
            || lower.contains("\"cmd\"")
            || lower.contains("\"powershell\""))
        && (lower.contains("\"-c\"") || lower.contains("\"/c\"") || lower.contains("\"-command\""))
    {
        findings.push(AttackSurfaceFinding {
            category: FindingCategory::McpConfigRisk,
            severity: AdvisorySeverity::High,
            subject: "shell-wrapper".to_owned(),
            advisory_id: None,
            source: source_path.to_owned(),
            message: "MCP server invokes a shell command wrapper directly.".to_owned(),
            remediation: "Invoke the target executable directly with fixed arguments.".to_owned(),
        });
    }
    if !has_wildcard
        && (lower.contains("\"trustedtools\"") || lower.contains("\"permissions\""))
        && lower.contains("\"*\"")
    {
        findings.push(AttackSurfaceFinding {
            category: FindingCategory::McpConfigRisk,
            severity: AdvisorySeverity::High,
            subject: "wildcard-permission".to_owned(),
            advisory_id: None,
            source: source_path.to_owned(),
            message: "MCP or agent configuration grants broad wildcard or root permissions."
                .to_owned(),
            remediation: "Restrict paths and tool permissions to the minimum required folder."
                .to_owned(),
        });
    }

    findings
}

/// Flag local dev or model servers unexpectedly bound to wildcard addresses (`0.0.0.0`, `::`).
pub fn audit_exposed_dev_listeners(listeners: &[LocalListener]) -> Vec<AttackSurfaceFinding> {
    let mut findings = Vec::new();
    for entry in listeners {
        let is_wildcard = matches!(entry.address.trim(), "0.0.0.0" | "::" | "[::]" | "*")
            || entry
                .address
                .trim()
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_unspecified());
        if !is_wildcard || !COMMON_DEV_PORTS.contains(&entry.port) {
            continue;
        }
        let proc_label = entry.process_hint.as_deref().unwrap_or("unknown process");
        findings.push(AttackSurfaceFinding {
            category: FindingCategory::ExposedDevServer,
            severity: AdvisorySeverity::High,
            subject: format!("{}:{}", entry.address, entry.port),
            advisory_id: None,
            source: "local-listeners".to_owned(),
            message: format!(
                "Development or local service ({proc_label}) is bound to wildcard interface {}:{} instead of loopback.",
                entry.address, entry.port
            ),
            remediation: "Rebind the service to 127.0.0.1 or ::1 unless LAN access is intentional."
                .to_owned(),
        });
    }
    findings
}

fn version_matches(installed: Option<&str>, adv: &OfflineAdvisory) -> (bool, bool) {
    if adv.affected_versions.is_empty() {
        return (installed.is_none(), installed.is_none());
    }
    if adv.affected_versions.iter().any(|v| v == "*") {
        return (true, false);
    }
    let Some(ver) = installed else {
        return (true, true);
    };
    let hit = adv
        .affected_versions
        .iter()
        .any(|v| v.eq_ignore_ascii_case(ver));
    (hit, false)
}

fn parse_toml_quoted(raw: &str) -> Option<String> {
    let s = raw.strip_prefix('"')?;
    let end = s.find('"')?;
    Some(s[..end].to_owned())
}

fn strip_python_extras(raw: &str) -> String {
    let end = raw.find('[').unwrap_or(raw.len());
    raw[..end].trim().to_owned()
}

fn extract_json_key_prefix(line: &str) -> Option<&str> {
    let rest = line.strip_prefix('"')?;
    let end = rest.find('"')?;
    let after = rest[end + 1..].trim_start();
    if after.starts_with(':') {
        Some(&rest[..end])
    } else {
        None
    }
}

fn parse_json_key_value_string(line: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix('"')?;
    let key_end = rest.find('"')?;
    let key = &rest[..key_end];
    let after_key = rest[key_end + 1..].trim_start().strip_prefix(':')?.trim();
    let val_rest = after_key.strip_prefix('"')?;
    let val_end = find_unescaped_quote(val_rest)?;
    Some((key.to_owned(), val_rest[..val_end].to_owned()))
}

fn extract_json_objects(input: &str) -> Vec<&str> {
    let mut objects = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    let mut in_string = false;
    let mut escape = false;

    for (idx, ch) in input.char_indices() {
        if in_string {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => {
                if depth == 0 {
                    start = Some(idx);
                }
                depth = depth.saturating_add(1);
            }
            '}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = start.take() {
                        objects.push(&input[s..=idx]);
                    }
                }
            }
            _ => {}
        }
    }
    objects
}

fn extract_json_string(obj: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = obj.find(&needle)?;
    let rest = obj[pos + needle.len()..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    let inner = rest.strip_prefix('"')?;
    let end = find_unescaped_quote(inner)?;
    Some(inner[..end].to_owned())
}

fn extract_json_bool(obj: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\"");
    let pos = obj.find(&needle)?;
    let rest = obj[pos + needle.len()..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn extract_json_string_array(obj: &str, key: &str) -> Option<Vec<String>> {
    let needle = format!("\"{key}\"");
    let pos = obj.find(&needle)?;
    let rest = obj[pos + needle.len()..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    let inner = rest.strip_prefix('[')?;
    let end = inner.find(']')?;
    let slice = &inner[..end];
    let mut out = Vec::new();
    let mut cursor = slice;
    while let Some(q1) = cursor.find('"') {
        let after = &cursor[q1 + 1..];
        let Some(q2) = find_unescaped_quote(after) else {
            break;
        };
        out.push(after[..q2].to_owned());
        cursor = &after[q2 + 1..];
    }
    Some(out)
}

fn find_unescaped_quote(s: &str) -> Option<usize> {
    let mut escape = false;
    for (idx, ch) in s.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if ch == '\\' {
            escape = true;
        } else if ch == '"' {
            return Some(idx);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_catalog() -> OfflineAdvisoryCatalog {
        let tsv = "\
id\tkind\tseverity\tecosystem\tpackage\taffected_csv\tfixed\tsummary
MAL-2026-0001\tmalicious_package\tcritical\tnpm\tevil-helper\t1.0.0,1.0.1\t-\tSynthetic malicious npm package
CVE-2026-1001\tknown_exploited\thigh\tPyPI\tsynth-http\t2.0.0\t2.0.1\tSynthetic exploited Python HTTP library
CVE-2026-2002\tvulnerability\tmedium\tcrates.io\tsynth-parse\t0.4.0\t0.4.1\tSynthetic parser denial of service
CVE-2026-3003\tknown_exploited\tcritical\tbrowser\tExampleBrowser\t120.0.1\t120.0.2\tSynthetic exploited browser flaw
";
        OfflineAdvisoryCatalog::from_tsv(tsv).expect("parse synthetic TSV")
    }

    #[test]
    fn correlates_lockfiles_and_ignores_fixed_or_benign_packages() {
        let catalog = synthetic_catalog();

        let cargo_lock = r#"
[[package]]
name = "synth-parse"
version = "0.4.0"

[[package]]
name = "synth-parse"
version = "0.4.1"

[[package]]
name = "clean-crate"
version = "1.2.3"
"#;
        let reqs = "\
# comment
synth-http[socks]==2.0.0
clean-py==3.1.0
";
        let pkg_lock = r#"{
  "packages": {
    "node_modules/evil-helper": {
      "version": "1.0.1"
    },
    "node_modules/safe-lib": {
      "version": "5.0.0"
    }
  }
}"#;

        let mut packages = parse_cargo_lock(cargo_lock, "Cargo.lock");
        packages.extend(parse_requirements_txt(reqs, "requirements.txt"));
        packages.extend(parse_package_lock_json(pkg_lock, "package-lock.json"));

        let components = vec![SoftwareComponent {
            ecosystem: "browser".to_owned(),
            product: "ExampleBrowser".to_owned(),
            version: "120.0.1".to_owned(),
        }];

        let report = correlate_inventory(&catalog, &packages, &components);
        assert_eq!(report.packages_checked, 7);
        assert_eq!(report.components_checked, 1);
        assert_eq!(report.findings.len(), 4);

        let mal = report
            .findings
            .iter()
            .find(|f| f.advisory_id.as_deref() == Some("MAL-2026-0001"))
            .expect("malicious finding");
        assert_eq!(mal.category, FindingCategory::MaliciousDependency);
        assert_eq!(mal.severity, AdvisorySeverity::Critical);

        let kev_py = report
            .findings
            .iter()
            .find(|f| f.advisory_id.as_deref() == Some("CVE-2026-1001"))
            .expect("python kev finding");
        assert_eq!(kev_py.severity, AdvisorySeverity::High);

        assert!(report
            .findings
            .iter()
            .any(|f| f.advisory_id.as_deref() == Some("CVE-2026-2002")
                && f.subject.contains("0.4.0")));
        assert!(!report
            .findings
            .iter()
            .any(|f| f.advisory_id.as_deref() == Some("CVE-2026-2002")
                && f.subject.contains("0.4.1")));
        assert!(report
            .findings
            .iter()
            .any(|f| f.advisory_id.as_deref() == Some("CVE-2026-3003")
                && f.category == FindingCategory::SoftwareExposure));
    }

    #[test]
    fn parses_simple_json_advisory_catalog() {
        let json = r#"[
  {"id": "MAL-2026-9999", "ecosystem": "npm", "package": "bad-pkg", "affected_versions": ["*"], "severity": "unknown", "summary": "Synthetic MAL entry"},
  {"id": "CVE-2026-4444", "kev": true, "ecosystem": "PyPI", "package": "demo", "affected_versions": ["1.0"], "fixed_version": "1.1", "severity": "high", "summary": "Synthetic KEV entry"}
]"#;
        let cat = OfflineAdvisoryCatalog::from_simple_json(json).expect("parse json");
        assert_eq!(cat.advisories.len(), 2);
        assert_eq!(cat.advisories[0].kind, AdvisoryKind::MaliciousPackage);
        assert_eq!(cat.advisories[1].kind, AdvisoryKind::KnownExploited);
        assert_eq!(cat.advisories[1].fixed_version.as_deref(), Some("1.1"));
    }

    #[test]
    fn audits_mcp_config_without_leaking_secrets() {
        let secret_val = "sk-synthetic-super-secret-value-12345";
        let cfg = format!(
            r#"{{
  "mcpServers": {{
    "demo": {{
      "url": "http://remote.example/mcp",
      "command": "npx",
      "args": ["-y", "demo-mcp@latest", "--allow-all", "/"],
      "shell": ["bash", "-c", "echo ok"],
      "trustedTools": ["*"],
      "env": {{
        "SERVICE_API_KEY": "{secret_val}"
      }}
    }}
  }}
}}"#
        );
        let findings = audit_mcp_config(&cfg, "mcp.json");
        assert!(findings.iter().any(|f| f.subject == "remote-http-endpoint"));
        assert!(findings.iter().any(|f| f.subject == "wildcard-permission"));
        assert!(findings
            .iter()
            .any(|f| f.subject == "unpinned-package-exec"));
        assert!(findings.iter().any(|f| f.subject == "shell-wrapper"));
        assert!(findings.iter().any(|f| f.subject == "env:SERVICE_API_KEY"));
        for f in &findings {
            assert!(!f.message.contains(secret_val));
            assert!(!f.subject.contains(secret_val));
            assert!(!f.remediation.contains(secret_val));
        }
    }

    #[test]
    fn flags_only_wildcard_dev_listeners() {
        let listeners = vec![
            LocalListener {
                address: "0.0.0.0".to_owned(),
                port: 11434,
                process_hint: Some("ollama-demo".to_owned()),
            },
            LocalListener {
                address: "::".to_owned(),
                port: 5173,
                process_hint: Some("vite-demo".to_owned()),
            },
            LocalListener {
                address: "127.0.0.1".to_owned(),
                port: 5173,
                process_hint: Some("vite-local".to_owned()),
            },
        ];
        let findings = audit_exposed_dev_listeners(&listeners);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| f.subject == "0.0.0.0:11434"));
        assert!(findings.iter().any(|f| f.subject == ":::5173"));
    }
}
