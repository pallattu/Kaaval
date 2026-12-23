//! Production vs dev/test dependency context filtering (`NK-1053`).
//!
//! Parses `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements.txt`,
//! `uv.lock`, and `Cargo.lock` using only the Rust standard library (`NK-962`)
//! and separates shipped production dependencies from dev, test, linter, and
//! build-only packages. Dev-only advisories are classified separately and never
//! silently dropped.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::audit::{AdvisoryKind, AdvisorySeverity, PackageItem};
use crate::feed_bundle::{AdvisoryStatus, RadarAdvisory};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DependencyScope {
    Production,
    Optional,
    Unknown,
    DevOnly,
}

impl DependencyScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Optional => "optional",
            Self::Unknown => "unknown",
            Self::DevOnly => "dev_only",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedPackage {
    pub ecosystem: String,
    pub name: String,
    pub version: Option<String>,
    pub scope: DependencyScope,
    pub direct: bool,
    pub source_path: String,
    pub scope_reason: String,
}

impl ScopedPackage {
    pub fn to_package_item(&self) -> PackageItem {
        PackageItem {
            ecosystem: self.ecosystem.clone(),
            name: self.name.clone(),
            version: self.version.clone(),
            source_path: self.source_path.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScopedAdvisoryFinding {
    pub advisory_id: String,
    pub kind: AdvisoryKind,
    pub severity: AdvisorySeverity,
    pub kev: bool,
    pub epss_score: Option<f64>,
    pub epss_date: Option<String>,
    pub ecosystem: String,
    pub package: String,
    pub version: Option<String>,
    pub fixed_version: Option<String>,
    pub scope: DependencyScope,
    pub scope_reason: String,
    pub source_path: String,
    pub summary: String,
    pub remediation: String,
    pub uncertain_version: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScopedAuditReport {
    pub production_findings: Vec<ScopedAdvisoryFinding>,
    pub dev_only_findings: Vec<ScopedAdvisoryFinding>,
    pub production_packages: usize,
    pub dev_only_packages: usize,
    pub optional_packages: usize,
    pub unknown_scope_packages: usize,
}

impl ScopedAuditReport {
    pub fn total_findings(&self) -> usize {
        self.production_findings.len() + self.dev_only_findings.len()
    }
}

fn normalize_pkg_key(ecosystem: &str, name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    if ecosystem.eq_ignore_ascii_case("PyPI") {
        // PEP 503 normalization treats '-', '_', and '.' as equivalent.
        let mut out = String::with_capacity(lower.len());
        let mut prev_dash = false;
        for ch in lower.chars() {
            if ch == '-' || ch == '_' || ch == '.' {
                if !prev_dash {
                    out.push('-');
                    prev_dash = true;
                }
            } else {
                out.push(ch);
                prev_dash = false;
            }
        }
        out
    } else {
        lower
    }
}

fn merge_scope(existing: DependencyScope, incoming: DependencyScope) -> DependencyScope {
    // Production always wins over Optional/Unknown/DevOnly so shared deps stay protected.
    match (existing, incoming) {
        (DependencyScope::Production, _) | (_, DependencyScope::Production) => {
            DependencyScope::Production
        }
        (DependencyScope::Unknown, _) | (_, DependencyScope::Unknown) => DependencyScope::Unknown,
        (DependencyScope::Optional, _) | (_, DependencyScope::Optional) => {
            DependencyScope::Optional
        }
        (DependencyScope::DevOnly, DependencyScope::DevOnly) => DependencyScope::DevOnly,
    }
}

fn insert_or_promote(
    map: &mut BTreeMap<(String, Option<String>), ScopedPackage>,
    pkg: ScopedPackage,
) {
    let key = (
        normalize_pkg_key(&pkg.ecosystem, &pkg.name),
        pkg.version.clone(),
    );
    if let Some(existing) = map.get_mut(&key) {
        let merged = merge_scope(existing.scope, pkg.scope);
        if merged != existing.scope {
            existing.scope = merged;
            existing.scope_reason =
                format!("promoted to {}: {}", merged.as_str(), pkg.scope_reason);
        }
        existing.direct |= pkg.direct;
    } else {
        map.insert(key, pkg);
    }
}

// ---------------------------------------------------------------------------
// Minimal JSON helpers for package-lock.json and package.json
// ---------------------------------------------------------------------------

fn decode_json_string(raw: &str) -> Option<(String, usize)> {
    let inner = raw.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = inner.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, idx + 2)),
            '\\' => match chars.next()?.1 {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

fn skip_ws(raw: &str, mut pos: usize) -> usize {
    let bytes = raw.as_bytes();
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos
}

fn find_matching_delim(raw: &str, start: usize, open: u8, close: u8) -> Option<usize> {
    let bytes = raw.as_bytes();
    if bytes.get(start) != Some(&open) {
        return None;
    }
    let mut depth = 0usize;
    let mut pos = start;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' => {
                let (_, consumed) = decode_json_string(&raw[pos..])?;
                pos += consumed;
            }
            b if b == open => {
                depth += 1;
                pos += 1;
            }
            b if b == close => {
                depth -= 1;
                if depth == 0 {
                    return Some(pos);
                }
                pos += 1;
            }
            _ => pos += 1,
        }
    }
    None
}

fn json_object_entries(obj: &str) -> Vec<(String, &str)> {
    let mut out = Vec::new();
    let bytes = obj.as_bytes();
    let mut pos = skip_ws(obj, 0);
    if bytes.get(pos) != Some(&b'{') {
        return out;
    }
    pos += 1;
    loop {
        pos = skip_ws(obj, pos);
        if pos >= bytes.len() || bytes[pos] == b'}' {
            break;
        }
        if bytes[pos] == b',' {
            pos += 1;
            continue;
        }
        if bytes[pos] != b'"' {
            break;
        }
        let Some((key, consumed)) = decode_json_string(&obj[pos..]) else {
            break;
        };
        pos = skip_ws(obj, pos + consumed);
        if bytes.get(pos) != Some(&b':') {
            break;
        }
        pos = skip_ws(obj, pos + 1);
        let val_start = pos;
        let val_end = match bytes.get(pos) {
            Some(b'"') => match decode_json_string(&obj[pos..]) {
                Some((_, c)) => pos + c,
                None => break,
            },
            Some(b'{') => match find_matching_delim(obj, pos, b'{', b'}') {
                Some(end) => end + 1,
                None => break,
            },
            Some(b'[') => match find_matching_delim(obj, pos, b'[', b']') {
                Some(end) => end + 1,
                None => break,
            },
            Some(_) => {
                let mut e = pos;
                while e < bytes.len() && !matches!(bytes[e], b',' | b'}' | b']') {
                    e += 1;
                }
                e
            }
            None => break,
        };
        out.push((key, obj[val_start..val_end].trim()));
        pos = val_end;
    }
    out
}

fn json_object_field<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    json_object_entries(obj)
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

fn json_str_field(obj: &str, key: &str) -> Option<String> {
    let raw = json_object_field(obj, key)?;
    decode_json_string(raw).map(|(s, _)| s)
}

fn json_bool_field(obj: &str, key: &str) -> Option<bool> {
    match json_object_field(obj, key)? {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_package_json_roots(
    package_json: &str,
) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
    let mut prod = BTreeSet::new();
    let mut dev = BTreeSet::new();
    let mut opt = BTreeSet::new();
    if let Some(obj) = json_object_field(package_json, "dependencies") {
        for (k, _) in json_object_entries(obj) {
            prod.insert(k.to_ascii_lowercase());
        }
    }
    if let Some(obj) = json_object_field(package_json, "devDependencies") {
        for (k, _) in json_object_entries(obj) {
            dev.insert(k.to_ascii_lowercase());
        }
    }
    if let Some(obj) = json_object_field(package_json, "optionalDependencies") {
        for (k, _) in json_object_entries(obj) {
            opt.insert(k.to_ascii_lowercase());
        }
    }
    (prod, dev, opt)
}

/// Parse npm `package-lock.json` (lockfileVersion 2/3) separating production vs dev/test packages.
pub fn parse_package_lock_scoped(
    lock_content: &str,
    package_json: Option<&str>,
    source_path: &str,
) -> Vec<ScopedPackage> {
    let (mut prod_roots, mut dev_roots, mut opt_roots) = package_json
        .map(parse_package_json_roots)
        .unwrap_or_default();

    let Some(packages_obj) = json_object_field(lock_content, "packages") else {
        return Vec::new();
    };
    let entries = json_object_entries(packages_obj);

    // Also harvest root "" dependencies from lockfile v2/v3 when available.
    for (path, obj) in &entries {
        if path.is_empty() {
            let (p, d, o) = parse_package_json_roots(obj);
            prod_roots.extend(p);
            dev_roots.extend(d);
            opt_roots.extend(o);
        }
    }

    let mut merged: BTreeMap<(String, Option<String>), ScopedPackage> = BTreeMap::new();
    for (path, obj) in entries {
        if !path.contains("node_modules/") {
            continue;
        }
        let Some(name) = path
            .rsplit("node_modules/")
            .next()
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let is_top_level = path.matches("node_modules/").count() == 1;
        let name_lower = name.to_ascii_lowercase();
        let version = json_str_field(obj, "version").filter(|s| !s.is_empty());
        let dev_flag = json_bool_field(obj, "dev").unwrap_or(false);
        let dev_opt_flag = json_bool_field(obj, "devOptional").unwrap_or(false);
        let opt_flag = json_bool_field(obj, "optional").unwrap_or(false);
        let direct = is_top_level
            && (prod_roots.contains(&name_lower)
                || dev_roots.contains(&name_lower)
                || opt_roots.contains(&name_lower));

        let (scope, reason) = if prod_roots.contains(&name_lower) && is_top_level {
            (
                DependencyScope::Production,
                "listed in dependencies".to_owned(),
            )
        } else if dev_flag || dev_opt_flag || (is_top_level && dev_roots.contains(&name_lower)) {
            let why = if dev_opt_flag {
                "marked devOptional in package-lock.json"
            } else if dev_flag {
                "marked dev: true in package-lock.json"
            } else {
                "listed in devDependencies"
            };
            (DependencyScope::DevOnly, why.to_owned())
        } else if opt_flag || (is_top_level && opt_roots.contains(&name_lower)) {
            (
                DependencyScope::Optional,
                "marked optional in package-lock.json".to_owned(),
            )
        } else {
            (
                DependencyScope::Production,
                "runtime dependency in package-lock.json".to_owned(),
            )
        };

        insert_or_promote(
            &mut merged,
            ScopedPackage {
                ecosystem: "npm".to_owned(),
                name: name.to_owned(),
                version,
                scope,
                direct,
                source_path: source_path.to_owned(),
                scope_reason: reason,
            },
        );
    }

    merged.into_values().collect()
}

// ---------------------------------------------------------------------------
// pnpm-lock.yaml (v6 and v9)
// ---------------------------------------------------------------------------

fn parse_pnpm_pkg_spec(raw_key: &str) -> Option<(String, String)> {
    let trimmed = raw_key
        .trim()
        .trim_end_matches(':')
        .trim_matches('\'')
        .trim_matches('"');
    let without_slash = trimmed.strip_prefix('/').unwrap_or(trimmed);
    // Strip peer dependency suffix like `(react@18.2.0)`.
    let base = without_slash
        .split('(')
        .next()
        .unwrap_or(without_slash)
        .trim();
    // Scoped packages start with `@scope/name@ver` or `@scope/name/ver`.
    if let Some(after_at) = base.strip_prefix('@') {
        let sep_pos = after_at.find('@').or_else(|| {
            let first = after_at.find('/')?;
            after_at[first + 1..].find('/').map(|i| first + 1 + i)
        })?;
        let name = format!("@{}", &after_at[..sep_pos]);
        let ver = after_at[sep_pos + 1..]
            .split('_')
            .next()
            .unwrap_or("")
            .trim();
        if !name.is_empty() && !ver.is_empty() {
            return Some((name, ver.to_owned()));
        }
    } else if let Some(sep_pos) = base.find('@').or_else(|| base.find('/')) {
        let name = base[..sep_pos].trim();
        let ver = base[sep_pos + 1..].split('_').next().unwrap_or("").trim();
        if !name.is_empty() && !ver.is_empty() {
            return Some((name.to_owned(), ver.to_owned()));
        }
    }
    None
}

/// Parse `pnpm-lock.yaml` (v6 and v9) separating production and dev-only dependency graphs.
pub fn parse_pnpm_lock_scoped(content: &str, source_path: &str) -> Vec<ScopedPackage> {
    let mut section = "";
    let mut sub_section = "";
    let mut current_pkg: Option<(String, String)> = None;
    let mut current_dev_flag = false;
    let mut in_pkg_deps = false;
    let mut current_importer_dep_name: Option<String> = None;

    let mut prod_direct: BTreeSet<String> = BTreeSet::new();
    let mut dev_direct: BTreeSet<String> = BTreeSet::new();
    let mut opt_direct: BTreeSet<String> = BTreeSet::new();
    let mut prod_roots: BTreeSet<(String, String)> = BTreeSet::new();
    let mut dev_roots: BTreeSet<(String, String)> = BTreeSet::new();
    let mut opt_roots: BTreeSet<(String, String)> = BTreeSet::new();

    let mut pkgs: BTreeMap<(String, String), bool> = BTreeMap::new();
    let mut edges: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();

    let flush_pkg = |current_pkg: &mut Option<(String, String)>,
                     current_dev_flag: &mut bool,
                     pkgs: &mut BTreeMap<(String, String), bool>| {
        if let Some(p) = current_pkg.take() {
            pkgs.entry(p)
                .and_modify(|d| *d &= *current_dev_flag)
                .or_insert(*current_dev_flag);
            *current_dev_flag = false;
        }
    };

    for raw_line in content.lines() {
        let line_no_cr = raw_line.trim_end_matches('\r');
        let trimmed = line_no_cr.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line_no_cr.len() - line_no_cr.trim_start().len();

        if indent == 0 && trimmed.ends_with(':') {
            flush_pkg(&mut current_pkg, &mut current_dev_flag, &mut pkgs);
            in_pkg_deps = false;
            current_importer_dep_name = None;
            section = trimmed.trim_end_matches(':');
            sub_section = "";
            continue;
        }

        match section {
            "dependencies" | "devDependencies" | "optionalDependencies" => {
                if indent == 2 && trimmed.ends_with(':') {
                    let dep_name = trimmed
                        .trim_end_matches(':')
                        .trim_matches('\'')
                        .trim_matches('"')
                        .to_ascii_lowercase();
                    current_importer_dep_name = Some(dep_name.clone());
                    match section {
                        "dependencies" => {
                            prod_direct.insert(dep_name);
                        }
                        "devDependencies" => {
                            dev_direct.insert(dep_name);
                        }
                        "optionalDependencies" => {
                            opt_direct.insert(dep_name);
                        }
                        _ => {}
                    }
                } else if indent >= 4 && trimmed.starts_with("version:") {
                    if let Some(ref dep_name) = current_importer_dep_name {
                        let ver_raw = trimmed.trim_start_matches("version:").trim();
                        let ver = ver_raw
                            .split('(')
                            .next()
                            .unwrap_or(ver_raw)
                            .trim_matches('\'')
                            .trim_matches('"')
                            .trim();
                        if !ver.is_empty() {
                            match section {
                                "dependencies" => {
                                    prod_roots.insert((dep_name.clone(), ver.to_owned()));
                                }
                                "devDependencies" => {
                                    dev_roots.insert((dep_name.clone(), ver.to_owned()));
                                }
                                "optionalDependencies" => {
                                    opt_roots.insert((dep_name.clone(), ver.to_owned()));
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            "importers" => {
                if indent == 4 && trimmed.ends_with(':') {
                    sub_section = trimmed.trim_end_matches(':');
                    current_importer_dep_name = None;
                } else if indent == 6 && trimmed.ends_with(':') {
                    let dep_name = trimmed
                        .trim_end_matches(':')
                        .trim_matches('\'')
                        .trim_matches('"')
                        .to_ascii_lowercase();
                    current_importer_dep_name = Some(dep_name.clone());
                    match sub_section {
                        "dependencies" => {
                            prod_direct.insert(dep_name);
                        }
                        "devDependencies" => {
                            dev_direct.insert(dep_name);
                        }
                        "optionalDependencies" => {
                            opt_direct.insert(dep_name);
                        }
                        _ => {}
                    }
                } else if indent >= 8 && trimmed.starts_with("version:") {
                    if let Some(ref dep_name) = current_importer_dep_name {
                        let ver_raw = trimmed.trim_start_matches("version:").trim();
                        let ver = ver_raw
                            .split('(')
                            .next()
                            .unwrap_or(ver_raw)
                            .trim_matches('\'')
                            .trim_matches('"')
                            .trim();
                        if !ver.is_empty() {
                            match sub_section {
                                "dependencies" => {
                                    prod_roots.insert((dep_name.clone(), ver.to_owned()));
                                }
                                "devDependencies" => {
                                    dev_roots.insert((dep_name.clone(), ver.to_owned()));
                                }
                                "optionalDependencies" => {
                                    opt_roots.insert((dep_name.clone(), ver.to_owned()));
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            "packages" | "snapshots" => {
                if indent == 2 && trimmed.contains(':') {
                    flush_pkg(&mut current_pkg, &mut current_dev_flag, &mut pkgs);
                    in_pkg_deps = false;
                    let key_part = if let Some(idx) = trimmed.rfind(':') {
                        &trimmed[..idx]
                    } else {
                        trimmed
                    };
                    current_pkg =
                        parse_pnpm_pkg_spec(key_part).map(|(n, v)| (n.to_ascii_lowercase(), v));
                } else if indent == 4 && trimmed.starts_with("dev:") {
                    let val = trimmed.trim_start_matches("dev:").trim();
                    if val == "true" {
                        current_dev_flag = true;
                    }
                    in_pkg_deps = false;
                } else if indent == 4
                    && matches!(trimmed, "dependencies:" | "optionalDependencies:")
                {
                    in_pkg_deps = true;
                } else if indent == 4 && trimmed.ends_with(':') {
                    in_pkg_deps = false;
                } else if indent >= 6 && in_pkg_deps {
                    if let (Some(ref parent), Some((dep_n, dep_v))) =
                        (&current_pkg, trimmed.split_once(':'))
                    {
                        let child_name = dep_n
                            .trim()
                            .trim_matches('\'')
                            .trim_matches('"')
                            .to_ascii_lowercase();
                        let child_ver = dep_v
                            .trim()
                            .split('(')
                            .next()
                            .unwrap_or("")
                            .trim_matches('\'')
                            .trim_matches('"')
                            .trim();
                        if !child_name.is_empty() && !child_ver.is_empty() {
                            edges
                                .entry(parent.clone())
                                .or_default()
                                .push((child_name, child_ver.to_owned()));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    flush_pkg(&mut current_pkg, &mut current_dev_flag, &mut pkgs);

    // Traverse production roots first through snapshot/package edges.
    let mut prod_reachable: BTreeSet<(String, String)> = BTreeSet::new();
    let mut queue: VecDeque<(String, String)> = prod_roots.iter().cloned().collect();
    while let Some(node) = queue.pop_front() {
        if !prod_reachable.insert(node.clone()) {
            continue;
        }
        if let Some(children) = edges.get(&node) {
            for child in children {
                queue.push_back(child.clone());
            }
        }
    }

    let mut opt_reachable: BTreeSet<(String, String)> = BTreeSet::new();
    let mut opt_q: VecDeque<(String, String)> = opt_roots.iter().cloned().collect();
    while let Some(node) = opt_q.pop_front() {
        if !opt_reachable.insert(node.clone()) {
            continue;
        }
        if let Some(children) = edges.get(&node) {
            for child in children {
                opt_q.push_back(child.clone());
            }
        }
    }

    let mut dev_reachable: BTreeSet<(String, String)> = BTreeSet::new();
    let mut dev_q: VecDeque<(String, String)> = dev_roots.iter().cloned().collect();
    while let Some(node) = dev_q.pop_front() {
        if !dev_reachable.insert(node.clone()) {
            continue;
        }
        if let Some(children) = edges.get(&node) {
            for child in children {
                dev_q.push_back(child.clone());
            }
        }
    }

    let mut out = Vec::new();
    for ((name, version), dev_flag) in pkgs {
        let key = (name.clone(), version.clone());
        let direct =
            prod_direct.contains(&name) || dev_direct.contains(&name) || opt_direct.contains(&name);
        let (scope, reason) = if prod_reachable.contains(&key) {
            (
                DependencyScope::Production,
                "reachable from pnpm dependencies".to_owned(),
            )
        } else if dev_flag || dev_reachable.contains(&key) {
            let why = if dev_flag {
                "marked dev: true in pnpm-lock.yaml"
            } else {
                "reachable only from pnpm devDependencies"
            };
            (DependencyScope::DevOnly, why.to_owned())
        } else if opt_reachable.contains(&key) {
            (
                DependencyScope::Optional,
                "reachable from pnpm optionalDependencies".to_owned(),
            )
        } else if !prod_roots.is_empty() || !dev_roots.is_empty() {
            (
                DependencyScope::Unknown,
                "not linked to root importers in pnpm-lock.yaml".to_owned(),
            )
        } else {
            (
                DependencyScope::Unknown,
                "no importer scope metadata in pnpm-lock.yaml".to_owned(),
            )
        };
        out.push(ScopedPackage {
            ecosystem: "npm".to_owned(),
            name,
            version: Some(version),
            scope,
            direct,
            source_path: source_path.to_owned(),
            scope_reason: reason,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// yarn.lock (v1 classic and Berry v2+)
// ---------------------------------------------------------------------------

struct YarnBlock {
    name: String,
    version: Option<String>,
    deps: Vec<String>,
}

fn yarn_header_name(line: &str) -> Option<String> {
    let first = line.split(',').next()?.trim().trim_end_matches(':');
    let unquoted = first.trim_matches('"').trim_matches('\'');
    let raw = if let Some(after_at) = unquoted.strip_prefix('@') {
        let idx = after_at.find('@')?;
        format!("@{}", &after_at[..idx])
    } else {
        let idx = unquoted.find('@')?;
        unquoted[..idx].to_owned()
    };
    let cleaned = raw.trim().to_ascii_lowercase();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Parse `yarn.lock` (v1 or Berry). Requires `package_json` to classify prod vs dev;
/// otherwise marks packages honestly as `DependencyScope::Unknown`.
pub fn parse_yarn_lock_scoped(
    lock_content: &str,
    package_json: Option<&str>,
    source_path: &str,
) -> Vec<ScopedPackage> {
    let mut blocks: Vec<YarnBlock> = Vec::new();
    let mut current: Option<YarnBlock> = None;
    let mut in_deps = false;

    for raw_line in lock_content.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 && trimmed.ends_with(':') {
            if let Some(b) = current.take() {
                blocks.push(b);
            }
            in_deps = false;
            if trimmed == "__metadata:" {
                continue;
            }
            if let Some(name) = yarn_header_name(trimmed) {
                current = Some(YarnBlock {
                    name,
                    version: None,
                    deps: Vec::new(),
                });
            }
            continue;
        }
        let Some(ref mut blk) = current else {
            continue;
        };
        if indent == 2 {
            in_deps = false;
            if let Some(rest) = trimmed
                .strip_prefix("version:")
                .or_else(|| trimmed.strip_prefix("version "))
            {
                let v = rest.trim().trim_matches('"').trim_matches('\'');
                if !v.is_empty() && !v.starts_with("0.0.0-use.local") {
                    blk.version = Some(v.to_owned());
                }
            } else if trimmed == "dependencies:" || trimmed == "optionalDependencies:" {
                in_deps = true;
            }
        } else if indent >= 4 && in_deps {
            let dep_tok = if let Some((k, _)) = trimmed.split_once(':') {
                k
            } else {
                trimmed.split_whitespace().next().unwrap_or("")
            };
            let dep_name = dep_tok
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            if !dep_name.is_empty() {
                blk.deps.push(dep_name);
            }
        }
    }
    if let Some(b) = current.take() {
        blocks.push(b);
    }

    let Some(pkg_json) = package_json else {
        let mut merged = BTreeMap::new();
        for blk in blocks {
            insert_or_promote(
                &mut merged,
                ScopedPackage {
                    ecosystem: "npm".to_owned(),
                    name: blk.name,
                    version: blk.version,
                    scope: DependencyScope::Unknown,
                    direct: false,
                    source_path: source_path.to_owned(),
                    scope_reason: "package.json not provided for yarn.lock scope resolution"
                        .to_owned(),
                },
            );
        }
        return merged.into_values().collect();
    };

    let (prod_roots, dev_roots, opt_roots) = parse_package_json_roots(pkg_json);
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for blk in &blocks {
        adj.entry(blk.name.clone())
            .or_default()
            .extend(blk.deps.iter().cloned());
    }

    let walk = |roots: &BTreeSet<String>| -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut q: VecDeque<String> = roots.iter().cloned().collect();
        while let Some(name) = q.pop_front() {
            if !seen.insert(name.clone()) {
                continue;
            }
            if let Some(children) = adj.get(&name) {
                for c in children {
                    q.push_back(c.clone());
                }
            }
        }
        seen
    };

    let prod_reach = walk(&prod_roots);
    let opt_reach = walk(&opt_roots);
    let dev_reach = walk(&dev_roots);

    let mut merged = BTreeMap::new();
    for blk in blocks {
        let direct = prod_roots.contains(&blk.name)
            || dev_roots.contains(&blk.name)
            || opt_roots.contains(&blk.name);
        let (scope, reason) = if prod_reach.contains(&blk.name) {
            (
                DependencyScope::Production,
                "reachable from package.json dependencies".to_owned(),
            )
        } else if dev_reach.contains(&blk.name) {
            (
                DependencyScope::DevOnly,
                "reachable only from package.json devDependencies".to_owned(),
            )
        } else if opt_reach.contains(&blk.name) {
            (
                DependencyScope::Optional,
                "reachable from package.json optionalDependencies".to_owned(),
            )
        } else {
            (
                DependencyScope::Unknown,
                "unreferenced by package.json root dependencies".to_owned(),
            )
        };
        insert_or_promote(
            &mut merged,
            ScopedPackage {
                ecosystem: "npm".to_owned(),
                name: blk.name,
                version: blk.version,
                scope,
                direct,
                source_path: source_path.to_owned(),
                scope_reason: reason,
            },
        );
    }
    merged.into_values().collect()
}

// ---------------------------------------------------------------------------
// requirements.txt (filename heuristics + inline section comments)
// ---------------------------------------------------------------------------

fn is_dev_requirements_filename(source_path: &str) -> bool {
    let fname = source_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(source_path)
        .to_ascii_lowercase();
    fname.contains("dev")
        || fname.contains("test")
        || fname.contains("lint")
        || fname.contains("build")
}

/// Parse Python `requirements*.txt` separating production vs dev/test/lint/build dependencies.
pub fn parse_requirements_scoped(content: &str, source_path: &str) -> Vec<ScopedPackage> {
    let file_is_dev = is_dev_requirements_filename(source_path);
    let mut active_scope = if file_is_dev {
        DependencyScope::DevOnly
    } else {
        DependencyScope::Production
    };
    let mut active_reason = if file_is_dev {
        "dev/test/lint/build requirements file".to_owned()
    } else {
        "runtime requirements.txt".to_owned()
    };

    let mut out = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if let Some(comment) = trimmed.strip_prefix('#') {
            let low = comment.trim().to_ascii_lowercase();
            if low.starts_with("dev")
                || low.starts_with("test")
                || low.starts_with("lint")
                || low.starts_with("build")
            {
                active_scope = DependencyScope::DevOnly;
                active_reason = format!("marked '# {}' in requirements file", comment.trim());
            } else if low.starts_with("prod") || low.starts_with("runtime") {
                active_scope = DependencyScope::Production;
                active_reason = format!("marked '# {}' in requirements file", comment.trim());
            }
            continue;
        }
        let parsed = crate::audit::parse_requirements_txt(raw_line, source_path);
        for item in parsed {
            out.push(ScopedPackage {
                ecosystem: "PyPI".to_owned(),
                name: item.name,
                version: item.version,
                scope: active_scope,
                direct: true,
                source_path: source_path.to_owned(),
                scope_reason: active_reason.clone(),
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// uv.lock + optional pyproject.toml
// ---------------------------------------------------------------------------

struct UvPackage {
    name: String,
    version: Option<String>,
    is_root: bool,
    deps: Vec<String>,
    dev_deps: Vec<String>,
    opt_deps: Vec<String>,
}

fn parse_quoted_name_field(line: &str) -> Option<String> {
    let start = line.find('"')? + 1;
    let end = start + line[start..].find('"')?;
    Some(line[start..end].to_owned())
}

fn extract_inline_dep_names(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(pos) = rest.find("name = \"") {
        let after = &rest[pos + 8..];
        if let Some(end) = after.find('"') {
            out.push(normalize_pkg_key("PyPI", &after[..end]));
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    out
}

fn parse_pyproject_roots(pyproject: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut prod = BTreeSet::new();
    let mut dev = BTreeSet::new();
    let mut section = String::new();
    let mut in_array = false;
    let mut array_is_dev = false;

    for raw_line in pyproject.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            in_array = false;
            continue;
        }
        let extract_req_name = |raw_item: &str| -> Option<String> {
            let s = raw_item.trim().trim_matches('"').trim_matches('\'');
            let end = s
                .find(['>', '<', '=', '!', '~', '[', ';', ' '])
                .unwrap_or(s.len());
            let name = normalize_pkg_key("PyPI", &s[..end]);
            (!name.is_empty()).then_some(name)
        };

        if in_array {
            if let Some(end_idx) = line.find(']') {
                for tok in line[..end_idx].split(',') {
                    if let Some(n) = extract_req_name(tok) {
                        if array_is_dev {
                            dev.insert(n);
                        } else {
                            prod.insert(n);
                        }
                    }
                }
                in_array = false;
            } else {
                for tok in line.split(',') {
                    if let Some(n) = extract_req_name(tok) {
                        if array_is_dev {
                            dev.insert(n);
                        } else {
                            prod.insert(n);
                        }
                    }
                }
            }
            continue;
        }

        let is_prod_entry = section == "project" && line.starts_with("dependencies");
        let is_dev_entry = section == "dependency-groups"
            || (section == "tool.uv" && line.starts_with("dev-dependencies"))
            || (section == "project.optional-dependencies"
                && (line.starts_with("dev")
                    || line.starts_with("test")
                    || line.starts_with("lint")));
        if (is_prod_entry || is_dev_entry) && line.contains('[') {
            let after_bracket = line.split('[').nth(1).unwrap_or("");
            if let Some(end_idx) = after_bracket.find(']') {
                for tok in after_bracket[..end_idx].split(',') {
                    if let Some(n) = extract_req_name(tok) {
                        if is_dev_entry {
                            dev.insert(n);
                        } else {
                            prod.insert(n);
                        }
                    }
                }
            } else {
                array_is_dev = is_dev_entry;
                in_array = true;
                for tok in after_bracket.split(',') {
                    if let Some(n) = extract_req_name(tok) {
                        if is_dev_entry {
                            dev.insert(n);
                        } else {
                            prod.insert(n);
                        }
                    }
                }
            }
        }
    }
    (prod, dev)
}

/// Parse `uv.lock` separating shipped production packages from dev/test/lint dependency groups.
pub fn parse_uv_lock_scoped(
    lock_content: &str,
    pyproject_toml: Option<&str>,
    source_path: &str,
) -> Vec<ScopedPackage> {
    let mut packages: Vec<UvPackage> = Vec::new();
    let mut cur: Option<UvPackage> = None;
    let mut section = String::new();
    let mut active_list: Option<&'static str> = None;

    for raw_line in lock_content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[package]]" {
            if let Some(p) = cur.take() {
                packages.push(p);
            }
            cur = Some(UvPackage {
                name: String::new(),
                version: None,
                is_root: false,
                deps: Vec::new(),
                dev_deps: Vec::new(),
                opt_deps: Vec::new(),
            });
            section = "package".to_owned();
            active_list = None;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            active_list = None;
            continue;
        }
        let Some(ref mut pkg) = cur else {
            continue;
        };

        if let Some(list_kind) = active_list {
            let names = extract_inline_dep_names(line);
            match list_kind {
                "prod" => pkg.deps.extend(names),
                "dev" => pkg.dev_deps.extend(names),
                "opt" => pkg.opt_deps.extend(names),
                _ => {}
            }
            if line.ends_with(']') {
                active_list = None;
            }
            continue;
        }

        if section == "package" {
            if line.starts_with("name =") {
                if let Some(n) = parse_quoted_name_field(line) {
                    pkg.name = normalize_pkg_key("PyPI", &n);
                }
            } else if line.starts_with("version =") {
                pkg.version = parse_quoted_name_field(line);
            } else if line.starts_with("source =")
                && (line.contains("virtual =") || line.contains("editable ="))
            {
                pkg.is_root = true;
            } else if line.starts_with("dependencies =") {
                pkg.deps.extend(extract_inline_dep_names(line));
                if !line.ends_with(']') {
                    active_list = Some("prod");
                }
            }
        } else if section == "package.dev-dependencies" {
            if line.contains('[') {
                pkg.dev_deps.extend(extract_inline_dep_names(line));
                if !line.ends_with(']') {
                    active_list = Some("dev");
                }
            }
        } else if section == "package.optional-dependencies" && line.contains('[') {
            let low = line.to_ascii_lowercase();
            let is_dev_extra =
                low.starts_with("dev") || low.starts_with("test") || low.starts_with("lint");
            let names = extract_inline_dep_names(line);
            if is_dev_extra {
                pkg.dev_deps.extend(names);
            } else {
                pkg.opt_deps.extend(names);
            }
            if !line.ends_with(']') {
                active_list = Some(if is_dev_extra { "dev" } else { "opt" });
            }
        }
    }
    if let Some(p) = cur.take() {
        packages.push(p);
    }

    let (mut prod_roots, mut dev_roots) = pyproject_toml
        .map(parse_pyproject_roots)
        .unwrap_or_default();
    let mut opt_roots = BTreeSet::new();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut root_names = BTreeSet::new();

    for p in &packages {
        if p.is_root {
            root_names.insert(p.name.clone());
            prod_roots.extend(p.deps.iter().cloned());
            dev_roots.extend(p.dev_deps.iter().cloned());
            opt_roots.extend(p.opt_deps.iter().cloned());
        } else {
            let entry = adj.entry(p.name.clone()).or_default();
            entry.extend(p.deps.iter().cloned());
            entry.extend(p.opt_deps.iter().cloned());
        }
    }

    let walk = |roots: &BTreeSet<String>| -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut q: VecDeque<String> = roots.iter().cloned().collect();
        while let Some(name) = q.pop_front() {
            if !seen.insert(name.clone()) {
                continue;
            }
            if let Some(children) = adj.get(&name) {
                for c in children {
                    q.push_back(c.clone());
                }
            }
        }
        seen
    };

    let has_roots = !prod_roots.is_empty() || !dev_roots.is_empty() || !opt_roots.is_empty();
    let prod_reach = walk(&prod_roots);
    let dev_reach = walk(&dev_roots);
    let opt_reach = walk(&opt_roots);

    let mut out = Vec::new();
    for p in packages {
        if root_names.contains(&p.name) || p.name.is_empty() {
            continue;
        }
        let direct = prod_roots.contains(&p.name)
            || dev_roots.contains(&p.name)
            || opt_roots.contains(&p.name);
        let (scope, reason) = if !has_roots {
            (
                DependencyScope::Unknown,
                "no workspace root or pyproject.toml provided for uv.lock".to_owned(),
            )
        } else if prod_reach.contains(&p.name) {
            (
                DependencyScope::Production,
                "reachable from project dependencies in uv.lock".to_owned(),
            )
        } else if dev_reach.contains(&p.name) {
            (
                DependencyScope::DevOnly,
                "reachable only from dev/test/lint dependency groups in uv.lock".to_owned(),
            )
        } else if opt_reach.contains(&p.name) {
            (
                DependencyScope::Optional,
                "reachable from optional dependencies in uv.lock".to_owned(),
            )
        } else {
            (
                DependencyScope::Unknown,
                "unreferenced by detected root dependencies in uv.lock".to_owned(),
            )
        };
        out.push(ScopedPackage {
            ecosystem: "PyPI".to_owned(),
            name: p.name,
            version: p.version,
            scope,
            direct,
            source_path: source_path.to_owned(),
            scope_reason: reason,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Cargo.lock + optional Cargo.toml
// ---------------------------------------------------------------------------

struct CargoPkg {
    name: String,
    version: Option<String>,
    deps: Vec<String>,
}

fn parse_cargo_toml_roots(cargo_toml: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut prod = BTreeSet::new();
    let mut dev = BTreeSet::new();
    let mut section = String::new();

    for raw_line in cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((key, _)) = line.split_once('=') else {
            continue;
        };
        let dep_name = key.trim().trim_matches('"').to_ascii_lowercase();
        if dep_name.is_empty() {
            continue;
        }
        if section == "dependencies" || section.ends_with(".dependencies") {
            prod.insert(dep_name);
        } else if section == "dev-dependencies"
            || section == "build-dependencies"
            || section.ends_with(".dev-dependencies")
            || section.ends_with(".build-dependencies")
        {
            dev.insert(dep_name);
        }
    }
    (prod, dev)
}

/// Parse `Cargo.lock` separating `[dependencies]` from `[dev-dependencies]` and `[build-dependencies]`.
pub fn parse_cargo_lock_scoped(
    lock_content: &str,
    cargo_toml: Option<&str>,
    source_path: &str,
) -> Vec<ScopedPackage> {
    let mut pkgs: Vec<CargoPkg> = Vec::new();
    let mut cur: Option<CargoPkg> = None;
    let mut in_deps = false;

    for raw_line in lock_content.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            if let Some(p) = cur.take() {
                pkgs.push(p);
            }
            cur = Some(CargoPkg {
                name: String::new(),
                version: None,
                deps: Vec::new(),
            });
            in_deps = false;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(p) = cur.take() {
                pkgs.push(p);
            }
            in_deps = false;
            continue;
        }
        let Some(ref mut p) = cur else {
            continue;
        };
        if in_deps {
            if let Some(dep_raw) = parse_quoted_name_field(line) {
                if let Some(name) = dep_raw.split_whitespace().next() {
                    p.deps.push(name.to_ascii_lowercase());
                }
            }
            if line.ends_with(']') {
                in_deps = false;
            }
            continue;
        }
        if line.starts_with("name =") {
            if let Some(n) = parse_quoted_name_field(line) {
                p.name = n.to_ascii_lowercase();
            }
        } else if line.starts_with("version =") {
            p.version = parse_quoted_name_field(line);
        } else if line.starts_with("dependencies =") {
            if let Some(dep_raw) = parse_quoted_name_field(line) {
                if let Some(name) = dep_raw.split_whitespace().next() {
                    p.deps.push(name.to_ascii_lowercase());
                }
            }
            if !line.ends_with(']') {
                in_deps = true;
            }
        }
    }
    if let Some(p) = cur.take() {
        pkgs.push(p);
    }

    let Some(toml) = cargo_toml else {
        return pkgs
            .into_iter()
            .filter(|p| !p.name.is_empty())
            .map(|p| ScopedPackage {
                ecosystem: "crates.io".to_owned(),
                name: p.name,
                version: p.version,
                scope: DependencyScope::Unknown,
                direct: false,
                source_path: source_path.to_owned(),
                scope_reason: "Cargo.toml not provided for Cargo.lock scope resolution".to_owned(),
            })
            .collect();
    };

    let (prod_roots, dev_roots) = parse_cargo_toml_roots(toml);
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in &pkgs {
        adj.entry(p.name.clone())
            .or_default()
            .extend(p.deps.iter().cloned());
    }

    let walk = |roots: &BTreeSet<String>| -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut q: VecDeque<String> = roots.iter().cloned().collect();
        while let Some(name) = q.pop_front() {
            if !seen.insert(name.clone()) {
                continue;
            }
            if let Some(children) = adj.get(&name) {
                for c in children {
                    q.push_back(c.clone());
                }
            }
        }
        seen
    };

    let prod_reach = walk(&prod_roots);
    let dev_reach = walk(&dev_roots);

    pkgs.into_iter()
        .filter(|p| !p.name.is_empty())
        .map(|p| {
            let direct = prod_roots.contains(&p.name) || dev_roots.contains(&p.name);
            let (scope, reason) = if prod_reach.contains(&p.name) {
                (
                    DependencyScope::Production,
                    "reachable from Cargo.toml [dependencies]".to_owned(),
                )
            } else if dev_reach.contains(&p.name) {
                (
                    DependencyScope::DevOnly,
                    "reachable only from [dev-dependencies]/[build-dependencies]".to_owned(),
                )
            } else {
                (
                    DependencyScope::Unknown,
                    "unreferenced by Cargo.toml dependencies".to_owned(),
                )
            };
            ScopedPackage {
                ecosystem: "crates.io".to_owned(),
                name: p.name,
                version: p.version,
                scope,
                direct,
                source_path: source_path.to_owned(),
                scope_reason: reason,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Scoped correlation (never silently drops dev-only findings)
// ---------------------------------------------------------------------------

/// Correlate scoped packages against active `RadarAdvisory` records, separating
/// shipped production findings from dev/test/build-only findings without dropping either.
pub fn correlate_scoped_inventory(
    advisories: &[RadarAdvisory],
    packages: &[ScopedPackage],
) -> ScopedAuditReport {
    let mut report = ScopedAuditReport::default();

    for pkg in packages {
        match pkg.scope {
            DependencyScope::Production => report.production_packages += 1,
            DependencyScope::DevOnly => report.dev_only_packages += 1,
            DependencyScope::Optional => report.optional_packages += 1,
            DependencyScope::Unknown => report.unknown_scope_packages += 1,
        }

        let pkg_key = normalize_pkg_key(&pkg.ecosystem, &pkg.name);
        for adv in advisories {
            if adv.status != AdvisoryStatus::Active {
                continue;
            }
            if !pkg.ecosystem.eq_ignore_ascii_case(&adv.ecosystem) {
                continue;
            }
            if pkg_key != normalize_pkg_key(&adv.ecosystem, &adv.package) {
                continue;
            }

            let (matched, uncertain_version) = if adv.affected_versions.is_empty() {
                (pkg.version.is_none(), pkg.version.is_none())
            } else if adv.affected_versions.iter().any(|v| v == "*") {
                (true, false)
            } else if let Some(ref ver) = pkg.version {
                (
                    adv.affected_versions
                        .iter()
                        .any(|v| v.eq_ignore_ascii_case(ver)),
                    false,
                )
            } else {
                (true, true)
            };
            if !matched {
                continue;
            }

            let effective_kind = if adv.id.starts_with("MAL-") {
                AdvisoryKind::MaliciousPackage
            } else if adv.kev && adv.kind == AdvisoryKind::Vulnerability {
                AdvisoryKind::KnownExploited
            } else {
                adv.kind
            };
            let severity = match effective_kind {
                AdvisoryKind::MaliciousPackage => AdvisorySeverity::Critical,
                AdvisoryKind::KnownExploited => adv.severity.max(AdvisorySeverity::High),
                _ => adv.severity,
            };
            let remediation = if effective_kind == AdvisoryKind::MaliciousPackage {
                format!(
                    "Remove {} from {} immediately and rotate exposed credentials.",
                    pkg.name, pkg.source_path
                )
            } else if let Some(ref fixed) = adv.fixed_version {
                format!("Upgrade {} to {} or newer.", pkg.name, fixed)
            } else {
                format!("Review advisory {} for {}.", adv.id, pkg.name)
            };

            let finding = ScopedAdvisoryFinding {
                advisory_id: adv.id.clone(),
                kind: effective_kind,
                severity,
                kev: adv.kev,
                epss_score: adv.epss_score,
                epss_date: adv.epss_date.clone(),
                ecosystem: pkg.ecosystem.clone(),
                package: pkg.name.clone(),
                version: pkg.version.clone(),
                fixed_version: adv.fixed_version.clone(),
                scope: pkg.scope,
                scope_reason: pkg.scope_reason.clone(),
                source_path: pkg.source_path.clone(),
                summary: adv.summary.clone(),
                remediation,
                uncertain_version,
            };
            if pkg.scope == DependencyScope::DevOnly {
                report.dev_only_findings.push(finding);
            } else {
                report.production_findings.push(finding);
            }
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adv(id: &str, eco: &str, pkg: &str, vers: &[&str], kind: AdvisoryKind) -> RadarAdvisory {
        RadarAdvisory {
            id: id.to_owned(),
            aliases: vec![],
            kind,
            severity: AdvisorySeverity::High,
            ecosystem: eco.to_owned(),
            package: pkg.to_owned(),
            affected_versions: vers.iter().map(|s| (*s).to_owned()).collect(),
            fixed_version: Some("9.9.9".to_owned()),
            kev: kind == AdvisoryKind::KnownExploited,
            kev_date_added: None,
            epss_score: None,
            epss_percentile: None,
            epss_date: None,
            sources: vec!["osv".to_owned()],
            status: AdvisoryStatus::Active,
            summary: format!("Synthetic advisory for {pkg}"),
        }
    }

    #[test]
    fn npm_package_lock_separates_prod_dev_and_promotes_shared_packages() {
        let lock = r#"{
  "name": "demo-app",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "dependencies": { "express": "4.18.2" },
      "devDependencies": { "eslint": "8.57.0" }
    },
    "node_modules/express": { "version": "4.18.2" },
    "node_modules/eslint": { "version": "8.57.0", "dev": true },
    "node_modules/shared-util": { "version": "1.0.0", "dev": true },
    "node_modules/express/node_modules/shared-util": { "version": "1.0.0" }
  }
}"#;
        let pkgs = parse_package_lock_scoped(lock, None, "package-lock.json");
        let by_name: BTreeMap<_, _> = pkgs.iter().map(|p| (p.name.as_str(), p.scope)).collect();
        assert_eq!(by_name.get("express"), Some(&DependencyScope::Production));
        assert_eq!(by_name.get("eslint"), Some(&DependencyScope::DevOnly));
        assert_eq!(
            by_name.get("shared-util"),
            Some(&DependencyScope::Production)
        );
    }

    #[test]
    fn pnpm_lock_v9_traverses_prod_and_dev_graphs() {
        let pnpm = r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      prod-top:
        version: 1.0.0
    devDependencies:
      dev-top:
        version: 2.0.0
packages:
  prod-top@1.0.0: {}
  dev-top@2.0.0: {}
  shared-sub@3.0.0: {}
  dev-sub@4.0.0: {}
snapshots:
  prod-top@1.0.0:
    dependencies:
      shared-sub: 3.0.0
  dev-top@2.0.0:
    dependencies:
      shared-sub: 3.0.0
      dev-sub: 4.0.0
  shared-sub@3.0.0: {}
  dev-sub@4.0.0: {}
"#;
        let pkgs = parse_pnpm_lock_scoped(pnpm, "pnpm-lock.yaml");
        let by_name: BTreeMap<_, _> = pkgs.iter().map(|p| (p.name.as_str(), p.scope)).collect();
        assert_eq!(by_name.get("prod-top"), Some(&DependencyScope::Production));
        assert_eq!(
            by_name.get("shared-sub"),
            Some(&DependencyScope::Production)
        );
        assert_eq!(by_name.get("dev-top"), Some(&DependencyScope::DevOnly));
        assert_eq!(by_name.get("dev-sub"), Some(&DependencyScope::DevOnly));
    }

    #[test]
    fn yarn_lock_uses_package_json_or_reports_unknown_honestly() {
        let yarn = r#"# yarn lockfile v1
"express@^4.18.2":
  version "4.18.2"
  dependencies:
    shared-lib "^1.0.0"

"jest@^29.7.0":
  version "29.7.0"
  dependencies:
    shared-lib "^1.0.0"
    test-only "^0.5.0"

"shared-lib@^1.0.0":
  version "1.0.0"

"test-only@^0.5.0":
  version "0.5.0"
"#;
        let unknown_pkgs = parse_yarn_lock_scoped(yarn, None, "yarn.lock");
        assert!(unknown_pkgs
            .iter()
            .all(|p| p.scope == DependencyScope::Unknown));

        let pkg_json = r#"{
  "dependencies": { "express": "^4.18.2" },
  "devDependencies": { "jest": "^29.7.0" }
}"#;
        let scoped = parse_yarn_lock_scoped(yarn, Some(pkg_json), "yarn.lock");
        let by_name: BTreeMap<_, _> = scoped.iter().map(|p| (p.name.as_str(), p.scope)).collect();
        assert_eq!(by_name.get("express"), Some(&DependencyScope::Production));
        assert_eq!(
            by_name.get("shared-lib"),
            Some(&DependencyScope::Production)
        );
        assert_eq!(by_name.get("jest"), Some(&DependencyScope::DevOnly));
        assert_eq!(by_name.get("test-only"), Some(&DependencyScope::DevOnly));
    }

    #[test]
    fn requirements_and_uv_lock_separate_runtime_from_dev_and_test() {
        let reqs = "# prod\nrequests==2.32.0\n# dev\npytest==8.2.0\n";
        let req_pkgs = parse_requirements_scoped(reqs, "requirements.txt");
        assert_eq!(req_pkgs[0].scope, DependencyScope::Production);
        assert_eq!(req_pkgs[1].scope, DependencyScope::DevOnly);

        let dev_file_pkgs = parse_requirements_scoped("ruff==0.5.0\n", "requirements-dev.txt");
        assert_eq!(dev_file_pkgs[0].scope, DependencyScope::DevOnly);

        let uv = r#"version = 1
[[package]]
name = "my-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "flask" },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]

[[package]]
name = "flask"
version = "3.0.0"
dependencies = [
    { name = "shared_pkg" },
]

[[package]]
name = "pytest"
version = "8.2.0"
dependencies = [
    { name = "shared-pkg" },
    { name = "pluggy" },
]

[[package]]
name = "shared-pkg"
version = "1.2.0"

[[package]]
name = "pluggy"
version = "1.5.0"
"#;
        let uv_pkgs = parse_uv_lock_scoped(uv, None, "uv.lock");
        let by_name: BTreeMap<_, _> = uv_pkgs.iter().map(|p| (p.name.as_str(), p.scope)).collect();
        assert_eq!(by_name.get("flask"), Some(&DependencyScope::Production));
        assert_eq!(
            by_name.get("shared-pkg"),
            Some(&DependencyScope::Production)
        );
        assert_eq!(by_name.get("pytest"), Some(&DependencyScope::DevOnly));
        assert_eq!(by_name.get("pluggy"), Some(&DependencyScope::DevOnly));
    }

    #[test]
    fn cargo_lock_and_correlation_classify_dev_without_dropping() {
        let cargo_lock = r#"[[package]]
name = "runtime-lib"
version = "1.0.0"
dependencies = [
 "common-util",
]

[[package]]
name = "test-helper"
version = "0.2.0"
dependencies = [
 "common-util",
 "mock-only",
]

[[package]]
name = "common-util"
version = "0.9.0"

[[package]]
name = "mock-only"
version = "0.1.0"
"#;
        let cargo_toml = r#"[package]
name = "demo"
version = "0.1.0"

[dependencies]
runtime-lib = "1.0"

[dev-dependencies]
test-helper = "0.2"
"#;
        let pkgs = parse_cargo_lock_scoped(cargo_lock, Some(cargo_toml), "Cargo.lock");
        let advs = vec![
            adv(
                "CVE-2026-0001",
                "crates.io",
                "runtime-lib",
                &["1.0.0"],
                AdvisoryKind::Vulnerability,
            ),
            adv(
                "CVE-2026-0002",
                "crates.io",
                "mock-only",
                &["0.1.0"],
                AdvisoryKind::Vulnerability,
            ),
            adv(
                "CVE-2026-0003",
                "crates.io",
                "common-util",
                &["0.9.0"],
                AdvisoryKind::Vulnerability,
            ),
        ];
        let report = correlate_scoped_inventory(&advs, &pkgs);
        assert_eq!(report.production_findings.len(), 2); // runtime-lib + shared common-util
        assert_eq!(report.dev_only_findings.len(), 1); // mock-only kept separately, never dropped
        assert_eq!(report.dev_only_findings[0].package, "mock-only");
        assert_eq!(report.total_findings(), 3);

        // Standalone Cargo.lock without Cargo.toml stays honestly Unknown.
        let unknown = parse_cargo_lock_scoped(cargo_lock, None, "Cargo.lock");
        assert!(unknown.iter().all(|p| p.scope == DependencyScope::Unknown));
    }
}
