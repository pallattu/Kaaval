//! Deterministic static reachability analysis (`NK-1055`).
//!
//! Traces application entrypoints through local imports and transitive
//! `node_modules` dependencies for JavaScript and TypeScript using only the
//! Rust standard library (`NK-962`). Dynamic `require()`, dynamic `import()`,
//! `eval()`, `new Function()`, `Reflect.*`, and bracket reflection on imported
//! packages are classified `PotentiallyReachable` rather than marked safe.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use crate::audit::read_bounded_utf8;
use crate::dep_context::{DependencyScope, ScopedAdvisoryFinding};
use crate::symbol_index::{ReachabilityGranularity, SymbolIndex, SymbolLookupResult};

const MAX_ANALYZED_FILES: usize = 2_000;
const JS_TS_EXTENSIONS: &[&str] = &[".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReachabilityStatus {
    Reachable,
    PotentiallyReachable,
    NotReachableOrDevOnly,
}

impl ReachabilityStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::PotentiallyReachable => "potentially_reachable",
            Self::NotReachableOrDevOnly => "not_reachable_or_dev_only",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::Reachable => "Reachable",
            Self::PotentiallyReachable => "Potentially Reachable",
            Self::NotReachableOrDevOnly => "Not Reachable / Dev-Only",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallChainStep {
    pub file: String,
    pub line: usize,
    pub symbol: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachabilityFinding {
    pub advisory_id: String,
    pub ecosystem: String,
    pub package: String,
    pub version: Option<String>,
    pub scope: DependencyScope,
    pub status: ReachabilityStatus,
    pub granularity: ReachabilityGranularity,
    pub call_chain: Vec<CallChainStep>,
    pub formatted_chain: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReachabilityReport {
    pub findings: Vec<ReachabilityFinding>,
    pub files_analyzed: usize,
    pub entrypoints: Vec<String>,
}

impl ReachabilityReport {
    pub fn reachable_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.status == ReachabilityStatus::Reachable)
            .count()
    }

    pub fn potentially_reachable_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.status == ReachabilityStatus::PotentiallyReachable)
            .count()
    }

    pub fn not_reachable_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.status == ReachabilityStatus::NotReachableOrDevOnly)
            .count()
    }
}

/// Format a call chain as `file:line -> intermediate -> vulnerable symbol`.
pub fn format_call_chain(steps: &[CallChainStep]) -> String {
    steps
        .iter()
        .map(|s| {
            if s.file.is_empty() {
                s.symbol.clone()
            } else {
                format!("{}:{} ({})", s.file, s.line, s.symbol)
            }
        })
        .collect::<Vec<_>>()
        .join(" -> ")
}

fn rel_display(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

/// Strip `//` and `/* ... */` comments while preserving newlines and string literals.
fn strip_js_comments_preserve_lines(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            out.push(b as char);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                out.push(c as char);
                i += 1;
                if c == b'\\' && i < bytes.len() {
                    out.push(bytes[i] as char);
                    i += 1;
                    continue;
                }
                if c == quote {
                    break;
                }
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            }
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

#[derive(Debug, Clone)]
struct ImportedBinding {
    specifier: String,
    line: usize,
    /// Map of local identifier name -> original exported name ("*" for namespace/default).
    named: Vec<(String, String)>,
    namespace_locals: Vec<String>,
}

#[derive(Debug, Clone)]
struct DynamicSite {
    line: usize,
    kind: String,
    target_ident: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct ParsedJsFile {
    imports: Vec<ImportedBinding>,
    dynamic_sites: Vec<DynamicSite>,
    /// Cleaned source lines (1-based indexed via `line - 1`).
    clean_lines: Vec<String>,
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn extract_quoted_string_literal(s: &str) -> Option<String> {
    let trimmed = s.trim_start();
    let quote = trimmed.as_bytes().first().copied()?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let rest = &trimmed[1..];
    let end = rest.find(quote as char)?;
    Some(rest[..end].to_owned())
}

fn parse_named_braces(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        // Support both `a as b` (ESM) and `a: b` (CJS destructuring).
        if let Some((orig, alias)) = item.split_once(" as ") {
            let o = orig.trim();
            let a = alias.trim();
            if !o.is_empty() && !a.is_empty() {
                out.push((a.to_owned(), o.to_owned()));
            }
        } else if let Some((orig, alias)) = item.split_once(':') {
            let o = orig.trim();
            let a = alias.trim();
            if !o.is_empty() && !a.is_empty() {
                out.push((a.to_owned(), o.to_owned()));
            }
        } else {
            out.push((item.to_owned(), item.to_owned()));
        }
    }
    out
}

fn parse_esm_clause(clause: &str) -> (Vec<(String, String)>, Vec<String>) {
    let mut named = Vec::new();
    let mut ns = Vec::new();
    let trimmed = clause.trim();
    if trimmed.is_empty() {
        return (named, ns);
    }
    if let Some(after_star) = trimmed.strip_prefix('*') {
        if let Some(alias) = after_star.trim().strip_prefix("as ") {
            let local = alias.trim();
            if !local.is_empty() {
                ns.push(local.to_owned());
            }
        }
        return (named, ns);
    }
    if let (Some(open), Some(close)) = (trimmed.find('{'), trimmed.rfind('}')) {
        if open > 0 {
            let def_ident = trimmed[..open].trim().trim_end_matches(',').trim();
            if !def_ident.is_empty() {
                ns.push(def_ident.to_owned());
            }
        }
        named.extend(parse_named_braces(&trimmed[open + 1..close]));
        return (named, ns);
    }
    // Default import: `import foo from 'pkg'`
    if trimmed.bytes().all(is_ident_char) {
        ns.push(trimmed.to_owned());
    }
    (named, ns)
}

fn extract_bracket_ident_access(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            // Walk backwards to capture identifier before `[`.
            let mut end = i;
            while end > 0 && bytes[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            let mut start = end;
            while start > 0 && is_ident_char(bytes[start - 1]) {
                start -= 1;
            }
            if start < end {
                let ident = &line[start..end];
                if let Some(close_rel) = line[i + 1..].find(']') {
                    let inner = line[i + 1..i + 1 + close_rel].trim();
                    let is_string_lit = (inner.starts_with('\'') && inner.ends_with('\''))
                        || (inner.starts_with('"') && inner.ends_with('"'));
                    let is_num = !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit());
                    let after = line[i + 1 + close_rel + 1..].trim_start();
                    if !inner.is_empty() && !is_string_lit && !is_num && after.starts_with('(') {
                        return Some(ident.to_owned());
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn contains_call_keyword(line: &str, keyword: &str) -> bool {
    let mut rest = line;
    while let Some(pos) = rest.find(keyword) {
        let before_ok = pos == 0 || !is_ident_char(rest.as_bytes()[pos - 1]);
        if before_ok {
            return true;
        }
        rest = &rest[pos + keyword.len()..];
    }
    false
}

fn parse_js_ts_source(content: &str) -> ParsedJsFile {
    let stripped = strip_js_comments_preserve_lines(content);
    let clean_lines: Vec<String> = stripped.lines().map(ToOwned::to_owned).collect();
    let mut imports = Vec::new();
    let mut dynamic_sites = Vec::new();

    for (idx, raw_line) in clean_lines.iter().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        // ESM import ... from '...' or bare import '...'
        if let Some(after_imp) = line.strip_prefix("import ") {
            let trimmed = after_imp.trim();
            if let Some(spec) = extract_quoted_string_literal(trimmed) {
                imports.push(ImportedBinding {
                    specifier: spec,
                    line: line_no,
                    named: Vec::new(),
                    namespace_locals: Vec::new(),
                });
            } else if let Some((clause, after_from)) = trimmed.split_once(" from ") {
                if let Some(spec) = extract_quoted_string_literal(after_from) {
                    let (named, namespace_locals) = parse_esm_clause(clause);
                    imports.push(ImportedBinding {
                        specifier: spec,
                        line: line_no,
                        named,
                        namespace_locals,
                    });
                }
            }
        } else if let Some(after_exp) = line.strip_prefix("export ") {
            if let Some((clause, after_from)) = after_exp.split_once(" from ") {
                if let Some(spec) = extract_quoted_string_literal(after_from) {
                    let clause_t = clause.trim();
                    let named =
                        if let (Some(o), Some(c)) = (clause_t.find('{'), clause_t.rfind('}')) {
                            parse_named_braces(&clause_t[o + 1..c])
                        } else {
                            Vec::new()
                        };
                    imports.push(ImportedBinding {
                        specifier: spec,
                        line: line_no,
                        named,
                        namespace_locals: Vec::new(),
                    });
                }
            }
        }

        // CommonJS require(...)
        let mut search = line;
        while let Some(req_pos) = search.find("require(") {
            let before_ok = req_pos == 0 || !is_ident_char(search.as_bytes()[req_pos - 1]);
            let after = &search[req_pos + "require(".len()..];
            if before_ok {
                if let Some(spec) = extract_quoted_string_literal(after) {
                    let lhs = line.split("require(").next().unwrap_or("").trim();
                    let mut named = Vec::new();
                    let mut ns = Vec::new();
                    if let Some(eq_lhs) = lhs.strip_suffix('=').map(str::trim) {
                        let binding = eq_lhs
                            .strip_prefix("const ")
                            .or_else(|| eq_lhs.strip_prefix("let "))
                            .or_else(|| eq_lhs.strip_prefix("var "))
                            .unwrap_or(eq_lhs)
                            .trim();
                        if let (Some(o), Some(c)) = (binding.find('{'), binding.rfind('}')) {
                            named = parse_named_braces(&binding[o + 1..c]);
                        } else if !binding.is_empty() && binding.bytes().all(is_ident_char) {
                            ns.push(binding.to_owned());
                        }
                    }
                    imports.push(ImportedBinding {
                        specifier: spec,
                        line: line_no,
                        named,
                        namespace_locals: ns,
                    });
                } else {
                    dynamic_sites.push(DynamicSite {
                        line: line_no,
                        kind: "dynamic require()".to_owned(),
                        target_ident: None,
                    });
                }
            }
            search = after;
        }

        // Dynamic import(expr)
        let mut imp_search = line;
        while let Some(pos) = imp_search.find("import(") {
            let before_ok = pos == 0 || !is_ident_char(imp_search.as_bytes()[pos - 1]);
            let after = &imp_search[pos + "import(".len()..];
            if before_ok {
                if let Some(spec) = extract_quoted_string_literal(after) {
                    imports.push(ImportedBinding {
                        specifier: spec,
                        line: line_no,
                        named: Vec::new(),
                        namespace_locals: Vec::new(),
                    });
                } else {
                    dynamic_sites.push(DynamicSite {
                        line: line_no,
                        kind: "dynamic import()".to_owned(),
                        target_ident: None,
                    });
                }
            }
            imp_search = after;
        }

        // eval(), new Function(), Reflect.apply/construct()
        if contains_call_keyword(line, "eval(") {
            dynamic_sites.push(DynamicSite {
                line: line_no,
                kind: "eval()".to_owned(),
                target_ident: None,
            });
        }
        if line.contains("new Function(") {
            dynamic_sites.push(DynamicSite {
                line: line_no,
                kind: "new Function()".to_owned(),
                target_ident: None,
            });
        }
        if line.contains("Reflect.apply(") || line.contains("Reflect.construct(") {
            dynamic_sites.push(DynamicSite {
                line: line_no,
                kind: "Reflect dynamic invocation".to_owned(),
                target_ident: None,
            });
        }
        if let Some(target_ident) = extract_bracket_ident_access(line) {
            dynamic_sites.push(DynamicSite {
                line: line_no,
                kind: format!("dynamic bracket call {target_ident}[expr]()"),
                target_ident: Some(target_ident),
            });
        }
    }

    ParsedJsFile {
        imports,
        dynamic_sites,
        clean_lines,
    }
}

fn find_first_call_line(parsed: &ParsedJsFile, expr_pattern: &str) -> Option<usize> {
    for (idx, raw) in parsed.clean_lines.iter().enumerate() {
        let mut rest = raw.as_str();
        while let Some(pos) = rest.find(expr_pattern) {
            let before_ok = pos == 0 || !is_ident_char(rest.as_bytes()[pos - 1]);
            let after = &rest[pos + expr_pattern.len()..];
            let after_trimmed = after.trim_start();
            let after_ok = after_trimmed.starts_with('(')
                || after.bytes().next().is_some_and(|b| !is_ident_char(b));
            if before_ok && after_ok {
                return Some(idx + 1);
            }
            rest = after;
        }
    }
    None
}

fn package_name_from_specifier(spec: &str) -> Option<String> {
    let s = spec.trim();
    if s.is_empty() || s.starts_with('.') || s.starts_with('/') || s.starts_with("node:") {
        return None;
    }
    if s.starts_with('@') {
        let mut parts = s.splitn(3, '/');
        let scope = parts.next()?;
        let name = parts.next()?;
        Some(format!("{scope}/{name}"))
    } else {
        Some(s.split('/').next()?.to_owned())
    }
}

fn resolve_local_import(from_file: &Path, spec: &str) -> Option<PathBuf> {
    let parent = from_file.parent()?;
    let base = parent.join(spec);
    if base.is_file() {
        return Some(base.canonicalize().unwrap_or(base));
    }
    for ext in JS_TS_EXTENSIONS {
        let mut candidate = base.as_os_str().to_os_string();
        candidate.push(ext);
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p.canonicalize().unwrap_or(p));
        }
    }
    if base.is_dir() {
        for ext in JS_TS_EXTENSIONS {
            let p = base.join(format!("index{ext}"));
            if p.is_file() {
                return Some(p.canonicalize().unwrap_or(p));
            }
        }
    }
    None
}

fn resolve_node_module_entry(root: &Path, pkg_name: &str) -> Option<PathBuf> {
    let pkg_dir = root.join("node_modules").join(pkg_name);
    if !pkg_dir.is_dir() {
        return None;
    }
    let pkg_json_path = pkg_dir.join("package.json");
    if pkg_json_path.is_file() {
        if let Ok(raw) = read_bounded_utf8(&pkg_json_path) {
            for key in ["module", "main"] {
                let needle = format!("\"{key}\"");
                if let Some(pos) = raw.find(&needle) {
                    if let Some(colon) = raw[pos + needle.len()..].find(':') {
                        if let Some(rel) =
                            extract_quoted_string_literal(&raw[pos + needle.len() + colon + 1..])
                        {
                            let candidate = pkg_dir.join(rel);
                            if candidate.is_file() {
                                return Some(candidate.canonicalize().unwrap_or(candidate));
                            }
                        }
                    }
                }
            }
        }
    }
    for candidate_name in ["index.js", "index.mjs", "index.cjs", "index.ts"] {
        let p = pkg_dir.join(candidate_name);
        if p.is_file() {
            return Some(p.canonicalize().unwrap_or(p));
        }
    }
    None
}

fn discover_entrypoints(project_root: &Path) -> Vec<PathBuf> {
    let pkg_json = project_root.join("package.json");
    let mut found = Vec::new();
    if pkg_json.is_file() {
        if let Ok(raw) = read_bounded_utf8(&pkg_json) {
            for key in ["main", "module"] {
                let needle = format!("\"{key}\"");
                if let Some(pos) = raw.find(&needle) {
                    if let Some(colon) = raw[pos + needle.len()..].find(':') {
                        if let Some(rel) =
                            extract_quoted_string_literal(&raw[pos + needle.len() + colon + 1..])
                        {
                            let p = project_root.join(rel);
                            if p.is_file() {
                                found.push(p);
                            }
                        }
                    }
                }
            }
        }
    }
    if found.is_empty() {
        for rel in [
            "src/index.ts",
            "src/index.tsx",
            "src/index.js",
            "src/index.mjs",
            "index.ts",
            "index.js",
        ] {
            let p = project_root.join(rel);
            if p.is_file() {
                found.push(p);
                break;
            }
        }
    }
    found
}

/// Analyze deterministic static reachability for npm/JS/TS findings from entrypoints.
pub fn analyze_js_ts_reachability(
    project_root: &Path,
    explicit_entrypoints: &[PathBuf],
    findings: &[ScopedAdvisoryFinding],
    symbol_index: &SymbolIndex,
) -> Result<ReachabilityReport, String> {
    let root_canon = project_root
        .canonicalize()
        .unwrap_or_else(|_| project_root.to_path_buf());
    let raw_entries = if explicit_entrypoints.is_empty() {
        discover_entrypoints(&root_canon)
    } else {
        explicit_entrypoints
            .iter()
            .map(|p| {
                if p.is_absolute() {
                    p.clone()
                } else {
                    root_canon.join(p)
                }
            })
            .collect()
    };

    let mut parsed_files: BTreeMap<PathBuf, ParsedJsFile> = BTreeMap::new();
    let mut parent_chain: BTreeMap<PathBuf, Option<(PathBuf, usize, String)>> = BTreeMap::new();
    let mut queue: VecDeque<PathBuf> = VecDeque::new();
    let mut entry_labels = Vec::new();

    for entry in raw_entries {
        if !entry.is_file() {
            continue;
        }
        let canon = entry.canonicalize().unwrap_or(entry);
        entry_labels.push(rel_display(&root_canon, &canon));
        if parent_chain.insert(canon.clone(), None).is_none() {
            queue.push_back(canon);
        }
    }

    while let Some(file) = queue.pop_front() {
        if parsed_files.len() >= MAX_ANALYZED_FILES {
            break;
        }
        let Ok(content) = read_bounded_utf8(&file) else {
            continue;
        };
        let parsed = parse_js_ts_source(&content);
        for imp in &parsed.imports {
            let resolved = if imp.specifier.starts_with('.') {
                resolve_local_import(&file, &imp.specifier)
            } else {
                package_name_from_specifier(&imp.specifier)
                    .and_then(|pkg| resolve_node_module_entry(&root_canon, &pkg))
            };
            if let Some(target) = resolved {
                if !parent_chain.contains_key(&target) {
                    let sym = imp
                        .named
                        .first()
                        .map(|(_, o)| o.clone())
                        .or_else(|| imp.namespace_locals.first().cloned())
                        .unwrap_or_else(|| imp.specifier.clone());
                    parent_chain.insert(target.clone(), Some((file.clone(), imp.line, sym)));
                    queue.push_back(target);
                }
            }
        }
        parsed_files.insert(file, parsed);
    }

    let build_prefix_chain = |file: &Path| -> Vec<CallChainStep> {
        let mut rev = Vec::new();
        let mut cur = Some(file.to_path_buf());
        let mut guard = 0usize;
        while let Some(node) = cur {
            if guard > 64 {
                break;
            }
            guard += 1;
            if let Some(Some((parent, line, sym))) = parent_chain.get(&node) {
                rev.push(CallChainStep {
                    file: rel_display(&root_canon, parent),
                    line: *line,
                    symbol: sym.clone(),
                });
                cur = Some(parent.clone());
            } else {
                break;
            }
        }
        rev.reverse();
        rev
    };

    let mut global_dynamic: Option<(PathBuf, DynamicSite)> = None;
    for (path, parsed) in &parsed_files {
        if let Some(site) = parsed
            .dynamic_sites
            .iter()
            .find(|d| d.target_ident.is_none())
        {
            global_dynamic = Some((path.clone(), site.clone()));
            break;
        }
    }

    let mut report_findings = Vec::new();
    for finding in findings {
        if !finding.ecosystem.eq_ignore_ascii_case("npm") {
            continue;
        }
        let lookup =
            symbol_index.lookup(&finding.advisory_id, &finding.ecosystem, &finding.package);
        let (granularity, target_symbols): (ReachabilityGranularity, BTreeSet<String>) =
            match lookup {
                SymbolLookupResult::Indexed(maps) => {
                    let mut syms = BTreeSet::new();
                    let mut has_fn = false;
                    for m in maps {
                        if m.granularity == ReachabilityGranularity::FunctionSymbol {
                            has_fn = true;
                            for s in &m.symbols {
                                syms.insert(s.clone());
                            }
                        }
                    }
                    if has_fn {
                        (ReachabilityGranularity::FunctionSymbol, syms)
                    } else {
                        (ReachabilityGranularity::ModuleOnly, BTreeSet::new())
                    }
                }
                SymbolLookupResult::FallbackModuleOnly { .. } => {
                    (ReachabilityGranularity::ModuleOnly, BTreeSet::new())
                }
            };

        let target_pkg_lower = finding.package.to_ascii_lowercase();
        let mut reachable_hit: Option<(Vec<CallChainStep>, String)> = None;
        let mut potential_hit: Option<(Vec<CallChainStep>, String)> = None;

        for (file, parsed) in &parsed_files {
            let file_rel = rel_display(&root_canon, file);
            for imp in &parsed.imports {
                let Some(pkg) = package_name_from_specifier(&imp.specifier) else {
                    continue;
                };
                if pkg.to_ascii_lowercase() != target_pkg_lower {
                    continue;
                }

                // Check bracket reflection on imported namespace binding (e.g. `parser[fn](x)`).
                for ns in &imp.namespace_locals {
                    if let Some(site) = parsed
                        .dynamic_sites
                        .iter()
                        .find(|d| d.target_ident.as_deref() == Some(ns.as_str()))
                    {
                        let mut chain = build_prefix_chain(file);
                        chain.push(CallChainStep {
                            file: file_rel.clone(),
                            line: site.line,
                            symbol: site.kind.clone(),
                        });
                        if potential_hit.is_none() {
                            potential_hit = Some((
                                chain,
                                format!(
                                    "Dynamic bracket access on imported package '{}' prevents static proof.",
                                    finding.package
                                ),
                            ));
                        }
                    }
                }

                if granularity == ReachabilityGranularity::ModuleOnly {
                    let mut chain = build_prefix_chain(file);
                    chain.push(CallChainStep {
                        file: file_rel.clone(),
                        line: imp.line,
                        symbol: finding.package.clone(),
                    });
                    reachable_hit = Some((
                        chain,
                        format!(
                            "Module '{}' is statically imported from entrypoint (module-level fallback).",
                            finding.package
                        ),
                    ));
                    break;
                }

                // Function-level check: named imports (with alias support) and namespace member calls.
                for (local, exported) in &imp.named {
                    if target_symbols.contains(exported) {
                        let call_line =
                            find_first_call_line(parsed, &format!("{local}(")).unwrap_or(imp.line);
                        let mut chain = build_prefix_chain(file);
                        chain.push(CallChainStep {
                            file: file_rel.clone(),
                            line: call_line,
                            symbol: format!("{}.{}", finding.package, exported),
                        });
                        reachable_hit = Some((
                            chain,
                            format!(
                                "Vulnerable symbol '{}.{}' is statically referenced from entrypoint.",
                                finding.package, exported
                            ),
                        ));
                        break;
                    }
                }
                if reachable_hit.is_some() {
                    break;
                }
                for ns in &imp.namespace_locals {
                    for sym in &target_symbols {
                        let needle = format!("{ns}.{sym}");
                        if let Some(call_line) = find_first_call_line(parsed, &needle) {
                            let mut chain = build_prefix_chain(file);
                            chain.push(CallChainStep {
                                file: file_rel.clone(),
                                line: call_line,
                                symbol: format!("{}.{}", finding.package, sym),
                            });
                            reachable_hit = Some((
                                chain,
                                format!(
                                    "Vulnerable symbol '{}.{}' is called via namespace '{}'.",
                                    finding.package, sym, ns
                                ),
                            ));
                            break;
                        }
                    }
                    if reachable_hit.is_some() {
                        break;
                    }
                }
                if reachable_hit.is_some() {
                    break;
                }
            }
            if reachable_hit.is_some() {
                break;
            }
        }

        let (status, call_chain, reason) = if let Some((chain, why)) = reachable_hit {
            (ReachabilityStatus::Reachable, chain, why)
        } else if let Some((chain, why)) = potential_hit {
            (ReachabilityStatus::PotentiallyReachable, chain, why)
        } else if let Some((ref dyn_file, ref site)) = global_dynamic {
            let mut chain = build_prefix_chain(dyn_file);
            chain.push(CallChainStep {
                file: rel_display(&root_canon, dyn_file),
                line: site.line,
                symbol: site.kind.clone(),
            });
            (
                ReachabilityStatus::PotentiallyReachable,
                chain,
                format!(
                    "Uncertain path due to {} in reachable code; '{}' cannot be proven unreachable.",
                    site.kind, finding.package
                ),
            )
        } else {
            let why = if finding.scope == DependencyScope::DevOnly {
                "Package is dev-only and not reachable from analyzed entrypoints.".to_owned()
            } else if granularity == ReachabilityGranularity::FunctionSymbol {
                "None of the vulnerable symbols are imported or called from analyzed entrypoints."
                    .to_owned()
            } else {
                "Package is not imported from any analyzed entrypoint.".to_owned()
            };
            (ReachabilityStatus::NotReachableOrDevOnly, Vec::new(), why)
        };

        let formatted_chain = format_call_chain(&call_chain);
        report_findings.push(ReachabilityFinding {
            advisory_id: finding.advisory_id.clone(),
            ecosystem: finding.ecosystem.clone(),
            package: finding.package.clone(),
            version: finding.version.clone(),
            scope: finding.scope,
            status,
            granularity,
            call_chain,
            formatted_chain,
            reason,
        });
    }

    Ok(ReachabilityReport {
        findings: report_findings,
        files_analyzed: parsed_files.len(),
        entrypoints: entry_labels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AdvisoryKind, AdvisorySeverity};
    use crate::symbol_index::{SymbolMapping, SymbolMappingSource};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_project(tag: &str) -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kaaval-reach-{tag}-{n}"));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn npm_finding(id: &str, pkg: &str, scope: DependencyScope) -> ScopedAdvisoryFinding {
        ScopedAdvisoryFinding {
            advisory_id: id.to_owned(),
            kind: AdvisoryKind::Vulnerability,
            severity: AdvisorySeverity::High,
            kev: false,
            epss_score: None,
            epss_date: None,
            ecosystem: "npm".to_owned(),
            package: pkg.to_owned(),
            version: Some("1.0.0".to_owned()),
            fixed_version: Some("1.0.1".to_owned()),
            scope,
            scope_reason: "synthetic test".to_owned(),
            source_path: "package-lock.json".to_owned(),
            summary: format!("Synthetic issue in {pkg}"),
            remediation: "Upgrade".to_owned(),
            uncertain_version: false,
        }
    }

    #[test]
    fn traces_local_and_transitive_chains_and_skips_safe_or_commented_calls() {
        let root = tmp_project("chains");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("node_modules/wrapper-pkg")).unwrap();

        fs::write(
            root.join("src/index.ts"),
            "import { handle } from './router';\nimport { safeOnly } from 'safe-lib';\n// parseHeader('ignored');\nhandle();\nsafeOnly();\n",
        )
        .unwrap();
        fs::write(
            root.join("src/router.ts"),
            "import { parseHeader as parse } from 'edge-parser';\nimport { wrap } from 'wrapper-pkg';\nexport function handle() {\n  parse('raw');\n  wrap();\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("node_modules/wrapper-pkg/index.js"),
            "const core = require('vuln-core');\nexports.wrap = () => core.badFn();\n",
        )
        .unwrap();

        let sym_idx = SymbolIndex::new(
            1_800_000_000,
            vec![
                SymbolMapping {
                    advisory_id: "CVE-1".to_owned(),
                    ecosystem: "npm".to_owned(),
                    package: "edge-parser".to_owned(),
                    granularity: ReachabilityGranularity::FunctionSymbol,
                    module_path: "edge-parser".to_owned(),
                    symbols: vec!["parseHeader".to_owned()],
                    source: SymbolMappingSource::OsvImports,
                },
                SymbolMapping {
                    advisory_id: "CVE-2".to_owned(),
                    ecosystem: "npm".to_owned(),
                    package: "vuln-core".to_owned(),
                    granularity: ReachabilityGranularity::FunctionSymbol,
                    module_path: "vuln-core".to_owned(),
                    symbols: vec!["badFn".to_owned()],
                    source: SymbolMappingSource::OsvImports,
                },
                SymbolMapping {
                    advisory_id: "CVE-3".to_owned(),
                    ecosystem: "npm".to_owned(),
                    package: "safe-lib".to_owned(),
                    granularity: ReachabilityGranularity::FunctionSymbol,
                    module_path: "safe-lib".to_owned(),
                    symbols: vec!["dangerFn".to_owned()],
                    source: SymbolMappingSource::OsvImports,
                },
            ],
        );

        let findings = vec![
            npm_finding("CVE-1", "edge-parser", DependencyScope::Production),
            npm_finding("CVE-2", "vuln-core", DependencyScope::Production),
            npm_finding("CVE-3", "safe-lib", DependencyScope::Production),
            npm_finding("CVE-4", "unused-dev", DependencyScope::DevOnly),
            npm_finding("CVE-5", "wrapper-pkg", DependencyScope::Production), // fallback module-only
        ];

        let report = analyze_js_ts_reachability(&root, &[], &findings, &sym_idx).expect("analyze");
        assert_eq!(report.reachable_count(), 3); // CVE-1, CVE-2, CVE-5
        assert_eq!(report.potentially_reachable_count(), 0);
        assert_eq!(report.not_reachable_count(), 2); // CVE-3, CVE-4

        assert_eq!(report.findings[0].status, ReachabilityStatus::Reachable);
        assert!(report.findings[0]
            .formatted_chain
            .contains("src/index.ts:1"));
        assert!(report.findings[0]
            .formatted_chain
            .contains("edge-parser.parseHeader"));

        assert_eq!(report.findings[1].status, ReachabilityStatus::Reachable);
        assert!(report.findings[1]
            .formatted_chain
            .contains("node_modules/wrapper-pkg/index.js:2"));

        assert_eq!(
            report.findings[2].status,
            ReachabilityStatus::NotReachableOrDevOnly
        );
        assert_eq!(
            report.findings[3].status,
            ReachabilityStatus::NotReachableOrDevOnly
        );
        assert_eq!(
            report.findings[4].granularity,
            ReachabilityGranularity::ModuleOnly
        );
        assert_eq!(report.findings[4].status, ReachabilityStatus::Reachable);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn flags_dynamic_require_eval_and_bracket_reflection_as_potentially_reachable() {
        let root = tmp_project("dynamic");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/index.js"),
            "const modName = process.env.MOD;\nconst dyn = require(modName);\neval('1+1');\n",
        )
        .unwrap();

        let sym_idx = SymbolIndex::default();
        let findings = vec![npm_finding(
            "CVE-DYN",
            "maybe-used",
            DependencyScope::Production,
        )];
        let report = analyze_js_ts_reachability(&root, &[], &findings, &sym_idx).expect("analyze");
        assert_eq!(
            report.findings[0].status,
            ReachabilityStatus::PotentiallyReachable
        );
        assert!(report.findings[0]
            .formatted_chain
            .contains("src/index.js:2"));

        // Bracket reflection on imported namespace binding without global eval/require.
        fs::write(
            root.join("src/index.js"),
            "import * as parser from 'dyn-parser';\nconst k = getKey();\nparser[k]('x');\n",
        )
        .unwrap();
        let findings2 = vec![npm_finding(
            "CVE-BRK",
            "dyn-parser",
            DependencyScope::Production,
        )];
        let sym_idx2 = SymbolIndex::new(
            1,
            vec![SymbolMapping {
                advisory_id: "CVE-BRK".to_owned(),
                ecosystem: "npm".to_owned(),
                package: "dyn-parser".to_owned(),
                granularity: ReachabilityGranularity::FunctionSymbol,
                module_path: "dyn-parser".to_owned(),
                symbols: vec!["dangerous".to_owned()],
                source: SymbolMappingSource::OsvImports,
            }],
        );
        let report2 =
            analyze_js_ts_reachability(&root, &[], &findings2, &sym_idx2).expect("analyze2");
        assert_eq!(
            report2.findings[0].status,
            ReachabilityStatus::PotentiallyReachable
        );
        assert!(report2.findings[0]
            .formatted_chain
            .contains("src/index.js:3"));

        let _ = fs::remove_dir_all(&root);
    }
}
