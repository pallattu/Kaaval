//! Static reachability analysis for Python and Rust projects (`NK-1056`).
//!
//! Reuses the three-tier reachability classification (`Reachable`,
//! `PotentiallyReachable`, `NotReachableOrDevOnly`) and call-chain formatter
//! from `crate::reachability`. Uses only the Rust standard library (`NK-962`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use crate::audit::read_bounded_utf8;
use crate::dep_context::{DependencyScope, ScopedAdvisoryFinding};
use crate::reachability::{
    format_call_chain, CallChainStep, ReachabilityFinding, ReachabilityReport, ReachabilityStatus,
};
use crate::symbol_index::{ReachabilityGranularity, SymbolIndex, SymbolLookupResult};

const MAX_ANALYZED_FILES: usize = 2_000;

fn rel_display(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn normalize_py_name(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    let mut out = String::with_capacity(low.len());
    let mut prev_sep = false;
    for ch in low.chars() {
        if ch == '-' || ch == '_' || ch == '.' {
            if !prev_sep {
                out.push('_');
                prev_sep = true;
            }
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }
    out
}

fn normalize_rust_crate(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('-', "_")
}

fn lookup_symbols(
    symbol_index: &SymbolIndex,
    finding: &ScopedAdvisoryFinding,
) -> (ReachabilityGranularity, BTreeSet<String>) {
    match symbol_index.lookup(&finding.advisory_id, &finding.ecosystem, &finding.package) {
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
    }
}

// ---------------------------------------------------------------------------
// Python static reachability
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PyImport {
    line: usize,
    module: String,
    is_relative: bool,
    relative_dots: usize,
    /// `(local_alias, imported_symbol)`
    names: Vec<(String, String)>,
    module_aliases: Vec<String>,
}

#[derive(Debug, Clone)]
struct PyDynamicSite {
    line: usize,
    kind: String,
    target_mod_alias: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct ParsedPyFile {
    imports: Vec<PyImport>,
    dynamic_sites: Vec<PyDynamicSite>,
    clean_lines: Vec<String>,
}

fn strip_py_comment(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' {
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
        if b == b'#' {
            break;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn parse_py_source(content: &str) -> ParsedPyFile {
    let clean_lines: Vec<String> = content.lines().map(strip_py_comment).collect();
    let mut imports = Vec::new();
    let mut dynamic_sites = Vec::new();

    for (idx, raw) in clean_lines.iter().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line.strip_prefix("import ") {
            for item in rest.split(',') {
                let tok = item.trim();
                if tok.is_empty() {
                    continue;
                }
                let (mod_name, alias) = if let Some((m, a)) = tok.split_once(" as ") {
                    (m.trim(), a.trim())
                } else {
                    (tok, tok.split('.').next().unwrap_or(tok).trim())
                };
                if !mod_name.is_empty() {
                    imports.push(PyImport {
                        line: line_no,
                        module: mod_name.to_owned(),
                        is_relative: false,
                        relative_dots: 0,
                        names: Vec::new(),
                        module_aliases: vec![alias.to_owned()],
                    });
                }
            }
        } else if let Some(rest) = line.strip_prefix("from ") {
            if let Some((mod_part, names_part)) = rest.split_once(" import ") {
                let mod_trim = mod_part.trim();
                let dots = mod_trim.chars().take_while(|c| *c == '.').count();
                let mod_name = mod_trim[dots..].trim();
                let names_clean = names_part
                    .trim()
                    .trim_start_matches('(')
                    .trim_end_matches(')');
                let mut names = Vec::new();
                for item in names_clean.split(',') {
                    let tok = item.trim();
                    if tok.is_empty() {
                        continue;
                    }
                    if let Some((orig, alias)) = tok.split_once(" as ") {
                        names.push((alias.trim().to_owned(), orig.trim().to_owned()));
                    } else {
                        names.push((tok.to_owned(), tok.to_owned()));
                    }
                }
                imports.push(PyImport {
                    line: line_no,
                    module: mod_name.to_owned(),
                    is_relative: dots > 0,
                    relative_dots: dots,
                    names,
                    module_aliases: Vec::new(),
                });
            }
        }

        if line.contains("importlib.import_module(") {
            dynamic_sites.push(PyDynamicSite {
                line: line_no,
                kind: "importlib.import_module()".to_owned(),
                target_mod_alias: None,
            });
        }
        if line.contains("__import__(") {
            dynamic_sites.push(PyDynamicSite {
                line: line_no,
                kind: "__import__()".to_owned(),
                target_mod_alias: None,
            });
        }
        if has_py_call(line, "eval(") {
            dynamic_sites.push(PyDynamicSite {
                line: line_no,
                kind: "eval()".to_owned(),
                target_mod_alias: None,
            });
        }
        if has_py_call(line, "exec(") {
            dynamic_sites.push(PyDynamicSite {
                line: line_no,
                kind: "exec()".to_owned(),
                target_mod_alias: None,
            });
        }
        if let Some(pos) = line.find("getattr(") {
            let before_ok = pos == 0 || !is_ident_byte(line.as_bytes()[pos - 1]);
            if before_ok {
                let after = &line[pos + "getattr(".len()..];
                if let Some((first_arg, rest_args)) = after.split_once(',') {
                    let target = first_arg.trim();
                    let second = rest_args.split([',', ')']).next().unwrap_or("").trim();
                    let is_const_str = (second.starts_with('\'') && second.ends_with('\''))
                        || (second.starts_with('"') && second.ends_with('"'));
                    if !target.is_empty() && !is_const_str {
                        dynamic_sites.push(PyDynamicSite {
                            line: line_no,
                            kind: format!("dynamic getattr({target}, expr)"),
                            target_mod_alias: Some(target.to_owned()),
                        });
                    }
                }
            }
        }
    }

    ParsedPyFile {
        imports,
        dynamic_sites,
        clean_lines,
    }
}

fn has_py_call(line: &str, needle: &str) -> bool {
    let mut rest = line;
    while let Some(pos) = rest.find(needle) {
        let before_ok = pos == 0 || !is_ident_byte(rest.as_bytes()[pos - 1]);
        if before_ok {
            return true;
        }
        rest = &rest[pos + needle.len()..];
    }
    false
}

fn resolve_local_py(root: &Path, from_file: &Path, imp: &PyImport) -> Option<PathBuf> {
    let base_dir = if imp.is_relative {
        let mut dir = from_file.parent()?;
        for _ in 1..imp.relative_dots {
            dir = dir.parent()?;
        }
        dir.to_path_buf()
    } else {
        root.to_path_buf()
    };
    let rel_path = imp.module.replace('.', "/");
    if !rel_path.is_empty() {
        let file_cand = base_dir.join(format!("{rel_path}.py"));
        if file_cand.is_file() {
            return Some(file_cand.canonicalize().unwrap_or(file_cand));
        }
        let init_cand = base_dir.join(&rel_path).join("__init__.py");
        if init_cand.is_file() {
            return Some(init_cand.canonicalize().unwrap_or(init_cand));
        }
    }
    None
}

fn discover_py_entrypoints(root: &Path) -> Vec<PathBuf> {
    for rel in [
        "src/main.py",
        "src/app.py",
        "main.py",
        "app.py",
        "__main__.py",
    ] {
        let p = root.join(rel);
        if p.is_file() {
            return vec![p];
        }
    }
    Vec::new()
}

/// Analyze deterministic static reachability for `PyPI` findings from Python entrypoints.
pub fn analyze_python_reachability(
    project_root: &Path,
    explicit_entrypoints: &[PathBuf],
    findings: &[ScopedAdvisoryFinding],
    symbol_index: &SymbolIndex,
) -> Result<ReachabilityReport, String> {
    let root_canon = project_root
        .canonicalize()
        .unwrap_or_else(|_| project_root.to_path_buf());
    let raw_entries = if explicit_entrypoints.is_empty() {
        discover_py_entrypoints(&root_canon)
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

    let mut parsed_files: BTreeMap<PathBuf, ParsedPyFile> = BTreeMap::new();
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
        let parsed = parse_py_source(&content);
        for imp in &parsed.imports {
            if let Some(target) = resolve_local_py(&root_canon, &file, imp) {
                if !parent_chain.contains_key(&target) {
                    let sym = imp
                        .names
                        .first()
                        .map(|(_, o)| o.clone())
                        .unwrap_or_else(|| imp.module.clone());
                    parent_chain.insert(target.clone(), Some((file.clone(), imp.line, sym)));
                    queue.push_back(target);
                }
            }
        }
        parsed_files.insert(file, parsed);
    }

    let build_prefix = |file: &Path| -> Vec<CallChainStep> {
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

    let global_dynamic = parsed_files.iter().find_map(|(path, p)| {
        p.dynamic_sites
            .iter()
            .find(|d| d.target_mod_alias.is_none())
            .map(|site| (path.clone(), site.clone()))
    });

    let mut report_findings = Vec::new();
    for finding in findings {
        if !finding.ecosystem.eq_ignore_ascii_case("PyPI") {
            continue;
        }
        let target_pkg = normalize_py_name(&finding.package);
        let (granularity, target_symbols) = lookup_symbols(symbol_index, finding);

        let mut reachable_hit: Option<(Vec<CallChainStep>, String)> = None;
        let mut potential_hit: Option<(Vec<CallChainStep>, String)> = None;

        for (file, parsed) in &parsed_files {
            let file_rel = rel_display(&root_canon, file);
            for imp in &parsed.imports {
                if imp.is_relative {
                    continue;
                }
                let root_mod = imp.module.split('.').next().unwrap_or(&imp.module);
                if normalize_py_name(root_mod) != target_pkg {
                    continue;
                }

                // Dynamic getattr on imported module alias.
                for alias in &imp.module_aliases {
                    if let Some(site) = parsed
                        .dynamic_sites
                        .iter()
                        .find(|d| d.target_mod_alias.as_deref() == Some(alias.as_str()))
                    {
                        let mut chain = build_prefix(file);
                        chain.push(CallChainStep {
                            file: file_rel.clone(),
                            line: site.line,
                            symbol: site.kind.clone(),
                        });
                        if potential_hit.is_none() {
                            potential_hit = Some((
                                chain,
                                format!(
                                    "Dynamic attribute lookup on '{}' prevents static proof.",
                                    finding.package
                                ),
                            ));
                        }
                    }
                }

                if granularity == ReachabilityGranularity::ModuleOnly {
                    let mut chain = build_prefix(file);
                    chain.push(CallChainStep {
                        file: file_rel.clone(),
                        line: imp.line,
                        symbol: finding.package.clone(),
                    });
                    reachable_hit = Some((
                        chain,
                        format!(
                            "Python module '{}' is imported from entrypoint (module-level fallback).",
                            finding.package
                        ),
                    ));
                    break;
                }

                for (local, orig) in &imp.names {
                    if orig == "*" {
                        let mut chain = build_prefix(file);
                        chain.push(CallChainStep {
                            file: file_rel.clone(),
                            line: imp.line,
                            symbol: format!("{}.*", finding.package),
                        });
                        if potential_hit.is_none() {
                            potential_hit = Some((
                                chain,
                                format!(
                                    "Wildcard import from '{}' prevents symbol-level exclusion.",
                                    finding.package
                                ),
                            ));
                        }
                        continue;
                    }
                    if target_symbols.contains(orig) {
                        let call_line = parsed
                            .clean_lines
                            .iter()
                            .enumerate()
                            .find_map(|(i, l)| {
                                has_py_call(l, &format!("{local}(")).then_some(i + 1)
                            })
                            .unwrap_or(imp.line);
                        let mut chain = build_prefix(file);
                        chain.push(CallChainStep {
                            file: file_rel.clone(),
                            line: call_line,
                            symbol: format!("{}.{}", finding.package, orig),
                        });
                        reachable_hit = Some((
                            chain,
                            format!(
                                "Vulnerable Python symbol '{}.{}' is statically reachable.",
                                finding.package, orig
                            ),
                        ));
                        break;
                    }
                }
                if reachable_hit.is_some() {
                    break;
                }
                for alias in &imp.module_aliases {
                    for sym in &target_symbols {
                        let needle = format!("{alias}.{sym}");
                        if let Some(call_line) = parsed
                            .clean_lines
                            .iter()
                            .enumerate()
                            .find_map(|(i, l)| has_py_call(l, &needle).then_some(i + 1))
                        {
                            let mut chain = build_prefix(file);
                            chain.push(CallChainStep {
                                file: file_rel.clone(),
                                line: call_line,
                                symbol: format!("{}.{}", finding.package, sym),
                            });
                            reachable_hit = Some((
                                chain,
                                format!(
                                    "Vulnerable Python symbol '{}.{}' is called via '{alias}'.",
                                    finding.package, sym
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
            let mut chain = build_prefix(dyn_file);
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
                "Package is dev-only and not imported from Python entrypoints.".to_owned()
            } else if granularity == ReachabilityGranularity::FunctionSymbol {
                "No vulnerable symbols are imported or called from analyzed Python entrypoints."
                    .to_owned()
            } else {
                "Python package is not imported from analyzed entrypoints.".to_owned()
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

// ---------------------------------------------------------------------------
// Rust static reachability (source + Cargo.lock transitive graph)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RustUse {
    line: usize,
    crate_name: String,
    symbols: Vec<String>,
    is_glob: bool,
}

#[derive(Debug, Clone, Default)]
struct ParsedRustFile {
    mods: Vec<(usize, String)>,
    uses: Vec<RustUse>,
    path_refs: Vec<(usize, String, String)>,
}

/// Strip `//` comments, `/* */` blocks, and `#[cfg(test)] mod ... { ... }` bodies
/// while preserving line numbers.
fn strip_rust_comments_and_cfg_test(content: &str) -> String {
    let mut lines_out: Vec<String> = Vec::new();
    let mut in_block_comment = false;
    let mut pending_cfg_test = false;
    let mut skip_brace_depth: usize = 0;

    for raw in content.lines() {
        let mut cleaned = String::with_capacity(raw.len());
        let bytes = raw.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if in_block_comment {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    in_block_comment = false;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                in_block_comment = true;
                i += 2;
                continue;
            }
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                break;
            }
            cleaned.push(bytes[i] as char);
            i += 1;
        }

        let trimmed = cleaned.trim();
        if skip_brace_depth > 0 {
            for ch in trimmed.chars() {
                if ch == '{' {
                    skip_brace_depth += 1;
                } else if ch == '}' {
                    skip_brace_depth = skip_brace_depth.saturating_sub(1);
                }
            }
            lines_out.push(String::new());
            continue;
        }

        if trimmed == "#[cfg(test)]" {
            pending_cfg_test = true;
            lines_out.push(String::new());
            continue;
        }
        if pending_cfg_test {
            if trimmed.starts_with("mod ") && trimmed.ends_with(';') {
                pending_cfg_test = false;
                lines_out.push(String::new());
                continue;
            }
            if trimmed.contains('{') {
                let opens = trimmed.chars().filter(|c| *c == '{').count();
                let closes = trimmed.chars().filter(|c| *c == '}').count();
                skip_brace_depth = opens.saturating_sub(closes);
                pending_cfg_test = false;
                lines_out.push(String::new());
                continue;
            }
            if !trimmed.is_empty() {
                pending_cfg_test = false;
                lines_out.push(String::new());
                continue;
            }
        }
        lines_out.push(cleaned);
    }

    lines_out.join("\n")
}

fn parse_rust_source(content: &str) -> ParsedRustFile {
    let cleaned = strip_rust_comments_and_cfg_test(content);
    let mut mods = Vec::new();
    let mut uses = Vec::new();
    let mut path_refs = Vec::new();

    for (idx, raw) in cleaned.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line
            .strip_prefix("pub(crate) mod ")
            .or_else(|| line.strip_prefix("pub mod "))
            .or_else(|| line.strip_prefix("mod "))
        {
            if let Some(name) = rest.strip_suffix(';').map(str::trim) {
                if !name.is_empty() && name.bytes().all(is_ident_byte) {
                    mods.push((line_no, name.to_owned()));
                }
            }
            continue;
        }

        if let Some(rest) = line
            .strip_prefix("pub(crate) use ")
            .or_else(|| line.strip_prefix("pub use "))
            .or_else(|| line.strip_prefix("use "))
        {
            let stmt = rest.trim_end_matches(';').trim().trim_start_matches("::");
            if let Some((crate_raw, tail)) = stmt.split_once("::") {
                let crate_norm = normalize_rust_crate(crate_raw);
                if !matches!(
                    crate_norm.as_str(),
                    "std" | "core" | "alloc" | "crate" | "self" | "super"
                ) {
                    let is_glob = tail.contains('*');
                    let mut symbols = Vec::new();
                    if let (Some(o), Some(c)) = (tail.find('{'), tail.rfind('}')) {
                        for part in tail[o + 1..c].split(',') {
                            let tok = part.split(" as ").next().unwrap_or("").trim();
                            let last = tok.rsplit("::").next().unwrap_or(tok).trim();
                            if !last.is_empty() && last != "*" && last != "self" {
                                symbols.push(last.to_owned());
                            }
                        }
                    } else if !is_glob {
                        let tok = tail.split(" as ").next().unwrap_or("").trim();
                        let last = tok.rsplit("::").next().unwrap_or(tok).trim();
                        if !last.is_empty() {
                            symbols.push(last.to_owned());
                        }
                    }
                    uses.push(RustUse {
                        line: line_no,
                        crate_name: crate_norm,
                        symbols,
                        is_glob,
                    });
                }
            }
            continue;
        }

        // Capture direct `crate_name::sym` references outside `use` lines.
        let mut search = line;
        while let Some(pos) = search.find("::") {
            let prefix = &search[..pos];
            let end = prefix.len();
            let mut start = end;
            while start > 0 && is_ident_byte(prefix.as_bytes()[start - 1]) {
                start -= 1;
            }
            let crate_raw = &prefix[start..end];
            let after = &search[pos + 2..];
            let mut sym_end = 0usize;
            while sym_end < after.len() && is_ident_byte(after.as_bytes()[sym_end]) {
                sym_end += 1;
            }
            let sym = &after[..sym_end];
            let crate_norm = normalize_rust_crate(crate_raw);
            if !crate_norm.is_empty()
                && !sym.is_empty()
                && !matches!(
                    crate_norm.as_str(),
                    "std" | "core" | "alloc" | "crate" | "self" | "super" | "Self"
                )
            {
                path_refs.push((line_no, crate_norm, sym.to_owned()));
            }
            search = &after[sym_end..];
        }
    }

    ParsedRustFile {
        mods,
        uses,
        path_refs,
    }
}

fn parse_cargo_lock_edges(content: &str) -> BTreeMap<String, Vec<String>> {
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cur_name: Option<String> = None;
    let mut in_deps = false;
    for raw in content.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            cur_name = None;
            in_deps = false;
            continue;
        }
        if line.starts_with("name =") {
            if let Some(s) = line.split('"').nth(1) {
                cur_name = Some(normalize_rust_crate(s));
            }
        } else if line.starts_with("dependencies =") {
            in_deps = !line.ends_with(']');
            if let (Some(ref pkg), Some(s)) = (&cur_name, line.split('"').nth(1)) {
                if let Some(dep) = s.split_whitespace().next() {
                    adj.entry(pkg.clone())
                        .or_default()
                        .push(normalize_rust_crate(dep));
                }
            }
        } else if in_deps {
            if let (Some(ref pkg), Some(s)) = (&cur_name, line.split('"').nth(1)) {
                if let Some(dep) = s.split_whitespace().next() {
                    adj.entry(pkg.clone())
                        .or_default()
                        .push(normalize_rust_crate(dep));
                }
            }
            if line.ends_with(']') {
                in_deps = false;
            }
        }
    }
    adj
}

fn find_transitive_path(
    adj: &BTreeMap<String, Vec<String>>,
    direct_crates: &BTreeMap<String, (PathBuf, usize)>,
    target: &str,
) -> Option<(PathBuf, usize, Vec<String>)> {
    for (direct, (file, line)) in direct_crates {
        let mut q: VecDeque<Vec<String>> = VecDeque::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        q.push_back(vec![direct.clone()]);
        seen.insert(direct.clone());
        while let Some(path) = q.pop_front() {
            let last = path.last().expect("non-empty");
            if last == target && path.len() > 1 {
                return Some((file.clone(), *line, path));
            }
            if path.len() > 12 {
                continue;
            }
            if let Some(children) = adj.get(last) {
                for c in children {
                    if seen.insert(c.clone()) {
                        let mut next = path.clone();
                        next.push(c.clone());
                        q.push_back(next);
                    }
                }
            }
        }
    }
    None
}

/// Analyze deterministic static reachability for `crates.io` findings in a Rust project.
pub fn analyze_rust_reachability(
    project_root: &Path,
    explicit_entrypoints: &[PathBuf],
    cargo_lock_override: Option<&str>,
    findings: &[ScopedAdvisoryFinding],
    symbol_index: &SymbolIndex,
) -> Result<ReachabilityReport, String> {
    let root_canon = project_root
        .canonicalize()
        .unwrap_or_else(|_| project_root.to_path_buf());
    let raw_entries = if explicit_entrypoints.is_empty() {
        let mut e = Vec::new();
        for rel in ["src/main.rs", "src/lib.rs"] {
            let p = root_canon.join(rel);
            if p.is_file() {
                e.push(p);
            }
        }
        e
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

    let cargo_lock_text = cargo_lock_override
        .map(ToOwned::to_owned)
        .or_else(|| read_bounded_utf8(&root_canon.join("Cargo.lock")).ok());
    let lock_edges = cargo_lock_text
        .as_deref()
        .map(parse_cargo_lock_edges)
        .unwrap_or_default();

    let mut parsed_files: BTreeMap<PathBuf, ParsedRustFile> = BTreeMap::new();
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
        let parsed = parse_rust_source(&content);
        if let Some(dir) = file.parent() {
            for (line, mod_name) in &parsed.mods {
                let c1 = dir.join(format!("{mod_name}.rs"));
                let c2 = dir.join(mod_name).join("mod.rs");
                let resolved = if c1.is_file() {
                    Some(c1)
                } else if c2.is_file() {
                    Some(c2)
                } else {
                    None
                };
                if let Some(target) = resolved {
                    let canon = target.canonicalize().unwrap_or(target);
                    if !parent_chain.contains_key(&canon) {
                        parent_chain.insert(
                            canon.clone(),
                            Some((file.clone(), *line, format!("mod {mod_name}"))),
                        );
                        queue.push_back(canon);
                    }
                }
            }
        }
        parsed_files.insert(file, parsed);
    }

    let mut direct_crates: BTreeMap<String, (PathBuf, usize)> = BTreeMap::new();
    for (file, parsed) in &parsed_files {
        for u in &parsed.uses {
            direct_crates
                .entry(u.crate_name.clone())
                .or_insert_with(|| (file.clone(), u.line));
        }
        for (line, c, _) in &parsed.path_refs {
            direct_crates
                .entry(c.clone())
                .or_insert_with(|| (file.clone(), *line));
        }
    }

    let build_prefix = |file: &Path| -> Vec<CallChainStep> {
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

    let mut report_findings = Vec::new();
    for finding in findings {
        if !finding.ecosystem.eq_ignore_ascii_case("crates.io") {
            continue;
        }
        let target_crate = normalize_rust_crate(&finding.package);
        let (granularity, target_symbols) = lookup_symbols(symbol_index, finding);

        let mut reachable_hit: Option<(Vec<CallChainStep>, String)> = None;
        let mut potential_hit: Option<(Vec<CallChainStep>, String)> = None;

        for (file, parsed) in &parsed_files {
            let file_rel = rel_display(&root_canon, file);
            for u in &parsed.uses {
                if u.crate_name != target_crate {
                    continue;
                }
                if granularity == ReachabilityGranularity::ModuleOnly {
                    let mut chain = build_prefix(file);
                    chain.push(CallChainStep {
                        file: file_rel.clone(),
                        line: u.line,
                        symbol: target_crate.clone(),
                    });
                    reachable_hit = Some((
                        chain,
                        format!(
                            "Crate '{}' is directly imported from analyzed source (module-level fallback).",
                            finding.package
                        ),
                    ));
                    break;
                }
                if u.is_glob {
                    let mut chain = build_prefix(file);
                    chain.push(CallChainStep {
                        file: file_rel.clone(),
                        line: u.line,
                        symbol: format!("{target_crate}::*"),
                    });
                    if potential_hit.is_none() {
                        potential_hit = Some((
                            chain,
                            format!(
                                "Glob import '{target_crate}::*' prevents symbol-level exclusion."
                            ),
                        ));
                    }
                    continue;
                }
                for sym in &u.symbols {
                    if target_symbols.contains(sym) {
                        let mut chain = build_prefix(file);
                        chain.push(CallChainStep {
                            file: file_rel.clone(),
                            line: u.line,
                            symbol: format!("{target_crate}::{sym}"),
                        });
                        reachable_hit = Some((
                            chain,
                            format!(
                                "Vulnerable Rust symbol '{target_crate}::{sym}' is statically imported."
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
            for (line, c, sym) in &parsed.path_refs {
                if c != &target_crate {
                    continue;
                }
                if granularity == ReachabilityGranularity::ModuleOnly
                    || target_symbols.contains(sym)
                {
                    let mut chain = build_prefix(file);
                    chain.push(CallChainStep {
                        file: file_rel.clone(),
                        line: *line,
                        symbol: format!("{target_crate}::{sym}"),
                    });
                    reachable_hit = Some((
                        chain,
                        format!("Rust path '{target_crate}::{sym}' is directly referenced."),
                    ));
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
        } else if finding.scope != DependencyScope::DevOnly {
            if let Some((file, line, path)) =
                find_transitive_path(&lock_edges, &direct_crates, &target_crate)
            {
                let mut chain = build_prefix(&file);
                chain.push(CallChainStep {
                    file: rel_display(&root_canon, &file),
                    line,
                    symbol: format!("Cargo.lock ({})", path.join(" -> ")),
                });
                (
                    ReachabilityStatus::PotentiallyReachable,
                    chain,
                    format!(
                        "Transitive dependency '{}' is reachable via '{}' in Cargo.lock.",
                        finding.package,
                        path.join(" -> ")
                    ),
                )
            } else {
                (
                    ReachabilityStatus::NotReachableOrDevOnly,
                    Vec::new(),
                    "Crate is not referenced in production source or reachable via Cargo.lock."
                        .to_owned(),
                )
            }
        } else {
            (
                ReachabilityStatus::NotReachableOrDevOnly,
                Vec::new(),
                "Crate is dev-only or only referenced under #[cfg(test)].".to_owned(),
            )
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

    fn tmp_dir(tag: &str) -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kaaval-reach-multi-{tag}-{n}"));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn finding(id: &str, eco: &str, pkg: &str, scope: DependencyScope) -> ScopedAdvisoryFinding {
        ScopedAdvisoryFinding {
            advisory_id: id.to_owned(),
            kind: AdvisoryKind::Vulnerability,
            severity: AdvisorySeverity::High,
            kev: false,
            epss_score: None,
            epss_date: None,
            ecosystem: eco.to_owned(),
            package: pkg.to_owned(),
            version: Some("1.0.0".to_owned()),
            fixed_version: Some("1.0.1".to_owned()),
            scope,
            scope_reason: "synthetic".to_owned(),
            source_path: "lock".to_owned(),
            summary: format!("Synthetic {pkg}"),
            remediation: "Upgrade".to_owned(),
            uncertain_version: false,
        }
    }

    #[test]
    fn analyzes_python_reachable_safe_dev_and_dynamic_paths() {
        let root = tmp_dir("py");
        fs::write(
            root.join("main.py"),
            "from helper import load_cfg\nimport safe_pkg as sp\nload_cfg()\nsp.safe_fn()\n",
        )
        .unwrap();
        fs::write(
            root.join("helper.py"),
            "from yaml_loader import unsafe_load as ul\ndef load_cfg():\n    return ul('a: 1')\n",
        )
        .unwrap();

        let sym_idx = SymbolIndex::new(
            1,
            vec![
                SymbolMapping {
                    advisory_id: "PY-1".to_owned(),
                    ecosystem: "PyPI".to_owned(),
                    package: "yaml-loader".to_owned(),
                    granularity: ReachabilityGranularity::FunctionSymbol,
                    module_path: "yaml_loader".to_owned(),
                    symbols: vec!["unsafe_load".to_owned()],
                    source: SymbolMappingSource::OsvImports,
                },
                SymbolMapping {
                    advisory_id: "PY-2".to_owned(),
                    ecosystem: "PyPI".to_owned(),
                    package: "safe-pkg".to_owned(),
                    granularity: ReachabilityGranularity::FunctionSymbol,
                    module_path: "safe_pkg".to_owned(),
                    symbols: vec!["bad_fn".to_owned()],
                    source: SymbolMappingSource::OsvImports,
                },
            ],
        );

        let findings = vec![
            finding("PY-1", "PyPI", "yaml-loader", DependencyScope::Production),
            finding("PY-2", "PyPI", "safe-pkg", DependencyScope::Production),
            finding("PY-3", "PyPI", "pytest", DependencyScope::DevOnly),
        ];
        let report = analyze_python_reachability(&root, &[], &findings, &sym_idx).unwrap();
        assert_eq!(report.findings[0].status, ReachabilityStatus::Reachable);
        assert!(report.findings[0].formatted_chain.contains("helper.py:3"));
        assert_eq!(
            report.findings[1].status,
            ReachabilityStatus::NotReachableOrDevOnly
        );
        assert_eq!(
            report.findings[2].status,
            ReachabilityStatus::NotReachableOrDevOnly
        );

        // Dynamic importlib marks uncertain packages PotentiallyReachable.
        fs::write(
            root.join("main.py"),
            "import importlib\nm = importlib.import_module(name)\n",
        )
        .unwrap();
        let dyn_report = analyze_python_reachability(
            &root,
            &[],
            &[finding(
                "PY-4",
                "PyPI",
                "maybe-pkg",
                DependencyScope::Production,
            )],
            &SymbolIndex::default(),
        )
        .unwrap();
        assert_eq!(
            dyn_report.findings[0].status,
            ReachabilityStatus::PotentiallyReachable
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn analyzes_rust_direct_transitive_and_skips_cfg_test() {
        let root = tmp_dir("rs");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/main.rs"),
            "mod worker;\nuse wrapper_crate::run;\nfn main() { worker::go(); run(); }\n#[cfg(test)]\nmod tests {\n    use test_only_crate::boom;\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/worker.rs"),
            "use parser_crate::parse_unsafe;\npub fn go() { parse_unsafe(); }\n",
        )
        .unwrap();

        let lock = r#"[[package]]
name = "wrapper-crate"
version = "1.0.0"
dependencies = [
 "deep-vuln",
]

[[package]]
name = "deep-vuln"
version = "0.2.0"
"#;

        let sym_idx = SymbolIndex::new(
            1,
            vec![SymbolMapping {
                advisory_id: "RUSTSEC-1".to_owned(),
                ecosystem: "crates.io".to_owned(),
                package: "parser-crate".to_owned(),
                granularity: ReachabilityGranularity::FunctionSymbol,
                module_path: "parser_crate".to_owned(),
                symbols: vec!["parse_unsafe".to_owned()],
                source: SymbolMappingSource::OsvImports,
            }],
        );
        let findings = vec![
            finding(
                "RUSTSEC-1",
                "crates.io",
                "parser-crate",
                DependencyScope::Production,
            ),
            finding(
                "RUSTSEC-2",
                "crates.io",
                "deep-vuln",
                DependencyScope::Production,
            ),
            finding(
                "RUSTSEC-3",
                "crates.io",
                "test-only-crate",
                DependencyScope::Production,
            ),
        ];
        let report =
            analyze_rust_reachability(&root, &[], Some(lock), &findings, &sym_idx).unwrap();
        assert_eq!(report.findings[0].status, ReachabilityStatus::Reachable);
        assert!(report.findings[0]
            .formatted_chain
            .contains("src/worker.rs:1"));
        assert_eq!(
            report.findings[1].status,
            ReachabilityStatus::PotentiallyReachable
        );
        assert!(report.findings[1]
            .formatted_chain
            .contains("wrapper_crate -> deep_vuln"));
        assert_eq!(
            report.findings[2].status,
            ReachabilityStatus::NotReachableOrDevOnly
        );

        let _ = fs::remove_dir_all(&root);
    }
}
