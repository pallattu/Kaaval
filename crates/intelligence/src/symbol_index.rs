//! Offline CVE-to-symbol and module mapping index (`NK-1054`).
//!
//! Extracts affected module paths, exports, and function symbols from OSV
//! `ecosystem_specific.imports` metadata and upstream security fix commit diffs.
//! Stores mappings in a versioned, offline-readable `KVSIM1` format and falls
//! back explicitly to module-level reachability when function-level data is absent.
//!
//! Uses only the Rust standard library and `kaaval-signatures::sha256_hex` (`NK-962`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use kaaval_signatures::sha256_hex;

use crate::audit::read_bounded_utf8;

pub const SYMBOL_INDEX_MAGIC: &str = "KVSIM1";
pub const SYMBOL_INDEX_SCHEMA_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachabilityGranularity {
    FunctionSymbol,
    ModuleOnly,
}

impl ReachabilityGranularity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FunctionSymbol => "function_symbol",
            Self::ModuleOnly => "module_only",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "function_symbol" => Ok(Self::FunctionSymbol),
            "module_only" => Ok(Self::ModuleOnly),
            other => Err(format!("invalid symbol granularity '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolMappingSource {
    OsvImports,
    FixCommitDiff,
    CuratedManual,
}

impl SymbolMappingSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OsvImports => "osv_imports",
            Self::FixCommitDiff => "fix_commit_diff",
            Self::CuratedManual => "curated_manual",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "osv_imports" => Ok(Self::OsvImports),
            "fix_commit_diff" => Ok(Self::FixCommitDiff),
            "curated_manual" => Ok(Self::CuratedManual),
            other => Err(format!("invalid symbol mapping source '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolMapping {
    pub advisory_id: String,
    pub ecosystem: String,
    pub package: String,
    pub granularity: ReachabilityGranularity,
    pub module_path: String,
    pub symbols: Vec<String>,
    pub source: SymbolMappingSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymbolLookupResult<'a> {
    Indexed(Vec<&'a SymbolMapping>),
    FallbackModuleOnly { module_path: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolIndex {
    pub schema_version: String,
    pub generated_at_unix: i64,
    pub mappings: Vec<SymbolMapping>,
}

impl Default for SymbolIndex {
    fn default() -> Self {
        Self {
            schema_version: SYMBOL_INDEX_SCHEMA_VERSION.to_owned(),
            generated_at_unix: 0,
            mappings: Vec::new(),
        }
    }
}

impl SymbolIndex {
    pub fn new(generated_at_unix: i64, mappings: Vec<SymbolMapping>) -> Self {
        Self {
            schema_version: SYMBOL_INDEX_SCHEMA_VERSION.to_owned(),
            generated_at_unix,
            mappings,
        }
    }

    /// Look up symbol mappings for an advisory/package pair.
    /// Always falls back explicitly to `FallbackModuleOnly` when absent.
    pub fn lookup(
        &self,
        advisory_id: &str,
        ecosystem: &str,
        package: &str,
    ) -> SymbolLookupResult<'_> {
        let hits: Vec<&SymbolMapping> = self
            .mappings
            .iter()
            .filter(|m| {
                m.advisory_id.eq_ignore_ascii_case(advisory_id)
                    && m.ecosystem.eq_ignore_ascii_case(ecosystem)
                    && m.package.eq_ignore_ascii_case(package)
            })
            .collect();
        if hits.is_empty() {
            SymbolLookupResult::FallbackModuleOnly {
                module_path: package.to_owned(),
            }
        } else {
            SymbolLookupResult::Indexed(hits)
        }
    }

    /// Serialize into the versioned offline `KVSIM1` text format.
    pub fn serialize(&self) -> Result<String, String> {
        let mut out = format!(
            "{SYMBOL_INDEX_MAGIC}\nschema={}\ngenerated_at_unix={}\n",
            self.schema_version, self.generated_at_unix
        );
        for m in &self.mappings {
            if m.advisory_id.trim().is_empty()
                || m.ecosystem.trim().is_empty()
                || m.package.trim().is_empty()
                || m.module_path.trim().is_empty()
            {
                return Err("symbol mapping has empty required field".to_owned());
            }
            if m.granularity == ReachabilityGranularity::FunctionSymbol && m.symbols.is_empty() {
                return Err(format!(
                    "function_symbol mapping for '{}' module '{}' must include at least one symbol",
                    m.advisory_id, m.module_path
                ));
            }
            let syms = if m.symbols.is_empty() {
                "-".to_owned()
            } else {
                escape_tsv(&m.symbols.join(","))
            };
            out.push_str(&format!(
                "map\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                escape_tsv(&m.advisory_id),
                escape_tsv(&m.ecosystem),
                escape_tsv(&m.package),
                m.granularity.as_str(),
                escape_tsv(&m.module_path),
                syms,
                m.source.as_str(),
            ));
        }
        Ok(out)
    }

    /// Parse and strictly validate a `KVSIM1` document.
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut lines = input.lines().enumerate();
        let Some((_, first)) = lines.next() else {
            return Err("symbol index is empty".to_owned());
        };
        if first.trim_end_matches('\r') != SYMBOL_INDEX_MAGIC {
            return Err(format!(
                "invalid symbol index magic (expected '{SYMBOL_INDEX_MAGIC}')"
            ));
        }
        let mut schema_version = SYMBOL_INDEX_SCHEMA_VERSION.to_owned();
        let mut generated_at_unix = 0i64;
        let mut mappings = Vec::new();

        for (idx, raw_line) in lines {
            let line_no = idx + 1;
            let line = raw_line.trim_end_matches('\r');
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("schema=") {
                schema_version = rest.trim().to_owned();
                if schema_version != SYMBOL_INDEX_SCHEMA_VERSION {
                    return Err(format!(
                        "unsupported symbol index schema '{schema_version}' (expected '{SYMBOL_INDEX_SCHEMA_VERSION}')"
                    ));
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("generated_at_unix=") {
                generated_at_unix = rest
                    .trim()
                    .parse::<i64>()
                    .map_err(|_| format!("line {line_no}: invalid generated_at_unix"))?;
                continue;
            }
            if let Some(rest) = line.strip_prefix("map\t") {
                let cols: Vec<&str> = rest.split('\t').collect();
                if cols.len() != 7 {
                    return Err(format!(
                        "line {line_no}: expected 7 mapping columns, got {}",
                        cols.len()
                    ));
                }
                let advisory_id = unescape_tsv(cols[0]).trim().to_owned();
                let ecosystem = unescape_tsv(cols[1]).trim().to_owned();
                let package = unescape_tsv(cols[2]).trim().to_owned();
                let granularity = ReachabilityGranularity::parse(cols[3])
                    .map_err(|e| format!("line {line_no}: {e}"))?;
                let module_path = unescape_tsv(cols[4]).trim().to_owned();
                let syms_raw = unescape_tsv(cols[5]);
                let symbols: Vec<String> = if syms_raw.trim() == "-" || syms_raw.trim().is_empty() {
                    Vec::new()
                } else {
                    syms_raw
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                };
                let source = SymbolMappingSource::parse(cols[6])
                    .map_err(|e| format!("line {line_no}: {e}"))?;

                if advisory_id.is_empty()
                    || ecosystem.is_empty()
                    || package.is_empty()
                    || module_path.is_empty()
                {
                    return Err(format!("line {line_no}: empty required mapping field"));
                }
                if granularity == ReachabilityGranularity::FunctionSymbol && symbols.is_empty() {
                    return Err(format!(
                        "line {line_no}: function_symbol mapping requires at least one symbol"
                    ));
                }
                mappings.push(SymbolMapping {
                    advisory_id,
                    ecosystem,
                    package,
                    granularity,
                    module_path,
                    symbols,
                    source,
                });
                continue;
            }
            return Err(format!("line {line_no}: unrecognized directive"));
        }

        Ok(Self {
            schema_version,
            generated_at_unix,
            mappings,
        })
    }

    /// Atomically persist the symbol index and return its SHA-256 hex digest.
    pub fn write_verified(&self, path: &Path) -> Result<String, String> {
        let encoded = self.serialize()?;
        let digest = sha256_hex(encoded.as_bytes());
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating '{}': {e}", parent.display()))?;
            }
        }
        let tmp = path.with_extension("kvsim.tmp");
        fs::write(&tmp, encoded.as_bytes())
            .map_err(|e| format!("failed writing temp symbol index: {e}"))?;
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("failed activating symbol index: {e}")
        })?;
        Ok(digest)
    }

    /// Load and optionally SHA-256 verify a local offline `KVSIM1` file.
    pub fn load_verified(path: &Path, expected_sha256: Option<&str>) -> Result<Self, String> {
        let raw = read_bounded_utf8(path)?;
        if let Some(expected) = expected_sha256 {
            let actual = sha256_hex(raw.as_bytes());
            if actual != expected.trim().to_ascii_lowercase() {
                return Err(format!(
                    "symbol index SHA-256 mismatch (expected {}, got {actual})",
                    expected.trim()
                ));
            }
        }
        Self::parse(&raw)
    }
}

fn escape_tsv(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_tsv(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal JSON parser for OSV `ecosystem_specific.imports`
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

fn find_matching(raw: &str, start: usize, open: u8, close: u8) -> Option<usize> {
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

fn json_obj_entries(obj: &str) -> Vec<(String, &str)> {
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
            Some(b'{') => match find_matching(obj, pos, b'{', b'}') {
                Some(e) => e + 1,
                None => break,
            },
            Some(b'[') => match find_matching(obj, pos, b'[', b']') {
                Some(e) => e + 1,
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

fn json_field<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    json_obj_entries(obj)
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

fn json_array_items(arr: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = arr.as_bytes();
    let mut pos = skip_ws(arr, 0);
    if bytes.get(pos) != Some(&b'[') {
        return out;
    }
    pos += 1;
    loop {
        pos = skip_ws(arr, pos);
        if pos >= bytes.len() || bytes[pos] == b']' {
            break;
        }
        if bytes[pos] == b',' {
            pos += 1;
            continue;
        }
        let start = pos;
        let end = match bytes[pos] {
            b'"' => match decode_json_string(&arr[pos..]) {
                Some((_, c)) => pos + c,
                None => break,
            },
            b'{' => match find_matching(arr, pos, b'{', b'}') {
                Some(e) => e + 1,
                None => break,
            },
            b'[' => match find_matching(arr, pos, b'[', b']') {
                Some(e) => e + 1,
                None => break,
            },
            _ => {
                let mut e = pos;
                while e < bytes.len() && !matches!(bytes[e], b',' | b']') {
                    e += 1;
                }
                e
            }
        };
        out.push(arr[start..end].trim());
        pos = end;
    }
    out
}

/// Extract symbol or module-level mappings from a single OSV JSON record.
/// Falls back explicitly to `ModuleOnly` when `ecosystem_specific.imports` or
/// `symbols` are absent.
pub fn extract_from_osv_json(osv_json: &str) -> Result<Vec<SymbolMapping>, String> {
    let advisory_id = json_field(osv_json, "id")
        .and_then(|v| decode_json_string(v).map(|(s, _)| s))
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "OSV record missing 'id'".to_owned())?;

    let Some(affected_arr) = json_field(osv_json, "affected") else {
        return Ok(Vec::new());
    };
    let mut mappings = Vec::new();
    for aff in json_array_items(affected_arr) {
        let Some(pkg_obj) = json_field(aff, "package") else {
            continue;
        };
        let Some(ecosystem) =
            json_field(pkg_obj, "ecosystem").and_then(|v| decode_json_string(v).map(|(s, _)| s))
        else {
            continue;
        };
        let Some(package) =
            json_field(pkg_obj, "name").and_then(|v| decode_json_string(v).map(|(s, _)| s))
        else {
            continue;
        };
        let imports_arr = json_field(aff, "ecosystem_specific")
            .and_then(|es| json_field(es, "imports"))
            .map(json_array_items)
            .unwrap_or_default();

        if imports_arr.is_empty() {
            mappings.push(SymbolMapping {
                advisory_id: advisory_id.clone(),
                ecosystem,
                package: package.clone(),
                granularity: ReachabilityGranularity::ModuleOnly,
                module_path: package,
                symbols: Vec::new(),
                source: SymbolMappingSource::OsvImports,
            });
            continue;
        }

        let mut emitted = false;
        for imp in imports_arr {
            let module_path = json_field(imp, "path")
                .and_then(|v| decode_json_string(v).map(|(s, _)| s))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| package.clone());
            let mut symbols: Vec<String> = json_field(imp, "symbols")
                .map(|arr| {
                    json_array_items(arr)
                        .into_iter()
                        .filter_map(|v| decode_json_string(v).map(|(s, _)| s))
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            symbols.sort();
            symbols.dedup();
            let granularity = if symbols.is_empty() {
                ReachabilityGranularity::ModuleOnly
            } else {
                ReachabilityGranularity::FunctionSymbol
            };
            mappings.push(SymbolMapping {
                advisory_id: advisory_id.clone(),
                ecosystem: ecosystem.clone(),
                package: package.clone(),
                granularity,
                module_path,
                symbols,
                source: SymbolMappingSource::OsvImports,
            });
            emitted = true;
        }
        if !emitted {
            mappings.push(SymbolMapping {
                advisory_id: advisory_id.clone(),
                ecosystem,
                package: package.clone(),
                granularity: ReachabilityGranularity::ModuleOnly,
                module_path: package,
                symbols: Vec::new(),
                source: SymbolMappingSource::OsvImports,
            });
        }
    }
    Ok(mappings)
}

// ---------------------------------------------------------------------------
// Unified fix-commit diff symbol extractor
// ---------------------------------------------------------------------------

fn is_test_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.starts_with("tests/")
        || low.starts_with("test/")
        || low.contains("/tests/")
        || low.contains("/__tests__/")
        || low.contains(".test.")
        || low.contains(".spec.")
        || low.contains("_test.")
}

fn take_ident(s: &str) -> Option<String> {
    let mut chars = s.trim_start().chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return None;
    }
    let mut out = String::new();
    out.push(first);
    for ch in chars {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            out.push(ch);
        } else {
            break;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn extract_symbol_from_code_line(raw: &str) -> Option<String> {
    let line = raw.trim();
    // JS / TS
    for prefix in [
        "export default function ",
        "export async function ",
        "export function ",
        "async function ",
        "function ",
        "export class ",
        "class ",
        "export const ",
        "export let ",
        "export var ",
    ] {
        if let Some(rest) = line.strip_prefix(prefix) {
            return take_ident(rest);
        }
    }
    // Python
    for prefix in ["async def ", "def "] {
        if let Some(rest) = line.strip_prefix(prefix) {
            return take_ident(rest);
        }
    }
    // Rust
    for prefix in [
        "pub(crate) async fn ",
        "pub async fn ",
        "pub(crate) fn ",
        "pub fn ",
        "async fn ",
        "fn ",
    ] {
        if let Some(rest) = line.strip_prefix(prefix) {
            return take_ident(rest);
        }
    }
    // Go
    if let Some(rest) = line.strip_prefix("func ") {
        if let Some(after_recv) = rest.strip_prefix('(') {
            if let Some(close) = after_recv.find(')') {
                return take_ident(&after_recv[close + 1..]);
            }
        }
        return take_ident(rest);
    }
    None
}

/// Extract changed module paths and function/export symbols from a unified git diff.
/// Ignores test files and falls back explicitly to `ModuleOnly` when no symbol can be extracted.
pub fn extract_from_unified_diff(
    advisory_id: &str,
    ecosystem: &str,
    package: &str,
    diff: &str,
) -> Vec<SymbolMapping> {
    let mut by_file: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut current_file: Option<String> = None;

    for raw_line in diff.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(path) = line.strip_prefix("+++ b/") {
            let trimmed = path.trim();
            if trimmed == "/dev/null" || trimmed.is_empty() || is_test_path(trimmed) {
                current_file = None;
            } else {
                current_file = Some(trimmed.to_owned());
                by_file.entry(trimmed.to_owned()).or_default();
            }
            continue;
        }
        if line.starts_with("+++ ") || line.starts_with("--- ") {
            continue;
        }
        let Some(ref file) = current_file else {
            continue;
        };
        if let Some(hunk) = line.strip_prefix("@@ ") {
            if let Some(after_second) = hunk.split("@@").nth(1) {
                if let Some(sym) = extract_symbol_from_code_line(after_second) {
                    by_file.entry(file.clone()).or_default().insert(sym);
                }
            }
            continue;
        }
        if let Some(code) = line.strip_prefix('+').or_else(|| line.strip_prefix('-')) {
            if let Some(sym) = extract_symbol_from_code_line(code) {
                by_file.entry(file.clone()).or_default().insert(sym);
            }
        }
    }

    by_file
        .into_iter()
        .map(|(module_path, sym_set)| {
            let symbols: Vec<String> = sym_set.into_iter().collect();
            let granularity = if symbols.is_empty() {
                ReachabilityGranularity::ModuleOnly
            } else {
                ReachabilityGranularity::FunctionSymbol
            };
            SymbolMapping {
                advisory_id: advisory_id.to_owned(),
                ecosystem: ecosystem.to_owned(),
                package: package.to_owned(),
                granularity,
                module_path,
                symbols,
                source: SymbolMappingSource::FixCommitDiff,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_path(tag: &str) -> std::path::PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!("kaaval-symidx-{tag}-{n}.kvsim"))
    }

    #[test]
    fn extracts_osv_symbols_and_falls_back_to_module_only() {
        let osv_with_syms = r#"{
  "id": "GO-2026-0001",
  "affected": [
    {
      "package": { "ecosystem": "Go", "name": "example.com/archive" },
      "ecosystem_specific": {
        "imports": [
          { "path": "example.com/archive/zip", "symbols": ["Extract", "OpenReader", "Extract"] },
          { "path": "example.com/archive/tar" }
        ]
      }
    }
  ]
}"#;
        let maps = extract_from_osv_json(osv_with_syms).expect("extract");
        assert_eq!(maps.len(), 2);
        assert_eq!(maps[0].granularity, ReachabilityGranularity::FunctionSymbol);
        assert_eq!(maps[0].symbols, vec!["Extract", "OpenReader"]);
        assert_eq!(maps[1].granularity, ReachabilityGranularity::ModuleOnly);
        assert!(maps[1].symbols.is_empty());

        let osv_no_imports = r#"{
  "id": "GHSA-xxxx-yyyy-zzzz",
  "affected": [
    { "package": { "ecosystem": "npm", "name": "mini-template" } }
  ]
}"#;
        let fallback = extract_from_osv_json(osv_no_imports).expect("fallback");
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].granularity, ReachabilityGranularity::ModuleOnly);
        assert_eq!(fallback[0].module_path, "mini-template");
    }

    #[test]
    fn extracts_symbols_from_fix_diffs_ignoring_tests() {
        let diff = r#"diff --git a/src/parser.js b/src/parser.js
--- a/src/parser.js
+++ b/src/parser.js
@@ -10,4 +10,4 @@ export function parseHeader(input) {
-  return unsafeParse(input);
+  return safeParse(input);
diff --git a/tests/parser.test.js b/tests/parser.test.js
--- a/tests/parser.test.js
+++ b/tests/parser.test.js
@@ -1,2 +1,2 @@ function testBadHeader() {
+  assert.throws(() => parseHeader("x"));
diff --git a/lib/constants.py b/lib/constants.py
--- a/lib/constants.py
+++ b/lib/constants.py
@@ -1,1 +1,1 @@
-MAX_DEPTH = 100
+MAX_DEPTH = 16
"#;
        let maps = extract_from_unified_diff("CVE-2026-4444", "npm", "demo-parser", diff);
        assert_eq!(maps.len(), 2); // test file excluded
        assert_eq!(maps[0].module_path, "lib/constants.py");
        assert_eq!(maps[0].granularity, ReachabilityGranularity::ModuleOnly);
        assert_eq!(maps[1].module_path, "src/parser.js");
        assert_eq!(maps[1].granularity, ReachabilityGranularity::FunctionSymbol);
        assert_eq!(maps[1].symbols, vec!["parseHeader"]);
    }

    #[test]
    fn round_trips_kvsim1_verifies_sha256_and_handles_lookup_fallback() {
        let idx = SymbolIndex::new(
            1_800_000_000,
            vec![SymbolMapping {
                advisory_id: "CVE-2026-1234".to_owned(),
                ecosystem: "PyPI".to_owned(),
                package: "yaml-loader".to_owned(),
                granularity: ReachabilityGranularity::FunctionSymbol,
                module_path: "yaml_loader.parse".to_owned(),
                symbols: vec!["load_unsafe".to_owned()],
                source: SymbolMappingSource::OsvImports,
            }],
        );
        let path = tmp_path("persist");
        let digest = idx.write_verified(&path).expect("write");

        let loaded = SymbolIndex::load_verified(&path, Some(&digest)).expect("load");
        assert_eq!(loaded, idx);
        assert!(matches!(
            loaded.lookup("CVE-2026-1234", "PyPI", "yaml-loader"),
            SymbolLookupResult::Indexed(v) if v.len() == 1
        ));
        assert!(matches!(
            loaded.lookup("CVE-2026-9999", "npm", "unindexed-pkg"),
            SymbolLookupResult::FallbackModuleOnly { module_path } if module_path == "unindexed-pkg"
        ));

        // Tampered digest fails closed.
        assert!(SymbolIndex::load_verified(&path, Some(&"0".repeat(64))).is_err());

        // FunctionSymbol row with empty symbols is rejected by parser.
        let bad = "KVSIM1\nschema=1.0.0\ngenerated_at_unix=1\nmap\tCVE-1\tnpm\tpkg\tfunction_symbol\tsrc/a.js\t-\tosv_imports\n";
        assert!(SymbolIndex::parse(bad).is_err());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn loads_python_generated_kvsim1_bundle() {
        let osv_path = tmp_path("sample-osv.json");
        let out_path = tmp_path("py-out");
        fs::write(
            &osv_path,
            r#"{"id":"CVE-2026-7777","affected":[{"package":{"ecosystem":"npm","name":"demo-lib"},"ecosystem_specific":{"imports":[{"path":"demo-lib/core","symbols":["renderHtml"]}]}}]}"#,
        )
        .expect("write osv");
        let status = std::process::Command::new("python3")
            .arg(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../scripts/build_symbol_index.py"),
            )
            .arg("--osv")
            .arg(&osv_path)
            .arg("--out")
            .arg(&out_path)
            .arg("--generated-at-unix")
            .arg("1800000000")
            .status()
            .expect("run builder");
        assert!(status.success());

        let sha_raw = fs::read_to_string(out_path.with_extension("kvsim.sha256"))
            .or_else(|_| fs::read_to_string(format!("{}.sha256", out_path.display())))
            .expect("read sha");
        let sha_hex = sha_raw.split_whitespace().next().expect("digest");
        let loaded = SymbolIndex::load_verified(&out_path, Some(sha_hex)).expect("load");
        assert_eq!(loaded.mappings.len(), 1);
        assert_eq!(loaded.mappings[0].symbols, vec!["renderHtml"]);

        let _ = fs::remove_file(&osv_path);
        let _ = fs::remove_file(&out_path);
        let _ = fs::remove_file(format!("{}.sha256", out_path.display()));
    }
}
