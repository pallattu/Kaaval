//! Offline Threat Radar feed bundle loader and validator (`NK-1052`).
//!
//! Implements the `kaaval-audit-feed-v1` contract documented in
//! `docs/supply-chain-feed-contract.md` using only the Rust standard library
//! and `kaaval-signatures::sha256_hex` (`NK-962`). Never accesses the network.

use std::fs;
use std::path::Path;

use kaaval_signatures::sha256_hex;

use crate::audit::{
    read_bounded_utf8, AdvisoryKind, AdvisorySeverity, OfflineAdvisory, OfflineAdvisoryCatalog,
};

pub const FEED_SCHEMA_VERSION: &str = "1.0.0";
pub const FEED_BUNDLE_FORMAT: &str = "kaaval-audit-feed-v1";
pub const DEFAULT_STALE_AFTER_SECS: i64 = 7 * 86_400;
const ADVISORY_TSV_HEADER: &str = "id\taliases\tkind\tseverity\tecosystem\tpackage\taffected_versions\tfixed_version\tkev\tkev_date_added\tepss_score\tepss_percentile\tepss_date\tsources\tstatus\tsummary\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedSourceStatus {
    pub id: String,
    pub name: String,
    pub status: String,
    pub last_refresh: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedManifest {
    pub bundle_format: String,
    pub schema_version: String,
    pub catalog_mode: String,
    pub generated_at_unix: i64,
    pub stale_after_secs: i64,
    pub expires_at_unix: Option<i64>,
    pub advisory_file: String,
    pub advisory_count: usize,
    pub advisories_sha256: String,
    pub sources: Vec<FeedSourceStatus>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisoryStatus {
    Active,
    Withdrawn,
}

impl AdvisoryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Withdrawn => "withdrawn",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Ok(Self::Active),
            "withdrawn" | "retracted" => Ok(Self::Withdrawn),
            other => Err(format!("invalid advisory status '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RadarAdvisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub kind: AdvisoryKind,
    pub severity: AdvisorySeverity,
    pub ecosystem: String,
    pub package: String,
    pub affected_versions: Vec<String>,
    pub fixed_version: Option<String>,
    pub kev: bool,
    pub kev_date_added: Option<String>,
    pub epss_score: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub epss_date: Option<String>,
    pub sources: Vec<String>,
    pub status: AdvisoryStatus,
    pub summary: String,
}

impl RadarAdvisory {
    /// Convert into the flat correlation representation used by `crate::audit`.
    pub fn to_offline_advisory(&self) -> OfflineAdvisory {
        let effective_kind = if self.id.starts_with("MAL-") {
            AdvisoryKind::MaliciousPackage
        } else if self.kev && self.kind == AdvisoryKind::Vulnerability {
            AdvisoryKind::KnownExploited
        } else {
            self.kind
        };
        OfflineAdvisory {
            id: self.id.clone(),
            kind: effective_kind,
            severity: self.severity,
            ecosystem: self.ecosystem.clone(),
            package: self.package.clone(),
            affected_versions: self.affected_versions.clone(),
            fixed_version: self.fixed_version.clone(),
            summary: self.summary.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedFreshness {
    Fresh,
    Stale { age_secs: i64 },
    Expired { expired_by_secs: i64 },
}

#[derive(Debug, Clone, PartialEq)]
pub struct LoadedFeedBundle {
    pub manifest: FeedManifest,
    pub advisories: Vec<RadarAdvisory>,
    pub freshness: FeedFreshness,
}

impl LoadedFeedBundle {
    /// Build an active correlation catalog excluding withdrawn records.
    pub fn to_offline_catalog(&self) -> OfflineAdvisoryCatalog {
        let advisories = self
            .advisories
            .iter()
            .filter(|a| a.status == AdvisoryStatus::Active)
            .map(RadarAdvisory::to_offline_advisory)
            .collect();
        OfflineAdvisoryCatalog { advisories }
    }
}

/// Evaluate feed freshness strictly against an explicit Unix timestamp.
pub fn evaluate_feed_freshness(manifest: &FeedManifest, now_unix: i64) -> FeedFreshness {
    if let Some(exp) = manifest.expires_at_unix {
        if now_unix > exp {
            return FeedFreshness::Expired {
                expired_by_secs: now_unix.saturating_sub(exp),
            };
        }
    }
    let age_secs = now_unix.saturating_sub(manifest.generated_at_unix);
    let threshold = if manifest.stale_after_secs > 0 {
        manifest.stale_after_secs
    } else {
        DEFAULT_STALE_AFTER_SECS
    };
    if age_secs > threshold {
        FeedFreshness::Stale { age_secs }
    } else {
        FeedFreshness::Fresh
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

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn opt_to_tsv(opt: Option<&str>) -> String {
    match opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => escape_tsv(v),
        None => "-".to_owned(),
    }
}

fn opt_from_tsv(raw: &str) -> Option<String> {
    let unescaped = unescape_tsv(raw);
    let trimmed = unescaped.trim();
    if trimmed.is_empty() || trimmed == "-" {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn opt_f64_to_tsv(val: Option<f64>) -> String {
    match val {
        Some(v) if v.is_finite() => format!("{v:.6}"),
        _ => "-".to_owned(),
    }
}

fn opt_f64_from_tsv(raw: &str, col_name: &str, line_no: usize) -> Result<Option<f64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return Ok(None);
    }
    let parsed = trimmed
        .parse::<f64>()
        .map_err(|_| format!("feed TSV line {line_no} invalid {col_name} '{trimmed}'"))?;
    if !parsed.is_finite() || !(0.0..=1.0).contains(&parsed) {
        return Err(format!(
            "feed TSV line {line_no} {col_name} out of range [0, 1]: {parsed}"
        ));
    }
    Ok(Some(parsed))
}

fn csv_to_vec(raw: &str) -> Vec<String> {
    unescape_tsv(raw)
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Serialize advisories into the canonical 16-column `advisories.tsv` format.
pub fn serialize_radar_advisories_tsv(advisories: &[RadarAdvisory]) -> String {
    let mut out = String::from(ADVISORY_TSV_HEADER);
    for adv in advisories {
        let row = [
            escape_tsv(&adv.id),
            escape_tsv(&adv.aliases.join(",")),
            adv.kind.as_str().to_owned(),
            adv.severity.as_str().to_owned(),
            escape_tsv(&adv.ecosystem),
            escape_tsv(&adv.package),
            escape_tsv(&adv.affected_versions.join(",")),
            opt_to_tsv(adv.fixed_version.as_deref()),
            if adv.kev { "true" } else { "false" }.to_owned(),
            opt_to_tsv(adv.kev_date_added.as_deref()),
            opt_f64_to_tsv(adv.epss_score),
            opt_f64_to_tsv(adv.epss_percentile),
            opt_to_tsv(adv.epss_date.as_deref()),
            escape_tsv(&adv.sources.join(",")),
            adv.status.as_str().to_owned(),
            escape_tsv(&adv.summary),
        ];
        out.push_str(&row.join("\t"));
        out.push('\n');
    }
    out
}

/// Parse the canonical 16-column `advisories.tsv` payload strictly.
pub fn parse_radar_advisories_tsv(input: &str) -> Result<Vec<RadarAdvisory>, String> {
    let mut out = Vec::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') || line.starts_with("id\t") {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 16 {
            return Err(format!(
                "feed TSV line {line_no} has {} columns (expected 16)",
                cols.len()
            ));
        }
        let id = unescape_tsv(cols[0]).trim().to_owned();
        let ecosystem = unescape_tsv(cols[4]).trim().to_owned();
        let package = unescape_tsv(cols[5]).trim().to_owned();
        if id.is_empty() || ecosystem.is_empty() || package.is_empty() {
            return Err(format!(
                "feed TSV line {line_no} has empty id, ecosystem, or package"
            ));
        }
        let kev = match cols[8].trim().to_ascii_lowercase().as_str() {
            "true" | "1" => true,
            "false" | "0" => false,
            other => {
                return Err(format!(
                    "feed TSV line {line_no} invalid kev flag '{other}'"
                ))
            }
        };
        let mut kind = AdvisoryKind::parse(cols[2]);
        if id.starts_with("MAL-") {
            kind = AdvisoryKind::MaliciousPackage;
        }
        out.push(RadarAdvisory {
            id,
            aliases: csv_to_vec(cols[1]),
            kind,
            severity: AdvisorySeverity::parse(cols[3]),
            ecosystem,
            package,
            affected_versions: csv_to_vec(cols[6]),
            fixed_version: opt_from_tsv(cols[7]),
            kev,
            kev_date_added: opt_from_tsv(cols[9]),
            epss_score: opt_f64_from_tsv(cols[10], "epss_score", line_no)?,
            epss_percentile: opt_f64_from_tsv(cols[11], "epss_percentile", line_no)?,
            epss_date: opt_from_tsv(cols[12]),
            sources: csv_to_vec(cols[13]),
            status: AdvisoryStatus::parse(cols[14])
                .map_err(|e| format!("feed TSV line {line_no}: {e}"))?,
            summary: unescape_tsv(cols[15]),
        });
    }
    Ok(out)
}

/// Serialize a `FeedManifest` to canonical JSON.
pub fn serialize_manifest_json(manifest: &FeedManifest) -> String {
    let mut sources_json = String::from("[");
    for (idx, src) in manifest.sources.iter().enumerate() {
        if idx > 0 {
            sources_json.push(',');
        }
        sources_json.push_str(&format!(
            "{{\"id\":\"{}\",\"name\":\"{}\",\"status\":\"{}\",\"last_refresh\":\"{}\"}}",
            json_escape(&src.id),
            json_escape(&src.name),
            json_escape(&src.status),
            json_escape(&src.last_refresh),
        ));
    }
    sources_json.push(']');
    let expires = match manifest.expires_at_unix {
        Some(v) => v.to_string(),
        None => "null".to_owned(),
    };
    format!(
        "{{\n  \"bundle_format\": \"{}\",\n  \"schema_version\": \"{}\",\n  \"catalog_mode\": \"{}\",\n  \"generated_at_unix\": {},\n  \"stale_after_secs\": {},\n  \"expires_at_unix\": {},\n  \"advisory_file\": \"{}\",\n  \"advisory_count\": {},\n  \"advisories_sha256\": \"{}\",\n  \"sources\": {}\n}}\n",
        json_escape(&manifest.bundle_format),
        json_escape(&manifest.schema_version),
        json_escape(&manifest.catalog_mode),
        manifest.generated_at_unix,
        manifest.stale_after_secs,
        expires,
        json_escape(&manifest.advisory_file),
        manifest.advisory_count,
        json_escape(&manifest.advisories_sha256.to_ascii_lowercase()),
        sources_json,
    )
}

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
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?.1);
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

fn top_level_value<'a>(raw: &'a str, key: &str) -> Option<&'a str> {
    let bytes = raw.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if bytes.get(pos) != Some(&b'{') {
        return None;
    }
    pos += 1;
    let mut obj_depth = 1usize;
    let mut arr_depth = 0usize;

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        match bytes[pos] {
            b'"' => {
                let (decoded, consumed) = decode_json_string(&raw[pos..])?;
                pos += consumed;
                if obj_depth == 1 && arr_depth == 0 {
                    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    if bytes.get(pos) == Some(&b':') {
                        pos += 1;
                        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                            pos += 1;
                        }
                        if decoded == key {
                            return Some(&raw[pos..]);
                        }
                    }
                }
            }
            b'{' => {
                obj_depth += 1;
                pos += 1;
            }
            b'}' => {
                obj_depth -= 1;
                pos += 1;
                if obj_depth == 0 {
                    break;
                }
            }
            b'[' => {
                arr_depth += 1;
                pos += 1;
            }
            b']' => {
                arr_depth = arr_depth.saturating_sub(1);
                pos += 1;
            }
            _ => pos += 1,
        }
    }
    None
}

fn parse_top_string(raw: &str, key: &str) -> Result<String, String> {
    let val = top_level_value(raw, key).ok_or_else(|| format!("manifest missing '{key}'"))?;
    decode_json_string(val)
        .map(|(s, _)| s)
        .ok_or_else(|| format!("manifest field '{key}' must be a JSON string"))
}

fn parse_top_i64(raw: &str, key: &str) -> Result<i64, String> {
    let val = top_level_value(raw, key).ok_or_else(|| format!("manifest missing '{key}'"))?;
    let tok: String = val
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    tok.parse::<i64>()
        .map_err(|_| format!("manifest field '{key}' must be an integer"))
}

fn parse_top_opt_i64(raw: &str, key: &str) -> Result<Option<i64>, String> {
    let Some(val) = top_level_value(raw, key) else {
        return Ok(None);
    };
    if val.starts_with("null") {
        return Ok(None);
    }
    let tok: String = val
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    tok.parse::<i64>()
        .map(Some)
        .map_err(|_| format!("manifest field '{key}' must be an integer or null"))
}

fn parse_sources_array(raw: &str) -> Vec<FeedSourceStatus> {
    let Some(rest) = top_level_value(raw, "sources") else {
        return Vec::new();
    };
    let Some(start) = rest.strip_prefix('[') else {
        return Vec::new();
    };
    let mut sources = Vec::new();
    let bytes = start.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if bytes.get(pos) == Some(&b']') || pos >= bytes.len() {
            break;
        }
        if bytes.get(pos) == Some(&b',') {
            pos += 1;
            continue;
        }
        if bytes.get(pos) != Some(&b'{') {
            break;
        }
        let obj_start = pos;
        let mut depth = 0usize;
        let mut in_str = false;
        let mut esc = false;
        let mut obj_end = None;
        while pos < bytes.len() {
            let b = bytes[pos];
            pos += 1;
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else if b == b'"' {
                in_str = true;
            } else if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    obj_end = Some(pos);
                    break;
                }
            }
        }
        let Some(end) = obj_end else {
            break;
        };
        let obj = &start[obj_start..end];
        let id = parse_top_string(obj, "id").unwrap_or_default();
        let name = parse_top_string(obj, "name").unwrap_or_default();
        let status = parse_top_string(obj, "status").unwrap_or_default();
        let last_refresh = parse_top_string(obj, "last_refresh").unwrap_or_default();
        if !id.is_empty() {
            sources.push(FeedSourceStatus {
                id,
                name,
                status,
                last_refresh,
            });
        }
    }
    sources
}

/// Parse and validate `manifest.json` for a local offline feed bundle.
pub fn parse_manifest_json(raw: &str) -> Result<FeedManifest, String> {
    let bundle_format = parse_top_string(raw, "bundle_format")?;
    let schema_version = parse_top_string(raw, "schema_version")?;
    let catalog_mode = parse_top_string(raw, "catalog_mode")?;
    let generated_at_unix = parse_top_i64(raw, "generated_at_unix")?;
    let stale_after_secs = parse_top_i64(raw, "stale_after_secs")?;
    let expires_at_unix = parse_top_opt_i64(raw, "expires_at_unix")?;
    let advisory_file = parse_top_string(raw, "advisory_file")?;
    let count_i64 = parse_top_i64(raw, "advisory_count")?;
    if count_i64 < 0 {
        return Err("manifest field 'advisory_count' cannot be negative".to_owned());
    }
    let advisories_sha256 = parse_top_string(raw, "advisories_sha256")?.to_ascii_lowercase();
    if advisories_sha256.len() != 64 || !advisories_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("manifest field 'advisories_sha256' must be 64 hex characters".to_owned());
    }
    validate_safe_filename(&advisory_file)?;
    Ok(FeedManifest {
        bundle_format,
        schema_version,
        catalog_mode,
        generated_at_unix,
        stale_after_secs,
        expires_at_unix,
        advisory_file,
        advisory_count: count_i64 as usize,
        advisories_sha256,
        sources: parse_sources_array(raw),
    })
}

fn validate_safe_filename(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
    {
        return Err(format!("unsafe advisory_file path '{name}'"));
    }
    Ok(())
}

fn validate_manifest_header(manifest: &FeedManifest) -> Result<(), String> {
    if manifest.bundle_format != FEED_BUNDLE_FORMAT {
        return Err(format!(
            "unsupported bundle_format '{}' (expected '{FEED_BUNDLE_FORMAT}')",
            manifest.bundle_format
        ));
    }
    if manifest.schema_version != FEED_SCHEMA_VERSION {
        return Err(format!(
            "unsupported schema_version '{}' (expected '{FEED_SCHEMA_VERSION}')",
            manifest.schema_version
        ));
    }
    validate_safe_filename(&manifest.advisory_file)
}

/// Atomically validate and write a verified local offline feed cache.
/// Leaves any existing valid cache untouched if validation fails.
pub fn write_local_cache(
    cache_dir: &Path,
    manifest: &FeedManifest,
    advisories_tsv: &str,
) -> Result<(), String> {
    validate_manifest_header(manifest)?;
    let actual_sha = sha256_hex(advisories_tsv.as_bytes());
    if actual_sha != manifest.advisories_sha256.to_ascii_lowercase() {
        return Err(format!(
            "advisories SHA-256 mismatch (expected {}, got {actual_sha})",
            manifest.advisories_sha256
        ));
    }
    let parsed = parse_radar_advisories_tsv(advisories_tsv)?;
    if parsed.len() != manifest.advisory_count {
        return Err(format!(
            "advisory_count mismatch (manifest {}, parsed {})",
            manifest.advisory_count,
            parsed.len()
        ));
    }

    fs::create_dir_all(cache_dir)
        .map_err(|e| format!("failed to create cache dir '{}': {e}", cache_dir.display()))?;

    let tsv_dest = cache_dir.join(&manifest.advisory_file);
    let tsv_tmp = cache_dir.join(format!("{}.tmp", manifest.advisory_file));
    let man_dest = cache_dir.join("manifest.json");
    let man_tmp = cache_dir.join("manifest.json.tmp");

    let manifest_json = serialize_manifest_json(manifest);
    fs::write(&tsv_tmp, advisories_tsv.as_bytes())
        .map_err(|e| format!("failed to write temp advisories file: {e}"))?;
    if let Err(e) = fs::write(&man_tmp, manifest_json.as_bytes()) {
        let _ = fs::remove_file(&tsv_tmp);
        return Err(format!("failed to write temp manifest file: {e}"));
    }
    fs::rename(&tsv_tmp, &tsv_dest).map_err(|e| {
        let _ = fs::remove_file(&tsv_tmp);
        let _ = fs::remove_file(&man_tmp);
        format!("failed to activate advisories file: {e}")
    })?;
    fs::rename(&man_tmp, &man_dest).map_err(|e| {
        let _ = fs::remove_file(&man_tmp);
        format!("failed to activate manifest file: {e}")
    })?;
    Ok(())
}

/// Load and strictly verify a local offline feed cache without network access.
pub fn load_local_cache(cache_dir: &Path, now_unix: i64) -> Result<LoadedFeedBundle, String> {
    let manifest_path = cache_dir.join("manifest.json");
    let manifest_raw = read_bounded_utf8(&manifest_path)?;
    let manifest = parse_manifest_json(&manifest_raw)?;
    validate_manifest_header(&manifest)?;

    let tsv_path = cache_dir.join(&manifest.advisory_file);
    let tsv_raw = read_bounded_utf8(&tsv_path)?;
    let actual_sha = sha256_hex(tsv_raw.as_bytes());
    if actual_sha != manifest.advisories_sha256 {
        return Err(format!(
            "local cache integrity check failed (expected {}, got {actual_sha})",
            manifest.advisories_sha256
        ));
    }
    let advisories = parse_radar_advisories_tsv(&tsv_raw)?;
    if advisories.len() != manifest.advisory_count {
        return Err(format!(
            "local cache advisory_count mismatch (manifest {}, parsed {})",
            manifest.advisory_count,
            advisories.len()
        ));
    }
    let freshness = evaluate_feed_freshness(&manifest, now_unix);
    Ok(LoadedFeedBundle {
        manifest,
        advisories,
        freshness,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{correlate_inventory, PackageItem};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kaaval-feed-{tag}-{n}"));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn sample_advisories() -> Vec<RadarAdvisory> {
        vec![
            RadarAdvisory {
                id: "CVE-2026-1001".to_owned(),
                aliases: vec!["GHSA-aaaa-bbbb-cccc".to_owned()],
                kind: AdvisoryKind::KnownExploited,
                severity: AdvisorySeverity::Critical,
                ecosystem: "npm".to_owned(),
                package: "edge-parser".to_owned(),
                affected_versions: vec!["1.0.0".to_owned(), "1.0.1".to_owned()],
                fixed_version: Some("1.0.2".to_owned()),
                kev: true,
                kev_date_added: Some("2026-12-18".to_owned()),
                epss_score: Some(0.8421),
                epss_percentile: Some(0.991),
                epss_date: Some("2026-12-20".to_owned()),
                sources: vec!["kev".to_owned(), "epss".to_owned(), "osv".to_owned()],
                status: AdvisoryStatus::Active,
                summary: "Parser issue\twith newline\ncheck".to_owned(),
            },
            RadarAdvisory {
                id: "MAL-2026-9999".to_owned(),
                aliases: vec![],
                kind: AdvisoryKind::MaliciousPackage,
                severity: AdvisorySeverity::Critical,
                ecosystem: "npm".to_owned(),
                package: "evil-helper".to_owned(),
                affected_versions: vec!["*".to_owned()],
                fixed_version: None,
                kev: false,
                kev_date_added: None,
                epss_score: None,
                epss_percentile: None,
                epss_date: None,
                sources: vec!["openssf-mal".to_owned()],
                status: AdvisoryStatus::Active,
                summary: "Confirmed malicious install script".to_owned(),
            },
            RadarAdvisory {
                id: "AI-2026-0001".to_owned(),
                aliases: vec![],
                kind: AdvisoryKind::AiSecurity,
                severity: AdvisorySeverity::High,
                ecosystem: "mcp".to_owned(),
                package: "sample-mcp".to_owned(),
                affected_versions: vec!["0.4.0".to_owned()],
                fixed_version: Some("0.4.1".to_owned()),
                kev: false,
                kev_date_added: None,
                epss_score: None,
                epss_percentile: None,
                epss_date: None,
                sources: vec!["kaaval-ai".to_owned()],
                status: AdvisoryStatus::Active,
                summary: "Overbroad shell execution".to_owned(),
            },
            RadarAdvisory {
                id: "CVE-2026-2002".to_owned(),
                aliases: vec![],
                kind: AdvisoryKind::Vulnerability,
                severity: AdvisorySeverity::Medium,
                ecosystem: "npm".to_owned(),
                package: "withdrawn-pkg".to_owned(),
                affected_versions: vec!["2.0.0".to_owned()],
                fixed_version: None,
                kev: false,
                kev_date_added: None,
                epss_score: None,
                epss_percentile: None,
                epss_date: None,
                sources: vec!["osv".to_owned()],
                status: AdvisoryStatus::Withdrawn,
                summary: "Retracted duplicate".to_owned(),
            },
        ]
    }

    #[test]
    fn round_trips_bundle_evaluates_freshness_and_excludes_withdrawn() {
        let dir = tmp_dir("roundtrip");
        let advs = sample_advisories();
        let tsv = serialize_radar_advisories_tsv(&advs);
        let manifest = FeedManifest {
            bundle_format: FEED_BUNDLE_FORMAT.to_owned(),
            schema_version: FEED_SCHEMA_VERSION.to_owned(),
            catalog_mode: "synthetic-demo".to_owned(),
            generated_at_unix: 1_800_000_000,
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
            expires_at_unix: Some(1_800_000_000 + 14 * 86_400),
            advisory_file: "advisories.tsv".to_owned(),
            advisory_count: advs.len(),
            advisories_sha256: sha256_hex(tsv.as_bytes()),
            sources: vec![FeedSourceStatus {
                id: "kev".to_owned(),
                name: "CISA KEV".to_owned(),
                status: "ok".to_owned(),
                last_refresh: "2026-12-20T00:00:00Z".to_owned(),
            }],
        };

        write_local_cache(&dir, &manifest, &tsv).expect("write cache");

        let fresh = load_local_cache(&dir, 1_800_000_000 + 3600).expect("load fresh");
        assert_eq!(fresh.freshness, FeedFreshness::Fresh);
        assert_eq!(fresh.advisories.len(), 4);
        assert_eq!(fresh.advisories[0].summary, advs[0].summary);
        assert_eq!(fresh.advisories[0].epss_score, Some(0.8421));
        assert!(fresh.advisories[0].kev);

        let stale =
            load_local_cache(&dir, 1_800_000_000 + DEFAULT_STALE_AFTER_SECS + 1).expect("stale");
        assert!(matches!(stale.freshness, FeedFreshness::Stale { .. }));

        let expired = load_local_cache(&dir, 1_800_000_000 + 14 * 86_400 + 1).expect("expired");
        assert!(matches!(expired.freshness, FeedFreshness::Expired { .. }));

        let catalog = fresh.to_offline_catalog();
        assert_eq!(catalog.advisories.len(), 3); // withdrawn excluded

        let report = correlate_inventory(
            &catalog,
            &[
                PackageItem {
                    ecosystem: "npm".to_owned(),
                    name: "edge-parser".to_owned(),
                    version: Some("1.0.0".to_owned()),
                    source_path: "package-lock.json".to_owned(),
                },
                PackageItem {
                    ecosystem: "npm".to_owned(),
                    name: "withdrawn-pkg".to_owned(),
                    version: Some("2.0.0".to_owned()),
                    source_path: "package-lock.json".to_owned(),
                },
            ],
            &[],
        );
        assert_eq!(report.findings.len(), 1);
        assert_eq!(
            report.findings[0].advisory_id.as_deref(),
            Some("CVE-2026-1001")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_tampered_checksum_and_traversal_preserving_good_cache() {
        let dir = tmp_dir("tamper");
        let advs = sample_advisories();
        let tsv = serialize_radar_advisories_tsv(&advs);
        let good_manifest = FeedManifest {
            bundle_format: FEED_BUNDLE_FORMAT.to_owned(),
            schema_version: FEED_SCHEMA_VERSION.to_owned(),
            catalog_mode: "synthetic-demo".to_owned(),
            generated_at_unix: 1_800_000_000,
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
            expires_at_unix: None,
            advisory_file: "advisories.tsv".to_owned(),
            advisory_count: advs.len(),
            advisories_sha256: sha256_hex(tsv.as_bytes()),
            sources: vec![],
        };
        write_local_cache(&dir, &good_manifest, &tsv).expect("seed cache");

        // Attempt write with wrong SHA-256 -> fails and preserves working cache.
        let mut bad_sha = good_manifest.clone();
        bad_sha.advisories_sha256 = "0".repeat(64);
        assert!(write_local_cache(&dir, &bad_sha, &tsv).is_err());

        // Attempt write with path traversal -> fails and preserves working cache.
        let mut traversal = good_manifest.clone();
        traversal.advisory_file = "../escape.tsv".to_owned();
        assert!(write_local_cache(&dir, &traversal, &tsv).is_err());

        let reloaded = load_local_cache(&dir, 1_800_000_100).expect("good cache intact");
        assert_eq!(reloaded.advisories.len(), 4);

        // Corrupt on-disk TSV -> load rejects SHA-256 mismatch.
        fs::write(dir.join("advisories.tsv"), "tampered\n").expect("tamper");
        assert!(load_local_cache(&dir, 1_800_000_100).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loads_real_site_snapshot_bundle_format_when_present() {
        let snap_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../site/data/advisories.json");
        if !snap_path.is_file() {
            return;
        }
        let dir = tmp_dir("py-interop");
        let status = std::process::Command::new("python3")
            .arg(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../scripts/build_audit_feed.py"),
            )
            .arg("--input")
            .arg(&snap_path)
            .arg("--out")
            .arg(&dir)
            .status()
            .expect("run build_audit_feed.py");
        assert!(status.success());

        let bundle = load_local_cache(&dir, 2_000_000_000).expect("rust loads python bundle");
        assert_eq!(bundle.manifest.bundle_format, FEED_BUNDLE_FORMAT);
        assert!(!bundle.advisories.is_empty());
        assert_eq!(bundle.advisories.len(), bundle.manifest.advisory_count);

        let _ = fs::remove_dir_all(&dir);
    }
}
