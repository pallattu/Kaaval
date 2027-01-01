//! Versioned local signature database format and deterministic matcher (`NK-964`).
//!
//! Uses a plain, auditable UTF-8 line format (`KVSIG1`) with zero third-party
//! dependencies (`NK-962`). Supports:
//! - Byte-pattern rules: `rule\t<id>\t<severity>\t<label>\t<hex-pattern>`
//! - Named SHA-256 hash rules: `sha256\t<id>\t<severity>\t<label>\t<64-hex>`
//! - Compact feed SHA-256 hash entries: `h\t<64-hex>` (O(1) hash lookup)

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::fs;
use std::io::{self, ErrorKind, Read};
use std::path::Path;

pub const FORMAT_MAGIC: &str = "KVSIG1";

/// Open a regular file for reading, and return it with the metadata of the opened file.
///
/// Another program can swap the path between a check and the open. This refuses symlinks and
/// special files, does not wait on a pipe, and checks that the opened file is the one it saw.
pub fn open_regular_file(path: &Path) -> io::Result<(fs::File, fs::Metadata)> {
    let refuse = |why: &str| io::Error::new(ErrorKind::InvalidInput, why.to_owned());
    let before = fs::symlink_metadata(path)?;
    if !before.is_file() {
        return Err(refuse("not a regular file"));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK, which the standard library does not name.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        options.custom_flags(0o4000);
        #[cfg(target_vendor = "apple")]
        options.custom_flags(0x0004);
    }
    let file = options.open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || !is_same_file(&before, &opened) {
        return Err(refuse("the file changed while it was being opened"));
    }
    Ok((file, opened))
}

/// True when both describe the same file. Always true on Windows, which has no stable check.
pub fn is_same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl RuleSeverity {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureRule {
    pub id: String,
    pub severity: RuleSeverity,
    pub label: String,
    pub pattern: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashRuleMeta {
    pub id: String,
    pub severity: RuleSeverity,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureMatch {
    pub rule_id: String,
    pub db_revision: u64,
    pub severity: RuleSeverity,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureError {
    Missing,
    Io(String),
    InvalidHeader(String),
    InvalidRule { line: usize, reason: String },
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => write!(f, "signature database file not found"),
            Self::Io(msg) => write!(f, "signature database I/O error: {msg}"),
            Self::InvalidHeader(msg) => write!(f, "invalid signature database header: {msg}"),
            Self::InvalidRule { line, reason } => {
                write!(f, "invalid signature rule at line {line}: {reason}")
            }
        }
    }
}

impl std::error::Error for SignatureError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AcNode {
    next: BTreeMap<u8, usize>,
    fail: usize,
    output: Option<usize>,
}

/// Compact pure-Rust Aho-Corasick multi-pattern byte automaton (`NK-1047`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct AhoCorasick {
    nodes: Vec<AcNode>,
}

impl AhoCorasick {
    fn empty() -> Self {
        Self {
            nodes: vec![AcNode {
                next: BTreeMap::new(),
                fail: 0,
                output: None,
            }],
        }
    }

    fn build(rules: &[SignatureRule]) -> Self {
        let mut nodes = vec![AcNode {
            next: BTreeMap::new(),
            fail: 0,
            output: None,
        }];
        for (rule_idx, rule) in rules.iter().enumerate() {
            if rule.pattern.is_empty() {
                continue;
            }
            let mut state = 0usize;
            for &byte in &rule.pattern {
                if let Some(&next_state) = nodes[state].next.get(&byte) {
                    state = next_state;
                } else {
                    let next_state = nodes.len();
                    nodes.push(AcNode {
                        next: BTreeMap::new(),
                        fail: 0,
                        output: None,
                    });
                    nodes[state].next.insert(byte, next_state);
                    state = next_state;
                }
            }
            if nodes[state].output.is_none() {
                nodes[state].output = Some(rule_idx);
            }
        }
        // BFS failure link construction.
        let mut queue = VecDeque::new();
        let root_edges: Vec<(u8, usize)> = nodes[0].next.iter().map(|(&b, &s)| (b, s)).collect();
        for (_, child) in root_edges {
            nodes[child].fail = 0;
            queue.push_back(child);
        }
        while let Some(u) = queue.pop_front() {
            let edges: Vec<(u8, usize)> = nodes[u].next.iter().map(|(&b, &s)| (b, s)).collect();
            for (byte, v) in edges {
                let mut f = nodes[u].fail;
                while f != 0 && !nodes[f].next.contains_key(&byte) {
                    f = nodes[f].fail;
                }
                let fail_target = nodes[f].next.get(&byte).copied().unwrap_or(0);
                nodes[v].fail = fail_target;
                if nodes[v].output.is_none() {
                    nodes[v].output = nodes[fail_target].output;
                }
                queue.push_back(v);
            }
        }
        Self { nodes }
    }

    fn is_empty(&self) -> bool {
        self.nodes.len() <= 1
    }

    fn step(&self, mut state: usize, byte: u8) -> (usize, Option<usize>) {
        while state != 0 && !self.nodes[state].next.contains_key(&byte) {
            state = self.nodes[state].fail;
        }
        state = self.nodes[state].next.get(&byte).copied().unwrap_or(0);
        (state, self.nodes[state].output)
    }
}

#[derive(Debug, Clone)]
pub struct SignatureDb {
    pub revision: u64,
    /// Optional `updated=` header value (RFC 3339 UTC timestamp or Unix seconds).
    pub updated: Option<String>,
    pub rules: Vec<SignatureRule>,
    /// Exact SHA-256 file hashes mapped to metadata (`None` = compact feed entry).
    pub hashes: HashMap<[u8; 32], Option<HashRuleMeta>>,
    automaton: AhoCorasick,
}

impl PartialEq for SignatureDb {
    fn eq(&self, other: &Self) -> bool {
        self.revision == other.revision
            && self.updated == other.updated
            && self.rules == other.rules
            && self.hashes == other.hashes
    }
}

impl Eq for SignatureDb {}

impl SignatureDb {
    pub fn empty(revision: u64) -> Self {
        Self {
            revision,
            updated: None,
            rules: Vec::new(),
            hashes: HashMap::new(),
            automaton: AhoCorasick::empty(),
        }
    }

    /// Parse the `updated=` header into Unix seconds, if present and valid.
    pub fn updated_unix(&self) -> Option<i64> {
        let raw = self.updated.as_deref()?.trim();
        if raw.is_empty() {
            return None;
        }
        if let Ok(secs) = raw.parse::<i64>() {
            return Some(secs);
        }
        parse_rfc3339_utc_secs(raw)
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len().saturating_add(self.hashes.len())
    }

    pub fn load_file(path: &Path) -> Result<Self, SignatureError> {
        let raw = fs::read_to_string(path).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                SignatureError::Missing
            } else {
                SignatureError::Io(err.to_string())
            }
        })?;
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self, SignatureError> {
        let mut lines = raw.lines().enumerate();
        let Some((_, first)) = lines.next() else {
            return Err(SignatureError::InvalidHeader("empty file".to_owned()));
        };
        if first.trim() != FORMAT_MAGIC {
            return Err(SignatureError::InvalidHeader(format!(
                "expected {FORMAT_MAGIC}"
            )));
        }

        let mut revision: Option<u64> = None;
        let mut updated: Option<String> = None;
        let mut rules = Vec::new();
        let mut hashes: HashMap<[u8; 32], Option<HashRuleMeta>> = HashMap::new();

        for (idx, line) in lines {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(val) = trimmed.strip_prefix("revision=") {
                let parsed = val.trim().parse::<u64>().map_err(|_| {
                    SignatureError::InvalidHeader(format!("invalid revision at line {line_no}"))
                })?;
                revision = Some(parsed);
                continue;
            }
            if let Some(val) = trimmed.strip_prefix("updated=") {
                let v = val.trim();
                if !v.is_empty() {
                    updated = Some(v.to_owned());
                }
                continue;
            }
            if trimmed.starts_with("source=") {
                continue;
            }
            if let Some(hex_digest) = trimmed.strip_prefix("h\t") {
                let digest = decode_sha256(hex_digest.trim()).ok_or_else(|| {
                    SignatureError::InvalidRule {
                        line: line_no,
                        reason: "hash entry must be 64 hex characters".to_owned(),
                    }
                })?;
                hashes.entry(digest).or_insert(None);
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() != 5 {
                return Err(SignatureError::InvalidRule {
                    line: line_no,
                    reason: "expected 5 tab-separated fields or compact 'h\\t<sha256>'".to_owned(),
                });
            }
            let id = parts[1].trim();
            if id.is_empty() || id.len() > 64 {
                return Err(SignatureError::InvalidRule {
                    line: line_no,
                    reason: "rule id must be 1..=64 characters".to_owned(),
                });
            }
            let severity =
                RuleSeverity::parse(parts[2]).ok_or_else(|| SignatureError::InvalidRule {
                    line: line_no,
                    reason: "severity must be low, medium, high, or critical".to_owned(),
                })?;
            let label = parts[3].trim();
            if label.is_empty() {
                return Err(SignatureError::InvalidRule {
                    line: line_no,
                    reason: "rule label must not be empty".to_owned(),
                });
            }
            match parts[0] {
                "rule" => {
                    let pattern =
                        decode_hex(parts[4].trim()).ok_or_else(|| SignatureError::InvalidRule {
                            line: line_no,
                            reason: "pattern must be non-empty even-length hex".to_owned(),
                        })?;
                    rules.push(SignatureRule {
                        id: id.to_owned(),
                        severity,
                        label: label.to_owned(),
                        pattern,
                    });
                }
                "sha256" => {
                    let digest = decode_sha256(parts[4].trim()).ok_or_else(|| {
                        SignatureError::InvalidRule {
                            line: line_no,
                            reason: "sha256 rule digest must be 64 hex characters".to_owned(),
                        }
                    })?;
                    hashes.insert(
                        digest,
                        Some(HashRuleMeta {
                            id: id.to_owned(),
                            severity,
                            label: label.to_owned(),
                        }),
                    );
                }
                _ => {
                    return Err(SignatureError::InvalidRule {
                        line: line_no,
                        reason: "expected 'rule', 'sha256', or 'h'".to_owned(),
                    });
                }
            }
        }

        let revision = revision
            .ok_or_else(|| SignatureError::InvalidHeader("missing revision=<u64>".to_owned()))?;
        let automaton = AhoCorasick::build(&rules);
        Ok(Self {
            revision,
            updated,
            rules,
            hashes,
            automaton,
        })
    }

    fn hash_match(&self, digest: &[u8; 32]) -> Option<SignatureMatch> {
        let meta_opt = self.hashes.get(digest)?;
        Some(match meta_opt {
            Some(meta) => SignatureMatch {
                rule_id: meta.id.clone(),
                db_revision: self.revision,
                severity: meta.severity.clone(),
                label: meta.label.clone(),
            },
            None => SignatureMatch {
                rule_id: format!("KVL-SHA256-{}", hex_prefix(digest)),
                db_revision: self.revision,
                severity: RuleSeverity::High,
                label: "Known malicious file hash".to_owned(),
            },
        })
    }

    fn rule_match(&self, idx: usize) -> Option<SignatureMatch> {
        let rule = self.rules.get(idx)?;
        Some(SignatureMatch {
            rule_id: rule.id.clone(),
            db_revision: self.revision,
            severity: rule.severity.clone(),
            label: rule.label.clone(),
        })
    }

    /// Stream a reader in 64 KiB chunks, updating SHA-256 and Aho-Corasick state across
    /// chunk boundaries without buffering the entire file in memory (`NK-1047`).
    pub fn match_reader<R: Read>(&self, reader: &mut R) -> io::Result<Option<SignatureMatch>> {
        let mut buf = [0u8; 64 * 1024];
        let check_hash = !self.hashes.is_empty();
        let check_rules = !self.automaton.is_empty();
        let mut hasher = check_hash.then(Sha256Hasher::new);
        let mut ac_state = 0usize;
        let mut first_rule_hit: Option<usize> = None;

        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            if let Some(ref mut h) = hasher {
                h.update(chunk);
            }
            if check_rules && first_rule_hit.is_none() {
                for &byte in chunk {
                    let (next, out) = self.automaton.step(ac_state, byte);
                    ac_state = next;
                    if let Some(idx) = out {
                        first_rule_hit = Some(idx);
                        if !check_hash {
                            return Ok(self.rule_match(idx));
                        }
                        break;
                    }
                }
            }
        }

        if let Some(h) = hasher {
            let digest = h.finalize();
            if let Some(m) = self.hash_match(&digest) {
                return Ok(Some(m));
            }
        }
        Ok(first_rule_hit.and_then(|idx| self.rule_match(idx)))
    }

    pub fn match_bytes(&self, bytes: &[u8]) -> Option<SignatureMatch> {
        if !self.hashes.is_empty() {
            let digest = sha256_bytes(bytes);
            if let Some(m) = self.hash_match(&digest) {
                return Some(m);
            }
        }
        if !self.automaton.is_empty() {
            let mut ac_state = 0usize;
            for &byte in bytes {
                let (next, out) = self.automaton.step(ac_state, byte);
                ac_state = next;
                if let Some(idx) = out {
                    return self.rule_match(idx);
                }
            }
        }
        None
    }
}

fn hex_prefix(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(12);
    for b in &digest[..6] {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn decode_sha256(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 {
        return None;
    }
    let bytes = decode_hex(raw)?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(arr)
}

fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
        let val = u8::from_str_radix(pair, 16).ok()?;
        out.push(val);
        i += 2;
    }
    Some(out)
}

/// Streaming FIPS 180-4 SHA-256 hasher backed by workspace-approved `ring`.
pub struct Sha256Hasher {
    ctx: ring::digest::Context,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    pub fn new() -> Self {
        Self {
            ctx: ring::digest::Context::new(&ring::digest::SHA256),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.ctx.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        let digest = self.ctx.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        out
    }
}

/// Compute FIPS 180-4 SHA-256 returning the 32-byte digest.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

/// Pure-Rust FIPS 180-4 SHA-256 returning lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Parse strict `YYYY-MM-DDTHH:MM:SSZ` UTC timestamps into Unix seconds (zero dependencies).
fn parse_rfc3339_utc_secs(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    if bytes.len() < 20 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' || !s.ends_with('Z') {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=59).contains(&sec)
    {
        return None;
    }
    // Howard Hinnant's days_from_civil algorithm.
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn deterministic_match_and_near_miss() {
        let marker = b"KAAVAL-SYNTHETIC-TEST-MARKER-01";
        let db_text = format!(
            "KVSIG1\nrevision=7\nupdated=2026-12-20T00:00:00Z\nrule\tKVL-TEST-0001\thigh\tSynthetic marker\t{}\n",
            encode_hex(marker)
        );
        let db = SignatureDb::parse(&db_text).expect("valid db");
        assert_eq!(db.revision, 7);
        assert_eq!(db.rule_count(), 1);
        let hit = db.match_bytes(b"prefix KAAVAL-SYNTHETIC-TEST-MARKER-01 suffix");
        assert_eq!(
            hit.as_ref().map(|m| m.rule_id.as_str()),
            Some("KVL-TEST-0001")
        );
        assert!(db.match_bytes(b"KAAVAL-SYNTHETIC-TEST-MARKER-02").is_none());
    }

    #[test]
    fn matches_named_and_compact_sha256_hashes() {
        let sample = b"harmless-synthetic-hash-fixture";
        let digest = sha256_hex(sample);
        let other = sha256_hex(b"compact-feed-fixture");
        let db_text = format!(
            "KVSIG1\nrevision=9\nsource=synthetic\nsha256\tKVL-HASH-1\tlow\tHarmless hash test\t{digest}\nh\t{other}\n"
        );
        let db = SignatureDb::parse(&db_text).expect("valid hash db");
        assert_eq!(db.rule_count(), 2);

        let hit1 = db.match_bytes(sample).expect("named hit");
        assert_eq!(hit1.rule_id, "KVL-HASH-1");
        assert_eq!(hit1.severity, RuleSeverity::Low);

        let hit2 = db
            .match_bytes(b"compact-feed-fixture")
            .expect("compact hit");
        assert!(hit2.rule_id.starts_with("KVL-SHA256-"));
        assert_eq!(hit2.severity, RuleSeverity::High);

        assert!(db.match_bytes(b"benign household file").is_none());
    }

    #[test]
    fn rejects_invalid_header_and_bad_hex() {
        assert!(SignatureDb::parse("NOPE\nrevision=1\n").is_err());
        assert!(SignatureDb::parse("KVSIG1\nrevision=1\nrule\tA\thigh\tB\tzz\n").is_err());
        assert!(SignatureDb::parse("KVSIG1\nrevision=1\nh\tdeadbeef\n").is_err());
    }

    #[test]
    fn missing_database_reports_missing_error() {
        let err = SignatureDb::load_file(Path::new("/nonexistent/kaaval-missing.kvsig"));
        assert_eq!(err, Err(SignatureError::Missing));
    }

    #[test]
    fn parses_updated_header_rfc3339_and_unix_secs() {
        let db_iso = SignatureDb::parse("KVSIG1\nrevision=1\nupdated=2026-12-20T00:00:00Z\n")
            .expect("valid iso db");
        assert_eq!(db_iso.updated_unix(), Some(1_797_724_800));
        let db_unix =
            SignatureDb::parse("KVSIG1\nrevision=2\nupdated=1700000000\n").expect("valid unix db");
        assert_eq!(db_unix.updated_unix(), Some(1_700_000_000));
        let db_none = SignatureDb::parse("KVSIG1\nrevision=3\n").expect("no updated header");
        assert_eq!(db_none.updated_unix(), None);
    }

    #[test]
    fn streaming_sha256_matches_single_shot_and_nist_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut h = Sha256Hasher::new();
        h.update(b"a");
        h.update(b"bc");
        assert_eq!(h.finalize(), sha256_bytes(b"abc"));
    }

    #[test]
    fn aho_corasick_matches_overlapping_and_cross_boundary_streaming_patterns() {
        let db = SignatureDb::parse(
            "KVSIG1\nrevision=12\nrule\tKVL-A\tmedium\tAlpha\t61626364\nrule\tKVL-B\thigh\tBeta\t63646566\n",
        )
        .unwrap();
        // Overlapping "cdef" inside "xxcdefyy" matches KVL-B.
        assert_eq!(db.match_bytes(b"xxcdefyy").unwrap().rule_id, "KVL-B");
        // Split "abcd" right across the 64 KiB streaming read boundary.
        let mut payload = vec![b'z'; 64 * 1024 - 2];
        payload.extend_from_slice(b"abcd");
        payload.extend_from_slice(b"zzz");
        let mut cursor = io::Cursor::new(&payload);
        assert_eq!(
            db.match_reader(&mut cursor).unwrap().unwrap().rule_id,
            "KVL-A"
        );
    }
}
