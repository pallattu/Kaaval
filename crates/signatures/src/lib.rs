//! Versioned local signature database format and deterministic matcher (`NK-964`).
//!
//! Uses a plain, auditable UTF-8 line format (`KVSIG1`) with zero third-party
//! dependencies (`NK-962`). Supports:
//! - Byte-pattern rules: `rule\t<id>\t<severity>\t<label>\t<hex-pattern>`
//! - Named SHA-256 hash rules: `sha256\t<id>\t<severity>\t<label>\t<64-hex>`
//! - Compact feed SHA-256 hash entries: `h\t<64-hex>` (O(1) hash lookup)

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

pub const FORMAT_MAGIC: &str = "KVSIG1";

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
pub struct SignatureDb {
    pub revision: u64,
    /// Optional `updated=` header value (RFC 3339 UTC timestamp or Unix seconds).
    pub updated: Option<String>,
    pub rules: Vec<SignatureRule>,
    /// Exact SHA-256 file hashes mapped to metadata (`None` = compact feed entry).
    pub hashes: HashMap<[u8; 32], Option<HashRuleMeta>>,
}

impl SignatureDb {
    pub fn empty(revision: u64) -> Self {
        Self {
            revision,
            updated: None,
            rules: Vec::new(),
            hashes: HashMap::new(),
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
        Ok(Self {
            revision,
            updated,
            rules,
            hashes,
        })
    }

    pub fn match_bytes(&self, bytes: &[u8]) -> Option<SignatureMatch> {
        if !self.hashes.is_empty() {
            let digest = sha256_bytes(bytes);
            if let Some(meta_opt) = self.hashes.get(&digest) {
                return Some(match meta_opt {
                    Some(meta) => SignatureMatch {
                        rule_id: meta.id.clone(),
                        db_revision: self.revision,
                        severity: meta.severity.clone(),
                        label: meta.label.clone(),
                    },
                    None => SignatureMatch {
                        rule_id: format!("KVL-SHA256-{}", hex_prefix(&digest)),
                        db_revision: self.revision,
                        severity: RuleSeverity::High,
                        label: "Known malicious file hash".to_owned(),
                    },
                });
            }
        }
        for rule in &self.rules {
            if contains_subslice(bytes, &rule.pattern) {
                return Some(SignatureMatch {
                    rule_id: rule.id.clone(),
                    db_revision: self.revision,
                    severity: rule.severity.clone(),
                    label: rule.label.clone(),
                });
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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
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

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(h: &mut [u32; 8], chunk: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            chunk[i * 4],
            chunk[i * 4 + 1],
            chunk[i * 4 + 2],
            chunk[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

/// Incremental streaming FIPS 180-4 SHA-256 hasher (zero external dependencies).
pub struct Sha256Hasher {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha256_compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().expect("64 bytes");
            sha256_compress(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.update(&[0x80]);
        let pad_len = if self.buf_len <= 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        let zeros = [0u8; 64];
        let mut remaining = pad_len;
        while remaining > 0 {
            let chunk = remaining.min(64);
            self.update(&zeros[..chunk]);
            remaining -= chunk;
        }
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 returning the 32-byte digest.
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
}
