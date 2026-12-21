//! Versioned local signature database format and deterministic matcher (`NK-964`).
//!
//! Uses a plain, auditable UTF-8 line format (`KVSIG1`) with zero third-party
//! dependencies (`NK-962`). All automated tests use harmless synthetic markers.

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
    pub rules: Vec<SignatureRule>,
}

impl SignatureDb {
    pub fn empty(revision: u64) -> Self {
        Self {
            revision,
            rules: Vec::new(),
        }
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
        let mut rules = Vec::new();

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
            if trimmed.starts_with("updated=") {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() != 5 || parts[0] != "rule" {
                return Err(SignatureError::InvalidRule {
                    line: line_no,
                    reason: "expected 5 tab-separated fields starting with 'rule'".to_owned(),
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

        let revision = revision
            .ok_or_else(|| SignatureError::InvalidHeader("missing revision=<u64>".to_owned()))?;
        Ok(Self { revision, rules })
    }

    pub fn match_bytes(&self, bytes: &[u8]) -> Option<SignatureMatch> {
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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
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
        assert_eq!(db.rules.len(), 1);

        let hit = db
            .match_bytes(b"prefix KAAVAL-SYNTHETIC-TEST-MARKER-01 suffix")
            .expect("should match");
        assert_eq!(hit.rule_id, "KVL-TEST-0001");
        assert_eq!(hit.db_revision, 7);
        assert_eq!(hit.severity, RuleSeverity::High);

        // Near miss (1 byte changed) must not match.
        assert!(db
            .match_bytes(b"prefix KAAVAL-SYNTHETIC-TEST-MARKER-02 suffix")
            .is_none());
    }

    #[test]
    fn rejects_invalid_header_and_bad_hex() {
        assert!(matches!(
            SignatureDb::parse("BAD\nrevision=1\n"),
            Err(SignatureError::InvalidHeader(_))
        ));
        assert!(matches!(
            SignatureDb::parse("KVSIG1\n"),
            Err(SignatureError::InvalidHeader(_))
        ));
        assert!(matches!(
            SignatureDb::parse("KVSIG1\nrevision=1\nrule\tR1\thigh\tTest\tzz\n"),
            Err(SignatureError::InvalidRule { line: 3, .. })
        ));
    }

    #[test]
    fn missing_database_reports_missing_error() {
        let path = Path::new("/nonexistent/kaaval/missing-signatures.kvsig");
        assert_eq!(SignatureDb::load_file(path), Err(SignatureError::Missing));
    }
}
