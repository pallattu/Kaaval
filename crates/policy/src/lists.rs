//! Optional domain list parsing, validation, freshness tracking, and rollback.

use std::collections::BTreeSet;
use std::fmt;

use netkaaval_core::{DomainError, DomainName};

/// Category of an optional curated list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListCategory {
    AdultContent,
    MaliciousDomains,
    Malware,
    Phishing,
    Botnet,
    Educational,
}

/// Metadata required for any imported domain list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListMetadata {
    pub id: String,
    pub category: ListCategory,
    pub source_name: String,
    pub license: String,
    pub version: u64,
    pub updated_at_unix: u64,
    pub max_age_secs: u64,
}

/// A validated, immutable domain list revision with local exception support.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedList {
    pub metadata: ListMetadata,
    domains: BTreeSet<DomainName>,
    exceptions: BTreeSet<DomainName>,
}

impl ValidatedList {
    /// Parse a plain domain list or hosts-file format into a validated list.
    ///
    /// Lines starting with `#` are ignored. Blank lines are ignored. In hosts-file
    /// lines (`0.0.0.0 bad.example` or `127.0.0.1 bad.example`), the IP prefix is skipped.
    /// If any non-comment line is malformed, import fails cleanly so the caller can
    /// retain the previous known-good version.
    pub fn parse(
        metadata: ListMetadata,
        raw_text: &str,
        exceptions: impl IntoIterator<Item = DomainName>,
    ) -> Result<Self, ListImportError> {
        if metadata.license.trim().is_empty() {
            return Err(ListImportError::MissingLicense);
        }
        let mut domains = BTreeSet::new();
        for (idx, line) in raw_text.lines().enumerate() {
            let line_no = idx + 1;
            let without_comment = line.split('#').next().unwrap_or("").trim();
            if without_comment.is_empty() {
                continue;
            }
            let candidate = {
                let mut parts = without_comment.split_whitespace();
                let first = parts.next().unwrap_or("");
                if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
                    parts.next().ok_or_else(|| ListImportError::InvalidLine {
                        line: line_no,
                        reason: "hosts entry missing domain name".to_owned(),
                    })?
                } else {
                    first
                }
            };
            let domain = DomainName::parse(candidate).map_err(|err: DomainError| {
                ListImportError::InvalidLine {
                    line: line_no,
                    reason: err.to_string(),
                }
            })?;
            domains.insert(domain);
        }
        if domains.is_empty() {
            return Err(ListImportError::EmptyList);
        }
        Ok(Self {
            metadata,
            domains,
            exceptions: exceptions.into_iter().collect(),
        })
    }

    /// True if `domain` is in the list and NOT exempted by a local exception.
    pub fn matches(&self, domain: &DomainName) -> bool {
        if self.exceptions.contains(domain) {
            return false;
        }
        self.domains.contains(domain)
    }

    /// True when the list is older than its configured freshness threshold.
    pub fn is_stale(&self, now_unix: u64) -> bool {
        now_unix.saturating_sub(self.metadata.updated_at_unix) > self.metadata.max_age_secs
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    pub fn domains(&self) -> &BTreeSet<DomainName> {
        &self.domains
    }

    pub fn exceptions(&self) -> &BTreeSet<DomainName> {
        &self.exceptions
    }
}

/// Errors produced when validating a list import.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ListImportError {
    MissingLicense,
    EmptyList,
    InvalidLine { line: usize, reason: String },
}

impl fmt::Display for ListImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingLicense => f.write_str("list metadata must declare a source license"),
            Self::EmptyList => f.write_str("imported list contains no valid domains"),
            Self::InvalidLine { line, reason } => {
                write!(f, "line {line}: invalid list entry ({reason})")
            }
        }
    }
}

impl std::error::Error for ListImportError {}

/// Holds an active validated list plus its previous known-good revision for rollback.
#[derive(Clone, Debug, Default)]
pub struct ManagedList {
    active: Option<ValidatedList>,
    previous: Option<ValidatedList>,
}

impl ManagedList {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reconstruct a managed list with an active revision and optional rollback revision.
    pub fn from_parts(active: Option<ValidatedList>, previous: Option<ValidatedList>) -> Self {
        Self { active, previous }
    }

    pub fn previous(&self) -> Option<&ValidatedList> {
        self.previous.as_ref()
    }

    /// Validate and atomically activate a new revision, preserving the previous one for rollback.
    pub fn apply(&mut self, next: ValidatedList) {
        self.previous = self.active.take();
        self.active = Some(next);
    }

    /// Attempt to parse and apply a new revision; on error the active list stays untouched.
    pub fn try_import(
        &mut self,
        metadata: ListMetadata,
        raw_text: &str,
        exceptions: impl IntoIterator<Item = DomainName>,
    ) -> Result<(), ListImportError> {
        let validated = ValidatedList::parse(metadata, raw_text, exceptions)?;
        self.apply(validated);
        Ok(())
    }

    /// Revert to the previous known-good revision. Returns `false` if none is stored.
    pub fn rollback(&mut self) -> bool {
        if let Some(prev) = self.previous.take() {
            self.active = Some(prev);
            return true;
        }
        false
    }

    pub fn active(&self) -> Option<&ValidatedList> {
        self.active.as_ref()
    }

    pub fn can_rollback(&self) -> bool {
        self.previous.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(version: u64, license: &str, updated: u64) -> ListMetadata {
        ListMetadata {
            id: "malware-sample".to_owned(),
            category: ListCategory::MaliciousDomains,
            source_name: "synthetic-fixture".to_owned(),
            license: license.to_owned(),
            version,
            updated_at_unix: updated,
            max_age_secs: 3600,
        }
    }

    #[test]
    fn imports_hosts_and_plain_lines_respects_exceptions_and_freshness() {
        let raw = "\
# Synthetic fixture list
0.0.0.0 bad.example
MALWARE.EXAMPLE. # inline comment
";
        let exc = [DomainName::parse("bad.example").unwrap()];
        let list = ValidatedList::parse(meta(1, "CC0-1.0", 1000), raw, exc).unwrap();
        assert_eq!(list.len(), 2);
        assert!(!list.matches(&DomainName::parse("bad.example").unwrap()));
        assert!(list.matches(&DomainName::parse("malware.example").unwrap()));
        assert!(!list.is_stale(4000));
        assert!(list.is_stale(5000));
    }

    #[test]
    fn rejects_failed_import_without_replacing_known_good_and_rolls_back() {
        let mut managed = ManagedList::new();
        assert!(managed
            .try_import(meta(1, "", 100), "bad.example\n", [])
            .is_err());

        managed
            .try_import(meta(1, "MIT", 100), "one.example\n", [])
            .unwrap();
        assert_eq!(managed.active().unwrap().metadata.version, 1);

        // Failed import keeps v1 active.
        assert!(managed
            .try_import(meta(2, "MIT", 200), "good.example\nbad..example\n", [])
            .is_err());
        assert_eq!(managed.active().unwrap().metadata.version, 1);

        // Valid v2 replaces v1, and rollback restores v1.
        managed
            .try_import(meta(2, "MIT", 200), "two.example\n", [])
            .unwrap();
        assert_eq!(managed.active().unwrap().metadata.version, 2);
        assert!(managed.rollback());
        assert_eq!(managed.active().unwrap().metadata.version, 1);
        assert!(managed
            .active()
            .unwrap()
            .matches(&DomainName::parse("one.example").unwrap()));
    }
}
