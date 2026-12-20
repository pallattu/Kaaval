//! Pure household security threat decisions evaluated independently of family rules.
//!
//! Threat blocks always take precedence over family allow rules, family pauses,
//! local DNS rewrites, and cached answers. Only an explicit, unexpired security
//! exception may relax a threat match.

use std::collections::BTreeMap;
use std::fmt;

use netkaaval_core::DomainName;

/// Category of a household-wide security block.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ThreatCategory {
    Malware,
    Phishing,
    Botnet,
    MaliciousDomain,
}

impl ThreatCategory {
    /// Human-readable label shown in block reasons and dashboard alerts.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malware => "Malware",
            Self::Phishing => "Phishing",
            Self::Botnet => "Botnet",
            Self::MaliciousDomain => "Malicious domain",
        }
    }
}

impl fmt::Display for ThreatCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata retained for each matched threat entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ThreatEntry {
    pub category: ThreatCategory,
    pub source: String,
    pub revision: u64,
}

/// Winning household security decision returned when a domain matches a threat list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityMatch {
    pub domain: String,
    pub category: ThreatCategory,
    pub source: String,
    pub revision: u64,
}

impl SecurityMatch {
    /// Concise block reason for activity logs and previews.
    pub fn block_reason(&self) -> String {
        format!(
            "Blocked by security ({}, {}, rev {})",
            self.category, self.source, self.revision
        )
    }
}

/// Time-limited administrator exception relaxing an exact security domain match.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityException {
    pub domain: DomainName,
    pub reason: String,
    pub expires_at_unix: i64,
}

impl SecurityException {
    pub fn is_active(&self, now_unix: i64) -> bool {
        self.expires_at_unix > now_unix
    }
}

/// Immutable snapshot of active security threat domains and explicit exceptions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SecuritySnapshot {
    threats: BTreeMap<String, ThreatEntry>,
    exceptions: BTreeMap<String, SecurityException>,
}

impl SecuritySnapshot {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Insert an exact normalized threat domain with category, source, and revision.
    pub fn insert_threat(
        &mut self,
        domain: &DomainName,
        category: ThreatCategory,
        source: impl Into<String>,
        revision: u64,
    ) {
        self.threats.insert(
            domain.as_str().to_owned(),
            ThreatEntry {
                category,
                source: source.into(),
                revision,
            },
        );
    }

    /// Insert an explicit time-limited security exception for an exact domain.
    pub fn insert_exception(&mut self, exception: SecurityException) {
        self.exceptions
            .insert(exception.domain.as_str().to_owned(), exception);
    }

    /// Evaluate a domain against household security rules using an explicit clock.
    ///
    /// Returns `Some(SecurityMatch)` if the domain is blocked by security (unless an
    /// active, unexpired exact security exception applies). Returns `None` otherwise.
    pub fn evaluate(&self, domain: &DomainName, now_unix: i64) -> Option<SecurityMatch> {
        let key = domain.as_str();
        if let Some(exc) = self.exceptions.get(key) {
            if exc.is_active(now_unix) {
                return None;
            }
        }
        self.threats.get(key).map(|entry| SecurityMatch {
            domain: key.to_owned(),
            category: entry.category,
            source: entry.source.clone(),
            revision: entry.revision,
        })
    }

    pub fn threat_count(&self) -> usize {
        self.threats.len()
    }

    pub fn is_empty(&self) -> bool {
        self.threats.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_category_source_revision_and_respects_exception_expiry() {
        let threat = DomainName::parse("threat.example").unwrap();
        let sibling = DomainName::parse("safe.threat.example").unwrap();
        let mut snap = SecuritySnapshot::empty();
        snap.insert_threat(&threat, ThreatCategory::Malware, "feed-a", 7);

        let m = snap.evaluate(&threat, 1_000).unwrap();
        assert_eq!(m.category, ThreatCategory::Malware);
        assert_eq!(m.source, "feed-a");
        assert_eq!(m.revision, 7);
        assert!(m.block_reason().contains("Malware"));
        assert!(m.block_reason().contains("feed-a"));
        assert!(m.block_reason().contains("rev 7"));

        // Exact label match does not block unrelated subdomains.
        assert!(snap.evaluate(&sibling, 1_000).is_none());

        // Active exception relaxes the exact block until expiry, then automatically re-blocks.
        snap.insert_exception(SecurityException {
            domain: threat.clone(),
            reason: "verified false positive".to_owned(),
            expires_at_unix: 1_900,
        });
        assert!(snap.evaluate(&threat, 1_899).is_none());
        assert!(snap.evaluate(&threat, 1_900).is_some());
    }
}
