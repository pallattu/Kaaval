//! Pure household security threat decisions evaluated independently of family rules.
//!
//! Threat blocks always take precedence over family allow rules, family pauses,
//! local DNS rewrites, and cached answers. Only an explicit, unexpired security
//! exception may relax a threat match.

use std::collections::BTreeMap;
use std::fmt;

use kaaval_core::{DomainName, ProfileId, RuleScope};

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
    pub scope: RuleScope,
    pub reason: String,
    pub expires_at_unix: i64,
}

impl SecurityException {
    pub fn is_active(&self, now_unix: i64) -> bool {
        self.expires_at_unix > now_unix
    }

    pub fn applies_to(&self, profile_id: Option<&ProfileId>) -> bool {
        match &self.scope {
            RuleScope::Household => true,
            RuleScope::Profile(target) => profile_id == Some(target),
        }
    }

    pub fn scope_key(&self) -> String {
        match &self.scope {
            RuleScope::Household => "household".to_owned(),
            RuleScope::Profile(id) => format!("profile:{id}"),
        }
    }
}

/// Immutable snapshot of active security threat domains and explicit exceptions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SecuritySnapshot {
    threats: BTreeMap<String, ThreatEntry>,
    exceptions: BTreeMap<(String, String), SecurityException>,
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

    /// Insert an explicit time-limited security exception for an exact domain and scope.
    pub fn insert_exception(&mut self, exception: SecurityException) {
        self.exceptions.insert(
            (exception.domain.as_str().to_owned(), exception.scope_key()),
            exception,
        );
    }

    /// Evaluate a domain against household security rules using an explicit clock.
    ///
    /// Returns `Some(SecurityMatch)` if the domain is blocked by security (unless an
    /// active, unexpired exact security exception applies to this scope).
    pub fn evaluate(&self, domain: &DomainName, now_unix: i64) -> Option<SecurityMatch> {
        self.evaluate_for(domain, None, now_unix)
    }

    /// Evaluate a domain for an optional client profile using an explicit clock.
    pub fn evaluate_for(
        &self,
        domain: &DomainName,
        profile_id: Option<&ProfileId>,
        now_unix: i64,
    ) -> Option<SecurityMatch> {
        let key = domain.as_str();
        let household_key = (key.to_owned(), "household".to_owned());
        let household_exempted = self
            .exceptions
            .get(&household_key)
            .is_some_and(|exc| exc.is_active(now_unix));
        let profile_exempted = profile_id.is_some_and(|id| {
            self.exceptions
                .get(&(key.to_owned(), format!("profile:{id}")))
                .is_some_and(|exc| exc.is_active(now_unix))
        });
        let exempted = household_exempted || profile_exempted;
        if exempted {
            return None;
        }
        self.threats.get(key).map(|entry| SecurityMatch {
            domain: key.to_owned(),
            category: entry.category,
            source: entry.source.clone(),
            revision: entry.revision,
        })
    }

    /// Look up the matching threat entry regardless of exceptions (for impact preview).
    pub fn threat_for(&self, domain: &DomainName) -> Option<SecurityMatch> {
        let key = domain.as_str();
        self.threats.get(key).map(|entry| SecurityMatch {
            domain: key.to_owned(),
            category: entry.category,
            source: entry.source.clone(),
            revision: entry.revision,
        })
    }

    /// Iterate over all configured security exceptions.
    pub fn exceptions(&self) -> impl Iterator<Item = &SecurityException> {
        self.exceptions.values()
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
            scope: RuleScope::Household,
            reason: "verified false positive".to_owned(),
            expires_at_unix: 1_900,
        });
        assert!(snap.evaluate(&threat, 1_899).is_none());
        assert!(snap.evaluate(&threat, 1_900).is_some());
    }

    #[test]
    fn indexed_exceptions_preserve_household_and_profile_precedence() {
        let threat = DomainName::parse("threat.example").unwrap();
        let other = DomainName::parse("other.example").unwrap();
        let adult = ProfileId::new("adult").unwrap();
        let mut snap = SecuritySnapshot::empty();
        snap.insert_threat(&threat, ThreatCategory::Malware, "feed", 1);
        for (domain, scope, expires) in [
            (threat.clone(), RuleScope::Household, 100),
            (threat.clone(), RuleScope::Profile(adult.clone()), 200),
            (other, RuleScope::Household, 300),
        ] {
            snap.insert_exception(SecurityException {
                domain,
                scope,
                reason: "test".to_owned(),
                expires_at_unix: expires,
            });
        }
        assert!(snap.evaluate(&threat, 99).is_none());
        assert!(snap.evaluate(&threat, 100).is_some());
        assert!(snap.evaluate_for(&threat, Some(&adult), 199).is_none());
        assert!(snap.evaluate_for(&threat, Some(&adult), 200).is_some());
    }

    #[test]
    fn profile_scoped_exception_does_not_relax_other_profiles() {
        let threat = DomainName::parse("phish.example").unwrap();
        let adult = ProfileId::new("adult").unwrap();
        let kid = ProfileId::new("kid").unwrap();
        let mut snap = SecuritySnapshot::empty();
        snap.insert_threat(&threat, ThreatCategory::Phishing, "feed-b", 3);
        snap.insert_exception(SecurityException {
            domain: threat.clone(),
            scope: RuleScope::Profile(adult.clone()),
            reason: "reviewed false positive".to_owned(),
            expires_at_unix: 2_000,
        });

        // Allowed for adult profile while active.
        assert!(snap.evaluate_for(&threat, Some(&adult), 1_500).is_none());
        // Still blocked for kid profile and unassigned devices.
        assert!(snap.evaluate_for(&threat, Some(&kid), 1_500).is_some());
        assert!(snap.evaluate_for(&threat, None, 1_500).is_some());
        // Automatically re-blocked for adult after expiry.
        assert!(snap.evaluate_for(&threat, Some(&adult), 2_000).is_some());
    }
}
