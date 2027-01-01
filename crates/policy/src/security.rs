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
    /// True when the source list leaves subdomains out because blocking them is implied.
    pub covers_subdomains: bool,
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

/// Time-limited administrator exception relaxing a security match for a domain.
///
/// It also relaxes subdomains that are blocked only because this domain, or a parent of it, is listed.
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
        self.insert_entry(domain, category, source.into(), revision, false);
    }

    /// Insert a threat domain that also blocks every subdomain below it.
    pub fn insert_threat_with_subdomains(
        &mut self,
        domain: &DomainName,
        category: ThreatCategory,
        source: impl Into<String>,
        revision: u64,
    ) {
        self.insert_entry(domain, category, source.into(), revision, true);
    }

    fn insert_entry(
        &mut self,
        domain: &DomainName,
        category: ThreatCategory,
        source: String,
        revision: u64,
        covers_subdomains: bool,
    ) {
        // An exact entry from another list must not narrow a wider one.
        if !covers_subdomains
            && self
                .threats
                .get(domain.as_str())
                .is_some_and(|entry| entry.covers_subdomains)
        {
            return;
        }
        self.threats.insert(
            domain.as_str().to_owned(),
            ThreatEntry {
                category,
                source,
                revision,
                covers_subdomains,
            },
        );
    }

    /// Find the closest listed name that blocks `key`: itself, or a parent covering subdomains.
    fn covering_threat<'a>(&self, key: &'a str) -> Option<(&'a str, &ThreatEntry)> {
        let mut name = key;
        loop {
            if let Some(entry) = self.threats.get(name) {
                if name == key || entry.covers_subdomains {
                    return Some((name, entry));
                }
            }
            name = name.split_once('.')?.1;
        }
    }

    fn is_exempt(&self, name: &str, profile_id: Option<&ProfileId>, now_unix: i64) -> bool {
        let active = |scope: String| {
            self.exceptions
                .get(&(name.to_owned(), scope))
                .is_some_and(|exc| exc.is_active(now_unix))
        };
        active("household".to_owned())
            || profile_id.is_some_and(|id| active(format!("profile:{id}")))
    }

    /// Insert an explicit time-limited security exception for a domain and scope.
    pub fn insert_exception(&mut self, exception: SecurityException) {
        self.exceptions.insert(
            (exception.domain.as_str().to_owned(), exception.scope_key()),
            exception,
        );
    }

    /// Evaluate a domain against household security rules using an explicit clock.
    ///
    /// Returns `Some(SecurityMatch)` if the domain is blocked by security (unless an
    /// active, unexpired security exception applies to this scope).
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
        let (listed, entry) = self.covering_threat(key)?;
        // An exception for the name itself, or for any parent up to the listed name, applies.
        let mut name = key;
        loop {
            if self.is_exempt(name, profile_id, now_unix) {
                return None;
            }
            if name == listed {
                break;
            }
            name = name.split_once('.')?.1;
        }
        Some(SecurityMatch {
            domain: key.to_owned(),
            category: entry.category,
            source: entry.source.clone(),
            revision: entry.revision,
        })
    }

    /// Look up the matching threat entry regardless of exceptions (for impact preview).
    pub fn threat_for(&self, domain: &DomainName) -> Option<SecurityMatch> {
        let key = domain.as_str();
        self.covering_threat(key).map(|(_, entry)| SecurityMatch {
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

    #[test]
    fn lists_without_subdomains_block_them_and_exceptions_still_apply() {
        let name = |raw: &str| DomainName::parse(raw).unwrap();
        let mut snap = SecuritySnapshot::empty();
        snap.insert_threat_with_subdomains(
            &name("bad.example"),
            ThreatCategory::Malware,
            "wide",
            2,
        );
        // The same name on an exact list does not narrow the wider entry.
        snap.insert_threat(&name("bad.example"), ThreatCategory::Phishing, "exact", 1);

        for blocked in ["bad.example", "www.bad.example", "a.b.bad.example"] {
            let hit = snap.evaluate(&name(blocked), 0).unwrap();
            assert_eq!(
                (hit.domain.as_str(), hit.source.as_str()),
                (blocked, "wide")
            );
            assert!(snap.threat_for(&name(blocked)).is_some());
        }
        for allowed in ["example", "notbad.example", "bad.example.test"] {
            assert!(snap.evaluate(&name(allowed), 0).is_none(), "{allowed}");
        }

        let exception = |domain: &str| SecurityException {
            domain: name(domain),
            scope: RuleScope::Household,
            reason: "reviewed".to_owned(),
            expires_at_unix: 100,
        };
        // A subdomain exception frees only that branch.
        snap.insert_exception(exception("b.bad.example"));
        assert!(snap.evaluate(&name("a.b.bad.example"), 99).is_none());
        assert!(snap.evaluate(&name("www.bad.example"), 99).is_some());
        // An exception above the listed name does not apply.
        snap.insert_exception(exception("example"));
        assert!(snap.evaluate(&name("www.bad.example"), 99).is_some());
        // An exception for the listed name frees everything it blocked, until it expires.
        snap.insert_exception(exception("bad.example"));
        assert!(snap.evaluate(&name("www.bad.example"), 99).is_none());
        assert!(snap.evaluate(&name("www.bad.example"), 100).is_some());
    }
}
