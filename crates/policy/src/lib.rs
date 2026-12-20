//! Evaluate access rules deterministically without performing network or disk I/O.

pub mod groups;
pub mod lists;
pub mod safesearch;
pub mod security;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use netkaaval_core::{
    Action, DomainError, DomainName, DomainPattern, ProfileId, Rule, RuleId, RuleScope,
};

/// Resolve a single profile's explicit rule against its configured default.
/// The caller must first select the applicable profile and rule.
pub fn resolve(explicit: Option<Action>, default: Action) -> Action {
    explicit.unwrap_or(default)
}

/// Errors produced while validating or evaluating a policy snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyError {
    DuplicateRuleId {
        rule_id: RuleId,
    },
    ConflictingRule {
        existing_id: RuleId,
        new_id: RuleId,
        scope: RuleScope,
        pattern: DomainPattern,
    },
    DuplicateRule {
        existing_id: RuleId,
        new_id: RuleId,
        scope: RuleScope,
        pattern: DomainPattern,
    },
    UnknownProfile {
        rule_id: RuleId,
        profile_id: ProfileId,
    },
    InvalidDomain(DomainError),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateRuleId { rule_id } => {
                write!(f, "duplicate rule id '{rule_id}'")
            }
            Self::ConflictingRule {
                existing_id,
                new_id,
                scope,
                pattern,
            } => {
                write!(
                    f,
                    "rule '{new_id}' conflicts with '{existing_id}' for '{pattern}' in scope {scope:?}"
                )
            }
            Self::DuplicateRule {
                existing_id,
                new_id,
                scope,
                pattern,
            } => {
                write!(
                    f,
                    "rule '{new_id}' duplicates '{existing_id}' for '{pattern}' in scope {scope:?}"
                )
            }
            Self::UnknownProfile {
                rule_id,
                profile_id,
            } => {
                write!(
                    f,
                    "rule '{rule_id}' references unknown profile '{profile_id}'"
                )
            }
            Self::InvalidDomain(err) => write!(f, "invalid domain: {err}"),
        }
    }
}

impl std::error::Error for PolicyError {}

impl From<DomainError> for PolicyError {
    fn from(value: DomainError) -> Self {
        Self::InvalidDomain(value)
    }
}

/// Per-profile policy configuration. Setting `default_action` to `Action::Block`
/// creates an allowlist-only profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfilePolicy {
    pub id: ProfileId,
    pub default_action: Action,
}

/// Explanation of why a decision was reached.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecisionReason {
    ProfileRule {
        rule_id: RuleId,
        profile_id: ProfileId,
        pattern: DomainPattern,
    },
    HouseholdRule {
        rule_id: RuleId,
        pattern: DomainPattern,
    },
    ProfileDefault {
        profile_id: ProfileId,
    },
    HouseholdDefault,
}

/// Result of evaluating a domain lookup against a [`PolicySnapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Decision {
    pub action: Action,
    pub reason: DecisionReason,
    pub revision: u64,
}

/// An immutable, validated policy snapshot used for deterministic DNS evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicySnapshot {
    revision: u64,
    household_default: Action,
    profiles: BTreeMap<ProfileId, ProfilePolicy>,
    rules: Vec<Rule>,
}

impl PolicySnapshot {
    /// Validate and build an immutable snapshot.
    ///
    /// Rejects duplicate rule IDs, rules targeting unknown profiles, and
    /// duplicate or conflicting rules that share the same `(scope, pattern)`.
    pub fn new(
        revision: u64,
        household_default: Action,
        profiles: impl IntoIterator<Item = ProfilePolicy>,
        rules: impl IntoIterator<Item = Rule>,
    ) -> Result<Self, PolicyError> {
        let mut profile_map = BTreeMap::new();
        for profile in profiles {
            profile_map.insert(profile.id.clone(), profile);
        }

        let mut seen_ids = BTreeSet::new();
        let mut seen_rank: BTreeMap<(RuleScope, DomainPattern), (RuleId, Action)> = BTreeMap::new();
        let mut validated_rules = Vec::new();

        for rule in rules {
            if !seen_ids.insert(rule.id.clone()) {
                return Err(PolicyError::DuplicateRuleId { rule_id: rule.id });
            }
            if let RuleScope::Profile(ref profile_id) = rule.scope {
                if !profile_map.contains_key(profile_id) {
                    return Err(PolicyError::UnknownProfile {
                        rule_id: rule.id,
                        profile_id: profile_id.clone(),
                    });
                }
            }

            let key = (rule.scope.clone(), rule.pattern.clone());
            if let Some((existing_id, existing_action)) = seen_rank.get(&key) {
                if *existing_action != rule.action {
                    return Err(PolicyError::ConflictingRule {
                        existing_id: existing_id.clone(),
                        new_id: rule.id,
                        scope: rule.scope,
                        pattern: rule.pattern,
                    });
                }
                return Err(PolicyError::DuplicateRule {
                    existing_id: existing_id.clone(),
                    new_id: rule.id,
                    scope: rule.scope,
                    pattern: rule.pattern,
                });
            }
            seen_rank.insert(key, (rule.id.clone(), rule.action));
            validated_rules.push(rule);
        }

        Ok(Self {
            revision,
            household_default,
            profiles: profile_map,
            rules: validated_rules,
        })
    }

    /// Empty snapshot that permits unmatched domains at revision 0.
    pub fn allow_all() -> Self {
        Self {
            revision: 0,
            household_default: Action::Allow,
            profiles: BTreeMap::new(),
            rules: Vec::new(),
        }
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn household_default(&self) -> Action {
        self.household_default
    }

    pub fn profile(&self, id: &ProfileId) -> Option<&ProfilePolicy> {
        self.profiles.get(id)
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Evaluate a canonical domain against this snapshot using the documented precedence:
    /// 1. Most specific matching profile rule (longest base domain, exact over wildcard)
    /// 2. Most specific matching household rule (longest base domain, exact over wildcard)
    /// 3. Profile default action (for allowlist-only profiles, this is `Block`)
    /// 4. Household default action
    pub fn evaluate(&self, profile_id: Option<&ProfileId>, domain: &DomainName) -> Decision {
        if let Some(pid) = profile_id {
            if let Some(rule) = self.best_match(domain, &RuleScope::Profile(pid.clone())) {
                return Decision {
                    action: rule.action,
                    reason: DecisionReason::ProfileRule {
                        rule_id: rule.id.clone(),
                        profile_id: pid.clone(),
                        pattern: rule.pattern.clone(),
                    },
                    revision: self.revision,
                };
            }
        }

        if let Some(rule) = self.best_match(domain, &RuleScope::Household) {
            return Decision {
                action: rule.action,
                reason: DecisionReason::HouseholdRule {
                    rule_id: rule.id.clone(),
                    pattern: rule.pattern.clone(),
                },
                revision: self.revision,
            };
        }

        if let Some(pid) = profile_id {
            if let Some(profile) = self.profiles.get(pid) {
                return Decision {
                    action: profile.default_action,
                    reason: DecisionReason::ProfileDefault {
                        profile_id: pid.clone(),
                    },
                    revision: self.revision,
                };
            }
        }

        Decision {
            action: self.household_default,
            reason: DecisionReason::HouseholdDefault,
            revision: self.revision,
        }
    }

    /// Normalize a raw domain string and evaluate it against this snapshot.
    pub fn evaluate_str(
        &self,
        profile_id: Option<&ProfileId>,
        raw_domain: &str,
    ) -> Result<Decision, DomainError> {
        let domain = DomainName::parse(raw_domain)?;
        Ok(self.evaluate(profile_id, &domain))
    }

    fn best_match(&self, domain: &DomainName, scope: &RuleScope) -> Option<&Rule> {
        self.rules
            .iter()
            .filter(|rule| rule.scope == *scope && rule.pattern.matches(domain))
            .max_by_key(|rule| rule.pattern.specificity())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Allow, Block};

    fn pid(name: &str) -> ProfileId {
        ProfileId::new(name).unwrap()
    }

    fn rule(id: &str, scope: RuleScope, pattern: &str, action: Action) -> Rule {
        Rule {
            id: RuleId::new(id).unwrap(),
            scope,
            pattern: DomainPattern::parse(pattern).unwrap(),
            action,
            note: None,
        }
    }

    #[test]
    fn explicit_rules_override_both_defaults() {
        assert_eq!(resolve(Some(Block), Allow), Block);
        assert_eq!(resolve(Some(Allow), Block), Allow);
    }

    #[test]
    fn an_unmatched_request_keeps_the_profile_default() {
        for default in [Allow, Block] {
            assert_eq!(resolve(None, default), default);
        }
    }

    #[test]
    fn exact_beats_wildcard_and_deeper_suffix_wins() {
        let snapshot = PolicySnapshot::new(
            1,
            Allow,
            [],
            [
                rule("r1", RuleScope::Household, "*.example.com", Block),
                rule("r2", RuleScope::Household, "example.com", Allow),
                rule("r3", RuleScope::Household, "*.school.example.com", Allow),
                rule(
                    "r4",
                    RuleScope::Household,
                    "blocked.school.example.com",
                    Block,
                ),
            ],
        )
        .unwrap();

        // Exact apex overrides wildcard suffix on the same base domain.
        let apex = snapshot.evaluate_str(None, "example.com").unwrap();
        assert_eq!(apex.action, Allow);
        assert_eq!(
            apex.reason,
            DecisionReason::HouseholdRule {
                rule_id: RuleId::new("r2").unwrap(),
                pattern: DomainPattern::parse("example.com").unwrap(),
            }
        );

        // Wildcard catches other subdomains.
        let video = snapshot.evaluate_str(None, "video.example.com").unwrap();
        assert_eq!(video.action, Block);

        // Deeper wildcard overrides shallower wildcard.
        let school = snapshot
            .evaluate_str(None, "math.school.example.com")
            .unwrap();
        assert_eq!(school.action, Allow);

        // Deeper exact overrides deeper wildcard.
        let blocked_school = snapshot
            .evaluate_str(None, "blocked.school.example.com")
            .unwrap();
        assert_eq!(blocked_school.action, Block);

        // Label boundary lookalike is unaffected.
        let lookalike = snapshot.evaluate_str(None, "notexample.com").unwrap();
        assert_eq!(lookalike.action, Allow);
        assert_eq!(lookalike.reason, DecisionReason::HouseholdDefault);
    }

    #[test]
    fn profile_rules_override_household_and_isolate_profiles() {
        let kids = pid("kids");
        let adults = pid("adults");

        let snapshot = PolicySnapshot::new(
            7,
            Allow,
            [
                ProfilePolicy {
                    id: kids.clone(),
                    default_action: Allow,
                },
                ProfilePolicy {
                    id: adults.clone(),
                    default_action: Allow,
                },
            ],
            [
                rule("h1", RuleScope::Household, "*.video.example", Block),
                rule(
                    "p1",
                    RuleScope::Profile(adults.clone()),
                    "*.video.example",
                    Allow,
                ),
                rule(
                    "p2",
                    RuleScope::Profile(kids.clone()),
                    "*.social.example",
                    Block,
                ),
            ],
        )
        .unwrap();

        let kid_video = snapshot
            .evaluate_str(Some(&kids), "VIDEO.EXAMPLE.")
            .unwrap();
        assert_eq!(kid_video.action, Block);
        assert_eq!(kid_video.revision, 7);

        let adult_video = snapshot
            .evaluate_str(Some(&adults), "video.example")
            .unwrap();
        assert_eq!(adult_video.action, Allow);

        let kid_social = snapshot
            .evaluate_str(Some(&kids), "feed.social.example")
            .unwrap();
        assert_eq!(kid_social.action, Block);

        let adult_social = snapshot
            .evaluate_str(Some(&adults), "feed.social.example")
            .unwrap();
        assert_eq!(adult_social.action, Allow);
    }

    #[test]
    fn allowlist_only_profile_blocks_unmatched_domains() {
        let homework = pid("homework");
        let snapshot = PolicySnapshot::new(
            2,
            Allow,
            [ProfilePolicy {
                id: homework.clone(),
                default_action: Block,
            }],
            [rule(
                "allow-edu",
                RuleScope::Profile(homework.clone()),
                "*.school.example",
                Allow,
            )],
        )
        .unwrap();

        let allowed = snapshot
            .evaluate_str(Some(&homework), "portal.school.example")
            .unwrap();
        assert_eq!(allowed.action, Allow);

        let blocked = snapshot
            .evaluate_str(Some(&homework), "games.example")
            .unwrap();
        assert_eq!(blocked.action, Block);
        assert_eq!(
            blocked.reason,
            DecisionReason::ProfileDefault {
                profile_id: homework,
            }
        );
    }

    #[test]
    fn rejects_conflicting_duplicate_and_unknown_profile_rules() {
        let conflict = PolicySnapshot::new(
            1,
            Allow,
            [],
            [
                rule("r1", RuleScope::Household, "video.example", Block),
                rule("r2", RuleScope::Household, "VIDEO.EXAMPLE.", Allow),
            ],
        );
        assert!(matches!(conflict, Err(PolicyError::ConflictingRule { .. })));

        let duplicate = PolicySnapshot::new(
            1,
            Allow,
            [],
            [
                rule("r1", RuleScope::Household, "*.video.example", Block),
                rule("r2", RuleScope::Household, "*.video.example.", Block),
            ],
        );
        assert!(matches!(duplicate, Err(PolicyError::DuplicateRule { .. })));

        let dup_id = PolicySnapshot::new(
            1,
            Allow,
            [],
            [
                rule("r1", RuleScope::Household, "a.example", Block),
                rule("r1", RuleScope::Household, "b.example", Block),
            ],
        );
        assert!(matches!(dup_id, Err(PolicyError::DuplicateRuleId { .. })));

        let unknown_profile = PolicySnapshot::new(
            1,
            Allow,
            [],
            [rule(
                "r1",
                RuleScope::Profile(pid("missing")),
                "a.example",
                Block,
            )],
        );
        assert!(matches!(
            unknown_profile,
            Err(PolicyError::UnknownProfile { .. })
        ));
    }

    #[test]
    fn normalizes_idn_rules_and_queries_identically() {
        let snapshot = PolicySnapshot::new(
            1,
            Allow,
            [],
            [rule(
                "idn",
                RuleScope::Household,
                "*.münchen.example",
                Block,
            )],
        )
        .unwrap();

        let puny = snapshot
            .evaluate_str(None, "www.xn--mnchen-3ya.example")
            .unwrap();
        assert_eq!(puny.action, Block);
    }
}
