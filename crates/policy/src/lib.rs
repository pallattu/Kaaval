//! Evaluate access rules deterministically without performing network or disk I/O.

use netkaaval_core::Action;

/// Resolve a single profile's explicit rule against its configured default.
/// The caller must first select the applicable profile and rule.
pub fn resolve(explicit: Option<Action>, default: Action) -> Action {
    explicit.unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Allow, Block};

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
}
