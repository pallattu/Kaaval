//! Privacy-preserving household endpoint alert summary builder (`NK-954`).
//!
//! Keeps full file paths and file contents strictly on the endpoint by default;
//! shared household summaries include only device ID, severity, time, rule ID,
//! action taken, and resolution state.

use std::path::Path;

use kaaval_signatures::{RuleSeverity, SignatureMatch};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedEndpointAlert {
    pub device_id: String,
    pub severity: RuleSeverity,
    pub timestamp_unix: i64,
    pub rule_id: String,
    pub action: String,
    pub resolution: String,
    pub file_name_only: Option<String>,
}

/// Convert a local finding into a privacy-minimized alert suitable for household reporting.
pub fn summarize_for_household(
    device_id: &str,
    full_path: &Path,
    finding: &SignatureMatch,
    timestamp_unix: i64,
    action: &str,
    share_filename: bool,
) -> SharedEndpointAlert {
    let file_name_only = if share_filename {
        full_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToOwned::to_owned)
    } else {
        None
    };
    SharedEndpointAlert {
        device_id: device_id.to_owned(),
        severity: finding.severity.clone(),
        timestamp_unix,
        rule_id: finding.rule_id.clone(),
        action: action.to_owned(),
        resolution: "open".to_owned(),
        file_name_only,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_full_paths_by_default_and_retains_metadata() {
        let finding = SignatureMatch {
            rule_id: "KVL-SYNTH-1".to_owned(),
            db_revision: 4,
            severity: RuleSeverity::High,
            label: "Synthetic".to_owned(),
        };
        let private_path = Path::new("/Users/alice/Documents/tax-2026/sample.bin");

        let minimal = summarize_for_household(
            "laptop-1",
            private_path,
            &finding,
            1_700_000_000,
            "quarantined",
            false,
        );
        assert_eq!(minimal.file_name_only, None);
        assert_eq!(minimal.rule_id, "KVL-SYNTH-1");
        assert_eq!(minimal.device_id, "laptop-1");

        let with_name = summarize_for_household(
            "laptop-1",
            private_path,
            &finding,
            1_700_000_000,
            "quarantined",
            true,
        );
        assert_eq!(with_name.file_name_only.as_deref(), Some("sample.bin"));
    }
}
