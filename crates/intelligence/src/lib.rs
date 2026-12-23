//! Reviewed first-party definition catalog and provenance records (`NK-965`).
//!
//! Compiles active reviewed entries into the `KVSIG1` format used by
//! `kaaval-signatures`. Uses only std and `kaaval-signatures` (`NK-962`).

pub mod audit;
pub mod dep_context;
pub mod feed_bundle;
pub mod openvex;
pub mod reachability;
pub mod reachability_multi;
pub mod symbol_index;
pub mod triage;
pub mod upgrade;

use std::fmt::Write as _;

use kaaval_signatures::{RuleSeverity, SignatureDb, SignatureError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confidence {
    Tentative,
    Confirmed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionRecord {
    pub id: String,
    pub author: String,
    pub provenance: String,
    pub revision: u64,
    pub severity: RuleSeverity,
    pub confidence: Confidence,
    pub label: String,
    pub pattern: Vec<u8>,
    pub retired: bool,
    pub correction_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntelligenceCatalog {
    pub revision: u64,
    pub updated: String,
    pub records: Vec<DefinitionRecord>,
}

impl IntelligenceCatalog {
    pub fn validate(&self) -> Result<(), String> {
        let mut seen = std::collections::BTreeSet::new();
        for rec in &self.records {
            if rec.id.trim().is_empty() || !seen.insert(&rec.id) {
                return Err(format!("duplicate or empty rule id '{}'", rec.id));
            }
            if rec.author.trim().is_empty() || rec.provenance.trim().is_empty() {
                return Err(format!("rule '{}' missing author or provenance", rec.id));
            }
            if rec.pattern.is_empty() {
                return Err(format!("rule '{}' has empty pattern", rec.id));
            }
        }
        Ok(())
    }

    /// Export active, confirmed, non-retired rules to `KVSIG1` format.
    pub fn compile_kvsig(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = format!(
            "KVSIG1\nrevision={}\nupdated={}\n",
            self.revision, self.updated
        );
        for rec in &self.records {
            if rec.retired || rec.confidence != Confidence::Confirmed {
                continue;
            }
            let sev = match rec.severity {
                RuleSeverity::Low => "low",
                RuleSeverity::Medium => "medium",
                RuleSeverity::High => "high",
                RuleSeverity::Critical => "critical",
            };
            let mut hex = String::with_capacity(rec.pattern.len() * 2);
            for b in &rec.pattern {
                let _ = write!(&mut hex, "{b:02x}");
            }
            let _ = writeln!(out, "rule\t{}\t{}\t{}\t{}", rec.id, sev, rec.label, hex);
        }
        Ok(out)
    }

    pub fn build_signature_db(&self) -> Result<SignatureDb, String> {
        let raw = self.compile_kvsig()?;
        SignatureDb::parse(&raw).map_err(|e: SignatureError| e.to_string())
    }

    /// Retire a rule with a correction note (for false positives).
    pub fn retire_rule(&mut self, id: &str, note: &str) -> bool {
        if let Some(rec) = self.records.iter_mut().find(|r| r.id == id) {
            rec.retired = true;
            rec.correction_note = Some(note.to_owned());
            self.revision = self.revision.saturating_add(1);
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_catalog() -> IntelligenceCatalog {
        IntelligenceCatalog {
            revision: 1,
            updated: "2026-12-20T00:00:00Z".to_owned(),
            records: vec![
                DefinitionRecord {
                    id: "KVL-INTEL-001".to_owned(),
                    author: "Kaaval maintainers".to_owned(),
                    provenance: "synthetic-regression-suite".to_owned(),
                    revision: 1,
                    severity: RuleSeverity::High,
                    confidence: Confidence::Confirmed,
                    label: "Synthetic test marker".to_owned(),
                    pattern: b"KAAVAL-INTEL-TEST".to_vec(),
                    retired: false,
                    correction_note: None,
                },
                DefinitionRecord {
                    id: "KVL-INTEL-002".to_owned(),
                    author: "Kaaval maintainers".to_owned(),
                    provenance: "draft-analysis".to_owned(),
                    revision: 1,
                    severity: RuleSeverity::Low,
                    confidence: Confidence::Tentative,
                    label: "Tentative draft rule".to_owned(),
                    pattern: b"KAAVAL-DRAFT".to_vec(),
                    retired: false,
                    correction_note: None,
                },
            ],
        }
    }

    #[test]
    fn compiles_only_confirmed_active_rules_and_retires_false_positives() {
        let mut cat = sample_catalog();
        let db = cat.build_signature_db().expect("compile db");
        assert_eq!(db.rules.len(), 1);
        assert_eq!(db.rules[0].id, "KVL-INTEL-001");
        assert!(db.match_bytes(b"xx KAAVAL-INTEL-TEST yy").is_some());
        assert!(db.match_bytes(b"xx KAAVAL-DRAFT yy").is_none());

        assert!(cat.retire_rule("KVL-INTEL-001", "False positive in synthetic test"));
        assert_eq!(cat.revision, 2);
        let db_after = cat.build_signature_db().expect("recompile");
        assert!(db_after.rules.is_empty());
        assert!(cat.records[0].correction_note.is_some());
    }

    #[test]
    fn rejects_duplicate_ids_and_missing_provenance() {
        let mut cat = sample_catalog();
        cat.records[1].id = "KVL-INTEL-001".to_owned();
        assert!(cat.validate().is_err());

        let mut cat2 = sample_catalog();
        cat2.records[0].provenance.clear();
        assert!(cat2.validate().is_err());
    }
}
