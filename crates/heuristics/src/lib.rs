//! Explainable heuristic checks for suspicious files (`NK-968`).
//!
//! Heuristic findings are always labeled `Uncertain` (never confirmed malware
//! signature matches) so reviewers inspect evidence before taking any action.
//! Zero third-party dependencies (`NK-962`).

use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeuristicConfidence {
    Low,
    Medium,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeuristicFinding {
    pub code: &'static str,
    pub confidence: HeuristicConfidence,
    pub reason: String,
    pub uncertain: bool,
}

const DOC_EXTS: &[&str] = &["pdf", "doc", "docx", "txt", "jpg", "jpeg", "png", "csv"];
const EXEC_EXTS: &[&str] = &["exe", "scr", "bat", "cmd", "sh", "app", "js", "vbs", "ps1"];

/// Evaluate lightweight filename and byte-level heuristics without executing content.
pub fn inspect(path: &Path, bytes: &[u8]) -> Vec<HeuristicFinding> {
    let mut findings = Vec::new();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    // 1. Deceptive double extension (e.g., invoice.pdf.exe).
    let parts: Vec<&str> = file_name.split('.').collect();
    if parts.len() >= 3 {
        let last = parts[parts.len() - 1];
        let prev = parts[parts.len() - 2];
        if DOC_EXTS.contains(&prev) && EXEC_EXTS.contains(&last) {
            findings.push(HeuristicFinding {
                code: "DOUBLE_EXT",
                confidence: HeuristicConfidence::Medium,
                reason: format!(
                    "Filename ends with '.{prev}.{last}', disguising an executable or script as a document."
                ),
                uncertain: true,
            });
        }
    }

    // 2. Hidden executable header inside a document/image filename.
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let ext = ext.to_ascii_lowercase();
        let is_doc_or_img = DOC_EXTS.contains(&ext.as_str());
        let is_pe_or_elf = bytes.starts_with(b"MZ")
            || bytes.starts_with(b"\x7fELF")
            || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]);
        if is_doc_or_img && is_pe_or_elf {
            findings.push(HeuristicFinding {
                code: "HEADER_MISMATCH",
                confidence: HeuristicConfidence::Medium,
                reason: format!(
                    "File has a '.{ext}' extension but begins with an executable binary header."
                ),
                uncertain: true,
            });
        }
    }

    // 3. Very high Shannon entropy (> 7.7 bits/byte) on medium+ files that may be packed/obfuscated.
    if bytes.len() >= 4096 {
        let entropy = shannon_entropy(bytes);
        if entropy > 7.7 {
            findings.push(HeuristicFinding {
                code: "HIGH_ENTROPY",
                confidence: HeuristicConfidence::Low,
                reason: format!(
                    "Byte entropy is {entropy:.2} bits/byte; packed or encrypted data can be benign (archives/media) or obfuscated."
                ),
                uncertain: true,
            });
        }
    }

    findings
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count == 0 {
            continue;
        }
        let p = (count as f64) / len;
        entropy -= p * p.log2();
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_double_extension_and_header_mismatch_as_uncertain() {
        let f1 = inspect(Path::new("invoice.pdf.exe"), b"benign text");
        assert!(f1.iter().any(|f| f.code == "DOUBLE_EXT" && f.uncertain));

        let f2 = inspect(Path::new("photo.jpg"), b"\x7fELF\x02\x01\x01\x00");
        assert!(f2
            .iter()
            .any(|f| f.code == "HEADER_MISMATCH" && f.uncertain));
    }

    #[test]
    fn leaves_normal_benign_files_unflagged() {
        assert!(inspect(Path::new("notes.txt"), b"hello household").is_empty());
        assert!(inspect(Path::new("report.pdf"), b"%PDF-1.7 sample document").is_empty());
    }
}
