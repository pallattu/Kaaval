//! Bounded offline file and directory scanner (`NK-963`).
//!
//! Uses only the Rust standard library and `kaaval-signatures` (`NK-962`).
//! Never executes scanned files, never follows symlinks into cycles, and marks
//! coverage incomplete whenever any file is skipped or scanning is cancelled.

pub mod persistence;
pub mod reporting;
pub mod schedule;

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use kaaval_signatures::{SignatureDb, SignatureMatch};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanLimits {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_depth: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_files: 25_000,
            max_file_bytes: 32 * 1024 * 1024,
            max_depth: 16,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkippedReason {
    Symlink,
    TooLarge { size: u64, limit: u64 },
    Unreadable(String),
    NotRegularFile,
    DepthLimit,
    FileLimit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedEntry {
    pub path: PathBuf,
    pub reason: SkippedReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchEntry {
    pub path: PathBuf,
    pub finding: SignatureMatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanProgress {
    pub files_scanned: usize,
    pub current_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    pub db_revision: u64,
    pub files_scanned: usize,
    pub matches: Vec<MatchEntry>,
    pub skipped: Vec<SkippedEntry>,
    pub cancelled: bool,
    pub incomplete: bool,
}

impl ScanReport {
    pub fn is_clean(&self) -> bool {
        !self.incomplete && !self.cancelled && self.matches.is_empty()
    }
}

/// Scan a file or directory tree without executing file contents or following symlinks.
pub fn scan_path<F>(
    root: &Path,
    db: &SignatureDb,
    limits: &ScanLimits,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> ScanReport
where
    F: FnMut(&ScanProgress),
{
    let mut report = ScanReport {
        db_revision: db.revision,
        files_scanned: 0,
        matches: Vec::new(),
        skipped: Vec::new(),
        cancelled: false,
        incomplete: false,
    };

    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    const MAX_SKIPPED_DETAILS: usize = 500;
    const MAX_QUEUE_LEN: usize = 50_000;
    let push_skipped = |report: &mut ScanReport, path: PathBuf, reason: SkippedReason| {
        if report.skipped.len() < MAX_SKIPPED_DETAILS {
            report.skipped.push(SkippedEntry { path, reason });
        }
        report.incomplete = true;
    };

    while let Some((path, depth)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            report.incomplete = true;
            break;
        }

        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                push_skipped(
                    &mut report,
                    path,
                    SkippedReason::Unreadable(err.to_string()),
                );
                continue;
            }
        };

        if meta.file_type().is_symlink() {
            push_skipped(&mut report, path, SkippedReason::Symlink);
            continue;
        }

        if meta.is_dir() {
            if depth >= limits.max_depth {
                push_skipped(&mut report, path, SkippedReason::DepthLimit);
                continue;
            }
            let entries = match fs::read_dir(&path) {
                Ok(iter) => iter,
                Err(err) => {
                    push_skipped(
                        &mut report,
                        path,
                        SkippedReason::Unreadable(err.to_string()),
                    );
                    continue;
                }
            };
            let mut children = Vec::new();
            let remaining_queue = MAX_QUEUE_LEN.saturating_sub(stack.len());
            let mut truncated_dir = false;
            for entry in entries {
                if cancel.load(Ordering::Relaxed) {
                    report.cancelled = true;
                    report.incomplete = true;
                    break;
                }
                if children.len() >= remaining_queue {
                    push_skipped(&mut report, path.clone(), SkippedReason::FileLimit);
                    truncated_dir = true;
                    break;
                }
                match entry {
                    Ok(e) => children.push(e.path()),
                    Err(err) => {
                        push_skipped(
                            &mut report,
                            path.clone(),
                            SkippedReason::Unreadable(err.to_string()),
                        );
                    }
                }
            }
            if report.cancelled {
                break;
            }
            // Deterministic traversal order over the bounded slice.
            children.sort();
            for child in children.into_iter().rev() {
                stack.push((child, depth + 1));
            }
            if truncated_dir && stack.len() >= MAX_QUEUE_LEN {
                continue;
            }
            continue;
        }

        if !meta.is_file() {
            push_skipped(&mut report, path, SkippedReason::NotRegularFile);
            continue;
        }

        if report.files_scanned >= limits.max_files {
            push_skipped(&mut report, path, SkippedReason::FileLimit);
            break;
        }

        let too_large = |size| SkippedReason::TooLarge {
            size,
            limit: limits.max_file_bytes,
        };
        // Check the opened file, because the path may point to something else by now.
        let (file, meta) = match kaaval_signatures::open_regular_file(&path) {
            Ok(opened) => opened,
            Err(err) => {
                push_skipped(
                    &mut report,
                    path,
                    SkippedReason::Unreadable(err.to_string()),
                );
                continue;
            }
        };
        if meta.len() > limits.max_file_bytes {
            push_skipped(&mut report, path, too_large(meta.len()));
            continue;
        }

        // The file can still grow while it is read.
        let mut bounded = file.take(limits.max_file_bytes.saturating_add(1));
        let finding = match db.match_reader(&mut bounded) {
            Ok(f) => f,
            Err(err) => {
                push_skipped(
                    &mut report,
                    path,
                    SkippedReason::Unreadable(err.to_string()),
                );
                continue;
            }
        };
        if finding.is_none() && bounded.limit() == 0 {
            push_skipped(&mut report, path, too_large(limits.max_file_bytes + 1));
            continue;
        }

        report.files_scanned += 1;
        on_progress(&ScanProgress {
            files_scanned: report.files_scanned,
            current_path: path.clone(),
        });

        if let Some(finding) = finding {
            report.matches.push(MatchEntry { path, finding });
        }
    }

    report
}

/// Shared outcome classification for CLI, Home, and Endpoint UI (NK-1014).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScanStatus {
    pub is_clean: bool,
    pub badge_kind: &'static str,
    pub badge_label: &'static str,
    pub cli_label: &'static str,
    pub cli_exit_code: u8,
}

/// Classify a completed or interrupted scan consistently across all surfaces.
pub fn classify_scan_status(
    files_scanned: usize,
    match_count: usize,
    heuristic_count: usize,
    skipped_count: usize,
    incomplete: bool,
    cancelled: bool,
) -> ScanStatus {
    if cancelled {
        return ScanStatus {
            is_clean: false,
            badge_kind: "warn",
            badge_label: "Cancelled",
            cli_label: "CANCELLED",
            cli_exit_code: 3,
        };
    }
    if match_count > 0 {
        return ScanStatus {
            is_clean: false,
            badge_kind: "match",
            badge_label: if incomplete || skipped_count > 0 {
                "Matches found (incomplete)"
            } else {
                "Matches found"
            },
            cli_label: "MATCHES_FOUND",
            cli_exit_code: 2,
        };
    }
    if incomplete || skipped_count > 0 {
        return ScanStatus {
            is_clean: false,
            badge_kind: "warn",
            badge_label: "Incomplete",
            cli_label: "INCOMPLETE",
            cli_exit_code: 3,
        };
    }
    if heuristic_count > 0 {
        return ScanStatus {
            is_clean: false,
            badge_kind: "warn",
            badge_label: "Review needed",
            cli_label: "REVIEW_NEEDED",
            cli_exit_code: 4,
        };
    }
    if files_scanned == 0 {
        return ScanStatus {
            is_clean: false,
            badge_kind: "warn",
            badge_label: "Empty folder",
            cli_label: "EMPTY_FOLDER",
            cli_exit_code: 5,
        };
    }
    ScanStatus {
        is_clean: true,
        badge_kind: "clean",
        badge_label: "Clean (folder)",
        cli_label: "CLEAN",
        cli_exit_code: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kaaval-scanner-{tag}-{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn test_db() -> SignatureDb {
        // Hex for "KAAVAL-SYNTHETIC-TEST"
        let db_text = "KVSIG1\nrevision=3\nrule\tKVL-SYNTH-1\tmedium\tSynthetic\t4b414156414c2d53594e5448455449432d54455354\n";
        SignatureDb::parse(db_text).expect("valid test db")
    }

    #[test]
    fn scans_clean_and_synthetic_match_files() {
        let dir = temp_dir("match");
        fs::write(dir.join("benign.txt"), b"hello household").expect("write");
        fs::write(dir.join("marker.txt"), b"xx KAAVAL-SYNTHETIC-TEST yy").expect("write");

        let db = test_db();
        let cancel = AtomicBool::new(false);
        let mut progress_count = 0usize;
        let report = scan_path(&dir, &db, &ScanLimits::default(), &cancel, |_| {
            progress_count += 1;
        });

        assert_eq!(report.files_scanned, 2);
        assert_eq!(progress_count, 2);
        assert!(!report.incomplete);
        assert!(!report.cancelled);
        assert_eq!(report.matches.len(), 1);
        assert_eq!(report.matches[0].finding.rule_id, "KVL-SYNTH-1");
        assert!(!report.is_clean());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn skips_oversized_and_missing_paths_and_marks_incomplete() {
        let dir = temp_dir("limits");
        fs::write(dir.join("big.bin"), vec![b'a'; 64]).expect("write");

        let db = test_db();
        let limits = ScanLimits {
            max_files: 10,
            max_file_bytes: 16,
            max_depth: 4,
        };
        let cancel = AtomicBool::new(false);
        let report = scan_path(&dir, &db, &limits, &cancel, |_| {});

        assert_eq!(report.files_scanned, 0);
        assert!(report.incomplete);
        assert!(!report.is_clean());
        assert!(matches!(
            report.skipped[0].reason,
            SkippedReason::TooLarge {
                size: 64,
                limit: 16
            }
        ));

        let missing = scan_path(&dir.join("does-not-exist"), &db, &limits, &cancel, |_| {});
        assert!(missing.incomplete);
        assert!(!missing.is_clean());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn honors_cancellation_without_claiming_clean() {
        let dir = temp_dir("cancel");
        fs::write(dir.join("a.txt"), b"clean").expect("write");

        let db = test_db();
        let cancel = AtomicBool::new(true);
        let report = scan_path(&dir, &db, &ScanLimits::default(), &cancel, |_| {});

        assert!(report.cancelled);
        assert!(report.incomplete);
        assert!(!report.is_clean());
        assert_eq!(report.files_scanned, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn skips_symlink_cycle_safely() {
        let dir = temp_dir("symlink");
        fs::write(dir.join("ok.txt"), b"benign").expect("write");
        let loop_link = dir.join("self_loop");
        std::os::unix::fs::symlink(&dir, &loop_link).expect("symlink");

        let db = test_db();
        let cancel = AtomicBool::new(false);
        let report = scan_path(&dir, &db, &ScanLimits::default(), &cancel, |_| {});

        assert_eq!(report.files_scanned, 1);
        assert!(report.incomplete);
        assert!(!report.is_clean());
        assert!(report
            .skipped
            .iter()
            .any(|s| s.reason == SkippedReason::Symlink));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stops_promptly_at_file_limit_without_collecting_rest_of_tree() {
        let dir = temp_dir("wide-limit");
        for i in 0..20 {
            fs::write(dir.join(format!("f{i:02}.txt")), b"benign").expect("write");
        }
        let db = test_db();
        let limits = ScanLimits {
            max_files: 3,
            max_file_bytes: 1024,
            max_depth: 4,
        };
        let cancel = AtomicBool::new(false);
        let report = scan_path(&dir, &db, &limits, &cancel, |_| {});

        assert_eq!(report.files_scanned, 3);
        assert!(report.incomplete);
        assert!(!report.is_clean());
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.skipped[0].reason, SkippedReason::FileLimit);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn caps_skipped_details_at_500_for_oversized_files() {
        let dir = temp_dir("oversized-cap");
        for i in 0..510 {
            fs::write(dir.join(format!("big-{i:03}.bin")), b"12345678").expect("write");
        }
        let db = test_db();
        let limits = ScanLimits {
            max_files: 1_000,
            max_file_bytes: 4,
            max_depth: 4,
        };
        let cancel = AtomicBool::new(false);
        let report = scan_path(&dir, &db, &limits, &cancel, |_| {});

        assert_eq!(report.files_scanned, 0);
        assert!(report.incomplete);
        assert!(!report.is_clean());
        assert_eq!(report.skipped.len(), 500);
        assert!(matches!(
            report.skipped[0].reason,
            SkippedReason::TooLarge { size: 8, limit: 4 }
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn caps_skipped_details_at_500_for_unreadable_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("unreadable-cap");
        let mut paths = Vec::with_capacity(510);
        for i in 0..510 {
            let p = dir.join(format!("locked-{i:03}.bin"));
            fs::write(&p, b"secret").expect("write");
            fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).expect("chmod 000");
            paths.push(p);
        }

        let db = test_db();
        let limits = ScanLimits {
            max_files: 1_000,
            max_file_bytes: 1024,
            max_depth: 4,
        };
        let cancel = AtomicBool::new(false);
        let report = scan_path(&dir, &db, &limits, &cancel, |_| {});

        // Restore permissions before deleting temp files.
        for p in &paths {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o644));
        }
        let _ = fs::remove_dir_all(&dir);

        // Root (UID 0) bypasses 000 file mode; skip assertion only when running privileged.
        if report.files_scanned == 510 {
            return;
        }
        assert!(report.incomplete);
        assert!(!report.is_clean());
        assert_eq!(report.skipped.len(), 500);
        assert!(matches!(
            report.skipped[0].reason,
            SkippedReason::Unreadable(_)
        ));
    }
}
