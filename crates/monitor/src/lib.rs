//! Bounded file-event scan request queue, drop-zone watcher, and coverage tracker (`NK-969`, `NK-1048`).
//!
//! Uses only the Rust standard library and internal `kaaval-behavior` (`NK-962`, `#![forbid(unsafe_code)]`).
//! Deduplicates burst events, tracks permission loss or dropped events, and reports degraded coverage
//! honestly instead of silently assuming real-time monitoring is active.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use kaaval_behavior::{correlate_events, BehaviorAlert, BehaviorThresholds, FileEvent};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverageState {
    Active,
    Degraded { reason: String },
    Unavailable { reason: String },
}

pub struct MonitorQueue {
    max_pending: usize,
    pending: VecDeque<PathBuf>,
    pending_set: BTreeSet<PathBuf>,
    dropped_events: usize,
    coverage: CoverageState,
}

impl MonitorQueue {
    pub fn new(max_pending: usize) -> Self {
        Self {
            max_pending: max_pending.max(1),
            pending: VecDeque::new(),
            pending_set: BTreeSet::new(),
            dropped_events: 0,
            coverage: CoverageState::Active,
        }
    }

    pub fn coverage(&self) -> &CoverageState {
        &self.coverage
    }

    pub fn dropped_events(&self) -> usize {
        self.dropped_events
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Record a file change event. Duplicate pending paths are coalesced.
    pub fn push_event(&mut self, path: PathBuf) -> bool {
        if matches!(self.coverage, CoverageState::Unavailable { .. }) {
            self.dropped_events += 1;
            return false;
        }
        if self.pending_set.contains(&path) {
            return true;
        }
        if self.pending.len() >= self.max_pending {
            self.dropped_events += 1;
            self.coverage = CoverageState::Degraded {
                reason: format!("event burst overflow ({} dropped)", self.dropped_events),
            };
            return false;
        }
        self.pending_set.insert(path.clone());
        self.pending.push_back(path);
        true
    }

    pub fn pop_next(&mut self) -> Option<PathBuf> {
        let next = self.pending.pop_front()?;
        self.pending_set.remove(&next);
        Some(next)
    }

    pub fn mark_permission_denied(&mut self, detail: &str) {
        self.coverage = CoverageState::Unavailable {
            reason: format!("permission denied: {detail}"),
        };
    }

    pub fn mark_missed_events(&mut self, count: usize) {
        self.dropped_events += count;
        self.coverage = CoverageState::Degraded {
            reason: format!("missed {count} OS file event(s)"),
        };
    }

    pub fn reset_after_restart(&mut self) {
        self.pending.clear();
        self.pending_set.clear();
        self.dropped_events = 0;
        self.coverage = CoverageState::Active;
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FileStamp {
    len: u64,
    modified_nanos: u128,
}

/// Safe, explicit-clock drop-zone watcher feeding `MonitorQueue` and `kaaval-behavior` (`NK-1048`).
pub struct DropZoneWatcher {
    zones: Vec<PathBuf>,
    max_entries_per_zone: usize,
    queue: MonitorQueue,
    thresholds: BehaviorThresholds,
    snapshots: BTreeMap<PathBuf, BTreeMap<PathBuf, FileStamp>>,
    recent_events: Vec<FileEvent>,
}

impl DropZoneWatcher {
    pub fn new(
        zones: Vec<PathBuf>,
        max_pending: usize,
        max_entries_per_zone: usize,
        thresholds: BehaviorThresholds,
    ) -> Self {
        Self {
            zones,
            max_entries_per_zone: max_entries_per_zone.max(1),
            queue: MonitorQueue::new(max_pending),
            thresholds,
            snapshots: BTreeMap::new(),
            recent_events: Vec::new(),
        }
    }

    pub fn queue(&self) -> &MonitorQueue {
        &self.queue
    }

    pub fn queue_mut(&mut self) -> &mut MonitorQueue {
        &mut self.queue
    }

    pub fn coverage(&self) -> &CoverageState {
        self.queue.coverage()
    }

    pub fn reset_after_restart(&mut self) {
        self.queue.reset_after_restart();
        self.snapshots.clear();
        self.recent_events.clear();
    }

    /// Poll all configured drop zones once and return any correlated behavioral alerts.
    pub fn poll_once(&mut self, now_unix: i64) -> Vec<BehaviorAlert> {
        let cutoff = now_unix.saturating_sub(self.thresholds.window_secs.max(1));
        self.recent_events.retain(|e| e.timestamp_unix >= cutoff);

        let zones = self.zones.clone();
        for zone in zones {
            let entries = match fs::read_dir(&zone) {
                Ok(iter) => iter,
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    self.queue
                        .mark_permission_denied(&format!("{}", zone.display()));
                    continue;
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    self.queue
                        .mark_permission_denied(&format!("unavailable path {}", zone.display()));
                    continue;
                }
                Err(_) => {
                    self.queue.mark_missed_events(1);
                    continue;
                }
            };

            let mut current: BTreeMap<PathBuf, FileStamp> = BTreeMap::new();
            let mut overflowed = 0usize;
            for entry in entries.flatten() {
                if current.len() >= self.max_entries_per_zone {
                    overflowed += 1;
                    continue;
                }
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let modified_nanos = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                current.insert(
                    path,
                    FileStamp {
                        len: meta.len(),
                        modified_nanos,
                    },
                );
            }
            if overflowed > 0 {
                self.queue.mark_missed_events(overflowed);
            }

            if let Some(prev) = self.snapshots.get(&zone) {
                let mut removed_by_stem: BTreeMap<String, Option<String>> = BTreeMap::new();
                for old_path in prev.keys() {
                    if !current.contains_key(old_path) {
                        if let Some(stem) = file_stem_key(old_path) {
                            let old_ext = old_path
                                .extension()
                                .map(|e| e.to_string_lossy().into_owned());
                            removed_by_stem.insert(stem, old_ext);
                        }
                    }
                }
                let dir_label = zone.to_string_lossy().into_owned();
                for (path, stamp) in &current {
                    let changed = prev.get(path).is_none_or(|old| old != stamp);
                    if !changed {
                        continue;
                    }
                    self.queue.push_event(path.clone());
                    let new_ext = path.extension().map(|e| e.to_string_lossy().into_owned());
                    let renamed_to_ext = file_stem_key(path).and_then(|stem| {
                        let old_ext = removed_by_stem.get(&stem)?;
                        if old_ext != &new_ext {
                            new_ext.clone()
                        } else {
                            None
                        }
                    });
                    self.recent_events.push(FileEvent {
                        timestamp_unix: now_unix,
                        actor: "drop-zone".to_owned(),
                        directory: dir_label.clone(),
                        renamed_to_ext,
                        modified: true,
                    });
                }
            } else {
                // First baseline pass records existing files without flagging them as new attacks.
                for path in current.keys() {
                    self.queue.push_event(path.clone());
                }
            }
            self.snapshots.insert(zone, current);
        }

        correlate_events(&self.recent_events, &self.thresholds)
    }
}

fn file_stem_key(path: &Path) -> Option<String> {
    path.file_stem().map(|s| s.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    fn tmp_dir(tag: &str) -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kaaval-monitor-{tag}-{n}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn coalesces_bursts_and_flags_overflow_as_degraded() {
        let mut q = MonitorQueue::new(2);
        assert!(q.push_event(PathBuf::from("/a")));
        assert!(q.push_event(PathBuf::from("/a"))); // coalesced
        assert_eq!(q.len(), 1);
        assert!(q.push_event(PathBuf::from("/b")));
        assert!(!q.push_event(PathBuf::from("/c"))); // overflow
        assert_eq!(q.dropped_events(), 1);
        assert!(matches!(q.coverage(), CoverageState::Degraded { .. }));
        assert_eq!(q.pop_next(), Some(PathBuf::from("/a")));
    }

    #[test]
    fn reports_permission_loss_and_recovers_after_restart() {
        let mut q = MonitorQueue::new(4);
        q.mark_permission_denied("Full Disk Access not granted");
        assert!(matches!(q.coverage(), CoverageState::Unavailable { .. }));
        assert!(!q.push_event(PathBuf::from("/secret")));
        assert_eq!(q.dropped_events(), 1);

        q.reset_after_restart();
        assert_eq!(q.coverage(), &CoverageState::Active);
        assert_eq!(q.dropped_events(), 0);
        assert!(q.push_event(PathBuf::from("/ok")));
    }

    #[test]
    fn watcher_queues_drops_correlates_mass_renames_and_reports_degraded() {
        let base = tmp_dir("watcher");
        let z1 = base.join("docs");
        let z2 = base.join("photos");
        fs::create_dir_all(&z1).unwrap();
        fs::create_dir_all(&z2).unwrap();

        for i in 0..6 {
            fs::write(z1.join(format!("doc-{i}.txt")), b"orig").unwrap();
            fs::write(z2.join(format!("pic-{i}.jpg")), b"orig").unwrap();
        }

        let mut watcher = DropZoneWatcher::new(
            vec![z1.clone(), z2.clone()],
            64,
            100,
            BehaviorThresholds::default(),
        );
        // Baseline pass indexes files without alerting.
        assert!(watcher.poll_once(1_000).is_empty());
        while watcher.queue_mut().pop_next().is_some() {}

        // Simulate mass rename with new extension across both directories.
        for i in 0..6 {
            fs::rename(
                z1.join(format!("doc-{i}.txt")),
                z1.join(format!("doc-{i}.locked")),
            )
            .unwrap();
            fs::rename(
                z2.join(format!("pic-{i}.jpg")),
                z2.join(format!("pic-{i}.locked")),
            )
            .unwrap();
        }
        let alerts = watcher.poll_once(1_005);
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].requires_authorization);
        assert_eq!(watcher.queue().len(), 12);

        // Overflowing max_entries_per_zone transitions coverage honestly to Degraded.
        let mut small = DropZoneWatcher::new(vec![z1], 16, 2, BehaviorThresholds::default());
        let _ = small.poll_once(2_000);
        assert!(matches!(small.coverage(), CoverageState::Degraded { .. }));

        // Missing directory transitions coverage honestly to Unavailable.
        let mut missing = DropZoneWatcher::new(
            vec![base.join("does-not-exist")],
            16,
            10,
            BehaviorThresholds::default(),
        );
        let _ = missing.poll_once(2_000);
        assert!(matches!(
            missing.coverage(),
            CoverageState::Unavailable { .. }
        ));

        let _ = fs::remove_dir_all(&base);
    }
}
