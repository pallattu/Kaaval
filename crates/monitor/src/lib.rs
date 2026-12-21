//! Bounded file-event scan request queue and coverage tracker (`NK-969`).
//!
//! Uses only the Rust standard library (`NK-962`). Deduplicates burst events,
//! tracks permission loss or dropped events, and reports degraded coverage
//! honestly instead of silently assuming real-time monitoring is active.

use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
