//! Opt-in local diagnostics store with explicit retention and deletion.
//!
//! Raw browsing history is disabled by default.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Maximum retention period allowed for opt-in diagnostic records.
pub const MAX_RETENTION_DAYS: u32 = 30;

/// Maximum diagnostic entries held in memory to keep resource usage bounded.
pub const MAX_DIAGNOSTIC_ENTRIES: usize = 512;

/// A single privacy-minimized diagnostic event (no raw client browsing URLs).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagnosticEvent {
    pub recorded_at: Instant,
    pub category: String,
    pub summary: String,
}

/// Privacy settings and bounded retention store for resolver diagnostics.
#[derive(Clone, Debug, Default)]
pub struct DiagnosticsStore {
    pub raw_history_enabled: bool,
    pub diagnostics_enabled: bool,
    pub retention_days: u32,
    events: VecDeque<DiagnosticEvent>,
}

impl DiagnosticsStore {
    /// Update opt-in settings. Setting `retention_days == 0` or disabling diagnostics
    /// immediately drops any buffered events.
    pub fn configure(&mut self, diagnostics_enabled: bool, retention_days: u32) {
        self.diagnostics_enabled = diagnostics_enabled;
        self.retention_days = retention_days.min(MAX_RETENTION_DAYS);
        if !self.diagnostics_enabled || self.retention_days == 0 {
            self.events.clear();
        }
    }

    /// Record a diagnostic event only when the administrator explicitly opted in.
    pub fn record(
        &mut self,
        now: Instant,
        category: impl Into<String>,
        summary: impl Into<String>,
    ) {
        self.prune_expired(now);
        if !self.diagnostics_enabled || self.retention_days == 0 {
            return;
        }
        if self.events.len() >= MAX_DIAGNOSTIC_ENTRIES {
            self.events.pop_front();
        }
        self.events.push_back(DiagnosticEvent {
            recorded_at: now,
            category: category.into(),
            summary: summary.into(),
        });
    }

    /// Remove events older than `retention_days` relative to `now`.
    pub fn prune_expired(&mut self, now: Instant) {
        if self.retention_days == 0 {
            self.events.clear();
            return;
        }
        let max_age = Duration::from_secs(u64::from(self.retention_days) * 86_400);
        self.events
            .retain(|event| now.saturating_duration_since(event.recorded_at) < max_age);
    }

    /// Delete all stored diagnostic events immediately.
    pub fn clear(&mut self) {
        self.events.clear();
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}
