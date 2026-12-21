//! Approximate routed traffic accounting and daily internet-time budgets.
//!
//! Designed for the Linux gateway (v0.4). Follows `docs/activity-vs-screen-time.md`:
//! overlapping active minutes across multiple devices in the same profile count once.

use std::collections::{BTreeMap, BTreeSet};

use kaaval_core::ProfileId;

/// Default packet/byte threshold inside a 60-second bucket to treat a device as active.
pub const DEFAULT_IDLE_THRESHOLD_BYTES: u64 = 10_240;

/// Bucket size for active-minute deduplication.
pub const BUCKET_SECS: i64 = 60;

/// Per-device byte counters recorded by a gateway adapter.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TrafficCounters {
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

impl TrafficCounters {
    pub fn total_bytes(&self) -> u64 {
        self.upload_bytes.saturating_add(self.download_bytes)
    }

    pub fn add(&mut self, other: TrafficCounters) {
        self.upload_bytes = self.upload_bytes.saturating_add(other.upload_bytes);
        self.download_bytes = self.download_bytes.saturating_add(other.download_bytes);
    }

    /// Compute monotonic delta between two cumulative counter samples, handling counter resets.
    pub fn delta_since(prev: TrafficCounters, curr: TrafficCounters) -> TrafficCounters {
        let upload_bytes = if curr.upload_bytes >= prev.upload_bytes {
            curr.upload_bytes - prev.upload_bytes
        } else {
            curr.upload_bytes
        };
        let download_bytes = if curr.download_bytes >= prev.download_bytes {
            curr.download_bytes - prev.download_bytes
        } else {
            curr.download_bytes
        };
        TrafficCounters {
            upload_bytes,
            download_bytes,
        }
    }
}

/// Daily internet-time budget configuration for a single profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DailyBudget {
    pub limit_minutes: u32,
    pub temporary_extension_minutes: u32,
}

impl DailyBudget {
    pub fn effective_limit_minutes(&self) -> u32 {
        self.limit_minutes
            .saturating_add(self.temporary_extension_minutes)
    }
}

/// Tracks upload/download bytes and deduplicated active minutes per profile.
#[derive(Clone, Debug)]
pub struct UsageTracker {
    idle_threshold_bytes: u64,
    profile_counters: BTreeMap<ProfileId, TrafficCounters>,
    /// Tracks distinct active minute buckets per profile so overlapping devices count once.
    active_buckets: BTreeMap<ProfileId, BTreeSet<i64>>,
    budgets: BTreeMap<ProfileId, DailyBudget>,
}

impl UsageTracker {
    pub fn new(idle_threshold_bytes: u64) -> Self {
        Self {
            idle_threshold_bytes,
            profile_counters: BTreeMap::new(),
            active_buckets: BTreeMap::new(),
            budgets: BTreeMap::new(),
        }
    }

    pub fn set_budget(&mut self, profile_id: ProfileId, budget: DailyBudget) {
        self.budgets.insert(profile_id, budget);
    }

    /// Record routed bytes observed for a profile at `unix_secs`.
    ///
    /// Multiple devices reporting traffic inside the same 60-second bucket increment
    /// the profile's active-minute count only once.
    pub fn record_traffic(
        &mut self,
        profile_id: &ProfileId,
        unix_secs: i64,
        counters: TrafficCounters,
    ) {
        self.profile_counters
            .entry(profile_id.clone())
            .or_default()
            .add(counters);

        if counters.total_bytes() >= self.idle_threshold_bytes {
            let bucket = unix_secs.div_euclid(BUCKET_SECS);
            self.active_buckets
                .entry(profile_id.clone())
                .or_default()
                .insert(bucket);
        }
    }

    pub fn counters(&self, profile_id: &ProfileId) -> TrafficCounters {
        self.profile_counters
            .get(profile_id)
            .copied()
            .unwrap_or_default()
    }

    pub fn active_minutes(&self, profile_id: &ProfileId) -> u32 {
        self.active_buckets
            .get(profile_id)
            .map(|s| s.len() as u32)
            .unwrap_or(0)
    }

    /// True when the profile has exhausted its daily budget (including any extension).
    pub fn is_budget_exhausted(&self, profile_id: &ProfileId) -> bool {
        let Some(budget) = self.budgets.get(profile_id) else {
            return false;
        };
        self.active_minutes(profile_id) >= budget.effective_limit_minutes()
    }

    /// Reset counters and active minutes at the local daily boundary.
    pub fn reset_daily(&mut self) {
        self.profile_counters.clear();
        self.active_buckets.clear();
        for budget in self.budgets.values_mut() {
            budget.temporary_extension_minutes = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_overlapping_devices_ignores_idle_noise_and_enforces_budget() {
        let kids = ProfileId::new("kids").unwrap();
        let mut tracker = UsageTracker::new(DEFAULT_IDLE_THRESHOLD_BYTES);
        tracker.set_budget(
            kids.clone(),
            DailyBudget {
                limit_minutes: 2,
                temporary_extension_minutes: 0,
            },
        );

        // Background keepalive below idle threshold does not count as active minute.
        tracker.record_traffic(
            &kids,
            10,
            TrafficCounters {
                upload_bytes: 200,
                download_bytes: 400,
            },
        );
        assert_eq!(tracker.active_minutes(&kids), 0);

        // Two devices active inside the same minute bucket count as ONE active minute.
        tracker.record_traffic(
            &kids,
            60,
            TrafficCounters {
                upload_bytes: 5_000,
                download_bytes: 20_000,
            },
        );
        tracker.record_traffic(
            &kids,
            90,
            TrafficCounters {
                upload_bytes: 1_000,
                download_bytes: 15_000,
            },
        );
        assert_eq!(tracker.active_minutes(&kids), 1);
        assert!(!tracker.is_budget_exhausted(&kids));

        // Second active minute exhausts budget.
        tracker.record_traffic(
            &kids,
            125,
            TrafficCounters {
                upload_bytes: 0,
                download_bytes: 12_000,
            },
        );
        assert_eq!(tracker.active_minutes(&kids), 2);
        assert!(tracker.is_budget_exhausted(&kids));

        // Daily extension lifts the cutoff until daily reset.
        tracker.set_budget(
            kids.clone(),
            DailyBudget {
                limit_minutes: 2,
                temporary_extension_minutes: 1,
            },
        );
        assert!(!tracker.is_budget_exhausted(&kids));

        tracker.reset_daily();
        assert_eq!(tracker.active_minutes(&kids), 0);
        assert_eq!(tracker.counters(&kids).total_bytes(), 0);
        assert!(!tracker.is_budget_exhausted(&kids));
    }

    #[test]
    fn counter_delta_handles_reboot_reset_without_double_counting() {
        let prev = TrafficCounters {
            upload_bytes: 50_000,
            download_bytes: 200_000,
        };
        let normal = TrafficCounters {
            upload_bytes: 55_000,
            download_bytes: 215_000,
        };
        assert_eq!(
            TrafficCounters::delta_since(prev, normal),
            TrafficCounters {
                upload_bytes: 5_000,
                download_bytes: 15_000,
            }
        );
        // After interface/router reset, current counter restarts below previous value.
        let after_reset = TrafficCounters {
            upload_bytes: 1_200,
            download_bytes: 4_800,
        };
        assert_eq!(TrafficCounters::delta_since(prev, after_reset), after_reset);
    }
}
