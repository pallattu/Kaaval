//! Pure daily internet-time budgets and bandwidth limit policies (`NK-403`, `NK-405`, `NK-406`).
//!
//! Uses explicit clocks so budget resets, temporary extensions, and cutoffs
//! are deterministic and testable without modifying host networking.

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DailyBudget {
    pub limit_secs: u64,
    pub used_secs: u64,
    pub extension_secs: u64,
    pub day_key: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BudgetDecision {
    Allowed { remaining_secs: u64 },
    Exhausted,
}

impl DailyBudget {
    pub fn new(limit_secs: u64, day_key: u64) -> Self {
        Self {
            limit_secs,
            used_secs: 0,
            extension_secs: 0,
            day_key,
        }
    }

    pub fn roll_day_if_needed(&mut self, current_day_key: u64) {
        if current_day_key != self.day_key {
            self.day_key = current_day_key;
            self.used_secs = 0;
            self.extension_secs = 0;
        }
    }

    pub fn grant_extension(&mut self, extra_secs: u64) {
        self.extension_secs = self.extension_secs.saturating_add(extra_secs);
    }

    pub fn consume(&mut self, elapsed_secs: u64, current_day_key: u64) -> BudgetDecision {
        self.roll_day_if_needed(current_day_key);
        self.used_secs = self.used_secs.saturating_add(elapsed_secs);
        self.evaluate(current_day_key)
    }

    pub fn evaluate(&mut self, current_day_key: u64) -> BudgetDecision {
        self.roll_day_if_needed(current_day_key);
        let total = self.limit_secs.saturating_add(self.extension_secs);
        if self.used_secs >= total {
            BudgetDecision::Exhausted
        } else {
            BudgetDecision::Allowed {
                remaining_secs: total - self.used_secs,
            }
        }
    }
}

/// Validated bandwidth cap (in kbps) for gateway shaping adapters (`NK-406`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BandwidthLimit {
    pub down_kbps: u32,
    pub up_kbps: u32,
}

impl BandwidthLimit {
    pub fn new(down_kbps: u32, up_kbps: u32) -> Result<Self, &'static str> {
        if down_kbps == 0 || up_kbps == 0 {
            return Err("bandwidth limits must be positive");
        }
        if down_kbps > 10_000_000 || up_kbps > 10_000_000 {
            return Err("bandwidth limit exceeds 10 Gbps ceiling");
        }
        Ok(Self { down_kbps, up_kbps })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_daily_budget_extension_and_midnight_reset() {
        let mut b = DailyBudget::new(3_600, 100);
        assert_eq!(
            b.consume(3_000, 100),
            BudgetDecision::Allowed {
                remaining_secs: 600
            }
        );
        assert_eq!(b.consume(700, 100), BudgetDecision::Exhausted);
        b.grant_extension(1_800);
        assert_eq!(
            b.evaluate(100),
            BudgetDecision::Allowed {
                remaining_secs: 1_700
            }
        );
        // Next day resets used and temporary extensions cleanly.
        assert_eq!(
            b.evaluate(101),
            BudgetDecision::Allowed {
                remaining_secs: 3_600
            }
        );
    }

    #[test]
    fn validates_bandwidth_limit_bounds() {
        assert!(BandwidthLimit::new(0, 5_000).is_err());
        assert!(BandwidthLimit::new(50_000, 0).is_err());
        assert!(BandwidthLimit::new(20_000_000, 1_000).is_err());
        assert!(BandwidthLimit::new(100_000, 20_000).is_ok());
    }
}
