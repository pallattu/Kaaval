//! Pure explicit-clock scheduled scan planner (`NK-951`).
//!
//! Tracks recurring scan intervals, missed runs after sleep, battery/resource
//! pause gates, and the next visible run time without touching DNS or spawning timers.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSchedule {
    pub enabled: bool,
    pub interval_secs: i64,
    pub last_run_unix: Option<i64>,
    pub pause_on_battery: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleDecision {
    Disabled,
    DeferredBattery,
    RunNow { missed_after_sleep: bool },
    WaitUntil { next_run_unix: i64 },
}

impl ScanSchedule {
    pub fn evaluate(&self, now_unix: i64, on_battery: bool) -> ScheduleDecision {
        if !self.enabled {
            return ScheduleDecision::Disabled;
        }
        if self.pause_on_battery && on_battery {
            return ScheduleDecision::DeferredBattery;
        }
        let interval = self.interval_secs.max(60);
        let Some(last) = self.last_run_unix else {
            return ScheduleDecision::RunNow {
                missed_after_sleep: false,
            };
        };
        let due_at = last.saturating_add(interval);
        if now_unix >= due_at {
            // Missed run if clock jumped past more than one full interval (e.g., laptop slept).
            let missed_after_sleep = now_unix.saturating_sub(due_at) >= interval;
            ScheduleDecision::RunNow { missed_after_sleep }
        } else {
            ScheduleDecision::WaitUntil {
                next_run_unix: due_at,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_intervals_sleep_missed_runs_and_battery_gate() {
        let sched = ScanSchedule {
            enabled: true,
            interval_secs: 3600,
            last_run_unix: Some(1_000),
            pause_on_battery: true,
        };
        assert_eq!(
            sched.evaluate(2_000, false),
            ScheduleDecision::WaitUntil {
                next_run_unix: 4_600
            }
        );
        assert_eq!(
            sched.evaluate(5_000, true),
            ScheduleDecision::DeferredBattery
        );
        assert_eq!(
            sched.evaluate(5_000, false),
            ScheduleDecision::RunNow {
                missed_after_sleep: false
            }
        );
        assert_eq!(
            sched.evaluate(9_000, false),
            ScheduleDecision::RunNow {
                missed_after_sleep: true
            }
        );
    }
}
