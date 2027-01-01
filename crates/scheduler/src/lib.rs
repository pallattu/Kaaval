//! Resolve local access windows and temporary overrides using an explicit clock.

use std::fmt;

use kaaval_core::{Action, ProfileId};

/// Notice displayed before applying a pause in DNS-only mode.
pub const DNS_PAUSE_EXPLANATION: &str =
    "In DNS mode, pausing stops new domain lookups. Cached answers and already-open streams may continue until they expire or reconnect.";

/// Days of the week for schedule matching.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    /// Return the previous day of the week (used for overnight windows after midnight).
    pub fn previous(self) -> Self {
        match self {
            Self::Mon => Self::Sun,
            Self::Tue => Self::Mon,
            Self::Wed => Self::Tue,
            Self::Thu => Self::Wed,
            Self::Fri => Self::Thu,
            Self::Sat => Self::Fri,
            Self::Sun => Self::Sat,
        }
    }

    pub fn is_weekday(self) -> bool {
        !matches!(self, Self::Sat | Self::Sun)
    }

    pub fn is_weekend(self) -> bool {
        matches!(self, Self::Sat | Self::Sun)
    }
}

/// Set of local days on which a time window starts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DaySet {
    Daily,
    Weekdays,
    Weekends,
    Custom(Vec<Weekday>),
}

impl DaySet {
    pub fn matches(&self, day: Weekday) -> bool {
        match self {
            Self::Daily => true,
            Self::Weekdays => day.is_weekday(),
            Self::Weekends => day.is_weekend(),
            Self::Custom(days) => days.contains(&day),
        }
    }
}

/// Explicit local wall-clock instant paired with its UTC timestamp in seconds.
///
/// Using an explicit struct keeps scheduling and DST transitions deterministic in tests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalInstant {
    pub unix_secs: i64,
    pub weekday: Weekday,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    /// UTC offset in seconds (for display and DST boundary verification).
    pub utc_offset_secs: i32,
}

impl LocalInstant {
    pub fn minute_of_day(&self) -> u16 {
        u16::from(self.hour) * 60 + u16::from(self.minute)
    }
}

/// Explicit clock abstraction for evaluating schedules and expiring overrides.
pub trait TimeSource {
    fn now(&self) -> LocalInstant;
}

/// Time window expressed in local minutes since midnight (`0..1440`).
///
/// Supports same-day ranges (`start < end`, e.g. `08:00..17:00`) and overnight
/// ranges (`start > end`, e.g. `22:00..07:00`). Equal `start` and `end` is invalid.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimeWindow {
    pub days: DaySet,
    pub start_minute: u16,
    pub end_minute: u16,
}

impl TimeWindow {
    pub fn new(
        days: DaySet,
        start_hour: u8,
        start_min: u8,
        end_hour: u8,
        end_min: u8,
    ) -> Option<Self> {
        if start_hour > 23 || end_hour > 23 || start_min > 59 || end_min > 59 {
            return None;
        }
        let start_minute = u16::from(start_hour) * 60 + u16::from(start_min);
        let end_minute = u16::from(end_hour) * 60 + u16::from(end_min);
        if start_minute == end_minute {
            return None;
        }
        Some(Self {
            days,
            start_minute,
            end_minute,
        })
    }

    pub fn is_overnight(&self) -> bool {
        self.start_minute > self.end_minute
    }

    /// Evaluate whether `instant` falls inside this local access window.
    pub fn is_active(&self, instant: &LocalInstant) -> bool {
        let now_min = instant.minute_of_day();
        if self.start_minute < self.end_minute {
            self.days.matches(instant.weekday)
                && now_min >= self.start_minute
                && now_min < self.end_minute
        } else {
            // Overnight: either >= start on a matching day, or < end when yesterday matched.
            (self.days.matches(instant.weekday) && now_min >= self.start_minute)
                || (self.days.matches(instant.weekday.previous()) && now_min < self.end_minute)
        }
    }
}

/// Recurring schedule rule bound to a household profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduleRule {
    pub id: String,
    pub profile_id: ProfileId,
    pub action: Action,
    pub window: TimeWindow,
}

/// Time-limited manual pause or temporary exception with explicit expiry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TemporaryOverride {
    pub id: String,
    pub profile_id: ProfileId,
    pub action: Action,
    pub expires_at_unix: i64,
    pub note: Option<String>,
}

impl TemporaryOverride {
    /// Whether this override is still active at `unix_secs`.
    pub fn is_active(&self, unix_secs: i64) -> bool {
        unix_secs < self.expires_at_unix
    }

    /// Remaining lifetime in seconds (0 when expired).
    pub fn remaining_secs(&self, unix_secs: i64) -> u64 {
        self.expires_at_unix.saturating_sub(unix_secs).max(0) as u64
    }

    /// Human-readable remaining time for phone and desktop dashboards.
    pub fn remaining_display(&self, unix_secs: i64) -> String {
        let secs = self.remaining_secs(unix_secs);
        if secs == 0 {
            return "expired".to_owned();
        }
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        let rem_secs = secs % 60;
        if hours > 0 {
            format!("{hours}h {mins}m remaining")
        } else if mins > 0 {
            format!("{mins}m {rem_secs}s remaining")
        } else {
            format!("{rem_secs}s remaining")
        }
    }
}

/// Winning time-based decision before domain-level rules are evaluated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScheduleDecision {
    Override {
        id: String,
        action: Action,
        expires_at_unix: i64,
        explanation: String,
    },
    Schedule {
        id: String,
        action: Action,
    },
}

impl fmt::Display for ScheduleDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Override { id, action, .. } => write!(f, "override '{id}' ({action})"),
            Self::Schedule { id, action } => write!(f, "schedule '{id}' ({action})"),
        }
    }
}

/// Evaluate overrides and schedule rules for `profile_id` at `instant`.
///
/// Precedence matches `specs/architecture.md`:
/// 1. Most recently expiring unexpired temporary override (pause/resume/exception)
/// 2. Active recurring schedule rule for this profile
/// 3. `None` (caller proceeds to profile and household domain rules)
pub fn evaluate_schedule(
    profile_id: &ProfileId,
    instant: &LocalInstant,
    overrides: &[TemporaryOverride],
    schedules: &[ScheduleRule],
) -> Option<ScheduleDecision> {
    if let Some(ov) = overrides
        .iter()
        .filter(|o| &o.profile_id == profile_id && o.is_active(instant.unix_secs))
        .max_by_key(|o| o.expires_at_unix)
    {
        return Some(ScheduleDecision::Override {
            id: ov.id.clone(),
            action: ov.action,
            expires_at_unix: ov.expires_at_unix,
            explanation: if ov.action == Action::Block {
                DNS_PAUSE_EXPLANATION.to_owned()
            } else {
                "Temporary exception active.".to_owned()
            },
        });
    }

    schedules
        .iter()
        .find(|s| &s.profile_id == profile_id && s.window.is_active(instant))
        .map(|s| ScheduleDecision::Schedule {
            id: s.id.clone(),
            action: s.action,
        })
}

/// Convert a UTC Unix timestamp plus fixed UTC offset into a [`LocalInstant`].
///
/// Day-of-week math uses Howard Hinnant's Euclidean epoch calculation (`1970-01-01` = Thursday).
pub fn local_instant_with_offset(unix_secs: i64, utc_offset_secs: i32) -> LocalInstant {
    let local_secs = unix_secs + i64::from(utc_offset_secs);
    let days_since_epoch = local_secs.div_euclid(86_400);
    let secs_of_day = local_secs.rem_euclid(86_400);
    // 1970-01-01 was Thursday (index 3 when Mon=0..Sun=6).
    let weekday = match (days_since_epoch + 3).rem_euclid(7) {
        0 => Weekday::Mon,
        1 => Weekday::Tue,
        2 => Weekday::Wed,
        3 => Weekday::Thu,
        4 => Weekday::Fri,
        5 => Weekday::Sat,
        _ => Weekday::Sun,
    };
    LocalInstant {
        unix_secs,
        weekday,
        hour: (secs_of_day / 3600) as u8,
        minute: ((secs_of_day % 3600) / 60) as u8,
        second: (secs_of_day % 60) as u8,
        utc_offset_secs,
    }
}

/// When a time zone changes its clocks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DstRule {
    None,
    Us,
    Eu,
    /// South-east Australia: first Sunday of October to first Sunday of April.
    Au,
}

/// An IANA time zone with its current clock-change rule.
#[derive(Debug, Eq, PartialEq)]
pub struct TimeZone {
    pub name: &'static str,
    pub label: &'static str,
    std_offset_mins: i32,
    rule: DstRule,
}

const fn zone(
    name: &'static str,
    label: &'static str,
    std_offset_mins: i32,
    rule: DstRule,
) -> TimeZone {
    TimeZone {
        name,
        label,
        std_offset_mins,
        rule,
    }
}

/// Time zones a household can choose, from west to east.
pub const TIME_ZONES: &[TimeZone] = &[
    zone("Pacific/Honolulu", "Hawaii", -600, DstRule::None),
    zone("America/Anchorage", "Alaska", -540, DstRule::Us),
    zone("America/Los_Angeles", "US Pacific", -480, DstRule::Us),
    zone("America/Denver", "US Mountain", -420, DstRule::Us),
    zone("America/Phoenix", "Arizona", -420, DstRule::None),
    zone("America/Chicago", "US Central", -360, DstRule::Us),
    zone("America/New_York", "US Eastern", -300, DstRule::Us),
    zone("America/Halifax", "Atlantic Canada", -240, DstRule::Us),
    zone("UTC", "UTC", 0, DstRule::None),
    zone("Europe/London", "United Kingdom", 0, DstRule::Eu),
    zone("Europe/Paris", "Central Europe (Paris)", 60, DstRule::Eu),
    zone("Europe/Berlin", "Central Europe (Berlin)", 60, DstRule::Eu),
    zone("Asia/Dubai", "Gulf", 240, DstRule::None),
    zone("Asia/Kolkata", "India", 330, DstRule::None),
    zone("Asia/Singapore", "Singapore", 480, DstRule::None),
    zone("Australia/Perth", "Western Australia", 480, DstRule::None),
    zone("Australia/Brisbane", "Queensland", 600, DstRule::None),
    zone("Australia/Sydney", "Sydney and Melbourne", 600, DstRule::Au),
];

/// The household's clock: a named time zone, or the fixed UTC offset older versions stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalZone {
    Named(&'static TimeZone),
    Fixed(i32),
}

impl Default for LocalZone {
    fn default() -> Self {
        Self::Fixed(0)
    }
}

impl LocalZone {
    pub fn named(name: &str) -> Option<Self> {
        let name = match name.trim() {
            "Etc/UTC" => "UTC",
            other => other,
        };
        TIME_ZONES.iter().find(|z| z.name == name).map(Self::Named)
    }

    /// The IANA name, or nothing for a fixed offset.
    pub fn name(&self) -> Option<&'static str> {
        match self {
            Self::Named(zone) => Some(zone.name),
            Self::Fixed(_) => None,
        }
    }

    /// Local time at `unix_secs`, with daylight saving applied for that moment.
    pub fn at(&self, unix_secs: i64) -> LocalInstant {
        local_instant_with_offset(unix_secs, self.utc_offset_secs(unix_secs))
    }

    /// Convert local wall-clock seconds (counted as if they were UTC) to a real timestamp.
    pub fn to_unix(&self, local_secs: i64) -> i64 {
        // The offset depends on the answer, so correct the first guess once.
        let guess = local_secs - i64::from(self.utc_offset_secs(local_secs));
        local_secs - i64::from(self.utc_offset_secs(guess))
    }

    pub fn utc_offset_secs(&self, unix_secs: i64) -> i32 {
        let zone = match self {
            Self::Fixed(secs) => return *secs,
            Self::Named(zone) => zone,
        };
        let std_secs = zone.std_offset_mins * 60;
        let (year, _, _) = civil_from_days(unix_secs.div_euclid(86_400));
        // Start of the given day, plus an hour given in local standard time.
        let local = |day: i64, hour: i64| day * 86_400 + hour * 3_600 - i64::from(std_secs);
        let is_dst = match zone.rule {
            DstRule::None => false,
            DstRule::Us => {
                // 2nd Sunday of March 02:00 standard -> 1st Sunday of November 02:00 DST.
                let start = local(nth_sunday_of_month(year, 3, 2), 2);
                let end = local(nth_sunday_of_month(year, 11, 1), 1);
                (start..end).contains(&unix_secs)
            }
            DstRule::Eu => {
                // Last Sunday of March 01:00 UTC -> last Sunday of October 01:00 UTC.
                let start = last_sunday_of_month(year, 3) * 86_400 + 3_600;
                let end = last_sunday_of_month(year, 10) * 86_400 + 3_600;
                (start..end).contains(&unix_secs)
            }
            DstRule::Au => {
                // 1st Sunday of October 02:00 standard -> 1st Sunday of April 02:00 standard.
                let end = local(nth_sunday_of_month(year, 4, 1), 2);
                let start = local(nth_sunday_of_month(year, 10, 1), 2);
                unix_secs < end || unix_secs >= start
            }
        };
        std_secs + if is_dst { 3_600 } else { 0 }
    }
}

/// Convert a UTC Unix timestamp into a [`LocalInstant`] for supported IANA time zones,
/// automatically applying daylight-saving transitions (NK-206).
pub fn local_instant_in_timezone(unix_secs: i64, tz_name: &str) -> Option<LocalInstant> {
    LocalZone::named(tz_name).map(|zone| zone.at(unix_secs))
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

fn nth_sunday_of_month(year: i64, month: u32, nth: i64) -> i64 {
    let first = days_from_civil(year, month, 1);
    // 1970-01-01 was Thursday (dow 4 when Sun=0..Sat=6).
    let dow = (first + 4).rem_euclid(7);
    let offset = (7 - dow).rem_euclid(7);
    first + offset + (nth - 1) * 7
}

fn last_sunday_of_month(year: i64, month: u32) -> i64 {
    // Both March and October have 31 days.
    let last = days_from_civil(year, month, 31);
    let dow = (last + 4).rem_euclid(7);
    last - dow
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid(name: &str) -> ProfileId {
        ProfileId::new(name).unwrap()
    }

    #[test]
    fn validates_and_matches_same_day_and_overnight_windows() {
        assert!(TimeWindow::new(DaySet::Daily, 10, 0, 10, 0).is_none());
        assert!(TimeWindow::new(DaySet::Daily, 24, 0, 10, 0).is_none());

        let bedtime = TimeWindow::new(DaySet::Weekdays, 22, 0, 7, 0).unwrap();
        assert!(bedtime.is_overnight());

        // Friday 22:30 local -> active (weekday night).
        let fri_night = LocalInstant {
            unix_secs: 1,
            weekday: Weekday::Fri,
            hour: 22,
            minute: 30,
            second: 0,
            utc_offset_secs: -6 * 3600,
        };
        assert!(bedtime.is_active(&fri_night));

        // Saturday 06:30 local -> active (yesterday was Friday, a weekday).
        let sat_early = LocalInstant {
            weekday: Weekday::Sat,
            hour: 6,
            minute: 30,
            ..fri_night
        };
        assert!(bedtime.is_active(&sat_early));

        // Saturday 07:00 local -> inactive (exclusive end).
        let sat_seven = LocalInstant {
            hour: 7,
            minute: 0,
            ..sat_early
        };
        assert!(!bedtime.is_active(&sat_seven));

        // Sunday 22:30 local -> inactive (Sunday is weekend, not weekday).
        let sun_night = LocalInstant {
            weekday: Weekday::Sun,
            hour: 22,
            minute: 30,
            ..fri_night
        };
        assert!(!bedtime.is_active(&sun_night));
    }

    #[test]
    fn temporary_override_beats_schedule_and_expires_cleanly() {
        let kids = pid("kids");
        let schedules = vec![ScheduleRule {
            id: "bedtime".to_owned(),
            profile_id: kids.clone(),
            action: Action::Block,
            window: TimeWindow::new(DaySet::Daily, 21, 0, 7, 0).unwrap(),
        }];
        let overrides = vec![TemporaryOverride {
            id: "movie-night".to_owned(),
            profile_id: kids.clone(),
            action: Action::Allow,
            expires_at_unix: 2000,
            note: Some("Weekend movie".to_owned()),
        }];

        let before = LocalInstant {
            unix_secs: 1500,
            weekday: Weekday::Fri,
            hour: 21,
            minute: 30,
            second: 0,
            utc_offset_secs: -6 * 3600,
        };
        assert_eq!(overrides[0].remaining_display(1500), "8m 20s remaining");
        let win = evaluate_schedule(&kids, &before, &overrides, &schedules).unwrap();
        assert!(matches!(
            win,
            ScheduleDecision::Override {
                action: Action::Allow,
                ..
            }
        ));

        // After expiry, schedule rule takes over again.
        let after = LocalInstant {
            unix_secs: 2000,
            ..before
        };
        assert_eq!(overrides[0].remaining_display(2000), "expired");
        let fallback = evaluate_schedule(&kids, &after, &overrides, &schedules).unwrap();
        assert_eq!(
            fallback,
            ScheduleDecision::Schedule {
                id: "bedtime".to_owned(),
                action: Action::Block,
            }
        );

        // Other profile is unaffected.
        let adults = pid("adults");
        assert!(evaluate_schedule(&adults, &before, &overrides, &schedules).is_none());
    }

    #[test]
    fn handles_dst_offset_jump_and_clock_restart_deterministically() {
        let kids = pid("kids");
        let homework = vec![ScheduleRule {
            id: "homework".to_owned(),
            profile_id: kids.clone(),
            action: Action::Block,
            window: TimeWindow::new(DaySet::Daily, 16, 0, 18, 0).unwrap(),
        }];

        // Same UTC instant interpreted across a 1-hour DST spring-forward offset change.
        let utc_ts = 1_710_104_400; // 2024-03-10 21:00:00 UTC (Sunday)
        let cst = local_instant_with_offset(utc_ts, -6 * 3600); // 15:00 CST (before window)
        let cdt = local_instant_with_offset(utc_ts, -5 * 3600); // 16:00 CDT (inside window)
        assert_eq!(cst.hour, 15);
        assert_eq!(cdt.hour, 16);
        assert!(evaluate_schedule(&kids, &cst, &[], &homework).is_none());
        assert!(matches!(
            evaluate_schedule(&kids, &cdt, &[], &homework),
            Some(ScheduleDecision::Schedule { .. })
        ));
    }

    #[test]
    fn pause_override_includes_dns_mode_explanation() {
        let kids = pid("kids");
        let pause = vec![TemporaryOverride {
            id: "pause-now".to_owned(),
            profile_id: kids.clone(),
            action: Action::Block,
            expires_at_unix: 1000,
            note: None,
        }];
        let now = LocalInstant {
            unix_secs: 500,
            weekday: Weekday::Mon,
            hour: 12,
            minute: 0,
            second: 0,
            utc_offset_secs: 0,
        };
        let dec = evaluate_schedule(&kids, &now, &pause, &[]).unwrap();
        match dec {
            ScheduleDecision::Override { explanation, .. } => {
                assert!(explanation.contains("DNS mode"));
                assert!(explanation.contains("open streams"));
            }
            other => panic!("expected override, got {other:?}"),
        }
    }

    #[test]
    fn resolves_us_and_eu_dst_transitions_without_manual_offsets() {
        let kids = pid("kids");
        let bedtime = vec![ScheduleRule {
            id: "bedtime".to_owned(),
            profile_id: kids.clone(),
            action: Action::Block,
            window: TimeWindow::new(DaySet::Daily, 21, 0, 7, 0).unwrap(),
        }];

        // America/Chicago spring-forward 2026-03-08 (2nd Sunday of March, 02:00 CST -> 03:00 CDT).
        // 2026-03-08 07:59:00 UTC = 01:59 CST (offset -21600)
        // 2026-03-08 08:00:00 UTC = 03:00 CDT (offset -18000)
        let before_us = local_instant_in_timezone(1_772_956_740, "America/Chicago").unwrap();
        let after_us = local_instant_in_timezone(1_772_956_800, "America/Chicago").unwrap();
        assert_eq!(before_us.utc_offset_secs, -6 * 3600);
        assert_eq!((before_us.hour, before_us.minute), (1, 59));
        assert_eq!(after_us.utc_offset_secs, -5 * 3600);
        assert_eq!((after_us.hour, after_us.minute), (3, 0));

        // America/Chicago fall-back 2026-11-01 (1st Sunday of November, 02:00 CDT -> 01:00 CST).
        // 2026-11-01 06:59:00 UTC = 01:59 CDT (offset -18000)
        // 2026-11-01 07:00:00 UTC = 01:00 CST (offset -21600)
        let before_fb = local_instant_in_timezone(1_793_516_340, "America/Chicago").unwrap();
        let after_fb = local_instant_in_timezone(1_793_516_400, "America/Chicago").unwrap();
        assert_eq!(before_fb.utc_offset_secs, -5 * 3600);
        assert_eq!((before_fb.hour, before_fb.minute), (1, 59));
        assert_eq!(after_fb.utc_offset_secs, -6 * 3600);
        assert_eq!((after_fb.hour, after_fb.minute), (1, 0));

        // Bedtime stays anchored at 21:00 local time in both winter (CST) and summer (CDT).
        // Winter: 2026-01-15 03:00:00 UTC = 2026-01-14 21:00 CST
        let winter_2100 = local_instant_in_timezone(1_768_446_000, "America/Chicago").unwrap();
        assert_eq!((winter_2100.hour, winter_2100.minute), (21, 0));
        assert!(evaluate_schedule(&kids, &winter_2100, &[], &bedtime).is_some());
        // Summer: 2026-07-15 02:00:00 UTC = 2026-07-14 21:00 CDT
        let summer_2100 = local_instant_in_timezone(1_784_080_800, "America/Chicago").unwrap();
        assert_eq!((summer_2100.hour, summer_2100.minute), (21, 0));
        assert!(evaluate_schedule(&kids, &summer_2100, &[], &bedtime).is_some());

        // Europe/London spring-forward 2026-03-29 01:00 UTC (GMT -> BST).
        let eu_before = local_instant_in_timezone(1_774_745_940, "Europe/London").unwrap();
        let eu_after = local_instant_in_timezone(1_774_746_000, "Europe/London").unwrap();
        assert_eq!(eu_before.utc_offset_secs, 0);
        assert_eq!(eu_after.utc_offset_secs, 3600);
        assert!(local_instant_in_timezone(0, "Invalid/Zone").is_none());
    }

    #[test]
    fn a_bedtime_schedule_follows_the_clock_change() {
        let chicago = LocalZone::named("America/Chicago").unwrap();
        let bedtime = TimeWindow::new(DaySet::Daily, 21, 0, 23, 0).unwrap();
        // 21:30 local time on 15 January and 15 July 2026.
        let (winter, summer) = (1_768_534_200, 1_784_169_000);
        for at in [winter, summer] {
            assert_eq!(chicago.at(at).minute_of_day(), 21 * 60 + 30);
            assert!(bedtime.is_active(&chicago.at(at)));
        }
        // The fixed offset stored by older versions is an hour off in summer.
        assert_eq!(LocalZone::Fixed(-21_600).at(summer).hour, 20);
        for at in [winter, summer] {
            let local = at + i64::from(chicago.utc_offset_secs(at));
            assert_eq!(chicago.to_unix(local), at);
        }
    }

    #[test]
    fn southern_and_half_hour_zones() {
        let sydney = LocalZone::named("Australia/Sydney").unwrap();
        // 5 April 2026 02:00 standard time is 4 April 16:00 UTC; 4 October is 3 October 16:00.
        let (end, start) = (1_775_318_400, 1_791_043_200);
        assert_eq!(sydney.utc_offset_secs(end - 1), 11 * 3_600);
        assert_eq!(sydney.utc_offset_secs(end), 10 * 3_600);
        assert_eq!(sydney.utc_offset_secs(start - 1), 10 * 3_600);
        assert_eq!(sydney.utc_offset_secs(start), 11 * 3_600);
        let india = LocalZone::named("Asia/Kolkata").unwrap();
        assert_eq!(india.utc_offset_secs(end), 19_800);
    }
}
