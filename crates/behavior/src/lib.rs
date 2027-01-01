//! Local behavioral event correlation (`NK-970`).
//!
//! Pure, explicit-clock correlation using only the Rust standard library (`NK-962`).
//! Distinguishes synthetic ransomware-like rapid mass-renames from routine bulk
//! edits, groups repeat alerts, explains evidence, and always requires explicit
//! authorization before any containment action.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEvent {
    pub timestamp_unix: i64,
    pub actor: String,
    pub directory: String,
    pub renamed_to_ext: Option<String>,
    pub modified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehaviorAlert {
    pub actor: String,
    pub window_start_unix: i64,
    pub event_count: usize,
    pub directories_touched: usize,
    pub distinct_new_exts: usize,
    pub evidence: String,
    pub requires_authorization: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehaviorThresholds {
    pub window_secs: i64,
    pub min_events: usize,
    pub min_directories: usize,
    pub min_renamed_events: usize,
}

impl Default for BehaviorThresholds {
    fn default() -> Self {
        Self {
            window_secs: 60,
            min_events: 10,
            min_directories: 2,
            min_renamed_events: 5,
        }
    }
}

/// Correlate events into grouped alerts, at most one per actor.
///
/// The window slides over the events, so a burst is found wherever it starts. The alert
/// describes the busiest window that passes every threshold.
pub fn correlate_events(
    events: &[FileEvent],
    thresholds: &BehaviorThresholds,
) -> Vec<BehaviorAlert> {
    let window_secs = thresholds.window_secs.max(1);
    let mut actors: BTreeMap<&str, Vec<&FileEvent>> = BTreeMap::new();
    for ev in events {
        actors.entry(ev.actor.as_str()).or_default().push(ev);
    }

    let mut alerts = Vec::new();
    for (actor, mut list) in actors {
        list.sort_by_key(|e| e.timestamp_unix);
        let mut dirs: BTreeMap<&str, usize> = BTreeMap::new();
        let mut renamed = 0;
        let mut start = 0;
        let mut busiest: Option<(usize, usize)> = None;
        for (end, ev) in list.iter().enumerate() {
            *dirs.entry(&ev.directory).or_default() += 1;
            renamed += usize::from(ev.renamed_to_ext.is_some());
            while ev.timestamp_unix.saturating_sub(list[start].timestamp_unix) >= window_secs {
                let old = list[start];
                if let Some(count) = dirs.get_mut(old.directory.as_str()) {
                    *count -= 1;
                    if *count == 0 {
                        dirs.remove(old.directory.as_str());
                    }
                }
                renamed -= usize::from(old.renamed_to_ext.is_some());
                start += 1;
            }
            let count = end + 1 - start;
            // Routine bulk edits in a single folder without extension-change bursts do not alert.
            if count >= thresholds.min_events
                && dirs.len() >= thresholds.min_directories
                && renamed >= thresholds.min_renamed_events
                && busiest.is_none_or(|(s, e)| count > e - s)
            {
                busiest = Some((start, end + 1));
            }
        }
        let Some((start, end)) = busiest else {
            continue;
        };

        let window = &list[start..end];
        let dirs: BTreeSet<&str> = window.iter().map(|e| e.directory.as_str()).collect();
        let exts = || window.iter().filter_map(|e| e.renamed_to_ext.as_deref());
        alerts.push(BehaviorAlert {
            actor: actor.to_owned(),
            window_start_unix: window[0].timestamp_unix,
            event_count: window.len(),
            directories_touched: dirs.len(),
            distinct_new_exts: exts().collect::<BTreeSet<_>>().len(),
            evidence: format!(
                "{actor} modified/renamed {} files across {} directories ({} extension changes) within {}s.",
                window.len(),
                dirs.len(),
                exts().count(),
                thresholds.window_secs
            ),
            requires_authorization: true,
        });
    }

    alerts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_synthetic_ransomware_burst_and_requires_authorization() {
        let mut events = Vec::new();
        for i in 0..12 {
            events.push(FileEvent {
                timestamp_unix: 1000 + i,
                actor: "synth-proc".to_owned(),
                directory: if i % 2 == 0 {
                    "/docs".to_owned()
                } else {
                    "/photos".to_owned()
                },
                renamed_to_ext: Some("locked".to_owned()),
                modified: true,
            });
        }
        let alerts = correlate_events(&events, &BehaviorThresholds::default());
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].requires_authorization);
        assert_eq!(alerts[0].directories_touched, 2);
        assert!(alerts[0].evidence.contains("synth-proc"));
    }

    #[test]
    fn ignores_routine_bulk_edits_in_one_directory() {
        let mut events = Vec::new();
        for i in 0..20 {
            events.push(FileEvent {
                timestamp_unix: 2000 + i,
                actor: "formatter".to_owned(),
                directory: "/src".to_owned(),
                renamed_to_ext: None,
                modified: true,
            });
        }
        assert!(correlate_events(&events, &BehaviorThresholds::default()).is_empty());
    }

    #[test]
    fn finds_a_burst_that_crosses_a_minute_or_follows_quiet_activity() {
        let event = |timestamp_unix, i: i64| FileEvent {
            timestamp_unix,
            actor: "synth-proc".to_owned(),
            directory: format!("/d{}", i % 2),
            renamed_to_ext: Some("locked".to_owned()),
            modified: true,
        };
        // One early event, then 12 events from 1_014 to 1_025, across the minute mark at 1_020.
        let mut events = vec![event(100, 0)];
        events.extend((0..12).map(|i| event(1_014 + i, i)));
        let alerts = correlate_events(&events, &BehaviorThresholds::default());
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].event_count, 12);
        assert_eq!(alerts[0].window_start_unix, 1_014);

        // The same events spread over more than one window do not alert.
        let slow: Vec<_> = (0..12).map(|i| event(1_000 + i * 10, i)).collect();
        assert!(correlate_events(&slow, &BehaviorThresholds::default()).is_empty());
    }
}
