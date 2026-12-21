//! Local behavioral event correlation (`NK-970`).
//!
//! Pure, explicit-clock correlation using only the Rust standard library (`NK-962`).
//! Distinguishes synthetic ransomware-like rapid mass-renames from routine bulk
//! edits, groups repeat alerts, explains evidence, and always requires explicit
//! authorization before any containment action.

use std::collections::BTreeSet;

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

/// Correlate events into grouped alerts (one alert per actor/window).
pub fn correlate_events(
    events: &[FileEvent],
    thresholds: &BehaviorThresholds,
) -> Vec<BehaviorAlert> {
    let mut actors: std::collections::BTreeMap<&str, Vec<&FileEvent>> =
        std::collections::BTreeMap::new();
    for ev in events {
        actors.entry(ev.actor.as_str()).or_default().push(ev);
    }

    let mut alerts = Vec::new();
    for (actor, mut list) in actors {
        list.sort_by_key(|e| e.timestamp_unix);
        let Some(first_ts) = list.first().map(|e| e.timestamp_unix) else {
            continue;
        };
        let window_start =
            (first_ts / thresholds.window_secs.max(1)) * thresholds.window_secs.max(1);
        let window_end = window_start + thresholds.window_secs.max(1);
        let in_window: Vec<&FileEvent> = list
            .into_iter()
            .filter(|e| e.timestamp_unix >= window_start && e.timestamp_unix < window_end)
            .collect();

        if in_window.len() < thresholds.min_events {
            continue;
        }
        let dirs: BTreeSet<&str> = in_window.iter().map(|e| e.directory.as_str()).collect();
        let renamed_events = in_window
            .iter()
            .filter(|e| e.renamed_to_ext.is_some())
            .count();
        let new_exts: BTreeSet<&str> = in_window
            .iter()
            .filter_map(|e| e.renamed_to_ext.as_deref())
            .collect();

        // Routine bulk edits in a single folder without extension-change bursts do not alert.
        if dirs.len() < thresholds.min_directories || renamed_events < thresholds.min_renamed_events
        {
            continue;
        }

        alerts.push(BehaviorAlert {
            actor: actor.to_owned(),
            window_start_unix: window_start,
            event_count: in_window.len(),
            directories_touched: dirs.len(),
            distinct_new_exts: new_exts.len(),
            evidence: format!(
                "{actor} modified/renamed {} files across {} directories ({} extension changes) within {}s.",
                in_window.len(),
                dirs.len(),
                renamed_events,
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
}
