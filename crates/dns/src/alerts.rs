//! Bounded, in-memory security alerts with time-window grouping (NK-861, NK-862, NK-863).
//!
//! Alerts are kept strictly local in memory, never written to SQLite, logs, backups,
//! or peer synchronization. Upstream lookup failures are never recorded here.

use std::net::IpAddr;

use netkaaval_core::ProfileId;
use netkaaval_policy::security::{SecurityMatch, ThreatCategory};

/// Default grouping window for repeated attempts (10 minutes).
pub const DEFAULT_ALERT_WINDOW_SECS: i64 = 600;

/// Maximum distinct security alerts retained in memory.
pub const MAX_SECURITY_ALERTS: usize = 256;

/// Incident workflow state for a grouped security alert (NK-867).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AlertStatus {
    New,
    Acknowledged,
    Investigating,
    Closed,
}

impl AlertStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::New => "Needs review",
            Self::Acknowledged => "Acknowledged",
            Self::Investigating => "Investigating",
            Self::Closed => "Closed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "new" | "reopen" => Some(Self::New),
            "ack" | "acknowledged" => Some(Self::Acknowledged),
            "investigating" | "review" => Some(Self::Investigating),
            "closed" | "close" | "release" => Some(Self::Closed),
            _ => None,
        }
    }
}

/// A grouped household security alert for repeated blocked threat attempts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityAlert {
    pub id: u64,
    pub client_ip: IpAddr,
    pub profile_id: Option<ProfileId>,
    pub domain: String,
    pub category: ThreatCategory,
    pub source: String,
    pub revision: u64,
    pub action_taken: String,
    pub recommended_step: &'static str,
    pub count: u64,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
    pub acknowledged: bool,
    pub status: AlertStatus,
}

/// Tailored, honest next-step guidance for each threat category.
pub fn recommended_next_step(category: ThreatCategory) -> &'static str {
    match category {
        ThreatCategory::Malware => {
            "Keep this domain blocked, update software on the device, and run an endpoint malware scan if attempts repeat. A blocked lookup alone does not confirm infection."
        }
        ThreatCategory::Phishing => {
            "Verify whether anyone on this device opened a suspicious link. If credentials were entered, change the password immediately. Note: DNS cannot filter a single malicious page on a shared domain."
        }
        ThreatCategory::Botnet => {
            "Check for outdated firmware or unknown apps on this smart device or computer. Repeated callbacks stay blocked, though a DNS lookup alone does not prove compromise."
        }
        ThreatCategory::MaliciousDomain => {
            "Review which device made the request, keep software updated, and scan if repeated attempts continue. A lookup alone does not confirm infection."
        }
    }
}

/// Bounded in-memory alert store that groups repeated attempts by `(client, domain, category)`.
#[derive(Clone, Debug)]
pub struct SecurityAlertStore {
    next_id: u64,
    window_secs: i64,
    max_alerts: usize,
    alerts: Vec<SecurityAlert>,
}

impl Default for SecurityAlertStore {
    fn default() -> Self {
        Self::new(DEFAULT_ALERT_WINDOW_SECS, MAX_SECURITY_ALERTS)
    }
}

impl SecurityAlertStore {
    pub fn new(window_secs: i64, max_alerts: usize) -> Self {
        Self {
            next_id: 1,
            window_secs: window_secs.max(1),
            max_alerts: max_alerts.max(1),
            alerts: Vec::new(),
        }
    }

    /// Record a blocked security match, grouping into an existing incident when within the window.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        now_unix: i64,
        client_ip: IpAddr,
        profile_id: Option<&ProfileId>,
        sec_match: &SecurityMatch,
        action_taken: impl Into<String>,
    ) -> u64 {
        let action_taken = action_taken.into();
        if let Some(existing) = self.alerts.iter_mut().find(|a| {
            !a.acknowledged
                && a.client_ip == client_ip
                && a.domain == sec_match.domain
                && a.category == sec_match.category
                && now_unix.saturating_sub(a.last_seen_unix) <= self.window_secs
        }) {
            existing.count = existing.count.saturating_add(1);
            existing.last_seen_unix = now_unix.max(existing.last_seen_unix);
            existing.first_seen_unix = now_unix.min(existing.first_seen_unix);
            existing.revision = sec_match.revision;
            existing.source = sec_match.source.clone();
            existing.action_taken = action_taken;
            return existing.id;
        }

        if self.alerts.len() >= self.max_alerts {
            if let Some((idx, _)) = self
                .alerts
                .iter()
                .enumerate()
                .min_by_key(|(_, a)| (a.acknowledged, a.last_seen_unix))
            {
                // Prefer evicting oldest acknowledged first, else oldest overall.
                self.alerts.remove(idx);
            }
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.alerts.push(SecurityAlert {
            id,
            client_ip,
            profile_id: profile_id.cloned(),
            domain: sec_match.domain.clone(),
            category: sec_match.category,
            source: sec_match.source.clone(),
            revision: sec_match.revision,
            action_taken,
            recommended_step: recommended_next_step(sec_match.category),
            count: 1,
            first_seen_unix: now_unix,
            last_seen_unix: now_unix,
            acknowledged: false,
            status: AlertStatus::New,
        });
        id
    }

    /// Acknowledge an alert by ID so subsequent attempts outside cooldown start cleanly.
    pub fn acknowledge(&mut self, id: u64) -> bool {
        self.set_status(id, AlertStatus::Acknowledged)
    }

    /// Update incident workflow state (NK-867: acknowledge, investigate, close, or reopen).
    pub fn set_status(&mut self, id: u64, status: AlertStatus) -> bool {
        if let Some(alert) = self.alerts.iter_mut().find(|a| a.id == id) {
            alert.status = status;
            alert.acknowledged = status != AlertStatus::New;
            return true;
        }
        false
    }

    /// Remove all stored alerts immediately.
    pub fn clear(&mut self) {
        self.alerts.clear();
    }

    /// Return alerts sorted newest `last_seen_unix` first.
    pub fn list(&self) -> Vec<SecurityAlert> {
        let mut out = self.alerts.clone();
        out.sort_by(|a, b| {
            b.last_seen_unix
                .cmp(&a.last_seen_unix)
                .then_with(|| b.id.cmp(&a.id))
        });
        out
    }

    /// Count of unacknowledged alerts (used for dashboard badges).
    pub fn unacknowledged_count(&self) -> usize {
        self.alerts.iter().filter(|a| !a.acknowledged).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn groups_27_callbacks_in_10_minutes_and_opens_new_incident_after_window() {
        let mut store = SecurityAlertStore::new(600, 16);
        let tv_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 68, 99));
        let sec = SecurityMatch {
            domain: "c2.botnet.example".to_owned(),
            category: ThreatCategory::Botnet,
            source: "synthetic-botnet".to_owned(),
            revision: 3,
        };

        // 27 blocked callbacks across 10 minutes (t = 1000 .. 1520, every 20s).
        for i in 0..27 {
            store.record(1_000 + i * 20, tv_ip, None, &sec, "Blocked (NXDOMAIN)");
        }
        let alerts = store.list();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].count, 27);
        assert_eq!(alerts[0].first_seen_unix, 1_000);
        assert_eq!(alerts[0].last_seen_unix, 1_520);
        assert_eq!(alerts[0].category, ThreatCategory::Botnet);
        assert!(alerts[0]
            .recommended_step
            .contains("does not prove compromise"));

        // After the 10-minute window expires (> 1520 + 600), a new incident opens.
        store.record(2_200, tv_ip, None, &sec, "Blocked (NXDOMAIN)");
        assert_eq!(store.list().len(), 2);

        // Acknowledging the latest alert allows a subsequent attempt to open a new alert.
        let latest_id = store.list()[0].id;
        assert!(store.acknowledge(latest_id));
        assert_eq!(store.unacknowledged_count(), 1);
        store.record(2_210, tv_ip, None, &sec, "Blocked (NXDOMAIN)");
        assert_eq!(store.list().len(), 3);

        // NK-867: Incident workflow transitions (investigate -> close -> reopen on recurrence).
        let id = store.list()[0].id;
        assert!(store.set_status(id, AlertStatus::Investigating));
        assert_eq!(
            store.list().iter().find(|a| a.id == id).unwrap().status,
            AlertStatus::Investigating
        );
        assert!(store.set_status(id, AlertStatus::Closed));
        store.record(2_220, tv_ip, None, &sec, "Blocked (NXDOMAIN)");
        assert_eq!(store.list().len(), 4);
        assert_eq!(store.list()[0].status, AlertStatus::New);
    }
}
