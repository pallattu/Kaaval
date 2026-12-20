//! Pure, alert-only intrusion correlation (NK-864) and aggregate anomaly detection (NK-865).
//!
//! No packet payloads are recorded and devices are never isolated automatically.

use std::collections::BTreeMap;
use std::net::IpAddr;

/// Denied inbound firewall event summary (no packet contents).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeniedInboundEvent {
    pub source_ip: IpAddr,
    pub dest_port: u16,
    pub timestamp_unix: i64,
}

/// Correlated intrusion alert emitted when denied inbound attempts cross a threshold.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntrusionAlert {
    pub source_ip: IpAddr,
    pub count: u64,
    pub distinct_ports: usize,
    pub confidence: &'static str,
    pub evidence: String,
    pub alert_only: bool,
}

/// Aggregates denied inbound events over a sliding window without packet capture (NK-864).
#[derive(Clone, Debug)]
pub struct IntrusionCorrelator {
    pub threshold: u64,
    pub window_secs: i64,
}

impl IntrusionCorrelator {
    pub fn evaluate(&self, events: &[DeniedInboundEvent], now_unix: i64) -> Vec<IntrusionAlert> {
        let mut by_src: BTreeMap<IpAddr, Vec<u16>> = BTreeMap::new();
        for ev in events {
            if now_unix.saturating_sub(ev.timestamp_unix) <= self.window_secs {
                by_src.entry(ev.source_ip).or_default().push(ev.dest_port);
            }
        }
        let mut alerts = Vec::new();
        for (source_ip, ports) in by_src {
            let count = ports.len() as u64;
            if count < self.threshold {
                continue;
            }
            let distinct: std::collections::BTreeSet<u16> = ports.into_iter().collect();
            let confidence = if distinct.len() >= 5 {
                "High"
            } else {
                "Medium"
            };
            alerts.push(IntrusionAlert {
                source_ip,
                count,
                distinct_ports: distinct.len(),
                confidence,
                evidence: format!(
                    "{count} denied inbound attempts across {} port(s) in {}s (no packet contents stored)",
                    distinct.len(),
                    self.window_secs
                ),
                alert_only: true,
            });
        }
        alerts
    }
}

/// Baseline anomaly observation emitted strictly as an alert (never auto-isolates) (NK-865).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnomalyAlert {
    pub device_id: String,
    pub observed_bytes: u64,
    pub baseline_avg_bytes: u64,
    pub ratio: u64,
    pub explanation: String,
    pub alert_only: bool,
}

/// Per-device aggregate anomaly detector with learning period and firmware-update suppression.
#[derive(Clone, Debug)]
pub struct AnomalyDetector {
    pub min_learning_samples: usize,
    pub sensitivity_multiplier: u64,
    samples: BTreeMap<String, Vec<u64>>,
    suppressed_devices: std::collections::BTreeSet<String>,
}

impl AnomalyDetector {
    pub fn new(min_learning_samples: usize, sensitivity_multiplier: u64) -> Self {
        Self {
            min_learning_samples: min_learning_samples.max(1),
            sensitivity_multiplier: sensitivity_multiplier.max(2),
            samples: BTreeMap::new(),
            suppressed_devices: std::collections::BTreeSet::new(),
        }
    }

    pub fn suppress_device(&mut self, device_id: impl Into<String>) {
        self.suppressed_devices.insert(device_id.into());
    }

    pub fn record_and_check(
        &mut self,
        device_id: &str,
        bytes: u64,
        is_firmware_update: bool,
    ) -> Option<AnomalyAlert> {
        let hist = self.samples.entry(device_id.to_owned()).or_default();
        if hist.len() < self.min_learning_samples {
            hist.push(bytes);
            return None;
        }
        let sum: u64 = hist.iter().copied().sum();
        let avg = sum.checked_div(hist.len() as u64).unwrap_or(0);
        if is_firmware_update || self.suppressed_devices.contains(device_id) {
            return None;
        }
        if avg > 0 && bytes >= avg.saturating_mul(self.sensitivity_multiplier) {
            let ratio = bytes / avg;
            return Some(AnomalyAlert {
                device_id: device_id.to_owned(),
                observed_bytes: bytes,
                baseline_avg_bytes: avg,
                ratio,
                explanation: format!(
                    "Aggregate activity ({bytes} B) is {ratio}x above baseline ({avg} B). Review manually; NetKaaval never isolates a device solely on an anomaly score."
                ),
                alert_only: true,
            });
        }
        hist.push(bytes);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn intrusion_correlator_ignores_ordinary_noise_and_flags_port_scan_alert_only() {
        let corr = IntrusionCorrelator {
            threshold: 5,
            window_secs: 60,
        };
        let scanner = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let noise = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
        let events = vec![
            DeniedInboundEvent {
                source_ip: noise,
                dest_port: 443,
                timestamp_unix: 100,
            },
            DeniedInboundEvent {
                source_ip: scanner,
                dest_port: 22,
                timestamp_unix: 100,
            },
            DeniedInboundEvent {
                source_ip: scanner,
                dest_port: 23,
                timestamp_unix: 105,
            },
            DeniedInboundEvent {
                source_ip: scanner,
                dest_port: 80,
                timestamp_unix: 110,
            },
            DeniedInboundEvent {
                source_ip: scanner,
                dest_port: 443,
                timestamp_unix: 115,
            },
            DeniedInboundEvent {
                source_ip: scanner,
                dest_port: 8080,
                timestamp_unix: 120,
            },
        ];
        let alerts = corr.evaluate(&events, 125);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].source_ip, scanner);
        assert_eq!(alerts[0].confidence, "High");
        assert!(alerts[0].alert_only);
    }

    #[test]
    fn anomaly_detector_learns_suppresses_firmware_and_never_auto_isolates() {
        let mut det = AnomalyDetector::new(3, 5);
        assert!(det.record_and_check("tv", 1_000, false).is_none());
        assert!(det.record_and_check("tv", 1_100, false).is_none());
        assert!(det.record_and_check("tv", 900, false).is_none());

        // Legitimate firmware update suppressed.
        assert!(det.record_and_check("tv", 50_000, true).is_none());

        // Sustained unexplained spike emits alert-only finding.
        let alert = det.record_and_check("tv", 10_000, false).unwrap();
        assert!(alert.alert_only);
        assert!(alert.ratio >= 10);

        // False-positive feedback suppresses future alerts.
        det.suppress_device("tv");
        assert!(det.record_and_check("tv", 20_000, false).is_none());
    }
}
