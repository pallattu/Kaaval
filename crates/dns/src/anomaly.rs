//! Behavioral DNS anomaly detection (`NK-1045`).
//!
//! Pure, bounded, explicit-clock detector for high-entropy DGA-like domains,
//! DNS tunneling indicators, and sudden NXDOMAIN storms. Signals are recorded
//! as grouped security alerts without blocking normal household traffic.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

use kaaval_policy::security::{SecurityMatch, ThreatCategory};

const WINDOW_SECS: i64 = 60;
const MAX_TRACKED_CLIENTS: usize = 512;
const DGA_MIN_LABEL_LEN: usize = 16;
const DGA_MIN_ENTROPY: f64 = 3.8;
const TUNNEL_MAX_DOMAIN_LEN: usize = 110;
const TUNNEL_MAX_LABEL_LEN: usize = 50;
const TUNNEL_TXT_NULL_THRESHOLD: usize = 10;
const NXDOMAIN_STORM_THRESHOLD: usize = 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsAnomalyKind {
    DgaEntropy,
    Tunneling,
    NxDomainStorm,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsAnomaly {
    pub kind: DnsAnomalyKind,
    pub domain: String,
    pub detail: String,
}

impl DnsAnomaly {
    pub fn into_security_match(self) -> SecurityMatch {
        SecurityMatch {
            domain: self.domain,
            category: ThreatCategory::Botnet,
            source: "dns-anomaly".to_owned(),
            revision: 0,
        }
    }
}

/// Compute Shannon entropy (bits per character) over an ASCII/UTF-8 label.
pub fn shannon_entropy(label: &str) -> f64 {
    if label.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = label.as_bytes();
    for &b in bytes {
        counts[usize::from(b.to_ascii_lowercase())] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count > 0 {
            let p = count as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_local_suffix(domain: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    d == "localhost"
        || d.ends_with(".local")
        || d.ends_with(".home")
        || d.ends_with(".lan")
        || d.ends_with(".internal")
        || d.ends_with(".arpa")
}

#[derive(Default)]
struct ClientAnomalyState {
    txt_null_times: VecDeque<i64>,
    nxdomain_times: VecDeque<i64>,
    last_seen: i64,
}

impl ClientAnomalyState {
    fn prune(&mut self, now_unix: i64) {
        let cutoff = now_unix.saturating_sub(WINDOW_SECS);
        while self.txt_null_times.front().is_some_and(|&t| t < cutoff) {
            self.txt_null_times.pop_front();
        }
        while self.nxdomain_times.front().is_some_and(|&t| t < cutoff) {
            self.nxdomain_times.pop_front();
        }
    }
}

/// Bounded per-client anomaly detector using explicit timestamps.
#[derive(Default)]
pub struct DnsAnomalyDetector {
    clients: BTreeMap<IpAddr, ClientAnomalyState>,
}

impl DnsAnomalyDetector {
    pub fn new() -> Self {
        Self::default()
    }

    fn client_mut(&mut self, ip: IpAddr, now_unix: i64) -> &mut ClientAnomalyState {
        if !self.clients.contains_key(&ip) && self.clients.len() >= MAX_TRACKED_CLIENTS {
            if let Some((&oldest_ip, _)) = self.clients.iter().min_by_key(|(_, st)| st.last_seen) {
                self.clients.remove(&oldest_ip);
            }
        }
        let st = self.clients.entry(ip).or_default();
        st.last_seen = now_unix;
        st.prune(now_unix);
        st
    }

    /// Inspect an incoming DNS query for DGA-like labels or DNS tunneling indicators.
    pub fn inspect_query(
        &mut self,
        now_unix: i64,
        client_ip: IpAddr,
        domain: &str,
        record_type_code: u16,
    ) -> Option<DnsAnomaly> {
        let norm = domain.trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() || is_local_suffix(&norm) {
            return None;
        }

        // Check tunneling: unusually long full name or label, or burst of TXT (16) / NULL (10).
        if norm.len() >= TUNNEL_MAX_DOMAIN_LEN
            || norm.split('.').any(|l| l.len() >= TUNNEL_MAX_LABEL_LEN)
        {
            return Some(DnsAnomaly {
                kind: DnsAnomalyKind::Tunneling,
                domain: norm,
                detail: "Unusually long domain or label consistent with DNS tunneling.".to_owned(),
            });
        }
        if matches!(record_type_code, 10 | 16) {
            let st = self.client_mut(client_ip, now_unix);
            st.txt_null_times.push_back(now_unix);
            if st.txt_null_times.len() >= TUNNEL_TXT_NULL_THRESHOLD {
                st.txt_null_times.clear();
                return Some(DnsAnomaly {
                    kind: DnsAnomalyKind::Tunneling,
                    domain: norm,
                    detail: "Repeated TXT/NULL queries within 60s.".to_owned(),
                });
            }
        }

        // Check DGA-like high-entropy alphanumeric label.
        for label in norm.split('.') {
            if label.len() >= DGA_MIN_LABEL_LEN {
                let has_alpha = label.bytes().any(|b| b.is_ascii_alphabetic());
                let has_digit = label.bytes().any(|b| b.is_ascii_digit());
                if has_alpha && has_digit && shannon_entropy(label) >= DGA_MIN_ENTROPY {
                    return Some(DnsAnomaly {
                        kind: DnsAnomalyKind::DgaEntropy,
                        domain: norm,
                        detail: "High-entropy domain label consistent with DGA activity."
                            .to_owned(),
                    });
                }
            }
        }
        None
    }

    /// Record an upstream NXDOMAIN reply and alert on sudden bursts.
    pub fn record_nxdomain(
        &mut self,
        now_unix: i64,
        client_ip: IpAddr,
        domain: &str,
    ) -> Option<DnsAnomaly> {
        let norm = domain.trim_end_matches('.').to_ascii_lowercase();
        let st = self.client_mut(client_ip, now_unix);
        st.nxdomain_times.push_back(now_unix);
        if st.nxdomain_times.len() >= NXDOMAIN_STORM_THRESHOLD {
            st.nxdomain_times.clear();
            return Some(DnsAnomaly {
                kind: DnsAnomalyKind::NxDomainStorm,
                domain: norm,
                detail: "Sudden burst of NXDOMAIN responses within 60s.".to_owned(),
            });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn detects_dga_tunneling_and_nxdomain_storm_without_flagging_normal_traffic() {
        let mut det = DnsAnomalyDetector::new();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

        assert!(det.inspect_query(100, ip, "www.example.com", 1).is_none());
        assert!(det
            .inspect_query(100, ip, "a9f3k2m8x4q7p1z6w5b0.example.com", 1)
            .is_some_and(|a| a.kind == DnsAnomalyKind::DgaEntropy));

        // Long label triggers tunneling indicator.
        let long_name = format!("{}.example.com", "a".repeat(52));
        assert!(det
            .inspect_query(101, ip, &long_name, 1)
            .is_some_and(|a| a.kind == DnsAnomalyKind::Tunneling));

        // 10 TXT queries in 60s triggers tunneling burst alert.
        for i in 0..9 {
            assert!(det
                .inspect_query(200 + i, ip, "txt.example.com", 16)
                .is_none());
        }
        assert!(det
            .inspect_query(210, ip, "txt.example.com", 16)
            .is_some_and(|a| a.kind == DnsAnomalyKind::Tunneling));

        // 20 NXDOMAINs in 60s triggers storm alert; 19 does not.
        for i in 0..19 {
            assert!(det
                .record_nxdomain(300 + i, ip, "missing.example")
                .is_none());
        }
        assert!(det
            .record_nxdomain(320, ip, "missing.example")
            .is_some_and(|a| a.kind == DnsAnomalyKind::NxDomainStorm));
    }
}
