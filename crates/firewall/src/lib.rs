//! Translate access decisions to platform-specific enforcement. Keep privileges isolated.
//!
//! This crate generates and validates `nftables` rulesets purely in memory.
//! Applying rules requires a separate privileged Linux adapter.

pub mod budgets;
pub mod detection;
pub mod gateway;
pub mod iot_lock;
pub mod policies;
pub mod usage;
pub mod wireguard;

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

/// Dedicated nftables table owned exclusively by Kaaval so unrelated host rules stay intact.
pub const NFT_TABLE_NAME: &str = "kaaval";

/// Desired internet-pause state for routed LAN clients.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PauseRuleset {
    pub wan_interface: String,
    pub lan_interface: String,
    pub paused_ipv4: BTreeSet<std::net::Ipv4Addr>,
    pub paused_ipv6: BTreeSet<std::net::Ipv6Addr>,
}

impl PauseRuleset {
    pub fn new(wan_interface: impl Into<String>, lan_interface: impl Into<String>) -> Self {
        Self {
            wan_interface: wan_interface.into(),
            lan_interface: lan_interface.into(),
            paused_ipv4: BTreeSet::new(),
            paused_ipv6: BTreeSet::new(),
        }
    }

    pub fn pause_ip(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(v4) => {
                self.paused_ipv4.insert(v4);
            }
            IpAddr::V6(v6) => {
                self.paused_ipv6.insert(v6);
            }
        }
    }

    pub fn resume_ip(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(v4) => {
                self.paused_ipv4.remove(&v4);
            }
            IpAddr::V6(v6) => {
                self.paused_ipv6.remove(&v6);
            }
        }
    }

    /// Validate interface names (prevents nftables script injection) before rendering.
    pub fn validate(&self) -> Result<(), FirewallError> {
        validate_iface(&self.wan_interface)?;
        validate_iface(&self.lan_interface)?;
        if self.wan_interface == self.lan_interface {
            return Err(FirewallError::InvalidInterface(
                "WAN and LAN interfaces must be distinct".to_owned(),
            ));
        }
        Ok(())
    }

    /// Render an atomic `inet kaaval` nftables script for preview or `nft --check`.
    ///
    /// Rules only drop **forwarded** traffic from `lan_interface` to `wan_interface`,
    /// preserving local LAN administration (`input` chain is untouched).
    pub fn render_nft_script(&self) -> Result<String, FirewallError> {
        self.validate()?;
        let mut out = String::new();
        out.push_str(&format!("table inet {NFT_TABLE_NAME} {{\n"));
        out.push_str("    set paused_v4 {\n        type ipv4_addr\n");
        if !self.paused_ipv4.is_empty() {
            let elems: Vec<String> = self.paused_ipv4.iter().map(ToString::to_string).collect();
            out.push_str(&format!("        elements = {{ {} }}\n", elems.join(", ")));
        }
        out.push_str("    }\n");
        out.push_str("    set paused_v6 {\n        type ipv6_addr\n");
        if !self.paused_ipv6.is_empty() {
            let elems: Vec<String> = self.paused_ipv6.iter().map(ToString::to_string).collect();
            out.push_str(&format!("        elements = {{ {} }}\n", elems.join(", ")));
        }
        out.push_str("    }\n");
        out.push_str("    chain forward {\n");
        out.push_str("        type filter hook forward priority filter; policy accept;\n");
        out.push_str(&format!(
            "        iifname \"{}\" oifname \"{}\" ip saddr @paused_v4 drop\n",
            self.lan_interface, self.wan_interface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" oifname \"{}\" ip6 saddr @paused_v6 drop\n",
            self.lan_interface, self.wan_interface
        ));
        out.push_str("    }\n");
        out.push_str("}\n");
        Ok(out)
    }
}

/// Pure transactional preview/apply/revert controller for firewall adapters.
#[derive(Clone, Debug)]
pub struct FirewallTransaction {
    active: PauseRuleset,
    previous: Option<PauseRuleset>,
}

impl FirewallTransaction {
    pub fn new(initial: PauseRuleset) -> Result<Self, FirewallError> {
        initial.validate()?;
        Ok(Self {
            active: initial,
            previous: None,
        })
    }

    pub fn active(&self) -> &PauseRuleset {
        &self.active
    }

    /// Validate and stage a replacement ruleset, keeping the previous one for rollback.
    pub fn apply_with_health_check<F>(
        &mut self,
        next: PauseRuleset,
        health_check: F,
    ) -> Result<String, FirewallError>
    where
        F: FnOnce(&str) -> bool,
    {
        let script = next.render_nft_script()?;
        let old = self.active.clone();
        self.previous = Some(old.clone());
        self.active = next;
        if !health_check(&script) {
            self.active = old;
            return Err(FirewallError::HealthCheckFailed);
        }
        Ok(script)
    }

    /// Explicitly revert to the previous known-good ruleset.
    pub fn rollback(&mut self) -> bool {
        if let Some(prev) = self.previous.take() {
            self.active = prev;
            return true;
        }
        false
    }
}

/// Errors produced by firewall ruleset validation or health-checked updates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FirewallError {
    InvalidInterface(String),
    InvalidPort(u16),
    ExecutorFailed(String),
    HealthCheckFailed,
    /// The previous rules could not be restored, so the active rules are unknown.
    RecoveryFailed(String),
    /// Saved state could not be read. `line` counts from 1.
    CorruptState {
        line: usize,
    },
    /// State could not be read from or written to disk.
    StateFile(String),
}

impl fmt::Display for FirewallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInterface(msg) => write!(f, "invalid network interface: {msg}"),
            Self::InvalidPort(port) => write!(f, "invalid port: {port}"),
            Self::ExecutorFailed(msg) => write!(f, "nftables command failed: {msg}"),
            Self::HealthCheckFailed => {
                f.write_str("post-change health check failed; previous ruleset restored")
            }
            Self::RecoveryFailed(msg) => write!(
                f,
                "restoring the previous firewall rules failed, so the active rules are unknown: {msg}"
            ),
            Self::CorruptState { line } => {
                write!(f, "saved firewall state is damaged at line {line}")
            }
            Self::StateFile(msg) => write!(f, "firewall state file: {msg}"),
        }
    }
}

impl std::error::Error for FirewallError {}

pub(crate) fn validate_iface(name: &str) -> Result<(), FirewallError> {
    if name.is_empty() || name.len() > 15 {
        return Err(FirewallError::InvalidInterface(format!(
            "'{name}' must be 1 to 15 characters"
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(FirewallError::InvalidInterface(format!(
            "'{name}' contains disallowed characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn renders_atomic_ipv4_and_ipv6_table_preserving_local_input() {
        let mut set = PauseRuleset::new("eth0", "eth1");
        set.pause_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
        set.pause_ip(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10,
        )));
        let script = set.render_nft_script().unwrap();
        assert!(script.contains("table inet kaaval"));
        assert!(script.contains("192.0.2.10"));
        assert!(script.contains("2001:db8::10"));
        assert!(script.contains("hook forward"));
        assert!(!script.contains("hook input"));
        assert!(!script.contains("flush ruleset"));

        set.resume_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
        let resumed = set.render_nft_script().unwrap();
        assert!(!resumed.contains("192.0.2.10"));
    }

    #[test]
    fn rejects_injection_characters_and_rolls_back_on_failed_health_check() {
        let bad = PauseRuleset::new("eth0; drop", "eth1");
        assert!(matches!(
            bad.render_nft_script(),
            Err(FirewallError::InvalidInterface(_))
        ));

        let same = PauseRuleset::new("eth0", "eth0");
        assert!(matches!(
            same.render_nft_script(),
            Err(FirewallError::InvalidInterface(_))
        ));

        let initial = PauseRuleset::new("eth0", "eth1");
        let mut tx = FirewallTransaction::new(initial).unwrap();
        let mut next = PauseRuleset::new("eth0", "eth1");
        next.pause_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)));

        let err = tx.apply_with_health_check(next.clone(), |_| false);
        assert_eq!(err, Err(FirewallError::HealthCheckFailed));
        assert!(tx.active().paused_ipv4.is_empty());

        assert!(tx.apply_with_health_check(next, |_| true).is_ok());
        assert_eq!(tx.active().paused_ipv4.len(), 1);
        assert!(tx.rollback());
        assert!(tx.active().paused_ipv4.is_empty());
    }
}
