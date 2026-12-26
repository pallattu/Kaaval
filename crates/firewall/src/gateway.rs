//! Linux `nftables` gateway enforcement controller (`NK-1051`).
//!
//! Renders an atomic, scoped `inet kaaval_gateway` table supporting:
//! - Transparent LAN DNS interception (UDP/TCP port 53 redirected to Kaaval,
//!   exempting Kaaval's own LAN address so upstream queries never loop).
//! - Optional outbound DoT (TCP/UDP port 853) blocking from LAN to WAN.
//! - Expiring per-device L3/L4 quarantine sets evaluated against an explicit clock.
//!
//! Never emits `flush ruleset` and never touches the `input` chain so local
//! administration remains reachable. Automated tests use a mock `NftExecutor`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{validate_iface, FirewallError};

/// Dedicated nftables table for gateway enforcement (separate from unrelated host rules).
pub const NFT_GATEWAY_TABLE: &str = "kaaval_gateway";

/// One quarantined LAN client with an optional Unix expiration timestamp.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuarantinedDevice {
    pub ip: IpAddr,
    pub expires_at_unix: Option<u64>,
}

/// Desired Linux gateway enforcement policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayEnforcementPolicy {
    pub wan_interface: String,
    pub lan_interface: String,
    /// Kaaval host IPv4 address exempted from transparent DNS redirection.
    pub kaaval_lan_ipv4: Option<Ipv4Addr>,
    /// Kaaval host IPv6 address exempted from transparent DNS redirection.
    pub kaaval_lan_ipv6: Option<Ipv6Addr>,
    /// Redirect LAN UDP/TCP port 53 queries to this local resolver port.
    pub redirect_lan_dns_to_port: Option<u16>,
    /// Drop forwarded LAN->WAN TCP and UDP port 853 to block opportunistic DoT bypass.
    pub block_external_dot_853: bool,
    /// Active or expiring per-device quarantine entries.
    pub quarantined: Vec<QuarantinedDevice>,
}

impl GatewayEnforcementPolicy {
    pub fn validate(&self) -> Result<(), FirewallError> {
        validate_iface(&self.wan_interface)?;
        validate_iface(&self.lan_interface)?;
        if self.wan_interface == self.lan_interface {
            return Err(FirewallError::InvalidInterface(
                "WAN and LAN interfaces must be distinct".to_owned(),
            ));
        }
        if let Some(port) = self.redirect_lan_dns_to_port {
            if port == 0 {
                return Err(FirewallError::InvalidPort(port));
            }
        }
        Ok(())
    }

    /// Render a scoped, atomic `inet kaaval_gateway` script at `now_unix`.
    pub fn render_nft_script(&self, now_unix: u64) -> Result<String, FirewallError> {
        self.validate()?;

        let mut q_v4 = BTreeSet::new();
        let mut q_v6 = BTreeSet::new();
        for entry in &self.quarantined {
            let active = entry.expires_at_unix.is_none_or(|exp| exp > now_unix);
            if !active {
                continue;
            }
            match entry.ip {
                IpAddr::V4(v4) => {
                    q_v4.insert(v4);
                }
                IpAddr::V6(v6) => {
                    q_v6.insert(v6);
                }
            }
        }

        let mut out = String::new();
        out.push_str(&format!("add table inet {NFT_GATEWAY_TABLE}\n"));
        out.push_str(&format!("flush table inet {NFT_GATEWAY_TABLE}\n"));
        out.push_str(&format!("table inet {NFT_GATEWAY_TABLE} {{\n"));

        out.push_str("    set quarantine_v4 {\n        type ipv4_addr\n");
        if !q_v4.is_empty() {
            let elems: Vec<String> = q_v4.iter().map(ToString::to_string).collect();
            out.push_str(&format!("        elements = {{ {} }}\n", elems.join(", ")));
        }
        out.push_str("    }\n");

        out.push_str("    set quarantine_v6 {\n        type ipv6_addr\n");
        if !q_v6.is_empty() {
            let elems: Vec<String> = q_v6.iter().map(ToString::to_string).collect();
            out.push_str(&format!("        elements = {{ {} }}\n", elems.join(", ")));
        }
        out.push_str("    }\n");

        if let Some(port) = self.redirect_lan_dns_to_port {
            out.push_str("    chain prerouting {\n");
            out.push_str("        type nat hook prerouting priority dstnat; policy accept;\n");
            if let Some(self_v4) = self.kaaval_lan_ipv4 {
                out.push_str(&format!(
                    "        iifname \"{}\" ip saddr != {self_v4} udp dport 53 redirect to :{port}\n",
                    self.lan_interface
                ));
                out.push_str(&format!(
                    "        iifname \"{}\" ip saddr != {self_v4} tcp dport 53 redirect to :{port}\n",
                    self.lan_interface
                ));
            } else {
                out.push_str(&format!(
                    "        iifname \"{}\" meta nfproto ipv4 udp dport 53 redirect to :{port}\n",
                    self.lan_interface
                ));
                out.push_str(&format!(
                    "        iifname \"{}\" meta nfproto ipv4 tcp dport 53 redirect to :{port}\n",
                    self.lan_interface
                ));
            }
            if let Some(self_v6) = self.kaaval_lan_ipv6 {
                out.push_str(&format!(
                    "        iifname \"{}\" ip6 saddr != {self_v6} udp dport 53 redirect to :{port}\n",
                    self.lan_interface
                ));
                out.push_str(&format!(
                    "        iifname \"{}\" ip6 saddr != {self_v6} tcp dport 53 redirect to :{port}\n",
                    self.lan_interface
                ));
            } else {
                out.push_str(&format!(
                    "        iifname \"{}\" meta nfproto ipv6 udp dport 53 redirect to :{port}\n",
                    self.lan_interface
                ));
                out.push_str(&format!(
                    "        iifname \"{}\" meta nfproto ipv6 tcp dport 53 redirect to :{port}\n",
                    self.lan_interface
                ));
            }
            out.push_str("    }\n");
        }

        out.push_str("    chain forward {\n");
        out.push_str("        type filter hook forward priority filter; policy accept;\n");
        out.push_str(&format!(
            "        iifname \"{}\" oifname \"{}\" ip saddr @quarantine_v4 drop\n",
            self.lan_interface, self.wan_interface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" oifname \"{}\" ip6 saddr @quarantine_v6 drop\n",
            self.lan_interface, self.wan_interface
        ));
        if self.block_external_dot_853 {
            out.push_str(&format!(
                "        iifname \"{}\" oifname \"{}\" tcp dport 853 drop\n",
                self.lan_interface, self.wan_interface
            ));
            out.push_str(&format!(
                "        iifname \"{}\" oifname \"{}\" udp dport 853 drop\n",
                self.lan_interface, self.wan_interface
            ));
        }
        out.push_str("    }\n");
        out.push_str("}\n");
        Ok(out)
    }
}

/// Abstract executor for syntax validation and atomic application of `nftables` scripts.
pub trait NftExecutor {
    fn check_ruleset(&self, script: &str) -> Result<(), FirewallError>;
    fn apply_ruleset(&self, script: &str) -> Result<(), FirewallError>;
}

/// Transactional gateway controller with automatic rollback on failed health checks.
pub struct GatewayController<E: NftExecutor> {
    executor: E,
    active_script: Option<String>,
    active_policy: Option<GatewayEnforcementPolicy>,
}

impl<E: NftExecutor> GatewayController<E> {
    pub fn new(executor: E) -> Self {
        Self {
            executor,
            active_script: None,
            active_policy: None,
        }
    }

    pub fn active_policy(&self) -> Option<&GatewayEnforcementPolicy> {
        self.active_policy.as_ref()
    }

    pub fn active_script(&self) -> Option<&str> {
        self.active_script.as_deref()
    }

    /// Validate, apply, and verify a gateway ruleset; rolls back automatically on failure.
    pub fn apply_with_health_check<F>(
        &mut self,
        policy: GatewayEnforcementPolicy,
        now_unix: u64,
        health_check: F,
    ) -> Result<String, FirewallError>
    where
        F: FnOnce() -> bool,
    {
        let script = policy.render_nft_script(now_unix)?;
        self.executor.check_ruleset(&script)?;
        self.executor.apply_ruleset(&script)?;

        if !health_check() {
            let rollback_script = self
                .active_script
                .as_deref()
                .unwrap_or("delete table inet kaaval_gateway\n");
            if let Err(err) = self.executor.apply_ruleset(rollback_script) {
                // The kernel state can no longer be represented by our previous snapshot.
                self.active_script = None;
                self.active_policy = None;
                return Err(FirewallError::ExecutorFailed(format!(
                    "gateway health check failed and rollback failed: {err:?}"
                )));
            }
            return Err(FirewallError::HealthCheckFailed);
        }

        self.active_script = Some(script.clone());
        self.active_policy = Some(policy);
        Ok(script)
    }
}

/// Production Linux adapter invoking `nft --check -f -` and `nft -f -`.
///
/// Only intended for explicit use on Linux gateways with `CAP_NET_ADMIN`.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxNftCliExecutor;

#[cfg(target_os = "linux")]
impl LinuxNftCliExecutor {
    fn run_nft(args: &[&str], script: &str) -> Result<(), FirewallError> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut child = Command::new("nft")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| FirewallError::ExecutorFailed(format!("failed to start nft: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes()).map_err(|e| {
                FirewallError::ExecutorFailed(format!("failed writing nft script: {e}"))
            })?;
        }

        let output = child
            .wait_with_output()
            .map_err(|e| FirewallError::ExecutorFailed(format!("failed waiting on nft: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(FirewallError::ExecutorFailed(stderr.trim().to_owned()));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl NftExecutor for LinuxNftCliExecutor {
    fn check_ruleset(&self, script: &str) -> Result<(), FirewallError> {
        Self::run_nft(&["--check", "-f", "-"], script)
    }

    fn apply_ruleset(&self, script: &str) -> Result<(), FirewallError> {
        Self::run_nft(&["-f", "-"], script)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Clone, Default)]
    struct MockNftExecutor {
        checked: Rc<RefCell<Vec<String>>>,
        applied: Rc<RefCell<Vec<String>>>,
        fail_check: bool,
    }

    impl NftExecutor for MockNftExecutor {
        fn check_ruleset(&self, script: &str) -> Result<(), FirewallError> {
            self.checked.borrow_mut().push(script.to_owned());
            if self.fail_check {
                return Err(FirewallError::ExecutorFailed(
                    "mock syntax error".to_owned(),
                ));
            }
            Ok(())
        }

        fn apply_ruleset(&self, script: &str) -> Result<(), FirewallError> {
            self.applied.borrow_mut().push(script.to_owned());
            Ok(())
        }
    }

    fn base_policy() -> GatewayEnforcementPolicy {
        GatewayEnforcementPolicy {
            wan_interface: "eth0".to_owned(),
            lan_interface: "eth1".to_owned(),
            kaaval_lan_ipv4: Some(Ipv4Addr::new(192, 0, 2, 10)),
            kaaval_lan_ipv6: Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10)),
            redirect_lan_dns_to_port: Some(53),
            block_external_dot_853: true,
            quarantined: vec![
                QuarantinedDevice {
                    ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
                    expires_at_unix: Some(2000),
                },
                QuarantinedDevice {
                    ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 51)),
                    expires_at_unix: Some(900),
                },
                QuarantinedDevice {
                    ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x50)),
                    expires_at_unix: None,
                },
            ],
        }
    }

    #[test]
    fn renders_scoped_gateway_table_with_dns_redirect_dot_block_and_expiry() {
        let policy = base_policy();
        let script = policy.render_nft_script(1000).expect("render script");

        assert!(script.contains("table inet kaaval_gateway"));
        assert!(!script.contains("flush ruleset"));
        assert!(!script.contains("hook input"));
        assert!(script.contains("ip saddr != 192.0.2.10 udp dport 53 redirect to :53"));
        assert!(script.contains("ip saddr != 192.0.2.10 tcp dport 53 redirect to :53"));
        assert!(script.contains("ip6 saddr != fd00::10 udp dport 53 redirect to :53"));
        assert!(script.contains("tcp dport 853 drop"));
        assert!(script.contains("udp dport 853 drop"));
        assert!(script.contains("192.0.2.50"));
        assert!(!script.contains("192.0.2.51"));
        assert!(script.contains("fd00::50"));
    }

    #[test]
    fn renders_ipv6_dns_redirect_without_explicit_host_address() {
        let mut policy = base_policy();
        policy.kaaval_lan_ipv6 = None;
        let script = policy.render_nft_script(1000).unwrap();
        assert!(script.contains("meta nfproto ipv6 udp dport 53 redirect to :53"));
        assert!(script.contains("meta nfproto ipv6 tcp dport 53 redirect to :53"));
    }

    #[test]
    fn rejects_invalid_interface_and_zero_redirect_port() {
        let mut bad_iface = base_policy();
        bad_iface.wan_interface = "eth0\nflush".to_owned();
        assert!(matches!(
            bad_iface.render_nft_script(1000),
            Err(FirewallError::InvalidInterface(_))
        ));

        let mut bad_port = base_policy();
        bad_port.redirect_lan_dns_to_port = Some(0);
        assert_eq!(
            bad_port.render_nft_script(1000),
            Err(FirewallError::InvalidPort(0))
        );
    }

    #[test]
    fn rolls_back_to_previous_script_when_health_check_fails() {
        let mock = MockNftExecutor::default();
        let mut controller = GatewayController::new(mock.clone());

        let first_policy = base_policy();
        let first_script = controller
            .apply_with_health_check(first_policy.clone(), 1000, || true)
            .expect("apply initial");
        assert_eq!(controller.active_policy(), Some(&first_policy));

        let mut second_policy = base_policy();
        second_policy.quarantined.push(QuarantinedDevice {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)),
            expires_at_unix: None,
        });

        let err = controller.apply_with_health_check(second_policy, 1000, || false);
        assert_eq!(err, Err(FirewallError::HealthCheckFailed));
        assert_eq!(controller.active_policy(), Some(&first_policy));

        let applied = mock.applied.borrow();
        assert_eq!(applied.len(), 3);
        assert_eq!(applied[0], first_script);
        assert!(applied[1].contains("192.0.2.77"));
        assert_eq!(applied[2], first_script);
    }
}
