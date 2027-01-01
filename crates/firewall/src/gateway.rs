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

use std::collections::BTreeMap;
use std::fmt::Display;
use std::fs;
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
#[cfg(any(target_os = "linux", all(test, unix)))]
use std::time::Duration;

use crate::{validate_iface, FirewallError};

/// Dedicated nftables table for gateway enforcement (separate from unrelated host rules).
pub const NFT_GATEWAY_TABLE: &str = "kaaval_gateway";

/// Start of a script that replaces a table in one atomic step. `flush table` would keep old set
/// entries, so a released device would stay blocked. Adding the table first makes the delete
/// work when there was none.
pub(crate) fn replace_table(table: &str) -> String {
    format!("add table inet {table}\ndelete table inet {table}\ntable inet {table} {{\n")
}

/// Add a named address set. An entry with a number of seconds is removed by the kernel itself.
pub(crate) fn push_set<A: Display>(
    out: &mut String,
    name: &str,
    addr_type: &str,
    entries: &BTreeMap<A, Option<u64>>,
) {
    out.push_str(&format!(
        "    set {name} {{\n        type {addr_type}\n        flags timeout\n"
    ));
    if !entries.is_empty() {
        let elems: Vec<String> = entries
            .iter()
            .map(|(addr, secs)| match secs {
                Some(secs) => format!("{addr} timeout {secs}s"),
                None => addr.to_string(),
            })
            .collect();
        out.push_str(&format!("        elements = {{ {} }}\n", elems.join(", ")));
    }
    out.push_str("    }\n");
}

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

        let mut q_v4 = BTreeMap::new();
        let mut q_v6 = BTreeMap::new();
        for entry in &self.quarantined {
            let secs_left = entry
                .expires_at_unix
                .map(|exp| exp.saturating_sub(now_unix));
            if secs_left == Some(0) {
                continue;
            }
            // If a device is listed twice, the longer quarantine wins. No limit is the longest.
            let longer = |old: &mut Option<u64>| {
                *old = old.zip(secs_left).map(|(a, b)| a.max(b));
            };
            match entry.ip {
                IpAddr::V4(v4) => {
                    q_v4.entry(v4).and_modify(longer).or_insert(secs_left);
                }
                IpAddr::V6(v6) => {
                    q_v6.entry(v6).and_modify(longer).or_insert(secs_left);
                }
            }
        }

        let mut out = replace_table(NFT_GATEWAY_TABLE);
        push_set(&mut out, "quarantine_v4", "ipv4_addr", &q_v4);
        push_set(&mut out, "quarantine_v6", "ipv6_addr", &q_v6);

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

impl GatewayEnforcementPolicy {
    /// Save as `key<TAB>value` lines. The last line marks the file as complete.
    fn serialize(&self) -> String {
        let mut out = format!(
            "wan\t{}\nlan\t{}\nblock_dot\t{}\n",
            self.wan_interface, self.lan_interface, self.block_external_dot_853
        );
        let mut line = |key: &str, value: Option<String>| {
            if let Some(value) = value {
                out.push_str(&format!("{key}\t{value}\n"));
            }
        };
        line("host_v4", self.kaaval_lan_ipv4.map(|ip| ip.to_string()));
        line("host_v6", self.kaaval_lan_ipv6.map(|ip| ip.to_string()));
        line(
            "dns_port",
            self.redirect_lan_dns_to_port.map(|p| p.to_string()),
        );
        for device in &self.quarantined {
            let until = device
                .expires_at_unix
                .map_or("never".into(), |t| t.to_string());
            line("quarantine", Some(format!("{}\t{until}", device.ip)));
        }
        line("end", Some("1".to_owned()));
        out
    }

    fn deserialize(raw: &str) -> Result<Self, FirewallError> {
        let mut policy = Self {
            wan_interface: String::new(),
            lan_interface: String::new(),
            kaaval_lan_ipv4: None,
            kaaval_lan_ipv6: None,
            redirect_lan_dns_to_port: None,
            block_external_dot_853: false,
            quarantined: Vec::new(),
        };
        let mut complete = false;
        for (idx, line) in raw.lines().enumerate() {
            let parsed = (|| {
                let (key, value) = line.split_once('\t')?;
                match key {
                    _ if complete => return None,
                    "wan" => policy.wan_interface = value.to_owned(),
                    "lan" => policy.lan_interface = value.to_owned(),
                    "block_dot" => policy.block_external_dot_853 = value.parse().ok()?,
                    "host_v4" => policy.kaaval_lan_ipv4 = Some(value.parse().ok()?),
                    "host_v6" => policy.kaaval_lan_ipv6 = Some(value.parse().ok()?),
                    "dns_port" => policy.redirect_lan_dns_to_port = Some(value.parse().ok()?),
                    "quarantine" => {
                        let (ip, until) = value.split_once('\t')?;
                        policy.quarantined.push(QuarantinedDevice {
                            ip: ip.parse().ok()?,
                            expires_at_unix: match until {
                                "never" => None,
                                secs => Some(secs.parse().ok()?),
                            },
                        });
                    }
                    "end" => complete = true,
                    _ => return None,
                }
                Some(())
            })();
            if parsed.is_none() {
                return Err(FirewallError::CorruptState { line: idx + 1 });
            }
        }
        if !complete {
            return Err(FirewallError::CorruptState {
                line: raw.lines().count() + 1,
            });
        }
        policy.validate()?;
        Ok(policy)
    }
}

/// Abstract executor for syntax validation and atomic application of `nftables` scripts.
pub trait NftExecutor {
    fn check_ruleset(&self, script: &str) -> Result<(), FirewallError>;
    fn apply_ruleset(&self, script: &str) -> Result<(), FirewallError>;
}

/// Transactional gateway controller with automatic rollback on failed health checks.
///
/// With a state file, the last policy that passed its health check survives a restart, and
/// [`Self::recover`] puts it back (`NK-1084`).
pub struct GatewayController<E: NftExecutor> {
    executor: E,
    active_script: Option<String>,
    active_policy: Option<GatewayEnforcementPolicy>,
    state_file: Option<PathBuf>,
}

impl<E: NftExecutor> GatewayController<E> {
    pub fn new(executor: E) -> Self {
        Self {
            executor,
            active_script: None,
            active_policy: None,
            state_file: None,
        }
    }

    pub fn with_state_file(executor: E, path: PathBuf) -> Self {
        Self {
            state_file: Some(path),
            ..Self::new(executor)
        }
    }

    pub fn active_policy(&self) -> Option<&GatewayEnforcementPolicy> {
        self.active_policy.as_ref()
    }

    pub fn active_script(&self) -> Option<&str> {
        self.active_script.as_deref()
    }

    /// Validate, apply, and verify a gateway ruleset; rolls back automatically on failure.
    ///
    /// Returns [`FirewallError::RecoveryFailed`] if the previous rules could not be restored.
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
        // A failed or timed-out command may still have changed the rules, so undo it too.
        let applied = self.executor.apply_ruleset(&script).and_then(|()| {
            if !health_check() {
                return Err(FirewallError::HealthCheckFailed);
            }
            self.save(&policy)
        });
        if let Err(err) = applied {
            self.restore_active(now_unix)?;
            return Err(err);
        }

        self.active_script = Some(script.clone());
        self.active_policy = Some(policy);
        Ok(script)
    }

    /// Put the saved policy in force after a restart or a failed rollback. Without one, remove
    /// Kaaval's table, so that leftover rules cannot keep blocking the network.
    ///
    /// A damaged state file is an error, and leaves the rules in the kernel as they are.
    pub fn recover(&mut self, now_unix: u64) -> Result<(), FirewallError> {
        let saved = match self.state_file.as_ref().map(fs::read_to_string) {
            Some(Ok(raw)) => Some(GatewayEnforcementPolicy::deserialize(&raw)?),
            Some(Err(err)) if err.kind() != ErrorKind::NotFound => {
                return Err(FirewallError::StateFile(err.to_string()));
            }
            _ => None,
        };
        self.active_policy = saved;
        self.restore_active(now_unix)
    }

    /// Apply the active policy again, or remove the table if there is none. The script is made
    /// anew because time limits in the old one would start over.
    fn restore_active(&mut self, now_unix: u64) -> Result<(), FirewallError> {
        let script = match &self.active_policy {
            Some(policy) => policy.render_nft_script(now_unix)?,
            None => format!(
                "add table inet {NFT_GATEWAY_TABLE}\ndelete table inet {NFT_GATEWAY_TABLE}\n"
            ),
        };
        if let Err(err) = self.executor.apply_ruleset(&script) {
            // The kernel state can no longer be represented by our previous snapshot.
            self.active_script = None;
            self.active_policy = None;
            return Err(FirewallError::RecoveryFailed(err.to_string()));
        }
        self.active_script = self.active_policy.is_some().then_some(script);
        Ok(())
    }

    /// Replace the state file in one step, so a crash leaves the old or the new one.
    fn save(&self, policy: &GatewayEnforcementPolicy) -> Result<(), FirewallError> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        let partial = path.with_extension("new");
        let write = || {
            let mut file = fs::File::create(&partial)?;
            file.write_all(policy.serialize().as_bytes())?;
            file.sync_all()?;
            fs::rename(&partial, path)
        };
        write().map_err(|e: std::io::Error| FirewallError::StateFile(e.to_string()))
    }
}

/// Longest time one `nft` command may take.
#[cfg(target_os = "linux")]
const NFT_TIMEOUT: Duration = Duration::from_secs(10);

/// Run `command` with `input`, and stop it after `limit` (`NK-1092`).
///
/// Input and error output use their own threads, so a program that stops reading or writing
/// cannot block the caller. At most 8 KiB of the error output is kept.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn run_bounded(
    mut command: std::process::Command,
    input: &str,
    limit: Duration,
) -> Result<(), FirewallError> {
    use std::io::Read;
    use std::process::Stdio;
    use std::sync::mpsc;
    use std::time::Instant;

    let failed =
        |what: &str, err: std::io::Error| FirewallError::ExecutorFailed(format!("{what}: {err}"));
    let deadline = Instant::now() + limit;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| failed("could not start", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let input = input.to_owned();
        // If this fails, the program ended early, and its exit status and message say why.
        std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    }
    let (send, message) = mpsc::channel();
    if let Some(mut stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = stderr.by_ref().take(8 * 1_024).read_to_end(&mut text);
            let _ = send.send(String::from_utf8_lossy(&text).trim().to_owned());
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        });
    }

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            outcome => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(match outcome {
                    Err(err) => failed("could not wait", err),
                    _ => FirewallError::ExecutorFailed(format!(
                        "stopped after {} seconds without finishing",
                        limit.as_secs_f32()
                    )),
                });
            }
        }
    };
    if status.success() {
        return Ok(());
    }
    let message = message
        .recv_timeout(Duration::from_secs(1))
        .unwrap_or_default();
    Err(FirewallError::ExecutorFailed(format!(
        "{status}: {message}"
    )))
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
        let mut command = std::process::Command::new("nft");
        command.args(args);
        run_bounded(command, script, NFT_TIMEOUT)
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
        /// Results of the next calls to `apply_ruleset`. Later calls succeed.
        apply_fails: Rc<RefCell<Vec<bool>>>,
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
            let mut fails = self.apply_fails.borrow_mut();
            if !fails.is_empty() && fails.remove(0) {
                return Err(FirewallError::ExecutorFailed("mock failure".to_owned()));
            }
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
        // The kernel lifts this one at 2000, even if Kaaval is not running.
        assert!(script.contains("192.0.2.50 timeout 1000s"));
        assert!(script.contains("elements = { fd00::50 }"));
        // Entries of an earlier ruleset must not stay behind.
        assert!(script.contains("delete table inet kaaval_gateway\ntable inet"));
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

    #[test]
    fn a_rollback_does_not_restart_time_limits() {
        let mock = MockNftExecutor::default();
        let mut controller = GatewayController::new(mock.clone());
        controller
            .apply_with_health_check(base_policy(), 1000, || true)
            .unwrap();
        let _ = controller.apply_with_health_check(base_policy(), 1600, || false);
        let applied = mock.applied.borrow();
        assert!(applied[2].contains("192.0.2.50 timeout 400s"));
    }

    #[test]
    fn failed_first_apply_removes_the_table_and_failed_recovery_is_distinct() {
        let mock = MockNftExecutor::default();
        let mut controller = GatewayController::new(mock.clone());
        mock.apply_fails.borrow_mut().push(true);
        let err = controller.apply_with_health_check(base_policy(), 1000, || true);
        assert!(matches!(err, Err(FirewallError::ExecutorFailed(_))));
        let last = mock.applied.borrow().last().cloned().unwrap();
        assert!(last.ends_with("delete table inet kaaval_gateway\n"));

        mock.apply_fails.borrow_mut().extend([false, true]);
        let err = controller.apply_with_health_check(base_policy(), 1000, || false);
        assert!(matches!(err, Err(FirewallError::RecoveryFailed(_))));
        assert_eq!(controller.active_policy(), None);
    }

    #[test]
    fn the_last_good_policy_survives_a_restart_and_damage_is_reported() {
        let dir = std::env::temp_dir().join(format!("kaaval-gateway-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gateway.state");
        let start = || {
            let mock = MockNftExecutor::default();
            let controller = GatewayController::with_state_file(mock.clone(), path.clone());
            (mock, controller)
        };

        // Nothing saved: leftover rules are removed.
        let (mock, mut controller) = start();
        controller.recover(1000).unwrap();
        assert!(mock.applied.borrow()[0].ends_with("delete table inet kaaval_gateway\n"));

        controller
            .apply_with_health_check(base_policy(), 1000, || true)
            .unwrap();
        // A policy that failed its check is not saved.
        let mut bad = base_policy();
        bad.block_external_dot_853 = false;
        let _ = controller.apply_with_health_check(bad, 1000, || false);

        let (mock, mut controller) = start();
        controller.recover(1500).unwrap();
        assert_eq!(controller.active_policy(), Some(&base_policy()));
        assert!(mock.applied.borrow()[0].contains("192.0.2.50 timeout 500s"));

        // A cut-off file changes nothing in the kernel.
        let saved = fs::read_to_string(&path).unwrap();
        for damaged in [&saved[..saved.len() - 6], "wan\teth0\nwhat\tx\n", ""] {
            fs::write(&path, damaged).unwrap();
            let (mock, mut controller) = start();
            let err = controller.recover(1500);
            assert!(matches!(err, Err(FirewallError::CorruptState { .. })));
            assert!(mock.applied.borrow().is_empty());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn stalled_commands_are_stopped_and_errors_are_bounded() {
        let shell = |script: &str| {
            let mut command = std::process::Command::new("/bin/sh");
            command.args(["-c", script]);
            command
        };
        let second = Duration::from_secs(1);
        // More input than a pipe holds, to a program that never reads it.
        let input = "x".repeat(1 << 20);
        let started = std::time::Instant::now();
        let err = run_bounded(shell("exec sleep 30"), &input, second / 5).unwrap_err();
        assert!(err.to_string().contains("without finishing"), "{err}");
        assert!(started.elapsed() < second * 5);

        run_bounded(shell("cat > /dev/null"), &input, second * 10).unwrap();
        let noisy = "echo bad rule >&2; head -c 300000 /dev/zero >&2; exit 3";
        let err = run_bounded(shell(noisy), "", second * 10)
            .unwrap_err()
            .to_string();
        assert!(err.contains("bad rule") && err.len() < 10_000);
        let missing = std::process::Command::new("/nonexistent/nft");
        assert!(run_bounded(missing, "", second).is_err());
    }
}
