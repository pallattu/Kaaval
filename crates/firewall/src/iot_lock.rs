//! One-click "LAN-Only (No Internet)" IoT lock with timed firmware-update windows (`NK-1065`).
//!
//! Keeps local network access intact (printing, local HomeKit/Matter, RTSP on LAN)
//! while blocking WAN egress for locked devices. Authenticated temporary firmware
//! update windows automatically re-lock when `now_unix >= window_until_unix`.
//!
//! Never emits `flush ruleset` and never touches the `input` chain.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{validate_iface, FirewallError};

/// Dedicated nftables table for IoT LAN-Only enforcement.
pub const NFT_IOT_LOCK_TABLE: &str = "kaaval_iot_lock";

/// Default duration for a temporary "Allow firmware update" window (30 minutes).
pub const DEFAULT_FIRMWARE_WINDOW_SECS: u64 = 1_800;

/// Maximum permitted temporary firmware-update window (4 hours).
pub const MAX_FIRMWARE_WINDOW_SECS: u64 = 14_400;

/// Honest limitation shown when running in DNS-only mode without a Linux gateway.
pub const DNS_ONLY_LAN_LOCK_LIMIT_NOTE: &str = "DNS-only mode cannot block direct IP connections to the internet. Full LAN-Only isolation requires Kaaval Linux gateway mode (nftables).";

/// Per-device LAN-Only internet lock state with an optional expiring update window.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LanOnlyDeviceLock {
    pub device_id: String,
    pub ip: IpAddr,
    pub enabled: bool,
    /// When set and greater than `now_unix`, WAN traffic is temporarily allowed.
    pub firmware_window_until_unix: Option<u64>,
}

impl LanOnlyDeviceLock {
    pub fn new(device_id: impl Into<String>, ip: IpAddr, enabled: bool) -> Self {
        Self {
            device_id: device_id.into(),
            ip,
            enabled,
            firmware_window_until_unix: None,
        }
    }

    /// True when the device should have WAN access blocked at `now_unix`.
    /// Automatically returns `true` once any firmware-update window expires.
    pub fn is_internet_blocked(&self, now_unix: u64) -> bool {
        if !self.enabled {
            return false;
        }
        !matches!(self.firmware_window_until_unix, Some(until) if now_unix < until)
    }

    /// True when a temporary firmware-update window is active at `now_unix`.
    pub fn firmware_window_active(&self, now_unix: u64) -> bool {
        self.enabled
            && self
                .firmware_window_until_unix
                .is_some_and(|until| now_unix < until)
    }

    /// Open a bounded temporary firmware-update window starting at `now_unix`.
    pub fn allow_firmware_window(&mut self, now_unix: u64, duration_secs: u64) {
        let bounded = duration_secs.clamp(60, MAX_FIRMWARE_WINDOW_SECS);
        self.firmware_window_until_unix = Some(now_unix.saturating_add(bounded));
    }

    /// Immediately end any active firmware-update window and re-lock the device.
    pub fn revoke_firmware_window(&mut self) {
        self.firmware_window_until_unix = None;
    }

    /// Serialize locks to simple TSV rows (`device_id\tip\tenabled\twindow_until`).
    pub fn serialize_all(locks: &[LanOnlyDeviceLock]) -> String {
        let mut out = String::new();
        for lock in locks {
            let until = lock.firmware_window_until_unix.unwrap_or(0);
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                lock.device_id.replace(['\t', '\n', '\r'], ""),
                lock.ip,
                if lock.enabled { "1" } else { "0" },
                until
            ));
        }
        out
    }

    /// Parse TSV rows back into validated `LanOnlyDeviceLock` entries.
    pub fn deserialize_all(raw: &str) -> Vec<LanOnlyDeviceLock> {
        let mut out = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let cols: Vec<&str> = trimmed.split('\t').collect();
            if cols.len() != 4 {
                continue;
            }
            let Ok(ip) = cols[1].parse::<IpAddr>() else {
                continue;
            };
            // Unknown persisted states must not silently disable an existing lock.
            let enabled = !(cols[2] == "0" || cols[2].eq_ignore_ascii_case("false"));
            let until_raw = cols[3].parse::<u64>().unwrap_or(0);
            out.push(LanOnlyDeviceLock {
                device_id: cols[0].to_owned(),
                ip,
                enabled,
                firmware_window_until_unix: (until_raw > 0).then_some(until_raw),
            });
        }
        out
    }
}

/// Render a scoped, atomic `inet kaaval_iot_lock` nftables script for `now_unix`.
///
/// Drops only forwarded traffic from `lan_interface` to `wan_interface` for
/// devices currently locked (with no active firmware-update window).
pub fn render_lan_only_nft_script(
    lan_interface: &str,
    wan_interface: &str,
    locks: &[LanOnlyDeviceLock],
    now_unix: u64,
) -> Result<String, FirewallError> {
    validate_iface(lan_interface)?;
    validate_iface(wan_interface)?;
    if lan_interface == wan_interface {
        return Err(FirewallError::InvalidInterface(
            "WAN and LAN interfaces must be distinct".to_owned(),
        ));
    }

    let mut blocked_v4: BTreeSet<Ipv4Addr> = BTreeSet::new();
    let mut blocked_v6: BTreeSet<Ipv6Addr> = BTreeSet::new();
    for lock in locks {
        if !lock.is_internet_blocked(now_unix) {
            continue;
        }
        match lock.ip {
            IpAddr::V4(v4) => {
                blocked_v4.insert(v4);
            }
            IpAddr::V6(v6) => {
                blocked_v6.insert(v6);
            }
        }
    }

    let mut out = String::new();
    out.push_str(&format!("add table inet {NFT_IOT_LOCK_TABLE}\n"));
    out.push_str(&format!("flush table inet {NFT_IOT_LOCK_TABLE}\n"));
    out.push_str(&format!("table inet {NFT_IOT_LOCK_TABLE} {{\n"));
    out.push_str("    set lan_only_v4 {\n        type ipv4_addr\n");
    if !blocked_v4.is_empty() {
        let elems: Vec<String> = blocked_v4.iter().map(ToString::to_string).collect();
        out.push_str(&format!("        elements = {{ {} }}\n", elems.join(", ")));
    }
    out.push_str("    }\n");
    out.push_str("    set lan_only_v6 {\n        type ipv6_addr\n");
    if !blocked_v6.is_empty() {
        let elems: Vec<String> = blocked_v6.iter().map(ToString::to_string).collect();
        out.push_str(&format!("        elements = {{ {} }}\n", elems.join(", ")));
    }
    out.push_str("    }\n");
    out.push_str("    chain forward {\n");
    out.push_str("        type filter hook forward priority filter; policy accept;\n");
    out.push_str(&format!(
        "        iifname \"{lan_interface}\" oifname \"{wan_interface}\" ip saddr @lan_only_v4 drop\n"
    ));
    out.push_str(&format!(
        "        iifname \"{lan_interface}\" oifname \"{wan_interface}\" ip6 saddr @lan_only_v6 drop\n"
    ));
    out.push_str("    }\n");
    out.push_str("}\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_timed_firmware_window_and_relocks_at_exact_expiry() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
        let mut lock = LanOnlyDeviceLock::new("cam-1", ip, true);
        let t0 = 1_766_000_000;

        assert!(lock.is_internet_blocked(t0));
        assert!(!lock.firmware_window_active(t0));

        // Open 30-minute firmware update window.
        lock.allow_firmware_window(t0, DEFAULT_FIRMWARE_WINDOW_SECS);
        assert!(!lock.is_internet_blocked(t0));
        assert!(!lock.is_internet_blocked(t0 + DEFAULT_FIRMWARE_WINDOW_SECS - 1));
        assert!(lock.firmware_window_active(t0 + 600));

        let open_script =
            render_lan_only_nft_script("eth1", "eth0", std::slice::from_ref(&lock), t0 + 600)
                .unwrap();
        assert!(!open_script.contains("192.0.2.42"));
        assert!(!open_script.contains("hook input"));

        // Exact expiry re-locks automatically.
        let t_exp = t0 + DEFAULT_FIRMWARE_WINDOW_SECS;
        assert!(lock.is_internet_blocked(t_exp));
        assert!(!lock.firmware_window_active(t_exp));

        let locked_script =
            render_lan_only_nft_script("eth1", "eth0", std::slice::from_ref(&lock), t_exp).unwrap();
        assert!(locked_script.contains("192.0.2.42"));
        assert!(locked_script.contains("table inet kaaval_iot_lock"));

        // Round-trip TSV persistence.
        let encoded = LanOnlyDeviceLock::serialize_all(std::slice::from_ref(&lock));
        let decoded = LanOnlyDeviceLock::deserialize_all(&encoded);
        assert_eq!(decoded, vec![lock.clone()]);

        // Revoking early re-locks immediately.
        lock.allow_firmware_window(t_exp, DEFAULT_FIRMWARE_WINDOW_SECS);
        assert!(!lock.is_internet_blocked(t_exp + 10));
        lock.revoke_firmware_window();
        assert!(lock.is_internet_blocked(t_exp + 10));
    }

    #[test]
    fn malformed_enabled_state_does_not_unlock_device() {
        let locks = LanOnlyDeviceLock::deserialize_all("cam-1\t192.0.2.42\tinvalid\t0\n");
        assert_eq!(locks.len(), 1);
        assert!(locks[0].is_internet_blocked(1000));
    }

    #[test]
    fn rejects_same_or_invalid_interfaces() {
        let lock =
            LanOnlyDeviceLock::new("printer-1", IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)), true);
        assert!(
            render_lan_only_nft_script("eth0", "eth0", std::slice::from_ref(&lock), 0).is_err()
        );
        assert!(render_lan_only_nft_script("eth0;drop", "eth1", &[lock], 0).is_err());
    }
}
