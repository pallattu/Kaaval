//! One-click "LAN-Only (No Internet)" IoT lock with timed firmware-update windows (`NK-1065`).
//!
//! Keeps local network access intact (printing, local HomeKit/Matter, RTSP on LAN)
//! while blocking WAN egress for locked devices. Authenticated temporary firmware
//! update windows automatically re-lock when `now_unix >= window_until_unix`.
//!
//! Never emits `flush ruleset` and never touches the `input` chain.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::gateway::{push_set, replace_table};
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
    ///
    /// One damaged row fails the whole read (`NK-1089`). Skipping it would silently unlock that
    /// device, so the caller must keep the rules it already has.
    pub fn deserialize_all(raw: &str) -> Result<Vec<LanOnlyDeviceLock>, FirewallError> {
        raw.lines()
            .enumerate()
            .filter(|(_, line)| !line.trim().is_empty())
            .map(|(idx, line)| {
                Self::parse_row(line).ok_or(FirewallError::CorruptState { line: idx + 1 })
            })
            .collect()
    }

    fn parse_row(line: &str) -> Option<LanOnlyDeviceLock> {
        let cols: Vec<&str> = line.split('\t').collect();
        let [device_id, ip, enabled, until] = cols[..] else {
            return None;
        };
        let until: u64 = until.trim().parse().ok()?;
        Some(LanOnlyDeviceLock {
            device_id: (!device_id.is_empty()).then(|| device_id.to_owned())?,
            ip: ip.parse().ok()?,
            enabled: match enabled {
                "1" | "true" => true,
                "0" | "false" => false,
                _ => return None,
            },
            firmware_window_until_unix: (until > 0).then_some(until),
        })
    }
}

/// Render a scoped, atomic `inet kaaval_iot_lock` nftables script for `now_unix`.
///
/// Drops only forwarded traffic from `lan_interface` to `wan_interface` for
/// locked devices. An active firmware-update window is a set entry that the kernel removes when
/// the window ends, so the device is locked again even if Kaaval is not running (`NK-1086`).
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
    let mut window_v4: BTreeMap<Ipv4Addr, Option<u64>> = BTreeMap::new();
    let mut window_v6: BTreeMap<Ipv6Addr, Option<u64>> = BTreeMap::new();
    for lock in locks.iter().filter(|lock| lock.enabled) {
        let window = lock
            .firmware_window_until_unix
            .and_then(|until| until.checked_sub(now_unix))
            .filter(|secs| *secs > 0)
            .map(|secs| secs.min(MAX_FIRMWARE_WINDOW_SECS));
        match lock.ip {
            IpAddr::V4(v4) => {
                blocked_v4.insert(v4);
                window_v4.extend(window.map(|secs| (v4, Some(secs))));
            }
            IpAddr::V6(v6) => {
                blocked_v6.insert(v6);
                window_v6.extend(window.map(|secs| (v6, Some(secs))));
            }
        }
    }

    let mut out = replace_table(NFT_IOT_LOCK_TABLE);
    let blocked_v4 = blocked_v4.into_iter().map(|ip| (ip, None)).collect();
    push_set(&mut out, "lan_only_v4", "ipv4_addr", &blocked_v4);
    let blocked_v6 = blocked_v6.into_iter().map(|ip| (ip, None)).collect();
    push_set(&mut out, "lan_only_v6", "ipv6_addr", &blocked_v6);
    push_set(&mut out, "update_window_v4", "ipv4_addr", &window_v4);
    push_set(&mut out, "update_window_v6", "ipv6_addr", &window_v6);
    out.push_str("    chain forward {\n");
    out.push_str("        type filter hook forward priority filter; policy accept;\n");
    out.push_str(&format!(
        "        iifname \"{lan_interface}\" oifname \"{wan_interface}\" ip saddr @lan_only_v4 ip saddr != @update_window_v4 drop\n"
    ));
    out.push_str(&format!(
        "        iifname \"{lan_interface}\" oifname \"{wan_interface}\" ip6 saddr @lan_only_v6 ip6 saddr != @update_window_v6 drop\n"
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
        // The kernel ends the window 20 minutes later, at the time Kaaval would.
        assert!(open_script.contains("192.0.2.42 timeout 1200s"));
        assert!(open_script.contains("@lan_only_v4 ip saddr != @update_window_v4 drop"));
        assert!(!open_script.contains("hook input"));

        // Exact expiry re-locks automatically.
        let t_exp = t0 + DEFAULT_FIRMWARE_WINDOW_SECS;
        assert!(lock.is_internet_blocked(t_exp));
        assert!(!lock.firmware_window_active(t_exp));

        let locked_script =
            render_lan_only_nft_script("eth1", "eth0", std::slice::from_ref(&lock), t_exp).unwrap();
        assert!(locked_script.contains("192.0.2.42"));
        assert!(!locked_script.contains("192.0.2.42 timeout"));
        assert!(locked_script.contains("table inet kaaval_iot_lock"));

        // Round-trip TSV persistence.
        let encoded = LanOnlyDeviceLock::serialize_all(std::slice::from_ref(&lock));
        let decoded = LanOnlyDeviceLock::deserialize_all(&encoded).unwrap();
        assert_eq!(decoded, vec![lock.clone()]);

        // Revoking early re-locks immediately.
        lock.allow_firmware_window(t_exp, DEFAULT_FIRMWARE_WINDOW_SECS);
        assert!(!lock.is_internet_blocked(t_exp + 10));
        lock.revoke_firmware_window();
        assert!(lock.is_internet_blocked(t_exp + 10));
    }

    #[test]
    fn damaged_saved_locks_are_reported_instead_of_unlocking_a_device() {
        let good = "cam-1\t192.0.2.42\t1\t0\n";
        for bad in [
            "cam-2\t192.0.2.43\tinvalid\t0\n",
            "cam-2\t192.0.2.43\t1\n",
            "cam-2\t192.0.2\t1\t0\n",
            "cam-2\t192.0.2.43\t1\tsoon\n",
            "\t192.0.2.43\t1\t0\n",
        ] {
            assert_eq!(
                LanOnlyDeviceLock::deserialize_all(&format!("{good}{bad}")),
                Err(FirewallError::CorruptState { line: 2 }),
                "{bad}"
            );
        }
        assert_eq!(LanOnlyDeviceLock::deserialize_all(good).unwrap().len(), 1);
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
