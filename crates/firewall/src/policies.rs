//! Pure nftables policy renderers for inbound defense (NK-809),
//! network segmentation (NK-810), and time-limited device quarantine (NK-866).
//!
//! No system firewall rules are modified by this module.

use std::net::IpAddr;

use crate::{validate_iface, FirewallError, NFT_TABLE_NAME};

/// Explicit limit message required wherever quarantine is previewed or rendered.
pub const SAME_NETWORK_LIMIT_NOTE: &str =
    "DNS-only blocking is never quarantine. Even on a routed gateway, devices on the same subnet or Wi-Fi segment may still reach each other directly without Layer 2 / AP client isolation.";

/// Default-deny inbound WAN firewall policy preserving established replies and local recovery (NK-809).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundFirewallPolicy {
    pub wan_interface: String,
    pub lan_interface: String,
    pub allow_lan_admin_port: u16,
    pub allow_lan_dns: bool,
}

impl InboundFirewallPolicy {
    pub fn render_nft_script(&self) -> Result<String, FirewallError> {
        validate_iface(&self.wan_interface)?;
        validate_iface(&self.lan_interface)?;
        if self.wan_interface == self.lan_interface {
            return Err(FirewallError::InvalidInterface(
                "WAN and LAN interfaces must be distinct".to_owned(),
            ));
        }
        let mut out = String::new();
        out.push_str(&format!("table inet {NFT_TABLE_NAME}_inbound {{\n"));
        out.push_str("    chain input {\n");
        out.push_str("        type filter hook input priority filter; policy drop;\n");
        out.push_str("        iif \"lo\" accept\n");
        out.push_str("        ct state established,related accept\n");
        out.push_str("        ct state invalid drop\n");
        out.push_str("        ip protocol icmp accept\n");
        out.push_str("        ip6 nexthdr icmpv6 accept\n");
        out.push_str(&format!(
            "        iifname \"{}\" tcp dport {} accept\n",
            self.lan_interface, self.allow_lan_admin_port
        ));
        if self.allow_lan_dns {
            out.push_str(&format!(
                "        iifname \"{}\" meta l4proto {{ udp, tcp }} th dport 53 accept\n",
                self.lan_interface
            ));
        }
        out.push_str(&format!(
            "        iifname \"{}\" drop\n",
            self.wan_interface
        ));
        out.push_str("    }\n}\n");
        Ok(out)
    }
}

/// An explicit local service exception permitted across segmented networks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceException {
    pub destination: IpAddr,
    pub port: u16,
    pub protocol: &'static str,
}

/// Trusted, guest, and IoT VLAN isolation policy (NK-810).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SegmentationPolicy {
    pub trusted_iface: String,
    pub guest_iface: String,
    pub iot_iface: String,
    pub exceptions: Vec<ServiceException>,
}

impl SegmentationPolicy {
    pub fn validate(&self) -> Result<(), FirewallError> {
        validate_iface(&self.trusted_iface)?;
        validate_iface(&self.guest_iface)?;
        validate_iface(&self.iot_iface)?;
        if self.trusted_iface == self.guest_iface
            || self.trusted_iface == self.iot_iface
            || self.guest_iface == self.iot_iface
        {
            return Err(FirewallError::InvalidInterface(
                "unsupported topology: trusted, guest, and IoT interfaces must be distinct"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    pub fn render_nft_script(&self) -> Result<String, FirewallError> {
        self.validate()?;
        let mut out = String::new();
        out.push_str(&format!("table inet {NFT_TABLE_NAME}_segments {{\n"));
        out.push_str("    chain forward {\n");
        out.push_str("        type filter hook forward priority filter; policy accept;\n");
        out.push_str("        ct state established,related accept\n");
        for exc in &self.exceptions {
            let family = match exc.destination {
                IpAddr::V4(_) => "ip",
                IpAddr::V6(_) => "ip6",
            };
            out.push_str(&format!(
                "        iifname \"{}\" oifname \"{}\" {} daddr {} {} dport {} accept\n",
                self.iot_iface, self.trusted_iface, family, exc.destination, exc.protocol, exc.port
            ));
        }
        out.push_str(&format!(
            "        iifname \"{}\" oifname \"{}\" drop\n",
            self.guest_iface, self.trusted_iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" oifname \"{}\" drop\n",
            self.iot_iface, self.trusted_iface
        ));
        out.push_str("    }\n");
        out.push_str("    chain input {\n");
        out.push_str("        type filter hook input priority filter; policy accept;\n");
        out.push_str(&format!(
            "        iifname \"{}\" meta l4proto tcp th dport {{ 22, 443, 8080 }} drop\n",
            self.iot_iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" meta l4proto tcp th dport {{ 22, 443, 8080 }} drop\n",
            self.guest_iface
        ));
        out.push_str("    }\n}\n");
        Ok(out)
    }
}

/// Time-limited device quarantine entry enforced on a routed gateway (NK-866).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuarantineEntry {
    pub target: IpAddr,
    pub reason: String,
    pub expires_at_unix: i64,
}

impl QuarantineEntry {
    pub fn is_active(&self, now_unix: i64) -> bool {
        self.expires_at_unix > now_unix
    }
}

/// Quarantine policy builder preserving recovery access and expiring automatically.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuarantinePolicy {
    pub wan_interface: String,
    pub lan_interface: String,
    pub entries: Vec<QuarantineEntry>,
}

impl QuarantinePolicy {
    pub fn render_active_nft(&self, now_unix: i64) -> Result<String, FirewallError> {
        validate_iface(&self.wan_interface)?;
        validate_iface(&self.lan_interface)?;
        let mut out = String::new();
        out.push_str(&format!("table inet {NFT_TABLE_NAME}_quarantine {{\n"));
        out.push_str("    chain forward {\n");
        out.push_str("        type filter hook forward priority filter; policy accept;\n");
        for entry in self.entries.iter().filter(|e| e.is_active(now_unix)) {
            let family = match entry.target {
                IpAddr::V4(_) => "ip",
                IpAddr::V6(_) => "ip6",
            };
            out.push_str(&format!(
                "        iifname \"{}\" oifname \"{}\" {} saddr {} drop\n",
                self.lan_interface, self.wan_interface, family, entry.target
            ));
        }
        out.push_str("    }\n}\n");
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn inbound_policy_drops_unsolicited_wan_and_preserves_lan_recovery() {
        let p = InboundFirewallPolicy {
            wan_interface: "eth0".to_owned(),
            lan_interface: "eth1".to_owned(),
            allow_lan_admin_port: 443,
            allow_lan_dns: true,
        };
        let script = p.render_nft_script().unwrap();
        assert!(script.contains("policy drop;"));
        assert!(script.contains("ct state established,related accept"));
        assert!(script.contains("ip6 nexthdr icmpv6 accept"));
        assert!(script.contains("tcp dport 443 accept"));
        assert!(script.contains("th dport 53 accept"));
    }

    #[test]
    fn segmentation_isolates_guest_and_iot_and_allows_explicit_exception() {
        let bad = SegmentationPolicy {
            trusted_iface: "eth1".to_owned(),
            guest_iface: "eth1".to_owned(),
            iot_iface: "eth2".to_owned(),
            exceptions: vec![],
        };
        assert!(bad.render_nft_script().is_err());

        let seg = SegmentationPolicy {
            trusted_iface: "vlan10".to_owned(),
            guest_iface: "vlan20".to_owned(),
            iot_iface: "vlan30".to_owned(),
            exceptions: vec![ServiceException {
                destination: IpAddr::V4(Ipv4Addr::new(10, 0, 10, 50)),
                port: 631,
                protocol: "tcp",
            }],
        };
        let script = seg.render_nft_script().unwrap();
        assert!(script.contains("daddr 10.0.10.50 tcp dport 631 accept"));
        assert!(script.contains("iifname \"vlan20\" oifname \"vlan10\" drop"));
        assert!(script.contains("iifname \"vlan30\" oifname \"vlan10\" drop"));
        assert!(script.contains("th dport { 22, 443, 8080 } drop"));
    }

    #[test]
    fn quarantine_enforces_expiry_for_ipv4_and_ipv6() {
        let q = QuarantinePolicy {
            wan_interface: "eth0".to_owned(),
            lan_interface: "eth1".to_owned(),
            entries: vec![
                QuarantineEntry {
                    target: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40)),
                    reason: "repeated botnet alerts".to_owned(),
                    expires_at_unix: 2_000,
                },
                QuarantineEntry {
                    target: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x40)),
                    reason: "repeated botnet alerts".to_owned(),
                    expires_at_unix: 2_000,
                },
            ],
        };
        let active = q.render_active_nft(1_500).unwrap();
        assert!(active.contains("ip saddr 192.0.2.40 drop"));
        assert!(active.contains("ip6 saddr 2001:db8::40 drop"));
        let expired = q.render_active_nft(2_000).unwrap();
        assert!(!expired.contains("192.0.2.40"));
        assert!(!expired.contains("2001:db8::40"));
    }
}
