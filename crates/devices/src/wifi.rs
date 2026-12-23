//! Active network subnet detection and cross-platform Wi-Fi network listing.

use std::net::Ipv4Addr;
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "linux"
))]
use std::process::Command;

/// A Wi-Fi network entry discovered via OS tooling (primarily Linux `nmcli`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WifiNetwork {
    pub ssid: String,
    pub active: bool,
    pub signal: Option<u8>,
    pub security: Option<String>,
}

/// Summary of the host's active network interface and any readable Wi-Fi list.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NetworkOverview {
    pub active_interface: Option<String>,
    pub local_ip: Option<Ipv4Addr>,
    pub prefix_len: Option<u8>,
    pub subnet_cidr: Option<String>,
    pub gateway_ip: Option<Ipv4Addr>,
    pub dns_servers: Vec<String>,
    pub ipv6_available: bool,
    pub address_may_change: Option<bool>,
    pub wifi_networks: Vec<WifiNetwork>,
    pub wifi_note: Option<String>,
}

/// Parse Linux `nmcli -t -f ACTIVE,SSID,SIGNAL,SECURITY dev wifi list` output.
pub fn parse_nmcli_wifi(contents: &str) -> Vec<WifiNetwork> {
    let mut best: Vec<WifiNetwork> = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Fields are colon-separated; escaped colons `\:` are rare in home SSIDs.
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() < 3 {
            continue;
        }
        let active = parts[0].eq_ignore_ascii_case("yes");
        let ssid = parts[1].trim();
        if ssid.is_empty() {
            continue;
        }
        let signal = parts[2].trim().parse::<u8>().ok();
        let security = parts
            .get(3)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        // Deduplicate repeated mesh BSSIDs by SSID, keeping active flag and strongest signal.
        if let Some(existing) = best.iter_mut().find(|n| n.ssid == ssid) {
            if active {
                existing.active = true;
            }
            if signal.unwrap_or(0) > existing.signal.unwrap_or(0) {
                existing.signal = signal;
            }
            if existing.security.is_none() {
                existing.security = security;
            }
        } else {
            best.push(WifiNetwork {
                ssid: ssid.to_owned(),
                active,
                signal,
                security,
            });
        }
    }
    best.sort_by(|a, b| {
        b.active
            .cmp(&a.active)
            .then_with(|| b.signal.unwrap_or(0).cmp(&a.signal.unwrap_or(0)))
            .then_with(|| a.ssid.cmp(&b.ssid))
    });
    best
}

/// Parse macOS `ifconfig` output to find the interface and CIDR prefix length for `local_ip`.
pub fn parse_macos_ifconfig_subnet(contents: &str, local_ip: Ipv4Addr) -> Option<(String, u8)> {
    let target = local_ip.to_string();
    let mut current_iface: Option<String> = None;
    for line in contents.lines() {
        if !line.starts_with([' ', '\t']) {
            if let Some((iface, _)) = line.split_once(':') {
                current_iface = Some(iface.trim().to_owned());
            }
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 && fields[0] == "inet" && fields[1] == target && fields[2] == "netmask"
        {
            let mask_hex = fields[3].strip_prefix("0x").unwrap_or(fields[3]);
            let mask = u32::from_str_radix(mask_hex, 16).ok()?;
            let prefix = mask.count_ones() as u8;
            return Some((current_iface.unwrap_or_else(|| "en0".to_owned()), prefix));
        }
    }
    None
}

/// Parse Linux `ip -4 addr` output to find the interface and CIDR prefix length for `local_ip`.
pub fn parse_linux_ip_addr_subnet(contents: &str, local_ip: Ipv4Addr) -> Option<(String, u8)> {
    let target_prefix = format!("{}/", local_ip);
    let mut current_iface: Option<String> = None;
    for line in contents.lines() {
        if !line.starts_with([' ', '\t']) {
            let mut parts = line.split(':');
            let _idx = parts.next();
            if let Some(iface) = parts.next() {
                current_iface = Some(iface.trim().to_owned());
            }
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2 && fields[0] == "inet" && fields[1].starts_with(&target_prefix) {
            let (_, p) = fields[1].split_once('/')?;
            let prefix = p.parse::<u8>().ok()?;
            return Some((current_iface.unwrap_or_else(|| "wlan0".to_owned()), prefix));
        }
    }
    None
}

/// Parse default gateway IPv4 from macOS `netstat -rn -f inet` or Linux `ip route`.
pub fn parse_default_gateway(contents: &str) -> Option<Ipv4Addr> {
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2 && fields[0] == "default" {
            if let Ok(ip) = fields[1].parse::<Ipv4Addr>() {
                return Some(ip);
            }
        }
        if fields.len() >= 3 && fields[0] == "default" && fields[1] == "via" {
            if let Ok(ip) = fields[2].parse::<Ipv4Addr>() {
                return Some(ip);
            }
        }
    }
    None
}

/// Compute the network base address and CIDR string for `ip` and `prefix_len`.
pub fn network_cidr_string(ip: Ipv4Addr, prefix_len: u8) -> (Ipv4Addr, String) {
    let clamped = prefix_len.min(32);
    let mask = if clamped == 0 {
        0
    } else {
        !0u32 << (32 - clamped)
    };
    let net = Ipv4Addr::from(u32::from(ip) & mask);
    (net, format!("{net}/{clamped}"))
}

/// Parse `/etc/resolv.conf` `nameserver` entries while deduplicating and preserving order.
pub fn parse_resolv_conf_nameservers(contents: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(raw_ip) = parts.next() {
                if let Ok(ip) = raw_ip.parse::<std::net::IpAddr>() {
                    let s = ip.to_string();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
        }
    }
    out
}

/// Parse macOS `scutil --dns` output for configured nameserver IP addresses.
pub fn parse_scutil_dns_nameservers(contents: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("nameserver[") else {
            continue;
        };
        let Some((_, value)) = rest.split_once(':') else {
            continue;
        };
        let cand = value.trim();
        if let Ok(ip) = cand.parse::<std::net::IpAddr>() {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// Parse Linux `ip -4 addr` output to detect whether `local_ip` is marked `dynamic` (DHCP).
pub fn parse_linux_ip_addr_is_dynamic(contents: &str, local_ip: Ipv4Addr) -> Option<bool> {
    let target_prefix = format!("{local_ip}/");
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2 && fields[0] == "inet" && fields[1].starts_with(&target_prefix) {
            return Some(fields.contains(&"dynamic"));
        }
    }
    None
}

/// Parse macOS `ipconfig getpacket <iface>` output to detect an active DHCP lease.
pub fn parse_macos_dhcp_lease(contents: &str) -> bool {
    contents.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("BOOTREPLY")
            || trimmed.starts_with("yiaddr =")
            || trimmed.starts_with("lease_time")
    })
}

/// Read the active interface, subnet, gateway, DNS settings, IPv6 readiness, and Wi-Fi list.
pub fn inspect_network_overview(local_ip: Option<Ipv4Addr>) -> NetworkOverview {
    let (active_interface, prefix_len) = match local_ip {
        Some(ip) => detect_interface_and_prefix(ip),
        None => (None, None),
    };
    let subnet_cidr = match (local_ip, prefix_len) {
        (Some(ip), Some(p)) => Some(network_cidr_string(ip, p).1),
        (Some(ip), None) => Some(network_cidr_string(ip, 24).1),
        _ => None,
    };
    let gateway_ip = detect_default_gateway();
    let dns_servers = detect_dns_servers();
    let ipv6_available = detect_ipv6_ready();
    let address_may_change = detect_address_may_change(active_interface.as_deref(), local_ip);
    let (wifi_networks, wifi_note) = list_wifi_networks();

    NetworkOverview {
        active_interface,
        local_ip,
        prefix_len,
        subnet_cidr,
        gateway_ip,
        dns_servers,
        ipv6_available,
        address_may_change,
        wifi_networks,
        wifi_note,
    }
}

fn detect_dns_servers() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("/usr/sbin/scutil").arg("--dns").output() {
            if out.status.success() {
                let parsed = parse_scutil_dns_nameservers(&String::from_utf8_lossy(&out.stdout));
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "linux"
    ))]
    {
        if let Ok(raw) = std::fs::read_to_string("/etc/resolv.conf") {
            return parse_resolv_conf_nameservers(&raw);
        }
    }
    Vec::new()
}

/// Probe whether the host has a usable IPv6 default route without sending any packets.
fn detect_ipv6_ready() -> bool {
    let Ok(sock) = std::net::UdpSocket::bind("[::]:0") else {
        return false;
    };
    sock.connect("[2001:4860:4860::8888]:53").is_ok()
}

fn detect_address_may_change(
    active_interface: Option<&str>,
    local_ip: Option<Ipv4Addr>,
) -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        let _ = local_ip;
        let iface = active_interface?;
        let out = Command::new("/usr/sbin/ipconfig")
            .args(["getpacket", iface])
            .output()
            .ok()?;
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            return Some(parse_macos_dhcp_lease(&text));
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let _ = active_interface;
        let ip = local_ip?;
        let out = Command::new("ip").args(["-4", "addr"]).output().ok()?;
        if out.status.success() {
            return parse_linux_ip_addr_is_dynamic(&String::from_utf8_lossy(&out.stdout), ip);
        }
        None
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (active_interface, local_ip);
        None
    }
}

fn detect_interface_and_prefix(local_ip: Ipv4Addr) -> (Option<String>, Option<u8>) {
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    {
        if let Ok(out) = Command::new("/sbin/ifconfig").output() {
            if out.status.success() {
                if let Some((iface, prefix)) =
                    parse_macos_ifconfig_subnet(&String::from_utf8_lossy(&out.stdout), local_ip)
                {
                    return (Some(iface), Some(prefix));
                }
            }
        }
        (None, None)
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("ip").args(["-4", "addr"]).output() {
            if out.status.success() {
                if let Some((iface, prefix)) =
                    parse_linux_ip_addr_subnet(&String::from_utf8_lossy(&out.stdout), local_ip)
                {
                    return (Some(iface), Some(prefix));
                }
            }
        }
        (None, None)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "linux"
    )))]
    {
        let _ = local_ip;
        (None, None)
    }
}

fn detect_default_gateway() -> Option<Ipv4Addr> {
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    {
        let out = Command::new("/usr/sbin/netstat")
            .args(["-rn", "-f", "inet"])
            .output()
            .ok()?;
        if out.status.success() {
            return parse_default_gateway(&String::from_utf8_lossy(&out.stdout));
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("ip").args(["route"]).output().ok()?;
        if out.status.success() {
            return parse_default_gateway(&String::from_utf8_lossy(&out.stdout));
        }
        None
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "linux"
    )))]
    {
        None
    }
}

fn list_wifi_networks() -> (Vec<WifiNetwork>, Option<String>) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("nmcli")
            .args([
                "-t",
                "-f",
                "ACTIVE,SSID,SIGNAL,SECURITY",
                "dev",
                "wifi",
                "list",
            ])
            .output()
        {
            if out.status.success() {
                let networks = parse_nmcli_wifi(&String::from_utf8_lossy(&out.stdout));
                if !networks.is_empty() {
                    return (
                        networks,
                        Some("Only the currently connected Wi-Fi can be scanned for devices. To manage a second network, switch to it or run a paired Kaaval node there.".to_owned()),
                    );
                }
            }
        }
        (Vec::new(), None)
    }
    #[cfg(target_os = "macos")]
    {
        (
            Vec::new(),
            Some("macOS hides live Wi-Fi names from command-line and browser apps without a signed CoreWLAN menu-bar app. Your active network interface and full subnet are still detected and scanned below.".to_owned()),
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        (Vec::new(), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nmcli_wifi_deduplicates_mesh_and_sorts_active_first() {
        let sample = "\
no:HomeGuest:55:WPA2
yes:HomeMesh:72:WPA2 WPA3
no:HomeMesh:90:WPA2 WPA3
no::60:WPA2
";
        let list = parse_nmcli_wifi(sample);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].ssid, "HomeMesh");
        assert!(list[0].active);
        assert_eq!(list[0].signal, Some(90));
        assert_eq!(list[1].ssid, "HomeGuest");
        assert!(!list[1].active);
    }

    #[test]
    fn parses_macos_ifconfig_and_linux_ip_addr_subnet_masks() {
        let mac = "\
lo0: flags=8049<UP,LOOPBACK> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST> mtu 1500
\tinet 192.168.68.51 netmask 0xfffffc00 broadcast 192.168.71.255
";
        assert_eq!(
            parse_macos_ifconfig_subnet(mac, Ipv4Addr::new(192, 168, 68, 51)),
            Some(("en0".to_owned(), 22))
        );
        assert_eq!(
            network_cidr_string(Ipv4Addr::new(192, 168, 68, 51), 22).1,
            "192.168.68.0/22"
        );

        let linux = "\
2: wlan0: <BROADCAST,MULTICAST,UP> mtu 1500
    inet 192.168.68.20/22 brd 192.168.71.255 scope global wlan0
";
        assert_eq!(
            parse_linux_ip_addr_subnet(linux, Ipv4Addr::new(192, 168, 68, 20)),
            Some(("wlan0".to_owned(), 22))
        );
    }

    #[test]
    fn parses_default_gateway_on_macos_and_linux() {
        assert_eq!(
            parse_default_gateway("default            192.168.68.1       UGScg en0\n"),
            Some(Ipv4Addr::new(192, 168, 68, 1))
        );
        assert_eq!(
            parse_default_gateway("default via 192.168.1.1 dev wlan0\n"),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn parses_resolv_conf_scutil_dns_and_dhcp_flags() {
        let resolv = "\
# generated by NetworkManager
nameserver 192.0.2.1
nameserver 192.0.2.1 # duplicate
nameserver 2001:db8::53
nameserver not-an-ip
";
        assert_eq!(
            parse_resolv_conf_nameservers(resolv),
            vec!["192.0.2.1".to_owned(), "2001:db8::53".to_owned()]
        );

        let scutil = "\
resolver #1
  nameserver[0] : 192.0.2.1
  nameserver[1] : 198.51.100.2
resolver #2
  nameserver[0] : 192.0.2.1
";
        assert_eq!(
            parse_scutil_dns_nameservers(scutil),
            vec!["192.0.2.1".to_owned(), "198.51.100.2".to_owned()]
        );

        let linux_dyn = "\
2: wlan0: <UP> mtu 1500
    inet 192.0.2.20/24 brd 192.0.2.255 scope global dynamic noprefixroute wlan0
";
        assert_eq!(
            parse_linux_ip_addr_is_dynamic(linux_dyn, Ipv4Addr::new(192, 0, 2, 20)),
            Some(true)
        );
        let linux_static = "\
2: eth0: <UP> mtu 1500
    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0
";
        assert_eq!(
            parse_linux_ip_addr_is_dynamic(linux_static, Ipv4Addr::new(192, 0, 2, 10)),
            Some(false)
        );
        assert_eq!(
            parse_linux_ip_addr_is_dynamic(linux_static, Ipv4Addr::new(192, 0, 2, 99)),
            None
        );

        let mac_dhcp = "\
op = BOOTREPLY
yiaddr = 192.0.2.51
lease_time (uint32): 0x15180
";
        assert!(parse_macos_dhcp_lease(mac_dhcp));
        assert!(!parse_macos_dhcp_lease(""));
    }
}
