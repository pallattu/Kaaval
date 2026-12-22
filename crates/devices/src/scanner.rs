//! Safe, local-only LAN device discovery and offline MAC vendor lookup.
//!
//! Combines OS neighbor-table inspection (`netstat`/`arp` on macOS, `ip neigh` on Linux)
//! with a fast, unprivileged private-subnet TCP probe so discovery still finds real
//! Wi-Fi devices on macOS releases that hide `RTF_LLINFO` ARP rows from child processes.
//!
//! Automated tests exercise the parsers and classifiers on synthetic data only.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "linux"
))]
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::wifi::{inspect_network_overview, network_cidr_string, NetworkOverview};
use crate::MacAddr;

/// Common home-network service ports used to identify responding devices without root.
const PROBE_PORTS: &[u16] = &[62078, 8008, 8009, 5000, 80, 443, 9100, 22];

/// A device discovered on the local Wi-Fi/LAN segment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveredDevice {
    pub ip: IpAddr,
    pub mac: Option<MacAddr>,
    pub vendor: Option<&'static str>,
    pub suggested_name: String,
    pub is_private_mac: bool,
    pub interface: Option<String>,
}

/// Result of running a local network scan.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScanReport {
    pub local_subnet: Option<String>,
    pub overview: NetworkOverview,
    pub devices: Vec<DiscoveredDevice>,
    pub note: Option<String>,
}

/// Abstraction over live OS scanning so web tests remain strictly offline.
pub trait NetworkScanner: Send + Sync + 'static {
    fn scan(&self) -> ScanReport;
}

/// Production scanner merging OS neighbor-table entries with bounded private-subnet probes.
#[derive(Clone, Copy, Debug, Default)]
pub struct LiveNetworkScanner;

impl NetworkScanner for LiveNetworkScanner {
    fn scan(&self) -> ScanReport {
        scan_local_network()
    }
}

/// Map a reachable TCP service port to a friendly home-network device hint.
pub fn classify_service_port(port: u16, is_gateway: bool) -> &'static str {
    if is_gateway {
        return "Wi-Fi router";
    }
    match port {
        62078 => "iPhone or iPad",
        8008 | 8009 => "Google / Smart TV",
        7000 | 5000 => "Mac or Apple TV",
        9100 => "Printer",
        445 => "Computer or NAS",
        22 => "Linux / Raspberry Pi",
        53 => "DNS / Network device",
        80 | 443 => "Smart / Web device",
        _ => "Wi-Fi device",
    }
}

/// Return a common home-network manufacturer name for a known IEEE OUI prefix.
///
/// Always returns `None` for randomized/locally-administered MAC addresses.
pub fn lookup_vendor(mac: MacAddr) -> Option<&'static str> {
    if mac.is_locally_administered() {
        return None;
    }
    let b = mac.octets();
    let prefix = [b[0], b[1], b[2]];
    match prefix {
        // Apple
        [0x00, 0x03, 0x93]
        | [0x00, 0x17, 0xf2]
        | [0x00, 0x1c, 0xb3]
        | [0x00, 0x23, 0x12]
        | [0x00, 0x25, 0x00]
        | [0x14, 0x7d, 0xda]
        | [0x28, 0xcf, 0xe9]
        | [0x3c, 0x07, 0x54]
        | [0x5c, 0xf9, 0x38]
        | [0x60, 0xf8, 0x1d]
        | [0x70, 0xde, 0xe2]
        | [0x88, 0x66, 0x5a]
        | [0xa4, 0x83, 0xe7]
        | [0xac, 0xbc, 0x32]
        | [0xb8, 0x17, 0xc2]
        | [0xc8, 0x69, 0xcd]
        | [0xdc, 0xa9, 0x04]
        | [0xf0, 0x18, 0x98]
        | [0xf4, 0x5c, 0x89] => Some("Apple"),
        // TP-Link
        [0x14, 0xcc, 0x20]
        | [0x30, 0xb5, 0xc2]
        | [0x50, 0xc7, 0xbf]
        | [0x60, 0x32, 0xb1]
        | [0x98, 0xda, 0xc4]
        | [0xb0, 0xbe, 0x76]
        | [0xc0, 0x06, 0xc3]
        | [0xd8, 0x07, 0xb6]
        | [0xe8, 0x94, 0xf6]
        | [0xf4, 0xf2, 0x6d] => Some("TP-Link"),
        // Samsung
        [0x00, 0x12, 0xfb]
        | [0x00, 0x26, 0x37]
        | [0x34, 0x23, 0xba]
        | [0x50, 0x01, 0xbb]
        | [0x78, 0x47, 0x1d]
        | [0x8c, 0x71, 0xf8]
        | [0xbc, 0x44, 0x86]
        | [0xd0, 0x22, 0xbe]
        | [0xf4, 0x7b, 0x5e] => Some("Samsung"),
        // Google / Nest
        [0x18, 0xb4, 0x30]
        | [0x3c, 0x5a, 0xb4]
        | [0x48, 0xd6, 0xd5]
        | [0x54, 0x60, 0x09]
        | [0xa4, 0x77, 0x33]
        | [0xd8, 0x6c, 0x63]
        | [0xf4, 0xf5, 0xd8] => Some("Google / Nest"),
        // Amazon / Echo / Fire TV
        [0x00, 0xfc, 0x8b]
        | [0x18, 0x74, 0x2e]
        | [0x34, 0xd2, 0x70]
        | [0x40, 0xb4, 0xcd]
        | [0x50, 0xdc, 0xe7]
        | [0x68, 0x37, 0xe9]
        | [0x74, 0xc2, 0x46]
        | [0x84, 0xd6, 0xd0]
        | [0xb4, 0x7c, 0x9c]
        | [0xf0, 0xd2, 0xf1] => Some("Amazon"),
        // Nintendo
        [0x00, 0x1b, 0xea]
        | [0x34, 0xaf, 0x2c]
        | [0x40, 0xd2, 0x8a]
        | [0x58, 0xbd, 0xa3]
        | [0x7c, 0xbb, 0x8a]
        | [0x98, 0xb6, 0xe9]
        | [0xd8, 0x6b, 0xf7] => Some("Nintendo"),
        // Sony / PlayStation
        [0x00, 0x15, 0xc1]
        | [0x00, 0x24, 0x8d]
        | [0x2c, 0xcc, 0x44]
        | [0x70, 0x9e, 0x29]
        | [0xa8, 0xe3, 0xee]
        | [0xf8, 0xd0, 0xac] => Some("Sony"),
        // Roku
        [0x00, 0x0d, 0x4b]
        | [0x84, 0xea, 0xed]
        | [0xb0, 0xa7, 0x37]
        | [0xb8, 0x3e, 0x59]
        | [0xd8, 0x31, 0x34]
        | [0xdc, 0x3a, 0x5e] => Some("Roku"),
        // Sonos
        [0x00, 0x0e, 0x58] | [0x34, 0x7e, 0x5c] | [0x5c, 0xaa, 0xfd] | [0x94, 0x9f, 0x3e] => {
            Some("Sonos")
        }
        // Raspberry Pi
        [0xb8, 0x27, 0xeb] | [0xdc, 0xa6, 0x32] | [0xe4, 0x5f, 0x01] | [0x2c, 0xcf, 0x67] => {
            Some("Raspberry Pi")
        }
        // Microsoft / Xbox
        [0x00, 0x50, 0xf2] | [0x28, 0x18, 0x78] | [0x7c, 0x1e, 0x52] | [0x98, 0x5f, 0xd3] => {
            Some("Microsoft")
        }
        // Espressif (common smart plugs, bulbs, IoT)
        [0x18, 0xfe, 0x34]
        | [0x24, 0x0a, 0xc4]
        | [0x30, 0xae, 0xa4]
        | [0x7c, 0x9e, 0xbd]
        | [0x84, 0xf3, 0xeb]
        | [0xc4, 0x4f, 0x33] => Some("Smart Home (IoT)"),
        // Ubiquiti
        [0x04, 0x18, 0xd6] | [0x24, 0xa4, 0x3c] | [0x78, 0x8a, 0x20] | [0x80, 0x2a, 0xa8] => {
            Some("Ubiquiti")
        }
        // Netgear
        [0x00, 0x14, 0x6c] | [0x20, 0x4e, 0x7f] | [0xa0, 0x21, 0xb7] | [0xc0, 0x3f, 0x0e] => {
            Some("Netgear")
        }
        // LG
        [0x00, 0x1e, 0x75] | [0x10, 0xf9, 0x6f] | [0x64, 0xbc, 0x0c] | [0xa8, 0x23, 0xfe] => {
            Some("LG")
        }
        // Intel
        [0x00, 0x1b, 0x21] | [0x3c, 0x97, 0x0e] | [0x68, 0x17, 0x29] | [0xa0, 0xa8, 0xcd] => {
            Some("Intel")
        }
        _ => None,
    }
}

/// Build a friendly default device name from an IP and optional MAC.
pub fn suggest_device_name(
    ip: IpAddr,
    mac: Option<MacAddr>,
) -> (String, Option<&'static str>, bool) {
    match mac {
        Some(m) if m.is_locally_administered() => {
            let suffix = last_ip_octet(ip);
            (format!("Wi-Fi device ({suffix})"), None, true)
        }
        Some(m) => {
            if let Some(vendor) = lookup_vendor(m) {
                (format!("{vendor} device"), Some(vendor), false)
            } else {
                let suffix = last_ip_octet(ip);
                (format!("Network device ({suffix})"), None, false)
            }
        }
        None => {
            let suffix = last_ip_octet(ip);
            (format!("Network device ({suffix})"), None, false)
        }
    }
}

/// Parse macOS/BSD `netstat -rn -f inet` output into discovered local devices.
pub fn parse_macos_netstat(contents: &str) -> Vec<DiscoveredDevice> {
    let mut by_ip: BTreeMap<IpAddr, DiscoveredDevice> = BTreeMap::new();
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[0].contains('/') {
            continue;
        }
        let Ok(ip) = fields[0].parse::<IpAddr>() else {
            continue;
        };
        if is_ignored_ip(ip) {
            continue;
        }
        let Some(mac) = normalize_bsd_mac(fields[1]) else {
            continue;
        };
        if mac.octets() == [0xff; 6] || mac.octets() == [0x00; 6] || fields[2].contains('b') {
            continue;
        }
        let interface = Some(fields[3].to_owned());
        let (suggested_name, vendor, is_private_mac) = suggest_device_name(ip, Some(mac));
        by_ip.insert(
            ip,
            DiscoveredDevice {
                ip,
                mac: Some(mac),
                vendor,
                suggested_name,
                is_private_mac,
                interface,
            },
        );
    }
    by_ip.into_values().collect()
}

/// Parse macOS/BSD `arp -an` output into discovered local devices.
pub fn parse_macos_arp(contents: &str) -> Vec<DiscoveredDevice> {
    let mut by_ip: BTreeMap<IpAddr, DiscoveredDevice> = BTreeMap::new();
    for line in contents.lines() {
        let Some(open) = line.find('(') else {
            continue;
        };
        let Some(close) = line[open + 1..].find(')') else {
            continue;
        };
        let ip_str = &line[open + 1..open + 1 + close];
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        if is_ignored_ip(ip) {
            continue;
        }
        let rest = &line[open + 1 + close + 1..];
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let Some(mac) = tokens
            .windows(2)
            .find(|w| w[0] == "at")
            .and_then(|w| normalize_bsd_mac(w[1]))
        else {
            continue;
        };
        if mac.octets() == [0xff; 6] || mac.octets() == [0x00; 6] {
            continue;
        }
        let interface = tokens
            .windows(2)
            .find(|w| w[0] == "on")
            .map(|w| w[1].to_owned());
        let (suggested_name, vendor, is_private_mac) = suggest_device_name(ip, Some(mac));
        by_ip.insert(
            ip,
            DiscoveredDevice {
                ip,
                mac: Some(mac),
                vendor,
                suggested_name,
                is_private_mac,
                interface,
            },
        );
    }
    by_ip.into_values().collect()
}

/// Parse Linux `ip neigh` output into discovered local devices.
pub fn parse_linux_neigh(contents: &str) -> Vec<DiscoveredDevice> {
    let mut by_ip: BTreeMap<IpAddr, DiscoveredDevice> = BTreeMap::new();
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let Ok(ip) = fields[0].parse::<IpAddr>() else {
            continue;
        };
        if is_ignored_ip(ip) || fields.contains(&"FAILED") || fields.contains(&"INCOMPLETE") {
            continue;
        }
        let mac = fields
            .windows(2)
            .find(|w| w[0] == "lladdr")
            .and_then(|w| MacAddr::parse(w[1]));
        let interface = fields
            .windows(2)
            .find(|w| w[0] == "dev")
            .map(|w| w[1].to_owned());
        let (suggested_name, vendor, is_private_mac) = suggest_device_name(ip, mac);
        by_ip.insert(
            ip,
            DiscoveredDevice {
                ip,
                mac,
                vendor,
                suggested_name,
                is_private_mac,
                interface,
            },
        );
    }
    by_ip.into_values().collect()
}

/// Run a safe local network scan without elevated privileges or shell interpolation.
pub fn scan_local_network() -> ScanReport {
    let local_ip = detect_primary_lan_ipv4();
    let overview = inspect_network_overview(local_ip);
    let local_subnet = overview.subnet_cidr.clone();

    let mut by_ip: BTreeMap<IpAddr, DiscoveredDevice> = BTreeMap::new();

    // 1. Direct private-subnet TCP probe across the real subnet mask (capped safely at /22).
    if let Some(ip) = local_ip {
        let prefix = overview.prefix_len.unwrap_or(24).max(22);
        let gateway = overview.gateway_ip;
        for dev in probe_subnet_tcp(ip, prefix, gateway) {
            by_ip.insert(dev.ip, dev);
        }
    }

    // 2. Merge OS neighbor-table entries for MACs, vendors, and quiet hosts.
    for dev in read_os_neighbor_table() {
        by_ip
            .entry(dev.ip)
            .and_modify(|existing| {
                if existing.mac.is_none() {
                    existing.mac = dev.mac;
                    existing.is_private_mac = dev.is_private_mac;
                }
                if existing.vendor.is_none() {
                    existing.vendor = dev.vendor;
                }
                if existing.interface.is_none() {
                    existing.interface = dev.interface.clone();
                }
            })
            .or_insert(dev);
    }

    // Never include this host itself so the user does not accidentally pause themselves.
    if let Some(ip) = local_ip {
        by_ip.remove(&IpAddr::V4(ip));
    }

    // 3. Enrich discovered devices with friendly mDNS/Bonjour reverse names where available.
    let mut devices: Vec<DiscoveredDevice> = by_ip.into_values().collect();
    enrich_mdns_names(&mut devices);

    let note = if devices.is_empty() {
        Some("No other devices responded on the local Wi-Fi network. If you are on Guest Wi-Fi or an isolated network, client devices may be hidden from scans.".to_owned())
    } else {
        Some("Sleeping phones or tablets may not reply until their screens are on. Once Kaaval serves DNS on your Wi-Fi, devices will appear automatically as they browse.".to_owned())
    };

    ScanReport {
        local_subnet,
        overview,
        devices,
        note,
    }
}

pub fn detect_primary_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:53").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if v4.is_private() => Some(v4),
        _ => None,
    }
}

/// Fast bounded parallel TCP probe across the host's real private subnet (capped at /22).
/// Detects open home-device service ports AND immediate `ConnectionRefused` (RST) replies.
fn probe_subnet_tcp(
    local_ip: Ipv4Addr,
    prefix_len: u8,
    gateway: Option<Ipv4Addr>,
) -> Vec<DiscoveredDevice> {
    if !local_ip.is_private() {
        return Vec::new();
    }
    let clamped = prefix_len.clamp(22, 30);
    let (net_base, _) = network_cidr_string(local_ip, clamped);
    let start = u32::from(net_base) + 1;
    let host_count = (1u32 << (32 - clamped)).saturating_sub(2);
    let targets: Vec<Ipv4Addr> = (0..host_count)
        .map(|offset| Ipv4Addr::from(start + offset))
        .filter(|&ip| ip != local_ip && ip.octets()[3] != 0 && ip.octets()[3] != 255)
        .collect();

    let (tx, rx) = mpsc::channel();
    let threads = if targets.len() > 300 { 96 } else { 64 };
    let chunk_size = targets.len().div_ceil(threads).max(1);
    let mut handles = Vec::new();
    let local_slash24 = [
        local_ip.octets()[0],
        local_ip.octets()[1],
        local_ip.octets()[2],
    ];
    let secondary_ports: &[u16] = &[62078, 8008, 80, 22];

    for chunk in targets.chunks(chunk_size) {
        let batch = chunk.to_vec();
        let tx = tx.clone();
        handles.push(thread::spawn(move || {
            for ip in batch {
                let o = ip.octets();
                let is_primary = [o[0], o[1], o[2]] == local_slash24;
                let ports = if is_primary {
                    PROBE_PORTS
                } else {
                    secondary_ports
                };
                let timeout = if is_primary {
                    Duration::from_millis(75)
                } else {
                    Duration::from_millis(45)
                };
                let mut matched_port = None;
                let mut alive_rst = false;
                for &port in ports {
                    let addr = SocketAddr::new(IpAddr::V4(ip), port);
                    match TcpStream::connect_timeout(&addr, timeout) {
                        Ok(_) => {
                            matched_port = Some(port);
                            break;
                        }
                        Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
                            alive_rst = true;
                            if port == 80 || port == 443 || port == 22 {
                                break;
                            }
                        }
                        Err(_) => {}
                    }
                }
                let is_gw = gateway == Some(ip) || (gateway.is_none() && o[3] == 1);
                if let Some(port) = matched_port {
                    let label = classify_service_port(port, is_gw);
                    let _ = tx.send(DiscoveredDevice {
                        ip: IpAddr::V4(ip),
                        mac: None,
                        vendor: Some(label),
                        suggested_name: format!("{label} (.{})", o[3]),
                        is_private_mac: false,
                        interface: None,
                    });
                } else if alive_rst {
                    let _ = tx.send(DiscoveredDevice {
                        ip: IpAddr::V4(ip),
                        mac: None,
                        vendor: None,
                        suggested_name: format!("Wi-Fi device (.{})", o[3]),
                        is_private_mac: false,
                        interface: None,
                    });
                }
            }
        }));
    }
    drop(tx);

    let mut found = Vec::new();
    while let Ok(dev) = rx.recv() {
        found.push(dev);
    }
    for h in handles {
        let _ = h.join();
    }
    found
}

fn enrich_mdns_names(devices: &mut [DiscoveredDevice]) {
    let ips: Vec<IpAddr> = devices.iter().map(|d| d.ip).collect();
    let handles: Vec<_> = ips
        .into_iter()
        .map(|ip| {
            thread::spawn(move || {
                let direct = match ip {
                    IpAddr::V4(v4) => mdns_ptr_lookup(v4),
                    IpAddr::V6(_) => None,
                };
                direct.or_else(|| os_hostname_lookup(ip))
            })
        })
        .collect();
    for (dev, handle) in devices.iter_mut().zip(handles) {
        if let Ok(Some(hostname)) = handle.join() {
            let clean = hostname
                .trim_end_matches('.')
                .trim_end_matches(".local")
                .replace('-', " ");
            if !clean.is_empty() {
                dev.suggested_name = clean;
            }
        }
    }
}

/// Parse reverse-hostname output from `dscacheutil` (macOS) or `avahi-resolve`/`getent` (Linux).
#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub fn parse_os_hostname_output(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // macOS dscacheutil: "name: Johns-iPhone.local"
        if let Some(rest) = trimmed.strip_prefix("name:") {
            let cand = rest.trim().trim_end_matches('.');
            if is_valid_lan_hostname(cand) {
                return Some(cand.to_owned());
            }
            continue;
        }
        // Linux avahi-resolve / getent hosts: "192.168.68.42\tJohns-iPhone.local"
        let mut parts = trimmed.split_whitespace();
        if let Some(first) = parts.next() {
            if first.parse::<IpAddr>().is_ok() {
                if let Some(host) = parts.next() {
                    let cand = host.trim().trim_end_matches('.');
                    if is_valid_lan_hostname(cand) {
                        return Some(cand.to_owned());
                    }
                }
            }
        }
    }
    None
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn is_valid_lan_hostname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && !name.eq_ignore_ascii_case("localhost")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
}

fn os_hostname_lookup(ip: IpAddr) -> Option<String> {
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = ip;
        None
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::io::Read;
        use std::process::Stdio;
        let ip_str = ip.to_string();
        #[cfg(target_os = "macos")]
        let mut cmd = {
            let mut c = Command::new("/usr/bin/dscacheutil");
            c.args(["-q", "host", "-a", "ip_address", &ip_str]);
            c
        };
        #[cfg(target_os = "linux")]
        let mut cmd = {
            let mut c = Command::new("avahi-resolve");
            c.args(["-a", &ip_str]);
            c
        };
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let deadline = std::time::Instant::now() + Duration::from_millis(300);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        return None;
                    }
                    let mut out = String::new();
                    child.stdout.take()?.read_to_string(&mut out).ok()?;
                    return parse_os_hostname_output(&out);
                }
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                    thread::sleep(Duration::from_millis(15));
                }
                Err(_) => return None,
            }
        }
    }
}

fn mdns_ptr_lookup(ip: Ipv4Addr) -> Option<String> {
    let o = ip.octets();
    let rev = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    let mut pkt = vec![0u8, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in rev.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.extend_from_slice(&[0, 0, 12, 0x80, 1]); // PTR, unicast-response IN

    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
    sock.send_to(&pkt, (ip, 5353)).ok()?;
    let mut buf = [0u8; 512];
    let (len, _) = sock.recv_from(&mut buf).ok()?;
    parse_dns_ptr_name(&buf[..len])
}

/// Extract the target domain name from the first PTR answer record in a DNS/mDNS packet.
pub fn parse_dns_ptr_name(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if ancount == 0 {
        return None;
    }
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)?;
        pos = pos.checked_add(4)?; // QTYPE + QCLASS
    }
    for _ in 0..ancount {
        pos = skip_dns_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > packet.len() {
            return None;
        }
        if rtype == 12 {
            return read_dns_name(packet, pos, 0);
        }
        pos += rdlen;
    }
    None
}

fn skip_dns_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *packet.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return pos.checked_add(2);
        }
        pos = pos.checked_add(1 + usize::from(len))?;
    }
}

fn read_dns_name(packet: &[u8], mut pos: usize, depth: u8) -> Option<String> {
    if depth > 8 {
        return None;
    }
    let mut labels = Vec::new();
    loop {
        let len = *packet.get(pos)?;
        if len == 0 {
            break;
        }
        if (len & 0xc0) == 0xc0 {
            let b2 = *packet.get(pos + 1)?;
            let ptr = (usize::from(len & 0x3f) << 8) | usize::from(b2);
            if let Some(rest) = read_dns_name(packet, ptr, depth + 1) {
                labels.push(rest);
            }
            break;
        }
        let start = pos + 1;
        let end = start.checked_add(usize::from(len))?;
        let slice = packet.get(start..end)?;
        labels.push(String::from_utf8_lossy(slice).into_owned());
        pos = end;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

fn read_os_neighbor_table() -> Vec<DiscoveredDevice> {
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    {
        if let Ok(output) = Command::new("/usr/sbin/netstat")
            .args(["-rn", "-f", "inet"])
            .output()
        {
            if output.status.success() && !output.stdout.is_empty() {
                let found = parse_macos_netstat(&String::from_utf8_lossy(&output.stdout));
                if !found.is_empty() {
                    return found;
                }
            }
        }
        if let Ok(output) = Command::new("/usr/sbin/arp").args(["-a", "-n"]).output() {
            if output.status.success() {
                return parse_macos_arp(&String::from_utf8_lossy(&output.stdout));
            }
        }
        Vec::new()
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("ip").args(["neigh"]).output() {
            if output.status.success() {
                return parse_linux_neigh(&String::from_utf8_lossy(&output.stdout));
            }
        }
        Vec::new()
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "linux"
    )))]
    {
        Vec::new()
    }
}

fn normalize_bsd_mac(raw: &str) -> Option<MacAddr> {
    if raw == "(incomplete)" {
        return None;
    }
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut normalized = String::with_capacity(17);
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            normalized.push(':');
        }
        let val = u8::from_str_radix(part, 16).ok()?;
        use std::fmt::Write;
        let _ = write!(&mut normalized, "{val:02x}");
    }
    MacAddr::parse(&normalized)
}

fn is_ignored_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.octets()[3] == 255
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_multicast() || v6.is_unspecified(),
    }
}

fn last_ip_octet(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!(".{}", v4.octets()[3]),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            format!("::{:x}", segs[7])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_home_device_ports() {
        assert_eq!(classify_service_port(80, true), "Wi-Fi router");
        assert_eq!(classify_service_port(62078, false), "iPhone or iPad");
        assert_eq!(classify_service_port(8008, false), "Google / Smart TV");
        assert_eq!(classify_service_port(5000, false), "Mac or Apple TV");
        assert_eq!(classify_service_port(9100, false), "Printer");
        assert_eq!(classify_service_port(22, false), "Linux / Raspberry Pi");
    }

    #[test]
    fn parses_macos_netstat_output_and_skips_subnets_and_incomplete() {
        let sample = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.68.1       UGScg                 en0
192.168.68/22      link#11            UCS                   en0      !
192.168.68.1       58:d8:12:4:4:e8    UHLWIir               en0   1192
192.168.68.2       link#11            UHLWI                 en0      !
192.168.68.52      f4:f5:d8:a6:2a:60  UHLWIi                en0   1180
192.168.68.69      2c:cf:67:ae:1f:2c  UHLWI                 en0   1170
192.168.71.255     ff:ff:ff:ff:ff:ff  UHLWbI                en0      !
";
        let found = parse_macos_netstat(sample);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].mac.unwrap().to_string(), "58:d8:12:04:04:e8");
        assert_eq!(found[1].vendor, Some("Google / Nest"));
        assert_eq!(found[2].vendor, Some("Raspberry Pi"));
    }

    #[test]
    fn parses_os_hostname_output_and_rejects_ips_or_localhost() {
        assert_eq!(
            parse_os_hostname_output("name: Johns-iPhone.local.\nip_address: 192.168.68.42\n"),
            Some("Johns-iPhone.local".to_owned())
        );
        assert_eq!(
            parse_os_hostname_output("192.168.68.42\tLiving-Room-TV.local\n"),
            Some("Living-Room-TV.local".to_owned())
        );
        assert_eq!(parse_os_hostname_output("name: 192.168.68.42\n"), None);
        assert_eq!(parse_os_hostname_output("name: localhost\n"), None);
        assert_eq!(parse_os_hostname_output(""), None);
    }

    #[test]
    fn parses_macos_arp_with_short_hex_and_skips_incomplete_and_multicast() {
        let sample = "\
? (192.168.1.1) at b0:be:76:aa:bb:cc on en0 ifscope [ethernet]
? (192.168.1.42) at f0:18:98:1:a:ff on en0 ifscope [ethernet]
? (192.168.1.55) at a2:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
? (192.168.1.99) at (incomplete) on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
";
        let found = parse_macos_arp(sample);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].vendor, Some("TP-Link"));
        assert_eq!(found[1].vendor, Some("Apple"));
        assert_eq!(found[1].mac.unwrap().to_string(), "f0:18:98:01:0a:ff");
        assert!(found[2].is_private_mac);
        assert_eq!(found[2].vendor, None);
    }

    #[test]
    fn parses_linux_neigh_output_and_skips_failed() {
        let sample = "\
192.168.1.1 dev eth0 lladdr 50:c7:bf:11:22:33 REACHABLE
192.168.1.20 dev eth0 lladdr 58:bd:a3:11:22:33 STALE
192.168.1.88 dev eth0 FAILED
";
        let found = parse_linux_neigh(sample);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].vendor, Some("TP-Link"));
        assert_eq!(found[1].vendor, Some("Nintendo"));
    }

    #[test]
    fn never_returns_vendor_for_private_mac() {
        let private = MacAddr::parse("f2:18:98:aa:bb:cc").unwrap();
        assert!(private.is_locally_administered());
        assert_eq!(lookup_vendor(private), None);
    }

    #[test]
    #[ignore = "manual local LAN diagnostic only"]
    fn manual_debug_live_scan() {
        let report = scan_local_network();
        println!(
            "subnet={:?} count={}",
            report.local_subnet,
            report.devices.len()
        );
        for d in &report.devices {
            println!("  {} | {:?} | {}", d.ip, d.vendor, d.suggested_name);
        }
        assert!(!report.devices.is_empty());
    }
}
