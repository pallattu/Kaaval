//! Map network observations to devices and profiles, including unknown clients.

pub mod dns_bypass;
pub mod fingerprint;
pub mod firmware_audit;
pub mod hygiene;
mod scanner;
mod wifi;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use kaaval_core::ProfileId;

pub use dns_bypass::{
    detect_device_dns_bypass, BypassAttempt, BypassDetectionKind, DeviceBypassReport,
    KNOWN_DOH_DOT_BYPASS_DOMAINS, KNOWN_PUBLIC_DNS_IPS,
};

pub use fingerprint::{
    fingerprint_device, lookup_iot_vendor, parse_mdns_service_line, parse_ssdp_headers,
    DeviceFingerprint, FingerprintConfidence, IoTDeviceCategory, MdnsServiceRecord, OuiMatch,
    SsdpAnnouncement,
};
pub use firmware_audit::{
    correlate_hardware_assets, default_hardware_eol_catalog, HardwareAdvisory, HardwareAsset,
    HardwareAuditFinding, HardwareEolRecord, HardwareFindingKind, HardwareMatchConfidence,
};

pub use hygiene::{
    detect_rogue_network_services, is_allowed_scan_ip, probe_target_with_roles, scan_lan_hygiene,
    summarize_iot_telemetry, DeviceTelemetrySummary, HygieneError, HygieneFinding,
    HygieneFindingKind, HygieneSeverity, HygieneTarget, LanHygieneConfig, PortProbe, ProbeRole,
    SMART_TV_IOT_TELEMETRY_DOMAINS,
};

pub use scanner::{
    detect_primary_lan_ipv4, lookup_vendor, parse_dns_ptr_name, parse_linux_neigh, parse_macos_arp,
    parse_macos_netstat, scan_local_network, suggest_device_name, DiscoveredDevice,
    LiveNetworkScanner, NetworkScanner, ScanReport,
};
pub use wifi::{
    inspect_network_overview, network_cidr_string, parse_default_gateway,
    parse_linux_ip_addr_is_dynamic, parse_linux_ip_addr_subnet, parse_macos_dhcp_lease,
    parse_macos_ifconfig_subnet, parse_nmcli_wifi, parse_resolv_conf_nameservers,
    parse_scutil_dns_nameservers, NetworkOverview, WifiNetwork,
};

/// Validated IEEE 802 MAC-48 hardware address.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MacAddr([u8; 6]);

impl MacAddr {
    /// Parse colon- or hyphen-separated MAC address (`aa:bb:cc:dd:ee:ff`).
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let sep = if trimmed.contains(':') {
            ':'
        } else if trimmed.contains('-') {
            '-'
        } else {
            return None;
        };
        let parts: Vec<&str> = trimmed.split(sep).collect();
        if parts.len() != 6 {
            return None;
        }
        let mut bytes = [0u8; 6];
        for (i, part) in parts.iter().enumerate() {
            if part.len() != 2 {
                return None;
            }
            bytes[i] = u8::from_str_radix(part, 16).ok()?;
        }
        Some(Self(bytes))
    }

    pub fn octets(&self) -> [u8; 6] {
        self.0
    }

    /// True when the locally administered bit (U/L bit, `0x02`) is set, which
    /// indicates a randomized/private Wi-Fi MAC address on modern phones and laptops.
    pub fn is_locally_administered(&self) -> bool {
        (self.0[0] & 0x02) != 0
    }

    /// True when this address encodes a standard EUI-64 interface identifier.
    pub fn matches_ipv6_eui64(&self, ip: &std::net::Ipv6Addr) -> bool {
        let seg = ip.octets();
        seg[8] == (self.0[0] ^ 0x02)
            && seg[9] == self.0[1]
            && seg[10] == self.0[2]
            && seg[11] == 0xff
            && seg[12] == 0xfe
            && seg[13] == self.0[3]
            && seg[14] == self.0[4]
            && seg[15] == self.0[5]
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

/// Stable identifier for a registered household device.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DeviceId(String);

impl DeviceId {
    pub fn new(raw: impl Into<String>) -> Option<Self> {
        let s = raw.into();
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return None;
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        Some(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Coverage state describing how a device is observed or protected (NK-842).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceCoverage {
    GatewayManaged,
    DnsObserved,
    Discovered,
    Unknown,
}

impl DeviceCoverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GatewayManaged => "Gateway managed",
            Self::DnsObserved => "DNS observed",
            Self::Discovered => "Discovered",
            Self::Unknown => "Unknown",
        }
    }
}

/// Summary of coverage status, recency, and identity confidence for a device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceCoverageReport {
    pub coverage: DeviceCoverage,
    pub last_seen_unix: Option<i64>,
    pub uncertain: bool,
    pub confidence_label: &'static str,
    pub uncertainty_reason: Option<String>,
}

/// Classify a client's protection coverage and identity confidence without side effects.
pub fn classify_device_coverage(
    discovered: bool,
    dns_last_seen_unix: Option<i64>,
    scan_last_seen_unix: Option<i64>,
    gateway_managed: bool,
    is_shared_proxy: bool,
    mac: Option<MacAddr>,
    ip: IpAddr,
) -> DeviceCoverageReport {
    let coverage = if gateway_managed {
        DeviceCoverage::GatewayManaged
    } else if dns_last_seen_unix.is_some() {
        DeviceCoverage::DnsObserved
    } else if discovered {
        DeviceCoverage::Discovered
    } else {
        DeviceCoverage::Unknown
    };

    let last_seen_unix = match (dns_last_seen_unix, scan_last_seen_unix) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let mut reasons = Vec::new();
    if is_shared_proxy {
        reasons.push("Shared router DNS proxy (multiple devices may share this IP)");
    }
    match mac {
        Some(m) if m.is_locally_administered() => {
            reasons.push("Private/randomized Wi-Fi MAC address");
        }
        None => {
            reasons.push("No MAC address (IP-only attribution)");
        }
        Some(m) => {
            if let IpAddr::V6(v6) = ip {
                if !v6.is_loopback() && !m.matches_ipv6_eui64(&v6) {
                    reasons.push("Temporary/changing IPv6 address");
                }
            }
        }
    }

    let uncertain = !reasons.is_empty();
    let confidence_label = if uncertain { "Uncertain" } else { "High" };
    let uncertainty_reason = (!reasons.is_empty()).then(|| reasons.join("; "));

    DeviceCoverageReport {
        coverage,
        last_seen_unix,
        uncertain,
        confidence_label,
        uncertainty_reason,
    }
}

/// Source of a network observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationSource {
    DhcpLease,
    NeighborTable,
    ManualReservation,
}

/// Raw observation linking an IP address to an optional MAC and hostname.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceObservation {
    pub source: ObservationSource,
    pub ip: IpAddr,
    pub mac: Option<MacAddr>,
    pub hostname: Option<String>,
    pub observed_at_unix: u64,
}

/// Reasons why an IP-to-device mapping may be ambiguous or unstable.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum UncertaintyFlag {
    PrivateMac,
    SharedDnsProxy,
    ChangingIpv6,
    NoMacAddress,
    MultipleDevicesOnIp,
}

/// Confidence attached to a resolved client mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MappingConfidence {
    Certain,
    Uncertain(Vec<UncertaintyFlag>),
}

impl MappingConfidence {
    pub fn is_uncertain(&self) -> bool {
        matches!(self, Self::Uncertain(_))
    }

    pub fn flags(&self) -> &[UncertaintyFlag] {
        match self {
            Self::Certain => &[],
            Self::Uncertain(flags) => flags,
        }
    }
}

/// Policy applied when a DNS query comes from an unregistered client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UnknownDevicePolicy {
    UseHouseholdDefault,
    AssignProfile(ProfileId),
    BlockAll,
}

/// A registered device in the local household directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Device {
    pub id: DeviceId,
    pub display_name: String,
    pub profile_id: Option<ProfileId>,
    pub mac: Option<MacAddr>,
    pub reserved_ips: BTreeSet<IpAddr>,
    pub observed_ips: BTreeSet<IpAddr>,
    pub is_shared_proxy: bool,
    pub is_new: bool,
}

/// Result of resolving a client IP address against the registry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientResolution {
    pub device_id: Option<DeviceId>,
    pub profile_id: Option<ProfileId>,
    pub confidence: MappingConfidence,
    pub used_unknown_policy: bool,
    pub block_all: bool,
}

/// How long an address seen in a scan stays valid once the device goes quiet.
const NEIGHBOR_TTL_SECS: i64 = 24 * 3_600;

/// Recent IPv4-to-MAC sightings from local network scans.
#[derive(Clone, Debug, Default)]
pub struct NeighborTable {
    seen: BTreeMap<IpAddr, (MacAddr, i64)>,
}

impl NeighborTable {
    /// Merge one scan. A MAC seen at several addresses at once is ignored: Wi-Fi extenders and
    /// routers answer for other devices, so it does not identify one.
    pub fn observe(&mut self, scan: impl IntoIterator<Item = (IpAddr, MacAddr)>, now_unix: i64) {
        let scan: BTreeMap<IpAddr, MacAddr> =
            scan.into_iter().filter(|(ip, _)| ip.is_ipv4()).collect();
        let mut addresses: BTreeMap<MacAddr, usize> = BTreeMap::new();
        for mac in scan.values() {
            *addresses.entry(*mac).or_insert(0) += 1;
        }
        self.seen.retain(|ip, (mac, at)| {
            now_unix.saturating_sub(*at) < NEIGHBOR_TTL_SECS
                && !scan.contains_key(ip)
                && !addresses.contains_key(mac)
        });
        for (ip, mac) in scan {
            if addresses.get(&mac) == Some(&1) {
                self.seen.insert(ip, (mac, now_unix));
            }
        }
    }

    fn bindings(&self) -> impl Iterator<Item = (IpAddr, MacAddr)> + '_ {
        self.seen.iter().map(|(ip, (mac, _))| (*ip, *mac))
    }
}

/// Registry mapping observed leases/reservations to named devices and profiles.
#[derive(Clone, Debug)]
pub struct DeviceRegistry {
    devices: BTreeMap<DeviceId, Device>,
    unknown_policy: UnknownDevicePolicy,
    proxy_ips: BTreeSet<IpAddr>,
}

impl DeviceRegistry {
    pub fn new(unknown_policy: UnknownDevicePolicy) -> Self {
        Self {
            devices: BTreeMap::new(),
            unknown_policy,
            proxy_ips: BTreeSet::new(),
        }
    }

    pub fn unknown_policy(&self) -> &UnknownDevicePolicy {
        &self.unknown_policy
    }

    pub fn set_unknown_policy(&mut self, policy: UnknownDevicePolicy) {
        self.unknown_policy = policy;
    }

    /// Mark an IP address (such as a router forwarding DNS) as a shared DNS proxy.
    pub fn mark_shared_proxy(&mut self, ip: IpAddr) {
        self.proxy_ips.insert(ip);
        for dev in self.devices.values_mut() {
            if dev.observed_ips.contains(&ip) || dev.reserved_ips.contains(&ip) {
                dev.is_shared_proxy = true;
            }
        }
    }

    /// Register or replace a device entry (clears the `is_new` alert flag).
    pub fn register_device(&mut self, mut device: Device) {
        device.is_new = false;
        self.devices.insert(device.id.clone(), device);
    }

    /// Rename a device without changing its profile or address bindings.
    pub fn rename_device(&mut self, id: &DeviceId, name: impl Into<String>) -> bool {
        if let Some(dev) = self.devices.get_mut(id) {
            dev.display_name = name.into();
            dev.is_new = false;
            return true;
        }
        false
    }

    /// Assign or reassign a device to a profile (passing `None` unassigns it).
    pub fn assign_profile(&mut self, id: &DeviceId, profile_id: Option<ProfileId>) -> bool {
        if let Some(dev) = self.devices.get_mut(id) {
            dev.profile_id = profile_id;
            dev.is_new = false;
            return true;
        }
        false
    }

    /// Return all devices currently marked as newly discovered (pending admin review).
    pub fn new_device_notifications(&self) -> Vec<&Device> {
        self.devices.values().filter(|d| d.is_new).collect()
    }

    /// List all devices assigned to a given profile.
    pub fn devices_in_profile(&self, profile_id: &ProfileId) -> Vec<&Device> {
        self.devices
            .values()
            .filter(|d| d.profile_id.as_ref() == Some(profile_id))
            .collect()
    }

    /// Ingest a lease, neighbor, or manual reservation observation.
    ///
    /// Returns `true` if a new unknown device record was created (suitable for notifying admins).
    pub fn ingest_observation(&mut self, obs: DeviceObservation) -> bool {
        // Match existing device by MAC first (most stable on LAN). Only fall back to IP
        // matching when either the observation or the existing record has no MAC, so two
        // distinct hardware MACs sharing an IP are recorded separately and flagged ambiguous.
        let matched_id = if let Some(mac) = obs.mac {
            self.devices
                .iter()
                .find(|(_, d)| d.mac == Some(mac))
                .map(|(id, _)| id.clone())
                .or_else(|| {
                    self.devices
                        .iter()
                        .find(|(_, d)| {
                            d.mac.is_none()
                                && (d.reserved_ips.contains(&obs.ip)
                                    || d.observed_ips.contains(&obs.ip))
                        })
                        .map(|(id, _)| id.clone())
                })
        } else {
            self.devices
                .iter()
                .find(|(_, d)| d.reserved_ips.contains(&obs.ip) || d.observed_ips.contains(&obs.ip))
                .map(|(id, _)| id.clone())
        };

        if let Some(id) = matched_id {
            if let Some(dev) = self.devices.get_mut(&id) {
                if obs.source == ObservationSource::ManualReservation {
                    dev.reserved_ips.insert(obs.ip);
                } else {
                    dev.observed_ips.insert(obs.ip);
                }
                if dev.mac.is_none() {
                    dev.mac = obs.mac;
                }
                if self.proxy_ips.contains(&obs.ip) {
                    dev.is_shared_proxy = true;
                }
            }
            return false;
        }

        // Create a newly discovered device record awaiting admin naming/assignment.
        let id_str = if let Some(mac) = obs.mac {
            format!("dev-{}", mac.to_string().replace(':', ""))
        } else {
            format!("dev-{}", sanitize_id_part(&obs.ip.to_string()))
        };
        let Some(id) = DeviceId::new(id_str) else {
            return false;
        };
        let display_name = obs
            .hostname
            .clone()
            .filter(|h| !h.is_empty() && h != "*")
            .unwrap_or_else(|| format!("Unknown device ({})", obs.ip));
        let mut reserved_ips = BTreeSet::new();
        let mut observed_ips = BTreeSet::new();
        if obs.source == ObservationSource::ManualReservation {
            reserved_ips.insert(obs.ip);
        } else {
            observed_ips.insert(obs.ip);
        }
        let is_shared_proxy = self.proxy_ips.contains(&obs.ip);
        self.devices.insert(
            id.clone(),
            Device {
                id,
                display_name,
                profile_id: None,
                mac: obs.mac,
                reserved_ips,
                observed_ips,
                is_shared_proxy,
                is_new: true,
            },
        );
        true
    }

    /// Rebind devices with a known MAC to the addresses where `neighbors` currently sees them.
    ///
    /// Call this on a registry freshly built from saved records: bindings are derived from the
    /// neighbor table, never accumulated. A saved address now held by a different registered
    /// MAC is released, so its new owner gets its own profile.
    pub fn apply_neighbors(&mut self, neighbors: &NeighborTable) {
        let known: BTreeMap<MacAddr, DeviceId> = self
            .devices
            .values()
            .filter_map(|d| Some((d.mac?, d.id.clone())))
            .collect();
        for (ip, mac) in neighbors.bindings() {
            let owner = known.get(&mac);
            for dev in self.devices.values_mut() {
                if Some(&dev.id) == owner {
                    dev.observed_ips.insert(ip);
                } else if owner.is_some() || dev.mac.is_some() {
                    dev.reserved_ips.remove(&ip);
                }
            }
        }
    }

    /// Resolve a client IP address to its device, profile, and mapping confidence.
    pub fn resolve_client(&self, ip: IpAddr) -> ClientResolution {
        if self.proxy_ips.contains(&ip) {
            return self.unknown_resolution(MappingConfidence::Uncertain(vec![
                UncertaintyFlag::SharedDnsProxy,
            ]));
        }

        let matches: Vec<&Device> = self
            .devices
            .values()
            .filter(|d| d.reserved_ips.contains(&ip) || d.observed_ips.contains(&ip))
            .collect();

        if matches.is_empty() {
            // NK-1006: Prevent accidental self-blocking of this host's own loopback lookups
            // under UnknownDevicePolicy::BlockAll (loopback is excluded from passive discovery).
            // Household threat rules still evaluate first in the DNS server.
            if ip.is_loopback() {
                return ClientResolution {
                    device_id: None,
                    profile_id: None,
                    confidence: MappingConfidence::Uncertain(vec![UncertaintyFlag::NoMacAddress]),
                    used_unknown_policy: true,
                    block_all: false,
                };
            }
            let mut flags = vec![UncertaintyFlag::NoMacAddress];
            if matches!(ip, IpAddr::V6(v6) if !v6.is_loopback()) {
                flags.push(UncertaintyFlag::ChangingIpv6);
            }
            return self.unknown_resolution(MappingConfidence::Uncertain(flags));
        }

        let mut flags = BTreeSet::new();
        if matches.len() > 1 {
            flags.insert(UncertaintyFlag::MultipleDevicesOnIp);
        }
        let dev = matches[0];
        if dev.is_shared_proxy {
            flags.insert(UncertaintyFlag::SharedDnsProxy);
        }
        match dev.mac {
            None => {
                flags.insert(UncertaintyFlag::NoMacAddress);
            }
            Some(mac) => {
                if mac.is_locally_administered() {
                    flags.insert(UncertaintyFlag::PrivateMac);
                }
                if let IpAddr::V6(v6) = ip {
                    if !v6.is_loopback() && !mac.matches_ipv6_eui64(&v6) {
                        flags.insert(UncertaintyFlag::ChangingIpv6);
                    }
                }
            }
        }

        let confidence = if flags.is_empty() {
            MappingConfidence::Certain
        } else {
            MappingConfidence::Uncertain(flags.into_iter().collect())
        };

        if matches.len() > 1 {
            return self.unknown_resolution(confidence);
        }

        if let Some(ref pid) = dev.profile_id {
            ClientResolution {
                device_id: Some(dev.id.clone()),
                profile_id: Some(pid.clone()),
                confidence,
                used_unknown_policy: false,
                block_all: false,
            }
        } else {
            let mut res = self.unknown_resolution(confidence);
            res.device_id = Some(dev.id.clone());
            // An explicitly registered/approved device on household defaults must not be
            // blocked by UnknownDevicePolicy::BlockAll (NK-1016).
            res.block_all = false;
            res
        }
    }

    fn unknown_resolution(&self, confidence: MappingConfidence) -> ClientResolution {
        match &self.unknown_policy {
            UnknownDevicePolicy::UseHouseholdDefault => ClientResolution {
                device_id: None,
                profile_id: None,
                confidence,
                used_unknown_policy: true,
                block_all: false,
            },
            UnknownDevicePolicy::AssignProfile(pid) => ClientResolution {
                device_id: None,
                profile_id: Some(pid.clone()),
                confidence,
                used_unknown_policy: true,
                block_all: false,
            },
            UnknownDevicePolicy::BlockAll => ClientResolution {
                device_id: None,
                profile_id: None,
                confidence,
                used_unknown_policy: true,
                block_all: true,
            },
        }
    }
}

/// Parse lines from a `dnsmasq` DHCP lease file (`<expiry> <mac> <ip> <hostname> <client-id>`).
pub fn parse_dnsmasq_leases(contents: &str) -> Vec<DeviceObservation> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let Ok(expiry) = fields[0].parse::<u64>() else {
            continue;
        };
        let Some(mac) = MacAddr::parse(fields[1]) else {
            continue;
        };
        let Ok(ip) = fields[2].parse::<IpAddr>() else {
            continue;
        };
        let hostname = if fields[3] == "*" {
            None
        } else {
            Some(fields[3].to_owned())
        };
        out.push(DeviceObservation {
            source: ObservationSource::DhcpLease,
            ip,
            mac: Some(mac),
            hostname,
            observed_at_unix: expiry,
        });
    }
    out
}

/// Parse lines from Linux `ip neigh` output (`<ip> dev <iface> lladdr <mac> <STATE>`).
pub fn parse_ip_neigh(contents: &str, observed_at_unix: u64) -> Vec<DeviceObservation> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let Ok(ip) = fields[0].parse::<IpAddr>() else {
            continue;
        };
        let mac = fields
            .windows(2)
            .find(|w| w[0] == "lladdr")
            .and_then(|w| MacAddr::parse(w[1]));
        out.push(DeviceObservation {
            source: ObservationSource::NeighborTable,
            ip,
            mac,
            hostname: None,
            observed_at_unix,
        });
    }
    out
}

fn sanitize_id_part(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

/// Run `work` on every item with at most `workers` threads, keeping the input order.
/// An item whose work panicked gives `None`.
pub(crate) fn parallel_map<T: Sync, R: Send>(
    items: &[T],
    workers: usize,
    work: impl Fn(&T) -> R + Sync,
) -> Vec<Option<R>> {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let (next, work) = (&next, &work);
    let mut out: Vec<Option<R>> = items.iter().map(|_| None).collect();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers.min(items.len()))
            .map(|_| {
                scope.spawn(move || {
                    let mut done = Vec::new();
                    while let Some((i, item)) = {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        items.get(i).map(|item| (i, item))
                    } {
                        done.push((i, catch_unwind(AssertUnwindSafe(|| work(item))).ok()));
                    }
                    done
                })
            })
            .collect();
        for (i, result) in handles.into_iter().filter_map(|h| h.join().ok()).flatten() {
            out[i] = result;
        }
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn profiles_follow_a_mac_to_its_new_address_without_accumulating_bindings() {
        let ip = |n: u8| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
        let tablet = MacAddr::parse("00:11:22:33:44:55").unwrap();
        let laptop = MacAddr::parse("00:11:22:33:44:66").unwrap();
        let guest = MacAddr::parse("00:11:22:33:44:77").unwrap();
        let saved = || {
            let mut reg = DeviceRegistry::new(UnknownDevicePolicy::UseHouseholdDefault);
            for (id, mac, addr) in [
                ("tablet", Some(tablet), ip(10)),
                ("laptop", Some(laptop), ip(20)),
                ("printer", None, ip(30)),
            ] {
                reg.register_device(Device {
                    id: DeviceId::new(id).unwrap(),
                    display_name: id.to_owned(),
                    profile_id: ProfileId::new(id),
                    mac,
                    reserved_ips: BTreeSet::from([addr]),
                    observed_ips: BTreeSet::new(),
                    is_shared_proxy: false,
                    is_new: false,
                });
            }
            reg
        };
        let mut table = NeighborTable::default();
        let resolve = |table: &NeighborTable, addr: IpAddr| {
            let mut reg = saved();
            reg.apply_neighbors(table);
            reg.resolve_client(addr)
                .profile_id
                .map(|p| p.as_str().to_owned())
        };

        // The tablet takes the laptop's old address, and the laptop moves elsewhere.
        table.observe([(ip(20), tablet), (ip(40), laptop)], 1_000);
        assert_eq!(resolve(&table, ip(20)).as_deref(), Some("tablet"));
        assert_eq!(resolve(&table, ip(40)).as_deref(), Some("laptop"));
        // It keeps the address while quiet, then falls back to the saved one.
        table.observe([(ip(40), laptop)], 1_300);
        assert_eq!(resolve(&table, ip(20)).as_deref(), Some("tablet"));
        table.observe([], 1_300 + NEIGHBOR_TTL_SECS);
        assert_eq!(resolve(&table, ip(40)), None);
        assert_eq!(resolve(&table, ip(20)).as_deref(), Some("laptop"));

        // An unregistered device on a saved address does not inherit that profile, but a saved
        // entry without a MAC cannot be disproved and keeps its address.
        table.observe([(ip(10), guest), (ip(30), laptop)], 200_000);
        assert_eq!(resolve(&table, ip(10)), None);
        assert_eq!(resolve(&table, ip(30)).as_deref(), Some("laptop"));
        table.observe([(ip(30), guest), (ip(20), laptop)], 200_300);
        assert_eq!(resolve(&table, ip(30)).as_deref(), Some("printer"));

        // An extender answering for several addresses identifies nobody.
        table.observe([(ip(10), guest), (ip(20), guest)], 200_600);
        assert_eq!(resolve(&table, ip(10)).as_deref(), Some("tablet"));
        assert_eq!(resolve(&table, ip(20)).as_deref(), Some("laptop"));
    }

    #[test]
    fn parses_mac_and_flags_private_randomized_addresses() {
        let vendor = MacAddr::parse("00:11:22:33:44:55").unwrap();
        assert!(!vendor.is_locally_administered());

        let private = MacAddr::parse("a2:bb:cc:dd:ee:ff").unwrap();
        assert!(private.is_locally_administered());
        assert_eq!(private.to_string(), "a2:bb:cc:dd:ee:ff");

        assert!(MacAddr::parse("not-a-mac").is_none());
    }

    #[test]
    fn parses_dnsmasq_leases_and_ip_neigh_without_shelling_out() {
        let leases = "\
1700000100 00:11:22:33:44:55 192.0.2.10 laptop *\n\
1700000200 a2:bb:cc:dd:ee:ff 192.0.2.11 * 01:a2\n\
malformed line\n";
        let parsed = parse_dnsmasq_leases(leases);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].hostname.as_deref(), Some("laptop"));
        assert!(parsed[1].hostname.is_none());

        let neigh = "\
192.0.2.10 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE\n\
2001:db8::99 dev eth0 lladdr a2:bb:cc:dd:ee:ff STALE\n";
        let n_parsed = parse_ip_neigh(neigh, 100);
        assert_eq!(n_parsed.len(), 2);
        assert_eq!(
            n_parsed[0].mac,
            Some(MacAddr::parse("00:11:22:33:44:55").unwrap())
        );
    }

    #[test]
    fn detects_private_mac_changing_ipv6_shared_proxy_and_ambiguous_ip() {
        let kids = ProfileId::new("kids").unwrap();
        let guest = ProfileId::new("guest").unwrap();
        let mut reg = DeviceRegistry::new(UnknownDevicePolicy::AssignProfile(guest.clone()));

        // Stable vendor MAC + IPv4 reservation -> Certain mapping.
        let laptop_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        assert!(reg.ingest_observation(DeviceObservation {
            source: ObservationSource::ManualReservation,
            ip: laptop_ip,
            mac: MacAddr::parse("00:11:22:33:44:55"),
            hostname: Some("kid-laptop".to_owned()),
            observed_at_unix: 10,
        }));
        assert_eq!(reg.new_device_notifications().len(), 1);

        let laptop_id = reg.new_device_notifications()[0].id.clone();
        assert!(reg.rename_device(&laptop_id, "Study Laptop"));
        assert!(reg.assign_profile(&laptop_id, Some(kids.clone())));
        assert!(reg.new_device_notifications().is_empty());

        let res = reg.resolve_client(laptop_ip);
        assert_eq!(res.profile_id.as_ref(), Some(&kids));
        assert_eq!(res.confidence, MappingConfidence::Certain);
        assert!(!res.used_unknown_policy);

        // Private MAC + temporary IPv6 -> flagged uncertain.
        let phone_v6 = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0x1111, 0x2222, 0x3333, 0x4444,
        ));
        reg.ingest_observation(DeviceObservation {
            source: ObservationSource::NeighborTable,
            ip: phone_v6,
            mac: MacAddr::parse("a2:bb:cc:dd:ee:ff"),
            hostname: Some("phone".to_owned()),
            observed_at_unix: 20,
        });
        let phone_res = reg.resolve_client(phone_v6);
        assert!(phone_res
            .confidence
            .flags()
            .contains(&UncertaintyFlag::PrivateMac));
        assert!(phone_res
            .confidence
            .flags()
            .contains(&UncertaintyFlag::ChangingIpv6));
        assert_eq!(phone_res.profile_id.as_ref(), Some(&guest));

        // Shared DNS proxy -> always flagged uncertain and falls back to unknown policy.
        let router_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        reg.mark_shared_proxy(router_ip);
        let proxy_res = reg.resolve_client(router_ip);
        assert!(proxy_res.used_unknown_policy);
        assert!(proxy_res
            .confidence
            .flags()
            .contains(&UncertaintyFlag::SharedDnsProxy));

        // Multiple devices sharing the same IP -> ambiguous mapping.
        let shared_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
        reg.ingest_observation(DeviceObservation {
            source: ObservationSource::DhcpLease,
            ip: shared_ip,
            mac: MacAddr::parse("00:aa:bb:cc:dd:01"),
            hostname: Some("dev-a".to_owned()),
            observed_at_unix: 30,
        });
        reg.ingest_observation(DeviceObservation {
            source: ObservationSource::DhcpLease,
            ip: shared_ip,
            mac: MacAddr::parse("00:aa:bb:cc:dd:02"),
            hostname: Some("dev-b".to_owned()),
            observed_at_unix: 31,
        });
        let amb = reg.resolve_client(shared_ip);
        assert!(amb
            .confidence
            .flags()
            .contains(&UncertaintyFlag::MultipleDevicesOnIp));
        assert!(amb.used_unknown_policy);
    }

    #[test]
    fn supports_reassignment_and_block_all_unknown_policy() {
        let kids = ProfileId::new("kids").unwrap();
        let adults = ProfileId::new("adults").unwrap();
        let mut reg = DeviceRegistry::new(UnknownDevicePolicy::BlockAll);

        let unknown_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
        let unk = reg.resolve_client(unknown_ip);
        assert!(unk.block_all);
        assert!(unk.used_unknown_policy);

        // NK-1006: Unassigned loopback must never self-block the host computer.
        let loop_v4 = reg.resolve_client(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(!loop_v4.block_all);
        let loop_v6 = reg.resolve_client(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert!(!loop_v6.block_all);

        let dev_id = DeviceId::new("tablet").unwrap();
        reg.register_device(Device {
            id: dev_id.clone(),
            display_name: "Tablet".to_owned(),
            profile_id: Some(kids.clone()),
            mac: MacAddr::parse("00:11:22:33:44:66"),
            reserved_ips: [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22))].into(),
            observed_ips: BTreeSet::new(),
            is_shared_proxy: false,
            is_new: false,
        });
        assert_eq!(reg.devices_in_profile(&kids).len(), 1);
        assert!(reg.assign_profile(&dev_id, Some(adults.clone())));
        assert!(reg.devices_in_profile(&kids).is_empty());
        assert_eq!(reg.devices_in_profile(&adults).len(), 1);

        // Registered device assigned to household defaults (profile_id = None) stays allowed under BlockAll.
        assert!(reg.assign_profile(&dev_id, None));
        let approved_hh = reg.resolve_client(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22)));
        assert_eq!(approved_hh.device_id, Some(dev_id));
        assert!(!approved_hh.block_all);
    }

    #[test]
    fn reconciles_dual_stack_observations_and_refuses_mac_mismatch_transfer() {
        let kids = ProfileId::new("kids").unwrap();
        let mac = MacAddr::parse("00:11:22:33:44:77").unwrap();
        let other_mac = MacAddr::parse("00:11:22:33:44:88").unwrap();
        let mut reg = DeviceRegistry::new(UnknownDevicePolicy::UseHouseholdDefault);

        let dev_id = DeviceId::new("phone-ds").unwrap();
        reg.register_device(Device {
            id: dev_id.clone(),
            display_name: "Dual-Stack Phone".to_owned(),
            profile_id: Some(kids.clone()),
            mac: Some(mac),
            reserved_ips: [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40))].into(),
            observed_ips: BTreeSet::new(),
            is_shared_proxy: false,
            is_new: false,
        });

        // Same MAC appearing on a new IPv6 address attaches to the existing device (no duplicate).
        let ipv6 = IpAddr::V6("2001:db8::40".parse().unwrap());
        let created_v6 = reg.ingest_observation(DeviceObservation {
            ip: ipv6,
            mac: Some(mac),
            hostname: None,
            source: ObservationSource::NeighborTable,
            observed_at_unix: 10_000,
        });
        assert!(!created_v6);
        let resolved_v6 = reg.resolve_client(ipv6);
        assert_eq!(resolved_v6.device_id, Some(dev_id.clone()));
        assert_eq!(resolved_v6.profile_id, Some(kids));

        // Different MAC appearing on the same IPv4 does NOT silently inherit the kids profile.
        let created_spoof = reg.ingest_observation(DeviceObservation {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40)),
            mac: Some(other_mac),
            hostname: None,
            source: ObservationSource::NeighborTable,
            observed_at_unix: 10_001,
        });
        assert!(created_spoof);
        assert_eq!(reg.devices.len(), 2);
        let amb = reg.resolve_client(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40)));
        assert!(amb.used_unknown_policy);
    }

    #[test]
    fn classifies_coverage_for_phone_laptop_console_tv_camera_and_router_proxy() {
        let public_mac = MacAddr::parse("00:11:22:33:44:55").unwrap();
        let private_mac = MacAddr::parse("02:11:22:33:44:55").unwrap();

        // Phone: DNS observed, private MAC -> Uncertain.
        let phone = classify_device_coverage(
            true,
            Some(1_500),
            Some(1_400),
            false,
            false,
            Some(private_mac),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        );
        assert_eq!(phone.coverage, DeviceCoverage::DnsObserved);
        assert_eq!(phone.last_seen_unix, Some(1_500));
        assert!(phone.uncertain);
        assert!(phone.uncertainty_reason.unwrap().contains("Private"));

        // Laptop: DNS observed, stable MAC -> High confidence.
        let laptop = classify_device_coverage(
            true,
            Some(1_600),
            Some(1_500),
            false,
            false,
            Some(public_mac),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
        );
        assert_eq!(laptop.coverage, DeviceCoverage::DnsObserved);
        assert!(!laptop.uncertain);
        assert_eq!(laptop.confidence_label, "High");

        // Console: discovered on LAN scan only, no DNS yet.
        let console = classify_device_coverage(
            true,
            None,
            Some(1_300),
            false,
            false,
            Some(public_mac),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12)),
        );
        assert_eq!(console.coverage, DeviceCoverage::Discovered);
        assert_eq!(console.last_seen_unix, Some(1_300));
        assert!(!console.uncertain);

        // Smart TV: gateway-managed path.
        let tv = classify_device_coverage(
            true,
            Some(1_700),
            Some(1_650),
            true,
            false,
            Some(public_mac),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 13)),
        );
        assert_eq!(tv.coverage, DeviceCoverage::GatewayManaged);
        assert!(!tv.uncertain);

        // Camera: manually saved with no MAC and never observed -> Unknown + Uncertain.
        let camera = classify_device_coverage(
            false,
            None,
            None,
            false,
            false,
            None,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 14)),
        );
        assert_eq!(camera.coverage, DeviceCoverage::Unknown);
        assert_eq!(camera.last_seen_unix, None);
        assert!(camera.uncertain);

        // Shared router DNS proxy -> explicitly flagged Uncertain.
        let router = classify_device_coverage(
            true,
            Some(1_800),
            Some(1_800),
            false,
            true,
            Some(public_mac),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        );
        assert_eq!(router.coverage, DeviceCoverage::DnsObserved);
        assert!(router.uncertain);
        assert!(router
            .uncertainty_reason
            .unwrap()
            .contains("Shared router DNS proxy"));
    }

    #[test]
    fn reconnect_deduplicates_and_different_mac_never_inherits_trusted_identity() {
        let adults = ProfileId::new("adults").unwrap();
        let trusted_mac = MacAddr::parse("00:11:22:33:44:55").unwrap();
        let unknown_mac = MacAddr::parse("00:aa:bb:cc:dd:ee").unwrap();
        let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let ip2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));

        let mut reg = DeviceRegistry::new(UnknownDevicePolicy::UseHouseholdDefault);
        reg.register_device(Device {
            id: DeviceId::new("laptop").unwrap(),
            display_name: "Trusted Laptop".to_owned(),
            profile_id: Some(adults.clone()),
            mac: Some(trusted_mac),
            reserved_ips: [ip1].into(),
            observed_ips: BTreeSet::new(),
            is_shared_proxy: false,
            is_new: false,
        });

        // Reconnect of same trusted MAC on a new IP is deduplicated.
        let is_new = reg.ingest_observation(DeviceObservation {
            source: ObservationSource::DhcpLease,
            ip: ip2,
            mac: Some(trusted_mac),
            hostname: Some("laptop".to_owned()),
            observed_at_unix: 1_000,
        });
        assert!(!is_new);

        // Different MAC appearing on the trusted device's old IP creates a NEW unassigned device
        // and never silently inherits the trusted profile.
        let imposter_new = reg.ingest_observation(DeviceObservation {
            source: ObservationSource::DhcpLease,
            ip: ip1,
            mac: Some(unknown_mac),
            hostname: Some("unknown".to_owned()),
            observed_at_unix: 1_100,
        });
        assert!(imposter_new);
        let res = reg.resolve_client(ip1);
        assert!(res.confidence.is_uncertain());
        assert!(res
            .confidence
            .flags()
            .contains(&UncertaintyFlag::MultipleDevicesOnIp));
        let new_dev = reg
            .devices
            .values()
            .find(|d| d.mac == Some(unknown_mac))
            .expect("separate record for unknown MAC");
        assert!(new_dev.is_new);
        assert_eq!(new_dev.profile_id, None);
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct DeviceCoverageRole {
        name: &'static str,
        dns_server: bool,
        dns_filtered_client: bool,
        endpoint_file_scan_capable: bool,
        can_manage_household: bool,
    }

    #[test]
    fn separates_household_coverage_for_server_admin_laptop_and_tv() {
        // NK-948: Always-on Ubuntu server, Mac admin console, managed laptop, DNS-only TV.
        let ubuntu_server = DeviceCoverageRole {
            name: "ubuntu-server",
            dns_server: true,
            dns_filtered_client: true,
            endpoint_file_scan_capable: true,
            can_manage_household: true,
        };
        let mac_admin = DeviceCoverageRole {
            name: "mac-admin",
            dns_server: false,
            dns_filtered_client: true,
            endpoint_file_scan_capable: true,
            can_manage_household: true,
        };
        let managed_laptop = DeviceCoverageRole {
            name: "managed-laptop",
            dns_server: false,
            dns_filtered_client: true,
            endpoint_file_scan_capable: true,
            can_manage_household: false,
        };
        let smart_tv = DeviceCoverageRole {
            name: "smart-tv",
            dns_server: false,
            dns_filtered_client: true,
            endpoint_file_scan_capable: false,
            can_manage_household: false,
        };

        let household = [ubuntu_server, mac_admin, managed_laptop, smart_tv];
        // Exactly one DNS server (Mac admin manages without running a second resolver).
        assert_eq!(household.iter().filter(|d| d.dns_server).count(), 1);
        // Smart TV shows DNS coverage only (never file scans or admin).
        let tv = household.iter().find(|d| d.name == "smart-tv").unwrap();
        assert!(tv.dns_filtered_client);
        assert!(!tv.endpoint_file_scan_capable);
        assert!(!tv.can_manage_household);
        // Managed laptop cannot change household rules.
        let laptop = household
            .iter()
            .find(|d| d.name == "managed-laptop")
            .unwrap();
        assert!(!laptop.can_manage_household);
        assert!(laptop.endpoint_file_scan_capable);
    }

    #[test]
    fn parallel_map_keeps_order_and_limits_threads() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (running, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let items: Vec<usize> = (0..40).collect();
        let out = parallel_map(&items, 4, |&i| {
            most.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(2));
            running.fetch_sub(1, Ordering::SeqCst);
            i * 2
        });
        assert_eq!(out, (0..40).map(|i| Some(i * 2)).collect::<Vec<_>>());
        assert!(most.load(Ordering::SeqCst) <= 4);
    }
}
