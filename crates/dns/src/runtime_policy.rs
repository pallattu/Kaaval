//! Client CIDR allowlisting, live device-profile resolution, and schedule state.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use kaaval_core::{Action, ProfileId};
use kaaval_devices::{DeviceRegistry, MacAddr, NeighborTable, UnknownDevicePolicy};
use kaaval_scheduler::{
    evaluate_schedule, local_instant_with_offset, LocalInstant, ScheduleRule, TemporaryOverride,
};

use crate::server::ProfileResolver;

/// Parsed IPv4 or IPv6 CIDR prefix for restricting allowed DNS clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientCidr {
    V4 { addr: u32, prefix: u8 },
    V6 { addr: u128, prefix: u8 },
}

impl ClientCidr {
    /// Parse a CIDR string such as `192.168.1.0/24`, `127.0.0.1/32`, or `fd00::/8`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (ip_str, prefix_str) = match trimmed.split_once('/') {
            Some((a, b)) => (a.trim(), Some(b.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("invalid client IP or CIDR '{trimmed}'"))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_str {
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|_| format!("invalid IPv4 prefix length '{p}'"))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(format!("IPv4 prefix length {prefix} exceeds 32"));
                }
                Ok(Self::V4 {
                    addr: u32::from(v4),
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_str {
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|_| format!("invalid IPv6 prefix length '{p}'"))?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(format!("IPv6 prefix length {prefix} exceeds 128"));
                }
                Ok(Self::V6 {
                    addr: u128::from(v6),
                    prefix,
                })
            }
        }
    }

    /// True if `ip` belongs to this CIDR prefix.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { addr, prefix }, IpAddr::V4(candidate)) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                (u32::from(candidate) & mask) == (addr & mask)
            }
            (Self::V6 { addr, prefix }, IpAddr::V6(candidate)) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                (u128::from(candidate) & mask) == (addr & mask)
            }
            _ => false,
        }
    }
}

impl fmt::Display for ClientCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 { addr, prefix } => {
                let ip = std::net::Ipv4Addr::from(addr);
                write!(f, "{ip}/{prefix}")
            }
            Self::V6 { addr, prefix } => {
                let ip = std::net::Ipv6Addr::from(addr);
                write!(f, "{ip}/{prefix}")
            }
        }
    }
}

/// Live client-to-profile resolver backed by an atomically swappable [`DeviceRegistry`].
pub struct DynamicProfileResolver {
    registry: RwLock<Arc<DeviceRegistry>>,
    sources: Mutex<ResolverSources>,
}

/// Inputs the live registry is rebuilt from, so saved records stay separate from sightings.
struct ResolverSources {
    saved: DeviceRegistry,
    neighbors: NeighborTable,
}

impl Default for DynamicProfileResolver {
    fn default() -> Self {
        Self::new(DeviceRegistry::new(
            UnknownDevicePolicy::UseHouseholdDefault,
        ))
    }
}

impl DynamicProfileResolver {
    pub fn new(registry: DeviceRegistry) -> Self {
        Self {
            registry: RwLock::new(Arc::new(registry.clone())),
            sources: Mutex::new(ResolverSources {
                saved: registry,
                neighbors: NeighborTable::default(),
            }),
        }
    }

    /// Replace the saved device records, keeping recent network sightings.
    pub fn update(&self, registry: DeviceRegistry) {
        self.rebuild(|sources| sources.saved = registry);
    }

    /// Merge a network scan so profiles follow devices whose address changed.
    pub fn observe_neighbors(
        &self,
        scan: impl IntoIterator<Item = (IpAddr, MacAddr)>,
        now_unix: i64,
    ) {
        self.rebuild(|sources| sources.neighbors.observe(scan, now_unix));
    }

    fn rebuild(&self, change: impl FnOnce(&mut ResolverSources)) {
        let Ok(mut sources) = self.sources.lock() else {
            return;
        };
        change(&mut sources);
        let mut live = sources.saved.clone();
        live.apply_neighbors(&sources.neighbors);
        if let Ok(mut guard) = self.registry.write() {
            *guard = Arc::new(live);
        }
    }

    pub fn resolve_block_all(&self, client: SocketAddr) -> bool {
        self.registry
            .read()
            .ok()
            .map(|reg| reg.resolve_client(client.ip()).block_all)
            .unwrap_or(false)
    }
}

impl ProfileResolver for DynamicProfileResolver {
    fn profile_for_client(&self, client: SocketAddr) -> Option<ProfileId> {
        self.registry
            .read()
            .ok()
            .and_then(|reg| reg.resolve_client(client.ip()).profile_id)
    }

    fn is_client_blocked(&self, client: SocketAddr) -> bool {
        self.resolve_block_all(client)
    }
}

/// Live schedules and temporary overrides evaluated before domain rules.
#[derive(Clone, Debug, Default)]
pub struct ScheduleState {
    pub schedules: Vec<ScheduleRule>,
    pub overrides: Vec<TemporaryOverride>,
    pub utc_offset_secs: i32,
}

impl ScheduleState {
    pub fn evaluate_now(&self, profile_id: &ProfileId, now_unix: i64) -> Option<Action> {
        let instant: LocalInstant = local_instant_with_offset(now_unix, self.utc_offset_secs);
        evaluate_schedule(profile_id, &instant, &self.overrides, &self.schedules).map(|d| match d {
            kaaval_scheduler::ScheduleDecision::Override { action, .. }
            | kaaval_scheduler::ScheduleDecision::Schedule { action, .. } => action,
        })
    }
}

/// Wall-clock source for Unix epoch seconds (injectable for schedule/override tests).
pub trait WallClock: Send + Sync + 'static {
    fn unix_secs(&self) -> i64;
}

/// Production wall clock backed by `std::time::SystemTime`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemWallClock;

impl WallClock for SystemWallClock {
    fn unix_secs(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn client_cidr_matches_ipv4_and_ipv6_ranges() {
        let v4 = ClientCidr::parse("192.168.1.0/24").unwrap();
        assert!(v4.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))));
        assert!(!v4.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 42))));
        assert!(!v4.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        let v6 = ClientCidr::parse("fd00::/8").unwrap();
        assert!(v6.contains(IpAddr::V6("fd12:3456::1".parse().unwrap())));
        assert!(!v6.contains(IpAddr::V6("2001:db8::1".parse().unwrap())));

        assert!(ClientCidr::parse("192.168.1.0/33").is_err());
        assert!(ClientCidr::parse("not-a-cidr").is_err());
    }
}
