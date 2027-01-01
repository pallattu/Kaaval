//! Loopback DNS listener, upstream forwarder, and policy-gated handler.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};
use kaaval_core::{Action, DomainName, ProfileId};
use kaaval_policy::safesearch::safe_search_cname;
use kaaval_policy::security::{SecurityMatch, SecuritySnapshot};
use kaaval_policy::PolicySnapshot;
use rustls::crypto::SecureRandom;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::alerts::{SecurityAlert, SecurityAlertStore};
use crate::anomaly::DnsAnomalyDetector;
use crate::cache::{evict_oldest, CacheKey, Clock, DnsCache, SystemClock};
use crate::runtime_policy::{ClientCidr, ScheduleState, SystemWallClock, WallClock};

/// Default unprivileged port used when configuring local loopback tests (avoids mDNS on 5353).
pub const DEFAULT_LOOPBACK_PORT: u16 = 5354;

/// Conservative classic UDP DNS payload limit before truncation triggers TCP fallback.
const MAX_UDP_RESPONSE_LEN: usize = 512;

/// Maximum DNS message size allowed on wire (RFC 1035 TCP 2-byte length limit).
const MAX_DNS_MESSAGE_LEN: usize = 65_535;

/// Maximum distinct DNS client IPs tracked in the passive "new devices" inbox.
const MAX_SEEN_CLIENTS: usize = 512;

/// UDP questions worked on at once. Further ones are dropped, and clients ask again.
const MAX_UDP_TASKS: usize = 1_024;

/// Open TCP and DNS-over-TLS connections, in total and from one address.
const MAX_STREAM_CLIENTS: usize = 256;
const MAX_STREAMS_PER_CLIENT: usize = 64;

/// Time allowed to send a reply over TCP or TLS.
const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum DNS activity log entries kept in memory.
pub const MAX_ACTIVITY_LOG_ENTRIES: usize = 1_000;

/// Default retention window (24 hours) for in-memory DNS activity log entries.
pub const DEFAULT_ACTIVITY_RETENTION_SECS: i64 = 86_400;

/// A single in-memory DNS lookup record shown on the Activity page.
///
/// Only the requested domain name, client IP, profile, decision, and timestamp are stored;
/// never full URLs, query contents, or disk logs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivityEntry {
    pub timestamp_unix: i64,
    pub client_ip: IpAddr,
    pub profile_id: Option<ProfileId>,
    pub domain: String,
    pub action: Action,
    pub reason: String,
}

/// Upper bound on UDP receive buffer for incoming EDNS queries.
const MAX_UDP_RECV_LEN: usize = 4_096;

/// Hard cap on configured retries to prevent runaway retry loops.
const MAX_ALLOWED_RETRIES: u8 = 5;

/// Response sent when a policy rule blocks a DNS lookup.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BlockResponseMode {
    /// Return NXDOMAIN (default).
    #[default]
    NxDomain,
    /// Return REFUSED.
    Refused,
    /// Return `0.0.0.0` for A and `::` for AAAA, NXDOMAIN for other record types.
    UnspecifiedIp,
}

/// Maps a client socket address to an optional household profile ID.
pub trait ProfileResolver: Send + Sync + 'static {
    fn profile_for_client(&self, client: SocketAddr) -> Option<ProfileId>;

    /// True when the unknown-device policy explicitly blocks this unregistered client.
    fn is_client_blocked(&self, _client: SocketAddr) -> bool {
        false
    }
}

/// Always returns the same profile (or `None` for household-only evaluation).
#[derive(Clone, Debug, Default)]
pub struct StaticProfileResolver(pub Option<ProfileId>);

impl ProfileResolver for StaticProfileResolver {
    fn profile_for_client(&self, _client: SocketAddr) -> Option<ProfileId> {
        self.0.clone()
    }
}

/// Maps specific client IP addresses to profile IDs (useful for testing and local setups).
#[derive(Clone, Debug, Default)]
pub struct ClientMapProfileResolver {
    map: HashMap<IpAddr, ProfileId>,
}

impl ClientMapProfileResolver {
    pub fn new(map: HashMap<IpAddr, ProfileId>) -> Self {
        Self { map }
    }
}

impl ProfileResolver for ClientMapProfileResolver {
    fn profile_for_client(&self, client: SocketAddr) -> Option<ProfileId> {
        self.map.get(&client.ip()).cloned()
    }
}

/// Optional DNS-over-TLS (RFC 7858) upstream settings.
///
/// When configured, upstream lookups are strictly sent over TLS with hostname
/// and CA verification; failures never silently downgrade to plaintext UDP/TCP.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpstreamTlsConfig {
    pub server_name: String,
    pub ca_cert_path: PathBuf,
}

/// Explicit upstream forwarding configuration (no OS fallback).
#[derive(Clone, Debug)]
pub struct UpstreamConfig {
    pub servers: Vec<SocketAddr>,
    pub timeout: Duration,
    pub max_retries: u8,
    pub retry_backoff: Duration,
    pub tls: Option<UpstreamTlsConfig>,
}

impl UpstreamConfig {
    pub fn new(servers: Vec<SocketAddr>) -> Self {
        Self {
            servers,
            timeout: Duration::from_millis(1500),
            max_retries: 1,
            retry_backoff: Duration::from_millis(50),
            tls: None,
        }
    }
}

/// Configuration for the DNS forwarding server.
///
/// Defaults to loopback-only and unprivileged ports via [`DnsConfig::loopback`].
/// LAN binding and port 53 require explicit opt-in flags and client CIDR ranges.
#[derive(Clone, Debug)]
pub struct DnsConfig {
    pub bind_addr: SocketAddr,
    pub allow_lan: bool,
    pub allow_privileged_port: bool,
    pub allowed_clients: Vec<ClientCidr>,
    pub upstream: UpstreamConfig,
    pub block_mode: BlockResponseMode,
    pub block_dns_rebinding: bool,
    pub per_client_qps_limit: u32,
    pub enable_0x20_randomization: bool,
    pub cache_max_entries: usize,
    pub cache_max_ttl: Duration,
    pub max_in_flight: usize,
}

impl DnsConfig {
    /// Construct a safe loopback-only configuration bound to `127.0.0.1:<port>`.
    pub fn loopback(port: u16, upstream_servers: Vec<SocketAddr>) -> Self {
        Self {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            allow_lan: false,
            allow_privileged_port: false,
            allowed_clients: Vec::new(),
            upstream: UpstreamConfig::new(upstream_servers),
            block_mode: BlockResponseMode::NxDomain,
            block_dns_rebinding: true,
            per_client_qps_limit: 120,
            enable_0x20_randomization: false,
            cache_max_entries: 1024,
            cache_max_ttl: Duration::from_secs(3600),
            max_in_flight: 128,
        }
    }

    /// Validate bind address, port, explicit upstreams, retry bounds, and loop prevention.
    pub fn validate(&self) -> Result<(), DnsError> {
        if !self.bind_addr.ip().is_loopback() {
            if !self.allow_lan {
                return Err(DnsError::NonLoopbackBind(self.bind_addr));
            }
            if self.allowed_clients.is_empty() {
                return Err(DnsError::InvalidConfig(
                    "allow_lan requires at least one explicit allowed_clients CIDR range",
                ));
            }
        }
        if self.bind_addr.port() != 0 && self.bind_addr.port() < 1024 && !self.allow_privileged_port
        {
            return Err(DnsError::PrivilegedPort(self.bind_addr.port()));
        }
        if self.upstream.servers.is_empty() {
            return Err(DnsError::NoUpstreams);
        }
        if self.upstream.timeout.is_zero() {
            return Err(DnsError::InvalidConfig("upstream timeout must be > 0"));
        }
        if self.upstream.max_retries > MAX_ALLOWED_RETRIES {
            return Err(DnsError::InvalidConfig(
                "upstream max_retries exceeds safety limit of 5",
            ));
        }
        if self.max_in_flight == 0 {
            return Err(DnsError::InvalidConfig("max_in_flight must be >= 1"));
        }
        if let Some(ref tls) = self.upstream.tls {
            ServerName::try_from(tls.server_name.clone())
                .map_err(|_| DnsError::InvalidConfig("invalid upstream TLS server_name"))?;
            if tls.ca_cert_path.as_os_str().is_empty() {
                return Err(DnsError::InvalidConfig(
                    "upstream TLS ca_cert_path must not be empty",
                ));
            }
        }
        if self.bind_addr.port() != 0 {
            for &server in &self.upstream.servers {
                if server == self.bind_addr {
                    return Err(DnsError::UpstreamLoop(server));
                }
            }
        }
        Ok(())
    }
}

/// Errors produced by DNS configuration validation or server startup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DnsError {
    NonLoopbackBind(SocketAddr),
    PrivilegedPort(u16),
    NoUpstreams,
    UpstreamLoop(SocketAddr),
    InvalidConfig(&'static str),
    Io(String),
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackBind(addr) => {
                write!(f, "loopback-only server refuses non-loopback bind {addr}")
            }
            Self::PrivilegedPort(port) => {
                write!(
                    f,
                    "unprivileged loopback prototype requires port 0 or >= 1024, got {port}"
                )
            }
            Self::NoUpstreams => f.write_str("at least one explicit upstream server is required"),
            Self::UpstreamLoop(addr) => {
                write!(
                    f,
                    "upstream server {addr} points back to the listener address"
                )
            }
            Self::InvalidConfig(msg) => write!(f, "invalid DNS configuration: {msg}"),
            Self::Io(msg) => write!(f, "DNS I/O error: {msg}"),
        }
    }
}

impl std::error::Error for DnsError {}

impl From<std::io::Error> for DnsError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

/// Default freshness window for recent upstream health checks (5 minutes, NK-1009).
pub const HEALTH_MAX_AGE_SECS: i64 = 300;

/// Aggregate operational counters (no raw query domains or client histories).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DnsMetricsSnapshot {
    pub allowed_queries: u64,
    pub blocked_queries: u64,
    pub security_blocks: u64,
    pub cache_hits: u64,
    pub upstream_requests: u64,
    pub upstream_failures: u64,
    pub last_upstream_ok_unix: i64,
    pub last_upstream_err_unix: i64,
    pub last_upstream_seq: u64,
    pub last_upstream_ok: bool,
    pub malformed_queries: u64,
    pub loop_rejections: u64,
    pub tcp_fallbacks: u64,
    pub refused_clients: u64,
    pub rate_limited_queries: u64,
    /// Questions or connections dropped because this computer was at its own limit.
    pub overloaded_queries: u64,
}

impl DnsMetricsSnapshot {
    /// Returns `Some(true)` if the latest completed upstream check succeeded within
    /// `max_age_secs`, `Some(false)` if it failed within `max_age_secs`, or `None` when
    /// idle or expired (NK-1009).
    pub fn recent_upstream_health_at(&self, now_unix: i64, max_age_secs: i64) -> Option<bool> {
        if self.last_upstream_seq == 0 {
            return None;
        }
        let last_ts = if self.last_upstream_ok {
            self.last_upstream_ok_unix
        } else {
            self.last_upstream_err_unix
        };
        if last_ts <= 0 || now_unix.saturating_sub(last_ts) > max_age_secs {
            return None;
        }
        Some(self.last_upstream_ok)
    }

    /// Returns the most recent upstream health without expiry (prefer `recent_upstream_health_at`).
    pub fn recent_upstream_health(&self) -> Option<bool> {
        if self.last_upstream_seq == 0 {
            if self.last_upstream_ok_unix == 0 && self.last_upstream_err_unix == 0 {
                return None;
            }
            return Some(self.last_upstream_ok_unix >= self.last_upstream_err_unix);
        }
        Some(self.last_upstream_ok)
    }
}

#[derive(Default)]
struct DnsMetrics {
    allowed_queries: AtomicU64,
    blocked_queries: AtomicU64,
    security_blocks: AtomicU64,
    cache_hits: AtomicU64,
    upstream_requests: AtomicU64,
    upstream_failures: AtomicU64,
    last_upstream_ok_unix: AtomicI64,
    last_upstream_err_unix: AtomicI64,
    last_upstream_seq: AtomicU64,
    last_upstream_ok: AtomicBool,
    malformed_queries: AtomicU64,
    loop_rejections: AtomicU64,
    tcp_fallbacks: AtomicU64,
    refused_clients: AtomicU64,
    rate_limited_queries: AtomicU64,
    overloaded_queries: AtomicU64,
}

impl DnsMetrics {
    fn record_upstream_outcome(&self, ok: bool, now_unix: i64) {
        if ok {
            self.last_upstream_ok_unix
                .store(now_unix, Ordering::Relaxed);
        } else {
            self.upstream_failures.fetch_add(1, Ordering::Relaxed);
            self.last_upstream_err_unix
                .store(now_unix, Ordering::Relaxed);
        }
        self.last_upstream_ok.store(ok, Ordering::Relaxed);
        self.last_upstream_seq.fetch_add(1, Ordering::Release);
    }

    fn snapshot(&self) -> DnsMetricsSnapshot {
        let seq = self.last_upstream_seq.load(Ordering::Acquire);
        DnsMetricsSnapshot {
            allowed_queries: self.allowed_queries.load(Ordering::Relaxed),
            blocked_queries: self.blocked_queries.load(Ordering::Relaxed),
            security_blocks: self.security_blocks.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            upstream_requests: self.upstream_requests.load(Ordering::Relaxed),
            upstream_failures: self.upstream_failures.load(Ordering::Relaxed),
            last_upstream_ok_unix: self.last_upstream_ok_unix.load(Ordering::Relaxed),
            last_upstream_err_unix: self.last_upstream_err_unix.load(Ordering::Relaxed),
            last_upstream_seq: seq,
            last_upstream_ok: self.last_upstream_ok.load(Ordering::Relaxed),
            malformed_queries: self.malformed_queries.load(Ordering::Relaxed),
            loop_rejections: self.loop_rejections.load(Ordering::Relaxed),
            tcp_fallbacks: self.tcp_fallbacks.load(Ordering::Relaxed),
            refused_clients: self.refused_clients.load(Ordering::Relaxed),
            rate_limited_queries: self.rate_limited_queries.load(Ordering::Relaxed),
            overloaded_queries: self.overloaded_queries.load(Ordering::Relaxed),
        }
    }
}

struct SharedState {
    listen_addr: SocketAddr,
    allowed_clients: Vec<ClientCidr>,
    upstream: UpstreamConfig,
    upstream_servers: RwLock<Vec<SocketAddr>>,
    upstream_tls: Option<(TlsConnector, ServerName<'static>)>,
    block_mode: BlockResponseMode,
    block_dns_rebinding: bool,
    per_client_qps_limit: u32,
    enable_0x20_randomization: bool,
    rate_limiter: Mutex<ClientRateLimiter>,
    anomaly_detector: Mutex<DnsAnomalyDetector>,
    security: RwLock<Arc<SecuritySnapshot>>,
    policy: RwLock<Arc<PolicySnapshot>>,
    schedules: RwLock<Arc<ScheduleState>>,
    safe_search_profiles: RwLock<BTreeSet<ProfileId>>,
    local_rewrites: RwLock<BTreeMap<String, IpAddr>>,
    blocklist_domains: RwLock<BTreeSet<String>>,
    profile_resolver: Arc<dyn ProfileResolver>,
    cache: Mutex<DnsCache>,
    clock: Arc<dyn Clock>,
    wall_clock: Arc<dyn WallClock>,
    metrics: DnsMetrics,
    seen_clients: Mutex<BTreeMap<IpAddr, i64>>,
    activity_log_enabled: AtomicBool,
    activity_log: Mutex<VecDeque<ActivityEntry>>,
    security_alerts: Mutex<SecurityAlertStore>,
    filtering_paused_until_unix: AtomicI64,
    in_flight: Semaphore,
    udp_tasks: Arc<Semaphore>,
    streams: Mutex<BTreeMap<IpAddr, usize>>,
    random: &'static dyn SecureRandom,
    last_upstream_server: Mutex<Option<SocketAddr>>,
}

/// Control handle for a running [`DnsServer`].
#[derive(Clone)]
pub struct DnsHandle {
    local_addr: SocketAddr,
    state: Arc<SharedState>,
    shutdown_tx: watch::Sender<bool>,
}

/// Read-only summary of active upstream DNS forwarding and fallback behavior (NK-806).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpstreamSummary {
    pub servers: Vec<SocketAddr>,
    pub active_server: Option<SocketAddr>,
    pub tls_server_name: Option<String>,
    pub protective_provider: Option<&'static str>,
    pub mixed_filtering_warning: Option<String>,
    pub fallback_behavior: &'static str,
}

/// Identify whether a single upstream server is a known malware-filtering provider (NK-806).
pub fn classify_single_protective_upstream(
    addr: SocketAddr,
    tls_server_name: Option<&str>,
) -> Option<&'static str> {
    if let Some(host) = tls_server_name {
        let h = host.trim().to_ascii_lowercase();
        if h == "dns.quad9.net" || h == "dns11.quad9.net" {
            return Some("Quad9 (malware filtering)");
        }
        if h == "security.cloudflare-dns.com" {
            return Some("Cloudflare Security (malware filtering)");
        }
        if h == "family.cloudflare-dns.com" {
            return Some("Cloudflare Family (malware + adult filtering)");
        }
        if h == "family.adguard-dns.com" {
            return Some("AdGuard Family (malware + adult filtering)");
        }
        if h == "dns.adguard-dns.com" {
            return Some("AdGuard DNS (ad + tracker filtering)");
        }
    }
    match addr.ip().to_string().as_str() {
        "9.9.9.9" | "149.112.112.112" | "2620:fe::fe" | "2620:fe::9" => {
            Some("Quad9 (malware filtering)")
        }
        "1.1.1.2" | "1.0.0.2" | "2606:4700:4700::1112" | "2606:4700:4700::1002" => {
            Some("Cloudflare Security (malware filtering)")
        }
        "1.1.1.3" | "1.0.0.3" | "2606:4700:4700::1113" | "2606:4700:4700::1003" => {
            Some("Cloudflare Family (malware + adult filtering)")
        }
        "94.140.14.15" | "94.140.15.16" => Some("AdGuard Family (malware + adult filtering)"),
        _ => None,
    }
}

/// Evaluate configured upstream servers and the most recent answering server for coverage loss (NK-806).
pub fn evaluate_upstream_coverage(
    servers: &[SocketAddr],
    active_server: Option<SocketAddr>,
    tls_server_name: Option<&str>,
) -> (Option<&'static str>, Option<String>) {
    let classified: Vec<(SocketAddr, Option<&'static str>)> = servers
        .iter()
        .copied()
        .map(|addr| {
            (
                addr,
                classify_single_protective_upstream(addr, tls_server_name),
            )
        })
        .collect();
    let any_protective = classified.iter().any(|(_, label)| label.is_some());
    let unfiltered: Vec<String> = classified
        .iter()
        .filter(|(_, label)| label.is_none())
        .map(|(addr, _)| addr.to_string())
        .collect();

    if let Some(active) = active_server {
        let active_label = classify_single_protective_upstream(active, tls_server_name);
        if active_label.is_none() && any_protective {
            return (
                None,
                Some(format!(
                    "Upstream failover active: {active} answered the latest lookup and is not a recognized malware-filtering provider. Upstream threat filtering is temporarily reduced until your protective primary recovers."
                )),
            );
        }
        if let Some(label) = active_label {
            let warn = if !unfiltered.is_empty() {
                Some(format!(
                    "Mixed upstream configuration: {} is not a recognized malware-filtering provider. If the primary fails, failover reduces upstream protection.",
                    unfiltered.join(", ")
                ))
            } else {
                None
            };
            return (Some(label), warn);
        }
        return (None, None);
    }

    let first_protective = classified.iter().find_map(|(_, label)| *label);
    let warn = if any_protective && !unfiltered.is_empty() {
        Some(format!(
            "Mixed upstream configuration: {} is not a recognized malware-filtering provider. If the primary fails, failover reduces upstream protection.",
            unfiltered.join(", ")
        ))
    } else {
        None
    };
    (first_protective, warn)
}

/// Identify well-known malware-filtering DNS upstream providers by IP or DoT hostname.
pub fn classify_protective_upstream(
    servers: &[SocketAddr],
    tls_server_name: Option<&str>,
) -> Option<&'static str> {
    servers
        .iter()
        .find_map(|&addr| classify_single_protective_upstream(addr, tls_server_name))
}

impl DnsHandle {
    /// Actual bound loopback address and port.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Describe which upstream servers receive allowed queries and how failure is handled.
    pub fn upstream_summary(&self) -> UpstreamSummary {
        let servers = self
            .state
            .upstream_servers
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.state.upstream.servers.clone());
        let tls_server_name = self
            .state
            .upstream
            .tls
            .as_ref()
            .map(|t| t.server_name.clone());
        let active_server = self.state.last_upstream_server.lock().ok().and_then(|g| *g);
        let (protective_provider, mixed_filtering_warning) =
            evaluate_upstream_coverage(&servers, active_server, tls_server_name.as_deref());
        let fallback_behavior = if tls_server_name.is_some() {
            "Encrypted DNS-over-TLS only; retries configured servers and returns SERVFAIL on failure. Never downgrades to plaintext UDP/TCP or an unfiltered OS resolver."
        } else {
            "Tries configured upstream servers only and returns SERVFAIL on failure. Never switches silently to an unfiltered or OS resolver."
        };
        UpstreamSummary {
            servers,
            active_server,
            tls_server_name,
            protective_provider,
            mixed_filtering_warning,
            fallback_behavior,
        }
    }

    /// Atomically replace the active upstream servers (rejects empty lists or self-loops, NK-931).
    pub fn update_upstream_servers(&self, servers: Vec<SocketAddr>) -> Result<(), DnsError> {
        if servers.is_empty() {
            return Err(DnsError::InvalidConfig(
                "at least one upstream server is required",
            ));
        }
        for &srv in &servers {
            if srv == self.local_addr {
                return Err(DnsError::UpstreamLoop(srv));
            }
        }
        if let Ok(mut guard) = self.state.upstream_servers.write() {
            *guard = servers;
        }
        if let Ok(mut last) = self.state.last_upstream_server.lock() {
            *last = None;
        }
        if let Ok(mut cache) = self.state.cache.lock() {
            cache.clear();
        }
        Ok(())
    }

    /// Atomically swap in a validated policy snapshot without dropping traffic.
    pub fn update_policy(&self, snapshot: PolicySnapshot) {
        if let Ok(mut guard) = self.state.policy.write() {
            *guard = Arc::new(snapshot);
        }
    }

    /// Atomically swap in a validated household security snapshot.
    /// Security decisions always override family allow rules, family pauses, local rewrites, and cache.
    pub fn update_security(&self, snapshot: SecuritySnapshot) {
        if let Ok(mut guard) = self.state.security.write() {
            *guard = Arc::new(snapshot);
        }
    }

    /// Atomically swap in updated schedules and temporary overrides.
    pub fn update_schedules(&self, schedule_state: ScheduleState) {
        if let Ok(mut guard) = self.state.schedules.write() {
            *guard = Arc::new(schedule_state);
        }
    }

    /// Replace the set of profiles with DNS Safe Search enforcement enabled.
    pub fn update_safe_search_profiles(&self, profiles: BTreeSet<ProfileId>) {
        if let Ok(mut guard) = self.state.safe_search_profiles.write() {
            *guard = profiles;
        }
    }

    /// Replace custom local DNS hostname rewrites (`domain -> IPv4/IPv6`).
    pub fn update_local_rewrites(&self, rewrites: BTreeMap<String, IpAddr>) {
        if let Ok(mut guard) = self.state.local_rewrites.write() {
            *guard = rewrites;
        }
    }

    /// Replace the active set of domains blocked by imported blocklists.
    pub fn update_blocklist_domains(&self, domains: BTreeSet<String>) {
        if let Ok(mut guard) = self.state.blocklist_domains.write() {
            *guard = domains;
        }
    }

    /// Return recently seen non-loopback DNS client IPs and last-seen Unix timestamps.
    pub fn seen_clients(&self) -> Vec<(IpAddr, i64)> {
        let Ok(guard) = self.state.seen_clients.lock() else {
            return Vec::new();
        };
        let mut list: Vec<(IpAddr, i64)> = guard.iter().map(|(&ip, &ts)| (ip, ts)).collect();
        list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        list
    }

    /// Whether the in-memory DNS activity log is currently enabled (on by default).
    pub fn activity_log_enabled(&self) -> bool {
        self.state.activity_log_enabled.load(Ordering::Relaxed)
    }

    /// Enable or disable the in-memory DNS activity log.
    /// Turning it off immediately drops any buffered entries.
    pub fn set_activity_log_enabled(&self, enabled: bool) {
        self.state
            .activity_log_enabled
            .store(enabled, Ordering::Relaxed);
        if !enabled {
            self.clear_activity_log();
        }
    }

    /// Return in-memory DNS activity entries within the retention window, newest first.
    pub fn activity_log(&self) -> Vec<ActivityEntry> {
        let now_unix = self.state.wall_clock.unix_secs();
        let Ok(mut guard) = self.state.activity_log.lock() else {
            return Vec::new();
        };
        prune_activity_log(&mut guard, now_unix, DEFAULT_ACTIVITY_RETENTION_SECS);
        guard.iter().rev().cloned().collect()
    }

    /// Delete all in-memory DNS activity entries immediately.
    pub fn clear_activity_log(&self) {
        if let Ok(mut guard) = self.state.activity_log.lock() {
            guard.clear();
        }
    }

    /// Seed the in-memory DNS activity buffer from persistent storage on startup.
    /// Entries are sorted oldest-first, pruned to the retention window, and bounded.
    pub fn seed_activity_log(&self, mut entries: Vec<ActivityEntry>) {
        let now_unix = self.state.wall_clock.unix_secs();
        entries.sort_by_key(|e| e.timestamp_unix);
        if let Ok(mut guard) = self.state.activity_log.lock() {
            for entry in entries {
                record_activity_entry(
                    &mut guard,
                    entry,
                    now_unix,
                    DEFAULT_ACTIVITY_RETENTION_SECS,
                    MAX_ACTIVITY_LOG_ENTRIES,
                );
            }
        }
    }

    /// Return grouped in-memory security alerts (newest first).
    pub fn security_alerts(&self) -> Vec<SecurityAlert> {
        self.state
            .security_alerts
            .lock()
            .map(|store| store.list())
            .unwrap_or_default()
    }

    /// Return the count of unacknowledged security alerts.
    pub fn unacknowledged_alert_count(&self) -> usize {
        self.state
            .security_alerts
            .lock()
            .map(|store| store.unacknowledged_count())
            .unwrap_or(0)
    }

    /// Acknowledge a security alert by ID.
    pub fn acknowledge_alert(&self, id: u64) -> bool {
        self.state
            .security_alerts
            .lock()
            .map(|mut store| store.acknowledge(id))
            .unwrap_or(false)
    }

    /// Update incident workflow state for a grouped security alert (NK-867).
    pub fn set_alert_status(&self, id: u64, status: crate::alerts::AlertStatus) -> bool {
        self.state
            .security_alerts
            .lock()
            .map(|mut store| store.set_status(id, status))
            .unwrap_or(false)
    }

    /// Delete all in-memory security alerts immediately.
    pub fn clear_security_alerts(&self) {
        if let Ok(mut store) = self.state.security_alerts.lock() {
            store.clear();
        }
    }

    /// Return the Unix timestamp when global filtering pause expires, if currently paused.
    pub fn filtering_paused_until(&self) -> Option<i64> {
        let now_unix = self.state.wall_clock.unix_secs();
        let until = self
            .state
            .filtering_paused_until_unix
            .load(Ordering::Relaxed);
        if is_filtering_paused(until, now_unix) {
            Some(until)
        } else {
            None
        }
    }

    /// Temporarily bypass all filtering until `until_unix` (pass `0` to resume immediately).
    pub fn pause_filtering_until(&self, until_unix: i64) {
        self.state
            .filtering_paused_until_unix
            .store(until_unix.max(0), Ordering::Relaxed);
    }

    /// Return current aggregate counters.
    pub fn metrics(&self) -> DnsMetricsSnapshot {
        self.state.metrics.snapshot()
    }

    /// Process a raw DNS wire query through the full policy, security, rebinding, RRL,
    /// anomaly, cache, and upstream pipeline (used by local DoT and DoH listeners, NK-1046).
    pub async fn process_wire_query(&self, peer: SocketAddr, packet: &[u8]) -> Option<Vec<u8>> {
        process_packet(&self.state, peer, packet, true).await
    }

    /// Serve local DNS-over-TLS (RFC 7858) on an already-bound TCP listener using `ring`.
    pub async fn serve_dot_listener(
        &self,
        listener: TcpListener,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<(), DnsError> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
            .map_err(|_| DnsError::InvalidConfig("failed to read DoT TLS certificate"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DnsError::InvalidConfig("invalid PEM in DoT TLS certificate"))?;
        if certs.is_empty() {
            return Err(DnsError::InvalidConfig(
                "DoT TLS certificate file contains no certificates",
            ));
        }
        let key = rustls::pki_types::PrivateKeyDer::from_pem_file(key_path)
            .map_err(|_| DnsError::InvalidConfig("failed to read DoT TLS private key"))?;
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|_| DnsError::InvalidConfig("failed to configure DoT TLS protocols"))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|_| DnsError::InvalidConfig("DoT TLS certificate and key do not match"))?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let mut shutdown_rx = self.shutdown_tx.subscribe();

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else {
                        continue;
                    };
                    let Some(slot) = StreamSlot::take(&self.state, peer.ip()) else {
                        continue;
                    };
                    let acceptor = acceptor.clone();
                    let state = Arc::clone(&self.state);
                    tokio::spawn(async move {
                        let _slot = slot;
                        let Ok(mut tls) = timeout(Duration::from_secs(5), acceptor.accept(stream))
                            .await
                            .unwrap_or(Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "tls handshake timeout",
                            )))
                        else {
                            return;
                        };
                        let mut len_buf = [0u8; 2];
                        loop {
                            let read_res = timeout(
                                Duration::from_secs(15),
                                tls.read_exact(&mut len_buf),
                            )
                            .await;
                            let Ok(Ok(_)) = read_res else {
                                break;
                            };
                            let qlen = u16::from_be_bytes(len_buf) as usize;
                            if qlen == 0 || qlen > MAX_DNS_MESSAGE_LEN {
                                break;
                            }
                            let mut qbuf = vec![0u8; qlen];
                            if timeout(Duration::from_secs(5), tls.read_exact(&mut qbuf))
                                .await
                                .map(|r| r.is_err())
                                .unwrap_or(true)
                            {
                                break;
                            }
                            if let Some(resp) = process_packet(&state, peer, &qbuf, true).await {
                                if resp.len() > MAX_DNS_MESSAGE_LEN {
                                    break;
                                }
                                let rlen = (resp.len() as u16).to_be_bytes();
                                let sent = timeout(STREAM_WRITE_TIMEOUT, async {
                                    tls.write_all(&rlen).await?;
                                    tls.write_all(&resp).await?;
                                    tls.flush().await
                                })
                                .await;
                                if !matches!(sent, Ok(Ok(()))) {
                                    break;
                                }
                            }
                        }
                    });
                }
            }
        }
        Ok(())
    }

    /// Signal the UDP and TCP listeners to stop gracefully.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Counts one open TCP or TLS connection until it is dropped.
struct StreamSlot {
    state: Arc<SharedState>,
    ip: IpAddr,
}

impl StreamSlot {
    /// Returns nothing when this client or the server has too many connections open.
    fn take(state: &Arc<SharedState>, ip: IpAddr) -> Option<Self> {
        let mut open = state.streams.lock().ok()?;
        let mine = open.get(&ip).copied().unwrap_or(0);
        if mine >= MAX_STREAMS_PER_CLIENT || open.values().sum::<usize>() >= MAX_STREAM_CLIENTS {
            state
                .metrics
                .overloaded_queries
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        open.insert(ip, mine + 1);
        Some(Self {
            state: Arc::clone(state),
            ip,
        })
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        if let Ok(mut open) = self.state.streams.lock() {
            if let Some(count) = open.get_mut(&self.ip) {
                *count -= 1;
                if *count == 0 {
                    open.remove(&self.ip);
                }
            }
        }
    }
}

/// Loopback UDP+TCP DNS server that applies policy strictly before caching or forwarding.
pub struct DnsServer {
    handle: DnsHandle,
    udp_socket: Arc<UdpSocket>,
    tcp_listener: TcpListener,
    shutdown_rx: watch::Receiver<bool>,
}

impl DnsServer {
    /// Bind UDP and TCP sockets on the configured loopback address using [`SystemClock`].
    pub async fn bind(config: DnsConfig, policy: PolicySnapshot) -> Result<Self, DnsError> {
        Self::bind_with(
            config,
            policy,
            Arc::new(StaticProfileResolver::default()),
            Arc::new(SystemClock),
        )
        .await
    }

    /// Bind UDP and TCP sockets with a custom profile resolver and injectable clock.
    pub async fn bind_with(
        config: DnsConfig,
        policy: PolicySnapshot,
        profile_resolver: Arc<dyn ProfileResolver>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, DnsError> {
        Self::bind_with_clocks(
            config,
            policy,
            profile_resolver,
            clock,
            Arc::new(SystemWallClock),
        )
        .await
    }

    /// Bind UDP and TCP sockets with injectable monotonic and wall clocks (for deterministic tests).
    pub async fn bind_with_clocks(
        config: DnsConfig,
        policy: PolicySnapshot,
        profile_resolver: Arc<dyn ProfileResolver>,
        clock: Arc<dyn Clock>,
        wall_clock: Arc<dyn WallClock>,
    ) -> Result<Self, DnsError> {
        config.validate()?;
        let upstream_tls = match config.upstream.tls {
            Some(ref tls) => {
                let connector = build_tls_connector(&tls.ca_cert_path)?;
                let server_name = ServerName::try_from(tls.server_name.clone())
                    .map_err(|_| DnsError::InvalidConfig("invalid upstream TLS server_name"))?;
                Some((connector, server_name))
            }
            None => None,
        };

        let (udp_socket, tcp_listener) = bind_udp_and_tcp(config.bind_addr).await?;
        let local_addr = udp_socket.local_addr()?;
        // Double-check against ephemeral port 0 matching an upstream.
        for &server in &config.upstream.servers {
            if server == local_addr {
                return Err(DnsError::UpstreamLoop(server));
            }
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        #[allow(deprecated)]
        let random = rustls::crypto::ring::default_provider().secure_random;
        let state = Arc::new(SharedState {
            listen_addr: local_addr,
            allowed_clients: config.allowed_clients,
            upstream_servers: RwLock::new(config.upstream.servers.clone()),
            upstream: config.upstream,
            upstream_tls,
            block_mode: config.block_mode,
            block_dns_rebinding: config.block_dns_rebinding,
            per_client_qps_limit: config.per_client_qps_limit,
            enable_0x20_randomization: config.enable_0x20_randomization,
            rate_limiter: Mutex::new(ClientRateLimiter::new(config.per_client_qps_limit)),
            anomaly_detector: Mutex::new(DnsAnomalyDetector::new()),
            security: RwLock::new(Arc::new(SecuritySnapshot::empty())),
            policy: RwLock::new(Arc::new(policy)),
            schedules: RwLock::new(Arc::new(ScheduleState::default())),
            safe_search_profiles: RwLock::new(BTreeSet::new()),
            local_rewrites: RwLock::new(BTreeMap::new()),
            blocklist_domains: RwLock::new(BTreeSet::new()),
            profile_resolver,
            cache: Mutex::new(DnsCache::new(
                config.cache_max_entries,
                config.cache_max_ttl,
            )),
            clock,
            wall_clock,
            metrics: DnsMetrics::default(),
            seen_clients: Mutex::new(BTreeMap::new()),
            activity_log_enabled: AtomicBool::new(true),
            activity_log: Mutex::new(VecDeque::new()),
            security_alerts: Mutex::new(SecurityAlertStore::default()),
            filtering_paused_until_unix: AtomicI64::new(0),
            in_flight: Semaphore::new(config.max_in_flight),
            udp_tasks: Arc::new(Semaphore::new(MAX_UDP_TASKS)),
            streams: Mutex::new(BTreeMap::new()),
            random,
            last_upstream_server: Mutex::new(None),
        });

        Ok(Self {
            handle: DnsHandle {
                local_addr,
                state,
                shutdown_tx,
            },
            udp_socket: Arc::new(udp_socket),
            tcp_listener,
            shutdown_rx,
        })
    }

    /// Obtain a handle for reloading policy, inspecting metrics, or shutting down.
    pub fn handle(&self) -> DnsHandle {
        self.handle.clone()
    }

    /// Run both UDP and TCP accept loops until [`DnsHandle::shutdown`] is called.
    pub async fn serve(self) -> Result<(), DnsError> {
        let udp_state = self.handle.state.clone();
        let udp_socket = self.udp_socket;
        let mut udp_shutdown = self.shutdown_rx.clone();

        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_UDP_RECV_LEN];
            loop {
                tokio::select! {
                    _ = udp_shutdown.changed() => {
                        if *udp_shutdown.borrow() {
                            break;
                        }
                    }
                    recv = udp_socket.recv_from(&mut buf) => {
                        let Ok((len, peer)) = recv else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&udp_state.udp_tasks).try_acquire_owned()
                        else {
                            udp_state
                                .metrics
                                .overloaded_queries
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let packet = buf[..len].to_vec();
                        let state = udp_state.clone();
                        let sock = udp_socket.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(reply) = process_packet(&state, peer, &packet, false).await {
                                let _ = sock.send_to(&reply, peer).await;
                            }
                        });
                    }
                }
            }
        });

        let tcp_state = self.handle.state;
        let tcp_listener = self.tcp_listener;
        let mut tcp_shutdown = self.shutdown_rx;

        let tcp_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tcp_shutdown.changed() => {
                        if *tcp_shutdown.borrow() {
                            break;
                        }
                    }
                    accepted = tcp_listener.accept() => {
                        let Ok((stream, peer)) = accepted else {
                            continue;
                        };
                        let Some(slot) = StreamSlot::take(&tcp_state, peer.ip()) else {
                            continue;
                        };
                        let state = tcp_state.clone();
                        tokio::spawn(async move {
                            let _slot = slot;
                            let _ = handle_tcp_client(state, stream, peer).await;
                        });
                    }
                }
            }
        });

        let _ = tokio::join!(udp_task, tcp_task);
        Ok(())
    }
}

/// Bind UDP and TCP to the same port. For port 0 the system picks a port that is free for UDP
/// only, and TCP may be in use or reserved there, so try other ports. A fixed port is tried once.
async fn bind_udp_and_tcp(addr: SocketAddr) -> std::io::Result<(UdpSocket, TcpListener)> {
    let attempts = if addr.port() == 0 { 32 } else { 1 };
    // Kept open, so that the system does not offer the same port again.
    let mut rejected = Vec::new();
    loop {
        let udp = UdpSocket::bind(addr).await?;
        match TcpListener::bind(udp.local_addr()?).await {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(err) => {
                rejected.push(udp);
                if rejected.len() >= attempts {
                    return Err(err);
                }
            }
        }
    }
}

async fn handle_tcp_client(
    state: Arc<SharedState>,
    mut stream: TcpStream,
    peer: SocketAddr,
) -> std::io::Result<()> {
    let io_timeout = Duration::from_secs(5);
    let mut len_buf = [0u8; 2];
    timeout(io_timeout, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp read timeout"))??;
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len == 0 || msg_len > MAX_DNS_MESSAGE_LEN {
        return Ok(());
    }
    let mut query = vec![0u8; msg_len];
    timeout(io_timeout, stream.read_exact(&mut query))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp read timeout"))??;

    if let Some(reply) = process_packet(&state, peer, &query, true).await {
        if reply.len() <= MAX_DNS_MESSAGE_LEN {
            let reply_len = (reply.len() as u16).to_be_bytes();
            let _ = timeout(STREAM_WRITE_TIMEOUT, async {
                stream.write_all(&reply_len).await?;
                stream.write_all(&reply).await?;
                stream.flush().await
            })
            .await;
        }
    }
    Ok(())
}

async fn process_packet(
    state: &SharedState,
    peer: SocketAddr,
    packet: &[u8],
    is_tcp: bool,
) -> Option<Vec<u8>> {
    // Ignore packets shorter than the 12-byte DNS header.
    if packet.len() < 12 {
        state
            .metrics
            .malformed_queries
            .fetch_add(1, Ordering::Relaxed);
        return None;
    }

    let request = match Message::from_bytes(packet) {
        Ok(msg) => msg,
        Err(_) => {
            state
                .metrics
                .malformed_queries
                .fetch_add(1, Ordering::Relaxed);
            // If QR is already 1 (response), drop silently to avoid reflection loops.
            if (packet[2] & 0x80) != 0 {
                return None;
            }
            let id = u16::from_be_bytes([packet[0], packet[1]]);
            return encode_message(&build_error_response(id, None, ResponseCode::FormErr));
        }
    };

    // Never answer response packets or non-query opcodes.
    if request.metadata.message_type != MessageType::Query {
        state
            .metrics
            .malformed_queries
            .fetch_add(1, Ordering::Relaxed);
        return None;
    }
    if request.metadata.op_code != OpCode::Query || request.queries.len() != 1 {
        state
            .metrics
            .malformed_queries
            .fetch_add(1, Ordering::Relaxed);
        return encode_message(&build_error_response(
            request.metadata.id,
            request.queries.first(),
            ResponseCode::FormErr,
        ));
    }

    let query = request.queries[0].clone();
    let domain = match DomainName::from_query_labels(query.name.iter()) {
        Ok(d) => d,
        Err(_) => {
            state
                .metrics
                .malformed_queries
                .fetch_add(1, Ordering::Relaxed);
            return encode_message(&build_error_response(
                request.metadata.id,
                Some(&query),
                ResponseCode::FormErr,
            ));
        }
    };

    // Step 0: Enforce explicit client CIDR allowlist when configured (prevents open recursion).
    if !state.allowed_clients.is_empty()
        && !state
            .allowed_clients
            .iter()
            .any(|cidr| cidr.contains(peer.ip()))
    {
        state
            .metrics
            .refused_clients
            .fetch_add(1, Ordering::Relaxed);
        return encode_message(&build_error_response(
            request.metadata.id,
            Some(&query),
            ResponseCode::Refused,
        ));
    }

    // Step 0b: Enforce per-client DNS rate limit (RRL) so one noisy device cannot starve DNS.
    if state.per_client_qps_limit > 0 {
        let allowed = state
            .rate_limiter
            .lock()
            .map(|mut rl| rl.allow(peer.ip(), state.clock.now()))
            .unwrap_or(true);
        if !allowed {
            state
                .metrics
                .rate_limited_queries
                .fetch_add(1, Ordering::Relaxed);
            return encode_message(&build_error_response(
                request.metadata.id,
                Some(&query),
                ResponseCode::Refused,
            ));
        }
    }

    // Record client IP only (no raw domains or history) for passive "new devices" discovery.
    let client_ip = peer.ip();
    if !client_ip.is_loopback() {
        let ts = state.wall_clock.unix_secs();
        if let Ok(mut seen) = state.seen_clients.lock() {
            record_seen_client(&mut seen, client_ip, ts);
        }
    }

    // Step 1: Evaluate household security FIRST (before family allow rules, family pauses,
    // local DNS rewrites, schedules, cache, and upstream forwarding).
    let profile_id = state.profile_resolver.profile_for_client(peer);
    let now_unix = state.wall_clock.unix_secs();

    // Behavioral DNS anomaly detection (DGA high-entropy labels, tunneling bursts).
    if let Some(anomaly) = state.anomaly_detector.lock().ok().and_then(|mut det| {
        det.inspect_query(
            now_unix,
            client_ip,
            domain.as_str(),
            query.query_type.into(),
        )
    }) {
        let action_desc = anomaly.detail.clone();
        let sec_match = anomaly.into_security_match();
        if let Ok(mut alerts) = state.security_alerts.lock() {
            alerts.record(
                now_unix,
                client_ip,
                profile_id.as_ref(),
                &sec_match,
                action_desc,
            );
        }
    }
    let security_match = state
        .security
        .read()
        .ok()
        .and_then(|snap| snap.evaluate_for(&domain, profile_id.as_ref(), now_unix));
    if let Some(sec_match) = security_match {
        state
            .metrics
            .blocked_queries
            .fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .security_blocks
            .fetch_add(1, Ordering::Relaxed);
        let action_label = match state.block_mode {
            BlockResponseMode::NxDomain => "Blocked (NXDOMAIN)",
            BlockResponseMode::Refused => "Blocked (Refused)",
            BlockResponseMode::UnspecifiedIp => "Blocked (0.0.0.0 / ::)",
        };
        // NK-863: When activity logging is paused, keep blocking active without recording
        // identifiable lookup history in either the activity log or alert store.
        if state.activity_log_enabled.load(Ordering::Relaxed) {
            if let Ok(mut alerts) = state.security_alerts.lock() {
                alerts.record(
                    now_unix,
                    client_ip,
                    profile_id.as_ref(),
                    &sec_match,
                    action_label,
                );
            }
        }
        maybe_record_activity(
            state,
            client_ip,
            profile_id.as_ref(),
            domain.as_str(),
            Action::Block,
            &sec_match.block_reason(),
        );
        let resp = build_blocked_response(&request, &query, state.block_mode);
        return encode_message(&resp);
    }

    // Step 1b: Enforce explicit unknown-device BlockAll policy (NK-202, NK-841).
    if state.profile_resolver.is_client_blocked(peer) {
        state
            .metrics
            .blocked_queries
            .fetch_add(1, Ordering::Relaxed);
        maybe_record_activity(
            state,
            client_ip,
            None,
            domain.as_str(),
            Action::Block,
            "Blocked (unknown-device policy)",
        );
        let resp = build_blocked_response(&request, &query, state.block_mode);
        return finalize_response(resp, is_tcp);
    }

    // Check local DNS rewrites (household hostnames stay local even offline), then family pause,
    // overrides, schedules, and family policy before cache or upstream.
    if let Some(rewrite_ip) = state
        .local_rewrites
        .read()
        .ok()
        .and_then(|map| map.get(domain.as_str()).copied())
    {
        state
            .metrics
            .allowed_queries
            .fetch_add(1, Ordering::Relaxed);
        maybe_record_activity(
            state,
            client_ip,
            profile_id.as_ref(),
            domain.as_str(),
            Action::Allow,
            "Local rewrite",
        );
        let resp = build_rewrite_response(&request, &query, rewrite_ip, 60);
        return finalize_response(resp, is_tcp);
    }
    // Whether family rules also apply to the other names in the answer.
    let mut family_checks = false;
    let mut safe_search_target = None;
    let paused_until = state.filtering_paused_until_unix.load(Ordering::Relaxed);
    if is_filtering_paused(paused_until, now_unix) {
        state
            .metrics
            .allowed_queries
            .fetch_add(1, Ordering::Relaxed);
        maybe_record_activity(
            state,
            client_ip,
            profile_id.as_ref(),
            domain.as_str(),
            Action::Allow,
            "Allowed (family restrictions paused)",
        );
    } else {
        if let Some(ref pid) = profile_id {
            let sched_action = state
                .schedules
                .read()
                .ok()
                .and_then(|s| s.evaluate_now(pid, now_unix));
            if sched_action == Some(Action::Block) {
                state
                    .metrics
                    .blocked_queries
                    .fetch_add(1, Ordering::Relaxed);
                maybe_record_activity(
                    state,
                    client_ip,
                    profile_id.as_ref(),
                    domain.as_str(),
                    Action::Block,
                    "Blocked by schedule",
                );
                let resp = build_blocked_response(&request, &query, state.block_mode);
                return encode_message(&resp);
            }
            // If an unexpired temporary Allow override or Allow schedule is active, skip domain block?
            // Wait: preserve explicit profile/household domain blocks when a general schedule permits access;
            // overrides are checked cleanly via dashboard preview & schedule helper.
        }
        let snapshot = state
            .policy
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|_| Arc::new(PolicySnapshot::allow_all()));

        let decision = snapshot.evaluate(profile_id.as_ref(), &domain);
        if decision.action == Action::Block {
            state
                .metrics
                .blocked_queries
                .fetch_add(1, Ordering::Relaxed);
            maybe_record_activity(
                state,
                client_ip,
                profile_id.as_ref(),
                domain.as_str(),
                Action::Block,
                "Blocked by rule",
            );
            let resp = build_blocked_response(&request, &query, state.block_mode);
            return encode_message(&resp);
        }
        // An explicit allow rule overrides imported blocklists, for this name and its aliases.
        family_checks = is_default_decision(&decision);
        if family_checks && is_on_blocklist(state, &domain) {
            state
                .metrics
                .blocked_queries
                .fetch_add(1, Ordering::Relaxed);
            maybe_record_activity(
                state,
                client_ip,
                profile_id.as_ref(),
                domain.as_str(),
                Action::Block,
                "Blocked by list",
            );
            let resp = build_blocked_response(&request, &query, state.block_mode);
            return encode_message(&resp);
        }
        state
            .metrics
            .allowed_queries
            .fetch_add(1, Ordering::Relaxed);
        if let Some(ref pid) = profile_id {
            let safe_enabled = state
                .safe_search_profiles
                .read()
                .map(|set| set.contains(pid))
                .unwrap_or(false);
            if safe_enabled {
                if let Some(target) = safe_search_cname(&domain) {
                    match query.query_type {
                        RecordType::A | RecordType::AAAA => {
                            safe_search_target = Name::from_ascii(target).ok();
                        }
                        // These can carry addresses of the unfiltered service.
                        RecordType::HTTPS | RecordType::SVCB => {
                            let resp = build_empty_response(&request, &query);
                            return finalize_response(resp, is_tcp);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // Step 2: Check cache only after policy allows the request.
    let domain_for_log = domain.as_str().to_owned();
    let allowed_reason = if safe_search_target.is_some() {
        "Allowed (Safe Search)"
    } else {
        "Allowed"
    };
    // Safe Search looks up the filtered service instead, and answers with an alias to it.
    let mut lookup = request.clone();
    if let (Some(target), Some(question)) = (&safe_search_target, lookup.queries.first_mut()) {
        question.name = target.clone();
    }
    let alias = safe_search_target
        .map(|target| Record::from_rdata(query.name.clone(), 300, RData::CNAME(CNAME(target))));
    let lookup_name = match &alias {
        Some(_) => DomainName::from_query_labels(lookup.queries[0].name.iter()).ok()?,
        None => domain,
    };
    let check_answers = |answers: &[Record]| {
        find_answer_block(
            state,
            answers,
            &domain_for_log,
            profile_id.as_ref(),
            family_checks,
        )
        .map(|block| {
            record_answer_block(
                state,
                client_ip,
                profile_id.as_ref(),
                &domain_for_log,
                &block,
            );
            build_blocked_response(&request, &query, state.block_mode)
        })
    };
    let cache_key = CacheKey {
        name: lookup_name,
        record_type: query.query_type,
        dns_class: query.query_class,
    };
    let now = state.clock.now();
    if let Ok(mut cache) = state.cache.lock() {
        if let Some(answers) = cache.get(&cache_key, now) {
            drop(cache);
            state.metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
            // Checked again because rules and lists may have changed, and differ by profile.
            if let Some(resp) = check_answers(&answers) {
                return finalize_response(resp, is_tcp);
            }
            maybe_record_activity(
                state,
                client_ip,
                profile_id.as_ref(),
                &domain_for_log,
                Action::Allow,
                if alias.is_some() {
                    allowed_reason
                } else {
                    "Allowed (cached)"
                },
            );
            let mut resp = Message::response(request.metadata.id, OpCode::Query);
            resp.metadata.recursion_desired = request.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            resp.metadata.response_code = ResponseCode::NoError;
            resp.add_query(query.clone());
            for ans in alias.into_iter().chain(answers) {
                resp.add_answer(ans);
            }
            return finalize_response(resp, is_tcp);
        }
    }

    // Step 3: Forward upstream with loop protection, bounded concurrency, and retries.
    let upstream_resp = match forward_to_upstreams(state, &lookup).await {
        Ok(mut msg) => {
            msg.metadata.id = request.metadata.id;
            let now_unix = state.wall_clock.unix_secs();
            if msg.metadata.response_code == ResponseCode::ServFail {
                state.metrics.record_upstream_outcome(false, now_unix);
            } else {
                state.metrics.record_upstream_outcome(true, now_unix);
                if msg.metadata.response_code == ResponseCode::NXDomain {
                    if let Some(anomaly) = state.anomaly_detector.lock().ok().and_then(|mut det| {
                        det.record_nxdomain(now_unix, client_ip, &domain_for_log)
                    }) {
                        let action_desc = anomaly.detail.clone();
                        let sec_match = anomaly.into_security_match();
                        if let Ok(mut alerts) = state.security_alerts.lock() {
                            alerts.record(
                                now_unix,
                                client_ip,
                                profile_id.as_ref(),
                                &sec_match,
                                action_desc,
                            );
                        }
                    }
                }
                // Restore original client query casing if 0x20 randomization was applied.
                if let Some(q_resp) = msg.queries.first_mut() {
                    q_resp.name = query.name.clone();
                }
                // NK-1011: Record Allow only after upstream returns a successful non-empty answer.
                if msg.metadata.response_code == ResponseCode::NoError && !msg.answers.is_empty() {
                    if let Some(resp) = check_answers(&msg.answers) {
                        return finalize_response(resp, is_tcp);
                    }
                    maybe_record_activity(
                        state,
                        client_ip,
                        profile_id.as_ref(),
                        &domain_for_log,
                        Action::Allow,
                        allowed_reason,
                    );
                    if let Ok(mut cache) = state.cache.lock() {
                        cache.insert(cache_key, msg.answers.clone(), state.clock.now());
                    }
                    if let Some(alias) = alias {
                        msg.answers.insert(0, alias);
                    }
                }
            }
            msg
        }
        Err(ForwardError::Busy) => {
            // This computer is at its limit, which says nothing about the upstream's health.
            state
                .metrics
                .overloaded_queries
                .fetch_add(1, Ordering::Relaxed);
            build_error_response(request.metadata.id, Some(&query), ResponseCode::ServFail)
        }
        Err(ForwardError::Failed) => {
            state
                .metrics
                .record_upstream_outcome(false, state.wall_clock.unix_secs());
            build_error_response(request.metadata.id, Some(&query), ResponseCode::ServFail)
        }
    };

    finalize_response(upstream_resp, is_tcp)
}

enum AnswerBlock {
    Rebinding,
    /// An alias in the answer is on a security list.
    Threat(SecurityMatch),
    /// An alias in the answer is blocked for this family.
    Family(&'static str),
}

/// Check what an allowed name resolved to (`NK-1037`, `NK-1140`).
///
/// A harmless name can be an alias (CNAME) of a blocked one, so each alias is checked too. A
/// profile that blocks by default is not applied to aliases: nobody lists those as allowed.
fn find_answer_block(
    state: &SharedState,
    answers: &[Record],
    domain: &str,
    profile_id: Option<&ProfileId>,
    family_checks: bool,
) -> Option<AnswerBlock> {
    if state.block_dns_rebinding
        && !is_local_domain_exempt(domain)
        && contains_rebinding_ip(answers)
    {
        return Some(AnswerBlock::Rebinding);
    }
    let now_unix = state.wall_clock.unix_secs();
    let aliases = answers.iter().filter_map(|rec| match &rec.data {
        RData::CNAME(target) => DomainName::from_query_labels(target.0.iter()).ok(),
        _ => None,
    });
    let security = state.security.read().ok().map(|snap| Arc::clone(&snap));
    let policy = state.policy.read().ok().map(|snap| Arc::clone(&snap));
    for alias in aliases {
        if let Some(found) = security
            .as_ref()
            .and_then(|snap| snap.evaluate_for(&alias, profile_id, now_unix))
        {
            return Some(AnswerBlock::Threat(found));
        }
        if !family_checks {
            continue;
        }
        let decision = policy
            .as_ref()
            .map(|snap| snap.evaluate(profile_id, &alias));
        match decision {
            Some(decision) if !is_default_decision(&decision) => {
                if decision.action == Action::Block {
                    return Some(AnswerBlock::Family("Blocked by rule (alias)"));
                }
            }
            _ if is_on_blocklist(state, &alias) => {
                return Some(AnswerBlock::Family("Blocked by list (alias)"));
            }
            _ => {}
        }
    }
    None
}

fn record_answer_block(
    state: &SharedState,
    client_ip: IpAddr,
    profile_id: Option<&ProfileId>,
    domain: &str,
    block: &AnswerBlock,
) {
    state
        .metrics
        .blocked_queries
        .fetch_add(1, Ordering::Relaxed);
    if !matches!(block, AnswerBlock::Family(_)) {
        state
            .metrics
            .security_blocks
            .fetch_add(1, Ordering::Relaxed);
    }
    let reason = match block {
        AnswerBlock::Rebinding => "Blocked (DNS rebinding protection)".to_owned(),
        AnswerBlock::Threat(found) => found.block_reason(),
        AnswerBlock::Family(reason) => (*reason).to_owned(),
    };
    if let AnswerBlock::Threat(found) = block {
        // Like other alerts, this is not recorded while activity logging is off (NK-863).
        if state.activity_log_enabled.load(Ordering::Relaxed) {
            if let Ok(mut alerts) = state.security_alerts.lock() {
                let now_unix = state.wall_clock.unix_secs();
                alerts.record(now_unix, client_ip, profile_id, found, "Blocked (alias)");
            }
        }
    }
    maybe_record_activity(state, client_ip, profile_id, domain, Action::Block, &reason);
}

fn is_default_decision(decision: &kaaval_policy::Decision) -> bool {
    use kaaval_policy::DecisionReason::{HouseholdDefault, ProfileDefault};
    matches!(decision.reason, ProfileDefault { .. } | HouseholdDefault)
}

fn is_on_blocklist(state: &SharedState, domain: &DomainName) -> bool {
    state
        .blocklist_domains
        .read()
        .is_ok_and(|set| kaaval_policy::lists::covers_domain(&set, domain.as_str()))
}

enum ForwardError {
    /// Too many questions are already waiting for an upstream.
    Busy,
    Failed,
}

async fn forward_to_upstreams(
    state: &SharedState,
    request: &Message,
) -> Result<Message, ForwardError> {
    let _permit = state
        .in_flight
        .try_acquire()
        .map_err(|_| ForwardError::Busy)?;

    // Unpredictable values make it hard to forge a reply (NK-1139).
    let mut random = [0u8; 10];
    state
        .random
        .fill(&mut random)
        .map_err(|_| ForwardError::Failed)?;
    let (id, seed) = random.split_at(2);
    let tx_id = u16::from_be_bytes([id[0], id[1]]);

    let mut outgoing = request.clone();
    outgoing.metadata.id = tx_id;
    let strict_0x20 = state.enable_0x20_randomization;
    if strict_0x20 {
        if let Some(q) = outgoing.queries.first_mut() {
            let seed = seed.iter().fold(0, |acc, b| (acc << 8) | u64::from(*b));
            if let Some(mixed) = randomize_0x20_name(&q.name, seed) {
                q.name = mixed;
            }
        }
    }
    let expected_query = outgoing.queries.first().cloned();
    let wire = encode_message(&outgoing).ok_or(ForwardError::Failed)?;

    let attempts = usize::from(state.upstream.max_retries) + 1;
    let servers: Vec<SocketAddr> = state
        .upstream_servers
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| state.upstream.servers.clone());
    let mut servfail_fallback: Option<Message> = None;

    for attempt in 0..attempts {
        if attempt > 0 && !state.upstream.retry_backoff.is_zero() {
            tokio::time::sleep(state.upstream.retry_backoff).await;
        }
        for &server in &servers {
            if server == state.listen_addr {
                state
                    .metrics
                    .loop_rejections
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            state
                .metrics
                .upstream_requests
                .fetch_add(1, Ordering::Relaxed);
            if let Some((ref connector, ref server_name)) = state.upstream_tls {
                // Never silently downgrade encrypted DoT to plaintext UDP/TCP.
                match exchange_dot(
                    connector,
                    server,
                    server_name.clone(),
                    tx_id,
                    expected_query.as_ref(),
                    strict_0x20,
                    &wire,
                    state.upstream.timeout,
                )
                .await
                {
                    Ok(resp) if resp.metadata.response_code == ResponseCode::ServFail => {
                        if servfail_fallback.is_none() {
                            servfail_fallback = Some(resp);
                        }
                        continue;
                    }
                    Ok(resp) => {
                        if let Ok(mut last) = state.last_upstream_server.lock() {
                            *last = Some(server);
                        }
                        return Ok(resp);
                    }
                    Err(_) => continue,
                }
            }
            match exchange_udp(
                server,
                tx_id,
                expected_query.as_ref(),
                strict_0x20,
                &wire,
                state.upstream.timeout,
            )
            .await
            {
                Ok(resp) if resp.metadata.truncation => {
                    state.metrics.tcp_fallbacks.fetch_add(1, Ordering::Relaxed);
                    match exchange_tcp(
                        server,
                        tx_id,
                        expected_query.as_ref(),
                        strict_0x20,
                        &wire,
                        state.upstream.timeout,
                    )
                    .await
                    {
                        Ok(tcp_resp)
                            if tcp_resp.metadata.response_code == ResponseCode::ServFail =>
                        {
                            if servfail_fallback.is_none() {
                                servfail_fallback = Some(tcp_resp);
                            }
                            continue;
                        }
                        Ok(tcp_resp) => {
                            if let Ok(mut last) = state.last_upstream_server.lock() {
                                *last = Some(server);
                            }
                            return Ok(tcp_resp);
                        }
                        Err(_) => continue,
                    }
                }
                Ok(resp) if resp.metadata.response_code == ResponseCode::ServFail => {
                    if servfail_fallback.is_none() {
                        servfail_fallback = Some(resp);
                    }
                    continue;
                }
                Ok(resp) => {
                    if let Ok(mut last) = state.last_upstream_server.lock() {
                        *last = Some(server);
                    }
                    return Ok(resp);
                }
                Err(_) => continue,
            }
        }
    }
    servfail_fallback.ok_or(ForwardError::Failed)
}

fn build_tls_connector(ca_cert_path: &Path) -> Result<TlsConnector, DnsError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_cert_path)
        .map_err(|_| DnsError::InvalidConfig("failed to read upstream TLS CA certificate file"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DnsError::InvalidConfig("invalid PEM in upstream TLS CA certificate file"))?;
    if certs.is_empty() {
        return Err(DnsError::InvalidConfig(
            "upstream TLS CA certificate file contains no certificates",
        ));
    }
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(DnsError::InvalidConfig(
            "upstream TLS CA certificate file contains no valid certificates",
        ));
    }
    // Use ring rather than aws-lc-rs for portable cross-platform builds.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| DnsError::InvalidConfig("failed to configure upstream TLS protocols"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(client_cfg)))
}

#[allow(clippy::too_many_arguments)]
async fn exchange_dot(
    connector: &TlsConnector,
    server: SocketAddr,
    server_name: ServerName<'static>,
    expected_id: u16,
    expected_query: Option<&Query>,
    strict_case: bool,
    wire: &[u8],
    dur: Duration,
) -> Result<Message, ()> {
    if wire.len() > MAX_DNS_MESSAGE_LEN {
        return Err(());
    }
    timeout(dur, async {
        let tcp = TcpStream::connect(server).await.map_err(|_| ())?;
        let mut tls = connector.connect(server_name, tcp).await.map_err(|_| ())?;
        let len_prefix = (wire.len() as u16).to_be_bytes();
        tls.write_all(&len_prefix).await.map_err(|_| ())?;
        tls.write_all(wire).await.map_err(|_| ())?;
        tls.flush().await.map_err(|_| ())?;

        let mut resp_len_buf = [0u8; 2];
        tls.read_exact(&mut resp_len_buf).await.map_err(|_| ())?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        if resp_len == 0 || resp_len > MAX_DNS_MESSAGE_LEN {
            return Err(());
        }
        let mut resp_buf = vec![0u8; resp_len];
        tls.read_exact(&mut resp_buf).await.map_err(|_| ())?;
        let msg = Message::from_bytes(&resp_buf).map_err(|_| ())?;
        if msg.metadata.id != expected_id
            || msg.metadata.message_type != MessageType::Response
            || !response_matches_question(expected_query, &msg, strict_case)
        {
            return Err(());
        }
        Ok(msg)
    })
    .await
    .map_err(|_| ())?
}

async fn exchange_udp(
    server: SocketAddr,
    expected_id: u16,
    expected_query: Option<&Query>,
    strict_case: bool,
    wire: &[u8],
    dur: Duration,
) -> Result<Message, ()> {
    let bind_ip: IpAddr = if server.is_ipv6() {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    let sock = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .map_err(|_| ())?;
    sock.send_to(wire, server).await.map_err(|_| ())?;

    // Keep waiting after a wrong reply: a forged one must not stop the real one.
    timeout(dur, async {
        let mut buf = vec![0u8; MAX_UDP_RECV_LEN];
        loop {
            let (len, from) = sock.recv_from(&mut buf).await.map_err(|_| ())?;
            if from != server {
                continue;
            }
            let Ok(msg) = Message::from_bytes(&buf[..len]) else {
                continue;
            };
            if msg.metadata.id == expected_id
                && msg.metadata.message_type == MessageType::Response
                && response_matches_question(expected_query, &msg, strict_case)
            {
                return Ok(msg);
            }
        }
    })
    .await
    .map_err(|_| ())?
}

async fn exchange_tcp(
    server: SocketAddr,
    expected_id: u16,
    expected_query: Option<&Query>,
    strict_case: bool,
    wire: &[u8],
    dur: Duration,
) -> Result<Message, ()> {
    if wire.len() > MAX_DNS_MESSAGE_LEN {
        return Err(());
    }
    timeout(dur, async {
        let mut stream = TcpStream::connect(server).await.map_err(|_| ())?;
        let len_bytes = (wire.len() as u16).to_be_bytes();
        stream.write_all(&len_bytes).await.map_err(|_| ())?;
        stream.write_all(wire).await.map_err(|_| ())?;
        stream.flush().await.map_err(|_| ())?;

        let mut resp_len_buf = [0u8; 2];
        stream.read_exact(&mut resp_len_buf).await.map_err(|_| ())?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        if resp_len == 0 || resp_len > MAX_DNS_MESSAGE_LEN {
            return Err(());
        }
        let mut resp_buf = vec![0u8; resp_len];
        stream.read_exact(&mut resp_buf).await.map_err(|_| ())?;
        let msg = Message::from_bytes(&resp_buf).map_err(|_| ())?;
        if msg.metadata.id != expected_id
            || msg.metadata.message_type != MessageType::Response
            || !response_matches_question(expected_query, &msg, strict_case)
        {
            return Err(());
        }
        Ok(msg)
    })
    .await
    .map_err(|_| ())?
}

fn build_rewrite_response(request: &Message, query: &Query, ip: IpAddr, ttl: u32) -> Message {
    let mut resp = Message::response(request.metadata.id, OpCode::Query);
    resp.metadata.recursion_desired = request.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = ResponseCode::NoError;
    resp.add_query(query.clone());
    match (query.query_type, ip) {
        (RecordType::A, IpAddr::V4(v4)) => {
            resp.add_answer(Record::from_rdata(query.name.clone(), ttl, RData::A(A(v4))));
        }
        (RecordType::AAAA, IpAddr::V6(v6)) => {
            resp.add_answer(Record::from_rdata(
                query.name.clone(),
                ttl,
                RData::AAAA(AAAA(v6)),
            ));
        }
        _ => {}
    }
    resp
}

/// "This name exists, but has no record of that type."
fn build_empty_response(request: &Message, query: &Query) -> Message {
    let mut resp = Message::response(request.metadata.id, OpCode::Query);
    resp.metadata.recursion_desired = request.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.add_query(query.clone());
    resp
}

fn build_blocked_response(request: &Message, query: &Query, mode: BlockResponseMode) -> Message {
    let mut resp = Message::response(request.metadata.id, OpCode::Query);
    resp.metadata.recursion_desired = request.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.add_query(query.clone());

    match mode {
        BlockResponseMode::NxDomain => {
            resp.metadata.response_code = ResponseCode::NXDomain;
        }
        BlockResponseMode::Refused => {
            resp.metadata.response_code = ResponseCode::Refused;
        }
        BlockResponseMode::UnspecifiedIp => {
            let name: Name = query.name.clone();
            match query.query_type {
                RecordType::A => {
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.add_answer(Record::from_rdata(
                        name,
                        60,
                        RData::A(A(Ipv4Addr::UNSPECIFIED)),
                    ));
                }
                RecordType::AAAA => {
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.add_answer(Record::from_rdata(
                        name,
                        60,
                        RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                    ));
                }
                _ => {
                    resp.metadata.response_code = ResponseCode::NXDomain;
                }
            }
        }
    }
    resp
}

fn build_error_response(id: u16, query: Option<&Query>, code: ResponseCode) -> Message {
    let mut resp = Message::error_msg(id, OpCode::Query, code);
    resp.metadata.recursion_available = true;
    if let Some(q) = query {
        resp.metadata.recursion_desired = true;
        resp.add_query(q.clone());
    }
    resp
}

fn finalize_response(resp: Message, is_tcp: bool) -> Option<Vec<u8>> {
    let encoded = encode_message(&resp)?;
    if !is_tcp && encoded.len() > MAX_UDP_RESPONSE_LEN {
        return encode_message(&resp.truncate());
    }
    Some(encoded)
}

fn record_seen_client(seen: &mut BTreeMap<IpAddr, i64>, client_ip: IpAddr, ts: i64) {
    if client_ip.is_loopback() {
        return;
    }
    if !seen.contains_key(&client_ip) && seen.len() >= MAX_SEEN_CLIENTS {
        evict_oldest(seen, |&last| last);
    }
    seen.insert(client_ip, ts);
}

fn is_filtering_paused(paused_until_unix: i64, now_unix: i64) -> bool {
    paused_until_unix > now_unix
}

fn maybe_record_activity(
    state: &SharedState,
    client_ip: IpAddr,
    profile_id: Option<&ProfileId>,
    domain: &str,
    action: Action,
    reason: &str,
) {
    if !state.activity_log_enabled.load(Ordering::Relaxed) {
        return;
    }
    let ts = state.wall_clock.unix_secs();
    if let Ok(mut guard) = state.activity_log.lock() {
        record_activity_entry(
            &mut guard,
            ActivityEntry {
                timestamp_unix: ts,
                client_ip,
                profile_id: profile_id.cloned(),
                domain: domain.to_owned(),
                action,
                reason: reason.to_owned(),
            },
            ts,
            DEFAULT_ACTIVITY_RETENTION_SECS,
            MAX_ACTIVITY_LOG_ENTRIES,
        );
    }
}

fn prune_activity_log(log: &mut VecDeque<ActivityEntry>, now_unix: i64, retention_secs: i64) {
    let cutoff = now_unix.saturating_sub(retention_secs);
    log.retain(|entry| entry.timestamp_unix >= cutoff);
}

fn record_activity_entry(
    log: &mut VecDeque<ActivityEntry>,
    entry: ActivityEntry,
    now_unix: i64,
    retention_secs: i64,
    max_entries: usize,
) {
    // Entries are in time order, so the expired ones are at the front.
    let cutoff = now_unix.saturating_sub(retention_secs);
    while log.front().is_some_and(|old| old.timestamp_unix < cutoff) {
        log.pop_front();
    }
    if max_entries == 0 {
        log.clear();
        return;
    }
    while log.len() >= max_entries {
        log.pop_front();
    }
    log.push_back(entry);
}

fn encode_message(msg: &Message) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(128);
    let mut encoder = BinEncoder::new(&mut buf);
    msg.emit(&mut encoder).ok()?;
    Some(buf)
}

/// Return true if `ip` is a loopback, private RFC1918, link-local, unspecified, or ULA address.
///
/// RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
/// are intentionally excluded so synthetic test fixtures remain unaffected.
fn is_rebinding_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_rebinding_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// Local domain suffixes exempt from upstream DNS rebinding protection.
fn is_local_domain_exempt(domain: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    d == "localhost"
        || d.ends_with(".localhost")
        || d.ends_with(".local")
        || d.ends_with(".home")
        || d.ends_with(".lan")
        || d.ends_with(".internal")
        || d.ends_with(".arpa")
}

/// True when any A/AAAA record in `answers` resolves to a local/private rebinding IP.
fn contains_rebinding_ip(answers: &[Record]) -> bool {
    answers.iter().any(|rec| match &rec.data {
        RData::A(a) => is_rebinding_ip(IpAddr::V4(a.0)),
        RData::AAAA(aaaa) => is_rebinding_ip(IpAddr::V6(aaaa.0)),
        _ => false,
    })
}

const MAX_RATE_LIMIT_CLIENTS: usize = 1024;

/// Bounded per-client 1-second fixed-window DNS query rate limiter (RRL, NK-1045).
struct ClientRateLimiter {
    limit_per_sec: u32,
    windows: BTreeMap<IpAddr, (std::time::Instant, u32)>,
}

impl ClientRateLimiter {
    fn new(limit_per_sec: u32) -> Self {
        Self {
            limit_per_sec,
            windows: BTreeMap::new(),
        }
    }

    fn allow(&mut self, ip: IpAddr, now: std::time::Instant) -> bool {
        if self.limit_per_sec == 0 {
            return true;
        }
        if !self.windows.contains_key(&ip) && self.windows.len() >= MAX_RATE_LIMIT_CLIENTS {
            evict_oldest(&mut self.windows, |(started, _)| *started);
        }
        let entry = self.windows.entry(ip).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= Duration::from_secs(1) {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= self.limit_per_sec {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        true
    }
}

/// Apply deterministic 0x20 ASCII bit randomization to query name labels.
fn randomize_0x20_name(name: &Name, mut seed: u64) -> Option<Name> {
    let raw = name.to_ascii();
    let mut mixed = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphabetic() {
            if (seed & 1) == 1 {
                mixed.push(ch.to_ascii_uppercase());
            } else {
                mixed.push(ch.to_ascii_lowercase());
            }
            seed = seed.rotate_right(1);
        } else {
            mixed.push(ch);
        }
    }
    Name::from_ascii(&mixed).ok()
}

/// Validate that an upstream response echoes the expected question (and case under 0x20).
fn response_matches_question(expected: Option<&Query>, resp: &Message, strict_case: bool) -> bool {
    let Some(exp) = expected else {
        return true;
    };
    let Some(got) = resp.queries.first() else {
        return false;
    };
    if got.query_type != exp.query_type || got.query_class != exp.query_class {
        return false;
    }
    let exp_name = exp.name.to_ascii();
    let got_name = got.name.to_ascii();
    if strict_case {
        exp_name == got_name
    } else {
        exp_name.eq_ignore_ascii_case(&got_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seen_clients_ignores_loopback_and_bounds_entries() {
        let mut seen = BTreeMap::new();
        record_seen_client(&mut seen, IpAddr::V4(Ipv4Addr::LOCALHOST), 100);
        record_seen_client(&mut seen, IpAddr::V6(Ipv6Addr::LOCALHOST), 101);
        assert!(seen.is_empty());

        for i in 0..(MAX_SEEN_CLIENTS + 5) {
            let b = ((i / 250) as u8) + 1;
            let c = (i % 250) as u8;
            let ip = IpAddr::V4(Ipv4Addr::new(192, 0, b, c));
            record_seen_client(&mut seen, ip, i as i64);
        }
        assert!(seen.len() <= MAX_SEEN_CLIENTS);
        // The oldest entries were evicted, and the newest are still there.
        assert!(!seen.contains_key(&IpAddr::V4(Ipv4Addr::new(192, 0, 1, 0))));
        assert!(!seen.contains_key(&IpAddr::V4(Ipv4Addr::new(192, 0, 1, 4))));
        assert!(seen.contains_key(&IpAddr::V4(Ipv4Addr::new(192, 0, 1, 100))));
        assert!(seen.contains_key(&IpAddr::V4(Ipv4Addr::new(192, 0, 3, 16))));
    }

    #[test]
    fn activity_log_prunes_expired_and_bounds_entries() {
        let mut log = VecDeque::new();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let make = |ts: i64, name: &str| ActivityEntry {
            timestamp_unix: ts,
            client_ip: ip,
            profile_id: None,
            domain: name.to_owned(),
            action: Action::Allow,
            reason: "Allowed".to_owned(),
        };

        record_activity_entry(&mut log, make(100, "old.example"), 100, 60, 3);
        record_activity_entry(&mut log, make(150, "a.example"), 150, 60, 3);
        record_activity_entry(&mut log, make(165, "b.example"), 165, 60, 3);
        // old.example (100) is older than 165 - 60 = 105 and must be pruned.
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].domain, "a.example");
        assert_eq!(log[1].domain, "b.example");

        // Adding two more within retention evicts the oldest to respect max_entries = 3.
        record_activity_entry(&mut log, make(170, "c.example"), 170, 60, 3);
        record_activity_entry(&mut log, make(175, "d.example"), 175, 60, 3);
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].domain, "b.example");
        assert_eq!(log[1].domain, "c.example");
        assert_eq!(log[2].domain, "d.example");
    }

    #[test]
    fn classifies_protective_upstreams_and_custom_resolvers() {
        let q9: SocketAddr = "9.9.9.9:53".parse().unwrap();
        let cf_sec: SocketAddr = "1.1.1.2:53".parse().unwrap();
        let cf_fam: SocketAddr = "1.1.1.3:53".parse().unwrap();
        let custom: SocketAddr = "127.0.0.1:5355".parse().unwrap();

        assert_eq!(
            classify_protective_upstream(&[q9], None),
            Some("Quad9 (malware filtering)")
        );
        assert_eq!(
            classify_protective_upstream(&[cf_sec], None),
            Some("Cloudflare Security (malware filtering)")
        );
        assert_eq!(
            classify_protective_upstream(&[cf_fam], None),
            Some("Cloudflare Family (malware + adult filtering)")
        );
        assert_eq!(
            classify_protective_upstream(&[custom], Some("dns.quad9.net")),
            Some("Quad9 (malware filtering)")
        );
        assert_eq!(classify_protective_upstream(&[custom], None), None);
    }

    #[test]
    fn global_pause_expires_at_explicit_deadline() {
        assert!(!is_filtering_paused(0, 1_000));
        assert!(is_filtering_paused(1_300, 1_000));
        assert!(is_filtering_paused(1_300, 1_299));
        assert!(!is_filtering_paused(1_300, 1_300));
        assert!(!is_filtering_paused(1_300, 1_301));
    }

    #[test]
    fn build_rewrite_response_handles_ipv4_ipv6_and_mismatch() {
        let mut req = Message::new(2, MessageType::Query, OpCode::Query);
        let qa = Query::query(Name::from_ascii("nas.home.").unwrap(), RecordType::A);
        req.add_query(qa.clone());
        let resp_v4 =
            build_rewrite_response(&req, &qa, IpAddr::V4(Ipv4Addr::new(192, 168, 68, 10)), 60);
        assert_eq!(resp_v4.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp_v4.answers.len(), 1);
        assert!(matches!(resp_v4.answers[0].data, RData::A(_)));

        let qaaaa = Query::query(Name::from_ascii("nas.home.").unwrap(), RecordType::AAAA);
        let resp_mismatch = build_rewrite_response(
            &req,
            &qaaaa,
            IpAddr::V4(Ipv4Addr::new(192, 168, 68, 10)),
            60,
        );
        assert_eq!(resp_mismatch.metadata.response_code, ResponseCode::NoError);
        assert!(resp_mismatch.answers.is_empty());

        let resp_v6 = build_rewrite_response(
            &req,
            &qaaaa,
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 10)),
            60,
        );
        assert_eq!(resp_v6.answers.len(), 1);
        assert!(matches!(resp_v6.answers[0].data, RData::AAAA(_)));
    }

    #[test]
    fn dot_config_rejects_missing_ca_and_invalid_server_name() {
        let mut cfg = DnsConfig::loopback(0, vec!["127.0.0.1:853".parse().unwrap()]);
        cfg.upstream.tls = Some(UpstreamTlsConfig {
            server_name: "not valid host!".to_owned(),
            ca_cert_path: PathBuf::from("/nonexistent/ca.pem"),
        });
        assert!(cfg.validate().is_err());

        let err = build_tls_connector(Path::new("/nonexistent/ca.pem"));
        assert!(err.is_err());
    }

    #[test]
    fn metrics_recent_health_recovers_and_distinguishes_idle() {
        let m = DnsMetrics::default();
        assert_eq!(
            m.snapshot()
                .recent_upstream_health_at(100, HEALTH_MAX_AGE_SECS),
            None
        );

        // Same-second completion order: ok then err -> degraded.
        m.record_upstream_outcome(true, 100);
        m.record_upstream_outcome(false, 100);
        let s1 = m.snapshot();
        assert_eq!(
            s1.recent_upstream_health_at(100, HEALTH_MAX_AGE_SECS),
            Some(false)
        );
        assert_eq!(s1.upstream_failures, 1);

        // Same-second completion order: err then ok -> healthy (lifetime error retained).
        m.record_upstream_outcome(true, 100);
        let s2 = m.snapshot();
        assert_eq!(
            s2.recent_upstream_health_at(100, HEALTH_MAX_AGE_SECS),
            Some(true)
        );
        assert_eq!(s2.upstream_failures, 1);

        // After TTL expires with no new traffic, status returns None (idle/stale).
        assert_eq!(
            s2.recent_upstream_health_at(100 + HEALTH_MAX_AGE_SECS + 1, HEALTH_MAX_AGE_SECS),
            None
        );
    }

    #[tokio::test]
    async fn retries_servfail_on_next_upstream_but_returns_nxdomain_immediately() {
        let first_hits = Arc::new(AtomicU64::new(0));
        let second_hits = Arc::new(AtomicU64::new(0));

        // Fake upstream 1: returns SERVFAIL for retry.example, NXDOMAIN for missing.example.
        let sock1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr1 = sock1.local_addr().unwrap();
        let h1 = Arc::clone(&first_hits);
        let task1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..4 {
                if let Ok((len, peer)) = timeout(Duration::from_secs(2), sock1.recv_from(&mut buf))
                    .await
                    .unwrap_or(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "done",
                    )))
                {
                    h1.fetch_add(1, Ordering::Relaxed);
                    let req = Message::from_bytes(&buf[..len]).unwrap();
                    let q = req.queries[0].clone();
                    let code = if q.name.to_ascii().contains("missing.example") {
                        ResponseCode::NXDomain
                    } else {
                        ResponseCode::ServFail
                    };
                    let resp = build_error_response(req.metadata.id, Some(&q), code);
                    let _ = sock1.send_to(&encode_message(&resp).unwrap(), peer).await;
                } else {
                    break;
                }
            }
        });

        // Fake upstream 2: returns NOERROR A 192.0.2.42.
        let sock2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr2 = sock2.local_addr().unwrap();
        let h2 = Arc::clone(&second_hits);
        let task2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok(Ok((len, peer))) =
                timeout(Duration::from_secs(2), sock2.recv_from(&mut buf)).await
            {
                h2.fetch_add(1, Ordering::Relaxed);
                let req = Message::from_bytes(&buf[..len]).unwrap();
                let q = req.queries[0].clone();
                let resp =
                    build_rewrite_response(&req, &q, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), 60);
                let _ = sock2.send_to(&encode_message(&resp).unwrap(), peer).await;
            }
        });

        let mut cfg = DnsConfig::loopback(0, vec![addr1, addr2]);
        cfg.upstream.max_retries = 0;
        let server = DnsServer::bind(cfg, PolicySnapshot::allow_all())
            .await
            .unwrap();
        let handle = server.handle();
        let srv_addr = handle.local_addr();
        let srv_task = tokio::spawn(async move { server.serve().await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 512];

        // 1. SERVFAIL on upstream 1 retries upstream 2 and succeeds.
        let mut q1 = Message::new(10, MessageType::Query, OpCode::Query);
        q1.add_query(Query::query(
            Name::from_ascii("retry.example.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&encode_message(&q1).unwrap(), srv_addr)
            .await
            .unwrap();
        let (n1, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let r1 = Message::from_bytes(&buf[..n1]).unwrap();
        assert_eq!(r1.metadata.response_code, ResponseCode::NoError);
        assert_eq!(r1.answers.len(), 1);
        assert_eq!(second_hits.load(Ordering::Relaxed), 1);

        // 2. NXDOMAIN on upstream 1 returns immediately without querying upstream 2.
        let mut q2 = Message::new(11, MessageType::Query, OpCode::Query);
        q2.add_query(Query::query(
            Name::from_ascii("missing.example.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&encode_message(&q2).unwrap(), srv_addr)
            .await
            .unwrap();
        let (n2, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let r2 = Message::from_bytes(&buf[..n2]).unwrap();
        assert_eq!(r2.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(second_hits.load(Ordering::Relaxed), 1);
        assert_eq!(first_hits.load(Ordering::Relaxed), 2);

        handle.shutdown();
        let _ = srv_task.await;
        task1.abort();
        task2.abort();
    }

    #[tokio::test]
    async fn retries_truncated_udp_tcp_servfail_on_next_upstream() {
        let tcp1_hits = Arc::new(AtomicU64::new(0));
        let server2_hits = Arc::new(AtomicU64::new(0));

        // Fake upstream 1: UDP replies with TC=1 (truncated), TCP replies with SERVFAIL.
        let udp1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr1 = udp1.local_addr().unwrap();
        let tcp1 = TcpListener::bind(addr1).await.unwrap();
        let t1 = Arc::clone(&tcp1_hits);
        let udp1_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok(Ok((len, peer))) =
                timeout(Duration::from_secs(2), udp1.recv_from(&mut buf)).await
            {
                let req = Message::from_bytes(&buf[..len]).unwrap();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.truncation = true;
                resp.metadata.recursion_desired = true;
                resp.metadata.recursion_available = true;
                resp.add_query(req.queries[0].clone());
                let _ = udp1.send_to(&encode_message(&resp).unwrap(), peer).await;
            }
        });
        let tcp1_task = tokio::spawn(async move {
            if let Ok(Ok((mut stream, _))) = timeout(Duration::from_secs(2), tcp1.accept()).await {
                let mut len_buf = [0u8; 2];
                stream.read_exact(&mut len_buf).await.unwrap();
                let mut qbuf = vec![0u8; u16::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut qbuf).await.unwrap();
                t1.fetch_add(1, Ordering::Relaxed);
                let req = Message::from_bytes(&qbuf).unwrap();
                let resp = build_error_response(
                    req.metadata.id,
                    req.queries.first(),
                    ResponseCode::ServFail,
                );
                let wire = encode_message(&resp).unwrap();
                let prefix = (wire.len() as u16).to_be_bytes();
                let _ = stream.write_all(&prefix).await;
                let _ = stream.write_all(&wire).await;
            }
        });

        // Fake upstream 2: returns valid NOERROR A 192.0.2.77 over UDP.
        let udp2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr2 = udp2.local_addr().unwrap();
        let s2 = Arc::clone(&server2_hits);
        let udp2_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok(Ok((len, peer))) =
                timeout(Duration::from_secs(2), udp2.recv_from(&mut buf)).await
            {
                s2.fetch_add(1, Ordering::Relaxed);
                let req = Message::from_bytes(&buf[..len]).unwrap();
                let q = req.queries[0].clone();
                let resp =
                    build_rewrite_response(&req, &q, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)), 60);
                let _ = udp2.send_to(&encode_message(&resp).unwrap(), peer).await;
            }
        });

        let mut cfg = DnsConfig::loopback(0, vec![addr1, addr2]);
        cfg.upstream.max_retries = 0;
        let server = DnsServer::bind(cfg, PolicySnapshot::allow_all())
            .await
            .unwrap();
        let handle = server.handle();
        let srv_addr = handle.local_addr();
        let srv_task = tokio::spawn(async move { server.serve().await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut q = Message::new(42, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(
            Name::from_ascii("tc-retry.example.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&encode_message(&q).unwrap(), srv_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let resp = Message::from_bytes(&buf[..n]).unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(tcp1_hits.load(Ordering::Relaxed), 1);
        assert_eq!(server2_hits.load(Ordering::Relaxed), 1);
        assert_eq!(handle.metrics().tcp_fallbacks, 1);
        assert_eq!(handle.upstream_summary().active_server, Some(addr2));

        handle.shutdown();
        let _ = srv_task.await;
        udp1_task.abort();
        tcp1_task.abort();
        udp2_task.abort();
    }

    #[test]
    fn mixed_upstream_coverage_flags_failover_to_custom_secondary() {
        let primary: SocketAddr = "9.9.9.9:53".parse().unwrap();
        let secondary: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let servers = [primary, secondary];

        // Before failover: primary recognized as protective, mixed warning surfaced.
        let (p0, w0) = evaluate_upstream_coverage(&servers, None, None);
        assert_eq!(p0, Some("Quad9 (malware filtering)"));
        assert!(w0.as_deref().unwrap().contains("8.8.8.8:53"));

        // After failover to custom secondary: protective drops to None and warning names active server.
        let (p1, w1) = evaluate_upstream_coverage(&servers, Some(secondary), None);
        assert_eq!(p1, None);
        let msg = w1.expect("failover warning required");
        assert!(msg.contains("8.8.8.8:53"));
        assert!(msg.contains("failover"));

        // Homogeneous protective list produces no warning.
        let quad9_backup: SocketAddr = "149.112.112.112:53".parse().unwrap();
        let (p2, w2) = evaluate_upstream_coverage(&[primary, quad9_backup], Some(primary), None);
        assert_eq!(p2, Some("Quad9 (malware filtering)"));
        assert!(w2.is_none());
    }

    #[tokio::test]
    async fn allow_activity_recorded_only_after_non_empty_upstream_answer() {
        // Fake upstream: SERVFAIL for fail.example, empty NOERROR for empty.example,
        // NOERROR + A record for ok.example.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = sock.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..4 {
                let Ok(Ok((len, peer))) =
                    timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await
                else {
                    break;
                };
                let req = Message::from_bytes(&buf[..len]).unwrap();
                let q = req.queries[0].clone();
                let name = q.name.to_ascii();
                let resp = if name.contains("fail.example") {
                    build_error_response(req.metadata.id, Some(&q), ResponseCode::ServFail)
                } else if name.contains("empty.example") {
                    let mut m = Message::response(req.metadata.id, OpCode::Query);
                    m.metadata.response_code = ResponseCode::NoError;
                    m.add_query(q);
                    m
                } else {
                    build_rewrite_response(&req, &q, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)), 60)
                };
                let _ = sock.send_to(&encode_message(&resp).unwrap(), peer).await;
            }
        });

        let mut cfg = DnsConfig::loopback(0, vec![up_addr]);
        cfg.upstream.max_retries = 0;
        let server = DnsServer::bind(cfg, PolicySnapshot::allow_all())
            .await
            .unwrap();
        let handle = server.handle();
        let srv_addr = handle.local_addr();
        let srv_task = tokio::spawn(async move { server.serve().await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 512];
        for (id, domain) in [
            (1, "fail.example."),
            (2, "empty.example."),
            (3, "ok.example."),
        ] {
            let mut q = Message::new(id, MessageType::Query, OpCode::Query);
            q.add_query(Query::query(
                Name::from_ascii(domain).unwrap(),
                RecordType::A,
            ));
            client
                .send_to(&encode_message(&q).unwrap(), srv_addr)
                .await
                .unwrap();
            let _ = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        }

        let log = handle.activity_log();
        assert!(log.iter().all(|e| !e.domain.contains("fail.example")));
        assert!(log.iter().all(|e| !e.domain.contains("empty.example")));
        assert!(log
            .iter()
            .any(|e| e.domain == "ok.example" && e.action == Action::Allow));

        handle.shutdown();
        let _ = srv_task.await;
        up_task.abort();
    }

    #[test]
    fn rebinding_classifier_flags_private_ips_and_exempts_local_domains_and_testnet() {
        assert!(is_rebinding_ip("127.0.0.1".parse().unwrap()));
        assert!(is_rebinding_ip("10.0.0.1".parse().unwrap()));
        assert!(is_rebinding_ip("172.16.0.5".parse().unwrap()));
        assert!(is_rebinding_ip("192.168.1.1".parse().unwrap()));
        assert!(is_rebinding_ip("169.254.1.1".parse().unwrap()));
        assert!(is_rebinding_ip("0.0.0.0".parse().unwrap()));
        assert!(is_rebinding_ip("::1".parse().unwrap()));
        assert!(is_rebinding_ip("fe80::1".parse().unwrap()));
        assert!(is_rebinding_ip("fc00::1".parse().unwrap()));
        assert!(is_rebinding_ip("::ffff:127.0.0.1".parse().unwrap()));
        // RFC 5737 test-net and public IPs are allowed.
        assert!(!is_rebinding_ip("192.0.2.50".parse().unwrap()));
        assert!(!is_rebinding_ip("198.51.100.10".parse().unwrap()));
        assert!(!is_rebinding_ip("93.184.216.34".parse().unwrap()));

        assert!(is_local_domain_exempt("printer.local"));
        assert!(is_local_domain_exempt("nas.home"));
        assert!(is_local_domain_exempt("router.lan"));
        assert!(is_local_domain_exempt("svc.internal"));
        assert!(is_local_domain_exempt("1.0.0.127.in-addr.arpa"));
        assert!(is_local_domain_exempt("localhost"));
        assert!(!is_local_domain_exempt("rebind.attacker.example"));
    }

    #[tokio::test]
    async fn blocks_upstream_dns_rebinding_answers_without_caching() {
        let up_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, peer)) = up_sock.recv_from(&mut buf).await else {
                    break;
                };
                let req = Message::from_bytes(&buf[..n]).unwrap();
                let q = req.queries[0].clone();
                let name = q.name.to_ascii().to_ascii_lowercase();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.response_code = ResponseCode::NoError;
                resp.add_query(q.clone());
                let ip = if name.starts_with("rebind.") {
                    Ipv4Addr::new(192, 168, 1, 10)
                } else if name.starts_with("loopback.") {
                    Ipv4Addr::new(127, 0, 0, 1)
                } else {
                    Ipv4Addr::new(192, 0, 2, 50)
                };
                resp.add_answer(Record::from_rdata(q.name, 60, RData::A(A(ip))));
                let _ = up_sock.send_to(&encode_message(&resp).unwrap(), peer).await;
            }
        });

        let cfg = DnsConfig::loopback(0, vec![up_addr]);
        let server = DnsServer::bind(cfg, PolicySnapshot::allow_all())
            .await
            .unwrap();
        let handle = server.handle();
        let srv_addr = handle.local_addr();
        let srv_task = tokio::spawn(async move { server.serve().await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 4096];

        let query_domain = |id: u16, dom: &'static str| async move {
            let mut q = Message::new(id, MessageType::Query, OpCode::Query);
            q.add_query(Query::query(Name::from_ascii(dom).unwrap(), RecordType::A));
            q
        };

        for (id, dom, expect_rcode) in [
            (1, "rebind.example.", ResponseCode::NXDomain),
            (2, "rebind.example.", ResponseCode::NXDomain),
            (3, "loopback.example.", ResponseCode::NXDomain),
            (4, "public.example.", ResponseCode::NoError),
            (5, "rebind.home.", ResponseCode::NoError),
        ] {
            let q = query_domain(id, dom).await;
            client
                .send_to(&encode_message(&q).unwrap(), srv_addr)
                .await
                .unwrap();
            let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let ans = Message::from_bytes(&buf[..n]).unwrap();
            assert_eq!(ans.metadata.response_code, expect_rcode, "domain={dom}");
        }

        let metrics = handle.metrics();
        assert_eq!(metrics.cache_hits, 0);
        assert!(metrics.security_blocks >= 3);
        let log = handle.activity_log();
        assert!(log
            .iter()
            .any(|e| e.domain == "rebind.example" && e.reason.contains("DNS rebinding")));

        handle.shutdown();
        let _ = srv_task.await;
        up_task.abort();
    }

    #[tokio::test]
    async fn enforces_per_client_rrl_and_records_dga_anomaly_alerts() {
        let up_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = up_sock.recv_from(&mut buf).await else {
                    break;
                };
                let req = Message::from_bytes(&buf[..n]).unwrap();
                let q = req.queries[0].clone();
                let resp =
                    build_rewrite_response(&req, &q, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 60);
                let _ = up_sock.send_to(&encode_message(&resp).unwrap(), peer).await;
            }
        });

        let mut cfg = DnsConfig::loopback(0, vec![up_addr]);
        cfg.per_client_qps_limit = 3;
        let server = DnsServer::bind(cfg, PolicySnapshot::allow_all())
            .await
            .unwrap();
        let handle = server.handle();
        let srv_addr = handle.local_addr();
        let srv_task = tokio::spawn(async move { server.serve().await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 512];
        let domains = [
            "a9f3k2m8x4q7p1z6w5b0.example.",
            "one.example.",
            "two.example.",
            "three.example.",
        ];
        let mut rcodes = Vec::new();
        for (idx, dom) in domains.iter().enumerate() {
            let mut q = Message::new((idx + 1) as u16, MessageType::Query, OpCode::Query);
            q.add_query(Query::query(Name::from_ascii(dom).unwrap(), RecordType::A));
            client
                .send_to(&encode_message(&q).unwrap(), srv_addr)
                .await
                .unwrap();
            let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            rcodes.push(
                Message::from_bytes(&buf[..n])
                    .unwrap()
                    .metadata
                    .response_code,
            );
        }

        assert_eq!(
            rcodes,
            vec![
                ResponseCode::NoError,
                ResponseCode::NoError,
                ResponseCode::NoError,
                ResponseCode::Refused
            ]
        );
        assert_eq!(handle.metrics().rate_limited_queries, 1);
        assert!(handle
            .security_alerts()
            .iter()
            .any(|a| a.source == "dns-anomaly" && a.domain == "a9f3k2m8x4q7p1z6w5b0.example"));

        handle.shutdown();
        let _ = srv_task.await;
        up_task.abort();
    }

    #[tokio::test]
    async fn rejects_mismatched_question_and_0x20_case_mismatch() {
        // Fake upstream echoes lowercase domain for spoofed.example and wrong question for wrongq.example.
        let up_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = up_sock.recv_from(&mut buf).await else {
                    break;
                };
                let req = Message::from_bytes(&buf[..n]).unwrap();
                let q = req.queries[0].clone();
                let lower = q.name.to_ascii().to_ascii_lowercase();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.response_code = ResponseCode::NoError;
                if lower.starts_with("wrongq.") {
                    let bogus =
                        Query::query(Name::from_ascii("other.example.").unwrap(), RecordType::A);
                    resp.add_query(bogus);
                } else if lower.starts_with("spoofed.") {
                    let lowered_q =
                        Query::query(Name::from_ascii("spoofed.example.").unwrap(), q.query_type);
                    resp.add_query(lowered_q);
                } else {
                    resp.add_query(q.clone());
                }
                resp.add_answer(Record::from_rdata(
                    q.name,
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
                ));
                let _ = up_sock.send_to(&encode_message(&resp).unwrap(), peer).await;
            }
        });

        let mut cfg = DnsConfig::loopback(0, vec![up_addr]);
        cfg.enable_0x20_randomization = true;
        cfg.upstream.max_retries = 0;
        let server = DnsServer::bind(cfg, PolicySnapshot::allow_all())
            .await
            .unwrap();
        let handle = server.handle();
        let srv_addr = handle.local_addr();
        let srv_task = tokio::spawn(async move { server.serve().await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 512];
        for (id, dom, expect_rcode) in [
            (1, "wrongq.example.", ResponseCode::ServFail),
            (2, "spoofed.example.", ResponseCode::ServFail),
            (3, "validcase.example.", ResponseCode::NoError),
        ] {
            let mut q = Message::new(id, MessageType::Query, OpCode::Query);
            q.add_query(Query::query(Name::from_ascii(dom).unwrap(), RecordType::A));
            client
                .send_to(&encode_message(&q).unwrap(), srv_addr)
                .await
                .unwrap();
            let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let ans = Message::from_bytes(&buf[..n]).unwrap();
            assert_eq!(ans.metadata.response_code, expect_rcode, "domain={dom}");
        }

        handle.shutdown();
        let _ = srv_task.await;
        up_task.abort();
    }

    #[tokio::test]
    async fn process_wire_query_and_dot_listener_validate_inputs() {
        let mut cfg = DnsConfig::loopback(0, vec!["127.0.0.1:9".parse().unwrap()]);
        cfg.per_client_qps_limit = 5;
        let server = DnsServer::bind(cfg, PolicySnapshot::allow_all())
            .await
            .unwrap();
        let handle = server.handle();
        let mut rewrites = BTreeMap::new();
        rewrites.insert(
            "dot.home".to_owned(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
        );
        handle.update_local_rewrites(rewrites);

        let mut q = Message::new(42, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(
            Name::from_ascii("dot.home.").unwrap(),
            RecordType::A,
        ));
        let wire = encode_message(&q).unwrap();
        let raw_resp = handle
            .process_wire_query("127.0.0.1:0".parse().unwrap(), &wire)
            .await
            .unwrap();
        let parsed = Message::from_bytes(&raw_resp).unwrap();
        assert_eq!(parsed.metadata.response_code, ResponseCode::NoError);
        assert_eq!(parsed.answers.len(), 1);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let err = handle
            .serve_dot_listener(
                listener,
                Path::new("/nonexistent/cert.pem"),
                Path::new("/nonexistent/key.pem"),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DnsError::InvalidConfig(_)));
    }

    #[tokio::test]
    async fn retries_dot_servfail_on_next_upstream_without_plaintext_downgrade() {
        // Synthetic loopback test CA + leaf certificate (CN=127.0.0.1, SAN=IP:127.0.0.1, EC P-256).
        const TEST_CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBijCCATCgAwIBAgIUG7WX3CREU+QfSMaQ5MGvPklmZq8wCgYIKoZIzj0EAwIw
IzEhMB8GA1UEAwwYS2FhdmFsIFN5bnRoZXRpYyBUZXN0IENBMB4XDTI2MTIyMzE4
NDIwOVoXDTM2MTIyMDE4NDIwOVowIzEhMB8GA1UEAwwYS2FhdmFsIFN5bnRoZXRp
YyBUZXN0IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEmyZdECVKUvtE+FfG
OcgtgseB2NJC/RoeVFZdshf5WryYC5tNEmAYt95I2faG1RcoUigYUPlFETJKJx/S
cMqrNKNCMEAwHQYDVR0OBBYEFBVeRPPozq4iU376U5t2H2SFhX3zMA8GA1UdEwEB
/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCKL0ZR
cBe7BRYUlVNkmq9H9LsUk5X5ntfvuZUSg7CCcQIgVIVMkzG+xG6fVgEF85vF6OfQ
fL7JRBGsIU44N+1/azw=
-----END CERTIFICATE-----
";
        const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBgDCCASWgAwIBAgIUN+x38KapB7xOdmBInS7aQMFzW1cwCgYIKoZIzj0EAwIw
IzEhMB8GA1UEAwwYS2FhdmFsIFN5bnRoZXRpYyBUZXN0IENBMB4XDTI2MTIyMzE4
NDIwOVoXDTM2MTIyMDE4NDIwOVowFDESMBAGA1UEAwwJMTI3LjAuMC4xMFkwEwYH
KoZIzj0CAQYIKoZIzj0DAQcDQgAEH2Jvbhy7CPhnyqN4b3zProEK50+uz+/24z1x
lH3OYR4BwRVEJseYEBCFZzcHQHqMfXumhMC72YGO81Qde4rosqNGMEQwDAYDVR0T
AQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDwYD
VR0RBAgwBocEfwAAATAKBggqhkjOPQQDAgNJADBGAiEAw0KjG0YCPP/IhBBOp9Ht
C5NowBwjODUkv7oLF+x1APkCIQDpGI7QbKY097AfsdYgkyX12Pmf4DQnDHU7uP4n
hxvl+w==
-----END CERTIFICATE-----
";
        const TEST_KEY_PEM: &str = "-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIHsR8WZTxBc0jW28U7hyunHxRzGyOjUqv46WfCl9dobLoAoGCCqGSM49
AwEHoUQDQgAEH2Jvbhy7CPhnyqN4b3zProEK50+uz+/24z1xlH3OYR4BwRVEJseY
EBCFZzcHQHqMfXumhMC72YGO81Qde4rosg==
-----END EC PRIVATE KEY-----
";

        let dir = std::env::temp_dir().join(format!(
            "kaaval-dot-retry-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = dir.join("ca.pem");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&ca_path, TEST_CA_CERT_PEM).unwrap();
        std::fs::write(&cert_path, TEST_CERT_PEM).unwrap();
        std::fs::write(&key_path, TEST_KEY_PEM).unwrap();

        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert_path)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&key_path).unwrap();
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

        let dot1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = dot1.local_addr().unwrap();
        let dot2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = dot2.local_addr().unwrap();

        let hits1 = Arc::new(AtomicU64::new(0));
        let hits2 = Arc::new(AtomicU64::new(0));

        let acc1 = acceptor.clone();
        let h1 = Arc::clone(&hits1);
        let t1 = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok(Ok((stream, _))) = timeout(Duration::from_secs(3), dot1.accept()).await
                else {
                    break;
                };
                let Ok(mut tls) = acc1.accept(stream).await else {
                    continue;
                };
                let mut len_buf = [0u8; 2];
                if tls.read_exact(&mut len_buf).await.is_err() {
                    continue;
                }
                let mut qbuf = vec![0u8; u16::from_be_bytes(len_buf) as usize];
                if tls.read_exact(&mut qbuf).await.is_err() {
                    continue;
                }
                h1.fetch_add(1, Ordering::Relaxed);
                let req = Message::from_bytes(&qbuf).unwrap();
                let q = req.queries[0].clone();
                let rcode = if q.name.to_ascii().contains("dot-missing.example") {
                    ResponseCode::NXDomain
                } else {
                    ResponseCode::ServFail
                };
                let resp = build_error_response(req.metadata.id, Some(&q), rcode);
                let wire = encode_message(&resp).unwrap();
                let _ = tls.write_all(&(wire.len() as u16).to_be_bytes()).await;
                let _ = tls.write_all(&wire).await;
                let _ = tls.flush().await;
            }
        });

        let acc2 = acceptor.clone();
        let h2 = Arc::clone(&hits2);
        let t2 = tokio::spawn(async move {
            if let Ok(Ok((stream, _))) = timeout(Duration::from_secs(3), dot2.accept()).await {
                if let Ok(mut tls) = acc2.accept(stream).await {
                    let mut len_buf = [0u8; 2];
                    tls.read_exact(&mut len_buf).await.unwrap();
                    let mut qbuf = vec![0u8; u16::from_be_bytes(len_buf) as usize];
                    tls.read_exact(&mut qbuf).await.unwrap();
                    h2.fetch_add(1, Ordering::Relaxed);
                    let req = Message::from_bytes(&qbuf).unwrap();
                    let q = req.queries[0].clone();
                    let resp = build_rewrite_response(
                        &req,
                        &q,
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88)),
                        60,
                    );
                    let wire = encode_message(&resp).unwrap();
                    let _ = tls.write_all(&(wire.len() as u16).to_be_bytes()).await;
                    let _ = tls.write_all(&wire).await;
                    let _ = tls.flush().await;
                }
            }
        });

        let mut cfg = DnsConfig::loopback(0, vec![addr1, addr2]);
        cfg.upstream.max_retries = 0;
        cfg.upstream.tls = Some(UpstreamTlsConfig {
            server_name: "127.0.0.1".to_owned(),
            ca_cert_path: ca_path,
        });
        let server = DnsServer::bind(cfg, PolicySnapshot::allow_all())
            .await
            .unwrap();
        let handle = server.handle();
        let srv_addr = handle.local_addr();
        let srv_task = tokio::spawn(async move { server.serve().await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 512];

        // 1. SERVFAIL from DoT upstream 1 retries DoT upstream 2 and succeeds.
        let mut q1 = Message::new(71, MessageType::Query, OpCode::Query);
        q1.add_query(Query::query(
            Name::from_ascii("dot-retry.example.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&encode_message(&q1).unwrap(), srv_addr)
            .await
            .unwrap();
        let (n1, _) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let r1 = Message::from_bytes(&buf[..n1]).unwrap();
        assert_eq!(r1.metadata.response_code, ResponseCode::NoError);
        assert_eq!(r1.answers.len(), 1);
        assert_eq!(
            r1.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 88)))
        );
        assert_eq!(hits1.load(Ordering::Relaxed), 1);
        assert_eq!(hits2.load(Ordering::Relaxed), 1);

        // 2. NXDOMAIN from DoT upstream 1 returns immediately without querying upstream 2.
        let mut q2 = Message::new(72, MessageType::Query, OpCode::Query);
        q2.add_query(Query::query(
            Name::from_ascii("dot-missing.example.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&encode_message(&q2).unwrap(), srv_addr)
            .await
            .unwrap();
        let (n2, _) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let r2 = Message::from_bytes(&buf[..n2]).unwrap();
        assert_eq!(r2.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(hits1.load(Ordering::Relaxed), 2);
        assert_eq!(hits2.load(Ordering::Relaxed), 1);

        handle.shutdown();
        let _ = srv_task.await;
        t1.abort();
        t2.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn automatic_ports_work_for_udp_and_tcp_and_a_taken_fixed_port_fails() {
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (udp, tcp) = bind_udp_and_tcp(any).await.unwrap();
        assert_eq!(udp.local_addr().unwrap(), tcp.local_addr().unwrap());

        let taken = tcp.local_addr().unwrap();
        drop(udp);
        assert!(bind_udp_and_tcp(taken).await.is_err());
    }
}
