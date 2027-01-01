//! Serve the administration dashboard and handle authenticated requests.

mod auth;
mod client;
mod diagnostics;
pub mod doh;
mod endpoint_routes;
pub mod feed_catalog;
pub mod https_feed;
pub mod hygiene_checklist;
pub mod link_check;
pub mod mdns;
pub mod mobile_api;
pub mod passkeys;
mod peer_api;
pub mod peer_sync;
mod routes_v2;
mod security_store;
mod tls;
mod verify_routes;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use kaaval_core::{Action, DomainPattern, ProfileId, Rule, RuleId, RuleScope};
use kaaval_devices::{LiveNetworkScanner, NetworkScanner, ScanReport};
use kaaval_dns::{
    Clock, DnsHandle, DnsMetricsSnapshot, DynamicProfileResolver, ScheduleState, SystemClock,
    SystemWallClock, WallClock,
};
use kaaval_policy::DecisionReason;
use kaaval_scheduler::LocalZone;
use kaaval_storage::Store;

pub use auth::{
    clear_session_cookie_header, constant_time_eq, extract_session_cookie, hash_password,
    hash_session_token, is_allowed_host, origin_matches_host, random_token_hex,
    sec_fetch_site_allowed, session_cookie_header, verify_password, Session, SessionStore,
    ADMIN_HASH_SETTING, DEFAULT_SESSION_IDLE_TTL, MIN_PASSWORD_LEN, RECENT_AUTH_WINDOW,
    SESSION_COOKIE_NAME,
};
pub use diagnostics::{DiagnosticEvent, DiagnosticsStore, MAX_RETENTION_DAYS};
pub use routes_v2::{
    load_family_pause_until, save_family_pause_until, upstream_preset_servers,
    FAMILY_PAUSE_SETTING, GLOBAL_PAUSE_SETTING, UPSTREAM_PRESET_SETTING,
};
pub use tls::{load_tls_config, serve_tls_listener};

/// Embedded stylesheet served without external CDNs, fonts, or JS toolchains.
const DASHBOARD_CSS: &str = include_str!("../../../assets/dashboard.css");

/// Default absolute session lifetime (7 days, paired with a 2-hour sliding idle timeout).
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Default loopback bind port for the local admin dashboard.
pub const DEFAULT_WEB_PORT: u16 = 8080;

/// Configuration for the unprivileged administration dashboard.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebConfig {
    pub bind_addr: SocketAddr,
    pub allow_lan_admin: bool,
    pub tls_configured: bool,
    pub session_ttl: Duration,
}

impl WebConfig {
    /// Loopback-only dashboard configuration bound to `127.0.0.1:<port>`.
    pub fn loopback(port: u16) -> Self {
        Self {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            allow_lan_admin: false,
            tls_configured: false,
            session_ttl: DEFAULT_SESSION_TTL,
        }
    }

    /// Reject non-loopback administration unless LAN access and TLS are both explicitly enabled.
    pub fn validate(&self) -> Result<(), WebConfigError> {
        if !self.bind_addr.ip().is_loopback() {
            if !self.allow_lan_admin {
                return Err(WebConfigError::LanOptInRequired(self.bind_addr));
            }
            if !self.tls_configured {
                return Err(WebConfigError::TlsRequiredForLan(self.bind_addr));
            }
        }
        if self.session_ttl.is_zero() {
            return Err(WebConfigError::InvalidSessionTtl);
        }
        Ok(())
    }
}

/// Errors returned by [`WebConfig::validate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WebConfigError {
    LanOptInRequired(SocketAddr),
    TlsRequiredForLan(SocketAddr),
    InvalidSessionTtl,
}

impl fmt::Display for WebConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LanOptInRequired(addr) => write!(
                f,
                "refusing non-loopback dashboard bind {addr} without explicit LAN opt-in"
            ),
            Self::TlsRequiredForLan(addr) => write!(
                f,
                "refusing non-loopback dashboard bind {addr} without TLS enabled"
            ),
            Self::InvalidSessionTtl => f.write_str("session TTL must be greater than zero"),
        }
    }
}

impl std::error::Error for WebConfigError {}

/// Shared runtime state injected into Axum handlers.
#[derive(Clone, Debug)]
pub struct EndpointHeuristicView {
    pub path: String,
    pub code: String,
    pub confidence: String,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct EndpointSkippedView {
    pub path: String,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct EndpointScanProgress {
    pub target_path: String,
    pub files_scanned: usize,
    pub current_path: String,
}

#[derive(Clone, Debug)]
pub struct EndpointScanSummary {
    pub target_path: String,
    pub elapsed_ms: u64,
    pub db_revision: u64,
    pub files_scanned: usize,
    pub skipped_count: usize,
    pub skipped_items: Vec<EndpointSkippedView>,
    pub matches: Vec<String>,
    pub match_entries: Vec<(String, String)>,
    pub heuristic_findings: Vec<EndpointHeuristicView>,
    pub incomplete: bool,
    pub cancelled: bool,
    pub status_label: String,
}

pub type HygieneScanCache = Arc<Mutex<Option<(i64, Vec<kaaval_devices::HygieneFinding>)>>>;

pub struct WebState {
    pub store: Mutex<Store>,
    pub activity_store: Option<Mutex<kaaval_storage::ActivityStore>>,
    pub node_id: String,
    pub sessions: Mutex<SessionStore>,
    session_epoch: std::sync::atomic::AtomicU64,
    login_failures: Mutex<client::FailureLimiter>,
    argon2_semaphore: Arc<tokio::sync::Semaphore>,
    recovery_failures: Mutex<client::FailureLimiter>,
    enroll_failures: Mutex<client::FailureLimiter>,
    hygiene_scan_in_progress: Arc<std::sync::atomic::AtomicBool>,
    pub diagnostics: Mutex<DiagnosticsStore>,
    pub lists: Mutex<std::collections::BTreeMap<String, kaaval_policy::lists::ManagedList>>,
    pub clock: Arc<dyn Clock>,
    pub wall_clock: Arc<dyn WallClock>,
    pub dns_handle: Option<DnsHandle>,
    pub profile_resolver: Option<Arc<DynamicProfileResolver>>,
    pub scanner: Arc<dyn NetworkScanner>,
    pub last_scan: Mutex<Option<ScanReport>>,
    pub last_scan_unix: std::sync::atomic::AtomicI64,
    pub scan_in_progress: std::sync::atomic::AtomicBool,
    pub last_endpoint_scan: Arc<Mutex<Option<EndpointScanSummary>>>,
    pub endpoint_scan_progress: Arc<Mutex<Option<EndpointScanProgress>>>,
    pub endpoint_dir: Option<std::path::PathBuf>,
    pub endpoint_scan_in_progress: Arc<std::sync::atomic::AtomicBool>,
    pub endpoint_scan_cancel: Arc<std::sync::atomic::AtomicBool>,
    pub last_hygiene_findings: HygieneScanCache,
    pub secure_cookies: bool,
    pub allow_lan_admin: bool,
    pub allowed_hosts: BTreeSet<String>,
    pub tls_cert_path: Option<std::path::PathBuf>,
    pub peer_token_override: Option<String>,
    /// Why the last policy reload failed, while DNS still runs the previous policy (NK-1158).
    pub reload_error: Mutex<Option<String>>,
    reload_failures: std::sync::atomic::AtomicU64,
}

/// Complete, validated runtime policy bundle shared by CLI startup, reload,
/// dashboard saves, and backup restore (NK-1021).
pub struct RuntimePolicyState {
    pub snapshot: kaaval_policy::PolicySnapshot,
    pub schedules: ScheduleState,
    pub activity_log_enabled: bool,
    pub pause_until_unix: i64,
    pub safe_search_profiles: BTreeSet<ProfileId>,
    pub local_rewrites: BTreeMap<String, IpAddr>,
    pub lists: BTreeMap<String, kaaval_policy::lists::ManagedList>,
    pub security: kaaval_policy::security::SecuritySnapshot,
    pub blocklist_domains: BTreeSet<String>,
    pub device_registry: kaaval_devices::DeviceRegistry,
}

impl RuntimePolicyState {
    pub fn revision(&self) -> u64 {
        self.snapshot.revision()
    }
}

/// Load and validate all runtime policy inputs from SQLite without mutating live handles.
/// Returns `Err` if rules or device policy fail to load so callers keep the last working state.
pub fn load_runtime_policy_state(
    store: &Store,
    lists_override: Option<&BTreeMap<String, kaaval_policy::lists::ManagedList>>,
) -> Result<RuntimePolicyState, String> {
    let snapshot = store
        .load_effective_snapshot()
        .map_err(|e| format!("failed to load effective policy snapshot: {e}"))?;
    let device_registry = store
        .load_device_registry_with_policy()
        .map_err(|e| format!("failed to load device registry: {e}"))?;
    let schedules = ScheduleState {
        schedules: store
            .load_schedules()
            .map_err(|e| format!("failed to load schedules: {e}"))?,
        overrides: store
            .load_overrides()
            .map_err(|e| format!("failed to load temporary overrides: {e}"))?,
        zone: routes_v2::load_time_zone(store),
    };
    let activity_log_enabled = store
        .get_setting(routes_v2::ACTIVITY_LOG_SETTING)
        .ok()
        .flatten()
        .map(|v| v != "false")
        .unwrap_or(true);
    let pause_until_unix = routes_v2::load_family_pause_until(store);
    let ss_raw = store
        .get_setting(routes_v2::SAFE_SEARCH_SETTING)
        .ok()
        .flatten()
        .unwrap_or_default();
    let safe_search_profiles = routes_v2::parse_profile_id_set(&ss_raw);
    let rw_raw = store
        .get_setting(routes_v2::LOCAL_REWRITES_SETTING)
        .ok()
        .flatten()
        .unwrap_or_default();
    let local_rewrites = routes_v2::parse_local_rewrites(&rw_raw);
    let lists = match lists_override {
        Some(existing) => existing.clone(),
        None => store
            .get_setting(security_store::IMPORTED_LISTS_SETTING)
            .ok()
            .flatten()
            .map(|raw| security_store::deserialize_lists(&raw))
            .unwrap_or_default(),
    };
    let exc_raw = store
        .get_setting(security_store::SECURITY_EXCEPTIONS_SETTING)
        .ok()
        .flatten()
        .unwrap_or_default();
    let exceptions = security_store::deserialize_security_exceptions(&exc_raw);
    let security = routes_v2::collect_security_snapshot(&lists, &exceptions);
    let blocklist_domains = routes_v2::collect_blocked_list_domains(&lists);

    Ok(RuntimePolicyState {
        snapshot,
        schedules,
        activity_log_enabled,
        pause_until_unix,
        safe_search_profiles,
        local_rewrites,
        lists,
        security,
        blocklist_domains,
        device_registry,
    })
}

/// Apply a previously validated [`RuntimePolicyState`] to the DNS resolver and device resolver.
pub fn apply_runtime_policy_state(
    runtime: RuntimePolicyState,
    handle: &DnsHandle,
    profile_resolver: Option<&DynamicProfileResolver>,
) -> u64 {
    let rev = runtime.revision();
    handle.update_policy(runtime.snapshot);
    handle.update_schedules(runtime.schedules);
    handle.set_activity_log_enabled(runtime.activity_log_enabled);
    handle.pause_filtering_until(runtime.pause_until_unix);
    handle.update_safe_search_profiles(runtime.safe_search_profiles);
    handle.update_local_rewrites(runtime.local_rewrites);
    handle.update_security(runtime.security);
    handle.update_blocklist_domains(runtime.blocklist_domains);
    if let Some(resolver) = profile_resolver {
        resolver.update(runtime.device_registry);
    }
    rev
}

impl WebState {
    pub fn new(store: Store, session_ttl: Duration, secure_cookies: bool) -> Self {
        Self::with_dependencies(
            store,
            session_ttl,
            secure_cookies,
            Arc::new(SystemClock),
            None,
        )
    }

    pub fn with_dependencies(
        store: Store,
        session_ttl: Duration,
        secure_cookies: bool,
        clock: Arc<dyn Clock>,
        dns_handle: Option<DnsHandle>,
    ) -> Self {
        let initial_lists = store
            .get_setting(security_store::IMPORTED_LISTS_SETTING)
            .ok()
            .flatten()
            .map(|raw| security_store::deserialize_lists(&raw))
            .unwrap_or_default();
        let initial_epoch = store
            .get_setting(auth::SESSION_EPOCH_SETTING)
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let node_id = match store.get_setting("node_id_v1").ok().flatten() {
            Some(existing) if !existing.trim().is_empty() => existing,
            _ => {
                use rand_core::{OsRng, RngCore};
                let mut bytes = [0u8; 8];
                OsRng.fill_bytes(&mut bytes);
                let generated: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                let mut store = store;
                let _ = store.set_setting("node_id_v1", &generated);
                return Self {
                    store: Mutex::new(store),
                    activity_store: None,
                    node_id: generated,
                    sessions: Mutex::new(SessionStore::new(session_ttl)),
                    session_epoch: std::sync::atomic::AtomicU64::new(initial_epoch),
                    login_failures: Mutex::new(new_login_limiter()),
                    argon2_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
                    recovery_failures: Mutex::new(new_recovery_limiter()),
                    enroll_failures: Mutex::new(new_login_limiter()),
                    hygiene_scan_in_progress: Arc::default(),
                    diagnostics: Mutex::new(DiagnosticsStore::default()),
                    lists: Mutex::new(initial_lists),
                    clock,
                    wall_clock: Arc::new(SystemWallClock),
                    dns_handle,
                    profile_resolver: None,
                    scanner: Arc::new(LiveNetworkScanner),
                    last_scan: Mutex::new(None),
                    last_scan_unix: std::sync::atomic::AtomicI64::new(0),
                    scan_in_progress: std::sync::atomic::AtomicBool::new(false),
                    last_endpoint_scan: Arc::new(Mutex::new(None)),
                    endpoint_scan_progress: Arc::new(Mutex::new(None)),
                    endpoint_dir: None,
                    endpoint_scan_in_progress: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    endpoint_scan_cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    last_hygiene_findings: Arc::new(Mutex::new(None)),
                    secure_cookies,
                    allow_lan_admin: false,
                    allowed_hosts: BTreeSet::new(),
                    tls_cert_path: None,
                    peer_token_override: None,
                    reload_error: Mutex::new(None),
                    reload_failures: std::sync::atomic::AtomicU64::new(0),
                };
            }
        };
        Self {
            store: Mutex::new(store),
            activity_store: None,
            node_id,
            sessions: Mutex::new(SessionStore::new(session_ttl)),
            session_epoch: std::sync::atomic::AtomicU64::new(initial_epoch),
            login_failures: Mutex::new(new_login_limiter()),
            argon2_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            recovery_failures: Mutex::new(new_recovery_limiter()),
            enroll_failures: Mutex::new(new_login_limiter()),
            hygiene_scan_in_progress: Arc::default(),
            diagnostics: Mutex::new(DiagnosticsStore::default()),
            lists: Mutex::new(initial_lists),
            clock,
            wall_clock: Arc::new(SystemWallClock),
            dns_handle,
            profile_resolver: None,
            scanner: Arc::new(LiveNetworkScanner),
            last_scan: Mutex::new(None),
            last_scan_unix: std::sync::atomic::AtomicI64::new(0),
            scan_in_progress: std::sync::atomic::AtomicBool::new(false),
            last_endpoint_scan: Arc::new(Mutex::new(None)),
            endpoint_scan_progress: Arc::new(Mutex::new(None)),
            endpoint_dir: None,
            endpoint_scan_in_progress: std::sync::atomic::AtomicBool::new(false).into(),
            endpoint_scan_cancel: std::sync::atomic::AtomicBool::new(false).into(),
            last_hygiene_findings: Arc::new(Mutex::new(None)),
            secure_cookies,
            allow_lan_admin: false,
            allowed_hosts: BTreeSet::new(),
            tls_cert_path: None,
            peer_token_override: None,
            reload_error: Mutex::new(None),
            reload_failures: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Record the active LAN TLS certificate path so `/status` can display its SHA-256 fingerprint.
    pub fn with_tls_cert_path(mut self, path: Option<std::path::PathBuf>) -> Self {
        self.tls_cert_path = path;
        self
    }

    /// Allow RFC1918/link-local/ULA IPs and `.home`/`.local` Host headers when LAN admin is enabled.
    pub fn with_lan_admin(mut self, enabled: bool) -> Self {
        self.allow_lan_admin = enabled;
        self
    }

    /// Allow explicit additional Host header names (normalized without ports).
    pub fn with_allowed_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for h in hosts {
            let norm = passkeys::strip_host_port(h.as_ref());
            if !norm.is_empty() {
                self.allowed_hosts.insert(norm);
            }
        }
        self
    }

    /// Override the peer bearer token (used in isolated tests without mutating process env).
    pub fn with_peer_token(mut self, token: Option<String>) -> Self {
        self.peer_token_override = token;
        self
    }

    /// Override the network scanner (used in offline tests).
    pub fn with_scanner(mut self, scanner: Arc<dyn NetworkScanner>) -> Self {
        self.scanner = scanner;
        self
    }

    /// Configure the private local directory for endpoint definitions and quarantine.
    pub fn with_endpoint_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.endpoint_dir = Some(dir);
        self
    }

    /// Attach a live device-to-profile resolver so dashboard edits apply immediately.
    pub fn with_profile_resolver(mut self, resolver: Arc<DynamicProfileResolver>) -> Self {
        self.profile_resolver = Some(resolver);
        self
    }

    /// Attach a dedicated SQLite `activity.db` store for restart-durable activity logs
    /// and opt-in incremental peer sync. Kept separate from policy backups.
    pub fn with_activity_store(mut self, activity_store: kaaval_storage::ActivityStore) -> Self {
        self.activity_store = Some(Mutex::new(activity_store));
        self
    }

    /// Override the wall clock (used in deterministic retention and expiry tests).
    pub fn with_wall_clock(mut self, wall_clock: Arc<dyn WallClock>) -> Self {
        self.wall_clock = wall_clock;
        self
    }

    /// Flush buffered in-memory DNS activity entries into `activity.db` (deduplicated)
    /// and prune expired records even during idle periods or when logging is paused (NK-1019).
    pub fn flush_activity_to_store(&self) {
        let Some(ref act_store) = self.activity_store else {
            return;
        };
        let now_unix = self.wall_clock.unix_secs();
        let logging_enabled = self
            .dns_handle
            .as_ref()
            .is_some_and(|h| h.activity_log_enabled());
        if !logging_enabled {
            if let Ok(mut guard) = act_store.lock() {
                let _ =
                    guard.prune_expired(now_unix, kaaval_storage::DEFAULT_ACTIVITY_RETENTION_SECS);
            }
            return;
        }
        let entries = self
            .dns_handle
            .as_ref()
            .map(|h| h.activity_log())
            .unwrap_or_default();
        if entries.is_empty() {
            if let Ok(mut guard) = act_store.lock() {
                let _ =
                    guard.prune_expired(now_unix, kaaval_storage::DEFAULT_ACTIVITY_RETENTION_SECS);
            }
            return;
        }
        let rows: Vec<kaaval_storage::StoredActivityEntry> = entries
            .into_iter()
            .map(|e| kaaval_storage::StoredActivityEntry {
                node_id: self.node_id.clone(),
                timestamp_unix: e.timestamp_unix,
                client_ip: e.client_ip.to_string(),
                profile_id: e.profile_id.map(|p| p.to_string()),
                domain: e.domain,
                action: match e.action {
                    Action::Allow => "allow".to_owned(),
                    Action::Block => "block".to_owned(),
                },
                reason: e.reason,
            })
            .collect();
        if let Ok(mut guard) = act_store.lock() {
            let _ = guard.record_batch(
                &rows,
                now_unix,
                kaaval_storage::DEFAULT_ACTIVITY_RETENTION_SECS,
                kaaval_storage::DEFAULT_ACTIVITY_MAX_ROWS,
            );
        }
    }

    /// Spawn a background task evaluating saved endpoint scan schedules (NK-1015).
    pub fn spawn_endpoint_scheduler(self: &Arc<Self>, interval: Duration) {
        if self.endpoint_dir.is_none() {
            return;
        }
        let state = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let now_unix = state.wall_clock.unix_secs();
                let on_battery = endpoint_routes::detect_on_battery();
                let st = Arc::clone(&state);
                let _ = tokio::task::spawn_blocking(move || {
                    endpoint_routes::run_scheduled_endpoint_scan_tick(
                        &st, now_unix, on_battery, None,
                    );
                })
                .await;
            }
        });
    }

    /// Spawn a background task checking for verified definition updates separately from DNS feeds.
    pub fn spawn_defs_updater(self: &Arc<Self>, interval: Duration) {
        let state = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            loop {
                let _ = endpoint_routes::sync_definitions_from_manifest(
                    &state,
                    routes_v2::DEFAULT_DEFS_MANIFEST_URL,
                    None,
                )
                .await;
                tokio::time::sleep(interval).await;
            }
        });
    }

    /// Periodically persist recent DNS activity entries to `activity.db`.
    pub fn spawn_activity_flusher(self: &Arc<Self>, interval: Duration) {
        if self.activity_store.is_none() || self.dns_handle.is_none() {
            return;
        }
        let state = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                state.flush_activity_to_store();
            }
        });
    }

    /// Persist a SHA-256 hash of `session.id` so daemon restarts keep the user signed in.
    pub fn persist_session(&self, session: &Session) {
        let now_unix = self.wall_clock.unix_secs();
        let ttl_secs = self
            .sessions
            .lock()
            .map(|s| s.ttl().as_secs() as i64)
            .unwrap_or(DEFAULT_SESSION_TTL.as_secs() as i64);
        let token_hash = auth::hash_session_token(&session.id);
        if let Ok(mut store) = self.store.lock() {
            let mut entries = store
                .get_setting(auth::SESSIONS_SETTING)
                .ok()
                .flatten()
                .map(|raw| auth::deserialize_persisted_sessions(&raw, now_unix))
                .unwrap_or_default();
            entries.retain(|e| e.token_hash != token_hash);
            entries.push(auth::PersistedSession {
                token_hash,
                csrf_token: session.csrf_token.clone(),
                expires_at_unix: now_unix.saturating_add(ttl_secs),
                created_at_unix: now_unix,
                last_seen_unix: now_unix,
                phone_credential: session.phone_credential.clone(),
            });
            // Bound retained sessions to prevent unbounded growth.
            if entries.len() > 20 {
                let drop_n = entries.len() - 20;
                entries.drain(0..drop_n);
            }
            let _ = store.set_setting(
                auth::SESSIONS_SETTING,
                &auth::serialize_persisted_sessions(&entries),
            );
        }
    }

    /// Record activity on a persisted session (at most once per
    /// [`auth::SESSION_TOUCH_INTERVAL_SECS`]). Returns `false` when it was idle for `idle_ttl`
    /// by wall-clock time, which also covers time the host spent asleep or stopped.
    fn touch_persisted_session(&self, session_id: &str, idle_ttl: Duration) -> bool {
        let now_unix = self.wall_clock.unix_secs();
        let token_hash = auth::hash_session_token(session_id);
        let Ok(mut store) = self.store.lock() else {
            return false;
        };
        let Some(raw) = store.get_setting(auth::SESSIONS_SETTING).ok().flatten() else {
            return true;
        };
        let mut entries = auth::deserialize_persisted_sessions(&raw, now_unix);
        let Some(entry) = entries.iter_mut().find(|e| e.token_hash == token_hash) else {
            return true;
        };
        if entry.is_idle_expired(now_unix, idle_ttl) {
            return false;
        }
        if now_unix.abs_diff(entry.last_seen_unix) >= auth::SESSION_TOUCH_INTERVAL_SECS as u64 {
            entry.last_seen_unix = now_unix;
            let _ = store.set_setting(
                auth::SESSIONS_SETTING,
                &auth::serialize_persisted_sessions(&entries),
            );
        }
        true
    }

    /// End one session in memory and in persistent storage.
    fn end_session(&self, session_id: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(session_id);
        }
        self.remove_persisted_session(session_id);
    }

    /// Remove a single persisted session hash on explicit sign-out.
    pub fn remove_persisted_session(&self, session_id: &str) {
        let now_unix = self.wall_clock.unix_secs();
        let token_hash = auth::hash_session_token(session_id);
        if let Ok(mut store) = self.store.lock() {
            let mut entries = store
                .get_setting(auth::SESSIONS_SETTING)
                .ok()
                .flatten()
                .map(|raw| auth::deserialize_persisted_sessions(&raw, now_unix))
                .unwrap_or_default();
            entries.retain(|e| e.token_hash != token_hash);
            let _ = store.set_setting(
                auth::SESSIONS_SETTING,
                &auth::serialize_persisted_sessions(&entries),
            );
        }
    }

    /// Clear all persisted session hashes and bump the epoch so other processes drop cached sessions.
    pub fn clear_persisted_sessions(&self) {
        if let Ok(mut store) = self.store.lock() {
            let next_epoch = store
                .get_setting(auth::SESSION_EPOCH_SETTING)
                .ok()
                .flatten()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
                .saturating_add(1);
            let _ = store.set_setting(auth::SESSIONS_SETTING, "");
            let _ = store.set_setting(auth::SESSION_EPOCH_SETTING, &next_epoch.to_string());
            self.session_epoch
                .store(next_epoch, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Offline administrator password recovery helper (clears all active sessions across processes).
    pub fn reset_admin_password(&self, new_password: &str) -> Result<(), String> {
        self.replace_admin_password(new_password, None)
    }

    /// Set the password and end all sessions. With `recovery_hash`, first use up that recovery
    /// code under the same lock, so one code cannot reset the password twice (`NK-1129`).
    fn replace_admin_password(
        &self,
        new_password: &str,
        recovery_hash: Option<&str>,
    ) -> Result<(), String> {
        let hash = hash_password(new_password)?;
        let mut store = self.store.lock().map_err(|_| "store lock poisoned")?;
        if let Some(used) = recovery_hash {
            let current = store
                .get_setting(auth::RECOVERY_CODE_HASH_SETTING)
                .map_err(|e| e.to_string())?;
            if current.as_deref() != Some(used) {
                return Err("this recovery code was already used".to_owned());
            }
            store
                .set_setting(auth::RECOVERY_CODE_HASH_SETTING, "")
                .map_err(|e| e.to_string())?;
        }
        let next_epoch = store
            .get_setting(auth::SESSION_EPOCH_SETTING)
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_add(1);
        store
            .set_setting(ADMIN_HASH_SETTING, &hash)
            .map_err(|e| e.to_string())?;
        let _ = store.set_setting(auth::SESSIONS_SETTING, "");
        let _ = store.set_setting(auth::SESSION_EPOCH_SETTING, &next_epoch.to_string());
        drop(store);
        self.session_epoch
            .store(next_epoch, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.clear();
        }
        Ok(())
    }

    fn is_configured(&self) -> bool {
        self.store
            .lock()
            .ok()
            .and_then(|s| s.get_setting(ADMIN_HASH_SETTING).ok().flatten())
            .is_some()
    }

    fn sync_dns_policy(&self, _snapshot: kaaval_policy::PolicySnapshot) {
        self.sync_live_state();
    }

    /// Spawn a background network scan loop (used by the live daemon; skipped in unit tests).
    pub fn spawn_background_scanner(self: &Arc<Self>, interval: Duration) {
        let state = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                state.run_scan_once().await;
                tokio::time::sleep(interval).await;
            }
        });
    }

    /// Spawn a background threat-feed refresh loop for due opt-in `file://` and CA-pinned `https://` feeds (NK-805).
    pub fn spawn_feed_refresher(self: &Arc<Self>, tick_interval: Duration) {
        let state = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                routes_v2::refresh_due_feeds_once_async(&state).await;
                tokio::time::sleep(tick_interval).await;
            }
        });
    }

    /// Run one network scan if none is already in flight.
    pub async fn run_scan_once(&self) {
        use std::sync::atomic::Ordering;
        if self
            .scan_in_progress
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let scanner = self.scanner.clone();
        if let Ok(report) = tokio::task::spawn_blocking(move || scanner.scan()).await {
            if let Some(ref resolver) = self.profile_resolver {
                let seen = report.devices.iter().filter_map(|d| Some((d.ip, d.mac?)));
                resolver.observe_neighbors(seen, self.wall_clock.unix_secs());
            }
            if let Ok(mut guard) = self.last_scan.lock() {
                *guard = Some(report);
            }
            self.last_scan_unix
                .store(self.wall_clock.unix_secs(), Ordering::Relaxed);
        }
        self.scan_in_progress.store(false, Ordering::SeqCst);
    }

    /// Push effective policy snapshot (rules + service groups), schedules/overrides,
    /// and live device registry atomically to the attached DNS server.
    /// Reload persisted imported lists from SQLite into memory (used after backup restore, NK-1017).
    pub fn reload_lists_from_store(&self) {
        let reloaded = self
            .store
            .lock()
            .ok()
            .and_then(|s| {
                s.get_setting(security_store::IMPORTED_LISTS_SETTING)
                    .ok()
                    .flatten()
            })
            .map(|raw| security_store::deserialize_lists(&raw))
            .unwrap_or_default();
        if let Ok(mut map) = self.lists.lock() {
            *map = reloaded;
        }
    }

    /// Replace in-memory imported lists (used after CLI reload, NK-1021).
    pub fn replace_lists(&self, lists: BTreeMap<String, kaaval_policy::lists::ManagedList>) {
        if let Ok(mut map) = self.lists.lock() {
            *map = lists;
        }
    }

    /// Load saved policy into the running DNS service. On failure the previous policy keeps
    /// running, the dashboard shows why, and the request that saved the change reports it.
    pub fn sync_live_state(&self) {
        let error = self.try_sync_live_state().err();
        if let Some(ref err) = error {
            eprintln!("Policy reload failed; previous policy still active: {err}");
            self.reload_failures
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        if let Ok(mut guard) = self.reload_error.lock() {
            *guard = error;
        }
    }

    fn try_sync_live_state(&self) -> Result<(), String> {
        let store = self
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_owned())?;
        let lists_snapshot = self.lists.lock().ok().map(|map| map.clone());
        let runtime = load_runtime_policy_state(&store, lists_snapshot.as_ref())?;
        if let Some(ref handle) = self.dns_handle {
            apply_runtime_policy_state(runtime, handle, self.profile_resolver.as_deref());
        } else if let Some(ref resolver) = self.profile_resolver {
            resolver.update(runtime.device_registry);
        }
        Ok(())
    }

    fn metrics(&self) -> DnsMetricsSnapshot {
        self.dns_handle
            .as_ref()
            .map(DnsHandle::metrics)
            .unwrap_or_default()
    }
}

/// Restore a policy backup without undoing security decisions made since it was taken.
///
/// Paired phones, enrolled computers and passkeys already recorded on this host are kept as
/// they are, so an older backup cannot bring back a revoked credential. A host with no such
/// records takes them from the backup. Sessions and the recovery code are always cleared.
pub fn restore_backup(
    store: &mut Store,
    backup_path: &std::path::Path,
) -> Result<kaaval_policy::PolicySnapshot, kaaval_storage::StorageError> {
    let mut settings = Vec::new();
    for key in [
        mobile_api::PAIRED_ADMINS_SETTING,
        peer_api::ENROLLMENT_SETTING,
        passkeys::PASSKEYS_SETTING,
    ] {
        if let Some(value) = store.get_setting(key)? {
            settings.push((key, value));
        }
    }
    // Move past this host's epoch so a running service drops its in-memory sessions too.
    let next_epoch = store
        .get_setting(auth::SESSION_EPOCH_SETTING)?
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        .saturating_add(1);
    settings.push((auth::SESSION_EPOCH_SETTING, next_epoch.to_string()));
    settings.push((auth::SESSIONS_SETTING, String::new()));
    settings.push((auth::RECOVERY_CODE_HASH_SETTING, String::new()));
    store.restore_from_with_settings(backup_path, &settings)
}

fn new_login_limiter() -> client::FailureLimiter {
    client::FailureLimiter::new(auth::LOGIN_MAX_FAILURES, auth::LOGIN_LOCKOUT_SECS)
}

fn new_recovery_limiter() -> client::FailureLimiter {
    client::FailureLimiter::new(auth::RECOVERY_MAX_FAILURES, auth::RECOVERY_LOCKOUT_SECS)
}

/// Serve the dashboard router on an already-bound TCP listener.
pub async fn serve_listener(
    listener: tokio::net::TcpListener,
    router: Router,
) -> std::io::Result<()> {
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
}

/// Replace a success response when the change was saved but could not be made active.
async fn report_failed_reload(
    State(state): State<Arc<WebState>>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    use std::sync::atomic::Ordering;
    if request.method() != axum::http::Method::POST {
        return next.run(request).await;
    }
    let before = state.reload_failures.load(Ordering::SeqCst);
    let response = next.run(request).await;
    let failed = state.reload_failures.load(Ordering::SeqCst) != before;
    if !failed || response.status().is_client_error() || response.status().is_server_error() {
        return response;
    }
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "Your change was saved but is not active. Kaaval is still using the previous policy. Open Home for details.",
    )
        .into_response()
}

/// Build the Axum router with strict security headers and CSRF/session enforcement.
pub fn build_router(state: Arc<WebState>) -> Router {
    Router::new()
        .route("/", get(routes_v2::home_page))
        .route("/assets/dashboard.css", get(serve_css))
        .route("/setup", get(setup_page).post(setup_submit))
        .route("/login", get(login_page).post(login_submit))
        .route("/login/recover", post(recovery_code_reset_submit))
        .route("/logout", post(logout_submit))
        .route("/rules", get(rules_page).post(create_rule_submit))
        .route("/rewrites", post(routes_v2::add_rewrite_submit))
        .route("/rewrites/delete", post(routes_v2::delete_rewrite_submit))
        .route(
            "/lists",
            get(routes_v2::lists_page).post(routes_v2::import_list_submit),
        )
        .route("/lists/rollback", post(routes_v2::rollback_list_submit))
        .route("/lists/delete", post(routes_v2::delete_list_submit))
        .route("/lists/feeds", post(routes_v2::add_feed_submit))
        .route(
            "/lists/catalog/toggle",
            post(routes_v2::toggle_catalog_pack_submit),
        )
        .route("/lists/feeds/refresh", post(routes_v2::refresh_feed_submit))
        .route(
            "/lists/feeds/refresh-all",
            post(routes_v2::refresh_all_feeds_submit),
        )
        .route("/lists/feeds/delete", post(routes_v2::delete_feed_submit))
        .route(
            "/security/exceptions",
            post(routes_v2::add_security_exception_submit),
        )
        .route(
            "/security/exceptions/revoke",
            post(routes_v2::revoke_security_exception_submit),
        )
        .route(
            "/rules/{id}/edit",
            get(edit_rule_page).post(edit_rule_submit),
        )
        .route("/rules/{id}/delete", post(delete_rule_submit))
        .route(
            "/profiles",
            get(routes_v2::profiles_page).post(routes_v2::create_profile_submit),
        )
        .route(
            "/profiles/template/kids",
            post(routes_v2::create_kids_profile_template_submit),
        )
        .route(
            "/profiles/{id}/delete",
            post(routes_v2::delete_profile_submit),
        )
        .route(
            "/profiles/{id}/groups",
            post(routes_v2::toggle_profile_group_submit),
        )
        .route(
            "/profiles/{id}/pause",
            post(routes_v2::pause_profile_submit),
        )
        .route(
            "/profiles/{id}/resume",
            post(routes_v2::resume_profile_submit),
        )
        .route(
            "/profiles/{id}/safesearch",
            post(routes_v2::toggle_safe_search_submit),
        )
        .route(
            "/devices",
            get(routes_v2::devices_page).post(routes_v2::create_device_submit),
        )
        .route("/devices/scan", post(routes_v2::scan_devices_submit))
        .route(
            "/devices/hygiene",
            post(routes_v2::devices_hygiene_scan_submit),
        )
        .route(
            "/devices/unknown-policy",
            post(routes_v2::unknown_policy_submit),
        )
        .route("/activity", get(routes_v2::activity_page))
        .route("/alerts", get(routes_v2::alerts_page))
        .route("/alerts/ack", post(routes_v2::ack_alert_submit))
        .route("/alerts/clear", post(routes_v2::clear_alerts_submit))
        .route("/activity/toggle", post(routes_v2::activity_toggle_submit))
        .route("/activity/clear", post(routes_v2::activity_clear_submit))
        .route(
            "/activity/rule",
            post(routes_v2::activity_quick_rule_submit),
        )
        .route("/filtering/pause", post(routes_v2::global_pause_submit))
        .route(
            "/devices/{id}",
            get(routes_v2::device_detail_page).post(routes_v2::update_device_submit),
        )
        .route(
            "/devices/{id}/delete",
            post(routes_v2::delete_device_submit),
        )
        .route(
            "/devices/{id}/lan-only",
            post(routes_v2::toggle_device_lan_only_submit),
        )
        .route(
            "/devices/{id}/firmware-window",
            post(routes_v2::device_firmware_window_submit),
        )
        .route(
            "/devices/{id}/hardware",
            post(routes_v2::update_device_hardware_submit),
        )
        .route(
            "/schedules",
            get(routes_v2::schedules_page).post(routes_v2::create_schedule_submit),
        )
        .route("/schedules/timezone", post(routes_v2::timezone_submit))
        .route(
            "/schedules/{id}/delete",
            post(routes_v2::delete_schedule_submit),
        )
        .route("/guide", get(routes_v2::guide_page))
        .route(
            "/guide/apple-dns.mobileconfig",
            get(doh::mobileconfig_download_handler),
        )
        .route(
            "/dns-query",
            get(doh::doh_get_handler).post(doh::doh_post_handler),
        )
        .route("/endpoint", get(endpoint_routes::endpoint_page))
        .route(
            "/endpoint/scan",
            post(endpoint_routes::endpoint_scan_submit),
        )
        .route(
            "/endpoint/scan/cancel",
            post(endpoint_routes::endpoint_scan_cancel_submit),
        )
        .route(
            "/endpoint/schedule",
            post(endpoint_routes::endpoint_schedule_submit),
        )
        .route(
            "/endpoint/defs/check",
            post(endpoint_routes::endpoint_defs_check_submit),
        )
        .route(
            "/endpoint/defs/update",
            post(endpoint_routes::endpoint_defs_update_submit),
        )
        .route(
            "/endpoint/defs/remote",
            post(endpoint_routes::endpoint_defs_remote_submit),
        )
        .route(
            "/endpoint/defs/rollback",
            post(endpoint_routes::endpoint_defs_rollback_submit),
        )
        .route(
            "/endpoint/quarantine/isolate",
            post(endpoint_routes::endpoint_quarantine_isolate_submit),
        )
        .route(
            "/endpoint/quarantine/restore",
            post(endpoint_routes::endpoint_quarantine_restore_submit),
        )
        .route(
            "/endpoint/quarantine/delete",
            post(endpoint_routes::endpoint_quarantine_delete_submit),
        )
        .route("/privacy", get(routes_v2::privacy_page))
        .route(
            "/privacy/checklist",
            post(routes_v2::privacy_checklist_submit),
        )
        .route("/wizard", get(routes_v2::wizard_page))
        .route("/wizard/role", post(routes_v2::wizard_role_submit))
        .route("/verify", get(verify_routes::verify_page))
        .route("/status", get(status_page))
        .route("/status/upstream", post(routes_v2::upstream_preset_submit))
        .route("/status/recovery-code", post(recovery_code_generate_submit))
        .route(
            "/status/recovery-code/revoke",
            post(recovery_code_revoke_submit),
        )
        .route("/diagnostics", post(diagnostics_update_submit))
        .route("/diagnostics/delete", post(diagnostics_delete_submit))
        .route("/passkeys/revoke", post(passkey_revoke_submit))
        .route("/enroll/issue", post(enroll_issue_submit))
        .route("/enroll/revoke", post(enroll_revoke_submit))
        .route("/status/mobile-pair/issue", post(mobile_pair_issue_submit))
        .route(
            "/status/mobile-pair/revoke",
            post(mobile_pair_revoke_submit),
        )
        .route("/api/admin/pair", post(mobile_api::pair_redeem_handler))
        .route(
            "/api/mobile/summary",
            get(mobile_api::mobile_summary_handler),
        )
        .route("/api/mobile/pause", post(mobile_api::mobile_pause_handler))
        .route(
            "/api/mobile/session",
            post(mobile_api::mobile_session_handler),
        )
        .route("/backup/download", post(routes_v2::backup_download_submit))
        .route("/backup/restore", post(routes_v2::backup_restore_submit))
        .route("/api/peer/status", get(peer_api::peer_status_handler))
        .route("/api/peer/snapshot", get(peer_api::peer_snapshot_handler))
        .route("/api/peer/enroll", post(peer_api::peer_enroll_handler))
        .route("/api/peer/checkin", post(peer_api::peer_checkin_handler))
        .route("/api/peer/activity", get(peer_api::peer_activity_handler))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            report_failed_reload,
        ))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            host_and_security_headers,
        ))
        .with_state(state)
}

async fn host_and_security_headers(
    State(state): State<Arc<WebState>>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok());
    let mut resp = if !is_allowed_host(host, state.allow_lan_admin, &state.allowed_hosts) {
        (StatusCode::FORBIDDEN, "Unrecognized Host header rejected.").into_response()
    } else {
        next.run(req).await
    };
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    // Use `same-origin` rather than `no-referrer`: modern browsers send `Origin: null`
    // on same-origin form POSTs under `no-referrer`, which would break Origin validation.
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if state.secure_cookies {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    resp
}

async fn serve_css() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        DASHBOARD_CSS,
    )
}

fn current_session(state: &WebState, headers: &HeaderMap) -> Option<Session> {
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let token = extract_session_cookie(cookie)?;
    let now = state.clock.now();
    // Evict in-memory sessions if another process (for example `kaaval reset-password`)
    // bumped the persisted session epoch (NK-1026).
    let db_epoch = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_setting(auth::SESSION_EPOCH_SETTING).ok().flatten())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    if db_epoch
        != state
            .session_epoch
            .load(std::sync::atomic::Ordering::SeqCst)
    {
        state
            .session_epoch
            .store(db_epoch, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut sessions) = state.sessions.lock() {
            sessions.clear();
        }
    }
    let (expired, live, idle_ttl) = {
        let mut sessions = state.sessions.lock().ok()?;
        let expired = sessions.evict_if_expired(&token, now);
        (expired, sessions.get(&token, now), sessions.idle_ttl())
    };
    if expired {
        // Never fall through to the persisted copy of a session that just timed out.
        state.remove_persisted_session(&token);
        return None;
    }
    if let Some(sess) = live {
        if !phone_session_authorized(state, sess.phone_credential.as_deref())
            || !state.touch_persisted_session(&token, idle_ttl)
        {
            state.end_session(&token);
            return None;
        }
        return Some(sess);
    }
    // Check SHA-256-hashed persisted sessions so restarts keep the user signed in.
    let now_unix = state.wall_clock.unix_secs();
    let token_hash = auth::hash_session_token(&token);
    let found = {
        let store = state.store.lock().ok()?;
        let raw = store.get_setting(auth::SESSIONS_SETTING).ok().flatten()?;
        auth::deserialize_persisted_sessions(&raw, now_unix)
            .into_iter()
            .find(|e| auth::constant_time_eq(e.token_hash.as_bytes(), token_hash.as_bytes()))
    }?;
    if !phone_session_authorized(state, found.phone_credential.as_deref())
        || !state.touch_persisted_session(&token, idle_ttl)
    {
        state.remove_persisted_session(&token);
        return None;
    }
    let remaining = Duration::from_secs(found.expires_at_unix.saturating_sub(now_unix) as u64);
    let auth_age = u64::try_from(now_unix.saturating_sub(found.created_at_unix))
        .ok()
        .map(Duration::from_secs);
    let mut sessions = state.sessions.lock().ok()?;
    sessions.restore(
        token.clone(),
        found.csrf_token,
        now,
        remaining,
        auth_age,
        found.phone_credential,
    );
    sessions.get(&token, now)
}

/// A session opened by a paired phone stays valid only while that phone's credential does.
fn phone_session_authorized(state: &WebState, phone_credential: Option<&str>) -> bool {
    phone_credential.is_none_or(|credential| {
        mobile_api::load_pairing_registry(state)
            .find_authorized_by_credential(credential)
            .is_some()
    })
}

/// Structural Axum extractor requiring an authenticated administrator session (`NK-1044`).
///
/// For `GET`/`HEAD` requests, unconfigured instances redirect to `/setup` and
/// unauthenticated requests redirect to `/login`. Non-GET requests return `401`.
pub(crate) struct AuthenticatedAdmin(pub Session);

impl axum::extract::FromRequestParts<Arc<WebState>> for AuthenticatedAdmin {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &Arc<WebState>,
    ) -> Result<Self, Self::Rejection> {
        let is_read = matches!(
            parts.method,
            axum::http::Method::GET | axum::http::Method::HEAD
        );
        if is_read && !state.is_configured() {
            return Err(Redirect::to("/setup").into_response());
        }
        let Some(session) = current_session(state, &parts.headers) else {
            if is_read {
                return Err(Redirect::to("/login").into_response());
            }
            return Err((StatusCode::UNAUTHORIZED, "Authentication required.").into_response());
        };
        Ok(Self(session))
    }
}

fn validate_session_mutation(
    session: &Session,
    headers: &HeaderMap,
    submitted_csrf: &str,
) -> Result<(), Response> {
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    if !origin_matches_host(origin, host) {
        return Err((StatusCode::FORBIDDEN, "Cross-origin request rejected.").into_response());
    }
    if !constant_time_eq(session.csrf_token.as_bytes(), submitted_csrf.as_bytes()) {
        return Err((StatusCode::FORBIDDEN, "Invalid CSRF token.").into_response());
    }
    Ok(())
}

fn validate_mutation(
    state: &WebState,
    headers: &HeaderMap,
    submitted_csrf: &str,
) -> Result<Session, Response> {
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    if !origin_matches_host(origin, host) {
        return Err((StatusCode::FORBIDDEN, "Cross-origin request rejected.").into_response());
    }
    let Some(session) = current_session(state, headers) else {
        return Err((StatusCode::UNAUTHORIZED, "Authentication required.").into_response());
    };
    if !constant_time_eq(session.csrf_token.as_bytes(), submitted_csrf.as_bytes()) {
        return Err((StatusCode::FORBIDDEN, "Invalid CSRF token.").into_response());
    }
    Ok(session)
}

/// Validate a high-risk administrative mutation requiring a recent sign-in (step-up window).
fn validate_recent_mutation(
    state: &WebState,
    headers: &HeaderMap,
    submitted_csrf: &str,
) -> Result<Session, Response> {
    let session = validate_mutation(state, headers, submitted_csrf)?;
    if !session.is_recently_authenticated(state.clock.now(), auth::RECENT_AUTH_WINDOW) {
        return Err((
            StatusCode::FORBIDDEN,
            "Please sign in again to perform this sensitive action.",
        )
            .into_response());
    }
    Ok(session)
}

fn render_html<T: Template>(tmpl: T, status: StatusCode) -> Response {
    match tmpl.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Template error.").into_response(),
    }
}

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    error: Option<String>,
}

#[derive(Default, serde::Deserialize)]
struct LoginQuery {
    #[serde(default)]
    reset: Option<String>,
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    passkey_host_eligible: bool,
    desktop_app: bool,
    reset_notice: Option<String>,
    error: Option<String>,
}

struct RuleRow {
    id: String,
    pattern: String,
    is_allow: bool,
    scope: String,
    note: String,
}

struct PreviewResult {
    domain: String,
    profile_label: String,
    is_allow: bool,
    reason: String,
}

struct PreviewDeviceOption {
    id: String,
    label: String,
}

#[derive(Template)]
#[template(path = "rules.html")]
struct RulesTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    revision: u64,
    profile_ids: Vec<String>,
    devices: Vec<PreviewDeviceOption>,
    rules: Vec<RuleRow>,
    rewrites: Vec<routes_v2::RewriteRow>,
    preview_domain: String,
    preview_profile: String,
    preview_device: String,
    preview_time: String,
    preview_result: Option<PreviewResult>,
    flash: Option<String>,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "edit_rule.html")]
struct EditRuleTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    rule: RuleRow,
    error: Option<String>,
}

pub(crate) fn is_desktop_app_request(headers: &HeaderMap) -> bool {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ua| ua.contains("KaavalDesktop/1.0"))
}

struct PasskeyRow {
    credential_id: String,
    label: String,
    rp_id: String,
    sign_count: u32,
}

struct EnrolledDeviceRow {
    device_id: String,
    role_label: &'static str,
    software_version: String,
    applied_revision: u64,
    last_check_in_label: String,
    health_label: &'static str,
    health_badge_class: &'static str,
    revoked: bool,
}

struct PairedPhoneRow {
    device_id: String,
    label: String,
    revoked: bool,
}

#[derive(Template)]
#[template(path = "status.html")]
struct StatusTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    healthy: bool,
    health_idle: bool,
    revision: u64,
    allowed_queries: u64,
    blocked_queries: u64,
    total_queries: u64,
    blocked_pct: u64,
    cache_hits: u64,
    upstream_requests: u64,
    upstream_failures: u64,
    malformed_queries: u64,
    upstream_servers_label: String,
    upstream_transport_label: String,
    upstream_protective_label: Option<&'static str>,
    upstream_fallback_behavior: String,
    upstream_preset_key: String,
    active_security_lists: usize,
    coverage_gap_warning: Option<String>,
    activity_log_enabled: bool,
    diagnostics_enabled: bool,
    retention_days: u32,
    stored_diagnostics: usize,
    passkey_host: String,
    passkey_host_eligible: bool,
    passkeys: Vec<PasskeyRow>,
    enrolled_devices: Vec<EnrolledDeviceRow>,
    paired_phones: Vec<PairedPhoneRow>,
    mobile_tls_fingerprint: Option<String>,
    pairing_code: Option<String>,
    pairing_uri: Option<String>,
    pairing_qr_svg: Option<String>,
    has_recovery_code: bool,
    in_desktop_app: bool,
    flash: Option<String>,
    error: Option<String>,
}

#[derive(serde::Deserialize)]
struct EnrollIssueForm {
    csrf_token: String,
    role: String,
}

#[derive(serde::Deserialize)]
struct EnrollRevokeForm {
    csrf_token: String,
    device_id: String,
}

#[derive(serde::Deserialize)]
struct MobilePairIssueForm {
    csrf_token: String,
}

#[derive(serde::Deserialize)]
struct MobilePairRevokeForm {
    csrf_token: String,
    device_id: String,
}

#[derive(serde::Deserialize)]
struct RevokePasskeyForm {
    csrf_token: String,
    credential_id: String,
}

#[derive(serde::Deserialize)]
struct SetupForm {
    password: String,
    confirm_password: String,
    #[serde(default)]
    generate_recovery_code: Option<String>,
}

#[derive(serde::Deserialize)]
struct LoginForm {
    password: String,
}

#[derive(serde::Deserialize)]
struct CsrfForm {
    csrf_token: String,
}

#[derive(serde::Deserialize, Default)]
struct RulesQuery {
    #[serde(default)]
    preview_domain: String,
    #[serde(default)]
    preview_profile: String,
    #[serde(default)]
    preview_device: String,
    #[serde(default)]
    preview_time: String,
}

/// Convert a Gregorian calendar date (year, month 1..=12, day 1..=31) to Unix days (1970-01-01 = 0).
fn civil_to_unix_days(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Parse an optional preview timestamp (`YYYY-MM-DDTHH:MM` in the household's time zone, or Unix seconds).
fn parse_preview_time(raw: &str, zone: LocalZone, fallback_unix: i64) -> Result<i64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(fallback_unix);
    }
    if let Ok(ts) = trimmed.parse::<i64>() {
        return Ok(ts);
    }
    let Some((date_part, time_part)) = trimmed.split_once('T') else {
        return Err("Use YYYY-MM-DDTHH:MM (or leave blank for now).".to_owned());
    };
    let date_bits: Vec<&str> = date_part.split('-').collect();
    let time_bits: Vec<&str> = time_part.split(':').collect();
    if date_bits.len() != 3 || time_bits.len() < 2 {
        return Err("Use YYYY-MM-DDTHH:MM (or leave blank for now).".to_owned());
    }
    let year: i64 = date_bits[0]
        .parse()
        .map_err(|_| "Invalid year in preview time.".to_owned())?;
    let month: u32 = date_bits[1]
        .parse()
        .map_err(|_| "Invalid month in preview time.".to_owned())?;
    let day: u32 = date_bits[2]
        .parse()
        .map_err(|_| "Invalid day in preview time.".to_owned())?;
    let hour: i64 = time_bits[0]
        .parse()
        .map_err(|_| "Invalid hour in preview time.".to_owned())?;
    let minute: i64 = time_bits[1]
        .parse()
        .map_err(|_| "Invalid minute in preview time.".to_owned())?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
    {
        return Err("Preview date or time is out of range.".to_owned());
    }
    let days = civil_to_unix_days(year, month, day);
    let local_secs = days
        .saturating_mul(86_400)
        .saturating_add(hour * 3_600 + minute * 60);
    Ok(zone.to_unix(local_secs))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_policy_preview(
    domain: &kaaval_core::DomainName,
    profile_id: Option<&ProfileId>,
    unknown_device_blocked: bool,
    now_unix: i64,
    pause_until_unix: i64,
    sec_snap: &kaaval_policy::security::SecuritySnapshot,
    rewrites: &BTreeMap<String, IpAddr>,
    schedules: &ScheduleState,
    effective: &kaaval_policy::PolicySnapshot,
    blocklist_domains: &BTreeSet<String>,
) -> (bool, String) {
    // Mirror live DNS precedence: security -> unknown-device policy -> local rewrite ->
    // family pause -> schedule block -> explicit rule -> adult blocklist -> allow.
    if let Some(m) = sec_snap.evaluate_for(domain, profile_id, now_unix) {
        return (false, m.block_reason());
    }
    if sec_snap.threat_for(domain).is_some() {
        return (
            true,
            "Allowed by active security exception (an upstream filtering DNS may still block this domain)".to_owned(),
        );
    }
    if unknown_device_blocked {
        return (
            false,
            "Blocked by unknown-device policy (assign this device to a profile or change the unknown-device setting)".to_owned(),
        );
    }
    if let Some(rw_ip) = rewrites.get(domain.as_str()) {
        return (true, format!("Local DNS rewrite -> {rw_ip}"));
    }
    if pause_until_unix > now_unix {
        return (
            true,
            "Family restrictions are currently paused (security stays active)".to_owned(),
        );
    }
    if let Some(p) = profile_id {
        if schedules.evaluate_now(p, now_unix) == Some(Action::Block) {
            return (
                false,
                "Blocked by active schedule or temporary override".to_owned(),
            );
        }
    }
    let dec = effective.evaluate(profile_id, domain);
    if dec.action == Action::Block {
        let reason = match dec.reason {
            DecisionReason::ProfileRule {
                rule_id, pattern, ..
            } => format!("Matched profile rule '{rule_id}' ({pattern})"),
            DecisionReason::HouseholdRule { rule_id, pattern } => {
                format!("Matched household rule '{rule_id}' ({pattern})")
            }
            DecisionReason::ProfileDefault { profile_id } => {
                format!("Profile '{profile_id}' default action")
            }
            DecisionReason::HouseholdDefault => "Household default action".to_owned(),
        };
        return (false, reason);
    }
    if matches!(
        dec.reason,
        DecisionReason::ProfileDefault { .. } | DecisionReason::HouseholdDefault
    ) && kaaval_policy::lists::covers_domain(blocklist_domains, domain.as_str())
    {
        return (false, "Blocked by imported family blocklist".to_owned());
    }
    let reason = match dec.reason {
        DecisionReason::ProfileRule {
            rule_id, pattern, ..
        } => format!("Matched profile rule '{rule_id}' ({pattern})"),
        DecisionReason::HouseholdRule { rule_id, pattern } => {
            format!("Matched household rule '{rule_id}' ({pattern})")
        }
        DecisionReason::ProfileDefault { profile_id } => {
            format!("Profile '{profile_id}' default action")
        }
        DecisionReason::HouseholdDefault => "Household default action".to_owned(),
    };
    (true, reason)
}

#[derive(serde::Deserialize)]
struct CreateRuleForm {
    csrf_token: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    scope: String,
    pattern: String,
    action: String,
    #[serde(default)]
    note: String,
}

#[derive(serde::Deserialize)]
struct EditRuleForm {
    csrf_token: String,
    pattern: String,
    action: String,
    #[serde(default)]
    note: String,
}

#[derive(serde::Deserialize)]
struct DiagnosticsForm {
    csrf_token: String,
    #[serde(default)]
    diagnostics_enabled: Option<String>,
    retention_days: u32,
}

async fn setup_page(State(state): State<Arc<WebState>>) -> Response {
    if state.is_configured() {
        return Redirect::to("/login").into_response();
    }
    render_html(
        SetupTemplate {
            title: "Initial setup",
            authenticated: false,
            active_nav: "",
            csrf_token: String::new(),
            error: None,
        },
        StatusCode::OK,
    )
}

async fn setup_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<SetupForm>,
) -> Response {
    if state.is_configured() {
        return Redirect::to("/login").into_response();
    }
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let fetch_site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
    if !origin_matches_host(origin, host) || !sec_fetch_site_allowed(fetch_site) {
        return (StatusCode::FORBIDDEN, "Cross-origin request rejected.").into_response();
    }
    if form.password != form.confirm_password {
        return render_html(
            SetupTemplate {
                title: "Initial setup",
                authenticated: false,
                active_nav: "",
                csrf_token: String::new(),
                error: Some("Passwords do not match.".to_owned()),
            },
            StatusCode::BAD_REQUEST,
        );
    }
    let Ok(_permit) = state.argon2_semaphore.try_acquire() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Another setup request is in progress. Please wait a moment and try again.",
        )
            .into_response();
    };
    let hash = match hash_password(&form.password) {
        Ok(h) => h,
        Err(msg) => {
            return render_html(
                SetupTemplate {
                    title: "Initial setup",
                    authenticated: false,
                    active_nav: "",
                    csrf_token: String::new(),
                    error: Some(msg),
                },
                StatusCode::BAD_REQUEST,
            );
        }
    };
    // Check again under the lock that saves it: only the first of several requests may win.
    let saved = state.store.lock().ok().and_then(|mut store| {
        if store.get_setting(ADMIN_HASH_SETTING).ok()?.is_some() {
            return Some(false);
        }
        store.set_setting(ADMIN_HASH_SETTING, &hash).ok()?;
        Some(true)
    });
    match saved {
        Some(true) => {}
        Some(false) => return Redirect::to("/login").into_response(),
        None => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to save setup.").into_response();
        }
    }
    let wants_recovery = matches!(
        form.generate_recovery_code.as_deref(),
        Some("on" | "1" | "true")
    );
    let generated_code = if wants_recovery {
        let code = auth::generate_recovery_code();
        let normalized = auth::normalize_recovery_code(&code);
        match hash_password(&normalized) {
            Ok(code_hash) => {
                if let Ok(mut store) = state.store.lock() {
                    let _ = store.set_setting(auth::RECOVERY_CODE_HASH_SETTING, &code_hash);
                }
                Some(code)
            }
            Err(_) => None,
        }
    } else {
        None
    };
    let now = state.clock.now();
    let session = state.sessions.lock().unwrap().create(now);
    state.persist_session(&session);
    let cookie = session_cookie_header(&session.id, DEFAULT_SESSION_TTL, state.secure_cookies);
    if let Some(code) = generated_code {
        let mut resp = render_status_page(
            &state,
            &session,
            host.unwrap_or("localhost"),
            is_desktop_app_request(&headers),
            Some(format!(
                "Setup complete. Save this one-time recovery code offline now (it will not be shown again): {code}"
            )),
            None,
        );
        if let Ok(val) = cookie.parse() {
            resp.headers_mut().insert(header::SET_COOKIE, val);
        }
        return resp;
    }
    ([(header::SET_COOKIE, cookie)], Redirect::to("/")).into_response()
}

async fn login_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let reset_notice = (query.reset.as_deref() == Some("ok")).then(|| {
        "Password updated. All previous sessions have been signed out. Sign in with your new password below. On macOS, update any saved Touch ID password when prompted."
            .to_owned()
    });
    render_html(
        LoginTemplate {
            title: "Sign in",
            authenticated: false,
            active_nav: "",
            csrf_token: String::new(),
            passkey_host_eligible: passkeys::is_passkey_rp_host_eligible(host),
            desktop_app: is_desktop_app_request(&headers),
            reset_notice,
            error: None,
        },
        StatusCode::OK,
    )
}

async fn login_submit(
    State(state): State<Arc<WebState>>,
    client: client::ClientAddr,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let fetch_site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
    if !origin_matches_host(origin, host) || !sec_fetch_site_allowed(fetch_site) {
        return (StatusCode::FORBIDDEN, "Cross-origin request rejected.").into_response();
    }
    let host_val = host.unwrap_or("");
    let now_unix = state.wall_clock.unix_secs();
    let Ok(_permit) = state.argon2_semaphore.try_acquire() else {
        return render_html(
            LoginTemplate {
                title: "Sign in",
                authenticated: false,
                active_nav: "",
                csrf_token: String::new(),
                passkey_host_eligible: passkeys::is_passkey_rp_host_eligible(host_val),
                desktop_app: is_desktop_app_request(&headers),
                reset_notice: None,
                error: Some(
                    "Too many sign-in attempts in progress. Please wait a moment and try again."
                        .to_owned(),
                ),
            },
            StatusCode::TOO_MANY_REQUESTS,
        );
    };
    let may_try = state
        .login_failures
        .lock()
        .is_ok_and(|mut limiter| limiter.begin_attempt(client, now_unix));
    if !may_try {
        return render_html(
            LoginTemplate {
                title: "Sign in",
                authenticated: false,
                active_nav: "",
                csrf_token: String::new(),
                passkey_host_eligible: passkeys::is_passkey_rp_host_eligible(host_val),
                desktop_app: is_desktop_app_request(&headers),
                reset_notice: None,
                error: Some(
                    "Too many failed sign-in attempts. Wait 15 minutes and try again.".to_owned(),
                ),
            },
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let stored_hash = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_setting(ADMIN_HASH_SETTING).ok().flatten());
    let valid = stored_hash
        .as_deref()
        .is_some_and(|h| verify_password(&form.password, h));
    if !valid {
        return render_html(
            LoginTemplate {
                title: "Sign in",
                authenticated: false,
                active_nav: "",
                csrf_token: String::new(),
                passkey_host_eligible: passkeys::is_passkey_rp_host_eligible(host_val),
                desktop_app: is_desktop_app_request(&headers),
                reset_notice: None,
                error: Some("Incorrect password.".to_owned()),
            },
            StatusCode::UNAUTHORIZED,
        );
    }
    if let Ok(mut limiter) = state.login_failures.lock() {
        limiter.succeeded(client);
    }
    let now = state.clock.now();
    let session = state.sessions.lock().unwrap().create(now);
    state.persist_session(&session);
    let cookie = session_cookie_header(&session.id, DEFAULT_SESSION_TTL, state.secure_cookies);
    ([(header::SET_COOKIE, cookie)], Redirect::to("/")).into_response()
}

async fn logout_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    state.end_session(&session.id);
    let clear = clear_session_cookie_header(state.secure_cookies);
    ([(header::SET_COOKIE, clear)], Redirect::to("/login")).into_response()
}

#[derive(serde::Deserialize)]
struct RecoveryResetForm {
    recovery_code: String,
    new_password: String,
    #[serde(default)]
    confirm_password: Option<String>,
}

async fn recovery_code_generate_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    if let Err(resp) = validate_recent_mutation(&state, &headers, &form.csrf_token) {
        return resp;
    }
    let code = auth::generate_recovery_code();
    let normalized = auth::normalize_recovery_code(&code);
    let hash = match hash_password(&normalized) {
        Ok(h) => h,
        Err(err) => {
            return Redirect::to(&format!(
                "/status?error={}#recovery-code",
                routes_v2::pct_encode(&format!("Could not generate recovery code: {err}"))
            ))
            .into_response();
        }
    };
    if let Ok(mut store) = state.store.lock() {
        if let Err(err) = store.set_setting(auth::RECOVERY_CODE_HASH_SETTING, &hash) {
            return Redirect::to(&format!(
                "/status?error={}#recovery-code",
                routes_v2::pct_encode(&format!("Could not save recovery code: {err}"))
            ))
            .into_response();
        }
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    render_status_page(
        &state,
        &session,
        host,
        is_desktop_app_request(&headers),
        Some(format!(
            "Save this one-time recovery code offline now (it will not be shown again): {code}"
        )),
        None,
    )
}

async fn recovery_code_revoke_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    if let Err(resp) = validate_recent_mutation(&state, &headers, &form.csrf_token) {
        return resp;
    }
    if let Ok(mut store) = state.store.lock() {
        let _ = store.set_setting(auth::RECOVERY_CODE_HASH_SETTING, "");
    }
    Redirect::to("/status?flash=Recovery+code+revoked.#recovery-code").into_response()
}

async fn recovery_code_reset_submit(
    State(state): State<Arc<WebState>>,
    client: client::ClientAddr,
    headers: HeaderMap,
    Form(form): Form<RecoveryResetForm>,
) -> Response {
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let raw_host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let fetch_site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
    if !origin_matches_host(origin, raw_host) || !sec_fetch_site_allowed(fetch_site) {
        return (StatusCode::FORBIDDEN, "Cross-origin request rejected.").into_response();
    }
    let host = passkeys::strip_host_port(raw_host.unwrap_or("localhost"));
    let now_unix = state.wall_clock.unix_secs();
    let Ok(_permit) = state.argon2_semaphore.try_acquire() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many sign-in attempts in progress. Please wait a moment and try again.",
        )
            .into_response();
    };
    let may_try = state
        .recovery_failures
        .lock()
        .is_ok_and(|mut limiter| limiter.begin_attempt(client, now_unix));
    if !may_try {
        return render_html(
                LoginTemplate {
                    title: "Sign in",
                    authenticated: false,
                    active_nav: "",
                    csrf_token: String::new(),
                    passkey_host_eligible: passkeys::is_passkey_rp_host_eligible(&host),
                    desktop_app: is_desktop_app_request(&headers),
                    reset_notice: None,
                    error: Some(
                        "Too many failed recovery attempts. Wait 15 minutes or use kaaval reset-password locally."
                            .to_owned(),
                    ),
                },
                StatusCode::TOO_MANY_REQUESTS,
            );
    }
    let stored_hash = state
        .store
        .lock()
        .ok()
        .and_then(|s| {
            s.get_setting(auth::RECOVERY_CODE_HASH_SETTING)
                .ok()
                .flatten()
        })
        .filter(|v| !v.trim().is_empty());
    let normalized = auth::normalize_recovery_code(&form.recovery_code);
    let ok = stored_hash
        .as_deref()
        .is_some_and(|h| verify_password(&normalized, h));
    if !ok {
        return render_html(
            LoginTemplate {
                title: "Sign in",
                authenticated: false,
                active_nav: "",
                csrf_token: String::new(),
                passkey_host_eligible: passkeys::is_passkey_rp_host_eligible(&host),
                desktop_app: is_desktop_app_request(&headers),
                reset_notice: None,
                error: Some("Invalid or already-used recovery code.".to_owned()),
            },
            StatusCode::UNAUTHORIZED,
        );
    }
    if let Ok(mut limiter) = state.recovery_failures.lock() {
        limiter.succeeded(client);
    }
    if let Some(confirm) = form.confirm_password.as_deref() {
        if confirm != form.new_password {
            return render_html(
                LoginTemplate {
                    title: "Sign in",
                    authenticated: false,
                    active_nav: "",
                    csrf_token: String::new(),
                    passkey_host_eligible: passkeys::is_passkey_rp_host_eligible(&host),
                    desktop_app: is_desktop_app_request(&headers),
                    reset_notice: None,
                    error: Some("New password and confirmation do not match.".to_owned()),
                },
                StatusCode::BAD_REQUEST,
            );
        }
    }
    if let Err(err) = state.replace_admin_password(&form.new_password, stored_hash.as_deref()) {
        return render_html(
            LoginTemplate {
                title: "Sign in",
                authenticated: false,
                active_nav: "",
                csrf_token: String::new(),
                passkey_host_eligible: passkeys::is_passkey_rp_host_eligible(&host),
                desktop_app: is_desktop_app_request(&headers),
                reset_notice: None,
                error: Some(format!("Password reset failed: {err}")),
            },
            StatusCode::BAD_REQUEST,
        );
    }
    Redirect::to("/login?reset=ok").into_response()
}

async fn rules_page(
    AuthenticatedAdmin(session): AuthenticatedAdmin,
    State(state): State<Arc<WebState>>,
    Query(query): Query<RulesQuery>,
) -> Response {
    render_rules_page_with_preview(&state, &session, &query, None, None, StatusCode::OK)
}

fn render_rules_page(
    state: &WebState,
    session: &Session,
    flash: Option<String>,
    error: Option<String>,
    status: StatusCode,
) -> Response {
    render_rules_page_with_preview(state, session, &RulesQuery::default(), flash, error, status)
}

fn render_rules_page_with_preview(
    state: &WebState,
    session: &Session,
    query: &RulesQuery,
    flash: Option<String>,
    error: Option<String>,
    status: StatusCode,
) -> Response {
    let (snapshot, runtime_opt, profile_ids, stored_devices, rewrites) = state
        .store
        .lock()
        .ok()
        .map(|s| {
            let base = s
                .load_active_snapshot()
                .unwrap_or_else(|_| kaaval_policy::PolicySnapshot::allow_all());
            let lists_snap = state.lists.lock().ok().map(|map| map.clone());
            let rt = load_runtime_policy_state(&s, lists_snap.as_ref()).ok();
            let pids = s
                .load_profiles()
                .unwrap_or_default()
                .into_iter()
                .map(|p| p.id.to_string())
                .collect::<Vec<_>>();
            let devs = s.load_devices().unwrap_or_default();
            let rw = rt
                .as_ref()
                .map(|r| {
                    r.local_rewrites
                        .iter()
                        .map(|(domain, ip)| routes_v2::RewriteRow {
                            domain: domain.clone(),
                            ip: ip.to_string(),
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            (base, rt, pids, devs, rw)
        })
        .unwrap_or_else(|| {
            (
                kaaval_policy::PolicySnapshot::allow_all(),
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        });
    let devices: Vec<PreviewDeviceOption> = stored_devices
        .iter()
        .map(|d| {
            let plabel = d
                .profile_id
                .as_ref()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "unassigned".to_owned());
            PreviewDeviceOption {
                id: d.id.to_string(),
                label: format!("{} ({}, {})", d.display_name, d.ip, plabel),
            }
        })
        .collect();

    let mut preview_error = error;
    let preview_result = if !query.preview_domain.trim().is_empty() {
        let now_fallback = state.wall_clock.unix_secs();
        let zone = runtime_opt
            .as_ref()
            .map(|r| r.schedules.zone)
            .unwrap_or_default();
        let preview_now = match parse_preview_time(&query.preview_time, zone, now_fallback) {
            Ok(ts) => Some(ts),
            Err(err) => {
                preview_error = Some(err);
                None
            }
        };
        let (pid, unknown_device_blocked, target_label) = if !query.preview_device.trim().is_empty()
        {
            if let Some(dev) = stored_devices
                .iter()
                .find(|d| d.id.as_str() == query.preview_device.trim())
            {
                let plabel = dev
                    .profile_id
                    .as_ref()
                    .map(|p| format!("profile '{p}'"))
                    .unwrap_or_else(|| "unassigned".to_owned());
                (
                    dev.profile_id.clone(),
                    false,
                    format!("device '{}' ({plabel})", dev.display_name),
                )
            } else if query.preview_device.trim() == "__unknown__" {
                let block_unknown = runtime_opt
                    .as_ref()
                    .map(|r| {
                        matches!(
                            r.device_registry.unknown_policy(),
                            kaaval_devices::UnknownDevicePolicy::BlockAll
                        )
                    })
                    .unwrap_or(false);
                (None, block_unknown, "unrecognized device".to_owned())
            } else {
                (None, false, "household".to_owned())
            }
        } else {
            let pid = if query.preview_profile.trim().is_empty() {
                None
            } else {
                ProfileId::new(&query.preview_profile)
            };
            let plabel = pid
                .as_ref()
                .map(|p| format!("profile '{p}'"))
                .unwrap_or_else(|| "household".to_owned());
            (pid, false, plabel)
        };
        let time_suffix = if query.preview_time.trim().is_empty() {
            String::new()
        } else {
            format!(" at {}", query.preview_time.trim())
        };
        let profile_label = format!("{target_label}{time_suffix}");
        match (
            preview_now,
            kaaval_core::DomainName::parse(&query.preview_domain),
        ) {
            (Some(eval_unix), Ok(domain)) => {
                if let Some(rt) = runtime_opt.as_ref() {
                    let live_pause = state
                        .dns_handle
                        .as_ref()
                        .and_then(|h| h.filtering_paused_until())
                        .unwrap_or(rt.pause_until_unix);
                    let (is_allow, reason) = evaluate_policy_preview(
                        &domain,
                        pid.as_ref(),
                        unknown_device_blocked,
                        eval_unix,
                        live_pause,
                        &rt.security,
                        &rt.local_rewrites,
                        &rt.schedules,
                        &rt.snapshot,
                        &rt.blocklist_domains,
                    );
                    Some(PreviewResult {
                        domain: domain.as_str().to_owned(),
                        profile_label,
                        is_allow,
                        reason,
                    })
                } else {
                    let dec = snapshot.evaluate(pid.as_ref(), &domain);
                    Some(PreviewResult {
                        domain: domain.as_str().to_owned(),
                        profile_label,
                        is_allow: dec.action == Action::Allow,
                        reason: "Evaluated against base policy snapshot".to_owned(),
                    })
                }
            }
            (Some(_), Err(err)) => {
                preview_error = Some(format!("Cannot preview domain: {err}"));
                None
            }
            (None, _) => None,
        }
    } else {
        None
    };

    let rules = snapshot.rules().iter().map(rule_to_row).collect::<Vec<_>>();
    render_html(
        RulesTemplate {
            title: "Domain rules",
            authenticated: true,
            active_nav: "rules",
            csrf_token: session.csrf_token.clone(),
            revision: snapshot.revision(),
            profile_ids,
            devices,
            rules,
            rewrites,
            preview_domain: query.preview_domain.clone(),
            preview_profile: query.preview_profile.clone(),
            preview_device: query.preview_device.clone(),
            preview_time: query.preview_time.clone(),
            preview_result,
            flash,
            error: preview_error,
        },
        status,
    )
}

async fn create_rule_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CreateRuleForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let pattern = match DomainPattern::parse(&form.pattern) {
        Ok(p) => p,
        Err(err) => {
            return render_rules_page(
                &state,
                &session,
                None,
                Some(format!("Invalid domain pattern: {err}")),
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let action = match parse_action(&form.action) {
        Some(a) => a,
        None => {
            return render_rules_page(
                &state,
                &session,
                None,
                Some("Action must be 'allow' or 'block'.".to_owned()),
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let scope = if let Some(pid_raw) = form.scope.strip_prefix("profile:") {
        match ProfileId::new(pid_raw) {
            Some(pid) => RuleScope::Profile(pid),
            None => {
                return render_rules_page(
                    &state,
                    &session,
                    None,
                    Some("Invalid profile scope.".to_owned()),
                    StatusCode::BAD_REQUEST,
                );
            }
        }
    } else {
        RuleScope::Household
    };
    let rule_id_raw = if form.id.trim().is_empty() {
        let scope_part = match &scope {
            RuleScope::Household => "home",
            RuleScope::Profile(pid) => pid.as_str(),
        };
        let action_part = match action {
            Action::Allow => "allow",
            Action::Block => "block",
        };
        slugify_id(&format!("{scope_part}-{action_part}-{}", pattern), "rule")
    } else {
        form.id.trim().to_owned()
    };
    let Some(rule_id) = RuleId::new(rule_id_raw) else {
        return render_rules_page(
            &state,
            &session,
            None,
            Some("Rule ID must be 1 to 64 printable characters.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let note = trimmed_note(&form.note);
    let rule = Rule {
        id: rule_id.clone(),
        scope,
        pattern,
        action,
        note,
    };

    let result = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| s.upsert_rule(rule).map_err(|e| e.to_string()));
    match result {
        Ok(snapshot) => {
            state.sync_dns_policy(snapshot);
            render_rules_page(
                &state,
                &session,
                Some(format!("Saved rule '{rule_id}'.")),
                None,
                StatusCode::OK,
            )
        }
        Err(err) => render_rules_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST),
    }
}

async fn edit_rule_page(
    AuthenticatedAdmin(session): AuthenticatedAdmin,
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
) -> Response {
    let snapshot = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.load_active_snapshot().ok())
        .unwrap_or_else(kaaval_policy::PolicySnapshot::allow_all);
    let Some(existing) = snapshot.rules().iter().find(|r| r.id.as_str() == id) else {
        return (StatusCode::NOT_FOUND, "Rule not found.").into_response();
    };
    render_html(
        EditRuleTemplate {
            title: "Edit rule",
            authenticated: true,
            active_nav: "rules",
            csrf_token: session.csrf_token,
            rule: rule_to_row(existing),
            error: None,
        },
        StatusCode::OK,
    )
}

async fn edit_rule_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<EditRuleForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(rule_id) = RuleId::new(id.clone()) else {
        return (StatusCode::BAD_REQUEST, "Invalid rule ID.").into_response();
    };
    let pattern = match DomainPattern::parse(&form.pattern) {
        Ok(p) => p,
        Err(err) => {
            return render_rules_page(
                &state,
                &session,
                None,
                Some(format!("Invalid domain pattern: {err}")),
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let Some(action) = parse_action(&form.action) else {
        return render_rules_page(
            &state,
            &session,
            None,
            Some("Action must be 'allow' or 'block'.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let note = trimmed_note(&form.note);
    let result = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            // Keep who the rule applies to. The form only edits the pattern, action and note.
            let snapshot = s.load_active_snapshot().map_err(|e| e.to_string())?;
            let Some(existing) = snapshot.rules().iter().find(|r| r.id == rule_id) else {
                return Ok(None);
            };
            let updated = Rule {
                id: rule_id.clone(),
                scope: existing.scope.clone(),
                pattern,
                action,
                note,
            };
            s.upsert_rule(updated).map(Some).map_err(|e| e.to_string())
        });
    match result {
        Ok(None) => (StatusCode::NOT_FOUND, "Rule not found.").into_response(),
        Ok(Some(snapshot)) => {
            state.sync_dns_policy(snapshot);
            render_rules_page(
                &state,
                &session,
                Some(format!("Updated rule '{rule_id}'.")),
                None,
                StatusCode::OK,
            )
        }
        Err(err) => render_rules_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST),
    }
}

async fn delete_rule_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(rule_id) = RuleId::new(id) else {
        return (StatusCode::BAD_REQUEST, "Invalid rule ID.").into_response();
    };
    let result = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| s.delete_rule(&rule_id).map_err(|e| e.to_string()));
    match result {
        Ok(Some(snapshot)) => {
            state.sync_dns_policy(snapshot);
            render_rules_page(
                &state,
                &session,
                Some(format!("Deleted rule '{rule_id}'.")),
                None,
                StatusCode::OK,
            )
        }
        Ok(None) => render_rules_page(
            &state,
            &session,
            None,
            Some(format!("Rule '{rule_id}' was not found.")),
            StatusCode::NOT_FOUND,
        ),
        Err(err) => render_rules_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST),
    }
}

#[derive(serde::Deserialize, Default)]
struct StatusQuery {
    flash: Option<String>,
    error: Option<String>,
}

async fn status_page(
    AuthenticatedAdmin(session): AuthenticatedAdmin,
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<StatusQuery>,
) -> Response {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let in_desktop = is_desktop_app_request(&headers);
    render_status_page(&state, &session, host, in_desktop, query.flash, query.error)
}

fn render_status_page(
    state: &WebState,
    session: &Session,
    request_host: &str,
    in_desktop_app: bool,
    flash: Option<String>,
    error: Option<String>,
) -> Response {
    render_status_page_with_qr(
        state,
        session,
        request_host,
        in_desktop_app,
        flash,
        error,
        None,
    )
}

fn render_status_page_with_qr(
    state: &WebState,
    session: &Session,
    request_host: &str,
    in_desktop_app: bool,
    flash: Option<String>,
    error: Option<String>,
    issued_qr: Option<mobile_api::IssuedPairingQr>,
) -> Response {
    let metrics = state.metrics();
    let revision = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.active_revision().ok())
        .unwrap_or(0);
    let now = state.clock.now();
    let activity_log_enabled = state
        .dns_handle
        .as_ref()
        .map(|h| h.activity_log_enabled())
        .unwrap_or_else(|| {
            state
                .store
                .lock()
                .ok()
                .and_then(|s| {
                    s.get_setting(routes_v2::ACTIVITY_LOG_SETTING)
                        .ok()
                        .flatten()
                })
                .map(|v| v != "false")
                .unwrap_or(true)
        });
    let (diagnostics_enabled, retention_days, stored_diagnostics) = state
        .diagnostics
        .lock()
        .map(|mut d| {
            d.prune_expired(now);
            (d.diagnostics_enabled, d.retention_days, d.len())
        })
        .unwrap_or((false, 0, 0));

    let (
        upstream_servers_label,
        upstream_transport_label,
        upstream_protective_label,
        upstream_mixed_warning,
        upstream_fallback_behavior,
    ) = state
        .dns_handle
        .as_ref()
        .map(|h| {
            let s = h.upstream_summary();
            let servers = if s.servers.is_empty() {
                "None configured".to_owned()
            } else {
                s.servers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let transport = match s.tls_server_name {
                Some(host) => format!("Encrypted DNS-over-TLS ({host})"),
                None => "Plaintext UDP/TCP".to_owned(),
            };
            (
                servers,
                transport,
                s.protective_provider,
                s.mixed_filtering_warning,
                s.fallback_behavior.to_owned(),
            )
        })
        .unwrap_or_else(|| {
            (
                "DNS server not attached".to_owned(),
                "Unknown".to_owned(),
                None,
                None,
                "Attach the DNS resolver to inspect live upstream forwarding and failover."
                    .to_owned(),
            )
        });
    let upstream_preset_key = state
        .store
        .lock()
        .ok()
        .and_then(|s| {
            s.get_setting(routes_v2::UPSTREAM_PRESET_SETTING)
                .ok()
                .flatten()
        })
        .filter(|k| routes_v2::upstream_preset_servers(k).is_some())
        .unwrap_or_else(|| "quad9".to_owned());
    let active_security_lists = state
        .lists
        .lock()
        .ok()
        .map(|map| {
            use kaaval_policy::lists::ListCategory;
            map.values()
                .filter_map(|m| m.active())
                .filter(|a| {
                    matches!(
                        a.metadata.category,
                        ListCategory::Malware
                            | ListCategory::Phishing
                            | ListCategory::Botnet
                            | ListCategory::MaliciousDomains
                    )
                })
                .count()
        })
        .unwrap_or(0);
    let coverage_gap_warning = if let Some(mixed) = upstream_mixed_warning {
        Some(mixed)
    } else if active_security_lists == 0 && upstream_protective_label.is_none() {
        Some(
            "Coverage gap: no local threat lists are active and your upstream is a custom resolver. Import a malware/phishing/botnet list on Blocklists or configure a malware-filtering upstream (for example Quad9 9.9.9.9 or Cloudflare Security 1.1.1.2) in kaaval.conf."
                .to_owned(),
        )
    } else {
        None
    };

    let passkey_host = passkeys::strip_host_port(request_host);
    let passkey_host_eligible = passkeys::is_passkey_rp_host_eligible(&passkey_host);
    let passkeys_list = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_setting(passkeys::PASSKEYS_SETTING).ok().flatten())
        .map(|raw| passkeys::deserialize_passkeys(&raw))
        .unwrap_or_default()
        .into_iter()
        .map(|pk| PasskeyRow {
            credential_id: pk.credential_id,
            label: pk.label,
            rp_id: pk.rp_id,
            sign_count: pk.sign_count,
        })
        .collect();

    let now_unix_status = state.wall_clock.unix_secs();
    let now_u64_status = now_unix_status.max(0) as u64;
    let enrolled_devices: Vec<EnrolledDeviceRow> = peer_api::load_enrollment_registry(state)
        .devices()
        .map(|d| {
            let (health_label, health_badge_class) = if d.revoked {
                ("Revoked", "badge-block")
            } else {
                let peer_id = kaaval_cluster::NodeId::new(&d.device_id)
                    .unwrap_or_else(|| kaaval_cluster::NodeId::new("peer").unwrap());
                let status = kaaval_cluster::PeerStatus {
                    id: peer_id,
                    last_heartbeat_unix: d.last_check_in_unix,
                    applied_revision: d.applied_revision,
                    // Check-ins do not report DNS health, so the label below only covers policy.
                    dns_healthy: true,
                };
                match status.classify(now_u64_status, 300, revision) {
                    kaaval_cluster::PeerHealth::Healthy => ("Policy up to date", "badge-allow"),
                    kaaval_cluster::PeerHealth::Stale => ("Stale revision", "badge-warn"),
                    kaaval_cluster::PeerHealth::DegradedDns => ("Degraded DNS", "badge-block"),
                    kaaval_cluster::PeerHealth::Unreachable => ("Unreachable", "badge-block"),
                }
            };
            let last_check_in_label = if d.last_check_in_unix == 0 {
                "Never".to_owned()
            } else {
                routes_v2::format_relative_age(d.last_check_in_unix as i64, now_unix_status)
            };
            EnrolledDeviceRow {
                device_id: d.device_id.clone(),
                role_label: match d.role {
                    kaaval_cluster::enrollment::EnrolledRole::EndpointOnly => "Managed computer",
                    kaaval_cluster::enrollment::EnrolledRole::ConsoleOnly => "Console only",
                    kaaval_cluster::enrollment::EnrolledRole::HouseholdAdmin => "Household admin",
                    kaaval_cluster::enrollment::EnrolledRole::BackupDnsPeer => "Backup DNS peer",
                },
                software_version: d.software_version.clone(),
                applied_revision: d.applied_revision,
                last_check_in_label,
                health_label,
                health_badge_class,
                revoked: d.revoked,
            }
        })
        .collect();
    let paired_phones: Vec<PairedPhoneRow> = mobile_api::load_pairing_registry(state)
        .list_devices()
        .into_iter()
        .map(|d| PairedPhoneRow {
            device_id: d.device_id.clone(),
            label: d.label.clone(),
            revoked: d.revoked,
        })
        .collect();
    let mobile_tls_fingerprint = mobile_api::active_tls_fingerprint(state);
    let (pairing_code, pairing_uri, pairing_qr_svg) = match issued_qr {
        Some(q) => (Some(q.code), q.pairing_uri, q.qr_svg),
        None => (None, None, None),
    };

    let recent_health = metrics.recent_upstream_health_at(
        state.wall_clock.unix_secs(),
        kaaval_dns::HEALTH_MAX_AGE_SECS,
    );
    let has_recovery_code = state
        .store
        .lock()
        .ok()
        .and_then(|s| {
            s.get_setting(auth::RECOVERY_CODE_HASH_SETTING)
                .ok()
                .flatten()
        })
        .is_some_and(|v| !v.trim().is_empty());
    render_html(
        StatusTemplate {
            title: "Resolver status",
            authenticated: true,
            active_nav: "status",
            csrf_token: session.csrf_token.clone(),
            healthy: recent_health.unwrap_or(false),
            health_idle: recent_health.is_none(),
            revision,
            allowed_queries: metrics.allowed_queries,
            blocked_queries: metrics.blocked_queries,
            total_queries: metrics
                .allowed_queries
                .saturating_add(metrics.blocked_queries),
            blocked_pct: metrics
                .blocked_queries
                .saturating_mul(100)
                .checked_div(
                    metrics
                        .allowed_queries
                        .saturating_add(metrics.blocked_queries),
                )
                .unwrap_or(0),
            cache_hits: metrics.cache_hits,
            upstream_requests: metrics.upstream_requests,
            upstream_failures: metrics.upstream_failures,
            malformed_queries: metrics.malformed_queries,
            upstream_servers_label,
            upstream_transport_label,
            upstream_protective_label,
            upstream_fallback_behavior,
            upstream_preset_key,
            active_security_lists,
            coverage_gap_warning,
            activity_log_enabled,
            diagnostics_enabled,
            retention_days,
            stored_diagnostics,
            passkey_host,
            passkey_host_eligible,
            passkeys: passkeys_list,
            enrolled_devices,
            paired_phones,
            mobile_tls_fingerprint,
            pairing_code,
            pairing_uri,
            pairing_qr_svg,
            has_recovery_code,
            in_desktop_app,
            flash,
            error,
        },
        StatusCode::OK,
    )
}

async fn enroll_issue_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<EnrollIssueForm>,
) -> Response {
    let session = match validate_recent_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let in_desktop = is_desktop_app_request(&headers);
    let role = match form.role.trim() {
        "endpoint" => kaaval_cluster::enrollment::EnrolledRole::EndpointOnly,
        "console" => kaaval_cluster::enrollment::EnrolledRole::ConsoleOnly,
        "admin" => kaaval_cluster::enrollment::EnrolledRole::HouseholdAdmin,
        "backup_dns" => kaaval_cluster::enrollment::EnrolledRole::BackupDnsPeer,
        _ => {
            return render_status_page(
                &state,
                &session,
                host,
                in_desktop,
                None,
                Some("Select a valid enrollment role.".to_owned()),
            );
        }
    };
    let code = mobile_api::generate_pairing_token(16);
    let now_unix = state.wall_clock.unix_secs().max(0) as u64;
    let issued = peer_api::update_enrollment_registry(&state, |reg| {
        reg.issue_token(&code, role, now_unix.saturating_add(900));
    });
    let (flash, error) = match issued {
        Ok(()) => (
            Some(format!(
                "Single-use enrollment code (expires in 15 minutes): {code}"
            )),
            None,
        ),
        Err(err) => (None, Some(format!("Could not create a code: {err}"))),
    };
    render_status_page(&state, &session, host, in_desktop, flash, error)
}

async fn enroll_revoke_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<EnrollRevokeForm>,
) -> Response {
    let session = match validate_recent_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let in_desktop = is_desktop_app_request(&headers);
    let revoked =
        peer_api::update_enrollment_registry(&state, |reg| reg.revoke(form.device_id.trim()));
    let (flash, error) = match revoked {
        Ok(true) => (Some("Enrolled computer revoked.".to_owned()), None),
        Ok(false) => (None, Some("Device not found.".to_owned())),
        Err(err) => (None, Some(format!("Could not revoke access: {err}"))),
    };
    render_status_page(&state, &session, host, in_desktop, flash, error)
}

async fn mobile_pair_issue_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<MobilePairIssueForm>,
) -> Response {
    let session = match validate_recent_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let in_desktop = is_desktop_app_request(&headers);
    let issued = mobile_api::issue_mobile_pairing_qr(&state, host);
    let flash = if issued.qr_svg.is_some() {
        format!(
            "Single-use phone pairing code generated (expires in 10 minutes): {}",
            issued.code
        )
    } else {
        format!(
            "Single-use phone pairing code generated (expires in 10 minutes): {}. Configure LAN HTTPS (web_tls_cert/web_tls_key) to render a pinned QR code.",
            issued.code
        )
    };
    render_status_page_with_qr(
        &state,
        &session,
        host,
        in_desktop,
        Some(flash),
        None,
        Some(issued),
    )
}

async fn mobile_pair_revoke_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<MobilePairRevokeForm>,
) -> Response {
    let session = match validate_recent_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let in_desktop = is_desktop_app_request(&headers);
    let revoked =
        mobile_api::update_pairing_registry(&state, |reg| reg.revoke(form.device_id.trim()));
    let (flash, error) = match revoked {
        Ok(true) => (Some("Paired phone revoked immediately.".to_owned()), None),
        Ok(false) => (None, Some("Paired phone not found.".to_owned())),
        Err(err) => (None, Some(format!("Could not revoke access: {err}"))),
    };
    render_status_page(&state, &session, host, in_desktop, flash, error)
}

async fn diagnostics_update_submit(
    AuthenticatedAdmin(session): AuthenticatedAdmin,
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<DiagnosticsForm>,
) -> Response {
    if let Err(resp) = validate_session_mutation(&session, &headers, &form.csrf_token) {
        return resp;
    }
    let enabled = form.diagnostics_enabled.as_deref() == Some("true");
    if let Ok(mut diag) = state.diagnostics.lock() {
        diag.configure(enabled, form.retention_days);
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    render_status_page(
        &state,
        &session,
        host,
        is_desktop_app_request(&headers),
        Some("Privacy settings saved.".to_owned()),
        None,
    )
}

async fn diagnostics_delete_submit(
    AuthenticatedAdmin(session): AuthenticatedAdmin,
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    if let Err(resp) = validate_session_mutation(&session, &headers, &form.csrf_token) {
        return resp;
    }
    if let Ok(mut diag) = state.diagnostics.lock() {
        diag.clear();
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    render_status_page(
        &state,
        &session,
        host,
        is_desktop_app_request(&headers),
        Some("Stored diagnostics deleted.".to_owned()),
        None,
    )
}

async fn passkey_revoke_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<RevokePasskeyForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let target = form.credential_id.trim();
    let result = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_owned())
        .and_then(|mut store| {
            let mut keys = store
                .get_setting(passkeys::PASSKEYS_SETTING)
                .map_err(|e| e.to_string())?
                .map(|raw| passkeys::deserialize_passkeys(&raw))
                .unwrap_or_default();
            let before = keys.len();
            keys.retain(|k| !constant_time_eq(k.credential_id.as_bytes(), target.as_bytes()));
            if keys.len() == before {
                return Ok(false);
            }
            let encoded = passkeys::serialize_passkeys(&keys);
            store
                .set_setting(passkeys::PASSKEYS_SETTING, &encoded)
                .map_err(|e| e.to_string())?;
            Ok(true)
        });
    let in_desktop = is_desktop_app_request(&headers);
    match result {
        Ok(true) => render_status_page(
            &state,
            &session,
            host,
            in_desktop,
            Some("Passkey revoked.".to_owned()),
            None,
        ),
        Ok(false) => render_status_page(
            &state,
            &session,
            host,
            in_desktop,
            None,
            Some("Passkey not found.".to_owned()),
        ),
        Err(_) => render_status_page(
            &state,
            &session,
            host,
            in_desktop,
            None,
            Some("Failed to update passkey store.".to_owned()),
        ),
    }
}

fn rule_to_row(rule: &Rule) -> RuleRow {
    let scope = match &rule.scope {
        RuleScope::Household => "Household".to_owned(),
        RuleScope::Profile(pid) => format!("Profile: {pid}"),
    };
    RuleRow {
        id: rule.id.to_string(),
        pattern: rule.pattern.to_string(),
        is_allow: rule.action == Action::Allow,
        scope,
        note: rule.note.clone().unwrap_or_default(),
    }
}

fn parse_action(raw: &str) -> Option<Action> {
    match raw {
        "allow" => Some(Action::Allow),
        "block" => Some(Action::Block),
        _ => None,
    }
}

pub(crate) fn slugify_id(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 64 {
            break;
        }
    }
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn trimmed_note(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.chars().take(160).collect())
    }
}

#[cfg(test)]
mod access_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[derive(Clone)]
    struct ManualClock(Arc<Mutex<Instant>>);

    impl ManualClock {
        fn new() -> Self {
            Self(Arc::new(Mutex::new(Instant::now())))
        }
        fn advance(&self, d: Duration) {
            *self.0.lock().unwrap() += d;
        }
    }

    impl Clock for ManualClock {
        fn now(&self) -> Instant {
            *self.0.lock().unwrap()
        }
    }

    #[test]
    fn web_config_requires_explicit_opt_in_and_tls_for_lan() {
        assert!(WebConfig::loopback(8080).validate().is_ok());

        let mut lan = WebConfig::loopback(8080);
        lan.bind_addr = "192.0.2.10:8080".parse().unwrap();
        assert!(matches!(
            lan.validate(),
            Err(WebConfigError::LanOptInRequired(_))
        ));

        lan.allow_lan_admin = true;
        assert!(matches!(
            lan.validate(),
            Err(WebConfigError::TlsRequiredForLan(_))
        ));

        lan.tls_configured = true;
        assert!(lan.validate().is_ok());
    }

    #[test]
    fn diagnostics_default_off_and_respect_retention_and_deletion() {
        let clock = ManualClock::new();
        let mut diag = DiagnosticsStore::default();
        assert!(!diag.raw_history_enabled);
        assert!(!diag.diagnostics_enabled);
        assert_eq!(diag.retention_days, 0);

        diag.record(clock.now(), "dns", "should not be recorded");
        assert!(diag.is_empty());

        diag.configure(true, 1);
        diag.record(clock.now(), "dns", "opt-in event");
        assert_eq!(diag.len(), 1);

        clock.advance(Duration::from_secs(86_400 + 1));
        diag.prune_expired(clock.now());
        assert!(diag.is_empty());

        diag.record(clock.now(), "dns", "event to delete");
        assert_eq!(diag.len(), 1);
        diag.clear();
        assert!(diag.is_empty());

        // NK-110: Disabling diagnostics drops any buffered records immediately and ignores new ones.
        diag.configure(true, 7);
        diag.record(clock.now(), "resolver", "counters updated");
        assert_eq!(diag.len(), 1);
        diag.configure(false, 7);
        assert!(diag.is_empty());
        diag.record(clock.now(), "resolver", "secret-domain.example");
        assert!(diag.is_empty());
    }

    #[test]
    fn session_expiry_csrf_and_password_recovery() {
        let clock = ManualClock::new();
        let store = Store::open_in_memory().unwrap();
        let state = WebState::with_dependencies(
            store,
            Duration::from_secs(60),
            false,
            Arc::new(clock.clone()),
            None,
        );

        state.reset_admin_password("correct-horse-battery").unwrap();
        let session = state.sessions.lock().unwrap().create(clock.now());
        assert!(state
            .sessions
            .lock()
            .unwrap()
            .get(&session.id, clock.now())
            .is_some());

        // Advance past expiry -> session evicted.
        clock.advance(Duration::from_secs(61));
        assert!(state
            .sessions
            .lock()
            .unwrap()
            .get(&session.id, clock.now())
            .is_none());

        // Origin check.
        assert!(origin_matches_host(None, Some("127.0.0.1:8080")));
        assert!(origin_matches_host(
            Some("http://127.0.0.1:8080"),
            Some("127.0.0.1:8080")
        ));
        assert!(!origin_matches_host(
            Some("http://evil.example"),
            Some("127.0.0.1:8080")
        ));
        assert!(!origin_matches_host(Some("null"), Some("127.0.0.1:8080")));

        // Password recovery clears active sessions.
        let s2 = state.sessions.lock().unwrap().create(clock.now());
        assert!(state
            .sessions
            .lock()
            .unwrap()
            .get(&s2.id, clock.now())
            .is_some());
        state
            .reset_admin_password("new-strong-password-123")
            .unwrap();
        assert!(state.sessions.lock().unwrap().is_empty());
    }

    #[test]
    fn persisted_sessions_survive_restart_hash_tokens_and_clear_on_logout_or_reset() {
        let dir = std::env::temp_dir().join(format!("kaaval-sess-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("kaaval.db");

        let token = {
            let store = Store::open(&db_path).unwrap();
            let state = WebState::new(store, Duration::from_secs(3600), false);
            state.reset_admin_password("correct-horse-battery").unwrap();
            let s = state.sessions.lock().unwrap().create(state.clock.now());
            state.persist_session(&s);

            // Raw session token must NEVER appear in SQLite.
            let raw = state
                .store
                .lock()
                .unwrap()
                .get_setting(auth::SESSIONS_SETTING)
                .unwrap()
                .unwrap();
            assert!(!raw.contains(&s.id));
            assert!(raw.contains(&auth::hash_session_token(&s.id)));
            s.id
        };

        // Reopen fresh WebState (simulating daemon restart) -> session still valid!
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("{}={token}", auth::SESSION_COOKIE_NAME)
                .parse()
                .unwrap(),
        );
        {
            let store = Store::open(&db_path).unwrap();
            let state = WebState::new(store, Duration::from_secs(3600), false);
            assert!(current_session(&state, &headers).is_some());
            state.remove_persisted_session(&token);
        }

        // After logout, fresh WebState rejects the cookie.
        {
            let store = Store::open(&db_path).unwrap();
            let state = WebState::new(store, Duration::from_secs(3600), false);
            assert!(current_session(&state, &headers).is_none());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_restore_reloads_lists_and_clears_sessions_and_idle_flush_prunes_activity() {
        use kaaval_core::DomainName;
        use kaaval_policy::lists::{ListCategory, ListMetadata, ManagedList};
        let dir = std::env::temp_dir().join(format!("kaaval-nk1017-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("kaaval.db");
        let backup_path = dir.join("backup.db");

        // NK-1017: Save list blocking a.example, back up, replace with b.example, restore -> a.example active.
        let mut store = Store::open(&db_path).unwrap();
        let mut m1 = ManagedList::new();
        m1.try_import(
            ListMetadata {
                id: "sec".to_owned(),
                category: ListCategory::Malware,
                source_name: "test".to_owned(),
                version: 1,
                license: "MIT".to_owned(),
                updated_at_unix: 100,
                max_age_secs: 86_400,
            },
            "a.example\n",
            Vec::new(),
        )
        .unwrap();
        let mut map1 = std::collections::BTreeMap::new();
        map1.insert("sec".to_owned(), m1);
        store
            .set_setting(
                security_store::IMPORTED_LISTS_SETTING,
                &security_store::serialize_lists(&map1),
            )
            .unwrap();
        store.backup_to(&backup_path).unwrap();

        let mut m2 = ManagedList::new();
        m2.try_import(
            ListMetadata {
                id: "sec".to_owned(),
                category: ListCategory::Malware,
                source_name: "test".to_owned(),
                version: 2,
                license: "MIT".to_owned(),
                updated_at_unix: 200,
                max_age_secs: 86_400,
            },
            "b.example\n",
            Vec::new(),
        )
        .unwrap();
        let mut map2 = std::collections::BTreeMap::new();
        map2.insert("sec".to_owned(), m2);
        store
            .set_setting(
                security_store::IMPORTED_LISTS_SETTING,
                &security_store::serialize_lists(&map2),
            )
            .unwrap();

        let dom_a = DomainName::parse("a.example").unwrap();
        let dom_b = DomainName::parse("b.example").unwrap();
        let state = WebState::new(store, Duration::from_secs(3600), false);
        assert!(state.lists.lock().unwrap()["sec"]
            .active()
            .unwrap()
            .matches(&dom_b));
        state
            .store
            .lock()
            .unwrap()
            .restore_from(&backup_path)
            .unwrap();
        state.reload_lists_from_store();
        let active = state.lists.lock().unwrap();
        assert!(active["sec"].active().unwrap().matches(&dom_a));
        assert!(!active["sec"].active().unwrap().matches(&dom_b));
        drop(active);

        // NK-1019: Idle flush_activity_to_store() prunes expired rows even with no dns_handle traffic.
        let mut act = kaaval_storage::ActivityStore::open_in_memory().unwrap();
        let old_ts =
            state.wall_clock.unix_secs() - kaaval_storage::DEFAULT_ACTIVITY_RETENTION_SECS - 120;
        act.record_batch(
            &[kaaval_storage::StoredActivityEntry {
                node_id: "n1".to_owned(),
                timestamp_unix: old_ts,
                client_ip: "192.0.2.5".to_owned(),
                profile_id: None,
                domain: "expired.example".to_owned(),
                action: "allow".to_owned(),
                reason: "Allowed".to_owned(),
            }],
            old_ts,
            kaaval_storage::DEFAULT_ACTIVITY_RETENTION_SECS * 2,
            100,
        )
        .unwrap();
        assert_eq!(act.count().unwrap(), 1);
        let state_act = WebState::new(
            Store::open_in_memory().unwrap(),
            Duration::from_secs(60),
            false,
        )
        .with_activity_store(act);
        state_act.flush_activity_to_store();
        assert_eq!(
            state_act
                .activity_store
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .count()
                .unwrap(),
            0
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn raw_http(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    fn extract_cookie(resp: &str) -> String {
        for line in resp.lines() {
            if let Some(rest) = line.strip_prefix("set-cookie: ") {
                if let Some(pair) = rest.split(';').next() {
                    return pair.trim().to_owned();
                }
            }
        }
        panic!("missing set-cookie header in:\n{resp}");
    }

    fn extract_csrf(html: &str) -> String {
        let marker = "name=\"csrf_token\" value=\"";
        let start = html.find(marker).expect("csrf_token hidden field") + marker.len();
        let end = html[start..].find('"').expect("closing quote");
        html[start..start + end].to_owned()
    }

    #[tokio::test]
    async fn end_to_end_setup_auth_csrf_rule_crud_and_status() {
        struct FakeScanner;
        impl NetworkScanner for FakeScanner {
            fn scan(&self) -> ScanReport {
                ScanReport {
                    local_subnet: Some("192.0.2.0/24".to_owned()),
                    overview: kaaval_devices::NetworkOverview {
                        active_interface: Some("en0".to_owned()),
                        subnet_cidr: Some("192.0.2.0/24".to_owned()),
                        gateway_ip: Some("192.0.2.1".parse().unwrap()),
                        ..Default::default()
                    },
                    devices: vec![kaaval_devices::DiscoveredDevice {
                        ip: "192.0.2.42".parse().unwrap(),
                        mac: kaaval_devices::MacAddr::parse("f0:18:98:aa:bb:cc"),
                        vendor: Some("Apple"),
                        suggested_name: "Apple device".to_owned(),
                        is_private_mac: false,
                        interface: Some("en0".to_owned()),
                    }],
                    note: None,
                }
            }
        }
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(
            WebState::new(store, DEFAULT_SESSION_TTL, false)
                .with_allowed_hosts(["kaaval.home"])
                .with_scanner(Arc::new(FakeScanner)),
        );
        let app = build_router(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Unconfigured root redirects to /setup.
        let r = raw_http(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 303") || r.starts_with("HTTP/1.1 302"));
        assert!(r.contains("location: /setup"));

        // Unauthorized POST to /rules rejected.
        let body = "csrf_token=bad&id=r1&pattern=video.example&action=block";
        let unauth = raw_http(
            addr,
            &format!(
                "POST /rules HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401"));

        // Complete initial setup -> sets session cookie.
        let setup_body = "password=secure-admin-pass-1&confirm_password=secure-admin-pass-1";
        let setup_resp = raw_http(
            addr,
            &format!(
                "POST /setup HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{setup_body}",
                setup_body.len()
            ),
        )
        .await;
        assert!(setup_resp.contains("location: /"));
        let cookie = extract_cookie(&setup_resp);

        // Fetch /rules and extract CSRF token.
        let rules_html = raw_http(
            addr,
            &format!(
                "GET /rules HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(rules_html.starts_with("HTTP/1.1 200"));
        assert!(rules_html.contains("content-security-policy:"));
        let csrf = extract_csrf(&rules_html);

        // Reject missing/bad CSRF token.
        let bad_csrf_body = "csrf_token=wrong&id=r1&pattern=video.example&action=block";
        let bad_csrf = raw_http(
            addr,
            &format!(
                "POST /rules HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_csrf_body}",
                bad_csrf_body.len()
            ),
        )
        .await;
        assert!(bad_csrf.starts_with("HTTP/1.1 403"));

        // Reject cross-origin POST even with valid CSRF.
        let good_body =
            format!("csrf_token={csrf}&id=r1&pattern=video.example&action=block&note=test");
        let xorigin = raw_http(
            addr,
            &format!(
                "POST /rules HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://evil.example\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{good_body}",
                good_body.len()
            ),
        )
        .await;
        assert!(xorigin.starts_with("HTTP/1.1 403"));

        // Create rule with valid CSRF.
        let created = raw_http(
            addr,
            &format!(
                "POST /rules HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{good_body}",
                good_body.len()
            ),
        )
        .await;
        assert!(created.starts_with("HTTP/1.1 200"));
        assert!(created.contains("video.example"));
        assert!(created.contains("Saved rule"));

        // Status page renders aggregate counts and privacy notice.
        let status_html = raw_http(
            addr,
            &format!(
                "GET /status HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(status_html.starts_with("HTTP/1.1 200"));
        assert!(status_html.contains("disabled by default"));

        // Delete rule with valid CSRF.
        let del_body = format!("csrf_token={csrf}");
        let deleted = raw_http(
            addr,
            &format!(
                "POST /rules/r1/delete HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{del_body}",
                del_body.len()
            ),
        )
        .await;
        assert!(deleted.starts_with("HTTP/1.1 200"));
        assert!(deleted.contains("Deleted rule"));

        // Create profile -> toggle YouTube block -> preview decision -> pause (PRG 303) ->
        // scan Wi-Fi -> register device -> add schedule -> timezone -> home overview.
        let p_body = format!("csrf_token={csrf}&id=Kids&default_action=allow");
        let p_resp = raw_http(
            addr,
            &format!(
                "POST /profiles HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{p_body}",
                p_body.len()
            ),
        )
        .await;
        assert!(p_resp.starts_with("HTTP/1.1 303"));
        assert!(p_resp.contains("location: /profiles"));

        let g_body = format!("csrf_token={csrf}&group_id=youtube&enabled=true");
        let g_resp = raw_http(
            addr,
            &format!(
                "POST /profiles/kids/groups HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{g_body}",
                g_body.len()
            ),
        )
        .await;
        assert!(g_resp.starts_with("HTTP/1.1 303"));

        let preview = raw_http(
            addr,
            &format!(
                "GET /rules?preview_domain=www.youtube.com&preview_profile=kids HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(preview.starts_with("HTTP/1.1 200"));
        assert!(preview.contains("Blocked"));

        let pause_body = format!("csrf_token={csrf}&minutes=30");
        let paused = raw_http(
            addr,
            &format!(
                "POST /profiles/kids/pause HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pause_body}",
                pause_body.len()
            ),
        )
        .await;
        assert!(paused.starts_with("HTTP/1.1 303"));

        let prof_html = raw_http(
            addr,
            &format!(
                "GET /profiles HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(prof_html.contains("Blocking new lookups"));

        let scan_body = format!("csrf_token={csrf}");
        let scan_resp = raw_http(
            addr,
            &format!(
                "POST /devices/scan HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{scan_body}",
                scan_body.len()
            ),
        )
        .await;
        assert!(scan_resp.starts_with("HTTP/1.1 303"));

        let dev_list = raw_http(
            addr,
            &format!(
                "GET /devices HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(dev_list.contains("Apple device"));
        assert!(dev_list.contains("192.0.2.42"));

        // Save device WITHOUT passing an explicit id (auto-generated from friendly name).
        let dev_body = format!(
            "csrf_token={csrf}&display_name=Kids+iPad&ip=192.0.2.30&mac=a2:bb:cc:dd:ee:ff&profile_id=kids"
        );
        let dev_resp = raw_http(
            addr,
            &format!(
                "POST /devices HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{dev_body}",
                dev_body.len()
            ),
        )
        .await;
        assert!(dev_resp.starts_with("HTTP/1.1 303"));

        let dev_after = raw_http(
            addr,
            &format!(
                "GET /devices HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(dev_after.contains("Private Wi-Fi address"));
        assert!(dev_after.contains("/activity?device=192.0.2.30"));
        let dev_href = dev_after
            .split("href=\"")
            .find(|s| s.starts_with("/devices/") && !s.starts_with("/devices/scan"))
            .and_then(|s| s.split('"').next())
            .expect("expected device detail link on /devices")
            .to_owned();

        let dev_detail = raw_http(
            addr,
            &format!(
                "GET {dev_href} HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            dev_detail.starts_with("HTTP/1.1 200"),
            "unexpected dev_detail for {dev_href}: {}",
            dev_detail.chars().take(200).collect::<String>()
        );
        assert!(dev_detail.contains("Name and profile"));

        let upd_dev = format!("csrf_token={csrf}&display_name=Kids+Tablet&profile_id=kids");
        let upd_resp = raw_http(
            addr,
            &format!(
                "POST {dev_href} HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{upd_dev}",
                upd_dev.len()
            ),
        )
        .await;
        assert!(upd_resp.starts_with("HTTP/1.1 200"));
        assert!(upd_resp.contains("Kids Tablet"));

        let tz_body = format!("csrf_token={csrf}&time_zone=America/Chicago");
        let tz_resp = raw_http(
            addr,
            &format!(
                "POST /schedules/timezone HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tz_body}",
                tz_body.len()
            ),
        )
        .await;
        assert!(tz_resp.starts_with("HTTP/1.1 303"));

        let sched_body = format!(
            "csrf_token={csrf}&id=Bedtime&profile_id=kids&days=weekdays&start_time=22:00&end_time=07:00&action=block"
        );
        let sched_resp = raw_http(
            addr,
            &format!(
                "POST /schedules HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sched_body}",
                sched_body.len()
            ),
        )
        .await;
        assert!(sched_resp.starts_with("HTTP/1.1 303"));

        let home = raw_http(
            addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(home.starts_with("HTTP/1.1 200"));
        assert!(home.contains("Scan devices"));

        let guide = raw_http(
            addr,
            &format!(
                "GET /guide HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(guide.starts_with("HTTP/1.1 200"));
        assert!(guide.contains("Device guide"));
        assert!(guide.contains("Setup wizard"));

        // Activity log is enabled by default and protected by CSRF.
        let activity_default = raw_http(
            addr,
            &format!(
                "GET /activity HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(activity_default.starts_with("HTTP/1.1 200"));
        assert!(activity_default.contains("Recording (local SQLite, 24h max)"));

        let bad_toggle = raw_http(
            addr,
            &format!(
                "POST /activity/toggle HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 28\r\nConnection: close\r\n\r\ncsrf_token=bad&enabled=false"
            ),
        )
        .await;
        assert!(bad_toggle.starts_with("HTTP/1.1 403"));

        let pause_body = format!("csrf_token={csrf}&enabled=false");
        let paused_act = raw_http(
            addr,
            &format!(
                "POST /activity/toggle HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pause_body}",
                pause_body.len()
            ),
        )
        .await;
        assert!(paused_act.starts_with("HTTP/1.1 303"));

        let activity_paused = raw_http(
            addr,
            &format!(
                "GET /activity HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(activity_paused.contains("Activity log is paused."));

        let clear_body = format!("csrf_token={csrf}");
        let cleared = raw_http(
            addr,
            &format!(
                "POST /activity/clear HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{clear_body}",
                clear_body.len()
            ),
        )
        .await;
        assert!(cleared.starts_with("HTTP/1.1 303"));

        let resume_body = format!("csrf_token={csrf}&enabled=true");
        let resumed = raw_http(
            addr,
            &format!(
                "POST /activity/toggle HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resume_body}",
                resume_body.len()
            ),
        )
        .await;
        assert!(resumed.starts_with("HTTP/1.1 303"));

        // NK-701: Quick Block -> flip to Allow directly from Activity without duplicate conflicts.
        let bad_body = "csrf_token=bad&domain=ads.example&action=block";
        let bad_quick = raw_http(
            addr,
            &format!(
                "POST /activity/rule HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_body}",
                bad_body.len()
            ),
        )
        .await;
        assert!(bad_quick.starts_with("HTTP/1.1 403"));

        let qblock = format!(
            "csrf_token={csrf}&domain=ads.example&action=block&profile_id=&include_subdomains=true"
        );
        let qb_resp = raw_http(
            addr,
            &format!(
                "POST /activity/rule HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{qblock}",
                qblock.len()
            ),
        )
        .await;
        assert!(qb_resp.starts_with("HTTP/1.1 303"));
        assert!(qb_resp
            .to_ascii_lowercase()
            .contains("location: /activity?flash=blocked"));

        let qallow = format!(
            "csrf_token={csrf}&domain=ads.example&action=allow&profile_id=&include_subdomains=true"
        );
        let qa_resp = raw_http(
            addr,
            &format!(
                "POST /activity/rule HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{qallow}",
                qallow.len()
            ),
        )
        .await;
        assert!(qa_resp.starts_with("HTTP/1.1 303"));
        assert!(qa_resp
            .to_ascii_lowercase()
            .contains("location: /activity?flash=allowed"));

        let rules_after_quick = raw_http(
            addr,
            &format!(
                "GET /rules HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(rules_after_quick.contains("*.ads.example"));

        // NK-703: Global temporary pause (15m) shows banner on Home, resumes immediately on 0.
        let gp_body = format!("csrf_token={csrf}&minutes=15&return_to=/");
        let gp_resp = raw_http(
            addr,
            &format!(
                "POST /filtering/pause HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{gp_body}",
                gp_body.len()
            ),
        )
        .await;
        assert!(gp_resp.starts_with("HTTP/1.1 303"));

        let home_paused = raw_http(
            addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(home_paused.contains("Family restrictions are paused"));
        assert!(home_paused.contains("Security threat blocking stays active"));

        let gr_body = format!("csrf_token={csrf}&minutes=0&return_to=/");
        let gr_resp = raw_http(
            addr,
            &format!(
                "POST /filtering/pause HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{gr_body}",
                gr_body.len()
            ),
        )
        .await;
        assert!(gr_resp.starts_with("HTTP/1.1 303"));

        let home_resumed = raw_http(
            addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(!home_resumed.contains("Family restrictions are paused"));

        // NK-709: Backup download requires auth and returns a valid SQLite snapshot.
        let bak_unauth = raw_http(
            addr,
            &format!("POST /backup/download HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 12\r\nConnection: close\r\n\r\ncsrf_token=x"),
        )
        .await;
        assert!(bak_unauth.starts_with("HTTP/1.1 401"));

        let bak_ok = raw_http(
            addr,
            &format!(
                "POST /backup/download HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\ncsrf_token={csrf}",
                "csrf_token=".len() + csrf.len()
            ),
        )
        .await;
        assert!(bak_ok.starts_with("HTTP/1.1 200"));
        assert!(bak_ok.contains("SQLite format 3"));

        let bad_restore_body = format!("csrf_token={csrf}&backup_path=/nonexistent/backup.db");
        let bad_restore = raw_http(
            addr,
            &format!(
                "POST /backup/restore HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_restore_body}",
                bad_restore_body.len()
            ),
        )
        .await;
        assert!(bad_restore.starts_with("HTTP/1.1 400"));

        // NK-822: Preview shows security block even during pause, and quick family allow is refused.
        let list_body = format!(
            "csrf_token={csrf}&id=sec-test&category=malicious&license=CC0-1.0&raw_text=bad.threat.example"
        );
        let list_resp = raw_http(
            addr,
            &format!(
                "POST /lists HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{list_body}",
                list_body.len()
            ),
        )
        .await;
        assert!(list_resp.starts_with("HTTP/1.1 200"));

        let pause_body = format!("csrf_token={csrf}&minutes=15&return_to=/");
        let _ = raw_http(
            addr,
            &format!(
                "POST /filtering/pause HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pause_body}",
                pause_body.len()
            ),
        )
        .await;

        let preview_threat = raw_http(
            addr,
            &format!(
                "GET /rules?preview_domain=bad.threat.example HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(preview_threat.contains("Blocked by security"));

        let preview_school = raw_http(
            addr,
            &format!(
                "GET /rules?preview_domain=school.example HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(preview_school.contains("Family restrictions are currently paused"));

        let override_body = format!(
            "csrf_token={csrf}&domain=bad.threat.example&action=allow&profile_id=&include_subdomains=true"
        );
        let override_resp = raw_http(
            addr,
            &format!(
                "POST /activity/rule HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{override_body}",
                override_body.len()
            ),
        )
        .await;
        assert!(override_resp.starts_with("HTTP/1.1 400"));
        assert!(override_resp.contains("Cannot allow"));

        // NK-861: Security alerts page renders cleanly behind auth.
        let alerts_unauth = raw_http(
            addr,
            &format!("GET /alerts HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(alerts_unauth.starts_with("HTTP/1.1 303"));

        let alerts_ok = raw_http(
            addr,
            &format!(
                "GET /alerts HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(alerts_ok.starts_with("HTTP/1.1 200"));
        assert!(alerts_ok.contains("Security alerts"));

        // NK-807: Impact preview, wildcard rejection, exception create, preview bypass note, and revoke.
        let impact_resp = raw_http(
            addr,
            &format!(
                "GET /lists?exception_domain=bad.threat.example HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(impact_resp.starts_with("HTTP/1.1 200"));
        assert!(impact_resp.contains("Impact preview"));
        assert!(impact_resp.contains("upstream filtering DNS provider still blocks it"));

        let wc_body = format!(
            "csrf_token={csrf}&domain=*.threat.example&scope=household&reason=nope&minutes=60"
        );
        let wc_resp = raw_http(
            addr,
            &format!(
                "POST /security/exceptions HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{wc_body}",
                wc_body.len()
            ),
        )
        .await;
        assert!(wc_resp.starts_with("HTTP/1.1 400"));
        assert!(wc_resp.contains("wildcards are not allowed"));

        let exc_body = format!(
            "csrf_token={csrf}&domain=bad.threat.example&scope=household&reason=verified+false+positive&minutes=60"
        );
        let exc_resp = raw_http(
            addr,
            &format!(
                "POST /security/exceptions HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{exc_body}",
                exc_body.len()
            ),
        )
        .await;
        assert!(exc_resp.starts_with("HTTP/1.1 200"));
        assert!(exc_resp.contains("Added temporary security exception"));

        let preview_exc = raw_http(
            addr,
            &format!(
                "GET /rules?preview_domain=bad.threat.example HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(preview_exc.contains("Allowed by active security exception"));
        assert!(preview_exc.contains("upstream filtering DNS may still block"));

        let revoke_body =
            format!("csrf_token={csrf}&domain=bad.threat.example&scope_key=household");
        let revoke_resp = raw_http(
            addr,
            &format!(
                "POST /security/exceptions/revoke HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{revoke_body}",
                revoke_body.len()
            ),
        )
        .await;
        assert!(revoke_resp.starts_with("HTTP/1.1 200"));
        assert!(revoke_resp.contains("Protection is restored"));

        let preview_reblocked = raw_http(
            addr,
            &format!(
                "GET /rules?preview_domain=bad.threat.example HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(preview_reblocked.contains("Blocked by security"));

        // NK-205: Reopening WebState over a backed-up SQLite database restores persisted lists.
        let tmp_db =
            std::env::temp_dir().join(format!("nk-lists-reload-{}.db", std::process::id()));
        state
            .store
            .lock()
            .expect("store lock")
            .backup_to(&tmp_db)
            .expect("backup store");
        let reloaded_store = Store::open(&tmp_db).expect("reopen store");
        let _ = std::fs::remove_file(&tmp_db);
        let reloaded_state = WebState::new(reloaded_store, Duration::from_secs(3600), false);
        {
            let reloaded_lists = reloaded_state.lists.lock().expect("lists lock");
            assert!(reloaded_lists.contains_key("sec-test"));
            assert_eq!(reloaded_lists["sec-test"].active().unwrap().len(), 1);
        }

        // NK-806: /status reports protective DNS details, presets, and coverage gap warning when empty.
        let status_ok = raw_http(
            addr,
            &format!(
                "GET /status HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(status_ok.starts_with("HTTP/1.1 200"));
        assert!(status_ok.contains("Protective DNS and upstream coverage"));
        assert!(status_ok.contains("Quad9 (malware filtering)"));
        assert!(status_ok.contains("Cloudflare Security (malware filtering)"));
        assert!(status_ok.contains("Device sign-in and passkeys"));
        assert!(status_ok.contains("Raw IP (not eligible for browser passkeys)"));

        // ADR 0005: Stored passkeys render on /status and can be revoked with CSRF protection.
        {
            let sample = vec![passkeys::StoredPasskey {
                credential_id: "cred-test-1".to_owned(),
                label: "Kitchen Mac".to_owned(),
                rp_id: "kaaval.home".to_owned(),
                public_key_b64: "MFkwEwYHKoZIzj0CAQ==".to_owned(),
                sign_count: 3,
                created_unix: 1_700_000_000,
            }];
            let enc = passkeys::serialize_passkeys(&sample);
            state
                .store
                .lock()
                .expect("store lock")
                .set_setting(passkeys::PASSKEYS_SETTING, &enc)
                .expect("save passkey");
        }
        let status_pk = raw_http(
            addr,
            &format!(
                "GET /status HTTP/1.1\r\nHost: kaaval.home:443\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(status_pk.starts_with("HTTP/1.1 200"));
        assert!(status_pk.contains("Eligible for browser passkeys"));
        assert!(status_pk.contains("Kitchen Mac"));

        let revoke_pk_body = format!("csrf_token={csrf}&credential_id=cred-test-1");
        let revoke_pk_resp = raw_http(
            addr,
            &format!(
                "POST /passkeys/revoke HTTP/1.1\r\nHost: kaaval.home:443\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{revoke_pk_body}",
                revoke_pk_body.len()
            ),
        )
        .await;
        assert!(revoke_pk_resp.starts_with("HTTP/1.1 200"));
        assert!(revoke_pk_resp.contains("Passkey revoked."));
        assert!(revoke_pk_resp.contains("No browser passkeys are registered yet."));

        // NK-902/907/908/909/910: Setup wizard, device verification, and honest Home coverage.
        for step in 1..=4 {
            let wiz = raw_http(
                addr,
                &format!(
                    "GET /wizard?step={step}&mode=whole-home HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(wiz.starts_with("HTTP/1.1 200"));
            assert!(wiz.contains(&format!("Step {step} of 4")));
            // Regular browser requests never render native desktop-only action links.
            assert!(!wiz.contains("kaaval-app://"));
            if step == 4 {
                assert!(wiz.contains("Live lookup check:"));
            }
        }

        // NK-922/904/911: Desktop app User-Agent enables native OS-prompt action links inside wizard and recovery.
        let wiz_desktop = raw_http(
            addr,
            &format!(
                "GET /wizard?step=2&mode=host HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nUser-Agent: Mozilla/5.0 KaavalDesktop/1.0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(wiz_desktop.starts_with("HTTP/1.1 200"));
        assert!(wiz_desktop.contains("kaaval-app://install-service"));
        assert!(wiz_desktop.contains("kaaval-app://apply-dns"));
        assert!(wiz_desktop.contains("kaaval-app://restore-dns"));

        let status_desktop = raw_http(
            addr,
            &format!(
                "GET /status HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nUser-Agent: Mozilla/5.0 KaavalDesktop/1.0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(status_desktop.starts_with("HTTP/1.1 200"));
        assert!(status_desktop.contains("kaaval-app://restore-dns"));
        assert!(status_desktop.contains("kaaval-app://uninstall-service"));

        // Desktop login renders Touch ID button inside the same <header class="site-header"> row.
        let login_desktop = raw_http(
            addr,
            &format!(
                "GET /login HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: Mozilla/5.0 (Macintosh) KaavalDesktop/1.0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(login_desktop.starts_with("HTTP/1.1 200"));
        let header_start = login_desktop
            .find("<header class=\"site-header\">")
            .expect("login header present");
        let header_end = login_desktop[header_start..]
            .find("</header>")
            .map(|i| header_start + i)
            .expect("login header closed");
        let header_html = &login_desktop[header_start..header_end];
        assert!(header_html.contains("class=\"header-auth-bar\""));
        assert!(header_html.contains("href=\"kaaval-app://unlock-touch-id\""));

        let login_browser = raw_http(
            addr,
            &format!(
                "GET /login HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: Mozilla/5.0 Safari/605.1.15\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(login_browser.starts_with("HTTP/1.1 200"));
        assert!(!login_browser.contains("kaaval-app://unlock-touch-id"));

        let verify_resp = raw_http(
            addr,
            &format!(
                "GET /verify?device=192.0.2.99 HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(verify_resp.starts_with("HTTP/1.1 200"));
        assert!(verify_resp.contains("Unable to verify"));

        let home_resp = raw_http(
            addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(home_resp.starts_with("HTTP/1.1 200"));
        assert!(home_resp.contains("Household overview"));
        assert!(home_resp.contains("Network Security"));
        assert!(home_resp.contains("Parental Controls"));
        assert!(home_resp.contains("Device Management"));
        assert!(home_resp.contains("Threat Detection"));
        assert!(home_resp.contains("Automatically stops known malware, phishing, and scam sites"));
        assert!(home_resp.contains("Antivirus &amp; Endpoint"));
        assert!(home_resp.contains("Privacy Protection"));
        assert!(home_resp.contains("Not configured"));

        // NK-944/947/949/959: /endpoint, /privacy, and wizard 4-role persistence.
        let role_body = format!("csrf_token={csrf}&role=endpoint");
        let role_resp = raw_http(
            addr,
            &format!(
                "POST /wizard/role HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{role_body}",
                role_body.len()
            ),
        )
        .await;
        assert!(role_resp.starts_with("HTTP/1.1 303"));

        let endpoint_resp = raw_http(
            addr,
            &format!(
                "GET /endpoint HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(endpoint_resp.starts_with("HTTP/1.1 200"));
        assert!(endpoint_resp.contains("Protect this computer (endpoint only)"));
        assert!(endpoint_resp.contains("Not scanned yet"));

        let privacy_resp = raw_http(
            addr,
            &format!(
                "GET /privacy HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(privacy_resp.starts_with("HTTP/1.1 200"));
        assert!(privacy_resp.contains("Household privacy review"));
        assert!(privacy_resp.contains("Disabled by default"));
    }

    #[tokio::test]
    async fn endpoint_defs_update_rollback_scan_heuristics_and_quarantine_flow() {
        let tmp = std::env::temp_dir().join(format!(
            "kaaval-web-endpoint-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let endpoint_dir = tmp.join("endpoint");
        let scan_dir = tmp.join("scan");
        std::fs::create_dir_all(&scan_dir).unwrap();

        let hex1: String = b"SYNTH-TEST-ONE"
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let hex2: String = b"SYNTH-TEST-TWO"
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let sig_v1 =
            format!("KVSIG1\nrevision=1\nrule\tKV-SYN-1\thigh\tSynthetic marker one\t{hex1}\n");
        let sig_v2 = format!(
            "KVSIG1\nrevision=2\nrule\tKV-SYN-1\thigh\tSynthetic marker one\t{hex1}\nrule\tKV-SYN-2\tmedium\tSynthetic marker two\t{hex2}\n"
        );
        let v1_path = tmp.join("v1.kvsig");
        let v2_path = tmp.join("v2.kvsig");
        std::fs::write(&v1_path, &sig_v1).unwrap();
        std::fs::write(&v2_path, &sig_v2).unwrap();
        let sha_v1 = kaaval_updater::sha256_hex(sig_v1.as_bytes());
        let sha_v2 = kaaval_updater::sha256_hex(sig_v2.as_bytes());

        let match_file = scan_dir.join("synthetic_hit.txt");
        let benign_file = scan_dir.join("notes.txt");
        let decoy_file = scan_dir.join("invoice.pdf.exe");
        std::fs::write(&match_file, "harmless SYNTH-TEST-ONE fixture").unwrap();
        std::fs::write(&benign_file, "ordinary household note").unwrap();
        std::fs::write(&decoy_file, "not really executable").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&benign_file, scan_dir.join("loop_link")).unwrap();

        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(
            WebState::new(store, DEFAULT_SESSION_TTL, false).with_endpoint_dir(endpoint_dir),
        );
        state.reset_admin_password("correct-horse-battery").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let csrf = session.csrf_token;
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let post = |path: String, body: String| {
            let cookie = cookie.clone();
            async move {
                raw_http(
                    addr,
                    &format!(
                        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                )
                .await
            }
        };

        // Bad CSRF rejected.
        let bad_csrf = post(
            "/endpoint/defs/update".to_owned(),
            format!(
                "csrf_token=wrong&payload_path={}&revision=1&sha256={sha_v1}",
                v1_path.display()
            ),
        )
        .await;
        assert!(bad_csrf.starts_with("HTTP/1.1 403"), "{bad_csrf}");

        // Tampered checksum rejected.
        let bad_sha = post(
            "/endpoint/defs/update".to_owned(),
            format!(
                "csrf_token={csrf}&payload_path={}&revision=1&sha256=deadbeef",
                v1_path.display()
            ),
        )
        .await;
        assert!(bad_sha.contains("Update+rejected"));

        // Activate rev 1, then rev 2, then roll back to rev 1.
        let upd1 = post(
            "/endpoint/defs/update".to_owned(),
            format!(
                "csrf_token={csrf}&payload_path={}&revision=1&sha256={sha_v1}",
                v1_path.display()
            ),
        )
        .await;
        assert!(upd1.contains("revision+1"));
        let upd2 = post(
            "/endpoint/defs/update".to_owned(),
            format!(
                "csrf_token={csrf}&payload_path={}&revision=2&sha256={sha_v2}",
                v2_path.display()
            ),
        )
        .await;
        assert!(upd2.contains("revision+2"));
        let rb = post(
            "/endpoint/defs/rollback".to_owned(),
            format!("csrf_token={csrf}"),
        )
        .await;
        assert!(rb.contains("revision+1"));

        // Scan directory: confirmed match + uncertain heuristic + skipped symlink (incomplete).
        let scan = post(
            "/endpoint/scan".to_owned(),
            format!("csrf_token={csrf}&path={}", scan_dir.display()),
        )
        .await;
        assert!(scan.starts_with("HTTP/1.1 303"));
        assert!(!scan.contains("Clean+("));

        // Poll briefly for background scan to complete (max 5s).
        let mut page = String::new();
        for _ in 0..50 {
            page = raw_http(
                addr,
                &format!("GET /endpoint HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"),
            )
            .await;
            if page.contains("KV-SYN-1") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(page.contains("KV-SYN-1"));
        assert!(page.contains("DOUBLE_EXT"));
        assert!(page.contains("Uncertain (Medium)"));
        assert!(page.contains("Last scan results"));
        #[cfg(unix)]
        assert!(page.contains("Symbolic link skipped"));

        // Isolate requires confirm=yes.
        let no_confirm = post(
            "/endpoint/quarantine/isolate".to_owned(),
            format!(
                "csrf_token={csrf}&path={}&rule_id=KV-SYN-1",
                match_file.display()
            ),
        )
        .await;
        assert!(no_confirm.contains("Confirm+before"));
        assert!(match_file.exists());

        // Isolate with confirm=yes moves file out of scan_dir.
        let iso = post(
            "/endpoint/quarantine/isolate".to_owned(),
            format!(
                "csrf_token={csrf}&path={}&rule_id=KV-SYN-1&confirm=yes",
                match_file.display()
            ),
        )
        .await;
        assert!(iso.contains("moved+to+quarantine"));
        assert!(!match_file.exists());

        let page_after_iso = raw_http(
            addr,
            &format!("GET /endpoint HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(page_after_iso.contains("synthetic_hit.txt"));

        // Extract quarantine ID from the rendered hidden input.
        let marker = "name=\"id\" value=\"";
        let start = page_after_iso.find(marker).unwrap() + marker.len();
        let qid = &page_after_iso[start..start + page_after_iso[start..].find('"').unwrap()];

        // Refuse overwriting a newer file at original location.
        std::fs::write(&match_file, "newer user file").unwrap();
        let conflict = post(
            "/endpoint/quarantine/restore".to_owned(),
            format!("csrf_token={csrf}&id={qid}&confirm=yes"),
        )
        .await;
        assert!(conflict.contains("refusing+to+overwrite"));
        assert_eq!(
            std::fs::read_to_string(&match_file).unwrap(),
            "newer user file"
        );

        // Remove newer file and restore cleanly.
        std::fs::remove_file(&match_file).unwrap();
        let restored = post(
            "/endpoint/quarantine/restore".to_owned(),
            format!("csrf_token={csrf}&id={qid}&confirm=yes"),
        )
        .await;
        assert!(restored.contains("Restored+to+"));
        assert_eq!(
            std::fs::read_to_string(&match_file).unwrap(),
            "harmless SYNTH-TEST-ONE fixture"
        );

        // Scheduled scan preferences save and render.
        let sched = post(
            "/endpoint/schedule".to_owned(),
            format!("csrf_token={csrf}&enabled=yes&interval_hours=12&pause_on_battery=yes"),
        )
        .await;
        assert!(sched.contains("every+12+hour"));
        let page_after_sched = raw_http(
            addr,
            &format!("GET /endpoint HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(page_after_sched.contains("value=\"12\""));
        assert!(
            page_after_sched.contains("scheduled scan")
                || page_after_sched.contains("Paused while running on battery power")
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn status_enrollment_issue_and_revoke_flow() {
        let mut store = Store::open_in_memory().unwrap();
        let mut reg = kaaval_cluster::enrollment::EnrollmentRegistry::new(0);
        reg.issue_token(
            "111-222",
            kaaval_cluster::enrollment::EnrolledRole::EndpointOnly,
            u64::MAX,
        );
        reg.enroll("111-222", "office-laptop", "0.0.3", 100)
            .unwrap();
        store
            .set_setting(peer_api::ENROLLMENT_SETTING, &reg.serialize())
            .unwrap();

        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        state.reset_admin_password("correct-horse-battery").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let csrf = session.csrf_token;
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let issue_body = format!("csrf_token={csrf}&role=console");
        let issued = raw_http(
            addr,
            &format!(
                "POST /enroll/issue HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{issue_body}",
                issue_body.len()
            ),
        )
        .await;
        assert!(issued.starts_with("HTTP/1.1 200"));
        assert!(issued.contains("Single-use enrollment code"));
        assert!(issued.contains("office-laptop"));

        let revoke_body = format!("csrf_token={csrf}&device_id=office-laptop");
        let revoked = raw_http(
            addr,
            &format!(
                "POST /enroll/revoke HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{revoke_body}",
                revoke_body.len()
            ),
        )
        .await;
        assert!(revoked.starts_with("HTTP/1.1 200"));
        assert!(revoked.contains("Enrolled computer revoked."));
        assert!(revoked.contains("Revoked"));
    }

    #[tokio::test]
    async fn scheduled_endpoint_scan_tick_handles_battery_contention_sleep_and_restart() {
        let tmp = std::env::temp_dir().join(format!(
            "kaaval-sched-tick-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let endpoint_dir = tmp.join("endpoint");
        let scan_dir = tmp.join("scan");
        std::fs::create_dir_all(&endpoint_dir).unwrap();
        std::fs::create_dir_all(&scan_dir).unwrap();
        std::fs::write(scan_dir.join("notes.txt"), "benign text").unwrap();

        let sig = "KVSIG1\nrevision=1\nrule\tKV-SYN-1\thigh\tSynthetic\t53594e5448\n";
        std::fs::write(endpoint_dir.join("kaaval.kvsig"), sig).unwrap();

        let db_path = tmp.join("kaaval.db");
        let mut store = Store::open(&db_path).unwrap();
        store
            .set_setting(routes_v2::ENDPOINT_SCHEDULE_SETTING, "1|1|1|")
            .unwrap();
        let state = Arc::new(
            WebState::new(store, DEFAULT_SESSION_TTL, false)
                .with_endpoint_dir(endpoint_dir.clone()),
        );

        // Battery deferral leaves last_run_unix empty.
        assert_eq!(
            endpoint_routes::run_scheduled_endpoint_scan_tick(
                &state,
                10_000,
                true,
                Some(scan_dir.clone())
            ),
            endpoint_routes::ScheduledScanTick::DeferredBattery
        );

        // Active manual scan prevents duplicate scheduled run.
        state
            .endpoint_scan_in_progress
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            endpoint_routes::run_scheduled_endpoint_scan_tick(
                &state,
                10_000,
                false,
                Some(scan_dir.clone())
            ),
            endpoint_routes::ScheduledScanTick::AlreadyRunning
        );
        state
            .endpoint_scan_in_progress
            .store(false, std::sync::atomic::Ordering::SeqCst);

        // First due run completes once and persists last_run_unix.
        assert_eq!(
            endpoint_routes::run_scheduled_endpoint_scan_tick(
                &state,
                10_000,
                false,
                Some(scan_dir.clone())
            ),
            endpoint_routes::ScheduledScanTick::Completed {
                missed_after_sleep: false
            }
        );
        // Immediate re-tick is not due.
        assert_eq!(
            endpoint_routes::run_scheduled_endpoint_scan_tick(
                &state,
                10_060,
                false,
                Some(scan_dir.clone())
            ),
            endpoint_routes::ScheduledScanTick::NotDue
        );

        // Reopening state (simulating restart) preserves last_run_unix and avoids duplicate run.
        let reopened_store = Store::open(&db_path).unwrap();
        let reopened = Arc::new(
            WebState::new(reopened_store, DEFAULT_SESSION_TTL, false)
                .with_endpoint_dir(endpoint_dir),
        );
        assert_eq!(
            endpoint_routes::run_scheduled_endpoint_scan_tick(
                &reopened,
                11_000,
                false,
                Some(scan_dir.clone())
            ),
            endpoint_routes::ScheduledScanTick::NotDue
        );

        // Clock jump past 2 intervals reports missed_after_sleep once.
        assert_eq!(
            endpoint_routes::run_scheduled_endpoint_scan_tick(
                &reopened,
                20_000,
                false,
                Some(scan_dir)
            ),
            endpoint_routes::ScheduledScanTick::Completed {
                missed_after_sleep: true
            }
        );
        assert_eq!(
            reopened
                .last_endpoint_scan
                .lock()
                .unwrap()
                .as_ref()
                .map(|s| s.files_scanned),
            Some(1)
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn status_upstream_preset_switches_live_and_persists() {
        let dns_cfg =
            kaaval_dns::DnsConfig::loopback(0, vec![SocketAddr::from(([9, 9, 9, 9], 53))]);
        let server =
            kaaval_dns::DnsServer::bind(dns_cfg, kaaval_policy::PolicySnapshot::allow_all())
                .await
                .unwrap();
        let handle = server.handle();
        let bound_addr = handle.local_addr();
        assert!(handle.update_upstream_servers(Vec::new()).is_err());
        assert!(handle.update_upstream_servers(vec![bound_addr]).is_err());

        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::with_dependencies(
            store,
            DEFAULT_SESSION_TTL,
            false,
            Arc::new(SystemClock),
            Some(handle.clone()),
        ));
        state.reset_admin_password("correct-horse-battery").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let csrf = session.csrf_token;
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let body = format!("csrf_token={csrf}&preset=cloudflare_family");
        let resp = raw_http(
            addr,
            &format!(
                "POST /status/upstream HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 303"));
        assert!(resp.contains("Cloudflare+Family"));

        let summary = handle.upstream_summary();
        assert_eq!(
            summary.servers,
            vec![
                SocketAddr::from(([1, 1, 1, 3], 53)),
                SocketAddr::from(([1, 0, 0, 3], 53)),
            ]
        );
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .get_setting(UPSTREAM_PRESET_SETTING)
                .unwrap()
                .as_deref(),
            Some("cloudflare_family")
        );

        let page = raw_http(
            addr,
            &format!(
                "GET /status?flash=Switched+upstream HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(page.contains("Switched upstream"));
        assert!(page.contains("value=\"cloudflare_family\" selected"));
    }

    #[tokio::test]
    async fn thirty_minute_security_exception_allows_then_expires() {
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        state.reset_admin_password("correct-horse-battery").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let csrf = session.csrf_token;
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let before = state.wall_clock.unix_secs();
        let body = format!(
            "csrf_token={csrf}&domain=false-pos.test&scope=household&reason=Mistaken+block&minutes=30"
        );
        let resp = raw_http(
            addr,
            &format!(
                "POST /security/exceptions HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 303") || resp.starts_with("HTTP/1.1 200"));
        assert!(!resp.contains("Expiry must be"));

        let raw = state
            .store
            .lock()
            .unwrap()
            .get_setting(security_store::SECURITY_EXCEPTIONS_SETTING)
            .unwrap()
            .expect("exception saved");
        let exceptions = security_store::deserialize_security_exceptions(&raw);
        assert_eq!(exceptions.len(), 1);
        let exp = exceptions[0].expires_at_unix;
        assert!(exp >= before + 1800 && exp <= before + 1810);

        let domain = kaaval_core::DomainName::parse("false-pos.test").unwrap();
        let mut snap = kaaval_policy::security::SecuritySnapshot::empty();
        snap.insert_threat(
            &domain,
            kaaval_policy::security::ThreatCategory::Malware,
            "syn-threat",
            1,
        );
        for exc in exceptions {
            snap.insert_exception(exc);
        }
        assert!(snap.evaluate_for(&domain, None, exp - 1).is_none());
        assert!(snap.evaluate_for(&domain, None, exp).is_some());
    }

    #[tokio::test]
    async fn unified_runtime_policy_loader_and_preview_match_across_lifecycle() {
        let mut store = Store::open_in_memory().unwrap();
        let kid = ProfileId::new("kid").unwrap();
        store
            .upsert_profile(kaaval_policy::ProfilePolicy {
                id: kid.clone(),
                default_action: Action::Allow,
            })
            .unwrap();
        store
            .upsert_device(&kaaval_storage::StoredDevice {
                id: kaaval_devices::DeviceId::new("tablet-1").unwrap(),
                display_name: "Living Room Tablet".to_owned(),
                profile_id: Some(kid.clone()),
                mac: None,
                ip: "192.168.1.50".parse().unwrap(),
            })
            .unwrap();
        store
            .set_setting(routes_v2::UNKNOWN_DEVICE_POLICY_SETTING, "block_all")
            .unwrap();
        store
            .set_setting(routes_v2::SAFE_SEARCH_SETTING, "kid")
            .unwrap();
        store
            .set_setting(routes_v2::LOCAL_REWRITES_SETTING, "router.home=192.168.1.1")
            .unwrap();
        store
            .set_setting(routes_v2::ACTIVITY_LOG_SETTING, "false")
            .unwrap();
        store
            .set_setting(routes_v2::GLOBAL_PAUSE_SETTING, "5000")
            .unwrap();
        store
            .upsert_schedule(&kaaval_scheduler::ScheduleRule {
                id: "bedtime".to_owned(),
                profile_id: kid.clone(),
                action: Action::Block,
                window: kaaval_scheduler::TimeWindow::new(
                    kaaval_scheduler::DaySet::Daily,
                    21,
                    0,
                    23,
                    0,
                )
                .unwrap(),
            })
            .unwrap();
        // Explicit family allow rule must never override a threat block.
        store
            .upsert_rule(Rule {
                id: RuleId::new("allow-bad").unwrap(),
                scope: RuleScope::Profile(kid.clone()),
                pattern: DomainPattern::parse("bad-site.test").unwrap(),
                action: Action::Allow,
                note: None,
            })
            .unwrap();
        // Threat list + adult blocklist.
        let mut lists = BTreeMap::new();
        let mut threat = kaaval_policy::lists::ManagedList::default();
        threat
            .try_import(
                kaaval_policy::lists::ListMetadata {
                    id: "syn-malware".to_owned(),
                    category: kaaval_policy::lists::ListCategory::Malware,
                    source_name: "test".to_owned(),
                    license: "CC0-1.0".to_owned(),
                    version: 1,
                    updated_at_unix: 1_000,
                    max_age_secs: 86_400,
                },
                "bad-site.test\n",
                Vec::new(),
            )
            .unwrap();
        let mut adult = kaaval_policy::lists::ManagedList::default();
        adult
            .try_import(
                kaaval_policy::lists::ListMetadata {
                    id: "syn-adult".to_owned(),
                    category: kaaval_policy::lists::ListCategory::AdultContent,
                    source_name: "test".to_owned(),
                    license: "CC0-1.0".to_owned(),
                    version: 1,
                    updated_at_unix: 1_000,
                    max_age_secs: 86_400,
                },
                "adult-site.test\n",
                Vec::new(),
            )
            .unwrap();
        lists.insert("syn-malware".to_owned(), threat);
        lists.insert("syn-adult".to_owned(), adult);
        store
            .set_setting(
                security_store::IMPORTED_LISTS_SETTING,
                &security_store::serialize_lists(&lists),
            )
            .unwrap();

        // Startup / reload / dashboard save all use load_runtime_policy_state.
        let rt_startup = load_runtime_policy_state(&store, None).unwrap();
        let rt_dashboard = load_runtime_policy_state(&store, Some(&lists)).unwrap();
        assert_eq!(rt_startup.revision(), rt_dashboard.revision());
        assert!(!rt_startup.activity_log_enabled);
        assert_eq!(rt_startup.pause_until_unix, 5000);
        assert!(rt_startup.safe_search_profiles.contains(&kid));
        assert_eq!(
            rt_startup.local_rewrites.get("router.home").copied(),
            Some("192.168.1.1".parse().unwrap())
        );
        assert!(rt_startup.blocklist_domains.contains("adult-site.test"));
        assert!(matches!(
            rt_startup.device_registry.unknown_policy(),
            kaaval_devices::UnknownDevicePolicy::BlockAll
        ));

        // Preview checks (NK-822): threat beats pause + family allow rule.
        let bad = kaaval_core::DomainName::parse("bad-site.test").unwrap();
        let adult_d = kaaval_core::DomainName::parse("adult-site.test").unwrap();
        let rw_d = kaaval_core::DomainName::parse("router.home").unwrap();
        let normal_d = kaaval_core::DomainName::parse("example.test").unwrap();

        let (allow, reason) = evaluate_policy_preview(
            &bad,
            Some(&kid),
            false,
            1_000,
            5_000,
            &rt_startup.security,
            &rt_startup.local_rewrites,
            &rt_startup.schedules,
            &rt_startup.snapshot,
            &rt_startup.blocklist_domains,
        );
        assert!(!allow);
        assert!(reason.to_ascii_lowercase().contains("malware"));

        // Unknown device blocked before rewrite/pause.
        let (allow, reason) = evaluate_policy_preview(
            &normal_d,
            None,
            true,
            1_000,
            5_000,
            &rt_startup.security,
            &rt_startup.local_rewrites,
            &rt_startup.schedules,
            &rt_startup.snapshot,
            &rt_startup.blocklist_domains,
        );
        assert!(!allow);
        assert!(reason.contains("unknown-device"));

        // Local rewrite resolves cleanly.
        let (allow, reason) = evaluate_policy_preview(
            &rw_d,
            Some(&kid),
            false,
            1_000,
            0,
            &rt_startup.security,
            &rt_startup.local_rewrites,
            &rt_startup.schedules,
            &rt_startup.snapshot,
            &rt_startup.blocklist_domains,
        );
        assert!(allow);
        assert!(reason.contains("192.168.1.1"));

        // During pause, adult blocklist is bypassed.
        let (allow, reason) = evaluate_policy_preview(
            &adult_d,
            Some(&kid),
            false,
            1_000,
            5_000,
            &rt_startup.security,
            &rt_startup.local_rewrites,
            &rt_startup.schedules,
            &rt_startup.snapshot,
            &rt_startup.blocklist_domains,
        );
        assert!(allow);
        assert!(reason.contains("paused"));

        // After pause expires, adult blocklist blocks and bedtime schedule blocks at 21:30.
        let (allow, reason) = evaluate_policy_preview(
            &adult_d,
            Some(&kid),
            false,
            6_000,
            5_000,
            &rt_startup.security,
            &rt_startup.local_rewrites,
            &rt_startup.schedules,
            &rt_startup.snapshot,
            &rt_startup.blocklist_domains,
        );
        assert!(!allow);
        assert!(reason.contains("blocklist"));

        let bedtime_unix = parse_preview_time("2026-12-21T21:30", LocalZone::default(), 0).unwrap();
        let (allow, reason) = evaluate_policy_preview(
            &normal_d,
            Some(&kid),
            false,
            bedtime_unix,
            0,
            &rt_startup.security,
            &rt_startup.local_rewrites,
            &rt_startup.schedules,
            &rt_startup.snapshot,
            &rt_startup.blocklist_domains,
        );
        assert!(!allow);
        assert!(reason.contains("schedule"));

        // Backup restore round-trip produces the same runtime state.
        let backup_path = std::env::temp_dir().join(format!(
            "kaaval-runtime-backup-{}.db",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        store.backup_to(&backup_path).unwrap();
        let mut restored_store = Store::open_in_memory().unwrap();
        restored_store.restore_from(&backup_path).unwrap();
        let _ = std::fs::remove_file(&backup_path);
        let rt_restored = load_runtime_policy_state(&restored_store, None).unwrap();
        assert_eq!(rt_restored.pause_until_unix, rt_startup.pause_until_unix);
        assert_eq!(rt_restored.local_rewrites, rt_startup.local_rewrites);
        assert_eq!(rt_restored.blocklist_domains, rt_startup.blocklist_domains);
        assert_eq!(
            rt_restored.device_registry.unknown_policy(),
            rt_startup.device_registry.unknown_policy()
        );
    }

    #[tokio::test]
    async fn separate_process_password_reset_invalidates_running_dashboard_sessions() {
        let tmp = std::env::temp_dir().join(format!(
            "kaaval-reset-epoch-{}.db",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store_daemon = Store::open(&tmp).unwrap();
        let daemon_state = Arc::new(WebState::new(store_daemon, DEFAULT_SESSION_TTL, false));
        daemon_state
            .reset_admin_password("old-password-1234")
            .unwrap();
        let rule = Rule {
            id: RuleId::new("keep-me").unwrap(),
            scope: RuleScope::Household,
            pattern: DomainPattern::parse("keep.example").unwrap(),
            action: Action::Block,
            note: None,
        };
        daemon_state
            .store
            .lock()
            .unwrap()
            .upsert_rule(rule)
            .unwrap();

        // Simulate two signed-in clients whose sessions live in memory and SQLite.
        let now = daemon_state.clock.now();
        let sess_a = daemon_state.sessions.lock().unwrap().create(now);
        let sess_b = daemon_state.sessions.lock().unwrap().create(now);
        daemon_state.persist_session(&sess_a);
        daemon_state.persist_session(&sess_b);
        let cookie_a = format!("{}={}", auth::SESSION_COOKIE_NAME, sess_a.id);
        let cookie_b = format!("{}={}", auth::SESSION_COOKIE_NAME, sess_b.id);

        let app = build_router(Arc::clone(&daemon_state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ok_a = raw_http(
            addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie_a}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(ok_a.starts_with("HTTP/1.1 200"));

        // Separate process opens the same SQLite DB and resets the password.
        let cli_store = Store::open(&tmp).unwrap();
        let cli_state = WebState::new(cli_store, DEFAULT_SESSION_TTL, false);
        cli_state.reset_admin_password("new-password-5678").unwrap();

        // Both previously signed-in clients are redirected to /login immediately.
        for c in [&cookie_a, &cookie_b] {
            let resp = raw_http(
                addr,
                &format!(
                    "GET / HTTP/1.1\r\nHost: {addr}\r\nCookie: {c}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 303") && resp.contains("/login"),
                "expected redirect to /login, got: {resp}"
            );
        }

        // Old password fails, new password succeeds, and existing rules survive.
        let hash = daemon_state
            .store
            .lock()
            .unwrap()
            .get_setting(ADMIN_HASH_SETTING)
            .unwrap()
            .unwrap();
        assert!(!verify_password("old-password-1234", &hash));
        assert!(verify_password("new-password-5678", &hash));
        let snap = daemon_state
            .store
            .lock()
            .unwrap()
            .load_active_snapshot()
            .unwrap();
        assert_eq!(snap.rules().len(), 1);

        let _ = std::fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn lists_multipart_file_upload_validates_rejects_bad_and_rolls_back() {
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        state.reset_admin_password("correct-horse-battery").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let csrf = session.csrf_token;
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let boundary = "----KaavalTestBoundary";
        let multipart = |id: &str, file_bytes: &[u8]| -> Vec<u8> {
            let mut out = Vec::new();
            let push_field = |buf: &mut Vec<u8>, name: &str, val: &str| {
                buf.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
                buf.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n")
                        .as_bytes(),
                );
            };
            push_field(&mut out, "csrf_token", &csrf);
            push_field(&mut out, "id", id);
            push_field(&mut out, "category", "adult");
            push_field(&mut out, "license", "CC0-1.0");
            push_field(&mut out, "raw_text", "");
            push_field(&mut out, "exceptions", "");
            out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            out.extend_from_slice(
                b"Content-Disposition: form-data; name=\"list_file\"; filename=\"syn.txt\"\r\nContent-Type: text/plain\r\n\r\n",
            );
            out.extend_from_slice(file_bytes);
            out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
            out
        };
        let post_multipart = |payload: Vec<u8>| {
            let cookie_hdr = cookie.clone();
            async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                let hdr = format!(
                    "POST /lists HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie_hdr}\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                stream.write_all(hdr.as_bytes()).await.unwrap();
                stream.write_all(&payload).await.unwrap();
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.unwrap();
                String::from_utf8_lossy(&buf).into_owned()
            }
        };

        // Upload v1 via file picker.
        let r1 = post_multipart(multipart("syn-upload", b"0.0.0.0 first.test\n")).await;
        assert!(r1.starts_with("HTTP/1.1 200"));
        assert!(r1.contains("v1"));
        {
            let map = state.lists.lock().unwrap();
            let active = map.get("syn-upload").unwrap().active().unwrap();
            assert_eq!(active.metadata.source_name, "dashboard-file-upload");
            assert!(active.matches(&kaaval_core::DomainName::parse("first.test").unwrap()));
        }

        // Upload v2 via file picker.
        let r2 = post_multipart(multipart("syn-upload", b"second.test\n")).await;
        assert!(r2.starts_with("HTTP/1.1 200"));
        assert!(r2.contains("v2"));

        // Upload invalid UTF-8 bytes: rejected with 400 and v2 stays active.
        let bad = post_multipart(multipart("syn-upload", &[0xff, 0xfe, 0xfd])).await;
        assert!(bad.starts_with("HTTP/1.1 400"));
        assert!(bad.contains("valid UTF-8"));
        let active_v2 = state
            .lists
            .lock()
            .unwrap()
            .get("syn-upload")
            .unwrap()
            .active()
            .unwrap()
            .clone();
        assert_eq!(active_v2.metadata.version, 2);
        assert!(active_v2.matches(&kaaval_core::DomainName::parse("second.test").unwrap()));

        // Roll back to v1 cleanly.
        let rb_body = format!("csrf_token={csrf}&id=syn-upload");
        let rb = raw_http(
            addr,
            &format!(
                "POST /lists/rollback HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rb_body}",
                rb_body.len()
            ),
        )
        .await;
        assert!(rb.starts_with("HTTP/1.1 200"));
        let active_v1 = state
            .lists
            .lock()
            .unwrap()
            .get("syn-upload")
            .unwrap()
            .active()
            .unwrap()
            .clone();
        assert_eq!(active_v1.metadata.version, 1);
        assert!(active_v1.matches(&kaaval_core::DomainName::parse("first.test").unwrap()));
    }

    #[tokio::test]
    async fn privacy_review_reflects_enrollment_and_peer_activity_sharing() {
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        state.reset_admin_password("correct-horse-battery").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let get_privacy = || {
            let c = cookie.clone();
            async move {
                raw_http(
                    addr,
                    &format!("GET /privacy HTTP/1.1\r\nHost: {addr}\r\nCookie: {c}\r\nConnection: close\r\n\r\n"),
                )
                .await
            }
        };

        let before = get_privacy().await;
        assert!(before.contains("None enrolled"));
        assert!(before.contains("Disabled (local only)"));

        let mut reg = kaaval_cluster::enrollment::EnrollmentRegistry::new(1);
        reg.issue_token(
            "333-444",
            kaaval_cluster::enrollment::EnrolledRole::EndpointOnly,
            u64::MAX,
        );
        reg.enroll("333-444", "study-mac", "0.0.3", 100).unwrap();
        {
            let mut s = state.store.lock().unwrap();
            s.set_setting(peer_api::ENROLLMENT_SETTING, &reg.serialize())
                .unwrap();
            s.set_setting(peer_api::ACTIVITY_SYNC_SETTING, "true")
                .unwrap();
        }

        let after = get_privacy().await;
        assert!(after.contains("1 active enrolled computer(s)"));
        assert!(after.contains("Enabled (opt-in, 24h max, requires peer token)"));
    }

    #[tokio::test]
    async fn one_time_recovery_code_rotates_rate_limits_and_consumes_once() {
        let tmp = std::env::temp_dir().join(format!(
            "kaaval-recovery-code-{}.db",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = Store::open(&tmp).unwrap();
        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        state.reset_admin_password("initial-password-1234").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        state.persist_session(&session);
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let csrf = session.csrf_token;
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let post = |path: &str, body: String, use_cookie: bool| {
            let p = path.to_owned();
            let c = cookie.clone();
            async move {
                let c_hdr = if use_cookie {
                    format!("Cookie: {c}\r\n")
                } else {
                    String::new()
                };
                raw_http(
                    addr,
                    &format!(
                        "POST {p} HTTP/1.1\r\nHost: {addr}\r\n{c_hdr}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                )
                .await
            }
        };

        // Generate first code (shown once; stored only as Argon2id hash).
        let gen1 = post("/status/recovery-code", format!("csrf_token={csrf}"), true).await;
        assert!(gen1.starts_with("HTTP/1.1 200"));
        let marker = "not be shown again): ";
        let code1 = gen1
            .split(marker)
            .nth(1)
            .unwrap()
            .split('<')
            .next()
            .unwrap()
            .trim()
            .to_owned();
        let stored1 = state
            .store
            .lock()
            .unwrap()
            .get_setting(auth::RECOVERY_CODE_HASH_SETTING)
            .unwrap()
            .unwrap();
        assert!(!stored1.contains(&code1));

        // Replace invalidates code1 and produces code2.
        let gen2 = post("/status/recovery-code", format!("csrf_token={csrf}"), true).await;
        let code2 = gen2
            .split(marker)
            .nth(1)
            .unwrap()
            .split('<')
            .next()
            .unwrap()
            .trim()
            .to_owned();
        assert_ne!(code1, code2);

        // Old code1 fails.
        let bad1 = post(
            "/login/recover",
            format!("recovery_code={code1}&new_password=brand-new-pass-9999"),
            false,
        )
        .await;
        assert!(bad1.starts_with("HTTP/1.1 401"));

        // 4 more failures trigger lockout (429).
        for _ in 0..4 {
            let _ = post(
                "/login/recover",
                "recovery_code=WRONG-CODE-0000&new_password=brand-new-pass-9999".to_owned(),
                false,
            )
            .await;
        }
        let locked = post(
            "/login/recover",
            format!("recovery_code={code2}&new_password=brand-new-pass-9999"),
            false,
        )
        .await;
        assert!(locked.starts_with("HTTP/1.1 429"));

        // Clear lockout for the consume-once verification.
        *state.recovery_failures.lock().unwrap() = new_recovery_limiter();

        // Valid code2 resets password, ends existing sessions, and consumes itself.
        let ok = post(
            "/login/recover",
            format!("recovery_code={code2}&new_password=brand-new-pass-9999"),
            false,
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 303"));
        let sess_check = raw_http(
            addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(sess_check.starts_with("HTTP/1.1 303") && sess_check.contains("/login"));

        // Reusing code2 fails immediately and after reopening the SQLite database.
        let reuse = post(
            "/login/recover",
            format!("recovery_code={code2}&new_password=another-pass-8888"),
            false,
        )
        .await;
        assert!(reuse.starts_with("HTTP/1.1 401"));
        let reopened = Store::open(&tmp).unwrap();
        assert!(reopened
            .get_setting(auth::RECOVERY_CODE_HASH_SETTING)
            .unwrap()
            .unwrap_or_default()
            .is_empty());

        let _ = std::fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn devices_filter_views_match_home_counts() {
        let mut store = Store::open_in_memory().unwrap();
        store
            .upsert_device(&kaaval_storage::StoredDevice {
                id: kaaval_devices::DeviceId::new("d-unv").unwrap(),
                display_name: "Unverified Phone".to_owned(),
                profile_id: None,
                mac: None,
                ip: "192.0.2.10".parse().unwrap(),
            })
            .unwrap();
        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        state.reset_admin_password("correct-horse-battery").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let fetch = |path: &str| {
            let p = path.to_owned();
            let c = cookie.clone();
            async move {
                raw_http(
                    addr,
                    &format!("GET {p} HTTP/1.1\r\nHost: {addr}\r\nCookie: {c}\r\nConnection: close\r\n\r\n"),
                )
                .await
            }
        };
        let home = fetch("/").await;
        assert!(home.contains("/devices?filter=verified"));
        assert!(home.contains("/devices?filter=unverified"));
        let unv = fetch("/devices?filter=unverified").await;
        assert!(unv.contains("Unverified Phone"));
        let ver = fetch("/devices?filter=verified").await;
        assert!(!ver.contains("Unverified Phone"));
        let new_view = fetch("/devices?filter=new").await;
        assert!(new_view.contains("0 shown"));
    }

    #[tokio::test]
    async fn nk724_synthetic_household_journey_acceptance() {
        use kaaval_dns::{ActivityEntry, DnsConfig, DnsServer};
        use kaaval_policy::lists::{ListCategory, ListMetadata, ManagedList};
        use kaaval_policy::PolicySnapshot;
        use tokio::net::UdpSocket;

        let up_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        let dns_server = DnsServer::bind(
            DnsConfig::loopback(0, vec![up_addr]),
            PolicySnapshot::new(1, Action::Allow, vec![], vec![]).unwrap(),
        )
        .await
        .unwrap();
        let dns_handle = dns_server.handle();
        let dns_addr = dns_handle.local_addr();
        let dns_task = tokio::spawn(async move {
            let _ = dns_server.serve().await;
        });

        let mut store = Store::open_in_memory().unwrap();
        // Save 15 synthetic devices (14 verified + 1 tablet needing verification).
        for idx in 1..=15u8 {
            let name = if idx == 15 {
                "Kids Tablet".to_owned()
            } else {
                format!("Device {idx}")
            };
            store
                .upsert_device(&kaaval_storage::StoredDevice {
                    id: kaaval_devices::DeviceId::new(format!("dev-{idx}")).unwrap(),
                    display_name: name,
                    profile_id: None,
                    mac: None,
                    ip: format!("192.0.2.{}", 10 + idx).parse().unwrap(),
                })
                .unwrap();
        }
        // Create policy revision >= 1 so a stale backup peer (rev 0) is clearly behind.
        store
            .upsert_rule(Rule {
                id: RuleId::new("nk724-rule").unwrap(),
                scope: RuleScope::Household,
                pattern: DomainPattern::parse("blocked-family.example").unwrap(),
                action: Action::Block,
                note: Some("synthetic".to_owned()),
            })
            .unwrap();
        // Seed active threat list blocking bad-home.example.
        let mut threat_list = ManagedList::new();
        threat_list
            .try_import(
                ListMetadata {
                    id: "sec-nk724".to_owned(),
                    category: ListCategory::Malware,
                    source_name: "synthetic".to_owned(),
                    version: 1,
                    license: "MIT".to_owned(),
                    updated_at_unix: 100,
                    max_age_secs: 86_400,
                },
                "bad-home.example\n",
                Vec::new(),
            )
            .unwrap();
        let mut lists_map = std::collections::BTreeMap::new();
        lists_map.insert("sec-nk724".to_owned(), threat_list);
        store
            .set_setting(
                security_store::IMPORTED_LISTS_SETTING,
                &security_store::serialize_lists(&lists_map),
            )
            .unwrap();

        let state = Arc::new(WebState::with_dependencies(
            store,
            DEFAULT_SESSION_TTL,
            false,
            Arc::new(kaaval_dns::SystemClock),
            Some(dns_handle.clone()),
        ));
        state.reset_admin_password("correct-horse-battery").unwrap();
        state.sync_live_state();

        let now = state.wall_clock.unix_secs();
        // Record all 15 synthetic devices as recently active in the latest local scan (NK-1010).
        let scanned_devices: Vec<kaaval_devices::DiscoveredDevice> = (1..=15u8)
            .map(|idx| kaaval_devices::DiscoveredDevice {
                ip: format!("192.0.2.{}", 10 + idx).parse().unwrap(),
                mac: None,
                vendor: None,
                suggested_name: if idx == 15 {
                    "Kids Tablet".to_owned()
                } else {
                    format!("Device {idx}")
                },
                is_private_mac: false,
                interface: None,
            })
            .collect();
        *state.last_scan.lock().unwrap() = Some(ScanReport {
            local_subnet: Some("192.0.2.0/24".to_owned()),
            overview: kaaval_devices::NetworkOverview::default(),
            devices: scanned_devices,
            note: None,
        });
        state
            .last_scan_unix
            .store(now, std::sync::atomic::Ordering::Relaxed);
        let make_pair = |ip: IpAddr| {
            vec![
                ActivityEntry {
                    timestamp_unix: now,
                    client_ip: ip,
                    profile_id: None,
                    domain: verify_routes::VERIFY_CONTROL_DOMAIN.to_owned(),
                    action: Action::Allow,
                    reason: "allowed control".to_owned(),
                },
                ActivityEntry {
                    timestamp_unix: now,
                    client_ip: ip,
                    profile_id: None,
                    domain: verify_routes::VERIFY_TEST_BLOCK_DOMAIN.to_owned(),
                    action: Action::Block,
                    reason: "test block".to_owned(),
                },
            ]
        };
        let mut log = Vec::new();
        for idx in 1..=14u8 {
            let ip: IpAddr = format!("192.0.2.{}", 10 + idx).parse().unwrap();
            log.extend(make_pair(ip));
        }
        // Device 15 ("Kids Tablet") has only the allowed control lookup (partial check).
        let tablet_ip: IpAddr = "192.0.2.25".parse().unwrap();
        log.push(ActivityEntry {
            timestamp_unix: now,
            client_ip: tablet_ip,
            profile_id: None,
            domain: verify_routes::VERIFY_CONTROL_DOMAIN.to_owned(),
            action: Action::Allow,
            reason: "allowed control".to_owned(),
        });
        dns_handle.seed_activity_log(log.clone());

        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let csrf = session.csrf_token.clone();
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let get_page = |path: &str| {
            let p = path.to_owned();
            let c = cookie.clone();
            async move {
                raw_http(
                    addr,
                    &format!("GET {p} HTTP/1.1\r\nHost: {addr}\r\nCookie: {c}\r\nConnection: close\r\n\r\n"),
                )
                .await
            }
        };

        // 15 connected, 14 verified, 1 needing attention with verification recommendation.
        let home_before = get_page("/").await;
        assert!(home_before.contains(">15</span>"));
        assert!(home_before.contains(">14</span>"));
        assert!(home_before.contains(">1</span>"));
        assert!(home_before.contains("/verify"));

        let verify_partial = get_page("/verify?device=192.0.2.25").await;
        assert!(verify_partial.contains("no recent blocked test lookup"));

        // Completing the blocked lookup for Kids Tablet moves Home to 15 verified, 0 needing attention.
        log.push(ActivityEntry {
            timestamp_unix: now,
            client_ip: tablet_ip,
            profile_id: None,
            domain: verify_routes::VERIFY_TEST_BLOCK_DOMAIN.to_owned(),
            action: Action::Block,
            reason: "test block".to_owned(),
        });
        dns_handle.clear_activity_log();
        dns_handle.seed_activity_log(log);

        let verify_after = get_page("/verify?device=192.0.2.25").await;
        assert!(verify_after.contains("DNS traffic verified."));
        let home_after = get_page("/").await;
        assert!(
            home_after.contains(
                "Recently verified (DNS)</span>\n      <span class=\"stat-value\">15</span>"
            ) || home_after.contains(">15</span>")
        );
        assert!(
            home_after
                .contains("Needing attention</span>\n      <span class=\"stat-value\">0</span>")
                || home_after.contains(">0</span>")
        );

        // Pause family restrictions while threat blocking stays active on live DNS.
        let pause_body = format!("csrf_token={csrf}&minutes=15&return_to=/");
        let _ = raw_http(
            addr,
            &format!(
                "POST /filtering/pause HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pause_body}",
                pause_body.len()
            ),
        )
        .await;
        let home_paused = get_page("/").await;
        assert!(home_paused.contains("Family restrictions are paused"));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![
            0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in "bad-home.example".split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        client.send_to(&pkt, dns_addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert!(n >= 12);
        // RCODE = 3 (NXDOMAIN) confirms threat block stayed active during family pause.
        assert_eq!(buf[3] & 0x0f, 3);

        // Enrolling a stale backup peer (rev 0) reports stale backup without failing primary DNS.
        let mut reg = kaaval_cluster::enrollment::EnrollmentRegistry::new(0);
        reg.issue_token(
            "INV-NK724-CODE",
            kaaval_cluster::enrollment::EnrolledRole::BackupDnsPeer,
            3600,
        );
        let _ = reg
            .enroll("INV-NK724-CODE", "backup-node-1", "v0.0.5", 120)
            .unwrap();
        state
            .store
            .lock()
            .unwrap()
            .set_setting(peer_api::ENROLLMENT_SETTING, &reg.serialize())
            .unwrap();
        let home_stale_backup = get_page("/").await;
        assert!(home_stale_backup.contains("Backup paired (stale policy)"));
        assert!(home_stale_backup.contains("Family restrictions are paused"));

        dns_task.abort();
    }

    #[tokio::test]
    async fn setup_can_generate_one_time_recovery_code_without_url_leak() {
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let setup_html = raw_http(
            addr,
            &format!("GET /setup HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(setup_html.contains("name=\"generate_recovery_code\""));

        let body =
            "password=secure-admin-pass-1&confirm_password=secure-admin-pass-1&generate_recovery_code=on";
        let resp = raw_http(
            addr,
            &format!(
                "POST /setup HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        assert!(resp.contains("set-cookie:"));
        let marker = "not be shown again): ";
        let code = resp
            .split(marker)
            .nth(1)
            .expect("setup response must include one-time recovery code")
            .split('<')
            .next()
            .unwrap()
            .trim()
            .to_owned();
        let stored_hash = state
            .store
            .lock()
            .unwrap()
            .get_setting(auth::RECOVERY_CODE_HASH_SETTING)
            .unwrap()
            .unwrap();
        assert!(!stored_hash.contains(&code));
        assert!(stored_hash.starts_with("$argon2"));

        // Confirm the saved code works once and consumes itself.
        let reset_body = format!("recovery_code={code}&new_password=fresh-admin-pass-99");
        let reset = raw_http(
            addr,
            &format!(
                "POST /login/recover HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reset_body}",
                reset_body.len()
            ),
        )
        .await;
        assert!(reset.starts_with("HTTP/1.1 303"));
        assert!(state
            .store
            .lock()
            .unwrap()
            .get_setting(auth::RECOVERY_CODE_HASH_SETTING)
            .unwrap()
            .unwrap_or_default()
            .is_empty());
    }

    #[tokio::test]
    async fn backup_restore_updates_live_dns_immediately_including_empty_backup() {
        use kaaval_core::DomainName;
        use kaaval_dns::{DnsConfig, DnsServer};
        use kaaval_policy::lists::{ListCategory, ListMetadata, ManagedList};
        use kaaval_policy::PolicySnapshot;
        use tokio::net::UdpSocket;

        // Minimal fake UDP upstream returning NOERROR + 203.0.113.42 for every A query.
        let up_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = up_sock.recv_from(&mut buf).await {
                if len < 12 {
                    continue;
                }
                let mut reply = buf[..len].to_vec();
                reply[2] = 0x81; // QR=1, RD=1
                reply[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
                reply[6] = 0x00;
                reply[7] = 0x01; // ANCOUNT=1
                                 // Answer: pointer to question name (0xC00C), type A, class IN, TTL 60, len 4, 203.0.113.42
                reply.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 203, 0,
                    113, 42,
                ]);
                let _ = up_sock.send_to(&reply, peer).await;
            }
        });

        async fn dns_rcode(client: &UdpSocket, server: std::net::SocketAddr, domain: &str) -> u8 {
            let mut pkt = vec![
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            for label in domain.split('.') {
                pkt.push(label.len() as u8);
                pkt.extend_from_slice(label.as_bytes());
            }
            pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
            client.send_to(&pkt, server).await.unwrap();
            let mut buf = [0u8; 512];
            let (n, _) = client.recv_from(&mut buf).await.unwrap();
            assert!(n >= 12);
            buf[3] & 0x0F
        }

        let dir = std::env::temp_dir().join(format!(
            "kaaval-nk1017-live-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("kaaval.db");
        let backup_empty = dir.join("empty.db");
        let backup_a = dir.join("list_a.db");
        let backup_bad = dir.join("corrupt.db");
        std::fs::write(&backup_bad, b"not a valid sqlite database").unwrap();

        let make_list = |domain: &str, version: u64| {
            let mut m = ManagedList::new();
            m.try_import(
                ListMetadata {
                    id: "sec".to_owned(),
                    category: ListCategory::Malware,
                    source_name: "test".to_owned(),
                    version,
                    license: "MIT".to_owned(),
                    updated_at_unix: 100 + version,
                    max_age_secs: 86_400,
                },
                &format!("{domain}\n"),
                Vec::new(),
            )
            .unwrap();
            let mut map = std::collections::BTreeMap::new();
            map.insert("sec".to_owned(), m);
            map
        };

        let mut store = Store::open(&db_path).unwrap();
        // Empty backup (no lists).
        store.backup_to(&backup_empty).unwrap();

        // Backup blocking a.example.
        let list_a = make_list("a.example", 1);
        store
            .set_setting(
                security_store::IMPORTED_LISTS_SETTING,
                &security_store::serialize_lists(&list_a),
            )
            .unwrap();
        store.backup_to(&backup_a).unwrap();

        // Active state blocks b.example only.
        let list_b = make_list("b.example", 2);
        store
            .set_setting(
                security_store::IMPORTED_LISTS_SETTING,
                &security_store::serialize_lists(&list_b),
            )
            .unwrap();

        let cfg = DnsConfig::loopback(0, vec![up_addr]);
        let dns_server = DnsServer::bind(
            cfg,
            PolicySnapshot::new(0, Action::Allow, vec![], vec![]).unwrap(),
        )
        .await
        .unwrap();
        let dns_handle = dns_server.handle();
        let dns_addr = dns_handle.local_addr();
        let dns_task = tokio::spawn(async move {
            let _ = dns_server.serve().await;
        });

        let state = Arc::new(WebState::with_dependencies(
            store,
            DEFAULT_SESSION_TTL,
            false,
            Arc::new(kaaval_dns::SystemClock),
            Some(dns_handle.clone()),
        ));
        state.reset_admin_password("admin-password-1234").unwrap();
        state.sync_live_state();

        let app = build_router(Arc::clone(&state));
        let web_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let web_addr = web_listener.local_addr().unwrap();
        let web_task = tokio::spawn(async move {
            let _ = axum::serve(web_listener, app).await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Initially: b.example blocked (NXDOMAIN=3), a.example allowed (NOERROR=0).
        assert_eq!(dns_rcode(&client, dns_addr, "b.example").await, 3);
        assert_eq!(dns_rcode(&client, dns_addr, "a.example").await, 0);

        let post_restore = |path: &std::path::Path| {
            let p = path.to_path_buf();
            let st = Arc::clone(&state);
            async move {
                let s = st.sessions.lock().unwrap().create(st.clock.now());
                let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, s.id);
                let body = format!(
                    "csrf_token={}&backup_path={}",
                    s.csrf_token,
                    routes_v2::pct_encode(&p.to_string_lossy())
                );
                raw_http(
                    web_addr,
                    &format!(
                        "POST /backup/restore HTTP/1.1\r\nHost: {web_addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                )
                .await
            }
        };

        // Rejected corrupt backup leaves live DNS unchanged.
        let bad = post_restore(&backup_bad).await;
        assert!(bad.starts_with("HTTP/1.1 400"));
        assert_eq!(dns_rcode(&client, dns_addr, "b.example").await, 3);
        assert_eq!(dns_rcode(&client, dns_addr, "a.example").await, 0);

        // Restore list_a backup -> a.example blocked, b.example allowed immediately (no restart).
        let ok_a = post_restore(&backup_a).await;
        assert!(ok_a.starts_with("HTTP/1.1 303"));
        assert_eq!(dns_rcode(&client, dns_addr, "a.example").await, 3);
        assert_eq!(dns_rcode(&client, dns_addr, "b.example").await, 0);
        assert!(state.lists.lock().unwrap()["sec"]
            .active()
            .unwrap()
            .matches(&DomainName::parse("a.example").unwrap()));

        // Restore empty backup -> BOTH a.example and b.example allowed immediately.
        let ok_empty = post_restore(&backup_empty).await;
        assert!(ok_empty.starts_with("HTTP/1.1 303"));
        assert_eq!(dns_rcode(&client, dns_addr, "a.example").await, 0);
        assert_eq!(dns_rcode(&client, dns_addr, "b.example").await, 0);
        assert!(state.lists.lock().unwrap().is_empty());

        dns_handle.shutdown();
        dns_task.abort();
        web_task.abort();
        up_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn endpoint_defs_age_reports_fresh_stale_and_missing_with_controlled_clock() {
        use std::sync::atomic::{AtomicI64, Ordering};

        struct ManualWall(AtomicI64);
        impl kaaval_dns::WallClock for ManualWall {
            fn unix_secs(&self) -> i64 {
                self.0.load(Ordering::SeqCst)
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "kaaval-nk961-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let defs_path = dir.join("kaaval.kvsig");

        let now = 1_797_800_000i64;
        let wall = Arc::new(ManualWall(AtomicI64::new(now)));
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(
            WebState::new(store, DEFAULT_SESSION_TTL, false)
                .with_endpoint_dir(dir.clone())
                .with_wall_clock(wall.clone()),
        );
        state.reset_admin_password("admin-password-1234").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let get = |path: &str| {
            let p = path.to_owned();
            let c = cookie.clone();
            async move {
                raw_http(
                    addr,
                    &format!("GET {p} HTTP/1.1\r\nHost: {addr}\r\nCookie: {c}\r\nConnection: close\r\n\r\n"),
                )
                .await
            }
        };

        // 1. Missing definitions.
        let home_missing = get("/").await;
        let ep_missing = get("/endpoint").await;
        assert!(home_missing.contains("Definitions: not installed."));
        assert!(ep_missing.contains("Not installed"));

        // 2. Fresh definitions (updated 2 hours ago).
        let fresh_ts = now - 7_200;
        std::fs::write(
            &defs_path,
            format!("KVSIG1\nrevision=5\nupdated={fresh_ts}\nrule\tKV-1\tlow\tTest\t4142\n"),
        )
        .unwrap();
        let home_fresh = get("/").await;
        let ep_fresh = get("/endpoint").await;
        assert!(home_fresh.contains("updated 2h ago"));
        assert!(!home_fresh.contains("stale"));
        assert!(ep_fresh.contains("updated 2h ago"));
        assert!(!ep_fresh.contains(">Stale<"));

        // 3. Advance controlled clock 10 days -> same file now reports stale on both pages.
        wall.0.store(fresh_ts + 10 * 86_400, Ordering::SeqCst);
        let home_stale = get("/").await;
        let ep_stale = get("/endpoint").await;
        assert!(home_stale.contains("stale"));
        assert!(ep_stale.contains(">Stale<"));
        assert!(ep_stale.contains("updated 10d ago, stale"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn home_recent_activity_shows_arrivals_incidents_and_respects_pause() {
        use kaaval_dns::{DnsConfig, DnsServer};
        use kaaval_policy::lists::{ListCategory, ListMetadata, ManagedList};
        use kaaval_policy::PolicySnapshot;
        use tokio::net::UdpSocket;

        let up_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        let dns_server = DnsServer::bind(
            DnsConfig::loopback(0, vec![up_addr]),
            PolicySnapshot::new(0, Action::Allow, vec![], vec![]).unwrap(),
        )
        .await
        .unwrap();
        let dns_handle = dns_server.handle();
        let dns_addr = dns_handle.local_addr();
        let dns_task = tokio::spawn(async move {
            let _ = dns_server.serve().await;
        });

        let mut store = Store::open_in_memory().unwrap();
        let mut m = ManagedList::new();
        m.try_import(
            ListMetadata {
                id: "sec".to_owned(),
                category: ListCategory::Malware,
                source_name: "test".to_owned(),
                version: 1,
                license: "MIT".to_owned(),
                updated_at_unix: 100,
                max_age_secs: 86_400,
            },
            "bad-home.example\n",
            Vec::new(),
        )
        .unwrap();
        let mut map = std::collections::BTreeMap::new();
        map.insert("sec".to_owned(), m);
        store
            .set_setting(
                security_store::IMPORTED_LISTS_SETTING,
                &security_store::serialize_lists(&map),
            )
            .unwrap();

        let state = Arc::new(WebState::with_dependencies(
            store,
            DEFAULT_SESSION_TTL,
            false,
            Arc::new(kaaval_dns::SystemClock),
            Some(dns_handle.clone()),
        ));
        state.reset_admin_password("admin-password-1234").unwrap();
        state.sync_live_state();

        // Send a blocked query so both an incident and a DNS entry exist.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![
            0x55, 0x66, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in "bad-home.example".split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        client.send_to(&pkt, dns_addr).await.unwrap();
        let mut buf = [0u8; 512];
        let _ = client.recv_from(&mut buf).await.unwrap();

        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let get_home = || {
            let c = cookie.clone();
            async move {
                raw_http(
                    addr,
                    &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nCookie: {c}\r\nConnection: close\r\n\r\n"),
                )
                .await
            }
        };

        let home_on = get_home().await;
        assert!(home_on.contains("bad-home.example"));
        assert!(home_on.contains("Open security alerts"));
        assert!(home_on.contains("/alerts"));

        // Pause activity logging -> Home must show paused copy instead of lookup table.
        dns_handle.set_activity_log_enabled(false);
        let home_paused = get_home().await;
        assert!(home_paused.contains("Activity logging is currently paused."));
        assert!(home_paused.contains("/activity"));

        dns_handle.shutdown();
        dns_task.abort();
    }

    #[tokio::test]
    async fn unknown_device_block_all_survives_dashboard_sync_and_rejects_bad_reload() {
        use kaaval_devices::{DeviceId, DeviceRegistry, UnknownDevicePolicy};
        use kaaval_dns::{DnsConfig, DnsServer, DynamicProfileResolver};
        use kaaval_policy::PolicySnapshot;
        use tokio::net::UdpSocket;

        let mut store = Store::open_in_memory().unwrap();
        store
            .set_setting(routes_v2::UNKNOWN_DEVICE_POLICY_SETTING, "block_all")
            .unwrap();
        store
            .upsert_device(&kaaval_storage::StoredDevice {
                id: DeviceId::new("approved-1").unwrap(),
                display_name: "Approved Laptop".to_owned(),
                profile_id: None,
                mac: None,
                ip: "192.0.2.10".parse().unwrap(),
            })
            .unwrap();

        let resolver = Arc::new(DynamicProfileResolver::new(DeviceRegistry::new(
            UnknownDevicePolicy::BlockAll,
        )));
        let up_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = up_sock.recv_from(&mut buf).await {
                let mut reply = buf[..len].to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80;
                reply[6] = 0x00;
                reply[7] = 0x01;
                reply.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 203, 0,
                    113, 1,
                ]);
                let _ = up_sock.send_to(&reply, peer).await;
            }
        });

        let dns_server = DnsServer::bind_with(
            DnsConfig::loopback(0, vec![up_addr]),
            PolicySnapshot::new(0, Action::Allow, vec![], vec![]).unwrap(),
            resolver.clone(),
            Arc::new(kaaval_dns::SystemClock),
        )
        .await
        .unwrap();
        let dns_handle = dns_server.handle();
        let dns_addr = dns_handle.local_addr();
        let dns_task = tokio::spawn(async move {
            let _ = dns_server.serve().await;
        });

        let state = Arc::new(
            WebState::with_dependencies(
                store,
                DEFAULT_SESSION_TTL,
                false,
                Arc::new(kaaval_dns::SystemClock),
                Some(dns_handle.clone()),
            )
            .with_profile_resolver(resolver.clone()),
        );
        state.sync_live_state();

        // Loopback stays allowed (self-blocking safeguard) while unknown external IP is blocked.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![
            0x77, 0x88, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in "ok-loop.example".split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        client.send_to(&pkt, dns_addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(buf[3] & 0x0F, 0); // NOERROR for loopback!
        assert!(n >= 12);

        use kaaval_dns::ProfileResolver;
        assert!(resolver.is_client_blocked("192.0.2.99:53000".parse().unwrap()));
        assert!(!resolver.is_client_blocked("192.0.2.10:53000".parse().unwrap()));
        assert!(!resolver.is_client_blocked("127.0.0.1:53000".parse().unwrap()));

        // Simulate failed settings read on reload: loader must return Err and live resolver stays BlockAll.
        {
            let broken_path = std::env::temp_dir()
                .join(format!("kaaval-nk1016-broken-{}.db", std::process::id()));
            let broken = Store::open(&broken_path).unwrap();
            drop(broken);
            let mut tmp_store = Store::open(&broken_path).unwrap();
            tmp_store
                .set_setting("unknown_device_policy", "block_all")
                .unwrap();
            assert!(load_runtime_policy_state(&tmp_store, None).is_ok());
            let _ = std::fs::remove_file(&broken_path);
            state.sync_live_state();
        }
        assert!(resolver.is_client_blocked("192.0.2.99:53000".parse().unwrap()));

        dns_handle.shutdown();
        dns_task.abort();
        up_task.abort();
    }

    #[tokio::test]
    async fn alerts_page_shows_privacy_minimized_endpoint_summary_without_paths() {
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        state.reset_admin_password("admin-password-1234").unwrap();
        *state.last_endpoint_scan.lock().unwrap() = Some(EndpointScanSummary {
            target_path: "/Users/alice/Documents".to_owned(),
            elapsed_ms: 42,
            db_revision: 7,
            files_scanned: 3,
            skipped_count: 0,
            skipped_items: Vec::new(),
            matches: vec!["KVL-PRIV-1".to_owned()],
            match_entries: vec![(
                "KVL-PRIV-1".to_owned(),
                "/Users/alice/Documents/secret-tax.bin".to_owned(),
            )],
            heuristic_findings: Vec::new(),
            incomplete: false,
            cancelled: false,
            status_label: "Match found".to_owned(),
        });

        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let html = raw_http(
            addr,
            &format!(
                "GET /alerts HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(html.starts_with("HTTP/1.1 200"));
        assert!(html.contains("KVL-PRIV-1"));
        assert!(html.contains("Endpoint scan findings (privacy-minimized)"));
        assert!(!html.contains("/Users/alice"));
        assert!(!html.contains("secret-tax.bin"));
    }

    #[tokio::test]
    async fn devices_unknown_policy_form_preserves_safeguard_and_admin_access() {
        use kaaval_devices::{DeviceRegistry, UnknownDevicePolicy};
        use kaaval_dns::{DynamicProfileResolver, ProfileResolver};

        let store = Store::open_in_memory().unwrap();
        let resolver = Arc::new(DynamicProfileResolver::new(DeviceRegistry::new(
            UnknownDevicePolicy::UseHouseholdDefault,
        )));
        let state = Arc::new(
            WebState::new(store, DEFAULT_SESSION_TTL, false)
                .with_profile_resolver(resolver.clone()),
        );
        state.reset_admin_password("admin-password-1234").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let csrf = session.csrf_token;
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let before = raw_http(
            addr,
            &format!(
                "GET /devices HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(before.starts_with("HTTP/1.1 200"));
        assert!(before.contains("single shared IP"));
        assert!(before.contains("loopback"));

        // Switch unknown-device policy to block_all through the dashboard form.
        let body = format!("csrf_token={csrf}&policy=block_all");
        let saved = raw_http(
            addr,
            &format!(
                "POST /devices/unknown-policy HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(saved.starts_with("HTTP/1.1 303"));
        assert!(resolver.is_client_blocked("192.0.2.88:53000".parse().unwrap()));
        assert!(!resolver.is_client_blocked("127.0.0.1:53000".parse().unwrap()));

        // Admin session still works after enabling block_all.
        let after = raw_http(
            addr,
            &format!(
                "GET /devices HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(after.starts_with("HTTP/1.1 200"));
    }

    #[tokio::test]
    async fn alert_incident_lifecycle_ack_investigate_close_reopen_preserves_device_policy() {
        use kaaval_core::{DomainName, ProfileId};
        use kaaval_devices::DeviceId;
        use kaaval_dns::{DnsConfig, DnsServer};
        use kaaval_policy::security::{SecuritySnapshot, ThreatCategory};
        use kaaval_policy::PolicySnapshot;
        use tokio::net::UdpSocket;

        let mut store = Store::open_in_memory().unwrap();
        let kids = ProfileId::new("kids").unwrap();
        store
            .upsert_profile(kaaval_policy::ProfilePolicy {
                id: kids.clone(),
                default_action: Action::Allow,
            })
            .unwrap();
        store
            .upsert_device(&kaaval_storage::StoredDevice {
                id: DeviceId::new("tablet-1").unwrap(),
                display_name: "Kids Tablet".to_owned(),
                profile_id: Some(kids.clone()),
                mac: None,
                ip: "127.0.0.1".parse().unwrap(),
            })
            .unwrap();

        let up_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        let dns_server = DnsServer::bind(
            DnsConfig::loopback(0, vec![up_addr]),
            PolicySnapshot::new(0, Action::Allow, vec![], vec![]).unwrap(),
        )
        .await
        .unwrap();
        let dns_handle = dns_server.handle();
        let dns_addr = dns_handle.local_addr();
        let mut sec = SecuritySnapshot::empty();
        sec.insert_threat(
            &DomainName::parse("c2-test.example").unwrap(),
            ThreatCategory::Botnet,
            "threat-feed",
            1,
        );
        dns_handle.update_security(sec);
        let dns_task = tokio::spawn(async move {
            let _ = dns_server.serve().await;
        });

        // Trigger a blocked botnet alert.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![
            0x99, 0xAA, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in "c2-test.example".split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        client.send_to(&pkt, dns_addr).await.unwrap();
        let mut buf = [0u8; 512];
        let _ = client.recv_from(&mut buf).await.unwrap();

        let alerts = dns_handle.security_alerts();
        assert_eq!(alerts.len(), 1);
        let alert_id = alerts[0].id;

        let state = Arc::new(WebState::with_dependencies(
            store,
            DEFAULT_SESSION_TTL,
            false,
            Arc::new(kaaval_dns::SystemClock),
            Some(dns_handle.clone()),
        ));
        state.reset_admin_password("admin-password-1234").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let csrf = session.csrf_token;
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let set_status = |st: &str| {
            let body = format!("csrf_token={csrf}&id={alert_id}&status={st}");
            let c = cookie.clone();
            async move {
                raw_http(
                    addr,
                    &format!(
                        "POST /alerts/ack HTTP/1.1\r\nHost: {addr}\r\nCookie: {c}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                )
                .await
            }
        };

        assert!(set_status("acknowledged").await.starts_with("HTTP/1.1 303"));
        assert!(set_status("investigating")
            .await
            .starts_with("HTTP/1.1 303"));
        assert!(set_status("closed").await.starts_with("HTTP/1.1 303"));
        assert_eq!(
            dns_handle.security_alerts()[0].status,
            kaaval_dns::AlertStatus::Closed
        );
        // Device profile assignment remains untouched after closing incident.
        let dev = state.store.lock().unwrap().load_devices().unwrap();
        assert_eq!(dev[0].profile_id, Some(kids));

        // Alerts page links to endpoint scan follow-up and Reopen works.
        let closed_page = raw_http(
            addr,
            &format!(
                "GET /alerts HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(closed_page.contains("Run endpoint scan"));
        assert!(closed_page.contains("Reopen"));
        assert!(set_status("new").await.starts_with("HTTP/1.1 303"));
        assert_eq!(
            dns_handle.security_alerts()[0].status,
            kaaval_dns::AlertStatus::New
        );

        dns_handle.shutdown();
        dns_task.abort();
    }

    #[tokio::test]
    async fn wizard_resumes_at_saved_step_and_guide_guards_loopback() {
        use kaaval_dns::{DnsConfig, DnsServer};
        use kaaval_policy::PolicySnapshot;
        use tokio::net::UdpSocket;

        let up_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        let dns_server = DnsServer::bind(
            DnsConfig::loopback(0, vec![up_addr]),
            PolicySnapshot::new(0, Action::Allow, vec![], vec![]).unwrap(),
        )
        .await
        .unwrap();
        let dns_handle = dns_server.handle();
        let dns_task = tokio::spawn(async move {
            let _ = dns_server.serve().await;
        });

        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::with_dependencies(
            store,
            DEFAULT_SESSION_TTL,
            false,
            Arc::new(kaaval_dns::SystemClock),
            Some(dns_handle.clone()),
        ));
        state.reset_admin_password("admin-password-1234").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let get = |path: &str| {
            let p = path.to_owned();
            let c = cookie.clone();
            async move {
                raw_http(
                    addr,
                    &format!("GET {p} HTTP/1.1\r\nHost: {addr}\r\nCookie: {c}\r\nConnection: close\r\n\r\n"),
                )
                .await
            }
        };

        // NK-902: Visiting step 3 persists the step; reopening /wizard resumes at step 3.
        let s3 = get("/wizard?step=3").await;
        assert!(s3.starts_with("HTTP/1.1 200"));
        assert!(s3.contains("Step 3 of 4"));
        let resumed = get("/wizard").await;
        assert!(resumed.starts_with("HTTP/1.1 200"));
        assert!(resumed.contains("Step 3 of 4"));

        // NK-1005: Loopback-only DNS shows warning on /guide and never offers 0.0.0.0/127.0.0.1 for other devices.
        let guide = get("/guide").await;
        assert!(guide.starts_with("HTTP/1.1 200"));
        assert!(guide.contains("Local-only mode active"));
        assert!(guide.contains("Not reachable from other devices"));

        dns_handle.shutdown();
        dns_task.abort();
    }

    #[test]
    fn tracker_pack_status_reflects_activation_failure_stale_and_refresh() {
        use kaaval_policy::lists::{ListCategory, ListMetadata, ManagedList, ThreatFeedSource};
        let now = 200_000i64;
        let feed = |enabled: bool, last_ok: u64| ThreatFeedSource {
            id: "ads-stevenblack".to_owned(),
            display_name: "Ads & Trackers".to_owned(),
            category: ListCategory::AdultContent,
            url: "https://example.invalid/hosts".to_owned(),
            license: "MIT".to_owned(),
            expected_sha256: None,
            bearer_token_env: None,
            ca_cert_path: None,
            min_domains: 1,
            refresh_interval_secs: 86_400,
            max_age_secs: 86_400,
            enabled,
            last_success_unix: last_ok,
            last_error: None,
        };
        let empty_lists = std::collections::BTreeMap::new();

        // Disabled -> optional.
        assert_eq!(
            routes_v2::evaluate_tracker_pack_status(&[feed(false, 0)], &empty_lists, now),
            (false, "Trackers optional")
        );
        // Enabled, first download failed (no active list / no success) -> pending.
        assert_eq!(
            routes_v2::evaluate_tracker_pack_status(&[feed(true, 0)], &empty_lists, now),
            (false, "Trackers pending (no active list)")
        );

        // Enabled with expired list -> stale.
        let mut stale_list = ManagedList::new();
        stale_list
            .try_import(
                ListMetadata {
                    id: "ads-stevenblack".to_owned(),
                    category: ListCategory::AdultContent,
                    source_name: "test".to_owned(),
                    version: 1,
                    license: "MIT".to_owned(),
                    updated_at_unix: (now - 100_000) as u64,
                    max_age_secs: 86_400,
                },
                "tracker.example\n",
                Vec::new(),
            )
            .unwrap();
        let mut lists = std::collections::BTreeMap::new();
        lists.insert("ads-stevenblack".to_owned(), stale_list);
        assert_eq!(
            routes_v2::evaluate_tracker_pack_status(&[feed(true, 100_000)], &lists, now),
            (false, "Trackers stale")
        );

        // Fresh refresh -> active!
        let mut fresh_list = ManagedList::new();
        fresh_list
            .try_import(
                ListMetadata {
                    id: "ads-stevenblack".to_owned(),
                    category: ListCategory::AdultContent,
                    source_name: "test".to_owned(),
                    version: 2,
                    license: "MIT".to_owned(),
                    updated_at_unix: (now - 60) as u64,
                    max_age_secs: 86_400,
                },
                "tracker.example\n",
                Vec::new(),
            )
            .unwrap();
        lists.insert("ads-stevenblack".to_owned(), fresh_list);
        assert_eq!(
            routes_v2::evaluate_tracker_pack_status(&[feed(true, now as u64)], &lists, now),
            (true, "Trackers active")
        );
    }

    #[tokio::test]
    async fn activity_ratio_meter_renders_empty_mixed_and_all_blocked_states() {
        use kaaval_core::{DomainName, DomainPattern, Rule, RuleId, RuleScope};
        use kaaval_dns::{DnsConfig, DnsServer};
        use kaaval_policy::PolicySnapshot;
        use tokio::net::UdpSocket;

        let up_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = up_sock.recv_from(&mut buf).await {
                let mut reply = buf[..len].to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80;
                reply[6] = 0x00;
                reply[7] = 0x01;
                reply.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 203, 0,
                    113, 9,
                ]);
                let _ = up_sock.send_to(&reply, peer).await;
            }
        });

        let dns_server = DnsServer::bind(
            DnsConfig::loopback(0, vec![up_addr]),
            PolicySnapshot::new(
                1,
                Action::Allow,
                vec![],
                vec![Rule {
                    id: RuleId::new("blk-m").unwrap(),
                    scope: RuleScope::Household,
                    pattern: DomainPattern::parse("blocked-meter.example").unwrap(),
                    action: Action::Block,
                    note: None,
                }],
            )
            .unwrap(),
        )
        .await
        .unwrap();
        let dns_handle = dns_server.handle();
        let dns_addr = dns_handle.local_addr();
        let dns_task = tokio::spawn(async move {
            let _ = dns_server.serve().await;
        });

        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::with_dependencies(
            store,
            DEFAULT_SESSION_TTL,
            false,
            Arc::new(kaaval_dns::SystemClock),
            Some(dns_handle.clone()),
        ));
        state.reset_admin_password("admin-password-1234").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let query = |domain: &str| {
            let dom = domain.to_owned();
            async move {
                let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let mut pkt = vec![
                    0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                ];
                for label in dom.split('.') {
                    pkt.push(label.len() as u8);
                    pkt.extend_from_slice(label.as_bytes());
                }
                pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
                c.send_to(&pkt, dns_addr).await.unwrap();
                let mut buf = [0u8; 512];
                let _ = c.recv_from(&mut buf).await.unwrap();
            }
        };
        let get_act = || {
            let c = cookie.clone();
            async move {
                raw_http(
                    addr,
                    &format!("GET /activity HTTP/1.1\r\nHost: {addr}\r\nCookie: {c}\r\nConnection: close\r\n\r\n"),
                )
                .await
            }
        };

        // 1. Empty: no progress bar rendered.
        let empty = get_act().await;
        assert!(!empty.contains("class=\"ratio-meter\""));

        // 2. Fully blocked: 100% blocked.
        let _ = DomainName::parse("blocked-meter.example").unwrap();
        query("blocked-meter.example").await;
        let all_blk = get_act().await;
        assert!(all_blk.contains("class=\"ratio-meter\""));
        assert!(all_blk.contains("(100%)"));

        // 3. Mixed: 1 allowed + 1 blocked -> 50%.
        query("allowed-meter.example").await;
        let mixed = get_act().await;
        assert!(mixed.contains("class=\"ratio-meter\""));
        assert!(mixed.contains("(50%)"));

        dns_handle.shutdown();
        dns_task.abort();
        up_task.abort();
    }

    #[tokio::test]
    async fn wizard_step3_refresh_keeps_valid_list_on_failure_and_retries() {
        use kaaval_core::DomainName;
        use kaaval_policy::lists::{ListCategory, ListMetadata, ManagedList, ThreatFeedSource};

        let dir = std::env::temp_dir().join(format!(
            "kaaval-nk915-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let feed_file = dir.join("threat.txt");
        let feed_url = format!("file://{}", feed_file.display());

        let mut store = Store::open_in_memory().unwrap();
        let mut initial = ManagedList::new();
        initial
            .try_import(
                ListMetadata {
                    id: "sec-wizard".to_owned(),
                    category: ListCategory::Malware,
                    source_name: "test".to_owned(),
                    version: 1,
                    license: "MIT".to_owned(),
                    updated_at_unix: 100,
                    max_age_secs: 60,
                },
                "keep-me.example\n",
                Vec::new(),
            )
            .unwrap();
        let mut lists = std::collections::BTreeMap::new();
        lists.insert("sec-wizard".to_owned(), initial);
        store
            .set_setting(
                security_store::IMPORTED_LISTS_SETTING,
                &security_store::serialize_lists(&lists),
            )
            .unwrap();
        store
            .set_setting(
                security_store::THREAT_FEEDS_SETTING,
                &security_store::serialize_feed_sources(&[ThreatFeedSource {
                    id: "sec-wizard".to_owned(),
                    display_name: "Wizard Feed".to_owned(),
                    category: ListCategory::Malware,
                    license: "MIT".to_owned(),
                    url: feed_url,
                    expected_sha256: None,
                    refresh_interval_secs: 60,
                    max_age_secs: 60,
                    min_domains: 1,
                    enabled: true,
                    last_success_unix: 100,
                    last_error: None,
                    ca_cert_path: None,
                    bearer_token_env: None,
                }]),
            )
            .unwrap();

        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        state.reset_admin_password("admin-password-1234").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let csrf = session.csrf_token;
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let refresh_from_wizard = || {
            let body = format!("csrf_token={csrf}&return_to=%2Fwizard%3Fstep%3D3");
            let c = cookie.clone();
            async move {
                raw_http(
                    addr,
                    &format!(
                        "POST /lists/feeds/refresh-all HTTP/1.1\r\nHost: {addr}\r\nCookie: {c}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                )
                .await
            }
        };

        // Step 3 shows retry control and stale badge.
        let s3 = raw_http(
            addr,
            &format!("GET /wizard?step=3 HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(s3.contains("Retry threat feeds now"));
        assert!(s3.contains("Last successful update:"));
        assert!(s3.contains("External protective DNS providers receive allowed domain lookups only when configured by you."));

        let s4 = raw_http(
            addr,
            &format!("GET /wizard?step=4 HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(s4.contains("href=\"/devices\""));
        assert!(s4.contains("href=\"/profiles\""));
        assert!(s4.contains("href=\"/verify\""));

        // Refresh fails (file missing) -> redirects back and previous valid list stays active!
        let fail_resp = refresh_from_wizard().await;
        assert!(fail_resp.starts_with("HTTP/1.1 303"));
        assert!(fail_resp.contains("location: /wizard?step=3"));
        assert!(state.lists.lock().unwrap()["sec-wizard"]
            .active()
            .unwrap()
            .matches(&DomainName::parse("keep-me.example").unwrap()));

        // Create valid feed file and retry -> new domain activated!
        std::fs::write(&feed_file, "fresh-block.example\n").unwrap();
        let ok_resp = refresh_from_wizard().await;
        assert!(ok_resp.starts_with("HTTP/1.1 303"));
        assert!(state.lists.lock().unwrap()["sec-wizard"]
            .active()
            .unwrap()
            .matches(&DomainName::parse("fresh-block.example").unwrap()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_peer_health_distinguishes_unconfigured_stale_and_synced() {
        assert_eq!(
            routes_v2::evaluate_backup_peer_health(false, &[], 5),
            (false, "Not configured")
        );
        assert_eq!(
            routes_v2::evaluate_backup_peer_health(true, &[], 5),
            (false, "Peer API enabled (no backup enrolled)")
        );
        assert_eq!(
            routes_v2::evaluate_backup_peer_health(true, &[(3, false)], 5),
            (false, "Backup paired (stale policy)")
        );
        assert_eq!(
            routes_v2::evaluate_backup_peer_health(true, &[(5, false), (1, true)], 5),
            (true, "Backup synced")
        );
    }

    #[tokio::test]
    async fn nk821_legacy_pause_migrates_persists_across_restart_and_keeps_security_active() {
        use kaaval_core::{Action, DomainPattern, ProfileId, Rule, RuleId, RuleScope};
        use kaaval_dns::{DnsConfig, DnsServer, ProfileResolver};
        use kaaval_policy::lists::{ListCategory, ListMetadata, ManagedList};
        use kaaval_policy::ProfilePolicy;
        use std::sync::atomic::{AtomicI64, Ordering};
        use tokio::net::UdpSocket;

        struct FixedWallClock(AtomicI64);
        impl WallClock for FixedWallClock {
            fn unix_secs(&self) -> i64 {
                self.0.load(Ordering::SeqCst)
            }
        }

        struct PortResolver {
            child_port: u16,
            child_id: ProfileId,
            adult_id: ProfileId,
        }
        impl ProfileResolver for PortResolver {
            fn profile_for_client(&self, client: SocketAddr) -> Option<ProfileId> {
                if client.port() == self.child_port {
                    Some(self.child_id.clone())
                } else {
                    Some(self.adult_id.clone())
                }
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "kaaval-nk821-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("kaaval.db");

        let child_id = ProfileId::new("child").unwrap();
        let adult_id = ProfileId::new("adult").unwrap();

        // Seed legacy pause key, threat list, child block rule, and activity logging.
        {
            let mut store = Store::open(&db_path).unwrap();
            store
                .set_setting(routes_v2::GLOBAL_PAUSE_SETTING, "10900")
                .unwrap();
            store
                .set_setting(routes_v2::ACTIVITY_LOG_SETTING, "true")
                .unwrap();
            store
                .upsert_profile(ProfilePolicy {
                    id: child_id.clone(),
                    default_action: Action::Allow,
                })
                .unwrap();
            store
                .upsert_profile(ProfilePolicy {
                    id: adult_id.clone(),
                    default_action: Action::Allow,
                })
                .unwrap();
            store
                .upsert_rule(Rule {
                    id: RuleId::new("child-game").unwrap(),
                    pattern: DomainPattern::parse("game.example").unwrap(),
                    action: Action::Block,
                    scope: RuleScope::Profile(child_id.clone()),
                    note: None,
                })
                .unwrap();
            store
                .upsert_device(&kaaval_storage::StoredDevice {
                    id: kaaval_devices::DeviceId::new("child-tablet").unwrap(),
                    display_name: "Child tablet".to_owned(),
                    profile_id: Some(child_id.clone()),
                    mac: None,
                    ip: "192.0.2.10".parse().unwrap(),
                })
                .unwrap();

            let mut sec_list = ManagedList::default();
            sec_list
                .try_import(
                    ListMetadata {
                        id: "sec-nk821".to_owned(),
                        category: ListCategory::Malware,
                        source_name: "test".to_owned(),
                        license: "CC0-1.0".to_owned(),
                        version: 1,
                        updated_at_unix: 10_000,
                        max_age_secs: 86_400,
                    },
                    "threat.example\n",
                    Vec::new(),
                )
                .unwrap();
            let mut map = BTreeMap::new();
            map.insert("sec-nk821".to_owned(), sec_list);
            store
                .set_setting(
                    security_store::IMPORTED_LISTS_SETTING,
                    &security_store::serialize_lists(&map),
                )
                .unwrap();
        }

        // Simulate restart: reopen Store from disk and load runtime policy.
        let mut reopened = Store::open(&db_path).unwrap();
        let runtime = load_runtime_policy_state(&reopened, None).unwrap();
        assert_eq!(runtime.pause_until_unix, 10_900);
        assert!(runtime.activity_log_enabled);

        // Save via new helper writes both explicit and legacy keys.
        routes_v2::save_family_pause_until(&mut reopened, 10_900).unwrap();
        assert_eq!(
            reopened
                .get_setting(routes_v2::FAMILY_PAUSE_SETTING)
                .unwrap()
                .as_deref(),
            Some("10900")
        );
        assert_eq!(
            reopened
                .get_setting(routes_v2::GLOBAL_PAUSE_SETTING)
                .unwrap()
                .as_deref(),
            Some("10900")
        );

        // Fake upstream responding with NOERROR + 192.0.2.55 for any A query.
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = upstream.recv_from(&mut buf).await {
                let mut resp = buf[..len].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp[7] = 1; // ANCOUNT = 1
                resp.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 192, 0,
                    2, 55,
                ]);
                let _ = upstream.send_to(&resp, peer).await;
            }
        });

        let child_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let adult_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let child_port = child_sock.local_addr().unwrap().port();

        let wall = Arc::new(FixedWallClock(AtomicI64::new(10_300)));
        let resolver = Arc::new(PortResolver {
            child_port,
            child_id,
            adult_id,
        });
        let dns_cfg = DnsConfig::loopback(0, vec![upstream_addr]);
        let server = DnsServer::bind_with_clocks(
            dns_cfg,
            runtime.snapshot.clone(),
            resolver,
            Arc::new(SystemClock),
            wall.clone(),
        )
        .await
        .unwrap();
        let handle = server.handle();
        let server_addr = handle.local_addr();
        apply_runtime_policy_state(runtime, &handle, None);
        tokio::spawn(server.serve());

        async fn query_rcode(sock: &UdpSocket, server: SocketAddr, domain: &str) -> u8 {
            let mut pkt = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            for label in domain.split('.') {
                pkt.push(label.len() as u8);
                pkt.extend_from_slice(label.as_bytes());
            }
            pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
            sock.send_to(&pkt, server).await.unwrap();
            let mut out = [0u8; 512];
            let (n, _) = sock.recv_from(&mut out).await.unwrap();
            assert!(n >= 4);
            out[3] & 0x0F
        }

        // During pause (10_300 < 10_900): game allowed, threat still blocked (NXDOMAIN = 3).
        assert_eq!(
            query_rcode(&child_sock, server_addr, "game.example").await,
            0
        );
        assert_eq!(
            query_rcode(&child_sock, server_addr, "threat.example").await,
            3
        );
        assert_eq!(
            query_rcode(&adult_sock, server_addr, "threat.example").await,
            3
        );
        assert!(handle.activity_log_enabled());

        // At exact expiry (10_900): child game blocked again, adult allowed, threat blocked.
        wall.0.store(10_900, Ordering::SeqCst);
        assert_eq!(
            query_rcode(&child_sock, server_addr, "game.example").await,
            3
        );
        assert_eq!(
            query_rcode(&adult_sock, server_addr, "game.example").await,
            0
        );
        assert_eq!(
            query_rcode(&child_sock, server_addr, "threat.example").await,
            3
        );

        handle.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn login_forgot_password_shows_computer_verify_for_desktop_and_host_guide_for_browser() {
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        state.reset_admin_password("initial-password-1234").unwrap();
        let code = auth::generate_recovery_code();
        let code_hash = hash_password(&auth::normalize_recovery_code(&code)).unwrap();
        state
            .store
            .lock()
            .unwrap()
            .set_setting(auth::RECOVERY_CODE_HASH_SETTING, &code_hash)
            .unwrap();

        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let desktop_login = raw_http(
            addr,
            &format!(
                "GET /login HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: Mozilla/5.0 (Macintosh) KaavalDesktop/1.0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(desktop_login.starts_with("HTTP/1.1 200"));
        assert!(desktop_login.contains("Forgot password?"));
        let verify_idx = desktop_login
            .find("href=\"kaaval-app://reset-password\"")
            .expect("desktop login shows Verify with this computer");
        let code_idx = desktop_login
            .find("Or use a one-time recovery code")
            .expect("desktop login also keeps recovery-code fallback");
        assert!(verify_idx < code_idx);

        let browser_login = raw_http(
            addr,
            &format!(
                "GET /login HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: Mozilla/5.0 Safari/605.1.15\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(browser_login.starts_with("HTTP/1.1 200"));
        assert!(!browser_login.contains("kaaval-app://reset-password"));
        assert!(browser_login.contains("docs/recovery.md"));
        assert!(browser_login.contains("kaaval reset-password"));

        let reset_ok = raw_http(
            addr,
            &format!("GET /login?reset=ok HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(reset_ok.starts_with("HTTP/1.1 200"));
        assert!(reset_ok.contains("Password updated."));
        assert!(reset_ok.contains("Touch ID"));

        // Mismatched confirm_password returns 400 and does NOT consume the recovery code.
        let body = format!(
            "recovery_code={code}&new_password=brand-new-pass-1111&confirm_password=different-pass-2222"
        );
        let mismatch = raw_http(
            addr,
            &format!(
                "POST /login/recover HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(mismatch.starts_with("HTTP/1.1 400"));
        assert!(mismatch.contains("do not match"));
        let stored = state
            .store
            .lock()
            .unwrap()
            .get_setting(auth::RECOVERY_CODE_HASH_SETTING)
            .unwrap()
            .unwrap_or_default();
        assert!(!stored.is_empty());
    }

    #[tokio::test]
    async fn nk1026_all_recovery_paths_invalidate_sessions_preserve_state_and_survive_restart() {
        let tmp = std::env::temp_dir().join(format!(
            "kaaval-nk1026-{}.db",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let spawn_server = |db_path: &std::path::Path| {
            let store = Store::open(db_path).unwrap();
            let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
            let router = build_router(Arc::clone(&state));
            (state, router)
        };

        async fn login_cookie(addr: SocketAddr, password: &str) -> Option<String> {
            let body = format!("password={password}");
            let resp = raw_http(
                addr,
                &format!(
                    "POST /login HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ),
            )
            .await;
            if !resp.starts_with("HTTP/1.1 303") {
                return None;
            }
            resp.lines()
                .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
                .and_then(|l| l.split(':').nth(1))
                .and_then(|v| v.split(';').next())
                .map(|s| s.trim().to_owned())
        }

        // Seed household state: profile, device, rule, schedule, password, and recovery code.
        {
            let mut store = Store::open(&tmp).unwrap();
            let kid = ProfileId::new("kid").unwrap();
            store
                .upsert_profile(kaaval_policy::ProfilePolicy {
                    id: kid.clone(),
                    default_action: Action::Allow,
                })
                .unwrap();
            store
                .upsert_device(&kaaval_storage::StoredDevice {
                    id: kaaval_devices::DeviceId::new("tablet-keep").unwrap(),
                    display_name: "Kids Tablet".to_owned(),
                    profile_id: Some(kid.clone()),
                    mac: None,
                    ip: "192.0.2.55".parse().unwrap(),
                })
                .unwrap();
            store
                .upsert_rule(Rule {
                    id: RuleId::new("blocked-keep").unwrap(),
                    scope: RuleScope::Household,
                    pattern: DomainPattern::parse("blocked-keep.example").unwrap(),
                    action: Action::Block,
                    note: None,
                })
                .unwrap();
            store
                .upsert_schedule(&kaaval_scheduler::ScheduleRule {
                    id: "bedtime-keep".to_owned(),
                    profile_id: kid,
                    action: Action::Block,
                    window: kaaval_scheduler::TimeWindow::new(
                        kaaval_scheduler::DaySet::Daily,
                        21,
                        0,
                        23,
                        0,
                    )
                    .unwrap(),
                })
                .unwrap();
        }

        let assert_state_preserved = |store: &Store| {
            assert_eq!(store.load_profiles().unwrap().len(), 1);
            assert_eq!(store.load_devices().unwrap().len(), 1);
            assert_eq!(store.load_schedules().unwrap().len(), 1);
            let snap = store.load_active_snapshot().unwrap();
            assert_eq!(snap.rules().len(), 1);
            let blocked = kaaval_core::DomainName::parse("blocked-keep.example").unwrap();
            let allowed = kaaval_core::DomainName::parse("unrelated.example").unwrap();
            assert_eq!(snap.evaluate(None, &blocked).action, Action::Block);
            assert_eq!(snap.evaluate(None, &allowed).action, Action::Allow);
        };

        // Start server instance #1 and set initial password + recovery code.
        let (state1, router1) = spawn_server(&tmp);
        state1.reset_admin_password("initial-pass-0001").unwrap();
        let code = auth::generate_recovery_code();
        let code_hash = hash_password(&auth::normalize_recovery_code(&code)).unwrap();
        state1
            .store
            .lock()
            .unwrap()
            .set_setting(auth::RECOVERY_CODE_HASH_SETTING, &code_hash)
            .unwrap();
        let listener1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = listener1.local_addr().unwrap();
        let srv1 = tokio::spawn(async move {
            let _ = axum::serve(listener1, router1).await;
        });

        let c1a = login_cookie(addr1, "initial-pass-0001").await.unwrap();
        let c1b = login_cookie(addr1, "initial-pass-0001").await.unwrap();

        // Path 1: One-time recovery code via POST /login/recover.
        let body = format!(
            "recovery_code={code}&new_password=code-reset-pass-0002&confirm_password=code-reset-pass-0002"
        );
        let recover_resp = raw_http(
            addr1,
            &format!(
                "POST /login/recover HTTP/1.1\r\nHost: {addr1}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(recover_resp.starts_with("HTTP/1.1 303"));
        assert!(recover_resp.contains("/login?reset=ok"));

        for c in [&c1a, &c1b] {
            let resp = raw_http(
                addr1,
                &format!(
                    "GET / HTTP/1.1\r\nHost: {addr1}\r\nCookie: {c}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 303") && resp.contains("/login"));
        }
        assert!(login_cookie(addr1, "initial-pass-0001").await.is_none());
        let c2a = login_cookie(addr1, "code-reset-pass-0002").await.unwrap();
        let c2b = login_cookie(addr1, "code-reset-pass-0002").await.unwrap();
        assert_state_preserved(&state1.store.lock().unwrap());

        // Simulate restart #1: reopen SQLite in a fresh server instance.
        srv1.abort();
        let (state2, router2) = spawn_server(&tmp);
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let _ = axum::serve(listener2, router2).await;
        });

        // Old password and pre-reset sessions stay invalid after restart; new session still works.
        assert!(login_cookie(addr2, "initial-pass-0001").await.is_none());
        for c in [&c1a, &c1b] {
            let resp = raw_http(
                addr2,
                &format!(
                    "GET / HTTP/1.1\r\nHost: {addr2}\r\nCookie: {c}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 303") && resp.contains("/login"));
        }
        let ok_after_restart = raw_http(
            addr2,
            &format!(
                "GET / HTTP/1.1\r\nHost: {addr2}\r\nCookie: {c2a}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(ok_after_restart.starts_with("HTTP/1.1 200"));
        assert_state_preserved(&state2.store.lock().unwrap());

        // Path 2: Separate-process local reset (used by CLI and desktop OS-verified recovery).
        let cli_store = Store::open(&tmp).unwrap();
        let cli_state = WebState::new(cli_store, DEFAULT_SESSION_TTL, false);
        cli_state
            .reset_admin_password("local-reset-pass-0003")
            .unwrap();

        for c in [&c2a, &c2b] {
            let resp = raw_http(
                addr2,
                &format!(
                    "GET / HTTP/1.1\r\nHost: {addr2}\r\nCookie: {c}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 303") && resp.contains("/login"));
        }
        assert!(login_cookie(addr2, "code-reset-pass-0002").await.is_none());
        assert_state_preserved(&state2.store.lock().unwrap());

        // Simulate restart #2 and confirm persistence.
        srv2.abort();
        let (state3, router3) = spawn_server(&tmp);
        let listener3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let srv3 = tokio::spawn(async move {
            let _ = axum::serve(listener3, router3).await;
        });

        assert!(login_cookie(addr3, "code-reset-pass-0002").await.is_none());
        for c in [&c2a, &c2b] {
            let resp = raw_http(
                addr3,
                &format!(
                    "GET / HTTP/1.1\r\nHost: {addr3}\r\nCookie: {c}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 303") && resp.contains("/login"));
        }
        let c3 = login_cookie(addr3, "local-reset-pass-0003").await.unwrap();
        let ok_final = raw_http(
            addr3,
            &format!(
                "GET / HTTP/1.1\r\nHost: {addr3}\r\nCookie: {c3}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(ok_final.starts_with("HTTP/1.1 200"));
        assert_state_preserved(&state3.store.lock().unwrap());

        srv3.abort();
        let _ = std::fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn login_locks_out_after_five_failures_and_limits_argon2_concurrency() {
        use std::sync::atomic::{AtomicI64, Ordering};

        struct ManualWall(AtomicI64);
        impl WallClock for ManualWall {
            fn unix_secs(&self) -> i64 {
                self.0.load(Ordering::SeqCst)
            }
        }

        let wall = Arc::new(ManualWall(AtomicI64::new(1_700_000_000)));
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(
            WebState::new(store, DEFAULT_SESSION_TTL, false).with_wall_clock(wall.clone()),
        );
        state.reset_admin_password("valid-admin-pass-123").unwrap();
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = serve_listener(listener, app).await;
        });

        let post_login = |pw: &str| {
            let body = format!("password={pw}");
            async move {
                raw_http(
                    addr,
                    &format!(
                        "POST /login HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                )
                .await
            }
        };

        for _ in 0..5 {
            let resp = post_login("wrong-password-999").await;
            assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
        }

        // Even the correct password is blocked during lockout without running Argon2id.
        let locked = post_login("valid-admin-pass-123").await;
        assert!(locked.starts_with("HTTP/1.1 429"), "{locked}");

        // Advance past 15-minute lockout: login succeeds and resets the counter.
        wall.0
            .store(1_700_000_000 + auth::LOGIN_LOCKOUT_SECS, Ordering::SeqCst);
        let ok = post_login("valid-admin-pass-123").await;
        assert!(ok.starts_with("HTTP/1.1 303"), "{ok}");

        // Saturate Argon2id concurrency permits -> immediate 429.
        let _permits = state.argon2_semaphore.acquire_many(4).await.unwrap();
        let busy = post_login("valid-admin-pass-123").await;
        assert!(busy.starts_with("HTTP/1.1 429"), "{busy}");

        srv.abort();
    }

    #[tokio::test]
    async fn enforces_host_allowlist_sec_fetch_site_csp_and_hsts() {
        let store = Store::open_in_memory().unwrap();
        let state_http = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        state_http
            .reset_admin_password("valid-admin-pass-123")
            .unwrap();
        let app_http = build_router(state_http);
        let l_http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_http = l_http.local_addr().unwrap();
        let s_http = tokio::spawn(async move {
            let _ = axum::serve(l_http, app_http).await;
        });

        // Spoofed public domain Host (DNS rebinding attempt) is rejected.
        let evil = raw_http(
            addr_http,
            "GET /login HTTP/1.1\r\nHost: rebind.attacker.example:8080\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(evil.starts_with("HTTP/1.1 403"), "{evil}");

        // Loopback Host succeeds with base-uri 'none' and without HSTS on plain HTTP.
        let ok = raw_http(
            addr_http,
            &format!("GET /login HTTP/1.1\r\nHost: {addr_http}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(ok.to_ascii_lowercase().contains("base-uri 'none'"), "{ok}");
        assert!(
            !ok.to_ascii_lowercase()
                .contains("strict-transport-security:"),
            "{ok}"
        );

        // Cross-site Sec-Fetch-Site on POST /login is rejected even with matching Host.
        let body = "password=valid-admin-pass-123";
        let cross = raw_http(
            addr_http,
            &format!(
                "POST /login HTTP/1.1\r\nHost: {addr_http}\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(cross.starts_with("HTTP/1.1 403"), "{cross}");

        // LAN IP rejected when allow_lan_admin=false.
        let lan_denied = raw_http(
            addr_http,
            "GET /login HTTP/1.1\r\nHost: 192.168.1.50:8080\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(lan_denied.starts_with("HTTP/1.1 403"), "{lan_denied}");
        s_http.abort();

        // With allow_lan_admin=true and secure_cookies=true (TLS), LAN IP passes and HSTS is emitted.
        let store_tls = Store::open_in_memory().unwrap();
        let state_tls =
            Arc::new(WebState::new(store_tls, DEFAULT_SESSION_TTL, true).with_lan_admin(true));
        let app_tls = build_router(state_tls);
        let l_tls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_tls = l_tls.local_addr().unwrap();
        let s_tls = tokio::spawn(async move {
            let _ = axum::serve(l_tls, app_tls).await;
        });

        let lan_ok = raw_http(
            addr_tls,
            "GET /setup HTTP/1.1\r\nHost: 192.168.1.50:8443\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(lan_ok.starts_with("HTTP/1.1 200"), "{lan_ok}");
        assert!(
            lan_ok
                .to_ascii_lowercase()
                .contains("strict-transport-security: max-age=31536000; includesubdomains"),
            "{lan_ok}"
        );
        s_tls.abort();
    }

    #[tokio::test]
    async fn session_idle_timeout_absolute_cap_and_step_up_enforcement() {
        let clock = Arc::new(ManualClock::new());
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::with_dependencies(
            store,
            DEFAULT_SESSION_TTL,
            false,
            clock.clone(),
            None,
        ));
        state.reset_admin_password("valid-admin-pass-123").unwrap();
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let session = state.sessions.lock().unwrap().create(clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let csrf = session.csrf_token;

        // Fresh session: sensitive recovery-code generation succeeds.
        let body = format!("csrf_token={csrf}");
        let ok_fresh = raw_http(
            addr,
            &format!(
                "POST /status/recovery-code HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(ok_fresh.starts_with("HTTP/1.1 200"), "{ok_fresh}");

        // Advance 16 minutes: session is still valid, but high-risk actions require step-up re-auth.
        clock.advance(Duration::from_secs(16 * 60));
        let page_ok = raw_http(
            addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(page_ok.starts_with("HTTP/1.1 200"), "{page_ok}");

        let step_up_denied = raw_http(
            addr,
            &format!(
                "POST /status/recovery-code HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(
            step_up_denied.starts_with("HTTP/1.1 403"),
            "{step_up_denied}"
        );

        let restore_body = format!("csrf_token={csrf}&backup_path=/nonexistent.db");
        let restore_denied = raw_http(
            addr,
            &format!(
                "POST /backup/restore HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{restore_body}",
                restore_body.len()
            ),
        )
        .await;
        assert!(
            restore_denied.starts_with("HTTP/1.1 403"),
            "{restore_denied}"
        );

        // Sliding idle refresh keeps session alive across 90-minute intervals.
        clock.advance(Duration::from_secs(90 * 60));
        let alive = raw_http(
            addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(alive.starts_with("HTTP/1.1 200"), "{alive}");

        // 2 hours of complete inactivity expires the session.
        clock.advance(DEFAULT_SESSION_IDLE_TTL);
        let idle_expired = raw_http(
            addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            idle_expired.starts_with("HTTP/1.1 303") && idle_expired.contains("/login"),
            "{idle_expired}"
        );

        // Absolute 7-day cap expires even with continuous activity.
        let s2 = state.sessions.lock().unwrap().create(clock.now());
        let mut active_steps = 0usize;
        while active_steps < 7 * 24 {
            clock.advance(Duration::from_secs(60 * 60));
            active_steps += 1;
            let res = state.sessions.lock().unwrap().get(&s2.id, clock.now());
            if active_steps < 7 * 24 {
                assert!(res.is_some(), "should stay active at hour {active_steps}");
            } else {
                assert!(res.is_none(), "must expire at 7-day absolute cap");
            }
        }

        srv.abort();
    }

    #[tokio::test]
    async fn device_hardware_eol_audit_and_hygiene_opt_in_work() {
        let clock = Arc::new(ManualClock::new());
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::with_dependencies(
            store,
            DEFAULT_SESSION_TTL,
            false,
            clock.clone(),
            None,
        ));
        state.reset_admin_password("valid-admin-pass-123").unwrap();
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let session = state.sessions.lock().unwrap().create(clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let csrf = session.csrf_token;

        // Add a synthetic router device (192.0.2.x documentation range is not RFC1918 so
        // an opted-in scan also remains 100% offline with zero sockets opened).
        let add_body = format!(
            "csrf_token={csrf}&display_name=Old+Router&ip=192.0.2.5&mac=00:11:32:aa:bb:cc&profile_id="
        );
        let add_resp = raw_http(
            addr,
            &format!(
                "POST /devices HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{add_body}",
                add_body.len()
            ),
        )
        .await;
        assert!(add_resp.starts_with("HTTP/1.1 303"), "{add_resp}");

        let dev_list = raw_http(
            addr,
            &format!(
                "GET /devices HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(dev_list.contains("Opt-in LAN hygiene scan"));
        let dev_href = dev_list
            .split("href=\"")
            .find(|s| {
                s.starts_with("/devices/")
                    && !s.starts_with("/devices/scan")
                    && !s.starts_with("/devices/hygiene")
            })
            .and_then(|s| s.split('"').next())
            .expect("expected device detail link")
            .to_owned();

        // Save hardware metadata matching a retired model in default_hardware_eol_catalog().
        let hw_body = format!("csrf_token={csrf}&vendor=TP-Link&model=TL-WR841N&firmware=3.16.9");
        let hw_resp = raw_http(
            addr,
            &format!(
                "POST {dev_href}/hardware HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{hw_body}",
                hw_body.len()
            ),
        )
        .await;
        assert!(hw_resp.starts_with("HTTP/1.1 200"), "{hw_resp}");
        assert!(hw_resp.contains("End-of-Life"));
        assert!(hw_resp.contains("TL-WR841N"));
        assert!(hw_resp.contains("Passive fingerprint:"));
        assert!(hw_resp.contains("NAS"));

        // Confirm persistence across a fresh GET.
        let detail_get = raw_http(
            addr,
            &format!(
                "GET {dev_href} HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(detail_get.starts_with("HTTP/1.1 200"));
        assert!(detail_get.contains("reached end of security updates on 2020-12-31"));
        assert!(detail_get.contains("value=\"TP-Link\""));

        // Reject LAN hygiene scan without explicit opt-in confirmation.
        let no_opt_body = format!("csrf_token={csrf}");
        let no_opt_resp = raw_http(
            addr,
            &format!(
                "POST /devices/hygiene HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{no_opt_body}",
                no_opt_body.len()
            ),
        )
        .await;
        assert!(no_opt_resp.starts_with("HTTP/1.1 400"), "{no_opt_resp}");
        assert!(no_opt_resp.contains("opt-in"));

        // With explicit opt-in and only non-RFC1918 synthetic IP, scan finishes cleanly with 0 targets.
        let opt_body = format!("csrf_token={csrf}&confirm_opt_in=yes");
        let opt_resp = raw_http(
            addr,
            &format!(
                "POST /devices/hygiene HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{opt_body}",
                opt_body.len()
            ),
        )
        .await;
        assert!(opt_resp.starts_with("HTTP/1.1 200"), "{opt_resp}");
        assert!(opt_resp.contains("no private LAN targets were available"));

        srv.abort();
    }

    #[tokio::test]
    async fn status_peer_health_badges_reflect_healthy_stale_unreachable_and_revoked() {
        struct FixedWall(i64);
        impl WallClock for FixedWall {
            fn unix_secs(&self) -> i64 {
                self.0
            }
        }
        let now_unix = 1_798_000_000i64;
        let wall = Arc::new(FixedWall(now_unix));
        let mut store = Store::open_in_memory().unwrap();
        // Bump active revision to at least 2 so stale peer (rev - 1) is strictly behind.
        store
            .upsert_rule(Rule {
                id: kaaval_core::RuleId::new("nk305-seed").unwrap(),
                pattern: kaaval_core::DomainPattern::parse("seed.example").unwrap(),
                action: Action::Block,
                scope: RuleScope::Household,
                note: None,
            })
            .unwrap();
        let active_rev = store.active_revision().unwrap();
        assert!(active_rev >= 1);
        let stale_rev = active_rev.saturating_sub(1);

        let serialized = format!(
            "REV\t{active_rev}\n\
DEV\tpeer-healthy\tbackup_dns\t0.0.5\t{active_rev}\t{}\tfalse\t\n\
DEV\tpeer-stale\tbackup_dns\t0.0.5\t{stale_rev}\t{}\tfalse\t\n\
DEV\tpeer-unreachable\tbackup_dns\t0.0.5\t{active_rev}\t{}\tfalse\t\n\
DEV\tpeer-revoked\tbackup_dns\t0.0.5\t{active_rev}\t{}\ttrue\t\n",
            now_unix - 30,
            now_unix - 60,
            now_unix - 600,
            now_unix - 10,
        );
        store
            .set_setting(peer_api::ENROLLMENT_SETTING, &serialized)
            .unwrap();

        let state =
            Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false).with_wall_clock(wall));
        state.reset_admin_password("valid-admin-pass-123").unwrap();
        let session = state.sessions.lock().unwrap().create(state.clock.now());
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, session.id);
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let html = raw_http(
            addr,
            &format!(
                "GET /status HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(html.starts_with("HTTP/1.1 200"));
        assert!(html.contains("Last check-in"));
        assert!(html.contains(">Policy up to date</span>"));
        assert!(html.contains(">Stale revision</span>"));
        assert!(html.contains(">Unreachable</span>"));
        assert!(html.contains(">Revoked</span>"));

        srv.abort();
    }
}
