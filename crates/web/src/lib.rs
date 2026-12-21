//! Serve the administration dashboard and handle authenticated requests.

mod auth;
mod diagnostics;
pub mod feed_catalog;
pub mod https_feed;
pub mod passkeys;
mod peer_api;
mod routes_v2;
mod security_store;
mod tls;

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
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
use kaaval_storage::Store;

pub use auth::{
    clear_session_cookie_header, constant_time_eq, extract_session_cookie, hash_password,
    origin_matches_host, session_cookie_header, verify_password, Session, SessionStore,
    ADMIN_HASH_SETTING, MIN_PASSWORD_LEN, SESSION_COOKIE_NAME,
};
pub use diagnostics::{DiagnosticEvent, DiagnosticsStore, MAX_RETENTION_DAYS};
pub use routes_v2::{upstream_preset_servers, UPSTREAM_PRESET_SETTING};
pub use tls::{load_tls_config, serve_tls_listener};

/// Embedded stylesheet served without external CDNs, fonts, or JS toolchains.
const DASHBOARD_CSS: &str = include_str!("../../../assets/dashboard.css");

/// Default session lifetime (2 hours).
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

pub struct WebState {
    pub store: Mutex<Store>,
    pub activity_store: Option<Mutex<kaaval_storage::ActivityStore>>,
    pub node_id: String,
    pub sessions: Mutex<SessionStore>,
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
    pub secure_cookies: bool,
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
                    secure_cookies,
                };
            }
        };
        Self {
            store: Mutex::new(store),
            activity_store: None,
            node_id,
            sessions: Mutex::new(SessionStore::new(session_ttl)),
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
            secure_cookies,
        }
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
                let on_battery = routes_v2::detect_on_battery();
                let st = Arc::clone(&state);
                let _ = tokio::task::spawn_blocking(move || {
                    routes_v2::run_scheduled_endpoint_scan_tick(&st, now_unix, on_battery, None);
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
                let _ = routes_v2::sync_definitions_from_manifest(
                    &state,
                    routes_v2::DEFAULT_DEFS_MANIFEST_URL,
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

    /// Clear all persisted session hashes (on password recovery or backup restore).
    pub fn clear_persisted_sessions(&self) {
        if let Ok(mut store) = self.store.lock() {
            let _ = store.set_setting(auth::SESSIONS_SETTING, "");
        }
    }

    /// Offline administrator password recovery helper (clears all active sessions).
    pub fn reset_admin_password(&self, new_password: &str) -> Result<(), String> {
        let hash = hash_password(new_password)?;
        let mut store = self.store.lock().map_err(|_| "store lock poisoned")?;
        store
            .set_setting(ADMIN_HASH_SETTING, &hash)
            .map_err(|e| e.to_string())?;
        let _ = store.set_setting(auth::SESSIONS_SETTING, "");
        drop(store);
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

    pub fn sync_live_state(&self) {
        let Ok(store) = self.store.lock() else {
            return;
        };
        if let Some(ref handle) = self.dns_handle {
            if let Ok(effective) = store.load_effective_snapshot() {
                handle.update_policy(effective);
            }
            let utc_offset_secs = store
                .get_setting(routes_v2::UTC_OFFSET_SETTING)
                .ok()
                .flatten()
                .and_then(|v| v.parse::<i32>().ok())
                .unwrap_or(0);
            let sched_state = ScheduleState {
                schedules: store.load_schedules().unwrap_or_default(),
                overrides: store.load_overrides().unwrap_or_default(),
                utc_offset_secs,
            };
            handle.update_schedules(sched_state);
            let activity_enabled = store
                .get_setting(routes_v2::ACTIVITY_LOG_SETTING)
                .ok()
                .flatten()
                .map(|v| v != "false")
                .unwrap_or(true);
            handle.set_activity_log_enabled(activity_enabled);
            let pause_until = store
                .get_setting(routes_v2::GLOBAL_PAUSE_SETTING)
                .ok()
                .flatten()
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            handle.pause_filtering_until(pause_until);
            let ss_raw = store
                .get_setting(routes_v2::SAFE_SEARCH_SETTING)
                .ok()
                .flatten()
                .unwrap_or_default();
            handle.update_safe_search_profiles(routes_v2::parse_profile_id_set(&ss_raw));
            let rw_raw = store
                .get_setting(routes_v2::LOCAL_REWRITES_SETTING)
                .ok()
                .flatten()
                .unwrap_or_default();
            handle.update_local_rewrites(routes_v2::parse_local_rewrites(&rw_raw));
            let exc_raw = store
                .get_setting(security_store::SECURITY_EXCEPTIONS_SETTING)
                .ok()
                .flatten()
                .unwrap_or_default();
            let exceptions = security_store::deserialize_security_exceptions(&exc_raw);
            let (security_snap, blocked_domains) = self
                .lists
                .lock()
                .ok()
                .map(|map| {
                    (
                        routes_v2::collect_security_snapshot(&map, &exceptions),
                        routes_v2::collect_blocked_list_domains(&map),
                    )
                })
                .unwrap_or_default();
            handle.update_security(security_snap);
            handle.update_blocklist_domains(blocked_domains);
        }
        if let Some(ref resolver) = self.profile_resolver {
            if let Ok(reg) = store.load_device_registry_with_policy() {
                resolver.update(reg);
            }
        }
    }

    fn metrics(&self) -> DnsMetricsSnapshot {
        self.dns_handle
            .as_ref()
            .map(DnsHandle::metrics)
            .unwrap_or_default()
    }
}

/// Serve the dashboard router on an already-bound TCP listener.
pub async fn serve_listener(
    listener: tokio::net::TcpListener,
    router: Router,
) -> std::io::Result<()> {
    axum::serve(listener, router).await
}

/// Build the Axum router with strict security headers and CSRF/session enforcement.
pub fn build_router(state: Arc<WebState>) -> Router {
    Router::new()
        .route("/", get(routes_v2::home_page))
        .route("/assets/dashboard.css", get(serve_css))
        .route("/setup", get(setup_page).post(setup_submit))
        .route("/login", get(login_page).post(login_submit))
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
            "/schedules",
            get(routes_v2::schedules_page).post(routes_v2::create_schedule_submit),
        )
        .route("/schedules/timezone", post(routes_v2::timezone_submit))
        .route(
            "/schedules/{id}/delete",
            post(routes_v2::delete_schedule_submit),
        )
        .route("/guide", get(routes_v2::guide_page))
        .route("/endpoint", get(routes_v2::endpoint_page))
        .route("/endpoint/scan", post(routes_v2::endpoint_scan_submit))
        .route(
            "/endpoint/scan/cancel",
            post(routes_v2::endpoint_scan_cancel_submit),
        )
        .route(
            "/endpoint/schedule",
            post(routes_v2::endpoint_schedule_submit),
        )
        .route(
            "/endpoint/defs/check",
            post(routes_v2::endpoint_defs_check_submit),
        )
        .route(
            "/endpoint/defs/update",
            post(routes_v2::endpoint_defs_update_submit),
        )
        .route(
            "/endpoint/defs/remote",
            post(routes_v2::endpoint_defs_remote_submit),
        )
        .route(
            "/endpoint/defs/rollback",
            post(routes_v2::endpoint_defs_rollback_submit),
        )
        .route(
            "/endpoint/quarantine/isolate",
            post(routes_v2::endpoint_quarantine_isolate_submit),
        )
        .route(
            "/endpoint/quarantine/restore",
            post(routes_v2::endpoint_quarantine_restore_submit),
        )
        .route(
            "/endpoint/quarantine/delete",
            post(routes_v2::endpoint_quarantine_delete_submit),
        )
        .route("/privacy", get(routes_v2::privacy_page))
        .route("/wizard", get(routes_v2::wizard_page))
        .route("/wizard/role", post(routes_v2::wizard_role_submit))
        .route("/verify", get(routes_v2::verify_page))
        .route("/status", get(status_page))
        .route("/status/upstream", post(routes_v2::upstream_preset_submit))
        .route("/diagnostics", post(diagnostics_update_submit))
        .route("/diagnostics/delete", post(diagnostics_delete_submit))
        .route("/passkeys/revoke", post(passkey_revoke_submit))
        .route("/enroll/issue", post(enroll_issue_submit))
        .route("/enroll/revoke", post(enroll_revoke_submit))
        .route("/backup/download", get(routes_v2::backup_download_handler))
        .route("/backup/restore", post(routes_v2::backup_restore_submit))
        .route("/api/peer/status", get(peer_api::peer_status_handler))
        .route("/api/peer/snapshot", get(peer_api::peer_snapshot_handler))
        .route("/api/peer/enroll", post(peer_api::peer_enroll_handler))
        .route("/api/peer/checkin", post(peer_api::peer_checkin_handler))
        .route("/api/peer/activity", get(peer_api::peer_activity_handler))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn security_headers(req: Request<axum::body::Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'",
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
    if let Some(sess) = state.sessions.lock().ok()?.get(&token, now) {
        return Some(sess);
    }
    // Check SHA-256-hashed persisted sessions so restarts keep the user signed in.
    let now_unix = state.wall_clock.unix_secs();
    let token_hash = auth::hash_session_token(&token);
    let found = {
        let mut store = state.store.lock().ok()?;
        let raw = store.get_setting(auth::SESSIONS_SETTING).ok().flatten()?;
        let entries = auth::deserialize_persisted_sessions(&raw, now_unix);
        let serialized = auth::serialize_persisted_sessions(&entries);
        if serialized != raw {
            let _ = store.set_setting(auth::SESSIONS_SETTING, &serialized);
        }
        entries
            .into_iter()
            .find(|e| auth::constant_time_eq(e.token_hash.as_bytes(), token_hash.as_bytes()))
    }?;
    let remaining_secs = found.expires_at_unix.saturating_sub(now_unix);
    if remaining_secs <= 0 {
        return None;
    }
    let remaining = Duration::from_secs(remaining_secs as u64);
    if let Ok(mut sessions) = state.sessions.lock() {
        sessions.restore(token.clone(), found.csrf_token.clone(), now, remaining);
        return sessions.get(&token, now);
    }
    None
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

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    passkey_host_eligible: bool,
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

#[derive(Template)]
#[template(path = "rules.html")]
struct RulesTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    revision: u64,
    profile_ids: Vec<String>,
    rules: Vec<RuleRow>,
    rewrites: Vec<routes_v2::RewriteRow>,
    preview_domain: String,
    preview_profile: String,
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
struct RevokePasskeyForm {
    csrf_token: String,
    credential_id: String,
}

#[derive(serde::Deserialize)]
struct SetupForm {
    password: String,
    confirm_password: String,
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
    if !origin_matches_host(origin, host) {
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
    if let Ok(mut store) = state.store.lock() {
        if store.set_setting(ADMIN_HASH_SETTING, &hash).is_err() {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to save setup.").into_response();
        }
    }
    let now = state.clock.now();
    let session = state.sessions.lock().unwrap().create(now);
    state.persist_session(&session);
    let cookie = session_cookie_header(&session.id, DEFAULT_SESSION_TTL, state.secure_cookies);
    ([(header::SET_COOKIE, cookie)], Redirect::to("/")).into_response()
}

async fn login_page(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    render_html(
        LoginTemplate {
            title: "Sign in",
            authenticated: false,
            active_nav: "",
            csrf_token: String::new(),
            passkey_host_eligible: passkeys::is_passkey_rp_host_eligible(host),
            error: None,
        },
        StatusCode::OK,
    )
}

async fn login_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    if !origin_matches_host(origin, host) {
        return (StatusCode::FORBIDDEN, "Cross-origin request rejected.").into_response();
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
        let host_val = host.unwrap_or("");
        return render_html(
            LoginTemplate {
                title: "Sign in",
                authenticated: false,
                active_nav: "",
                csrf_token: String::new(),
                passkey_host_eligible: passkeys::is_passkey_rp_host_eligible(host_val),
                error: Some("Incorrect password.".to_owned()),
            },
            StatusCode::UNAUTHORIZED,
        );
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
    if let Ok(mut sessions) = state.sessions.lock() {
        sessions.remove(&session.id);
    }
    state.remove_persisted_session(&session.id);
    let clear = clear_session_cookie_header(state.secure_cookies);
    ([(header::SET_COOKIE, clear)], Redirect::to("/login")).into_response()
}

async fn rules_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<RulesQuery>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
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
    let (snapshot, effective, profile_ids, rewrites) = state
        .store
        .lock()
        .ok()
        .map(|s| {
            let base = s
                .load_active_snapshot()
                .unwrap_or_else(|_| kaaval_policy::PolicySnapshot::allow_all());
            let eff = s.load_effective_snapshot().unwrap_or_else(|_| base.clone());
            let pids = s
                .load_profiles()
                .unwrap_or_default()
                .into_iter()
                .map(|p| p.id.to_string())
                .collect::<Vec<_>>();
            let rw_raw = s
                .get_setting(routes_v2::LOCAL_REWRITES_SETTING)
                .ok()
                .flatten()
                .unwrap_or_default();
            let rw = routes_v2::parse_local_rewrites(&rw_raw)
                .into_iter()
                .map(|(domain, ip)| routes_v2::RewriteRow {
                    domain,
                    ip: ip.to_string(),
                })
                .collect::<Vec<_>>();
            (base, eff, pids, rw)
        })
        .unwrap_or_else(|| {
            (
                kaaval_policy::PolicySnapshot::allow_all(),
                kaaval_policy::PolicySnapshot::allow_all(),
                Vec::new(),
                Vec::new(),
            )
        });

    let mut preview_error = error;
    let preview_result = if !query.preview_domain.trim().is_empty() {
        let pid = if query.preview_profile.trim().is_empty() {
            None
        } else {
            ProfileId::new(&query.preview_profile)
        };
        let profile_label = pid
            .as_ref()
            .map(|p| format!("profile '{p}'"))
            .unwrap_or_else(|| "household".to_owned());
        let now_unix = state.wall_clock.unix_secs();
        match kaaval_core::DomainName::parse(&query.preview_domain) {
            Ok(domain) => {
                // Mirror live DNS precedence: security -> local rewrite -> family pause -> schedule -> rules.
                let exceptions = state
                    .store
                    .lock()
                    .ok()
                    .and_then(|s| {
                        s.get_setting(security_store::SECURITY_EXCEPTIONS_SETTING)
                            .ok()
                            .flatten()
                    })
                    .map(|raw| security_store::deserialize_security_exceptions(&raw))
                    .unwrap_or_default();
                let sec_snap = state
                    .lists
                    .lock()
                    .ok()
                    .map(|map| routes_v2::collect_security_snapshot(&map, &exceptions));
                let sec_match = sec_snap
                    .as_ref()
                    .and_then(|snap| snap.evaluate_for(&domain, pid.as_ref(), now_unix));
                let bypassed_threat = sec_match.is_none()
                    && sec_snap
                        .as_ref()
                        .and_then(|snap| snap.threat_for(&domain))
                        .is_some();
                if let Some(m) = sec_match {
                    Some(PreviewResult {
                        domain: domain.as_str().to_owned(),
                        profile_label,
                        is_allow: false,
                        reason: m.block_reason(),
                    })
                } else if bypassed_threat {
                    Some(PreviewResult {
                        domain: domain.as_str().to_owned(),
                        profile_label,
                        is_allow: true,
                        reason: "Allowed by active security exception (an upstream filtering DNS may still block this domain)".to_owned(),
                    })
                } else if let Some(rw) = rewrites.iter().find(|r| r.domain == domain.as_str()) {
                    Some(PreviewResult {
                        domain: domain.as_str().to_owned(),
                        profile_label,
                        is_allow: true,
                        reason: format!("Local DNS rewrite -> {}", rw.ip),
                    })
                } else if state
                    .dns_handle
                    .as_ref()
                    .and_then(|h| h.filtering_paused_until())
                    .is_some()
                    || state
                        .store
                        .lock()
                        .ok()
                        .and_then(|s| {
                            s.get_setting(routes_v2::GLOBAL_PAUSE_SETTING)
                                .ok()
                                .flatten()
                        })
                        .and_then(|v| v.parse::<i64>().ok())
                        .is_some_and(|ts| ts > now_unix)
                {
                    Some(PreviewResult {
                        domain: domain.as_str().to_owned(),
                        profile_label,
                        is_allow: true,
                        reason: "Family restrictions are currently paused (security stays active)"
                            .to_owned(),
                    })
                } else {
                    let sched_block = pid.as_ref().and_then(|p| {
                        state.store.lock().ok().and_then(|s| {
                            let utc_offset_secs = s
                                .get_setting(routes_v2::UTC_OFFSET_SETTING)
                                .ok()
                                .flatten()
                                .and_then(|v| v.parse::<i32>().ok())
                                .unwrap_or(0);
                            let sched = ScheduleState {
                                schedules: s.load_schedules().unwrap_or_default(),
                                overrides: s.load_overrides().unwrap_or_default(),
                                utc_offset_secs,
                            };
                            sched
                                .evaluate_now(p, now_unix)
                                .filter(|a| *a == Action::Block)
                        })
                    });
                    if sched_block.is_some() {
                        Some(PreviewResult {
                            domain: domain.as_str().to_owned(),
                            profile_label,
                            is_allow: false,
                            reason: "Blocked by active schedule or temporary override".to_owned(),
                        })
                    } else {
                        let dec = effective.evaluate(pid.as_ref(), &domain);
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
                            DecisionReason::HouseholdDefault => {
                                "Household default action".to_owned()
                            }
                        };
                        Some(PreviewResult {
                            domain: domain.as_str().to_owned(),
                            profile_label,
                            is_allow: dec.action == Action::Allow,
                            reason,
                        })
                    }
                }
            }
            Err(err) => {
                preview_error = Some(format!("Cannot preview domain: {err}"));
                None
            }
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
            rules,
            rewrites,
            preview_domain: query.preview_domain.clone(),
            preview_profile: query.preview_profile.clone(),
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
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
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
    let updated_rule = Rule {
        id: rule_id.clone(),
        scope: RuleScope::Household,
        pattern,
        action,
        note: trimmed_note(&form.note),
    };
    let result = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| s.upsert_rule(updated_rule).map_err(|e| e.to_string()));
    match result {
        Ok(snapshot) => {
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
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<StatusQuery>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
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
                s.fallback_behavior.to_owned(),
            )
        })
        .unwrap_or_else(|| {
            (
                "DNS server not attached".to_owned(),
                "Unknown".to_owned(),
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
    let coverage_gap_warning = if active_security_lists == 0 && upstream_protective_label.is_none()
    {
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

    let enrolled_devices: Vec<EnrolledDeviceRow> = peer_api::load_enrollment_registry(state)
        .devices()
        .map(|d| EnrolledDeviceRow {
            device_id: d.device_id.clone(),
            role_label: match d.role {
                kaaval_cluster::enrollment::EnrolledRole::EndpointOnly => "Managed computer",
                kaaval_cluster::enrollment::EnrolledRole::ConsoleOnly => "Console only",
                kaaval_cluster::enrollment::EnrolledRole::HouseholdAdmin => "Household admin",
                kaaval_cluster::enrollment::EnrolledRole::BackupDnsPeer => "Backup DNS peer",
            },
            software_version: d.software_version.clone(),
            applied_revision: d.applied_revision,
            revoked: d.revoked,
        })
        .collect();

    let recent_health = metrics.recent_upstream_health_at(
        state.wall_clock.unix_secs(),
        kaaval_dns::HEALTH_MAX_AGE_SECS,
    );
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
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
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
    use rand_core::RngCore as _;
    let mut bytes = [0u8; 4];
    rand_core::OsRng.fill_bytes(&mut bytes);
    let num = u32::from_be_bytes(bytes) % 1_000_000;
    let code = format!("{:03}-{:03}", num / 1000, num % 1000);
    let now_unix = state.wall_clock.unix_secs().max(0) as u64;
    let mut reg = peer_api::load_enrollment_registry(&state);
    reg.issue_token(&code, role, now_unix.saturating_add(900));
    peer_api::save_enrollment_registry(&state, &reg);
    render_status_page(
        &state,
        &session,
        host,
        in_desktop,
        Some(format!(
            "Single-use enrollment code (expires in 15 minutes): {code}"
        )),
        None,
    )
}

async fn enroll_revoke_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<EnrollRevokeForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let in_desktop = is_desktop_app_request(&headers);
    let mut reg = peer_api::load_enrollment_registry(&state);
    if reg.revoke(form.device_id.trim()) {
        peer_api::save_enrollment_registry(&state, &reg);
        render_status_page(
            &state,
            &session,
            host,
            in_desktop,
            Some("Enrolled computer revoked.".to_owned()),
            None,
        )
    } else {
        render_status_page(
            &state,
            &session,
            host,
            in_desktop,
            None,
            Some("Device not found.".to_owned()),
        )
    }
}

async fn diagnostics_update_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<DiagnosticsForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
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
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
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
            WebState::new(store, DEFAULT_SESSION_TTL, false).with_scanner(Arc::new(FakeScanner)),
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

        let tz_body = format!("csrf_token={csrf}&utc_offset_secs=-21600");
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
            &format!("GET /backup/download HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(bak_unauth.starts_with("HTTP/1.1 303"));

        let bak_ok = raw_http(
            addr,
            &format!(
                "GET /backup/download HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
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
        assert!(bad_csrf.contains("Session+check+failed"));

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
        assert!(page_after_sched.contains("scheduled scan"));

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
            routes_v2::run_scheduled_endpoint_scan_tick(
                &state,
                10_000,
                true,
                Some(scan_dir.clone())
            ),
            routes_v2::ScheduledScanTick::DeferredBattery
        );

        // Active manual scan prevents duplicate scheduled run.
        state
            .endpoint_scan_in_progress
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            routes_v2::run_scheduled_endpoint_scan_tick(
                &state,
                10_000,
                false,
                Some(scan_dir.clone())
            ),
            routes_v2::ScheduledScanTick::AlreadyRunning
        );
        state
            .endpoint_scan_in_progress
            .store(false, std::sync::atomic::Ordering::SeqCst);

        // First due run completes once and persists last_run_unix.
        assert_eq!(
            routes_v2::run_scheduled_endpoint_scan_tick(
                &state,
                10_000,
                false,
                Some(scan_dir.clone())
            ),
            routes_v2::ScheduledScanTick::Completed {
                missed_after_sleep: false
            }
        );
        // Immediate re-tick is not due.
        assert_eq!(
            routes_v2::run_scheduled_endpoint_scan_tick(
                &state,
                10_060,
                false,
                Some(scan_dir.clone())
            ),
            routes_v2::ScheduledScanTick::NotDue
        );

        // Reopening state (simulating restart) preserves last_run_unix and avoids duplicate run.
        let reopened_store = Store::open(&db_path).unwrap();
        let reopened = Arc::new(
            WebState::new(reopened_store, DEFAULT_SESSION_TTL, false)
                .with_endpoint_dir(endpoint_dir),
        );
        assert_eq!(
            routes_v2::run_scheduled_endpoint_scan_tick(
                &reopened,
                11_000,
                false,
                Some(scan_dir.clone())
            ),
            routes_v2::ScheduledScanTick::NotDue
        );

        // Clock jump past 2 intervals reports missed_after_sleep once.
        assert_eq!(
            routes_v2::run_scheduled_endpoint_scan_tick(&reopened, 20_000, false, Some(scan_dir)),
            routes_v2::ScheduledScanTick::Completed {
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
}
