//! Serve the administration dashboard and handle authenticated requests.

mod auth;
mod diagnostics;

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use askama::Template;
use axum::extract::{Form, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use netkaaval_core::{Action, DomainPattern, Rule, RuleId, RuleScope};
use netkaaval_dns::{Clock, DnsHandle, DnsMetricsSnapshot, SystemClock};
use netkaaval_storage::Store;

pub use auth::{
    clear_session_cookie_header, constant_time_eq, extract_session_cookie, hash_password,
    origin_matches_host, session_cookie_header, verify_password, Session, SessionStore,
    ADMIN_HASH_SETTING, MIN_PASSWORD_LEN, SESSION_COOKIE_NAME,
};
pub use diagnostics::{DiagnosticEvent, DiagnosticsStore, MAX_RETENTION_DAYS};

/// Embedded stylesheet served without external CDNs, fonts, or JS toolchains.
const DASHBOARD_CSS: &str = include_str!("../../../assets/dashboard.css");

/// Default session lifetime (2 hours).
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(2 * 60 * 60);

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
pub struct WebState {
    pub store: Mutex<Store>,
    pub sessions: Mutex<SessionStore>,
    pub diagnostics: Mutex<DiagnosticsStore>,
    pub clock: Arc<dyn Clock>,
    pub dns_handle: Option<DnsHandle>,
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
        Self {
            store: Mutex::new(store),
            sessions: Mutex::new(SessionStore::new(session_ttl)),
            diagnostics: Mutex::new(DiagnosticsStore::default()),
            clock,
            dns_handle,
            secure_cookies,
        }
    }

    /// Offline administrator password recovery helper (clears all active sessions).
    pub fn reset_admin_password(&self, new_password: &str) -> Result<(), String> {
        let hash = hash_password(new_password)?;
        let mut store = self.store.lock().map_err(|_| "store lock poisoned")?;
        store
            .set_setting(ADMIN_HASH_SETTING, &hash)
            .map_err(|e| e.to_string())?;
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

    fn sync_dns_policy(&self, snapshot: netkaaval_policy::PolicySnapshot) {
        if let Some(ref handle) = self.dns_handle {
            handle.update_policy(snapshot);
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
        .route("/", get(root_redirect))
        .route("/assets/dashboard.css", get(serve_css))
        .route("/setup", get(setup_page).post(setup_submit))
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", post(logout_submit))
        .route("/rules", get(rules_page).post(create_rule_submit))
        .route(
            "/rules/{id}/edit",
            get(edit_rule_page).post(edit_rule_submit),
        )
        .route("/rules/{id}/delete", post(delete_rule_submit))
        .route("/status", get(status_page))
        .route("/diagnostics", post(diagnostics_update_submit))
        .route("/diagnostics/delete", post(diagnostics_delete_submit))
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
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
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

async fn root_redirect(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    if current_session(&state, &headers).is_some() {
        Redirect::to("/rules").into_response()
    } else {
        Redirect::to("/login").into_response()
    }
}

fn current_session(state: &WebState, headers: &HeaderMap) -> Option<Session> {
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let token = extract_session_cookie(cookie)?;
    let now = state.clock.now();
    state.sessions.lock().ok()?.get(&token, now)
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
    error: Option<String>,
}

struct RuleRow {
    id: String,
    pattern: String,
    is_allow: bool,
    scope: String,
    note: String,
}

#[derive(Template)]
#[template(path = "rules.html")]
struct RulesTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    revision: u64,
    rules: Vec<RuleRow>,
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

#[derive(Template)]
#[template(path = "status.html")]
struct StatusTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    healthy: bool,
    revision: u64,
    allowed_queries: u64,
    blocked_queries: u64,
    cache_hits: u64,
    upstream_requests: u64,
    upstream_failures: u64,
    malformed_queries: u64,
    raw_history_enabled: bool,
    diagnostics_enabled: bool,
    retention_days: u32,
    stored_diagnostics: usize,
    flash: Option<String>,
    error: Option<String>,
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

#[derive(serde::Deserialize)]
struct CreateRuleForm {
    csrf_token: String,
    id: String,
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
    let cookie = session_cookie_header(&session.id, DEFAULT_SESSION_TTL, state.secure_cookies);
    ([(header::SET_COOKIE, cookie)], Redirect::to("/rules")).into_response()
}

async fn login_page(State(state): State<Arc<WebState>>) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    render_html(
        LoginTemplate {
            title: "Sign in",
            authenticated: false,
            active_nav: "",
            csrf_token: String::new(),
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
        return render_html(
            LoginTemplate {
                title: "Sign in",
                authenticated: false,
                active_nav: "",
                csrf_token: String::new(),
                error: Some("Incorrect password.".to_owned()),
            },
            StatusCode::UNAUTHORIZED,
        );
    }
    let now = state.clock.now();
    let session = state.sessions.lock().unwrap().create(now);
    let cookie = session_cookie_header(&session.id, DEFAULT_SESSION_TTL, state.secure_cookies);
    ([(header::SET_COOKIE, cookie)], Redirect::to("/rules")).into_response()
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
    let clear = clear_session_cookie_header(state.secure_cookies);
    ([(header::SET_COOKIE, clear)], Redirect::to("/login")).into_response()
}

async fn rules_page(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    render_rules_page(&state, &session, None, None, StatusCode::OK)
}

fn render_rules_page(
    state: &WebState,
    session: &Session,
    flash: Option<String>,
    error: Option<String>,
    status: StatusCode,
) -> Response {
    let snapshot = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.load_active_snapshot().ok())
        .unwrap_or_else(netkaaval_policy::PolicySnapshot::allow_all);
    let rules = snapshot.rules().iter().map(rule_to_row).collect::<Vec<_>>();
    render_html(
        RulesTemplate {
            title: "Domain rules",
            authenticated: true,
            active_nav: "rules",
            csrf_token: session.csrf_token.clone(),
            revision: snapshot.revision(),
            rules,
            flash,
            error,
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

    let Some(rule_id) = RuleId::new(form.id) else {
        return render_rules_page(
            &state,
            &session,
            None,
            Some("Rule ID must be 1 to 64 printable characters.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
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
    let note = trimmed_note(&form.note);
    let rule = Rule {
        id: rule_id.clone(),
        scope: RuleScope::Household,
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
        .unwrap_or_else(netkaaval_policy::PolicySnapshot::allow_all);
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

async fn status_page(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    render_status_page(&state, &session, None, None)
}

fn render_status_page(
    state: &WebState,
    session: &Session,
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
    let (raw_history_enabled, diagnostics_enabled, retention_days, stored_diagnostics) = state
        .diagnostics
        .lock()
        .map(|mut d| {
            d.prune_expired(now);
            (
                d.raw_history_enabled,
                d.diagnostics_enabled,
                d.retention_days,
                d.len(),
            )
        })
        .unwrap_or((false, false, 0, 0));

    render_html(
        StatusTemplate {
            title: "Resolver status",
            authenticated: true,
            active_nav: "status",
            csrf_token: session.csrf_token.clone(),
            healthy: metrics.upstream_failures == 0,
            revision,
            allowed_queries: metrics.allowed_queries,
            blocked_queries: metrics.blocked_queries,
            cache_hits: metrics.cache_hits,
            upstream_requests: metrics.upstream_requests,
            upstream_failures: metrics.upstream_failures,
            malformed_queries: metrics.malformed_queries,
            raw_history_enabled,
            diagnostics_enabled,
            retention_days,
            stored_diagnostics,
            flash,
            error,
        },
        StatusCode::OK,
    )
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
    render_status_page(
        &state,
        &session,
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
    render_status_page(
        &state,
        &session,
        Some("Stored diagnostics deleted.".to_owned()),
        None,
    )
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

    async fn raw_http(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).await.unwrap();
        out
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
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        let app = build_router(state);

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
        assert!(setup_resp.contains("location: /rules"));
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
    }
}
