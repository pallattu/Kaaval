//! Opt-in, token-authenticated peer endpoints (NK-301..NK-305, NK-913, NK-923, NK-946).
//!
//! Disabled by default (`404`) unless `KAAVAL_PEER_TOKEN` is set.
//! `/api/peer/status` returns strictly aggregate counters and policy revision.
//! `/api/peer/snapshot` returns active policy rules/profiles (never activity history or secrets).
//! `/api/peer/enroll` and `/api/peer/checkin` persist least-privilege enrolled computers.
//! `/api/peer/activity` additionally requires explicit opt-in via
//! `activity_sync_enabled = true` in local settings.

use std::sync::Arc;

use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use kaaval_cluster::enrollment::{
    EnrolledDevice, EnrolledRole, EnrollmentError, EnrollmentRegistry,
};

use crate::{constant_time_eq, WebState};

pub const PEER_TOKEN_ENV: &str = "KAAVAL_PEER_TOKEN";
pub const ACTIVITY_SYNC_SETTING: &str = "activity_sync_enabled";
pub const ENROLLMENT_SETTING: &str = "enrolled_devices_v1";

#[derive(serde::Deserialize)]
pub(crate) struct EnrollRequest {
    code: String,
    device_id: String,
    software_version: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct CheckInRequest {
    device_id: String,
    applied_revision: u64,
}

#[derive(serde::Deserialize, Default)]
pub(crate) struct ActivitySyncQuery {
    #[serde(default)]
    since_unix: i64,
    #[serde(default = "default_sync_limit")]
    limit: usize,
}

fn default_sync_limit() -> usize {
    200
}

enum PeerAuth {
    LegacyClusterToken,
    Device(EnrolledDevice),
}

fn verify_peer_auth(headers: &HeaderMap, expected_opt: Option<&str>) -> Option<Response> {
    let Some(expected) = expected_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Some(StatusCode::NOT_FOUND.into_response());
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    if !constant_time_eq(expected.as_bytes(), provided.as_bytes()) {
        return Some((StatusCode::UNAUTHORIZED, "Unauthorized peer token").into_response());
    }
    None
}

/// Authenticate using either a per-device revocable bearer token or the optional
/// legacy shared `KAAVAL_PEER_TOKEN` (NK-1042).
fn authenticate_peer(
    state: &WebState,
    headers: &HeaderMap,
    expected_opt: Option<&str>,
) -> Result<PeerAuth, Response> {
    let expected = expected_opt.map(str::trim).filter(|s| !s.is_empty());
    let reg = load_enrollment_registry(state);
    let has_devices = reg.has_credentialed_devices();
    if expected.is_none() && !has_devices {
        return Err(StatusCode::NOT_FOUND.into_response());
    }
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    if !provided.is_empty() {
        let token_hash = crate::hash_session_token(provided);
        if let Some(dev) = reg.find_authorized_by_credential(&token_hash) {
            return Ok(PeerAuth::Device(dev.clone()));
        }
        if let Some(exp) = expected {
            if constant_time_eq(exp.as_bytes(), provided.as_bytes()) {
                return Ok(PeerAuth::LegacyClusterToken);
            }
        }
    }
    Err((StatusCode::UNAUTHORIZED, "Unauthorized peer token").into_response())
}

fn resolve_peer_token(state: &WebState) -> Option<String> {
    state
        .peer_token_override
        .clone()
        .or_else(|| std::env::var(PEER_TOKEN_ENV).ok())
}

pub(crate) async fn peer_status_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let expected = resolve_peer_token(&state);
    peer_status_with_expected(state, headers, expected.as_deref())
}

pub(crate) async fn peer_snapshot_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let expected = resolve_peer_token(&state);
    peer_snapshot_with_expected(state, headers, expected.as_deref())
}

fn peer_snapshot_with_expected(
    state: Arc<WebState>,
    headers: HeaderMap,
    expected_opt: Option<&str>,
) -> Response {
    // Device names and hardware addresses go only to roles that may also read activity.
    let include_devices = match authenticate_peer(&state, &headers, expected_opt) {
        Ok(PeerAuth::LegacyClusterToken) => true,
        Ok(PeerAuth::Device(dev)) if dev.role.can_read_snapshot() => dev.role.can_read_activity(),
        Ok(PeerAuth::Device(_)) => {
            return (
                StatusCode::FORBIDDEN,
                "Device role is not permitted to read policy snapshots",
            )
                .into_response();
        }
        Err(resp) => return resp,
    };
    let Ok(store) = state.store.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Ok(snapshot) = store.load_active_snapshot() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut rules_json = String::from("[");
    for (idx, rule) in snapshot.rules().iter().enumerate() {
        if idx > 0 {
            rules_json.push(',');
        }
        let action = match rule.action {
            kaaval_core::Action::Allow => "allow",
            kaaval_core::Action::Block => "block",
        };
        let scope = match &rule.scope {
            kaaval_core::RuleScope::Household => "\"household\"".to_owned(),
            kaaval_core::RuleScope::Profile(id) => format!("\"{}\"", json_escape(id.as_str())),
        };
        rules_json.push_str(&format!(
            "{{\"id\":\"{}\",\"pattern\":\"{}\",\"action\":\"{action}\",\"scope\":{scope}}}",
            json_escape(rule.id.as_str()),
            json_escape(&rule.pattern.to_string()),
        ));
    }
    rules_json.push(']');
    let default_action = match snapshot.household_default() {
        kaaval_core::Action::Allow => "allow",
        kaaval_core::Action::Block => "block",
    };
    let Ok(profiles) = store.load_profiles() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let profiles_tsv = crate::peer_sync::serialize_peer_profiles(&profiles);
    let Ok(household_fields) =
        crate::peer_sync::household_json_fields(&store, include_devices, json_escape)
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let lists_tsv = store
        .get_setting(crate::security_store::IMPORTED_LISTS_SETTING)
        .ok()
        .flatten()
        .map(|raw| crate::security_store::active_sections(&raw))
        .unwrap_or_default();
    let security_exceptions_tsv = store
        .get_setting(crate::security_store::SECURITY_EXCEPTIONS_SETTING)
        .ok()
        .flatten()
        .unwrap_or_default();
    let body = format!(
        "{{\"schema_version\":1,\"node_id\":\"{}\",\"revision\":{},\"default_action\":\"{default_action}\",\"rules\":{rules_json},{household_fields}\"profiles_tsv\":\"{}\",\"lists_tsv\":\"{}\",\"security_exceptions_tsv\":\"{}\"}}",
        json_escape(&state.node_id),
        snapshot.revision(),
        json_escape(&profiles_tsv),
        json_escape(&lists_tsv),
        json_escape(&security_exceptions_tsv),
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

pub(crate) async fn peer_enroll_handler(
    State(state): State<Arc<WebState>>,
    client: crate::client::ClientAddr,
    headers: HeaderMap,
    Form(req): Form<EnrollRequest>,
) -> Response {
    let expected = resolve_peer_token(&state);
    if let Some(resp) = verify_peer_auth(&headers, expected.as_deref()) {
        return resp;
    }
    // Repeated wrong codes cancel pending ones, so also stop one client from doing that forever.
    let now_unix = state.wall_clock.unix_secs();
    let may_try = state
        .enroll_failures
        .lock()
        .is_ok_and(|mut limiter| limiter.begin_attempt(client, now_unix));
    if !may_try {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed enrollment attempts. Wait 15 minutes and try again.",
        )
            .into_response();
    }
    let resp = peer_enroll_with_expected(Arc::clone(&state), headers, req, expected.as_deref());
    if resp.status().is_success() {
        if let Ok(mut limiter) = state.enroll_failures.lock() {
            limiter.succeeded(client);
        }
    }
    resp
}

fn read_enrollment_registry(store: &kaaval_storage::Store) -> EnrollmentRegistry {
    let rev = store.active_revision().unwrap_or(0);
    let mut reg = store
        .get_setting(ENROLLMENT_SETTING)
        .ok()
        .flatten()
        .map(|raw| EnrollmentRegistry::deserialize(&raw))
        .unwrap_or_else(|| EnrollmentRegistry::new(rev));
    reg.publish_revision(rev);
    reg
}

pub(crate) fn load_enrollment_registry(state: &WebState) -> EnrollmentRegistry {
    match state.store.lock() {
        Ok(store) => read_enrollment_registry(&store),
        Err(_) => EnrollmentRegistry::new(0),
    }
}

/// Change the registry while holding the store lock, so no other request can change it between
/// the load and the save (`NK-1134`). Fails if the change could not be saved.
pub(crate) fn update_enrollment_registry<R>(
    state: &WebState,
    change: impl FnOnce(&mut EnrollmentRegistry) -> R,
) -> Result<R, String> {
    let mut store = state.store.lock().map_err(|_| "Store lock poisoned.")?;
    let mut reg = read_enrollment_registry(&store);
    let result = change(&mut reg);
    store
        .set_setting(ENROLLMENT_SETTING, &reg.serialize())
        .map_err(|e| e.to_string())?;
    Ok(result)
}

#[cfg(test)]
pub(crate) fn save_enrollment_registry(state: &WebState, reg: &EnrollmentRegistry) {
    let mut store = state.store.lock().unwrap();
    store
        .set_setting(ENROLLMENT_SETTING, &reg.serialize())
        .unwrap();
}

fn peer_enroll_with_expected(
    state: Arc<WebState>,
    headers: HeaderMap,
    req: EnrollRequest,
    expected_opt: Option<&str>,
) -> Response {
    if let Some(resp) = verify_peer_auth(&headers, expected_opt) {
        return resp;
    }
    let now_unix = state.wall_clock.unix_secs().max(0) as u64;
    let raw_device_token = crate::random_token_hex();
    let credential_hash = crate::hash_session_token(&raw_device_token);
    // Wrong codes are saved too, because repeated ones cancel pending codes.
    let enrolled = update_enrollment_registry(&state, |reg| {
        reg.enroll_with_credential(
            &req.code,
            &req.device_id,
            &req.software_version,
            Some(credential_hash),
            now_unix,
        )
        .cloned()
    });
    let Ok(enrolled) = enrolled else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Enrollment not saved").into_response();
    };
    match enrolled {
        Ok(dev) => {
            let role = match dev.role {
                EnrolledRole::EndpointOnly => "endpoint",
                EnrolledRole::ConsoleOnly => "console",
                EnrolledRole::HouseholdAdmin => "admin",
                EnrolledRole::BackupDnsPeer => "backup_dns",
            };
            let body = format!(
                "{{\"device_id\":\"{}\",\"role\":\"{role}\",\"applied_revision\":{},\"device_token\":\"{}\"}}",
                json_escape(&dev.device_id),
                dev.applied_revision,
                json_escape(&raw_device_token)
            );
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                body,
            )
                .into_response()
        }
        Err(err) => {
            let status = match err {
                EnrollmentError::InvalidToken
                | EnrollmentError::ExpiredToken
                | EnrollmentError::TokenAlreadyUsed => StatusCode::FORBIDDEN,
                _ => StatusCode::BAD_REQUEST,
            };
            (status, format!("{err:?}")).into_response()
        }
    }
}

pub(crate) async fn peer_checkin_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(req): Form<CheckInRequest>,
) -> Response {
    let expected = resolve_peer_token(&state);
    peer_checkin_with_expected(state, headers, req, expected.as_deref())
}

fn peer_checkin_with_expected(
    state: Arc<WebState>,
    headers: HeaderMap,
    req: CheckInRequest,
    expected_opt: Option<&str>,
) -> Response {
    match authenticate_peer(&state, &headers, expected_opt) {
        Ok(PeerAuth::LegacyClusterToken) => {}
        Ok(PeerAuth::Device(dev)) if dev.device_id == req.device_id => {}
        Ok(PeerAuth::Device(_)) => {
            return (
                StatusCode::FORBIDDEN,
                "Device token cannot check in as another device",
            )
                .into_response();
        }
        Err(resp) => return resp,
    }
    let now_unix = state.wall_clock.unix_secs().max(0) as u64;
    let checked_in = update_enrollment_registry(&state, |reg| {
        reg.check_in(&req.device_id, req.applied_revision, now_unix)
            .map(|target| (target, reg.latest_revision()))
    });
    let Ok(checked_in) = checked_in else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Check-in not saved").into_response();
    };
    match checked_in {
        Ok((target_rev, latest_revision)) => {
            let target_json = match target_rev {
                Some(r) => r.to_string(),
                None => "null".to_owned(),
            };
            let body = format!(
                "{{\"latest_revision\":{latest_revision},\"update_to_revision\":{target_json}}}"
            );
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                body,
            )
                .into_response()
        }
        Err(EnrollmentError::RevokedDevice) => {
            (StatusCode::FORBIDDEN, "device revoked").into_response()
        }
        Err(EnrollmentError::UnknownDevice) => {
            (StatusCode::NOT_FOUND, "unknown device").into_response()
        }
        Err(err) => (StatusCode::CONFLICT, format!("{err:?}")).into_response(),
    }
}

pub(crate) async fn peer_activity_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<ActivitySyncQuery>,
) -> Response {
    let expected = resolve_peer_token(&state);
    peer_activity_with_expected(state, headers, query, expected.as_deref())
}

fn peer_activity_with_expected(
    state: Arc<WebState>,
    headers: HeaderMap,
    query: ActivitySyncQuery,
    expected_opt: Option<&str>,
) -> Response {
    match authenticate_peer(&state, &headers, expected_opt) {
        Ok(PeerAuth::LegacyClusterToken) => {}
        Ok(PeerAuth::Device(dev)) if dev.role.can_read_activity() => {}
        Ok(PeerAuth::Device(_)) => {
            return (
                StatusCode::FORBIDDEN,
                "Device role is not permitted to read activity history",
            )
                .into_response();
        }
        Err(resp) => return resp,
    }
    let sync_enabled = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_setting(ACTIVITY_SYNC_SETTING).ok().flatten())
        .is_some_and(|v| v == "true");
    if !sync_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    state.flush_activity_to_store();
    let Some(ref act_store) = state.activity_store else {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            "{\"entries\":[]}".to_owned(),
        )
            .into_response();
    };
    let now_unix = state.wall_clock.unix_secs();
    let entries = act_store
        .lock()
        .ok()
        .and_then(|mut s| {
            s.since_retained(
                query.since_unix,
                now_unix,
                kaaval_storage::DEFAULT_ACTIVITY_RETENTION_SECS,
                query.limit,
            )
            .ok()
        })
        .unwrap_or_default();
    let mut json = String::from("{\"entries\":[");
    for (idx, e) in entries.iter().enumerate() {
        if idx > 0 {
            json.push(',');
        }
        let profile_json = match &e.profile_id {
            Some(p) => format!("\"{}\"", json_escape(p)),
            None => "null".to_owned(),
        };
        json.push_str(&format!(
            "{{\"node_id\":\"{}\",\"timestamp_unix\":{},\"client_ip\":\"{}\",\"profile_id\":{profile_json},\"domain\":\"{}\",\"action\":\"{}\",\"reason\":\"{}\"}}",
            json_escape(&e.node_id),
            e.timestamp_unix,
            json_escape(&e.client_ip),
            json_escape(&e.domain),
            json_escape(&e.action),
            json_escape(&e.reason),
        ));
    }
    json.push_str("]}");
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        json,
    )
        .into_response()
}

pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn peer_status_with_expected(
    state: Arc<WebState>,
    headers: HeaderMap,
    expected_opt: Option<&str>,
) -> Response {
    match authenticate_peer(&state, &headers, expected_opt) {
        Ok(PeerAuth::LegacyClusterToken) => {}
        Ok(PeerAuth::Device(dev)) if dev.role.can_read_status() => {}
        Ok(PeerAuth::Device(_)) => return StatusCode::FORBIDDEN.into_response(),
        Err(resp) => return resp,
    }

    let revision = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.active_revision().ok())
        .unwrap_or(0);
    let metrics = state.metrics();
    let recent_health = metrics.recent_upstream_health_at(
        state.wall_clock.unix_secs(),
        kaaval_dns::HEALTH_MAX_AGE_SECS,
    );
    let health_state = match (state.dns_handle.is_some(), recent_health) {
        (false, _) => "detached",
        (true, Some(true)) => "healthy",
        (true, Some(false)) => "degraded",
        (true, None) => "idle",
    };
    let dns_healthy = state.dns_handle.is_some() && recent_health == Some(true);
    let security_lists = state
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

    let body = format!(
        "{{\"revision\":{revision},\"dns_healthy\":{dns_healthy},\"health_state\":\"{health_state}\",\"security_lists\":{security_lists},\"allowed_queries\":{},\"blocked_queries\":{},\"security_blocks\":{},\"lifetime_upstream_failures\":{}}}",
        metrics.allowed_queries,
        metrics.blocked_queries,
        metrics.security_blocks,
        metrics.upstream_failures
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use kaaval_storage::Store;
    use std::time::Duration;

    #[tokio::test]
    async fn peer_status_disabled_by_default_and_checks_bearer_token() {
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::new(store, Duration::from_secs(60), false));
        let mut headers = HeaderMap::new();

        // Without token configured, disabled (404).
        let r = peer_status_with_expected(state.clone(), headers.clone(), None);
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // With token configured, missing/wrong token returns 401; matching token returns JSON summary.
        let r_unauth =
            peer_status_with_expected(state.clone(), headers.clone(), Some("test-secret-peer-tok"));
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

        headers.insert(
            header::AUTHORIZATION,
            "Bearer test-secret-peer-tok".parse().unwrap(),
        );
        let r_ok = peer_status_with_expected(state, headers, Some("test-secret-peer-tok"));
        assert_eq!(r_ok.status(), StatusCode::OK);
        let bytes = to_bytes(r_ok.into_body(), 4096).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(text.contains("\"revision\":"));
        assert!(text.contains("\"security_lists\":"));
        assert!(!text.contains("domain"));
    }

    #[tokio::test]
    async fn peer_activity_requires_both_token_and_opt_in_setting() {
        let store = Store::open_in_memory().unwrap();
        let mut act = kaaval_storage::ActivityStore::open_in_memory().unwrap();
        let now = kaaval_dns::WallClock::unix_secs(&kaaval_dns::SystemWallClock);
        let fresh_ts = now - 60;
        let stale_ts = now - kaaval_storage::DEFAULT_ACTIVITY_RETENTION_SECS - 60;
        act.record_batch(
            &[
                kaaval_storage::StoredActivityEntry {
                    node_id: "node-1".to_owned(),
                    timestamp_unix: stale_ts,
                    client_ip: "192.0.2.5".to_owned(),
                    profile_id: Some("kids".to_owned()),
                    domain: "stale.example".to_owned(),
                    action: "allow".to_owned(),
                    reason: "rule".to_owned(),
                },
                kaaval_storage::StoredActivityEntry {
                    node_id: "node-1".to_owned(),
                    timestamp_unix: fresh_ts,
                    client_ip: "192.0.2.5".to_owned(),
                    profile_id: Some("kids".to_owned()),
                    domain: "example.com".to_owned(),
                    action: "allow".to_owned(),
                    reason: "rule".to_owned(),
                },
            ],
            fresh_ts,
            kaaval_storage::DEFAULT_ACTIVITY_RETENTION_SECS * 2,
            100,
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "Bearer test-secret-peer-tok".parse().unwrap(),
        );

        // Opt-in setting defaults to disabled -> 404 even with valid Bearer token.
        let state_off =
            Arc::new(WebState::new(store, Duration::from_secs(60), false).with_activity_store(act));
        let r_off = peer_activity_with_expected(
            state_off.clone(),
            headers.clone(),
            ActivitySyncQuery {
                since_unix: 0,
                limit: 10,
            },
            Some("test-secret-peer-tok"),
        );
        assert_eq!(r_off.status(), StatusCode::NOT_FOUND);

        // Enable opt-in setting -> returns JSON entries for incremental sync.
        state_off
            .store
            .lock()
            .unwrap()
            .set_setting(ACTIVITY_SYNC_SETTING, "true")
            .unwrap();
        let r_on = peer_activity_with_expected(
            state_off,
            headers,
            ActivitySyncQuery {
                since_unix: 0,
                limit: 10,
            },
            Some("test-secret-peer-tok"),
        );
        assert_eq!(r_on.status(), StatusCode::OK);
        let body = to_bytes(r_on.into_body(), 4096).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("\"node_id\":\"node-1\""));
        assert!(text.contains("\"domain\":\"example.com\""));
        assert!(!text.contains("stale.example"));
    }

    #[tokio::test]
    async fn peer_snapshot_enrollment_catchup_and_revocation_work_offline_friendly() {
        use kaaval_core::{Action, DomainPattern, Rule, RuleId, RuleScope};

        let mut store = Store::open_in_memory().unwrap();
        let mut reg = EnrollmentRegistry::new(0);
        reg.issue_token("JOIN-42", EnrolledRole::EndpointOnly, u64::MAX);
        store
            .set_setting(ENROLLMENT_SETTING, &reg.serialize())
            .unwrap();
        let state = Arc::new(WebState::new(store, Duration::from_secs(60), false));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "Bearer cluster-tok-1".parse().unwrap(),
        );

        // Enroll managed laptop (single-use token).
        let enr = peer_enroll_with_expected(
            state.clone(),
            headers.clone(),
            EnrollRequest {
                code: "JOIN-42".to_owned(),
                device_id: "laptop-lab".to_owned(),
                software_version: "0.0.3".to_owned(),
            },
            Some("cluster-tok-1"),
        );
        assert_eq!(enr.status(), StatusCode::OK);

        // Replay rejected.
        let replay = peer_enroll_with_expected(
            state.clone(),
            headers.clone(),
            EnrollRequest {
                code: "JOIN-42".to_owned(),
                device_id: "laptop-evil".to_owned(),
                software_version: "0.0.3".to_owned(),
            },
            Some("cluster-tok-1"),
        );
        assert_eq!(replay.status(), StatusCode::FORBIDDEN);

        // Controller publishes a new rule revision.
        state
            .store
            .lock()
            .unwrap()
            .upsert_rule(Rule {
                id: RuleId::new("r1").unwrap(),
                scope: RuleScope::Household,
                pattern: DomainPattern::parse("blocked.example").unwrap(),
                action: Action::Block,
                note: None,
            })
            .unwrap();

        // NK-1025: Store a recovery code hash in settings and confirm /api/peer/snapshot never leaks it.
        state
            .store
            .lock()
            .unwrap()
            .set_setting(
                crate::auth::RECOVERY_CODE_HASH_SETTING,
                "$argon2id$v=19$m=19456,t=2,p=1$secret$hash",
            )
            .unwrap();

        // Snapshot exposes rules & revision without activity history or secrets.
        let snap =
            peer_snapshot_with_expected(state.clone(), headers.clone(), Some("cluster-tok-1"));
        assert_eq!(snap.status(), StatusCode::OK);
        let snap_text =
            String::from_utf8(to_bytes(snap.into_body(), 4096).await.unwrap().to_vec()).unwrap();
        assert!(snap_text.contains("\"blocked.example\""));
        assert!(!snap_text.contains("client_ip"));
        assert!(!snap_text.contains("password"));
        assert!(!snap_text.contains("recovery_code"));
        assert!(!snap_text.contains("$argon2"));

        // Laptop reconnects after missing update -> told to catch up.
        let ci = peer_checkin_with_expected(
            state.clone(),
            headers.clone(),
            CheckInRequest {
                device_id: "laptop-lab".to_owned(),
                applied_revision: 0,
            },
            Some("cluster-tok-1"),
        );
        assert_eq!(ci.status(), StatusCode::OK);
        let ci_text =
            String::from_utf8(to_bytes(ci.into_body(), 4096).await.unwrap().to_vec()).unwrap();
        assert!(!ci_text.contains("\"update_to_revision\":null"));

        // Revoke device -> future check-in returns 403.
        let mut r2 = load_enrollment_registry(&state);
        assert!(r2.revoke("laptop-lab"));
        save_enrollment_registry(&state, &r2);
        let revoked = peer_checkin_with_expected(
            state,
            headers,
            CheckInRequest {
                device_id: "laptop-lab".to_owned(),
                applied_revision: 1,
            },
            Some("cluster-tok-1"),
        );
        assert_eq!(revoked.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn activity_24h_cutoff_enforced_across_local_peer_idle_restart_pause_and_clear() {
        use std::sync::atomic::{AtomicI64, Ordering};

        struct ManualWall(AtomicI64);
        impl kaaval_dns::WallClock for ManualWall {
            fn unix_secs(&self) -> i64 {
                self.0.load(Ordering::SeqCst)
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "kaaval-nk1019-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let act_path = dir.join("activity.db");

        let t0: i64 = 1_700_000_000;
        let ret = kaaval_storage::DEFAULT_ACTIVITY_RETENTION_SECS;
        let wall = Arc::new(ManualWall(AtomicI64::new(t0)));

        let mut act = kaaval_storage::ActivityStore::open(&act_path).unwrap();
        let entry = |ts: i64, dom: &str| kaaval_storage::StoredActivityEntry {
            node_id: "n1".to_owned(),
            timestamp_unix: ts,
            client_ip: "192.0.2.10".to_owned(),
            profile_id: None,
            domain: dom.to_owned(),
            action: "allow".to_owned(),
            reason: "Allowed".to_owned(),
        };
        act.record_batch(
            &[
                entry(t0 - ret - 1, "past.example"),
                entry(t0 - ret, "edge.example"),
                entry(t0 - ret + 1, "inside.example"),
            ],
            t0 - ret - 10,
            ret * 2,
            100,
        )
        .unwrap();

        let mut store = Store::open_in_memory().unwrap();
        store.set_setting(ACTIVITY_SYNC_SETTING, "true").unwrap();
        let state = Arc::new(
            WebState::new(store, Duration::from_secs(60), false)
                .with_activity_store(act)
                .with_wall_clock(wall.clone()),
        );

        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer sync-tok".parse().unwrap());

        // At t0: edge.example (exact cutoff) and inside.example visible; past.example gone.
        let r1 = peer_activity_with_expected(
            state.clone(),
            headers.clone(),
            ActivitySyncQuery {
                since_unix: 0,
                limit: 20,
            },
            Some("sync-tok"),
        );
        let b1 = String::from_utf8(to_bytes(r1.into_body(), 4096).await.unwrap().to_vec()).unwrap();
        assert!(!b1.contains("past.example"));
        assert!(b1.contains("edge.example"));
        assert!(b1.contains("inside.example"));

        let local1 = state
            .activity_store
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .recent(t0, ret, 20)
            .unwrap();
        assert_eq!(local1.len(), 2);

        // Advance clock by 2 seconds while completely idle (no new DNS traffic) and flush.
        wall.0.store(t0 + 2, Ordering::SeqCst);
        state.flush_activity_to_store();
        drop(state);

        // Reopen activity.db (restart) -> expired rows stay gone.
        let mut reopened = kaaval_storage::ActivityStore::open(&act_path).unwrap();
        let after_restart = reopened.recent(t0 + 2, ret, 20).unwrap();
        assert!(after_restart.is_empty());
        assert_eq!(reopened.count().unwrap(), 0);

        // Record a fresh row, clear it, reopen -> stays gone.
        reopened
            .record_batch(&[entry(t0 + 2, "fresh.example")], t0 + 2, ret, 100)
            .unwrap();
        assert_eq!(reopened.count().unwrap(), 1);
        reopened.clear().unwrap();
        drop(reopened);

        let reopened2 = kaaval_storage::ActivityStore::open(&act_path).unwrap();
        assert_eq!(reopened2.count().unwrap(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn privacy_backup_and_peer_defaults_exclude_history_while_paused_blocking_continues() {
        use kaaval_core::{Action, DomainPattern, Rule, RuleId, RuleScope};
        use kaaval_dns::{DnsConfig, DnsServer, WallClock};
        use tokio::net::UdpSocket;

        let dir = std::env::temp_dir().join(format!(
            "kaaval-nk863-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("kaaval.db");
        let backup_path = dir.join("backup.db");

        let mut store = Store::open(&db_path).unwrap();
        store
            .upsert_rule(Rule {
                id: RuleId::new("blk-private").unwrap(),
                scope: RuleScope::Household,
                pattern: DomainPattern::parse("blocked-priv.example").unwrap(),
                action: Action::Block,
                note: None,
            })
            .unwrap();
        let snap = store.load_effective_snapshot().unwrap();
        let mut act = kaaval_storage::ActivityStore::open_in_memory().unwrap();
        let now_unix = crate::SystemWallClock.unix_secs();
        act.record_batch(
            &[kaaval_storage::StoredActivityEntry {
                node_id: "n1".to_owned(),
                timestamp_unix: now_unix,
                client_ip: "192.0.2.55".to_owned(),
                profile_id: None,
                domain: "private-browsing.example".to_owned(),
                action: "allow".to_owned(),
                reason: "Allowed".to_owned(),
            }],
            now_unix,
            kaaval_storage::DEFAULT_ACTIVITY_RETENTION_SECS,
            100,
        )
        .unwrap();
        store.backup_to(&backup_path).unwrap();

        // Policy backup must never contain activity.db browsing history.
        let backup_bytes = std::fs::read(&backup_path).unwrap();
        let backup_lossy = String::from_utf8_lossy(&backup_bytes);
        assert!(!backup_lossy.contains("private-browsing.example"));

        let up_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        let dns_server = DnsServer::bind(DnsConfig::loopback(0, vec![up_addr]), snap)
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
                Duration::from_secs(60),
                false,
                Arc::new(kaaval_dns::SystemClock),
                Some(dns_handle.clone()),
            )
            .with_activity_store(act),
        );

        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer tok-863".parse().unwrap());

        // Default peer status excludes browsing history; activity endpoint is 404 by default.
        let st_resp = peer_status_with_expected(state.clone(), headers.clone(), Some("tok-863"));
        assert_eq!(st_resp.status(), StatusCode::OK);
        let st_body =
            String::from_utf8(to_bytes(st_resp.into_body(), 4096).await.unwrap().to_vec()).unwrap();
        assert!(!st_body.contains("private-browsing.example"));

        let act_off = peer_activity_with_expected(
            state.clone(),
            headers.clone(),
            ActivitySyncQuery {
                since_unix: 0,
                limit: 10,
            },
            Some("tok-863"),
        );
        assert_eq!(act_off.status(), StatusCode::NOT_FOUND);

        // Wrong token rejected even if opt-in is turned on.
        state
            .store
            .lock()
            .unwrap()
            .set_setting(ACTIVITY_SYNC_SETTING, "true")
            .unwrap();
        let bad_auth = peer_activity_with_expected(
            state.clone(),
            headers,
            ActivitySyncQuery {
                since_unix: 0,
                limit: 10,
            },
            Some("different-token"),
        );
        assert_eq!(bad_auth.status(), StatusCode::UNAUTHORIZED);

        // Pausing activity logging must NOT disable blocking, and must record zero new lookups.
        dns_handle.set_activity_log_enabled(false);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![
            0x33, 0x44, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in "blocked-priv.example".split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        client.send_to(&pkt, dns_addr).await.unwrap();
        let mut rbuf = [0u8; 512];
        let (n, _) = client.recv_from(&mut rbuf).await.unwrap();
        assert!(n >= 12);
        assert_eq!(rbuf[3] & 0x0F, 3); // NXDOMAIN block still enforced!
        assert!(dns_handle.activity_log().is_empty());

        state.flush_activity_to_store();
        assert_eq!(
            state
                .activity_store
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .count()
                .unwrap(),
            1
        );

        dns_handle.shutdown();
        dns_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn per_device_tokens_enforce_role_scope_identity_and_revocation() {
        let mut store = Store::open_in_memory().unwrap();
        store.set_setting(ACTIVITY_SYNC_SETTING, "true").unwrap();
        let mut reg = EnrollmentRegistry::new(0);
        reg.issue_token("JOIN-EP", EnrolledRole::EndpointOnly, u64::MAX);
        reg.issue_token("JOIN-BP", EnrolledRole::BackupDnsPeer, u64::MAX);
        store
            .set_setting(ENROLLMENT_SETTING, &reg.serialize())
            .unwrap();
        let state = Arc::new(WebState::new(store, Duration::from_secs(60), false));

        let mut cluster_hdrs = HeaderMap::new();
        cluster_hdrs.insert(
            header::AUTHORIZATION,
            "Bearer cluster-enroll-secret".parse().unwrap(),
        );

        let extract_tok = |json: &str| -> String {
            let needle = "\"device_token\":\"";
            let start = json.find(needle).unwrap() + needle.len();
            let end = json[start..].find('"').unwrap() + start;
            json[start..end].to_owned()
        };

        // Enroll EndpointOnly device and extract its per-device bearer token.
        let ep_resp = peer_enroll_with_expected(
            state.clone(),
            cluster_hdrs.clone(),
            EnrollRequest {
                code: "JOIN-EP".to_owned(),
                device_id: "laptop-ep".to_owned(),
                software_version: "0.0.5".to_owned(),
            },
            Some("cluster-enroll-secret"),
        );
        assert_eq!(ep_resp.status(), StatusCode::OK);
        let ep_body =
            String::from_utf8(to_bytes(ep_resp.into_body(), 4096).await.unwrap().to_vec()).unwrap();
        let ep_tok = extract_tok(&ep_body);
        assert_eq!(ep_tok.len(), 64);

        // Raw token must never be persisted in SQLite settings.
        let raw_saved = state
            .store
            .lock()
            .unwrap()
            .get_setting(ENROLLMENT_SETTING)
            .unwrap()
            .unwrap();
        assert!(!raw_saved.contains(&ep_tok));
        assert!(raw_saved.contains(&crate::hash_session_token(&ep_tok)));

        // Enroll BackupDnsPeer device.
        let bp_resp = peer_enroll_with_expected(
            state.clone(),
            cluster_hdrs,
            EnrollRequest {
                code: "JOIN-BP".to_owned(),
                device_id: "pi-backup".to_owned(),
                software_version: "0.0.5".to_owned(),
            },
            Some("cluster-enroll-secret"),
        );
        assert_eq!(bp_resp.status(), StatusCode::OK);
        let bp_body =
            String::from_utf8(to_bytes(bp_resp.into_body(), 4096).await.unwrap().to_vec()).unwrap();
        let bp_tok = extract_tok(&bp_body);

        let mut ep_hdrs = HeaderMap::new();
        ep_hdrs.insert(
            header::AUTHORIZATION,
            format!("Bearer {ep_tok}").parse().unwrap(),
        );
        let mut bp_hdrs = HeaderMap::new();
        bp_hdrs.insert(
            header::AUTHORIZATION,
            format!("Bearer {bp_tok}").parse().unwrap(),
        );

        // EndpointOnly works even without shared KAAVAL_PEER_TOKEN (expected_opt = None).
        assert_eq!(
            peer_status_with_expected(state.clone(), ep_hdrs.clone(), None).status(),
            StatusCode::OK
        );
        assert_eq!(
            peer_checkin_with_expected(
                state.clone(),
                ep_hdrs.clone(),
                CheckInRequest {
                    device_id: "laptop-ep".to_owned(),
                    applied_revision: 0,
                },
                None,
            )
            .status(),
            StatusCode::OK
        );
        // Cannot impersonate another device ID, read snapshots, or read activity history.
        assert_eq!(
            peer_checkin_with_expected(
                state.clone(),
                ep_hdrs.clone(),
                CheckInRequest {
                    device_id: "pi-backup".to_owned(),
                    applied_revision: 0,
                },
                None,
            )
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            peer_snapshot_with_expected(state.clone(), ep_hdrs.clone(), None).status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            peer_activity_with_expected(
                state.clone(),
                ep_hdrs.clone(),
                ActivitySyncQuery {
                    since_unix: 0,
                    limit: 10,
                },
                None,
            )
            .status(),
            StatusCode::FORBIDDEN
        );

        // BackupDnsPeer can read snapshots and activity sync when enabled.
        assert_eq!(
            peer_snapshot_with_expected(state.clone(), bp_hdrs.clone(), None).status(),
            StatusCode::OK
        );
        assert_eq!(
            peer_activity_with_expected(
                state.clone(),
                bp_hdrs,
                ActivitySyncQuery {
                    since_unix: 0,
                    limit: 10,
                },
                None,
            )
            .status(),
            StatusCode::OK
        );

        // Revoking laptop-ep immediately denies its token everywhere.
        let mut r2 = load_enrollment_registry(&state);
        assert!(r2.revoke("laptop-ep"));
        save_enrollment_registry(&state, &r2);
        assert_eq!(
            peer_status_with_expected(state, ep_hdrs, None).status(),
            StatusCode::UNAUTHORIZED
        );
    }
}
