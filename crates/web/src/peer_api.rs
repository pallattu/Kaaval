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
use kaaval_cluster::enrollment::{EnrolledRole, EnrollmentError, EnrollmentRegistry};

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

pub(crate) async fn peer_status_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let expected = std::env::var(PEER_TOKEN_ENV).ok();
    peer_status_with_expected(state, headers, expected.as_deref())
}

pub(crate) async fn peer_snapshot_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let expected = std::env::var(PEER_TOKEN_ENV).ok();
    peer_snapshot_with_expected(state, headers, expected.as_deref())
}

fn peer_snapshot_with_expected(
    state: Arc<WebState>,
    headers: HeaderMap,
    expected_opt: Option<&str>,
) -> Response {
    if let Some(resp) = verify_peer_auth(&headers, expected_opt) {
        return resp;
    }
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
    let body = format!(
        "{{\"schema_version\":1,\"node_id\":\"{}\",\"revision\":{},\"default_action\":\"{default_action}\",\"rules\":{rules_json}}}",
        json_escape(&state.node_id),
        snapshot.revision(),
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
    headers: HeaderMap,
    Form(req): Form<EnrollRequest>,
) -> Response {
    let expected = std::env::var(PEER_TOKEN_ENV).ok();
    peer_enroll_with_expected(state, headers, req, expected.as_deref())
}

pub(crate) fn load_enrollment_registry(state: &WebState) -> EnrollmentRegistry {
    let (raw, rev) = state
        .store
        .lock()
        .ok()
        .map(|s| {
            (
                s.get_setting(ENROLLMENT_SETTING).ok().flatten(),
                s.active_revision().unwrap_or(0),
            )
        })
        .unwrap_or((None, 0));
    let mut reg = raw
        .as_deref()
        .and_then(|t| EnrollmentRegistry::deserialize(t).ok())
        .unwrap_or_else(|| EnrollmentRegistry::new(rev));
    reg.publish_revision(rev);
    reg
}

pub(crate) fn save_enrollment_registry(state: &WebState, reg: &EnrollmentRegistry) {
    if let Ok(mut store) = state.store.lock() {
        let _ = store.set_setting(ENROLLMENT_SETTING, &reg.serialize());
    }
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
    let mut reg = load_enrollment_registry(&state);
    let now_unix = state.wall_clock.unix_secs().max(0) as u64;
    match reg.enroll(&req.code, &req.device_id, &req.software_version, now_unix) {
        Ok(dev) => {
            let role = match dev.role {
                EnrolledRole::EndpointOnly => "endpoint",
                EnrolledRole::ConsoleOnly => "console",
                EnrolledRole::HouseholdAdmin => "admin",
                EnrolledRole::BackupDnsPeer => "backup_dns",
            };
            let body = format!(
                "{{\"device_id\":\"{}\",\"role\":\"{role}\",\"applied_revision\":{}}}",
                json_escape(&dev.device_id),
                dev.applied_revision
            );
            save_enrollment_registry(&state, &reg);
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
    let expected = std::env::var(PEER_TOKEN_ENV).ok();
    peer_checkin_with_expected(state, headers, req, expected.as_deref())
}

fn peer_checkin_with_expected(
    state: Arc<WebState>,
    headers: HeaderMap,
    req: CheckInRequest,
    expected_opt: Option<&str>,
) -> Response {
    if let Some(resp) = verify_peer_auth(&headers, expected_opt) {
        return resp;
    }
    let mut reg = load_enrollment_registry(&state);
    let now_unix = state.wall_clock.unix_secs().max(0) as u64;
    match reg.check_in(&req.device_id, req.applied_revision, now_unix) {
        Ok(target_rev) => {
            save_enrollment_registry(&state, &reg);
            let target_json = match target_rev {
                Some(r) => r.to_string(),
                None => "null".to_owned(),
            };
            let body = format!(
                "{{\"latest_revision\":{},\"update_to_revision\":{target_json}}}",
                reg.latest_revision()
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
    let expected = std::env::var(PEER_TOKEN_ENV).ok();
    peer_activity_with_expected(state, headers, query, expected.as_deref())
}

fn peer_activity_with_expected(
    state: Arc<WebState>,
    headers: HeaderMap,
    query: ActivitySyncQuery,
    expected_opt: Option<&str>,
) -> Response {
    if let Some(resp) = verify_peer_auth(&headers, expected_opt) {
        return resp;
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

fn json_escape(s: &str) -> String {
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
    if let Some(resp) = verify_peer_auth(&headers, expected_opt) {
        return resp;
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

        // Snapshot exposes rules & revision without activity history or secrets.
        let snap =
            peer_snapshot_with_expected(state.clone(), headers.clone(), Some("cluster-tok-1"));
        assert_eq!(snap.status(), StatusCode::OK);
        let snap_text =
            String::from_utf8(to_bytes(snap.into_body(), 4096).await.unwrap().to_vec()).unwrap();
        assert!(snap_text.contains("\"blocked.example\""));
        assert!(!snap_text.contains("client_ip"));
        assert!(!snap_text.contains("password"));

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
}
