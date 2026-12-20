//! Opt-in, token-authenticated peer endpoints (NK-305, NK-913, NK-923).
//!
//! Disabled by default (`404`) unless `NETKAAVAL_PEER_TOKEN` is set.
//! `/api/peer/status` returns strictly aggregate counters and policy revision.
//! `/api/peer/activity` additionally requires explicit opt-in via
//! `activity_sync_enabled = true` in local settings.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::{constant_time_eq, WebState};

pub const PEER_TOKEN_ENV: &str = "NETKAAVAL_PEER_TOKEN";
pub const ACTIVITY_SYNC_SETTING: &str = "activity_sync_enabled";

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
    let entries = act_store
        .lock()
        .ok()
        .and_then(|mut s| s.since(query.since_unix, query.limit).ok())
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
    let dns_healthy = state.dns_handle.is_some() && metrics.upstream_failures == 0;
    let security_lists = state
        .lists
        .lock()
        .ok()
        .map(|map| {
            use netkaaval_policy::lists::ListCategory;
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
        "{{\"revision\":{revision},\"dns_healthy\":{dns_healthy},\"security_lists\":{security_lists},\"allowed_queries\":{},\"blocked_queries\":{},\"security_blocks\":{}}}",
        metrics.allowed_queries, metrics.blocked_queries, metrics.security_blocks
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
    use netkaaval_storage::Store;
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
        let mut act = netkaaval_storage::ActivityStore::open_in_memory().unwrap();
        act.record_batch(
            &[netkaaval_storage::StoredActivityEntry {
                node_id: "node-1".to_owned(),
                timestamp_unix: 100,
                client_ip: "192.0.2.5".to_owned(),
                profile_id: Some("kids".to_owned()),
                domain: "example.com".to_owned(),
                action: "allow".to_owned(),
                reason: "rule".to_owned(),
            }],
            100,
            86_400,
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
                since_unix: 50,
                limit: 10,
            },
            Some("test-secret-peer-tok"),
        );
        assert_eq!(r_on.status(), StatusCode::OK);
        let body = to_bytes(r_on.into_body(), 4096).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("\"node_id\":\"node-1\""));
        assert!(text.contains("\"domain\":\"example.com\""));
    }
}
