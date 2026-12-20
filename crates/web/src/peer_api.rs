//! Opt-in, token-authenticated peer readiness endpoint (NK-305, NK-913, NK-923).
//!
//! Disabled by default (`404`) unless `NETKAAVAL_PEER_TOKEN` is set.
//! Returns strictly aggregate counters and policy revision; never exposes raw
//! browsing activity, device lists, passwords, or private keys.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::{constant_time_eq, WebState};

pub const PEER_TOKEN_ENV: &str = "NETKAAVAL_PEER_TOKEN";

pub(crate) async fn peer_status_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let expected = std::env::var(PEER_TOKEN_ENV).ok();
    peer_status_with_expected(state, headers, expected.as_deref())
}

fn peer_status_with_expected(
    state: Arc<WebState>,
    headers: HeaderMap,
    expected_opt: Option<&str>,
) -> Response {
    let Some(expected) = expected_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    if !constant_time_eq(expected.as_bytes(), provided.as_bytes()) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized peer token").into_response();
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
}
