//! Mobile companion QR pairing and scoped bearer-token API (`NK-926`, `NK-1029`, `NK-1030`).
//!
//! Raw bearer tokens are returned once on pairing and never persisted in SQLite or logs;
//! only SHA-256 digests are stored in [`AdminPairingRegistry`]. Paired phones are strictly
//! administration companions (`enrolled_as_resolver = false`).

use std::sync::Arc;

use axum::extract::{Form, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use kaaval_cluster::pairing::{
    build_pairing_uri, AdminPairingRegistry, PairedAdminDevice, PairingClaim,
};
use kaaval_cluster::qr::encode_qr;
use kaaval_cluster::{ClusterError, NodeId};

use crate::{hash_session_token, random_token_hex, session_cookie_header, WebState};

/// SQLite settings key storing pairing invites and SHA-256-hashed paired phone credentials.
pub const PAIRED_ADMINS_SETTING: &str = "paired_admin_devices_v1";

/// Default lifetime of a single-use QR pairing invitation (10 minutes).
pub const MOBILE_PAIRING_TTL_SECS: u64 = 600;

/// Output produced when an authenticated desktop admin issues a phone pairing invitation.
pub struct IssuedPairingQr {
    pub code: String,
    pub host_fingerprint: Option<String>,
    pub pairing_uri: Option<String>,
    pub qr_svg: Option<String>,
}

#[derive(serde::Deserialize)]
pub(crate) struct PairRedeemForm {
    code: String,
    device_id: String,
    label: String,
    host_fingerprint: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct MobilePauseForm {
    minutes: i64,
}

fn read_pairing_registry(store: &kaaval_storage::Store) -> AdminPairingRegistry {
    store
        .get_setting(PAIRED_ADMINS_SETTING)
        .ok()
        .flatten()
        .map(|raw| AdminPairingRegistry::deserialize(&raw))
        .unwrap_or_default()
}

pub(crate) fn load_pairing_registry(state: &WebState) -> AdminPairingRegistry {
    state
        .store
        .lock()
        .map(|store| read_pairing_registry(&store))
        .unwrap_or_default()
}

/// Change the registry while holding the store lock, so a code cannot be redeemed twice and a
/// revocation cannot be undone (`NK-1134`). Fails if the change could not be saved.
pub(crate) fn update_pairing_registry<R>(
    state: &WebState,
    change: impl FnOnce(&mut AdminPairingRegistry) -> R,
) -> Result<R, String> {
    let mut store = state.store.lock().map_err(|_| "Store lock poisoned.")?;
    let mut reg = read_pairing_registry(&store);
    let result = change(&mut reg);
    store
        .set_setting(PAIRED_ADMINS_SETTING, &reg.serialize())
        .map_err(|e| e.to_string())?;
    Ok(result)
}

#[cfg(test)]
pub(crate) fn save_pairing_registry(state: &WebState, reg: &AdminPairingRegistry) {
    let mut store = state.store.lock().unwrap();
    store
        .set_setting(PAIRED_ADMINS_SETTING, &reg.serialize())
        .unwrap();
}

/// Active LAN TLS certificate SHA-256 fingerprint, when TLS is configured.
pub fn active_tls_fingerprint(state: &WebState) -> Option<String> {
    let cert_path = state.tls_cert_path.as_ref()?;
    crate::tls::cert_sha256_fingerprint(cert_path).ok()
}

pub(crate) fn generate_pairing_token(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut bytes = vec![0u8; len];
    use rand_core::RngCore as _;
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
        .collect()
}

/// Issue a single-use pairing code and, when LAN TLS is configured, a pinned SVG QR code.
pub(crate) fn issue_mobile_pairing_qr(state: &WebState, request_host: &str) -> IssuedPairingQr {
    let host_fp = active_tls_fingerprint(state);
    let trimmed_host = request_host.trim();
    // Use a 24-char base32 token (~120 bits entropy) when it fits the QR payload limit;
    // fall back to 16 chars (~80 bits) only for unusually long hostnames.
    let mut code = generate_pairing_token(24);
    if let Some(fp) = host_fp.as_deref() {
        if build_pairing_uri(trimmed_host, fp, &code).is_err() {
            code = generate_pairing_token(16);
        }
    }

    let now_unix = state.wall_clock.unix_secs().max(0) as u64;
    let host_id = NodeId::new(&state.node_id).unwrap_or_else(|| NodeId::new("kaaval").unwrap());
    let stored_fp = host_fp.as_deref().unwrap_or("no-tls");

    // A code that could not be saved is never accepted, so showing it is harmless.
    let _ = update_pairing_registry(state, |reg| {
        reg.issue_invite(&code, host_id, stored_fp, now_unix, MOBILE_PAIRING_TTL_SECS);
    });

    let (pairing_uri, qr_svg) = match host_fp.as_deref() {
        Some(fp) => match build_pairing_uri(trimmed_host, fp, &code) {
            Ok(uri) => {
                let svg = encode_qr(uri.as_bytes()).ok().map(|m| m.to_svg(5));
                (Some(uri), svg)
            }
            Err(_) => (None, None),
        },
        None => (None, None),
    };

    IssuedPairingQr {
        code,
        host_fingerprint: host_fp,
        pairing_uri,
        qr_svg,
    }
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

fn json_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        body,
    )
        .into_response()
}

fn verify_paired_bearer(
    state: &WebState,
    headers: &HeaderMap,
) -> Result<PairedAdminDevice, Response> {
    let raw_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(token) = raw_token else {
        return Err(json_response(
            StatusCode::UNAUTHORIZED,
            "{\"error\":\"missing_bearer_token\"}".to_owned(),
        ));
    };
    let token_hash = hash_session_token(token);
    let reg = load_pairing_registry(state);
    match reg.find_authorized_by_credential(&token_hash) {
        Some(dev) => Ok(dev.clone()),
        None => Err(json_response(
            StatusCode::UNAUTHORIZED,
            "{\"error\":\"invalid_or_revoked_device\"}".to_owned(),
        )),
    }
}

/// `POST /api/admin/pair`: redeem a single-use QR pairing code for a revocable bearer token.
pub(crate) async fn pair_redeem_handler(
    State(state): State<Arc<WebState>>,
    Form(form): Form<PairRedeemForm>,
) -> Response {
    let device_id = form.device_id.trim();
    let label = form.label.trim();
    if device_id.is_empty() || label.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            "{\"error\":\"device_id_and_label_required\"}".to_owned(),
        );
    }

    let raw_token = random_token_hex();
    let token_hash = hash_session_token(&raw_token);
    let now_unix = state.wall_clock.unix_secs().max(0) as u64;
    // Failed attempts are saved too, because repeated ones cancel pending codes.
    let redeemed = update_pairing_registry(&state, |reg| {
        reg.redeem_pending_invite(
            form.code.trim(),
            form.host_fingerprint.trim(),
            PairingClaim {
                device_id: device_id.to_owned(),
                label: label.to_owned(),
                credential_fingerprint: token_hash,
            },
            now_unix,
        )
        .cloned()
    });
    let Ok(redeemed) = redeemed else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "{\"error\":\"pairing_not_saved\"}".to_owned(),
        );
    };
    match redeemed {
        Ok(dev) => {
            let body = format!(
                "{{\"device_id\":\"{}\",\"label\":\"{}\",\"token\":\"{}\",\"enrolled_as_resolver\":{}}}",
                json_escape(&dev.device_id),
                json_escape(&dev.label),
                json_escape(&raw_token),
                dev.enrolled_as_resolver,
            );
            json_response(StatusCode::OK, body)
        }
        Err(err) => {
            let (status, code) = match err {
                ClusterError::InvalidPairingCode => (StatusCode::FORBIDDEN, "invalid_code"),
                ClusterError::PairingCodeExpired => (StatusCode::FORBIDDEN, "expired_code"),
                ClusterError::PairingCodeUsed => (StatusCode::FORBIDDEN, "code_already_used"),
                ClusterError::UntrustedPeer(_) => {
                    (StatusCode::FORBIDDEN, "host_fingerprint_mismatch")
                }
                _ => (StatusCode::BAD_REQUEST, "pairing_failed"),
            };
            json_response(status, format!("{{\"error\":\"{code}\"}}"))
        }
    }
}

/// `GET /api/mobile/summary`: return minimal household status for a paired mobile companion.
pub(crate) async fn mobile_summary_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let dev = match verify_paired_bearer(&state, &headers) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let revision = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.active_revision().ok())
        .unwrap_or(0);
    let (paused_until, allowed, blocked, security_blocks) =
        if let Some(ref handle) = state.dns_handle {
            let m = handle.metrics();
            (
                handle.filtering_paused_until().unwrap_or(0),
                m.allowed_queries,
                m.blocked_queries,
                m.security_blocks,
            )
        } else {
            (0, 0, 0, 0)
        };
    let now_unix = state.wall_clock.unix_secs();
    let paused = paused_until > now_unix;
    let body = format!(
        "{{\"status\":\"running\",\"host_id\":\"{}\",\"device_label\":\"{}\",\"revision\":{},\"paused\":{},\"pause_scope\":\"family_restrictions\",\"security_active\":true,\"paused_until_unix\":{},\"allowed_queries\":{},\"blocked_queries\":{},\"security_blocks\":{},\"enrolled_as_resolver\":false}}",
        json_escape(&state.node_id),
        json_escape(&dev.label),
        revision,
        paused,
        paused_until,
        allowed,
        blocked,
        security_blocks,
    );
    json_response(StatusCode::OK, body)
}

/// `POST /api/mobile/pause`: pause (`5`, `15`, `60`) or resume (`0`) family restrictions.
pub(crate) async fn mobile_pause_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<MobilePauseForm>,
) -> Response {
    if let Err(resp) = verify_paired_bearer(&state, &headers) {
        return resp;
    }
    if !matches!(form.minutes, 0 | 5 | 15 | 60) {
        return json_response(
            StatusCode::BAD_REQUEST,
            "{\"error\":\"minutes_must_be_0_5_15_or_60\"}".to_owned(),
        );
    }
    let now_unix = state.wall_clock.unix_secs();
    let until = if form.minutes == 0 {
        0
    } else {
        now_unix.saturating_add(form.minutes * 60)
    };
    if let Ok(mut store) = state.store.lock() {
        let _ = crate::save_family_pause_until(&mut store, until);
    }
    if let Some(ref handle) = state.dns_handle {
        handle.pause_filtering_until(until);
    }
    json_response(
        StatusCode::OK,
        format!(
            "{{\"paused\":{},\"pause_scope\":\"family_restrictions\",\"security_active\":true,\"paused_until_unix\":{}}}",
            until > now_unix,
            until
        ),
    )
}

/// `POST /api/mobile/session`: exchange a valid paired-device token for a dashboard cookie.
pub(crate) async fn mobile_session_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let dev = match verify_paired_bearer(&state, &headers) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let now = state.clock.now();
    let session = match state.sessions.lock() {
        Ok(mut sessions) => sessions.create_for_phone(now, &dev.credential_fingerprint),
        Err(_) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "{\"error\":\"session_store_unavailable\"}".to_owned(),
            );
        }
    };
    state.persist_session(&session);
    let cookie = session_cookie_header(
        &session.id,
        crate::DEFAULT_SESSION_TTL,
        state.secure_cookies,
    );
    let mut resp = json_response(
        StatusCode::OK,
        format!(
            "{{\"csrf_token\":\"{}\",\"dashboard_path\":\"/\"}}",
            json_escape(&session.csrf_token)
        ),
    );
    if let Ok(hv) = axum::http::HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, WebState, DEFAULT_SESSION_TTL};
    use kaaval_storage::Store;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn http_req(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        form_body: Option<&str>,
    ) -> String {
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
        if let Some(tok) = bearer {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if let Some(body) = form_body {
            req.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
            req.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        } else {
            req.push_str("\r\n");
        }
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    fn extract_json_str(body: &str, key: &str) -> String {
        let needle = format!("\"{key}\":\"");
        let start = body.find(&needle).unwrap() + needle.len();
        let end = body[start..].find('"').unwrap() + start;
        body[start..end].to_owned()
    }

    #[tokio::test]
    async fn pairing_summary_pause_session_and_revocation_flow() {
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        let app = build_router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Issue a pairing invite with a deterministic TLS fingerprint for testing.
        let host_fp = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let now_unix = state.wall_clock.unix_secs().max(0) as u64;
        let host_id = NodeId::new(&state.node_id).unwrap();
        let mut reg = AdminPairingRegistry::new();
        reg.issue_invite("482-910", host_id, host_fp, now_unix, 600);
        save_pairing_registry(&state, &reg);

        // Wrong host fingerprint rejected.
        let wrong_fp = http_req(
            addr,
            "POST",
            "/api/admin/pair",
            None,
            Some("code=482-910&device_id=phone-1&label=Parent+iPhone&host_fingerprint=wrong"),
        )
        .await;
        assert!(wrong_fp.starts_with("HTTP/1.1 403"), "{wrong_fp}");

        // Valid pairing succeeds and returns a raw bearer token once.
        let ok = http_req(
            addr,
            "POST",
            "/api/admin/pair",
            None,
            Some(&format!(
                "code=482-910&device_id=phone-1&label=Parent+iPhone&host_fingerprint={host_fp}"
            )),
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(ok.contains("\"enrolled_as_resolver\":false"));
        let token = extract_json_str(&ok, "token");
        assert_eq!(token.len(), 64);

        // Raw token must never be persisted in SQLite settings.
        let stored_raw = state
            .store
            .lock()
            .unwrap()
            .get_setting(PAIRED_ADMINS_SETTING)
            .unwrap()
            .unwrap();
        assert!(!stored_raw.contains(&token));
        assert!(stored_raw.contains(&hash_session_token(&token)));

        // Replaying the same pairing code is rejected.
        let replay = http_req(
            addr,
            "POST",
            "/api/admin/pair",
            None,
            Some(&format!(
                "code=482-910&device_id=phone-2&label=Other&host_fingerprint={host_fp}"
            )),
        )
        .await;
        assert!(replay.starts_with("HTTP/1.1 403"), "{replay}");

        // Summary requires bearer token and works when authorized.
        let unauth = http_req(addr, "GET", "/api/mobile/summary", None, None).await;
        assert!(unauth.starts_with("HTTP/1.1 401"), "{unauth}");

        let summary = http_req(addr, "GET", "/api/mobile/summary", Some(&token), None).await;
        assert!(summary.starts_with("HTTP/1.1 200"), "{summary}");
        assert!(summary.contains("\"device_label\":\"Parent iPhone\""));
        assert!(summary.contains("\"enrolled_as_resolver\":false"));

        // Pause works for allowed durations and rejects invalid ones.
        let bad_pause = http_req(
            addr,
            "POST",
            "/api/mobile/pause",
            Some(&token),
            Some("minutes=999"),
        )
        .await;
        assert!(bad_pause.starts_with("HTTP/1.1 400"), "{bad_pause}");

        let pause_ok = http_req(
            addr,
            "POST",
            "/api/mobile/pause",
            Some(&token),
            Some("minutes=15"),
        )
        .await;
        assert!(pause_ok.starts_with("HTTP/1.1 200"), "{pause_ok}");

        // Session exchange yields a dashboard cookie.
        let sess = http_req(addr, "POST", "/api/mobile/session", Some(&token), None).await;
        assert!(sess.starts_with("HTTP/1.1 200"), "{sess}");
        assert!(sess.contains("set-cookie: nk_session="), "{sess}");

        // Revoking the device immediately denies all mobile endpoints.
        let mut r2 = load_pairing_registry(&state);
        assert!(r2.revoke("phone-1"));
        save_pairing_registry(&state, &r2);

        let after_revoke = http_req(addr, "GET", "/api/mobile/summary", Some(&token), None).await;
        assert!(after_revoke.starts_with("HTTP/1.1 401"), "{after_revoke}");
    }

    #[tokio::test]
    async fn pairing_invite_burns_after_five_failed_attempts_and_persists_state() {
        let store = Store::open_in_memory().unwrap();
        let state = Arc::new(WebState::new(store, DEFAULT_SESSION_TTL, false));
        let app = build_router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let issued = issue_mobile_pairing_qr(&state, "192.168.68.51:8443");
        assert!(issued.code.len() >= 16);
        let fp = issued.host_fingerprint.as_deref().unwrap_or("no-tls");

        for _ in 0..5 {
            let bad = http_req(
                addr,
                "POST",
                "/api/admin/pair",
                None,
                Some(&format!(
                    "code=BADTOKEN12345678&device_id=evil&label=Evil&host_fingerprint={fp}"
                )),
            )
            .await;
            assert!(bad.starts_with("HTTP/1.1 403"), "{bad}");
        }

        // Real code must now be rejected because failed attempts persisted and burned it.
        let burned = http_req(
            addr,
            "POST",
            "/api/admin/pair",
            None,
            Some(&format!(
                "code={}&device_id=phone-ok&label=Phone&host_fingerprint={fp}",
                issued.code
            )),
        )
        .await;
        assert!(burned.starts_with("HTTP/1.1 403"), "{burned}");
        assert!(burned.contains("code_already_used"), "{burned}");
    }

    #[test]
    fn pairing_uri_with_high_entropy_token_encodes_qr() {
        let fp = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let token = generate_pairing_token(24);
        assert_eq!(token.len(), 24);
        let uri = build_pairing_uri("192.168.68.51:8443", fp, &token).unwrap();
        let svg = encode_qr(uri.as_bytes()).unwrap().to_svg(5);
        assert!(svg.contains("<svg"));
    }
}
