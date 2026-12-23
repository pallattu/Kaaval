//! Device filtering verification route and pure evaluator (`NK-909`, `NK-1022`).

use std::net::IpAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use kaaval_core::Action;

use crate::routes_v2::{format_relative_age, select_guide_dns_address};
use crate::{current_session, render_html, WebState};

pub(crate) const VERIFY_FRESH_WINDOW_SECS: i64 = 60 * 60;

pub(crate) struct VerificationOutcome {
    pub verified: bool,
    pub allowed_count: usize,
    pub blocked_count: usize,
    pub last_seen_ts: Option<i64>,
    pub reason: String,
}

pub(crate) const VERIFY_CONTROL_DOMAIN: &str = "example.com";
pub(crate) const VERIFY_TEST_BLOCK_DOMAIN: &str = "test-block.example";

fn domains_match_exact(entry_domain: &str, expected: &str) -> bool {
    entry_domain
        .trim_end_matches('.')
        .eq_ignore_ascii_case(expected.trim_end_matches('.'))
}

/// Evaluate per-device verification against designated allowed control and blocked test domains.
/// Unrelated background traffic alone can never pass verification (NK-909, NK-910).
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_device_verification_from_log(
    ip: IpAddr,
    is_gateway_proxy: bool,
    activity_log_enabled: bool,
    last_seen_ts: Option<i64>,
    entries: &[kaaval_dns::ActivityEntry],
    control_domain: &str,
    test_block_domain: &str,
    now_unix: i64,
    fresh_window_secs: i64,
) -> VerificationOutcome {
    let cutoff = now_unix.saturating_sub(fresh_window_secs);
    let mut allowed_control = 0usize;
    let mut blocked_test = 0usize;
    let mut total_allowed = 0usize;
    let mut total_blocked = 0usize;
    if activity_log_enabled {
        for e in entries {
            if e.client_ip == ip && e.timestamp_unix >= cutoff {
                if e.action == Action::Block {
                    total_blocked += 1;
                    if domains_match_exact(&e.domain, test_block_domain) {
                        blocked_test += 1;
                    }
                } else {
                    total_allowed += 1;
                    if domains_match_exact(&e.domain, control_domain) {
                        allowed_control += 1;
                    }
                }
            }
        }
    }
    let mut out = evaluate_device_verification(
        is_gateway_proxy,
        activity_log_enabled,
        last_seen_ts,
        allowed_control,
        blocked_test,
        now_unix,
        fresh_window_secs,
    );
    if !is_gateway_proxy && activity_log_enabled && !out.verified {
        if allowed_control == 0 && total_allowed > 0 && blocked_test > 0 {
            out.reason = format!(
                "Blocked test lookup for {test_block_domain} succeeded, but the allowed control domain ({control_domain}) has not been confirmed yet."
            );
        } else if blocked_test == 0 && total_blocked > 0 && allowed_control > 0 {
            out.reason = format!(
                "Allowed control lookup for {control_domain} succeeded, but the blocked test domain ({test_block_domain}) has not been confirmed yet."
            );
        } else if allowed_control == 0 && blocked_test == 0 && (total_allowed + total_blocked > 0) {
            out.reason = format!(
                "Background DNS traffic was seen, but neither designated test domain ({control_domain} allowed and {test_block_domain} blocked) has been confirmed in the last hour."
            );
        }
    }
    out.allowed_count = allowed_control;
    out.blocked_count = blocked_test;
    out
}

pub(crate) fn evaluate_device_verification(
    is_gateway_proxy: bool,
    activity_log_enabled: bool,
    last_seen_ts: Option<i64>,
    recent_allowed: usize,
    recent_blocked: usize,
    now_unix: i64,
    fresh_window_secs: i64,
) -> VerificationOutcome {
    if is_gateway_proxy {
        return VerificationOutcome {
            verified: false,
            allowed_count: recent_allowed,
            blocked_count: recent_blocked,
            last_seen_ts,
            reason: "This IP is your router gateway. Shared router DNS proxies cannot prove individual device filtering.".to_owned(),
        };
    }
    if !activity_log_enabled {
        return VerificationOutcome {
            verified: false,
            allowed_count: 0,
            blocked_count: 0,
            last_seen_ts,
            reason: "Activity logging is paused, so Kaaval cannot confirm fresh allowed and blocked test lookups for this device.".to_owned(),
        };
    }
    let is_fresh = last_seen_ts.is_some_and(|ts| ts >= now_unix.saturating_sub(fresh_window_secs))
        || (recent_allowed + recent_blocked > 0);
    if !is_fresh {
        return VerificationOutcome {
            verified: false,
            allowed_count: recent_allowed,
            blocked_count: recent_blocked,
            last_seen_ts,
            reason: "No fresh DNS lookups were observed in the last hour. Refresh the test sites on this device and check again.".to_owned(),
        };
    }
    if recent_allowed > 0 && recent_blocked > 0 {
        return VerificationOutcome {
            verified: true,
            allowed_count: recent_allowed,
            blocked_count: recent_blocked,
            last_seen_ts,
            reason: "Fresh allowed and blocked lookups were both confirmed for this device."
                .to_owned(),
        };
    }
    if recent_allowed > 0 {
        return VerificationOutcome {
            verified: false,
            allowed_count: recent_allowed,
            blocked_count: 0,
            last_seen_ts,
            reason: "Allowed traffic was seen, but no recent blocked test lookup has been confirmed yet. Visit a harmless test rule to verify blocking.".to_owned(),
        };
    }
    if recent_blocked > 0 {
        return VerificationOutcome {
            verified: false,
            allowed_count: 0,
            blocked_count: recent_blocked,
            last_seen_ts,
            reason: "Blocked traffic was seen, but no recent allowed control lookup was confirmed yet. Open example.com from this device to confirm normal browsing.".to_owned(),
        };
    }
    VerificationOutcome {
        verified: false,
        allowed_count: 0,
        blocked_count: 0,
        last_seen_ts,
        reason: "DNS contact was observed, but neither an allowed control nor a blocked test lookup was confirmed in the last hour.".to_owned(),
    }
}

#[derive(serde::Deserialize, Default)]
pub(crate) struct VerifyQuery {
    #[serde(default)]
    device: String,
}

struct VerifyDeviceChoice {
    ip: String,
    label: String,
}

#[derive(Template)]
#[template(path = "verify.html")]
struct VerifyTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    selected_ip: String,
    known_devices: Vec<VerifyDeviceChoice>,
    dns_listen_label: String,
    verified: bool,
    allowed_count: usize,
    blocked_count: usize,
    last_seen_label: String,
    reason: String,
}

pub(crate) async fn verify_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<VerifyQuery>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let selected_ip = query.device.trim().to_owned();
    let listen_addr = state.dns_handle.as_ref().map(|h| h.local_addr());
    let scan_local_ip = state
        .last_scan
        .lock()
        .ok()
        .and_then(|g| g.as_ref().and_then(|r| r.overview.local_ip))
        .map(IpAddr::V4);
    let detected_lan_ip = scan_local_ip.or_else(|| {
        listen_addr
            .filter(|a| a.ip().is_unspecified())
            .and_then(|_| kaaval_devices::detect_primary_lan_ipv4().map(IpAddr::V4))
    });
    let sel = select_guide_dns_address(listen_addr, detected_lan_ip);
    let dns_listen_label = if sel.has_copyable_ip && sel.port_ready {
        sel.host_ip_label
    } else if sel.has_copyable_ip {
        format!("{}:{}", sel.host_ip_label, sel.listen_port)
    } else {
        sel.host_ip_label
    };
    let known_devices: Vec<VerifyDeviceChoice> = state
        .store
        .lock()
        .ok()
        .map(|s| {
            s.load_devices()
                .unwrap_or_default()
                .into_iter()
                .map(|d| VerifyDeviceChoice {
                    ip: d.ip.to_string(),
                    label: format!("{} ({})", d.display_name, d.ip),
                })
                .collect()
        })
        .unwrap_or_default();
    let now_unix = state.wall_clock.unix_secs();
    let (mut verified, mut allowed_count, mut blocked_count, mut last_seen_label, mut reason) = (
        false,
        0usize,
        0usize,
        "Never".to_owned(),
        "No DNS lookups have been observed from this address yet. Check its DNS settings, VPN/Private Relay, or Wi-Fi network.".to_owned(),
    );
    if let Ok(ip) = selected_ip.parse::<IpAddr>() {
        if let Some(ref handle) = state.dns_handle {
            let last_seen = handle
                .seen_clients()
                .into_iter()
                .find(|(addr, _)| *addr == ip)
                .map(|(_, ts)| ts);
            let is_gateway = state
                .last_scan
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .and_then(|r| r.overview.gateway_ip)
                .map(IpAddr::V4)
                == Some(ip);
            let activity_on = handle.activity_log_enabled();
            let log_entries = if activity_on {
                handle.activity_log()
            } else {
                Vec::new()
            };
            let outcome = compute_device_verification_from_log(
                ip,
                is_gateway,
                activity_on,
                last_seen,
                &log_entries,
                VERIFY_CONTROL_DOMAIN,
                VERIFY_TEST_BLOCK_DOMAIN,
                now_unix,
                VERIFY_FRESH_WINDOW_SECS,
            );
            verified = outcome.verified;
            allowed_count = outcome.allowed_count;
            blocked_count = outcome.blocked_count;
            last_seen_label = outcome
                .last_seen_ts
                .map(|ts| format_relative_age(ts, now_unix))
                .unwrap_or_else(|| "Never".to_owned());
            reason = outcome.reason;
        } else {
            reason = "DNS resolver is not attached in this session.".to_owned();
        }
    } else if !selected_ip.is_empty() {
        reason = format!("'{selected_ip}' is not a valid IPv4 or IPv6 address.");
    }
    render_html(
        VerifyTemplate {
            title: "Verify filtering",
            authenticated: true,
            active_nav: "guide",
            csrf_token: session.csrf_token,
            selected_ip,
            known_devices,
            dns_listen_label,
            verified,
            allowed_count,
            blocked_count,
            last_seen_label,
            reason,
        },
        StatusCode::OK,
    )
}
