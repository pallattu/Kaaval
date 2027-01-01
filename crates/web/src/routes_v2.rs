//! Dashboard routes for Home overview, network scan, devices, profiles, schedules, and setup guide.

use std::net::IpAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use kaaval_core::{Action, DomainPattern, ProfileId, Rule, RuleId, RuleScope};
use kaaval_devices::{lookup_vendor, DeviceId, MacAddr};
use kaaval_policy::groups::BUILTIN_SERVICE_GROUPS;
use kaaval_policy::ProfilePolicy;
use kaaval_scheduler::{DaySet, LocalZone, ScheduleRule, TemporaryOverride, TimeWindow};
use kaaval_storage::StoredDevice;

use crate::{
    current_session, parse_action, render_html, slugify_id, validate_mutation, CsrfForm, Session,
    WebState,
};

use crate::endpoint_routes::{
    classify_endpoint_scan_status, detect_on_battery, endpoint_readiness, format_defs_age,
};
#[cfg(test)]
use crate::endpoint_routes::{
    discover_removable_volumes, parse_defs_manifest, update_definitions_from_https,
};
#[cfg(test)]
use crate::verify_routes::evaluate_device_verification;
use crate::verify_routes::{
    compute_device_verification_from_log, VERIFY_CONTROL_DOMAIN, VERIFY_FRESH_WINDOW_SECS,
    VERIFY_TEST_BLOCK_DOMAIN,
};

pub const UTC_OFFSET_SETTING: &str = "utc_offset_secs";

/// IANA time zone name. [`UTC_OFFSET_SETTING`] is used when this is missing or empty.
pub const TIME_ZONE_SETTING: &str = "time_zone";

/// The household's time zone, or the fixed offset an older version stored (`NK-1143`).
pub(crate) fn load_time_zone(store: &kaaval_storage::Store) -> LocalZone {
    let setting = |key| store.get_setting(key).ok().flatten();
    setting(TIME_ZONE_SETTING)
        .and_then(|name| LocalZone::named(&name))
        .or_else(|| Some(LocalZone::Fixed(setting(UTC_OFFSET_SETTING)?.parse().ok()?)))
        .unwrap_or_default()
}
pub const ACTIVITY_LOG_SETTING: &str = "activity_log_enabled";
pub const GLOBAL_PAUSE_SETTING: &str = "filtering_paused_until_unix";
pub const FAMILY_PAUSE_SETTING: &str = "family_restrictions_paused_until_unix";

/// Load the family-restrictions pause deadline, preferring the explicit key and
/// falling back to the legacy `filtering_paused_until_unix` key (NK-821).
pub fn load_family_pause_until(store: &kaaval_storage::Store) -> i64 {
    let parse = |raw: String| raw.trim().parse::<i64>().ok().map(|v| v.max(0));
    store
        .get_setting(FAMILY_PAUSE_SETTING)
        .ok()
        .flatten()
        .and_then(parse)
        .or_else(|| {
            store
                .get_setting(GLOBAL_PAUSE_SETTING)
                .ok()
                .flatten()
                .and_then(parse)
        })
        .unwrap_or(0)
}

/// Persist the family-restrictions pause deadline to both the new explicit key
/// and the legacy key so rollbacks remain compatible (NK-821).
pub fn save_family_pause_until(
    store: &mut kaaval_storage::Store,
    until_unix: i64,
) -> Result<(), String> {
    let val = until_unix.max(0).to_string();
    store
        .set_setting(FAMILY_PAUSE_SETTING, &val)
        .map_err(|e| e.to_string())?;
    store
        .set_setting(GLOBAL_PAUSE_SETTING, &val)
        .map_err(|e| e.to_string())
}
pub const SAFE_SEARCH_SETTING: &str = "safe_search_profiles";
pub const LOCAL_REWRITES_SETTING: &str = "local_dns_rewrites";
pub const UNKNOWN_DEVICE_POLICY_SETTING: &str = "unknown_device_policy";
pub const KAAVAL_ROLE_SETTING: &str = "kaaval_role_v1";
pub const WIZARD_STEP_SETTING: &str = "wizard_step_v1";
pub const ENDPOINT_SCHEDULE_SETTING: &str = "endpoint_scan_schedule_v1";
pub const UPSTREAM_PRESET_SETTING: &str = "upstream_preset_v1";
pub const ENDPOINT_DEFS_LAST_UPDATE_SETTING: &str = "endpoint_defs_last_update_unix";
pub const DEFAULT_DEFS_MANIFEST_URL: &str = "https://kaaval.pallattu.dev/data/kaaval-defs.json";

pub(crate) fn role_display_label(role: &str) -> &'static str {
    match role {
        "endpoint" => "Protect this computer (endpoint only)",
        "network" => "Protect my entire home network",
        "both" => "Protect this computer and my home network",
        "connect" => "Connect to an existing Kaaval household",
        _ => "Not selected yet",
    }
}

#[derive(Template)]
#[template(path = "privacy.html")]
struct PrivacyTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    upstream_encrypted: bool,
    upstream_transport_label: String,
    upstream_servers_label: String,
    active_list_count: usize,
    tracker_pack_enabled: bool,
    activity_log_enabled: bool,
    diagnostics_enabled: bool,
    enrolled_device_count: usize,
    peer_activity_sharing_enabled: bool,
    checklist_items: Vec<crate::hygiene_checklist::HygieneChecklistViewItem>,
    checklist_done: usize,
    checklist_total: usize,
}

#[derive(serde::Deserialize)]
pub(crate) struct WizardRoleForm {
    csrf_token: String,
    role: String,
}

const DEVICE_RECENCY_WINDOW_SECS: i64 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct DeviceCounts {
    pub distinct_total: usize,
    pub new_dns_unseen: usize,
    pub active_recently: usize,
    pub last_dns_ts: i64,
}

pub(crate) fn compute_device_counts(
    saved_ips: &std::collections::BTreeSet<IpAddr>,
    scanned_ips: &std::collections::BTreeSet<IpAddr>,
    last_scan_ts: i64,
    seen_dns_clients: &[(IpAddr, i64)],
    now_unix: i64,
    recency_window_secs: i64,
) -> DeviceCounts {
    let cutoff = now_unix.saturating_sub(recency_window_secs);
    let mut distinct: std::collections::BTreeSet<IpAddr> = saved_ips.clone();
    let mut active_recently_set: std::collections::BTreeSet<IpAddr> =
        std::collections::BTreeSet::new();
    if last_scan_ts > 0 && last_scan_ts >= cutoff {
        distinct.extend(scanned_ips.iter().copied());
        active_recently_set.extend(scanned_ips.iter().copied());
    }
    let mut new_unseen_set: std::collections::BTreeSet<IpAddr> = std::collections::BTreeSet::new();
    let mut last_dns_ts = 0i64;

    for &(ip, ts) in seen_dns_clients {
        if ts > last_dns_ts {
            last_dns_ts = ts;
        }
        if ts >= cutoff {
            distinct.insert(ip);
            active_recently_set.insert(ip);
            if !saved_ips.contains(&ip) {
                new_unseen_set.insert(ip);
            }
        }
    }

    DeviceCounts {
        distinct_total: distinct.len(),
        new_dns_unseen: new_unseen_set.len(),
        active_recently: active_recently_set.len(),
        last_dns_ts,
    }
}

pub fn upstream_preset_servers(preset: &str) -> Option<(&'static str, Vec<std::net::SocketAddr>)> {
    let list: &[&str] = match preset.trim() {
        "quad9" => &["9.9.9.9:53", "149.112.112.112:53"],
        "cloudflare_security" => &["1.1.1.2:53", "1.0.0.2:53"],
        "cloudflare_family" => &["1.1.1.3:53", "1.0.0.3:53"],
        "cloudflare_unfiltered" => &["1.1.1.1:53", "1.0.0.1:53"],
        _ => return None,
    };
    let label = match preset.trim() {
        "quad9" => "Quad9 (malware & phishing)",
        "cloudflare_security" => "Cloudflare Security (malware)",
        "cloudflare_family" => "Cloudflare Family (malware + adult)",
        "cloudflare_unfiltered" => "Cloudflare Standard (unfiltered)",
        _ => unreachable!(),
    };
    let addrs = list.iter().filter_map(|s| s.parse().ok()).collect();
    Some((label, addrs))
}

#[derive(serde::Deserialize)]
pub(crate) struct UpstreamPresetForm {
    csrf_token: String,
    preset: String,
}

pub(crate) async fn upstream_preset_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<UpstreamPresetForm>,
) -> Response {
    if let Err(resp) = validate_mutation(&state, &headers, &form.csrf_token) {
        return resp;
    }
    let Some((label, addrs)) = upstream_preset_servers(&form.preset) else {
        return Redirect::to("/status?error=Unknown+upstream+DNS+preset#protective-dns")
            .into_response();
    };
    if let Some(ref handle) = state.dns_handle {
        if handle.upstream_summary().tls_server_name.is_some() {
            return Redirect::to(
                "/status?error=Encrypted+DoT+is+pinned+in+kaaval.conf;+update+upstream+and+server+name+there#protective-dns",
            )
            .into_response();
        }
        if let Err(e) = handle.update_upstream_servers(addrs) {
            return Redirect::to(&format!(
                "/status?error={}#protective-dns",
                pct_encode(&format!("Could not switch upstream: {e}"))
            ))
            .into_response();
        }
    }
    if let Ok(mut store) = state.store.lock() {
        let _ = store.set_setting(UPSTREAM_PRESET_SETTING, form.preset.trim());
    }
    Redirect::to(&format!(
        "/status?flash={}#protective-dns",
        pct_encode(&format!("Switched upstream DNS to {label}."))
    ))
    .into_response()
}

pub(crate) fn pct_encode(raw: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else if b == b' ' {
            out.push('+');
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

pub(crate) async fn privacy_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let (upstream_encrypted, upstream_transport_label, upstream_servers_label) = state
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
            match s.tls_server_name {
                Some(host) => (true, format!("Encrypted DNS-over-TLS ({host})"), servers),
                None => (false, "Plaintext UDP/TCP".to_owned(), servers),
            }
        })
        .unwrap_or_else(|| {
            (
                false,
                "DNS resolver not attached".to_owned(),
                "Not attached".to_owned(),
            )
        });
    let active_list_count = state
        .lists
        .lock()
        .ok()
        .map(|map| map.values().filter_map(|m| m.active()).count())
        .unwrap_or(0);
    let (
        tracker_pack_enabled,
        activity_setting_on,
        enrolled_device_count,
        peer_activity_sharing_enabled,
        checklist_raw,
    ) = state
        .store
        .lock()
        .ok()
        .map(|s| {
            let tracker = s
                .get_setting(crate::security_store::THREAT_FEEDS_SETTING)
                .ok()
                .flatten()
                .map(|r| {
                    crate::security_store::deserialize_feed_sources(&r)
                        .into_iter()
                        .any(|f| f.id == "ads-stevenblack" && f.enabled)
                })
                .unwrap_or(false);
            let act_on = s
                .get_setting(ACTIVITY_LOG_SETTING)
                .ok()
                .flatten()
                .map(|v| v != "false")
                .unwrap_or(true);
            let enrolled = s
                .get_setting(crate::peer_api::ENROLLMENT_SETTING)
                .ok()
                .flatten()
                .map(|raw| kaaval_cluster::enrollment::EnrollmentRegistry::deserialize(&raw))
                .map(|reg| reg.devices().filter(|d| !d.revoked).count())
                .unwrap_or(0);
            let peer_act = s
                .get_setting(crate::peer_api::ACTIVITY_SYNC_SETTING)
                .ok()
                .flatten()
                .is_some_and(|v| v == "true");
            let checklist = s
                .get_setting(crate::hygiene_checklist::HYGIENE_CHECKLIST_SETTING)
                .ok()
                .flatten()
                .unwrap_or_default();
            (tracker, act_on, enrolled, peer_act, checklist)
        })
        .unwrap_or((false, true, 0, false, String::new()));
    let (checklist_items, checklist_done, checklist_total) =
        crate::hygiene_checklist::build_checklist_view(&checklist_raw);
    let activity_log_enabled = state
        .dns_handle
        .as_ref()
        .map(|h| h.activity_log_enabled())
        .unwrap_or(activity_setting_on);
    let diagnostics_enabled = state
        .diagnostics
        .lock()
        .map(|d| d.diagnostics_enabled)
        .unwrap_or(false);

    render_html(
        PrivacyTemplate {
            title: "Privacy Protection",
            authenticated: true,
            active_nav: "privacy",
            csrf_token: session.csrf_token,
            upstream_encrypted,
            upstream_transport_label,
            upstream_servers_label,
            active_list_count,
            tracker_pack_enabled,
            activity_log_enabled,
            diagnostics_enabled,
            enrolled_device_count,
            peer_activity_sharing_enabled,
            checklist_items,
            checklist_done,
            checklist_total,
        },
        StatusCode::OK,
    )
}

pub(crate) async fn privacy_checklist_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    let csrf_token = fields
        .iter()
        .find(|(k, _)| k == "csrf_token")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    if let Err(resp) = validate_mutation(&state, &headers, csrf_token) {
        return resp;
    }
    let action = fields
        .iter()
        .find(|(k, _)| k == "action")
        .map(|(_, v)| v.as_str())
        .unwrap_or("save");
    let serialized = if action == "reset" {
        String::new()
    } else {
        let raw_csv = fields
            .iter()
            .filter(|(k, _)| k == "item")
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let parsed = crate::hygiene_checklist::parse_checked_ids(&raw_csv);
        crate::hygiene_checklist::serialize_checked_ids(&parsed)
    };
    if let Ok(mut s) = state.store.lock() {
        let _ = s.set_setting(
            crate::hygiene_checklist::HYGIENE_CHECKLIST_SETTING,
            &serialized,
        );
    }
    Redirect::to("/privacy#hygiene-checklist").into_response()
}

pub(crate) async fn wizard_role_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<WizardRoleForm>,
) -> Response {
    if let Err(resp) = validate_mutation(&state, &headers, &form.csrf_token) {
        return resp;
    }
    let role = match form.role.trim() {
        "endpoint" | "network" | "both" | "connect" => form.role.trim(),
        _ => "network",
    };
    if let Ok(mut s) = state.store.lock() {
        let _ = s.set_setting(KAAVAL_ROLE_SETTING, role);
    }
    let next_mode = match role {
        "endpoint" => "host",
        "connect" => "one-device",
        _ => "whole-home",
    };
    Redirect::to(&format!("/wizard?step=2&mode={next_mode}")).into_response()
}

pub(crate) struct RewriteRow {
    pub domain: String,
    pub ip: String,
}

pub(crate) fn parse_local_rewrites(raw: &str) -> std::collections::BTreeMap<String, IpAddr> {
    let mut map = std::collections::BTreeMap::new();
    for line in raw.lines() {
        let Some((d, ip_s)) = line.split_once('=') else {
            continue;
        };
        if let (Ok(domain), Ok(ip)) = (
            kaaval_core::DomainName::parse(d.trim()),
            ip_s.trim().parse::<IpAddr>(),
        ) {
            map.insert(domain.as_str().to_owned(), ip);
        }
    }
    map
}

fn format_local_rewrites(map: &std::collections::BTreeMap<String, IpAddr>) -> String {
    map.iter()
        .map(|(d, ip)| format!("{d}={ip}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(serde::Deserialize)]
pub(crate) struct RewriteForm {
    csrf_token: String,
    domain: String,
    ip: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct RewriteDeleteForm {
    csrf_token: String,
    domain: String,
}

pub(crate) async fn add_rewrite_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<RewriteForm>,
) -> Response {
    let _session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let domain = match kaaval_core::DomainName::parse(&form.domain) {
        Ok(d) => d,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, format!("Invalid hostname: {err}")).into_response();
        }
    };
    let ip = match form.ip.trim().parse::<IpAddr>() {
        Ok(addr) => addr,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, "Invalid IPv4 or IPv6 address.").into_response();
        }
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            let raw = s
                .get_setting(LOCAL_REWRITES_SETTING)
                .ok()
                .flatten()
                .unwrap_or_default();
            let mut map = parse_local_rewrites(&raw);
            map.insert(domain.as_str().to_owned(), ip);
            s.set_setting(LOCAL_REWRITES_SETTING, &format_local_rewrites(&map))
                .map_err(|e| e.to_string())
        });
    if let Err(err) = res {
        return (StatusCode::INTERNAL_SERVER_ERROR, err).into_response();
    }
    state.sync_live_state();
    Redirect::to("/rules").into_response()
}

pub(crate) async fn delete_rewrite_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<RewriteDeleteForm>,
) -> Response {
    let _session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let key = form.domain.trim().to_ascii_lowercase();
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            let raw = s
                .get_setting(LOCAL_REWRITES_SETTING)
                .ok()
                .flatten()
                .unwrap_or_default();
            let mut map = parse_local_rewrites(&raw);
            map.remove(&key);
            s.set_setting(LOCAL_REWRITES_SETTING, &format_local_rewrites(&map))
                .map_err(|e| e.to_string())
        });
    if let Err(err) = res {
        return (StatusCode::INTERNAL_SERVER_ERROR, err).into_response();
    }
    state.sync_live_state();
    Redirect::to("/rules").into_response()
}

pub(crate) fn parse_profile_id_set(raw: &str) -> std::collections::BTreeSet<ProfileId> {
    raw.split(',')
        .filter_map(|part| ProfileId::new(part.trim()))
        .collect()
}

fn format_profile_id_set(set: &std::collections::BTreeSet<ProfileId>) -> String {
    set.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

struct HomeProfileCard {
    id: String,
    pause_status: Option<String>,
}

struct HomeRecommendation {
    severity_warn: bool,
    title: String,
    detail: String,
    action_label: &'static str,
    action_href: &'static str,
}

struct HomeRecentRow {
    age_label: String,
    device_label: String,
    domain: String,
    is_allow: bool,
    reason: String,
}

struct HomeRecentArrival {
    age_label: String,
    ip: String,
}

struct HomeRecentIncident {
    age_label: String,
    category: String,
    domain: String,
    count: u64,
}

#[derive(Template)]
#[template(path = "home.html")]
struct HomeTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    reload_error: Option<String>,
    // Household overview (NK-714)
    connected_count: usize,
    verified_count: usize,
    needs_attention_count: usize,
    last_check_label: String,
    setup_incomplete: bool,
    // Network Security card (NK-715)
    threat_protection_active: bool,
    malicious_blocked: u64,
    active_security_lists: usize,
    last_feed_update_label: String,
    stale_feed_count: usize,
    // Parental Controls card (NK-716)
    profile_count: usize,
    active_restrictions_count: usize,
    global_pause_remaining: Option<String>,
    next_schedule_label: String,
    // Device Management card (NK-717)
    device_count: usize,
    new_dns_device_count: usize,
    smart_home_count: usize,
    // Threat Detection card (NK-718)
    unacked_alert_count: usize,
    resolved_alert_count: usize,
    total_alert_count: usize,
    // Endpoint & Privacy cards (NK-947, NK-1012)
    endpoint_defs_loaded: bool,
    endpoint_scan_in_progress: bool,
    endpoint_status_metric: String,
    endpoint_defs_summary: String,
    upstream_encrypted: bool,
    tracker_status_label: &'static str,
    // Recent activity (NK-720)
    activity_log_enabled: bool,
    recent_activity: Vec<HomeRecentRow>,
    recent_arrivals: Vec<HomeRecentArrival>,
    recent_incidents: Vec<HomeRecentIncident>,
    // Network health (NK-721, NK-1009)
    healthy: bool,
    health_idle: bool,
    dns_available: bool,
    backup_status_label: &'static str,
    backup_configured: bool,
    policy_revision: u64,
    // Traffic balance & profiles
    allowed_queries: u64,
    blocked_queries: u64,
    total_queries: u64,
    blocked_pct: u64,
    profiles: Vec<HomeProfileCard>,
    // Recommendations (NK-722)
    recommendations: Vec<HomeRecommendation>,
    // Local link checker (NK-1067)
    check_link_input: String,
    link_check_label: Option<&'static str>,
    link_check_verdict_kind: &'static str,
    link_check_summary: String,
    link_check_signals: Vec<String>,
}

struct GroupToggleRow {
    id: &'static str,
    display_name: &'static str,
    note: &'static str,
    blocked: bool,
}

struct ProfileCard {
    id: String,
    is_allowlist_only: bool,
    safe_search_enabled: bool,
    pause_status: Option<String>,
    exception_status: Option<String>,
    groups: Vec<GroupToggleRow>,
}

#[derive(Template)]
#[template(path = "profiles.html")]
struct ProfilesTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    profiles: Vec<ProfileCard>,
    flash: Option<String>,
    error: Option<String>,
}

struct DiscoveredRow {
    ip: String,
    mac: String,
    vendor: String,
    suggested_name: String,
    is_private_mac: bool,
    interface: String,
    already_added: bool,
    is_self: bool,
    allowed_count: usize,
    blocked_count: usize,
}

struct DeviceRow {
    id: String,
    display_name: String,
    ip: String,
    mac: String,
    vendor: String,
    profile_label: String,
    private_mac_warning: bool,
    is_self: bool,
    allowed_count: usize,
    blocked_count: usize,
    coverage_label: &'static str,
    last_seen_label: String,
    confidence_label: &'static str,
    confidence_uncertain: bool,
    uncertainty_reason: String,
    verified: bool,
    dns_bypassing: bool,
    dns_bypass_targets: Vec<String>,
}

struct WifiRow {
    ssid: String,
    active: bool,
    signal: Option<u8>,
    security: String,
}

struct SeenDnsRow {
    ip: String,
    mac: String,
    vendor: String,
    is_private_mac: bool,
    suggested_name: String,
    is_self: bool,
    allowed_count: usize,
    blocked_count: usize,
}

struct DeviceGroup {
    label: String,
    devices: Vec<DeviceRow>,
}

struct HygieneFindingRow {
    target_ip: String,
    port: String,
    severity: &'static str,
    detail: String,
    remediation: String,
}

#[derive(Template)]
#[template(path = "devices.html")]
struct DevicesTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    profile_ids: Vec<String>,
    devices: Vec<DeviceRow>,
    device_groups: Vec<DeviceGroup>,
    seen_dns_devices: Vec<SeenDnsRow>,
    active_interface: Option<String>,
    gateway_ip: Option<String>,
    scan_subnet: Option<String>,
    scan_note: Option<String>,
    scan_age_label: Option<String>,
    scan_in_progress: bool,
    unknown_policy_block: bool,
    wifi_networks: Vec<WifiRow>,
    wifi_note: Option<String>,
    discovered: Vec<DiscoveredRow>,
    hygiene_scanned: bool,
    hygiene_age_label: Option<String>,
    hygiene_findings: Vec<HygieneFindingRow>,
    active_filter: String,
    flash: Option<String>,
    error: Option<String>,
}

struct ScheduleRow {
    id: String,
    profile_id: String,
    days: String,
    window: String,
    is_allow: bool,
}

#[derive(Template)]
#[template(path = "schedules.html")]
struct SchedulesTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    profile_ids: Vec<String>,
    schedules: Vec<ScheduleRow>,
    time_zones: &'static [kaaval_scheduler::TimeZone],
    zone: LocalZone,
    flash: Option<String>,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "guide.html")]
struct GuideTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    dns_listen_label: String,
    host_ip_label: String,
    has_copyable_ip: bool,
    port_ready: bool,
    listen_port: u16,
    is_wildcard_bind: bool,
    scan_subnet: Option<String>,
    gateway_ip: Option<String>,
    is_loopback_only: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct GuideAddressSelection {
    pub(crate) dns_listen_label: String,
    pub(crate) host_ip_label: String,
    pub(crate) has_copyable_ip: bool,
    pub(crate) port_ready: bool,
    pub(crate) listen_port: u16,
    is_wildcard_bind: bool,
    is_loopback_only: bool,
}

pub(crate) fn select_guide_dns_address(
    listen_addr: Option<std::net::SocketAddr>,
    detected_lan_ip: Option<IpAddr>,
) -> GuideAddressSelection {
    let Some(addr) = listen_addr else {
        return GuideAddressSelection {
            dns_listen_label: "Not attached".to_owned(),
            host_ip_label: "Not available yet".to_owned(),
            has_copyable_ip: false,
            port_ready: false,
            listen_port: 0,
            is_wildcard_bind: false,
            is_loopback_only: true,
        };
    };
    let port = addr.port();
    let port_ready = port == 53;
    let ip = addr.ip();
    if ip.is_loopback() {
        return GuideAddressSelection {
            dns_listen_label: addr.to_string(),
            host_ip_label: "Not reachable from other devices".to_owned(),
            has_copyable_ip: false,
            port_ready,
            listen_port: port,
            is_wildcard_bind: false,
            is_loopback_only: true,
        };
    }
    if ip.is_unspecified() {
        let usable_lan =
            detected_lan_ip.filter(|cand| !cand.is_loopback() && !cand.is_unspecified());
        let (host_ip_label, has_copyable_ip) = match usable_lan {
            Some(lan) => (lan.to_string(), true),
            None => (
                "Not detected yet (check this computer's Wi-Fi IP)".to_owned(),
                false,
            ),
        };
        return GuideAddressSelection {
            dns_listen_label: addr.to_string(),
            host_ip_label,
            has_copyable_ip,
            port_ready,
            listen_port: port,
            is_wildcard_bind: true,
            is_loopback_only: false,
        };
    }
    GuideAddressSelection {
        dns_listen_label: addr.to_string(),
        host_ip_label: ip.to_string(),
        has_copyable_ip: true,
        port_ready,
        listen_port: port,
        is_wildcard_bind: false,
        is_loopback_only: false,
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct CreateProfileForm {
    csrf_token: String,
    id: String,
    default_action: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct ToggleGroupForm {
    csrf_token: String,
    group_id: String,
    enabled: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct PauseForm {
    csrf_token: String,
    minutes: i64,
    #[serde(default)]
    action: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct CreateDeviceForm {
    csrf_token: String,
    #[serde(default)]
    id: String,
    display_name: String,
    ip: String,
    #[serde(default)]
    mac: String,
    #[serde(default)]
    profile_id: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct CreateScheduleForm {
    csrf_token: String,
    id: String,
    profile_id: String,
    days: String,
    start_time: String,
    end_time: String,
    action: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct TimezoneForm {
    csrf_token: String,
    time_zone: String,
}

#[derive(serde::Deserialize, Default)]
pub(crate) struct HomeQuery {
    #[serde(default)]
    check_link: Option<String>,
}

pub(crate) async fn home_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<HomeQuery>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let now_unix = state.wall_clock.unix_secs();
    let metrics = state.metrics();
    let dns_available = state.dns_handle.is_some();

    let (
        saved_devices,
        rule_count,
        policy_revision,
        profiles_raw,
        overrides,
        schedules,
        group_count,
        activity_setting_on,
        zone,
    ) = state
        .store
        .lock()
        .map(|s| {
            let devs = s.load_devices().unwrap_or_default();
            let rev = s.active_revision().unwrap_or(0);
            let rc = s
                .load_active_snapshot()
                .map(|sn| sn.rules().len())
                .unwrap_or(0);
            let pr = s.load_profiles().unwrap_or_default();
            let ov = s.load_overrides().unwrap_or_default();
            let sc = s.load_schedules().unwrap_or_default();
            let gc = s.load_service_groups().unwrap_or_default().len();
            let act_on = s
                .get_setting(ACTIVITY_LOG_SETTING)
                .ok()
                .flatten()
                .map(|v| v != "false")
                .unwrap_or(true);
            let tz = load_time_zone(&s);
            (devs, rc, rev, pr, ov, sc, gc, act_on, tz)
        })
        .unwrap_or_else(|_| {
            (
                Vec::new(),
                0,
                0,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                0,
                true,
                LocalZone::default(),
            )
        });

    let device_count = saved_devices.len();
    let saved_ips: std::collections::BTreeSet<IpAddr> =
        saved_devices.iter().map(|d| d.ip).collect();
    let smart_home_count = saved_devices
        .iter()
        .filter(|d| is_smart_home_hint(&d.display_name))
        .count();

    let seen_dns_clients: Vec<(IpAddr, i64)> = state
        .dns_handle
        .as_ref()
        .map(|h| h.seen_clients())
        .unwrap_or_default();
    let (scanned_ips, gateway_ip_opt) = state
        .last_scan
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref().map(|r| {
                let ips: std::collections::BTreeSet<IpAddr> =
                    r.devices.iter().map(|d| d.ip).collect();
                (ips, r.overview.gateway_ip.map(IpAddr::V4))
            })
        })
        .unwrap_or_default();
    let last_scan_ts = state
        .last_scan_unix
        .load(std::sync::atomic::Ordering::Relaxed);
    let dev_counts = compute_device_counts(
        &saved_ips,
        &scanned_ips,
        last_scan_ts,
        &seen_dns_clients,
        now_unix,
        DEVICE_RECENCY_WINDOW_SECS,
    );
    // NK-1010: Show distinct recently active devices on Home (saved offline devices stay counted separately).
    let connected_count = dev_counts.active_recently;
    let new_dns_device_count = dev_counts.new_dns_unseen;
    let last_dns_ts = dev_counts.last_dns_ts;
    let last_check_ts = last_dns_ts.max(last_scan_ts);
    let last_check_label = if last_check_ts > 0 {
        format_relative_age(last_check_ts, now_unix)
    } else {
        "Not checked yet".to_owned()
    };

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
    let has_protective_upstream = state
        .dns_handle
        .as_ref()
        .and_then(|h| h.upstream_summary().protective_provider)
        .is_some();
    let threat_protection_active = active_security_lists > 0 || has_protective_upstream;
    let now_u64 = now_unix.max(0) as u64;
    let (stale_feed_count, last_feed_ts) = state
        .store
        .lock()
        .ok()
        .and_then(|s| {
            s.get_setting(crate::security_store::THREAT_FEEDS_SETTING)
                .ok()
                .flatten()
        })
        .map(|r| {
            let feeds = crate::security_store::deserialize_feed_sources(&r);
            let stale = feeds
                .iter()
                .filter(|f| f.enabled && f.is_stale(now_u64))
                .count();
            let latest = latest_security_feed_success_unix(&feeds);
            (stale, latest)
        })
        .unwrap_or((0, 0));
    let last_feed_update_label = if last_feed_ts > 0 {
        format_relative_age(last_feed_ts as i64, now_unix)
    } else {
        "Never updated".to_owned()
    };

    let (unacked_alert_count, resolved_alert_count, total_alert_count) = state
        .dns_handle
        .as_ref()
        .map(|h| {
            let alerts = h.security_alerts();
            let unacked = alerts.iter().filter(|a| !a.acknowledged).count();
            let closed = alerts
                .iter()
                .filter(|a| a.status == kaaval_dns::AlertStatus::Closed)
                .count();
            (unacked, closed, alerts.len())
        })
        .unwrap_or((0, 0, 0));

    let activity_log_enabled = state
        .dns_handle
        .as_ref()
        .map(|h| h.activity_log_enabled())
        .unwrap_or(activity_setting_on);
    // NK-909 / NK-910: Count only devices with fresh designated control (allowed) AND
    // test-block (blocked) lookups from that device (excluding gateway proxies).
    let verified_count = if activity_log_enabled {
        if let Some(ref handle) = state.dns_handle {
            let log_entries = handle.activity_log();
            let seen_map: std::collections::BTreeMap<IpAddr, i64> =
                handle.seen_clients().into_iter().collect();
            let mut candidate_ips: std::collections::BTreeSet<IpAddr> =
                seen_map.keys().copied().collect();
            for e in &log_entries {
                candidate_ips.insert(e.client_ip);
            }
            candidate_ips
                .into_iter()
                .filter(|ip| {
                    compute_device_verification_from_log(
                        *ip,
                        gateway_ip_opt == Some(*ip),
                        activity_log_enabled,
                        seen_map.get(ip).copied(),
                        &log_entries,
                        VERIFY_CONTROL_DOMAIN,
                        VERIFY_TEST_BLOCK_DOMAIN,
                        now_unix,
                        VERIFY_FRESH_WINDOW_SECS,
                    )
                    .verified
                })
                .count()
        } else {
            0
        }
    } else {
        0
    };
    let needs_attention_count = connected_count
        .saturating_sub(verified_count)
        .max(new_dns_device_count);
    let device_name_map: std::collections::BTreeMap<IpAddr, String> = saved_devices
        .iter()
        .map(|d| (d.ip, d.display_name.clone()))
        .collect();
    let recent_activity: Vec<HomeRecentRow> = if activity_log_enabled {
        state
            .dns_handle
            .as_ref()
            .map(|h| {
                h.activity_log()
                    .into_iter()
                    .take(6)
                    .map(|e| {
                        let device_label = device_name_map
                            .get(&e.client_ip)
                            .cloned()
                            .unwrap_or_else(|| e.client_ip.to_string());
                        HomeRecentRow {
                            age_label: format_relative_age(e.timestamp_unix, now_unix),
                            device_label,
                            domain: e.domain,
                            is_allow: e.action == Action::Allow,
                            reason: e.reason,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let recency_cutoff = now_unix.saturating_sub(DEVICE_RECENCY_WINDOW_SECS);
    let saved_ip_set: std::collections::BTreeSet<IpAddr> =
        saved_devices.iter().map(|d| d.ip).collect();
    let mut arrivals_raw: Vec<(i64, IpAddr)> = state
        .dns_handle
        .as_ref()
        .map(|h| {
            h.seen_clients()
                .into_iter()
                .filter(|(ip, ts)| !saved_ip_set.contains(ip) && *ts >= recency_cutoff)
                .map(|(ip, ts)| (ts, ip))
                .collect()
        })
        .unwrap_or_default();
    arrivals_raw.sort_by_key(|a| std::cmp::Reverse(a.0));
    let recent_arrivals: Vec<HomeRecentArrival> = arrivals_raw
        .into_iter()
        .take(3)
        .map(|(ts, ip)| HomeRecentArrival {
            age_label: format_relative_age(ts, now_unix),
            ip: ip.to_string(),
        })
        .collect();
    let recent_incidents: Vec<HomeRecentIncident> = state
        .dns_handle
        .as_ref()
        .map(|h| {
            h.security_alerts()
                .into_iter()
                .filter(|a| !a.acknowledged)
                .take(3)
                .map(|a| HomeRecentIncident {
                    age_label: format_relative_age(a.last_seen_unix, now_unix),
                    category: a.category.as_str().to_owned(),
                    domain: a.domain,
                    count: a.count,
                })
                .collect()
        })
        .unwrap_or_default();

    let profiles: Vec<HomeProfileCard> = profiles_raw
        .into_iter()
        .map(|p| {
            let pause_status = overrides
                .iter()
                .find(|o| {
                    o.profile_id == p.id && o.action == Action::Block && o.is_active(now_unix)
                })
                .map(|o| o.remaining_display(now_unix));
            HomeProfileCard {
                id: p.id.to_string(),
                pause_status,
            }
        })
        .collect();

    let global_pause_remaining = load_global_pause_remaining(&state, now_unix);
    let next_schedule_label = next_schedule_event_label(&schedules, now_unix, zone);
    let active_restrictions_count = count_active_restrictions(
        rule_count,
        group_count,
        &schedules,
        global_pause_remaining.is_some(),
        now_unix,
        zone,
    );

    let peer_token_set = std::env::var(crate::peer_api::PEER_TOKEN_ENV)
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let reg = crate::peer_api::load_enrollment_registry(&state);
    let backup_peers: Vec<(u64, bool)> = reg
        .devices()
        .filter(|d| d.role == kaaval_cluster::enrollment::EnrolledRole::BackupDnsPeer)
        .map(|d| (d.applied_revision, d.revoked))
        .collect();
    let (backup_configured, backup_status_label) =
        evaluate_backup_peer_health(peer_token_set, &backup_peers, policy_revision);
    let recent_health =
        metrics.recent_upstream_health_at(now_unix, kaaval_dns::HEALTH_MAX_AGE_SECS);
    let (ep_rev, ep_rules, ep_updated_unix, _ep_rb, endpoint_scan_in_progress) =
        endpoint_readiness(&state);
    let endpoint_defs_loaded = ep_rev.is_some();
    let (ep_age_label, _ep_stale) = format_defs_age(ep_updated_unix, now_unix);
    let endpoint_defs_summary = match (ep_rev, ep_rules) {
        (Some(rev), Some(rules)) => {
            format!("Definitions: rev {rev} ({rules} rules, {ep_age_label}).")
        }
        (Some(rev), None) => format!("Definitions: rev {rev} ({ep_age_label})."),
        (None, _) => "Definitions: not installed.".to_owned(),
    };
    let endpoint_status_metric = state
        .last_endpoint_scan
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref().map(|s| {
                classify_endpoint_scan_status(
                    s.files_scanned,
                    s.matches.len(),
                    s.heuristic_findings.len(),
                    s.skipped_count,
                    s.incomplete,
                    s.cancelled,
                )
                .badge_label
                .to_owned()
            })
        })
        .unwrap_or_else(|| "Not scanned yet".to_owned());

    let setup_incomplete = !threat_protection_active || verified_count == 0;
    let recommendations = build_home_recommendations(
        !threat_protection_active,
        stale_feed_count,
        unacked_alert_count,
        new_dns_device_count,
        needs_attention_count,
    );

    let total_queries = metrics
        .allowed_queries
        .saturating_add(metrics.blocked_queries);
    let blocked_pct = metrics
        .blocked_queries
        .saturating_mul(100)
        .checked_div(total_queries)
        .unwrap_or(0);
    let upstream_encrypted = state
        .dns_handle
        .as_ref()
        .is_some_and(|h| h.upstream_summary().tls_server_name.is_some());
    let (_tracker_pack_enabled, tracker_status_label) = {
        let feeds = state
            .store
            .lock()
            .ok()
            .and_then(|s| {
                s.get_setting(crate::security_store::THREAT_FEEDS_SETTING)
                    .ok()
                    .flatten()
            })
            .map(|r| crate::security_store::deserialize_feed_sources(&r))
            .unwrap_or_default();
        let lists = state
            .lists
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default();
        evaluate_tracker_pack_status(&feeds, &lists, now_unix)
    };
    let check_link_input = query.check_link.unwrap_or_default().trim().to_owned();
    let (link_check_label, link_check_verdict_kind, link_check_summary, link_check_signals) =
        if check_link_input.is_empty() {
            (None, "", String::new(), Vec::new())
        } else {
            let active_guard = state.lists.lock().ok();
            let active_refs: Vec<&kaaval_policy::lists::ValidatedList> = active_guard
                .as_ref()
                .map(|m| m.values().filter_map(|ml| ml.active()).collect())
                .unwrap_or_default();
            let result =
                crate::link_check::evaluate_link_locally(&check_link_input, &active_refs, &[]);
            let kind = match result.verdict {
                crate::link_check::LinkVerdict::BlockedByLocalList => "block",
                crate::link_check::LinkVerdict::SuspiciousLookalike => "warn",
                crate::link_check::LinkVerdict::UnknownNotGuaranteedSafe => "unknown",
                crate::link_check::LinkVerdict::InvalidInput => "warn",
            };
            (
                Some(result.verdict.display_label()),
                kind,
                result.summary,
                result.signals,
            )
        };
    render_html(
        HomeTemplate {
            title: "Home",
            authenticated: true,
            active_nav: "home",
            csrf_token: session.csrf_token,
            reload_error: state.reload_error.lock().ok().and_then(|e| e.clone()),
            connected_count,
            verified_count,
            needs_attention_count,
            last_check_label,
            setup_incomplete,
            threat_protection_active,
            malicious_blocked: metrics.security_blocks,
            active_security_lists,
            last_feed_update_label,
            stale_feed_count,
            profile_count: profiles.len(),
            active_restrictions_count,
            global_pause_remaining,
            next_schedule_label,
            device_count,
            new_dns_device_count,
            smart_home_count,
            unacked_alert_count,
            resolved_alert_count,
            total_alert_count,
            endpoint_defs_loaded,
            endpoint_scan_in_progress,
            endpoint_status_metric,
            endpoint_defs_summary,
            upstream_encrypted,
            tracker_status_label,
            activity_log_enabled,
            recent_activity,
            recent_arrivals,
            recent_incidents,
            healthy: recent_health.unwrap_or(false),
            health_idle: recent_health.is_none(),
            dns_available,
            backup_status_label,
            backup_configured,
            policy_revision,
            allowed_queries: metrics.allowed_queries,
            blocked_queries: metrics.blocked_queries,
            total_queries,
            blocked_pct,
            profiles,
            recommendations,
            check_link_input,
            link_check_label,
            link_check_verdict_kind,
            link_check_summary,
            link_check_signals,
        },
        StatusCode::OK,
    )
}

/// Distinguish unconfigured backup peers from enrolled stale vs synced backups (NK-721).
pub(crate) fn evaluate_backup_peer_health(
    peer_token_set: bool,
    backup_peers: &[(u64, bool)],
    active_revision: u64,
) -> (bool, &'static str) {
    let active_peers: Vec<u64> = backup_peers
        .iter()
        .filter(|(_, revoked)| !revoked)
        .map(|(rev, _)| *rev)
        .collect();
    if active_peers.is_empty() {
        return if peer_token_set {
            (false, "Peer API enabled (no backup enrolled)")
        } else {
            (false, "Not configured")
        };
    }
    if active_peers.iter().any(|&rev| rev < active_revision) {
        return (false, "Backup paired (stale policy)");
    }
    (true, "Backup synced")
}

/// Derive Home's tracker-blocking label from the last successful activation, not config alone (NK-947).
pub(crate) fn evaluate_tracker_pack_status(
    feeds: &[kaaval_policy::lists::ThreatFeedSource],
    lists: &std::collections::BTreeMap<String, kaaval_policy::lists::ManagedList>,
    now_unix: i64,
) -> (bool, &'static str) {
    let Some(feed) = feeds
        .iter()
        .find(|f| f.id == "ads-stevenblack" && f.enabled)
    else {
        return (false, "Trackers optional");
    };
    let Some(active) = lists.get("ads-stevenblack").and_then(|m| m.active()) else {
        return (false, "Trackers pending (no active list)");
    };
    if feed.last_success_unix == 0 {
        return (false, "Trackers pending (first refresh failed)");
    }
    let now_u64 = now_unix.max(0) as u64;
    if active.is_stale(now_u64) {
        return (false, "Trackers stale");
    }
    (true, "Trackers active")
}

/// Latest successful refresh timestamp across security-category feeds only (NK-715).
pub(crate) fn latest_security_feed_success_unix(
    feeds: &[kaaval_policy::lists::ThreatFeedSource],
) -> u64 {
    use kaaval_policy::lists::ListCategory;
    feeds
        .iter()
        .filter(|f| {
            matches!(
                f.category,
                ListCategory::Malware
                    | ListCategory::Phishing
                    | ListCategory::Botnet
                    | ListCategory::MaliciousDomains
            )
        })
        .map(|f| f.last_success_unix)
        .max()
        .unwrap_or(0)
}

/// Count currently active family restrictions honoring schedule windows and pause state (NK-716).
pub(crate) fn count_active_restrictions(
    rule_count: usize,
    group_count: usize,
    schedules: &[kaaval_scheduler::ScheduleRule],
    global_paused: bool,
    now_unix: i64,
    zone: LocalZone,
) -> usize {
    if global_paused {
        return 0;
    }
    let instant = zone.at(now_unix);
    let active_schedules = schedules
        .iter()
        .filter(|s| s.window.is_active(&instant))
        .count();
    rule_count
        .saturating_add(group_count)
        .saturating_add(active_schedules)
}

/// Find the earliest upcoming schedule start or end relative to `now_unix` regardless of storage order (NK-716).
pub(crate) fn next_schedule_event_label(
    schedules: &[kaaval_scheduler::ScheduleRule],
    now_unix: i64,
    zone: LocalZone,
) -> String {
    if schedules.is_empty() {
        return "None scheduled".to_owned();
    }
    let mut best: Option<(i64, &kaaval_scheduler::ScheduleRule, u16, &'static str)> = None;
    for day_offset in 0..8i64 {
        let probe_unix = now_unix.saturating_add(day_offset * 86_400);
        let day_instant = zone.at(probe_unix);
        let cur_min = i64::from(day_instant.minute_of_day());
        for sched in schedules {
            if sched.window.days.matches(day_instant.weekday) {
                let start_min = i64::from(sched.window.start_minute);
                let mins_until = day_offset * 1_440 + start_min - cur_min;
                if mins_until >= 0 && best.is_none_or(|(b, _, _, _)| mins_until < b) {
                    best = Some((mins_until, sched, sched.window.start_minute, "starts"));
                }
                let end_day_offset = if sched.window.is_overnight() {
                    day_offset + 1
                } else {
                    day_offset
                };
                let end_min = i64::from(sched.window.end_minute);
                let end_until = end_day_offset * 1_440 + end_min - cur_min;
                if end_until >= 0 && best.is_none_or(|(b, _, _, _)| end_until < b) {
                    best = Some((end_until, sched, sched.window.end_minute, "ends"));
                }
            }
        }
    }
    best.or_else(|| {
        schedules
            .first()
            .map(|s| (0, s, s.window.start_minute, "starts"))
    })
    .map(|(_, s, minute, kind)| {
        format!(
            "{} {kind} {:02}:{:02} ({:?})",
            s.profile_id,
            minute / 60,
            minute % 60,
            s.window.days
        )
    })
    .unwrap_or_else(|| "None scheduled".to_owned())
}

fn is_smart_home_hint(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "tv",
        "roku",
        "cam",
        "camera",
        "nest",
        "hue",
        "echo",
        "sonos",
        "smart",
        "plug",
        "iot",
        "ring",
        "appletv",
        "chromecast",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn build_home_recommendations(
    missing_threat_protection: bool,
    stale_feed_count: usize,
    unacked_alert_count: usize,
    new_dns_device_count: usize,
    needs_attention_count: usize,
) -> Vec<HomeRecommendation> {
    let mut recs = Vec::new();
    if unacked_alert_count > 0 {
        recs.push(HomeRecommendation {
            severity_warn: true,
            title: format!("{unacked_alert_count} security alert(s) awaiting review"),
            detail: "Review grouped threat blocks and confirm the affected devices.".to_owned(),
            action_label: "Review threats",
            action_href: "/alerts",
        });
    }
    if missing_threat_protection {
        recs.push(HomeRecommendation {
            severity_warn: true,
            title: "Threat protection is incomplete".to_owned(),
            detail: "Import a malware/phishing list or choose a protective DNS upstream."
                .to_owned(),
            action_label: "Finish setup",
            action_href: "/wizard?step=3",
        });
    }
    if stale_feed_count > 0 {
        recs.push(HomeRecommendation {
            severity_warn: true,
            title: format!("{stale_feed_count} threat feed(s) are stale"),
            detail: "Refresh your blocklists to keep malicious-domain blocking current.".to_owned(),
            action_label: "Manage security",
            action_href: "/lists",
        });
    }
    if new_dns_device_count > 0 {
        recs.push(HomeRecommendation {
            severity_warn: false,
            title: format!("{new_dns_device_count} new device(s) spotted via DNS"),
            detail: "Name them and assign a household profile so rules apply cleanly.".to_owned(),
            action_label: "Manage devices",
            action_href: "/devices",
        });
    }
    if needs_attention_count > 0 || new_dns_device_count == 0 {
        // NK-722: Keep verification guidance visible whenever any device is unverified.
        if needs_attention_count > 0 {
            recs.push(HomeRecommendation {
                severity_warn: false,
                title: format!("{needs_attention_count} device(s) need filtering verification"),
                detail: format!(
                    "Open {VERIFY_CONTROL_DOMAIN} (allowed) and {VERIFY_TEST_BLOCK_DOMAIN} (blocked) from the device to confirm Kaaval filtering."
                ),
                action_label: "Verify a device",
                action_href: "/verify",
            });
        }
    }
    recs
}

pub(crate) async fn profiles_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    render_profiles_page(&state, &session, None, None, StatusCode::OK)
}

fn render_profiles_page(
    state: &WebState,
    session: &Session,
    flash: Option<String>,
    error: Option<String>,
    status: StatusCode,
) -> Response {
    let now_unix = state.wall_clock.unix_secs();
    let (profiles, groups, overrides, safe_search_set) = state
        .store
        .lock()
        .map(|s| {
            let ss = s
                .get_setting(SAFE_SEARCH_SETTING)
                .ok()
                .flatten()
                .map(|v| parse_profile_id_set(&v))
                .unwrap_or_default();
            (
                s.load_profiles().unwrap_or_default(),
                s.load_service_groups().unwrap_or_default(),
                s.load_overrides().unwrap_or_default(),
                ss,
            )
        })
        .unwrap_or_default();

    let cards = profiles
        .into_iter()
        .map(|p| {
            let pause_status = overrides
                .iter()
                .find(|o| {
                    o.profile_id == p.id && o.action == Action::Block && o.is_active(now_unix)
                })
                .map(|o| o.remaining_display(now_unix));
            let exception_status = overrides
                .iter()
                .find(|o| {
                    o.profile_id == p.id && o.action == Action::Allow && o.is_active(now_unix)
                })
                .map(|o| o.remaining_display(now_unix));
            let svc_rows = BUILTIN_SERVICE_GROUPS
                .iter()
                .map(|g| {
                    let blocked = groups.iter().any(|stored| {
                        stored.scope == RuleScope::Profile(p.id.clone())
                            && stored.group_id == g.id
                            && stored.action == Action::Block
                    });
                    GroupToggleRow {
                        id: g.id,
                        display_name: g.display_name,
                        note: g.side_effect_note,
                        blocked,
                    }
                })
                .collect();
            ProfileCard {
                id: p.id.to_string(),
                is_allowlist_only: p.default_action == Action::Block,
                safe_search_enabled: safe_search_set.contains(&p.id),
                pause_status,
                exception_status,
                groups: svc_rows,
            }
        })
        .collect();

    render_html(
        ProfilesTemplate {
            title: "Family profiles",
            authenticated: true,
            active_nav: "profiles",
            csrf_token: session.csrf_token.clone(),
            profiles: cards,
            flash,
            error,
        },
        status,
    )
}

pub(crate) async fn toggle_safe_search_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<ActivityToggleForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(pid) = ProfileId::new(&id) else {
        return render_profiles_page(
            &state,
            &session,
            None,
            Some("Invalid profile ID.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let enabled = matches!(form.enabled.trim(), "true" | "1" | "on");
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            let raw = s
                .get_setting(SAFE_SEARCH_SETTING)
                .ok()
                .flatten()
                .unwrap_or_default();
            let mut set = parse_profile_id_set(&raw);
            if enabled {
                set.insert(pid);
            } else {
                set.remove(&pid);
            }
            s.set_setting(SAFE_SEARCH_SETTING, &format_profile_id_set(&set))
                .map_err(|e| e.to_string())
        });
    match res {
        Ok(()) => {
            state.sync_live_state();
            Redirect::to("/profiles").into_response()
        }
        Err(err) => {
            render_profiles_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST)
        }
    }
}

pub(crate) async fn create_profile_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CreateProfileForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let slug = slugify_id(&form.id, "profile");
    let Some(id) = ProfileId::new(slug) else {
        return render_profiles_page(
            &state,
            &session,
            None,
            Some("Please enter a profile name using letters or numbers.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let Some(default_action) = parse_action(&form.default_action) else {
        return render_profiles_page(
            &state,
            &session,
            None,
            Some("Invalid default action.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            s.upsert_profile(ProfilePolicy {
                id: id.clone(),
                default_action,
            })
            .map_err(|e| e.to_string())
        });
    match res {
        Ok(_) => {
            state.sync_live_state();
            Redirect::to("/profiles").into_response()
        }
        Err(err) => {
            render_profiles_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST)
        }
    }
}

/// One-click Kids profile template (NK-932): creates `kids` profile, enables Safe Search,
/// enables encrypted-DNS bypass blocking, and adds a Bedtime (21:00-07:00 daily) schedule.
pub(crate) async fn create_kids_profile_template_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(kids_id) = ProfileId::new("kids") else {
        return render_profiles_page(
            &state,
            &session,
            None,
            Some("Could not initialize Kids profile ID.".to_owned()),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            s.upsert_profile(ProfilePolicy {
                id: kids_id.clone(),
                default_action: Action::Allow,
            })
            .map_err(|e| e.to_string())?;
            s.set_service_group(
                &RuleScope::Profile(kids_id.clone()),
                "bypass-protection",
                Some(Action::Block),
            )
            .map_err(|e| e.to_string())?;
            let bedtime = kaaval_scheduler::ScheduleRule {
                id: "kids-bedtime".to_owned(),
                profile_id: kids_id.clone(),
                window: kaaval_scheduler::TimeWindow {
                    days: kaaval_scheduler::DaySet::Daily,
                    start_minute: 21 * 60,
                    end_minute: 7 * 60,
                },
                action: Action::Block,
            };
            s.upsert_schedule(&bedtime).map_err(|e| e.to_string())?;
            let mut ss = s
                .get_setting(SAFE_SEARCH_SETTING)
                .ok()
                .flatten()
                .map(|raw| parse_profile_id_set(&raw))
                .unwrap_or_default();
            ss.insert(kids_id.clone());
            let encoded = ss
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            s.set_setting(SAFE_SEARCH_SETTING, &encoded)
                .map_err(|e| e.to_string())?;
            Ok(())
        });
    match res {
        Ok(()) => {
            state.sync_live_state();
            render_profiles_page(
                &state,
                &session,
                Some("Created Kids profile with Safe Search, bypass protection, and Bedtime (9:00 PM to 7:00 AM daily).".to_owned()),
                None,
                StatusCode::OK,
            )
        }
        Err(err) => {
            render_profiles_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST)
        }
    }
}

pub(crate) async fn delete_profile_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(pid) = ProfileId::new(id) else {
        return (StatusCode::BAD_REQUEST, "Invalid profile ID.").into_response();
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| s.delete_profile(&pid).map_err(|e| e.to_string()));
    match res {
        Ok(_) => {
            state.sync_live_state();
            Redirect::to("/profiles").into_response()
        }
        Err(err) => {
            render_profiles_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST)
        }
    }
}

pub(crate) async fn toggle_profile_group_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<ToggleGroupForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(pid) = ProfileId::new(id) else {
        return (StatusCode::BAD_REQUEST, "Invalid profile ID.").into_response();
    };
    let action = if form.enabled == "true" {
        Some(Action::Block)
    } else {
        None
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            s.set_service_group(&RuleScope::Profile(pid.clone()), &form.group_id, action)
                .map_err(|e| e.to_string())
        });
    match res {
        Ok(()) => {
            state.sync_live_state();
            Redirect::to("/profiles").into_response()
        }
        Err(err) => {
            render_profiles_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST)
        }
    }
}

pub(crate) async fn pause_profile_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<PauseForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(pid) = ProfileId::new(id) else {
        return (StatusCode::BAD_REQUEST, "Invalid profile ID.").into_response();
    };
    let minutes = form.minutes.clamp(1, 24 * 60);
    let expires_at = state.wall_clock.unix_secs().saturating_add(minutes * 60);
    let is_allow = form.action.trim().eq_ignore_ascii_case("allow");
    let ov = if is_allow {
        TemporaryOverride {
            id: format!("allow-{}", pid.as_str()),
            profile_id: pid.clone(),
            action: Action::Allow,
            expires_at_unix: expires_at,
            note: Some(format!("Timed allow exception ({minutes}m)")),
        }
    } else {
        TemporaryOverride {
            id: format!("pause-{}", pid.as_str()),
            profile_id: pid.clone(),
            action: Action::Block,
            expires_at_unix: expires_at,
            note: Some(format!("Block new lookups ({minutes}m)")),
        }
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| s.upsert_override(&ov).map_err(|e| e.to_string()));
    match res {
        Ok(()) => {
            state.sync_live_state();
            Redirect::to("/profiles").into_response()
        }
        Err(err) => {
            render_profiles_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST)
        }
    }
}

pub(crate) async fn resume_profile_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(pid) = ProfileId::new(id) else {
        return (StatusCode::BAD_REQUEST, "Invalid profile ID.").into_response();
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            s.delete_overrides_for_profile(&pid)
                .map_err(|e| e.to_string())
        });
    match res {
        Ok(()) => {
            state.sync_live_state();
            Redirect::to("/profiles").into_response()
        }
        Err(err) => {
            render_profiles_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST)
        }
    }
}

#[derive(serde::Deserialize, Default)]
pub(crate) struct DevicesQuery {
    #[serde(default)]
    filter: String,
}

pub(crate) async fn devices_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<DevicesQuery>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let filter = match query.filter.trim() {
        "new" | "unverified" | "verified" => query.filter.trim(),
        _ => "",
    };
    render_devices_page_with_filter(&state, &session, filter, None, None, StatusCode::OK)
}

#[derive(serde::Deserialize)]
pub(crate) struct UnknownPolicyForm {
    csrf_token: String,
    policy: String,
}

pub(crate) async fn unknown_policy_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<UnknownPolicyForm>,
) -> Response {
    if let Err(resp) = validate_mutation(&state, &headers, &form.csrf_token) {
        return resp;
    }
    let val = if form.policy.trim() == "block_all" {
        "block_all"
    } else {
        "household_default"
    };
    if let Ok(mut s) = state.store.lock() {
        let _ = s.set_setting(UNKNOWN_DEVICE_POLICY_SETTING, val);
    }
    state.sync_live_state();
    Redirect::to("/devices").into_response()
}

pub(crate) async fn scan_devices_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    if let Err(resp) = validate_mutation(&state, &headers, &form.csrf_token) {
        return resp;
    }
    state.run_scan_once().await;
    Redirect::to("/devices").into_response()
}

fn host_lan_ip(state: &WebState) -> Option<IpAddr> {
    let ip = state.dns_handle.as_ref()?.local_addr().ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

fn render_devices_page(
    state: &WebState,
    session: &Session,
    flash: Option<String>,
    error: Option<String>,
    status: StatusCode,
) -> Response {
    render_devices_page_with_filter(state, session, "", flash, error, status)
}

fn render_devices_page_with_filter(
    state: &WebState,
    session: &Session,
    active_filter: &str,
    flash: Option<String>,
    error: Option<String>,
    status: StatusCode,
) -> Response {
    let (profiles, devices) = state
        .store
        .lock()
        .map(|s| {
            (
                s.load_profiles()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|p| p.id.to_string())
                    .collect::<Vec<_>>(),
                s.load_devices().unwrap_or_default(),
            )
        })
        .unwrap_or_default();

    let saved_ips: std::collections::BTreeSet<IpAddr> = devices.iter().map(|d| d.ip).collect();
    let self_ip = host_lan_ip(state);
    let mut counts_by_ip: std::collections::BTreeMap<IpAddr, (usize, usize)> =
        std::collections::BTreeMap::new();
    if let Some(ref handle) = state.dns_handle {
        for e in handle.activity_log() {
            let slot = counts_by_ip.entry(e.client_ip).or_insert((0, 0));
            if e.action == Action::Block {
                slot.1 += 1;
            } else {
                slot.0 += 1;
            }
        }
    }

    let scan_by_ip: std::collections::BTreeMap<IpAddr, kaaval_devices::DiscoveredDevice> = state
        .last_scan
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .map(|r| r.devices.into_iter().map(|d| (d.ip, d)).collect())
        .unwrap_or_default();

    let last_scan_ts = state
        .last_scan_unix
        .load(std::sync::atomic::Ordering::Relaxed);
    let now_unix = state.wall_clock.unix_secs();
    let recency_cutoff = now_unix.saturating_sub(DEVICE_RECENCY_WINDOW_SECS);
    let seen_dns_devices: Vec<SeenDnsRow> = state
        .dns_handle
        .as_ref()
        .map(|h| {
            h.seen_clients()
                .into_iter()
                .filter(|(ip, ts)| !saved_ips.contains(ip) && *ts >= recency_cutoff)
                .map(|(ip, _)| {
                    let suffix = match ip {
                        IpAddr::V4(v4) => format!(".{}", v4.octets()[3]),
                        IpAddr::V6(v6) => format!("::{:x}", v6.segments()[7]),
                    };
                    let (allowed_count, blocked_count) =
                        counts_by_ip.get(&ip).copied().unwrap_or((0, 0));
                    let discovered_match = scan_by_ip.get(&ip);
                    let mac = discovered_match
                        .and_then(|d| d.mac)
                        .map(|m| m.to_string())
                        .unwrap_or_default();
                    let vendor = discovered_match
                        .and_then(|d| d.vendor)
                        .unwrap_or("")
                        .to_owned();
                    let is_private_mac = discovered_match.is_some_and(|d| d.is_private_mac);
                    let suggested_name = discovered_match
                        .map(|d| d.suggested_name.clone())
                        .filter(|n| !n.trim().is_empty())
                        .unwrap_or_else(|| format!("New device ({suffix})"));
                    SeenDnsRow {
                        ip: ip.to_string(),
                        mac,
                        vendor,
                        is_private_mac,
                        suggested_name,
                        is_self: self_ip == Some(ip),
                        allowed_count,
                        blocked_count,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let seen_timestamps: std::collections::BTreeMap<IpAddr, i64> = state
        .dns_handle
        .as_ref()
        .map(|h| h.seen_clients().into_iter().collect())
        .unwrap_or_default();
    let (scan_ips, scan_gateway_ip): (std::collections::BTreeSet<IpAddr>, Option<IpAddr>) = state
        .last_scan
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .map(|r| {
            let ips = r.devices.into_iter().map(|d| d.ip).collect();
            (ips, r.overview.gateway_ip.map(IpAddr::V4))
        })
        .unwrap_or_default();

    let (activity_log_enabled, activity_entries): (bool, Vec<kaaval_dns::ActivityEntry>) = state
        .dns_handle
        .as_ref()
        .map(|h| (h.activity_log_enabled(), h.activity_log()))
        .unwrap_or((false, Vec::new()));
    let rows: Vec<DeviceRow> = devices
        .into_iter()
        .map(|d| {
            let (allowed_count, blocked_count) = counts_by_ip.get(&d.ip).copied().unwrap_or((0, 0));
            let discovered = scan_ips.contains(&d.ip);
            let dns_ts = seen_timestamps.get(&d.ip).copied();
            let scan_ts = (discovered && last_scan_ts > 0).then_some(last_scan_ts);
            let is_proxy = scan_gateway_ip == Some(d.ip);
            let cov = kaaval_devices::classify_device_coverage(
                discovered, dns_ts, scan_ts, false, is_proxy, d.mac, d.ip,
            );
            let last_seen_label = cov
                .last_seen_unix
                .map(|ts| format_relative_age(ts, now_unix))
                .unwrap_or_else(|| "Never".to_owned());
            let verified = compute_device_verification_from_log(
                d.ip,
                is_proxy,
                activity_log_enabled,
                dns_ts,
                &activity_entries,
                VERIFY_CONTROL_DOMAIN,
                VERIFY_TEST_BLOCK_DOMAIN,
                now_unix,
                VERIFY_FRESH_WINDOW_SECS,
            )
            .verified;
            let queried_domains: Vec<String> = activity_entries
                .iter()
                .filter(|e| e.client_ip == d.ip)
                .map(|e| e.domain.clone())
                .collect();
            let bypass = kaaval_devices::detect_device_dns_bypass(&queried_domains, &[]);
            let dns_bypass_targets = bypass.doh_dot_domains;
            DeviceRow {
                id: d.id.to_string(),
                display_name: d.display_name,
                ip: d.ip.to_string(),
                vendor: d.mac.and_then(lookup_vendor).unwrap_or("").to_owned(),
                private_mac_warning: d.mac.is_some_and(|m| m.is_locally_administered()),
                is_self: self_ip == Some(d.ip),
                mac: d.mac.map(|m| m.to_string()).unwrap_or_default(),
                profile_label: d
                    .profile_id
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "Everyone at home".to_owned()),
                allowed_count,
                blocked_count,
                coverage_label: cov.coverage.as_str(),
                last_seen_label,
                confidence_label: cov.confidence_label,
                confidence_uncertain: cov.uncertain,
                uncertainty_reason: cov.uncertainty_reason.unwrap_or_default(),
                verified,
                dns_bypassing: bypass.bypassing,
                dns_bypass_targets,
            }
        })
        .collect();

    let (
        active_interface,
        gateway_ip,
        scan_subnet,
        scan_note,
        mut wifi_networks,
        mut wifi_note,
        discovered,
    ) = state
        .last_scan
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .map(|report| {
            let items = report
                .devices
                .into_iter()
                .map(|d| {
                    let (allowed_count, blocked_count) =
                        counts_by_ip.get(&d.ip).copied().unwrap_or((0, 0));
                    DiscoveredRow {
                        already_added: saved_ips.contains(&d.ip),
                        is_self: self_ip == Some(d.ip),
                        ip: d.ip.to_string(),
                        mac: d.mac.map(|m| m.to_string()).unwrap_or_default(),
                        vendor: d.vendor.unwrap_or("").to_owned(),
                        suggested_name: d.suggested_name,
                        is_private_mac: d.is_private_mac,
                        interface: d.interface.unwrap_or_default(),
                        allowed_count,
                        blocked_count,
                    }
                })
                .collect();
            let wifis = report
                .overview
                .wifi_networks
                .into_iter()
                .map(|w| WifiRow {
                    ssid: w.ssid,
                    active: w.active,
                    signal: w.signal,
                    security: w.security.unwrap_or_default(),
                })
                .collect();
            (
                report.overview.active_interface,
                report.overview.gateway_ip.map(|ip| ip.to_string()),
                report.local_subnet.or(report.overview.subnet_cidr),
                report.note,
                wifis,
                report.overview.wifi_note,
                items,
            )
        })
        .unwrap_or((None, None, None, None, Vec::new(), None, Vec::new()));

    if wifi_networks.is_empty() {
        let handoff = load_macos_handoff_wifi();
        if !handoff.is_empty() {
            wifi_networks = handoff;
            wifi_note = Some("Live Wi-Fi names provided by the Kaaval menu-bar app.".to_owned());
        }
    }

    let mut grouped_map: std::collections::BTreeMap<String, Vec<DeviceRow>> =
        std::collections::BTreeMap::new();
    for r in &rows {
        if active_filter == "unverified" && r.verified {
            continue;
        }
        if active_filter == "verified" && !r.verified {
            continue;
        }
        if active_filter == "new" {
            continue;
        }
        grouped_map
            .entry(r.profile_label.clone())
            .or_default()
            .push(DeviceRow {
                id: r.id.clone(),
                display_name: r.display_name.clone(),
                ip: r.ip.clone(),
                mac: r.mac.clone(),
                vendor: r.vendor.clone(),
                profile_label: r.profile_label.clone(),
                private_mac_warning: r.private_mac_warning,
                is_self: r.is_self,
                allowed_count: r.allowed_count,
                blocked_count: r.blocked_count,
                coverage_label: r.coverage_label,
                last_seen_label: r.last_seen_label.clone(),
                confidence_label: r.confidence_label,
                confidence_uncertain: r.confidence_uncertain,
                uncertainty_reason: r.uncertainty_reason.clone(),
                verified: r.verified,
                dns_bypassing: r.dns_bypassing,
                dns_bypass_targets: r.dns_bypass_targets.clone(),
            });
    }
    let device_groups: Vec<DeviceGroup> = grouped_map
        .into_iter()
        .map(|(label, devices)| DeviceGroup { label, devices })
        .collect();

    let last_scan_ts = state
        .last_scan_unix
        .load(std::sync::atomic::Ordering::Relaxed);
    let scan_age_label =
        (last_scan_ts > 0).then(|| format_relative_age(last_scan_ts, state.wall_clock.unix_secs()));
    let scan_in_progress = state
        .scan_in_progress
        .load(std::sync::atomic::Ordering::Relaxed);
    let unknown_policy_block = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_setting(UNKNOWN_DEVICE_POLICY_SETTING).ok().flatten())
        .is_some_and(|v| v.trim() == "block_all");

    let (hygiene_scanned, hygiene_age_label, hygiene_findings) = state
        .last_hygiene_findings
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .map(|(ts, items)| {
            let rows = items
                .into_iter()
                .map(|f| HygieneFindingRow {
                    target_ip: f.target_ip.to_string(),
                    port: f
                        .port
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "-".to_owned()),
                    severity: match f.severity {
                        kaaval_devices::HygieneSeverity::High => "High",
                        kaaval_devices::HygieneSeverity::Medium => "Medium",
                        kaaval_devices::HygieneSeverity::Low => "Low",
                    },
                    detail: f.detail,
                    remediation: f.remediation,
                })
                .collect();
            (true, Some(format_relative_age(ts, now_unix)), rows)
        })
        .unwrap_or((false, None, Vec::new()));

    render_html(
        DevicesTemplate {
            title: "Devices",
            authenticated: true,
            active_nav: "devices",
            csrf_token: session.csrf_token.clone(),
            profile_ids: profiles,
            devices: rows,
            device_groups,
            seen_dns_devices,
            active_interface,
            gateway_ip,
            scan_subnet,
            scan_note,
            scan_age_label,
            scan_in_progress,
            unknown_policy_block,
            wifi_networks,
            wifi_note,
            discovered,
            hygiene_scanned,
            hygiene_age_label,
            hygiene_findings,
            active_filter: active_filter.to_owned(),
            flash,
            error,
        },
        status,
    )
}

pub(crate) async fn create_device_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CreateDeviceForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let display_name = form.display_name.trim();
    if display_name.is_empty() {
        return render_devices_page(
            &state,
            &session,
            None,
            Some("Please enter a friendly name for the device.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    }
    let Ok(ip) = form.ip.trim().parse::<IpAddr>() else {
        return render_devices_page(
            &state,
            &session,
            None,
            Some("Invalid IPv4 or IPv6 address.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let mac = if form.mac.trim().is_empty() {
        None
    } else {
        match MacAddr::parse(&form.mac) {
            Some(m) => Some(m),
            None => {
                return render_devices_page(
                    &state,
                    &session,
                    None,
                    Some("Invalid MAC address (use aa:bb:cc:dd:ee:ff).".to_owned()),
                    StatusCode::BAD_REQUEST,
                );
            }
        }
    };
    let id_source = if form.id.trim().is_empty() {
        format!(
            "{}-{}",
            display_name,
            ip.to_string().replace(['.', ':'], "-")
        )
    } else {
        form.id.clone()
    };
    let Some(id) = DeviceId::new(slugify_id(&id_source, "device")) else {
        return render_devices_page(
            &state,
            &session,
            None,
            Some("Could not create a valid device ID.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let profile_id = if form.profile_id.trim().is_empty() {
        None
    } else {
        ProfileId::new(form.profile_id)
    };
    let dev = StoredDevice {
        id,
        display_name: display_name.to_owned(),
        profile_id,
        mac,
        ip,
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| s.upsert_device(&dev).map_err(|e| e.to_string()));
    match res {
        Ok(()) => {
            state.sync_live_state();
            Redirect::to("/devices").into_response()
        }
        Err(err) => render_devices_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST),
    }
}

pub(crate) async fn delete_device_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(dev_id) = DeviceId::new(id) else {
        return (StatusCode::BAD_REQUEST, "Invalid device ID.").into_response();
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| s.delete_device(&dev_id).map_err(|e| e.to_string()));
    match res {
        Ok(_) => {
            state.sync_live_state();
            Redirect::to("/devices").into_response()
        }
        Err(err) => render_devices_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST),
    }
}

struct HardwareFindingRow {
    kind_label: &'static str,
    confidence_label: &'static str,
    summary: String,
    advice: String,
}

#[derive(Template)]
#[template(path = "device_detail.html")]
struct DeviceDetailTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    id: String,
    display_name: String,
    ip: String,
    mac: String,
    vendor: String,
    profile_id: String,
    profile_label: String,
    profile_ids: Vec<String>,
    private_mac_warning: bool,
    is_self: bool,
    coverage_label: &'static str,
    last_seen_label: String,
    confidence_label: &'static str,
    confidence_uncertain: bool,
    uncertainty_reason: String,
    fingerprint_category: &'static str,
    fingerprint_confidence: &'static str,
    fingerprint_note: String,
    hardware_vendor: String,
    hardware_model: String,
    hardware_firmware: String,
    hardware_findings: Vec<HardwareFindingRow>,
    dns_bypassing: bool,
    dns_bypass_targets: Vec<String>,
    allowed_count: usize,
    blocked_count: usize,
    total_count: usize,
    blocked_pct: usize,
    top_domains: Vec<DomainCount>,
    telemetry_hits: usize,
    telemetry_domains: Vec<DomainCount>,
    lan_only_enabled: bool,
    lan_only_blocked_now: bool,
    firmware_window_active: bool,
    firmware_window_remaining_mins: u64,
    dns_only_lan_lock_note: &'static str,
    recent: Vec<ActivityRow>,
    flash: Option<String>,
    error: Option<String>,
}

#[derive(serde::Deserialize)]
pub(crate) struct UpdateDeviceForm {
    csrf_token: String,
    display_name: String,
    #[serde(default)]
    profile_id: String,
}

pub(crate) async fn device_detail_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    render_device_detail(&state, &session, &id, None, None, StatusCode::OK)
}

fn render_device_detail(
    state: &WebState,
    session: &Session,
    id: &str,
    flash: Option<String>,
    error: Option<String>,
    status: StatusCode,
) -> Response {
    let (devices, profile_ids, zone) = state
        .store
        .lock()
        .map(|s| {
            let devs = s.load_devices().unwrap_or_default();
            let pids = s
                .load_profiles()
                .unwrap_or_default()
                .into_iter()
                .map(|p| p.id.to_string())
                .collect::<Vec<_>>();
            let offset = load_time_zone(&s);
            (devs, pids, offset)
        })
        .unwrap_or_default();

    let Some(dev) = devices.into_iter().find(|d| d.id.as_str() == id) else {
        return (StatusCode::NOT_FOUND, "Device not found.").into_response();
    };

    let dev_ip = dev.ip;
    let raw_entries: Vec<kaaval_dns::ActivityEntry> = state
        .dns_handle
        .as_ref()
        .map(|h| {
            h.activity_log()
                .into_iter()
                .filter(|e| e.client_ip == dev_ip)
                .collect()
        })
        .unwrap_or_default();

    let mut allowed_count = 0usize;
    let mut blocked_count = 0usize;
    let mut domain_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for e in &raw_entries {
        if e.action == Action::Block {
            blocked_count += 1;
        } else {
            allowed_count += 1;
        }
        *domain_counts.entry(e.domain.clone()).or_insert(0) += 1;
    }
    let total_count = allowed_count + blocked_count;
    let blocked_pct = blocked_count
        .saturating_mul(100)
        .checked_div(total_count)
        .unwrap_or(0);
    let mut top_domains: Vec<DomainCount> = domain_counts
        .into_iter()
        .map(|(domain, count)| DomainCount { domain, count })
        .collect();
    top_domains.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
    top_domains.truncate(8);

    let observed_list: Vec<String> = raw_entries.iter().map(|e| e.domain.clone()).collect();
    let telemetry = kaaval_devices::summarize_iot_telemetry(&observed_list);
    let bypass = kaaval_devices::detect_device_dns_bypass(&observed_list, &[]);
    let dns_bypassing = bypass.bypassing;
    let dns_bypass_targets = bypass.doh_dot_domains;
    let telemetry_hits = telemetry.telemetry_hits;
    let telemetry_domains: Vec<DomainCount> = telemetry
        .matched_domains
        .into_iter()
        .take(6)
        .map(|(domain, count)| DomainCount { domain, count })
        .collect();

    let profile_id = dev
        .profile_id
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    let profile_label = if profile_id.is_empty() {
        "Everyone at home".to_owned()
    } else {
        profile_id.clone()
    };

    let now_unix = state.wall_clock.unix_secs();
    let (lan_only_enabled, firmware_window_until, lan_only_damaged) =
        load_iot_lan_lock_for(state, &dev.id.to_string());
    let error = error.or_else(|| {
        lan_only_damaged.then(|| {
            "The saved LAN-Only setting of this device is damaged, so it counts as locked. Turn LAN-Only on or off again to repair it."
                .to_owned()
        })
    });
    let now_u64 = now_unix.max(0) as u64;
    let firmware_window_active =
        lan_only_enabled && firmware_window_until.is_some_and(|until| now_u64 < until);
    let firmware_window_remaining_mins = if firmware_window_active {
        firmware_window_until
            .unwrap_or(0)
            .saturating_sub(now_u64)
            .div_ceil(60)
    } else {
        0
    };
    let lan_only_blocked_now = lan_only_enabled && !firmware_window_active;
    let dns_ts = state.dns_handle.as_ref().and_then(|h| {
        h.seen_clients()
            .into_iter()
            .find(|(ip, _)| *ip == dev.ip)
            .map(|(_, ts)| ts)
    });
    let last_scan_ts = state
        .last_scan_unix
        .load(std::sync::atomic::Ordering::Relaxed);
    let (discovered, is_proxy) = state
        .last_scan
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .map(|r| {
            let found = r.devices.iter().any(|d| d.ip == dev.ip);
            let proxy = r.overview.gateway_ip.map(IpAddr::V4) == Some(dev.ip);
            (found, proxy)
        })
        .unwrap_or((false, false));
    let cov = kaaval_devices::classify_device_coverage(
        discovered,
        dns_ts,
        (discovered && last_scan_ts > 0).then_some(last_scan_ts),
        false,
        is_proxy,
        dev.mac,
        dev.ip,
    );
    let last_seen_label = cov
        .last_seen_unix
        .map(|ts| format_relative_age(ts, now_unix))
        .unwrap_or_else(|| "Never".to_owned());
    let recent: Vec<ActivityRow> = raw_entries
        .into_iter()
        .take(40)
        .map(|e| ActivityRow {
            time_label: format_unix_hhmmss(e.timestamp_unix, zone),
            age_label: format_relative_age(e.timestamp_unix, now_unix),
            client_ip: e.client_ip.to_string(),
            client_mac: dev.mac.map(|m| m.to_string()).unwrap_or_default(),
            device_label: dev.display_name.clone(),
            is_self: host_lan_ip(state) == Some(e.client_ip),
            domain: e.domain,
            profile_id: profile_id.clone(),
            profile_label: profile_label.clone(),
            is_allow: e.action == Action::Allow,
            reason: e.reason,
        })
        .collect();

    let fp = kaaval_devices::fingerprint_device(dev.mac, Some(&dev.display_name), &[], &[]);
    let (saved_vendor, saved_model, saved_firmware) =
        load_device_hardware_meta_for(state, dev.id.as_str());
    let hardware_vendor = if saved_vendor.is_empty() {
        fp.vendor.unwrap_or("").to_owned()
    } else {
        saved_vendor.clone()
    };
    let hardware_findings: Vec<HardwareFindingRow> =
        if !hardware_vendor.is_empty() && !saved_model.is_empty() {
            let asset = kaaval_devices::HardwareAsset {
                vendor: hardware_vendor.clone(),
                model: saved_model.clone(),
                firmware_version: (!saved_firmware.is_empty()).then_some(saved_firmware.clone()),
                category: fp.category,
                user_confirmed: true,
            };
            let today_ymd = format_unix_ymd(now_unix);
            kaaval_devices::correlate_hardware_assets(
                &[asset],
                &[],
                &kaaval_devices::default_hardware_eol_catalog(),
                &today_ymd,
            )
            .into_iter()
            .map(|f| HardwareFindingRow {
                kind_label: match f.kind {
                    kaaval_devices::HardwareFindingKind::EndOfLife => "End-of-Life",
                    kaaval_devices::HardwareFindingKind::FirmwareAdvisory => "Firmware advisory",
                },
                confidence_label: f.confidence.display_label(),
                summary: f.summary,
                advice: f.advice,
            })
            .collect()
        } else {
            Vec::new()
        };

    render_html(
        DeviceDetailTemplate {
            title: "Device details",
            authenticated: true,
            active_nav: "devices",
            csrf_token: session.csrf_token.clone(),
            id: dev.id.to_string(),
            display_name: dev.display_name,
            ip: dev.ip.to_string(),
            vendor: dev.mac.and_then(lookup_vendor).unwrap_or("").to_owned(),
            private_mac_warning: dev.mac.is_some_and(|m| m.is_locally_administered()),
            is_self: host_lan_ip(state) == Some(dev.ip),
            coverage_label: cov.coverage.as_str(),
            last_seen_label,
            confidence_label: cov.confidence_label,
            confidence_uncertain: cov.uncertain,
            uncertainty_reason: cov.uncertainty_reason.unwrap_or_default(),
            fingerprint_category: fp.category.display_label(),
            fingerprint_confidence: fp.confidence.as_str(),
            fingerprint_note: fp.note,
            hardware_vendor,
            hardware_model: saved_model,
            hardware_firmware: saved_firmware,
            hardware_findings,
            dns_bypassing,
            dns_bypass_targets,
            mac: dev.mac.map(|m| m.to_string()).unwrap_or_default(),
            profile_id,
            profile_label,
            profile_ids,
            allowed_count,
            blocked_count,
            total_count,
            blocked_pct,
            top_domains,
            telemetry_hits,
            telemetry_domains,
            lan_only_enabled,
            lan_only_blocked_now,
            firmware_window_active,
            firmware_window_remaining_mins,
            dns_only_lan_lock_note: DNS_ONLY_LAN_LOCK_NOTE,
            recent,
            flash,
            error,
        },
        status,
    )
}

const IOT_LAN_ONLY_LOCKS_SETTING: &str = "iot_lan_only_locks_v1";
const DEVICE_HARDWARE_META_SETTING: &str = "device_hardware_meta_v1";
const DEFAULT_IOT_FIRMWARE_WINDOW_SECS: u64 = 1_800;
const DNS_ONLY_LAN_LOCK_NOTE: &str = "DNS-only mode cannot block direct IP connections to the internet. Full LAN-Only isolation requires Kaaval Linux gateway mode (nftables).";

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredDeviceHardwareMeta {
    device_id: String,
    vendor: String,
    model: String,
    firmware: String,
}

fn sanitize_tsv_cell(raw: &str) -> String {
    raw.trim().replace(['\t', '\n', '\r'], " ")
}

fn parse_device_hardware_meta(raw: &str) -> Vec<StoredDeviceHardwareMeta> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() != 4 {
            continue;
        }
        out.push(StoredDeviceHardwareMeta {
            device_id: cols[0].to_owned(),
            vendor: cols[1].to_owned(),
            model: cols[2].to_owned(),
            firmware: cols[3].to_owned(),
        });
    }
    out
}

fn serialize_device_hardware_meta(items: &[StoredDeviceHardwareMeta]) -> String {
    let mut out = String::new();
    for item in items {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            sanitize_tsv_cell(&item.device_id),
            sanitize_tsv_cell(&item.vendor),
            sanitize_tsv_cell(&item.model),
            sanitize_tsv_cell(&item.firmware),
        ));
    }
    out
}

fn load_device_hardware_meta_for(state: &WebState, device_id: &str) -> (String, String, String) {
    let raw = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_setting(DEVICE_HARDWARE_META_SETTING).ok().flatten())
        .unwrap_or_default();
    parse_device_hardware_meta(&raw)
        .into_iter()
        .find(|m| m.device_id == device_id)
        .map(|m| (m.vendor, m.model, m.firmware))
        .unwrap_or_default()
}

fn format_unix_ymd(unix_secs: i64) -> String {
    // Pure UTC civil-from-days conversion (Howard Hinnant's algorithm).
    let z = unix_secs.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

#[derive(serde::Deserialize)]
pub(crate) struct DeviceHardwareForm {
    csrf_token: String,
    #[serde(default)]
    vendor: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    firmware: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct DevicesHygieneForm {
    csrf_token: String,
    #[serde(default)]
    confirm_opt_in: String,
}

pub(crate) async fn update_device_hardware_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<DeviceHardwareForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let vendor = sanitize_tsv_cell(&form.vendor);
    let model = sanitize_tsv_cell(&form.model);
    let firmware = sanitize_tsv_cell(&form.firmware);

    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            let exists = s
                .load_devices()
                .map_err(|e| e.to_string())?
                .into_iter()
                .any(|d| d.id.as_str() == id);
            if !exists {
                return Err("Device not found.".to_owned());
            }
            let raw = s
                .get_setting(DEVICE_HARDWARE_META_SETTING)
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            let mut items = parse_device_hardware_meta(&raw);
            items.retain(|m| m.device_id != id);
            if !vendor.is_empty() || !model.is_empty() || !firmware.is_empty() {
                items.push(StoredDeviceHardwareMeta {
                    device_id: id.clone(),
                    vendor,
                    model,
                    firmware,
                });
            }
            s.set_setting(
                DEVICE_HARDWARE_META_SETTING,
                &serialize_device_hardware_meta(&items),
            )
            .map_err(|e| e.to_string())
        });

    match res {
        Ok(()) => render_device_detail(
            &state,
            &session,
            &id,
            Some("Hardware metadata saved and checked against offline EOL catalog.".to_owned()),
            None,
            StatusCode::OK,
        ),
        Err(err) => render_device_detail(
            &state,
            &session,
            &id,
            None,
            Some(err),
            StatusCode::BAD_REQUEST,
        ),
    }
}

pub(crate) async fn devices_hygiene_scan_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<DevicesHygieneForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if form.confirm_opt_in.trim() != "yes" {
        return render_devices_page(
            &state,
            &session,
            None,
            Some(
                "LAN hygiene scanning is opt-in and disabled by default. Check the confirmation box to scan private LAN devices."
                    .to_owned(),
            ),
            StatusCode::BAD_REQUEST,
        );
    }

    let mut targets_map: std::collections::BTreeMap<IpAddr, kaaval_devices::HygieneTarget> =
        std::collections::BTreeMap::new();
    let gateway_ip: Option<IpAddr> = state
        .last_scan
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .and_then(|r| r.overview.gateway_ip.map(IpAddr::V4));

    if let Ok(store) = state.store.lock() {
        for dev in store.load_devices().unwrap_or_default() {
            if kaaval_devices::is_allowed_scan_ip(dev.ip, false) {
                let is_router = gateway_ip == Some(dev.ip);
                targets_map.entry(dev.ip).or_insert_with(|| {
                    kaaval_devices::HygieneTarget::new(dev.ip, dev.display_name, is_router)
                });
            }
        }
    }
    if let Ok(guard) = state.last_scan.lock() {
        if let Some(ref report) = *guard {
            for d in &report.devices {
                if kaaval_devices::is_allowed_scan_ip(d.ip, false) {
                    let is_router = gateway_ip == Some(d.ip);
                    targets_map.entry(d.ip).or_insert_with(|| {
                        kaaval_devices::HygieneTarget::new(
                            d.ip,
                            d.suggested_name.clone(),
                            is_router,
                        )
                    });
                }
            }
        }
    }
    let targets: Vec<kaaval_devices::HygieneTarget> = targets_map.into_values().take(64).collect();
    let target_count = targets.len();
    let cfg = kaaval_devices::LanHygieneConfig {
        opt_in: true,
        allow_loopback: false,
        ..kaaval_devices::LanHygieneConfig::default()
    };

    if state
        .hygiene_scan_in_progress
        .swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        return render_devices_page(
            &state,
            &session,
            None,
            Some("A LAN hygiene scan is already running. Wait for it to finish.".to_owned()),
            StatusCode::CONFLICT,
        );
    }
    let running =
        crate::endpoint_routes::ClearFlagOnDrop(Arc::clone(&state.hygiene_scan_in_progress));
    let scan_res = tokio::task::spawn_blocking(move || {
        // Held by the scan itself, which keeps running if the browser disconnects.
        let _running = running;
        kaaval_devices::scan_lan_hygiene(&cfg, &targets)
    })
    .await;
    let now_unix = state.wall_clock.unix_secs();
    match scan_res {
        Ok(Ok(findings)) => {
            let finding_count = findings.len();
            if let Ok(mut guard) = state.last_hygiene_findings.lock() {
                *guard = Some((now_unix, findings));
            }
            let msg = if target_count == 0 {
                "Opt-in LAN hygiene scan finished: no private LAN targets were available to scan."
                    .to_owned()
            } else {
                format!(
                    "Opt-in LAN hygiene scan checked {target_count} target(s) and found {finding_count} item(s)."
                )
            };
            render_devices_page(&state, &session, Some(msg), None, StatusCode::OK)
        }
        Ok(Err(err)) => render_devices_page(
            &state,
            &session,
            None,
            Some(format!("LAN hygiene scan did not run: {err}")),
            StatusCode::BAD_REQUEST,
        ),
        Err(_) => render_devices_page(
            &state,
            &session,
            None,
            Some("LAN hygiene scan task failed unexpectedly.".to_owned()),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredIotLock {
    device_id: String,
    ip: IpAddr,
    enabled: bool,
    firmware_window_until_unix: Option<u64>,
}

/// Saved LAN-Only locks. Damaged rows are kept and count as locked, so damage never unlocks a
/// device. Saving the setting for that device again repairs its row (`NK-1089`).
struct StoredIotLocks {
    locks: Vec<StoredIotLock>,
    damaged: Vec<String>,
}

fn parse_iot_lock_row(line: &str) -> Option<StoredIotLock> {
    let cols: Vec<&str> = line.split('\t').collect();
    let [device_id, ip, enabled, until] = cols[..] else {
        return None;
    };
    let until: u64 = until.trim().parse().ok()?;
    Some(StoredIotLock {
        device_id: device_id.to_owned(),
        ip: ip.parse().ok()?,
        enabled: match enabled {
            "1" | "true" => true,
            "0" | "false" => false,
            _ => return None,
        },
        firmware_window_until_unix: (until > 0).then_some(until),
    })
}

impl StoredIotLocks {
    fn parse(raw: &str) -> Self {
        let (mut locks, mut damaged) = (Vec::new(), Vec::new());
        for line in raw.lines().filter(|line| !line.trim().is_empty()) {
            match parse_iot_lock_row(line) {
                Some(lock) => locks.push(lock),
                None => damaged.push(line.to_owned()),
            }
        }
        Self { locks, damaged }
    }

    fn is_damaged(&self, device_id: &str) -> bool {
        self.damaged
            .iter()
            .any(|line| line.split('\t').next() == Some(device_id))
    }

    /// Replace everything stored for `device_id`.
    fn set(&mut self, device_id: &str, lock: Option<StoredIotLock>) {
        self.locks.retain(|l| l.device_id != device_id);
        self.damaged
            .retain(|line| line.split('\t').next() != Some(device_id));
        self.locks.extend(lock);
    }

    fn serialize(&self) -> String {
        let mut out = String::new();
        for lock in &self.locks {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                lock.device_id.replace(['\t', '\n', '\r'], ""),
                lock.ip,
                if lock.enabled { "1" } else { "0" },
                lock.firmware_window_until_unix.unwrap_or(0)
            ));
        }
        for line in &self.damaged {
            out.push_str(line);
            out.push('\n');
        }
        out
    }
}

/// Whether the device is locked, when its update window ends, and whether its row is damaged.
fn load_iot_lan_lock_for(state: &WebState, device_id: &str) -> (bool, Option<u64>, bool) {
    let raw = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_setting(IOT_LAN_ONLY_LOCKS_SETTING).ok().flatten())
        .unwrap_or_default();
    let stored = StoredIotLocks::parse(&raw);
    if stored.is_damaged(device_id) {
        return (true, None, true);
    }
    stored
        .locks
        .into_iter()
        .find(|l| l.device_id == device_id)
        .map_or((false, None, false), |l| {
            (l.enabled, l.firmware_window_until_unix, false)
        })
}

#[derive(serde::Deserialize)]
pub(crate) struct LanOnlyForm {
    csrf_token: String,
    action: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct FirmwareWindowForm {
    csrf_token: String,
    action: String,
    #[serde(default)]
    minutes: Option<u64>,
}

pub(crate) async fn toggle_device_lan_only_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<LanOnlyForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let enable = match form.action.trim() {
        "enable" => true,
        "disable" => false,
        _ => {
            return render_device_detail(
                &state,
                &session,
                &id,
                None,
                Some("Invalid LAN-Only action.".to_owned()),
                StatusCode::BAD_REQUEST,
            );
        }
    };

    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            let dev = s
                .load_devices()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|d| d.id.as_str() == id)
                .ok_or_else(|| "Device not found.".to_owned())?;
            let raw = s
                .get_setting(IOT_LAN_ONLY_LOCKS_SETTING)
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            let mut stored = StoredIotLocks::parse(&raw);
            let lock = enable.then(|| StoredIotLock {
                device_id: id.clone(),
                ip: dev.ip,
                enabled: true,
                firmware_window_until_unix: None,
            });
            stored.set(&id, lock);
            s.set_setting(IOT_LAN_ONLY_LOCKS_SETTING, &stored.serialize())
                .map_err(|e| e.to_string())
        });

    match res {
        Ok(()) => {
            let msg = if enable {
                "LAN-Only mode saved for this device."
            } else {
                "LAN-Only mode disabled."
            };
            render_device_detail(
                &state,
                &session,
                &id,
                Some(msg.to_owned()),
                None,
                StatusCode::OK,
            )
        }
        Err(err) => render_device_detail(
            &state,
            &session,
            &id,
            None,
            Some(err),
            StatusCode::BAD_REQUEST,
        ),
    }
}

pub(crate) async fn device_firmware_window_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<FirmwareWindowForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let now_u64 = state.wall_clock.unix_secs().max(0) as u64;
    let action = form.action.trim();
    if action != "allow" && action != "revoke" {
        return render_device_detail(
            &state,
            &session,
            &id,
            None,
            Some("Invalid firmware window action.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    }
    let duration_secs = form
        .minutes
        .map(|m| m.saturating_mul(60))
        .unwrap_or(DEFAULT_IOT_FIRMWARE_WINDOW_SECS)
        .clamp(60, 14_400);

    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            let dev = s
                .load_devices()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|d| d.id.as_str() == id)
                .ok_or_else(|| "Device not found.".to_owned())?;
            let raw = s
                .get_setting(IOT_LAN_ONLY_LOCKS_SETTING)
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            let mut stored = StoredIotLocks::parse(&raw);
            let lock = StoredIotLock {
                device_id: id.clone(),
                ip: dev.ip,
                enabled: true,
                firmware_window_until_unix: (action == "allow")
                    .then(|| now_u64.saturating_add(duration_secs)),
            };
            stored.set(&id, Some(lock));
            s.set_setting(IOT_LAN_ONLY_LOCKS_SETTING, &stored.serialize())
                .map_err(|e| e.to_string())
        });

    match res {
        Ok(()) => {
            let msg = if action == "allow" {
                format!(
                    "Temporary firmware update window opened for {} minutes.",
                    duration_secs / 60
                )
            } else {
                "Firmware update window ended; device re-locked to LAN-Only.".to_owned()
            };
            render_device_detail(&state, &session, &id, Some(msg), None, StatusCode::OK)
        }
        Err(err) => render_device_detail(
            &state,
            &session,
            &id,
            None,
            Some(err),
            StatusCode::BAD_REQUEST,
        ),
    }
}

pub(crate) async fn update_device_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<UpdateDeviceForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let name = form.display_name.trim();
    if name.is_empty() {
        return render_device_detail(
            &state,
            &session,
            &id,
            None,
            Some("Device name is required.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    }
    let profile_id = if form.profile_id.trim().is_empty() {
        None
    } else {
        match ProfileId::new(form.profile_id.trim()) {
            Some(pid) => Some(pid),
            None => {
                return render_device_detail(
                    &state,
                    &session,
                    &id,
                    None,
                    Some("Invalid profile ID.".to_owned()),
                    StatusCode::BAD_REQUEST,
                );
            }
        }
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            let mut dev = s
                .load_devices()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|d| d.id.as_str() == id)
                .ok_or_else(|| "Device not found.".to_owned())?;
            dev.display_name = name.to_owned();
            dev.profile_id = profile_id;
            s.upsert_device(&dev).map_err(|e| e.to_string())
        });
    match res {
        Ok(()) => {
            state.sync_live_state();
            render_device_detail(
                &state,
                &session,
                &id,
                Some("Saved device settings.".to_owned()),
                None,
                StatusCode::OK,
            )
        }
        Err(err) => render_device_detail(
            &state,
            &session,
            &id,
            None,
            Some(err),
            StatusCode::BAD_REQUEST,
        ),
    }
}

pub(crate) async fn schedules_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    render_schedules_page(&state, &session, None, None, StatusCode::OK)
}

fn render_schedules_page(
    state: &WebState,
    session: &Session,
    flash: Option<String>,
    error: Option<String>,
    status: StatusCode,
) -> Response {
    let (profiles, schedules, zone) = state
        .store
        .lock()
        .map(|s| {
            let offset = load_time_zone(&s);
            (
                s.load_profiles()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|p| p.id.to_string())
                    .collect::<Vec<_>>(),
                s.load_schedules().unwrap_or_default(),
                offset,
            )
        })
        .unwrap_or_default();

    let rows = schedules
        .into_iter()
        .map(|s| {
            let days = match s.window.days {
                DaySet::Daily => "Daily",
                DaySet::Weekdays => "Weekdays",
                DaySet::Weekends => "Weekends",
                DaySet::Custom(_) => "Custom",
            }
            .to_owned();
            let window = format!(
                "{:02}:{:02} to {:02}:{:02}",
                s.window.start_minute / 60,
                s.window.start_minute % 60,
                s.window.end_minute / 60,
                s.window.end_minute % 60
            );
            ScheduleRow {
                id: s.id,
                profile_id: s.profile_id.to_string(),
                days,
                window,
                is_allow: s.action == Action::Allow,
            }
        })
        .collect();

    render_html(
        SchedulesTemplate {
            title: "Schedules",
            authenticated: true,
            active_nav: "schedules",
            csrf_token: session.csrf_token.clone(),
            profile_ids: profiles,
            schedules: rows,
            time_zones: kaaval_scheduler::TIME_ZONES,
            zone,
            flash,
            error,
        },
        status,
    )
}

pub(crate) async fn timezone_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<TimezoneForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(session) => session,
        Err(resp) => return resp,
    };
    let Some(zone) = LocalZone::named(&form.time_zone) else {
        return render_schedules_page(
            &state,
            &session,
            None,
            Some("Choose a time zone from the list.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    // The offset keeps an older version or an older backup computer close to right.
    let offset = zone.utc_offset_secs(state.wall_clock.unix_secs());
    let saved = state.store.lock().is_ok_and(|mut store| {
        store
            .set_setting(UTC_OFFSET_SETTING, &offset.to_string())
            .and_then(|()| store.set_setting(TIME_ZONE_SETTING, zone.name().unwrap_or_default()))
            .is_ok()
    });
    if !saved {
        return render_schedules_page(
            &state,
            &session,
            None,
            Some("Could not save the time zone.".to_owned()),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }
    state.sync_live_state();
    Redirect::to("/schedules").into_response()
}

pub(crate) async fn create_schedule_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CreateScheduleForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let id = slugify_id(&form.id, "schedule");
    let Some(profile_id) = ProfileId::new(form.profile_id) else {
        return render_schedules_page(
            &state,
            &session,
            None,
            Some("Select a valid profile first.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let days = match form.days.as_str() {
        "daily" => DaySet::Daily,
        "weekdays" => DaySet::Weekdays,
        "weekends" => DaySet::Weekends,
        _ => {
            return render_schedules_page(
                &state,
                &session,
                None,
                Some("Invalid day selection.".to_owned()),
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let (Some((sh, sm)), Some((eh, em))) =
        (parse_hhmm(&form.start_time), parse_hhmm(&form.end_time))
    else {
        return render_schedules_page(
            &state,
            &session,
            None,
            Some("Times must be formatted as HH:MM (24-hour).".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let Some(window) = TimeWindow::new(days, sh, sm, eh, em) else {
        return render_schedules_page(
            &state,
            &session,
            None,
            Some("Start and end times must be different valid times.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let Some(action) = parse_action(&form.action) else {
        return render_schedules_page(
            &state,
            &session,
            None,
            Some("Invalid action.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let rule = ScheduleRule {
        id,
        profile_id,
        action,
        window,
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| s.upsert_schedule(&rule).map_err(|e| e.to_string()));
    match res {
        Ok(()) => {
            state.sync_live_state();
            Redirect::to("/schedules").into_response()
        }
        Err(err) => {
            render_schedules_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST)
        }
    }
}

pub(crate) async fn delete_schedule_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| s.delete_schedule(&id).map_err(|e| e.to_string()));
    match res {
        Ok(_) => {
            state.sync_live_state();
            Redirect::to("/schedules").into_response()
        }
        Err(err) => {
            render_schedules_page(&state, &session, None, Some(err), StatusCode::BAD_REQUEST)
        }
    }
}

pub(crate) struct NetworkPreflightCheck {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
    pub fix: Option<String>,
}

pub(crate) struct NetworkPreflightInput {
    pub mode: String,
    pub listen_addr: Option<std::net::SocketAddr>,
    pub scan_subnet: Option<String>,
    pub gateway_ip: Option<String>,
    pub dns_servers: Vec<String>,
    pub ipv6_available: bool,
    pub address_may_change: Option<bool>,
    pub on_battery: bool,
}

/// Evaluate read-only home network readiness checks for setup wizard step 2 (NK-903).
pub(crate) fn evaluate_network_preflight(
    input: &NetworkPreflightInput,
) -> Vec<NetworkPreflightCheck> {
    let mut checks = Vec::with_capacity(6);

    // 1. Active network.
    match (&input.scan_subnet, &input.gateway_ip) {
        (Some(subnet), Some(gw)) => checks.push(NetworkPreflightCheck {
            name: "Active network",
            ok: true,
            detail: format!("{subnet} (router {gw})"),
            fix: None,
        }),
        (Some(subnet), None) => checks.push(NetworkPreflightCheck {
            name: "Active network",
            ok: true,
            detail: format!("{subnet} (no default gateway detected)"),
            fix: None,
        }),
        (None, _) => checks.push(NetworkPreflightCheck {
            name: "Active network",
            ok: false,
            detail: "No local subnet detected yet.".to_owned(),
            fix: Some(
                "Connect to your home Wi-Fi or Ethernet and click Retry network scan.".to_owned(),
            ),
        }),
    }

    // 2. Existing DNS settings.
    if input.dns_servers.is_empty() {
        checks.push(NetworkPreflightCheck {
            name: "Existing DNS settings",
            ok: false,
            detail: "Could not read current host DNS resolvers.".to_owned(),
            fix: Some(
                "Check your OS network settings and click Retry before changing system DNS."
                    .to_owned(),
            ),
        });
    } else {
        checks.push(NetworkPreflightCheck {
            name: "Existing DNS settings",
            ok: true,
            detail: input.dns_servers.join(", "),
            fix: None,
        });
    }

    // 3. IPv4 & IPv6 connectivity.
    let listen_is_v6 = input.listen_addr.is_some_and(|a| a.is_ipv6());
    if input.ipv6_available && !listen_is_v6 && input.mode != "host" {
        checks.push(NetworkPreflightCheck {
            name: "IPv4 and IPv6 connectivity",
            ok: false,
            detail: "IPv6 route is available while Kaaval is listening on IPv4 only.".to_owned(),
            fix: Some(
                "Devices may bypass IPv4-only filtering over IPv6 DNS. Configure IPv6 DNS on your router or disable IPv6 DNS advertisement for tested clients."
                    .to_owned(),
            ),
        });
    } else {
        let detail = if input.ipv6_available {
            "IPv4 and IPv6 available."
        } else {
            "IPv4 available (no IPv6 default route detected)."
        };
        checks.push(NetworkPreflightCheck {
            name: "IPv4 and IPv6 connectivity",
            ok: true,
            detail: detail.to_owned(),
            fix: None,
        });
    }

    // 4. Port 53 & LAN listener conflicts.
    match input.listen_addr {
        None => checks.push(NetworkPreflightCheck {
            name: "Port 53 and listener",
            ok: false,
            detail: "DNS service is not attached.".to_owned(),
            fix: Some(
                "Start the Kaaval DNS service (or choose a non-resolver role), then click Retry."
                    .to_owned(),
            ),
        }),
        Some(addr) if addr.ip().is_loopback() && input.mode != "host" => {
            checks.push(NetworkPreflightCheck {
                name: "Port 53 and listener",
                ok: false,
                detail: format!("{addr} is loopback-only and cannot serve other devices."),
                fix: Some(
                    "Set allow_lan = true, allow_privileged_port = true, and your subnet in allowed_clients inside kaaval.conf, then restart and retry."
                        .to_owned(),
                ),
            });
        }
        Some(addr) if addr.port() != 53 => checks.push(NetworkPreflightCheck {
            name: "Port 53 and listener",
            ok: false,
            detail: format!("Listening on unprivileged port {} (devices expect port 53).", addr.port()),
            fix: Some(
                "Install the background service (or free port 53 from conflicting services like systemd-resolved / dnsmasq) and retry."
                    .to_owned(),
            ),
        }),
        Some(addr) => checks.push(NetworkPreflightCheck {
            name: "Port 53 and listener",
            ok: true,
            detail: format!("Ready on {addr}."),
            fix: None,
        }),
    }

    // 5. Host IP stability.
    match (input.address_may_change, input.mode.as_str()) {
        (Some(false), _) => checks.push(NetworkPreflightCheck {
            name: "Host address stability",
            ok: true,
            detail: "Static address configured.".to_owned(),
            fix: None,
        }),
        (_, "host") => checks.push(NetworkPreflightCheck {
            name: "Host address stability",
            ok: true,
            detail: "Single-host mode uses loopback; DHCP changes do not affect other devices."
                .to_owned(),
            fix: None,
        }),
        (Some(true), _) => checks.push(NetworkPreflightCheck {
            name: "Host address stability",
            ok: false,
            detail: "This computer uses a dynamic DHCP address that may change.".to_owned(),
            fix: Some(
                "Reserve a static DHCP lease for this host in your router settings so clients never lose DNS."
                    .to_owned(),
            ),
        }),
        (None, _) => checks.push(NetworkPreflightCheck {
            name: "Host address stability",
            ok: false,
            detail: "Could not confirm whether this host address is static.".to_owned(),
            fix: Some(
                "Verify this computer has a static IP or DHCP reservation in your router before pointing devices at it."
                    .to_owned(),
            ),
        }),
    }

    // 6. Power and sleep.
    if input.on_battery {
        checks.push(NetworkPreflightCheck {
            name: "Sleep and portability",
            ok: false,
            detail: "Running on battery power; sleeping or leaving home will interrupt DNS."
                .to_owned(),
            fix: Some(
                "Plug in this host and prevent sleep, or run Kaaval on an always-on mini PC or Raspberry Pi."
                    .to_owned(),
            ),
        });
    } else if input.mode == "whole-home" {
        checks.push(NetworkPreflightCheck {
            name: "Sleep and portability",
            ok: false,
            detail: "Whole-home DNS requires this host to stay awake on your home network."
                .to_owned(),
            fix: Some(
                "Disable sleep while plugged in, or add a second always-on Kaaval peer (Raspberry Pi or mini PC)."
                    .to_owned(),
            ),
        });
    } else {
        checks.push(NetworkPreflightCheck {
            name: "Sleep and portability",
            ok: true,
            detail: "On AC power.".to_owned(),
            fix: None,
        });
    }

    checks
}

#[derive(serde::Deserialize, Default)]
pub(crate) struct WizardQuery {
    #[serde(default)]
    step: u8,
    #[serde(default)]
    mode: String,
}

#[derive(Template)]
#[template(path = "wizard.html")]
struct WizardTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    step: u8,
    mode: String,
    dns_listen_label: String,
    ip_family_label: &'static str,
    port_status_label: String,
    lan_reachability_warning: Option<String>,
    scan_subnet: Option<String>,
    gateway_ip: Option<String>,
    preflight_checks: Vec<NetworkPreflightCheck>,
    upstream_label: String,
    protective_upstream: Option<&'static str>,
    active_security_lists: usize,
    protection_incomplete: bool,
    feed_count: usize,
    stale_feed_count: usize,
    last_feed_update_label: String,
    in_desktop_app: bool,
    has_allowed_lookup: bool,
    has_blocked_lookup: bool,
}

pub(crate) async fn wizard_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<WizardQuery>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let step = if query.step == 0 {
        state
            .store
            .lock()
            .ok()
            .and_then(|s| s.get_setting(WIZARD_STEP_SETTING).ok().flatten())
            .and_then(|v| v.parse::<u8>().ok())
            .map(|s| s.clamp(1, 4))
            .unwrap_or(1)
    } else {
        let s = query.step.clamp(1, 4);
        if let Ok(mut store) = state.store.lock() {
            let _ = store.set_setting(WIZARD_STEP_SETTING, &s.to_string());
        }
        s
    };
    let mode = match query.mode.trim() {
        "host" | "one-device" | "whole-home" => query.mode.trim().to_owned(),
        _ => "whole-home".to_owned(),
    };
    let (dns_listen_label, ip_family_label, port_status_label, lan_reachability_warning) = state
        .dns_handle
        .as_ref()
        .map(|h| {
            let addr = h.local_addr();
            let fam = if addr.is_ipv6() { "IPv6" } else { "IPv4" };
            let port_ok = if addr.port() == 53 {
                "Port 53 active (standard DNS port, ready for router/device settings)".to_owned()
            } else {
                format!(
                    "Unprivileged port {} active (standard devices require port 53)",
                    addr.port()
                )
            };
            let warn = if addr.ip().is_loopback() && mode != "host" {
                Some(
                    "Loopback-only listener cannot serve other devices on Wi-Fi. Fix: enable allow_lan = true, allow_privileged_port = true, and your subnet in allowed_clients inside kaaval.conf, then restart and retry."
                        .to_owned(),
                )
            } else {
                None
            };
            (addr.to_string(), fam, port_ok, warn)
        })
        .unwrap_or_else(|| {
            (
                "Not attached".to_owned(),
                "Unknown",
                "DNS server not attached".to_owned(),
                Some("Start the Kaaval DNS service before checking connectivity.".to_owned()),
            )
        });
    let (scan_subnet, gateway_ip, dns_servers, ipv6_available, address_may_change) = state
        .last_scan
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .map(|r| {
            (
                r.local_subnet.or(r.overview.subnet_cidr),
                r.overview.gateway_ip.map(|ip| ip.to_string()),
                r.overview.dns_servers,
                r.overview.ipv6_available,
                r.overview.address_may_change,
            )
        })
        .unwrap_or((None, None, Vec::new(), false, None));
    let preflight_checks = evaluate_network_preflight(&NetworkPreflightInput {
        mode: mode.clone(),
        listen_addr: state.dns_handle.as_ref().map(|h| h.local_addr()),
        scan_subnet: scan_subnet.clone(),
        gateway_ip: gateway_ip.clone(),
        dns_servers,
        ipv6_available,
        address_may_change,
        on_battery: detect_on_battery(),
    });
    let (upstream_label, protective_upstream) = state
        .dns_handle
        .as_ref()
        .map(|h| {
            let s = h.upstream_summary();
            let servers = s
                .servers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            (servers, s.protective_provider)
        })
        .unwrap_or_else(|| ("Not attached".to_owned(), None));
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
    let now_u64 = state.wall_clock.unix_secs().max(0) as u64;
    let (feed_count, stale_feed_count, last_feed_update_unix) = state
        .store
        .lock()
        .ok()
        .and_then(|s| {
            s.get_setting(crate::security_store::THREAT_FEEDS_SETTING)
                .ok()
                .flatten()
        })
        .map(|r| {
            let list = crate::security_store::deserialize_feed_sources(&r);
            let stale = list
                .iter()
                .filter(|f| f.enabled && f.is_stale(now_u64))
                .count();
            let last_ok = latest_security_feed_success_unix(&list);
            (list.len(), stale, last_ok)
        })
        .unwrap_or((0, 0, 0));
    let last_feed_update_label = if last_feed_update_unix > 0 {
        format_relative_age(last_feed_update_unix as i64, state.wall_clock.unix_secs())
    } else {
        "Never".to_owned()
    };
    let protection_incomplete = active_security_lists == 0 && protective_upstream.is_none();
    let in_desktop_app = crate::is_desktop_app_request(&headers);
    let (has_allowed_lookup, has_blocked_lookup) = state
        .dns_handle
        .as_ref()
        .map(|h| {
            let m = h.metrics();
            (m.allowed_queries > 0, m.blocked_queries > 0)
        })
        .unwrap_or((false, false));
    render_html(
        WizardTemplate {
            title: "Setup wizard",
            authenticated: true,
            active_nav: "guide",
            csrf_token: session.csrf_token,
            step,
            mode,
            dns_listen_label,
            ip_family_label,
            port_status_label,
            lan_reachability_warning,
            scan_subnet,
            gateway_ip,
            preflight_checks,
            upstream_label,
            protective_upstream,
            active_security_lists,
            protection_incomplete,
            feed_count,
            stale_feed_count,
            last_feed_update_label,
            in_desktop_app,
            has_allowed_lookup,
            has_blocked_lookup,
        },
        StatusCode::OK,
    )
}

pub(crate) async fn guide_page(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let (scan_subnet, gateway_ip, scan_local_ip) = state
        .last_scan
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .map(|r| {
            (
                r.local_subnet.or(r.overview.subnet_cidr),
                r.overview.gateway_ip.map(|ip| ip.to_string()),
                r.overview.local_ip.map(IpAddr::V4),
            )
        })
        .unwrap_or((None, None, None));
    let listen_addr = state.dns_handle.as_ref().map(|h| h.local_addr());
    let detected_lan_ip = scan_local_ip.or_else(|| {
        listen_addr
            .filter(|a| a.ip().is_unspecified())
            .and_then(|_| kaaval_devices::detect_primary_lan_ipv4().map(IpAddr::V4))
    });
    let sel = select_guide_dns_address(listen_addr, detected_lan_ip);
    render_html(
        GuideTemplate {
            title: "Guided setup",
            authenticated: true,
            active_nav: "guide",
            csrf_token: session.csrf_token,
            dns_listen_label: sel.dns_listen_label,
            host_ip_label: sel.host_ip_label,
            has_copyable_ip: sel.has_copyable_ip,
            port_ready: sel.port_ready,
            listen_port: sel.listen_port,
            is_wildcard_bind: sel.is_wildcard_bind,
            scan_subnet,
            gateway_ip,
            is_loopback_only: sel.is_loopback_only,
        },
        StatusCode::OK,
    )
}

#[cfg(test)]
mod guide_address_tests {
    use super::select_guide_dns_address;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn never_offers_wildcard_or_loopback_for_other_devices() {
        let detached = select_guide_dns_address(None, None);
        assert!(!detached.has_copyable_ip);
        assert!(detached.is_loopback_only);

        let local_v4 = select_guide_dns_address(
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5354)),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
        );
        assert!(!local_v4.has_copyable_ip);
        assert!(local_v4.is_loopback_only);
        assert!(!local_v4.port_ready);

        let wild_no_lan = select_guide_dns_address(
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53)),
            None,
        );
        assert!(!wild_no_lan.has_copyable_ip);
        assert!(wild_no_lan.is_wildcard_bind);
        assert!(!wild_no_lan.host_ip_label.contains("0.0.0.0"));

        let wild_with_lan = select_guide_dns_address(
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53)),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
        );
        assert!(wild_with_lan.has_copyable_ip);
        assert!(wild_with_lan.port_ready);
        assert_eq!(wild_with_lan.host_ip_label, "192.168.1.10");

        let wild_v6_with_lan = select_guide_dns_address(
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 53)),
            Some(IpAddr::V6("fd00::10".parse().unwrap())),
        );
        assert!(wild_v6_with_lan.has_copyable_ip);
        assert_eq!(wild_v6_with_lan.host_ip_label, "fd00::10");
        assert!(wild_v6_with_lan.port_ready);

        let direct_v4 = select_guide_dns_address(
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 25)),
                53,
            )),
            None,
        );
        assert!(direct_v4.has_copyable_ip);
        assert!(!direct_v4.is_wildcard_bind);
        assert_eq!(direct_v4.host_ip_label, "192.168.1.25");
    }

    #[test]
    fn device_counts_deduplicate_overlapping_and_expire_stale_clients() {
        use super::{compute_device_counts, DEVICE_RECENCY_WINDOW_SECS};
        use std::collections::BTreeSet;
        let saved: BTreeSet<IpAddr> = ["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()]
            .into_iter()
            .collect();
        let scanned: BTreeSet<IpAddr> =
            ["192.0.2.2".parse().unwrap(), "192.0.2.3".parse().unwrap()]
                .into_iter()
                .collect();
        let seen = vec![
            ("192.0.2.3".parse().unwrap(), 10_000), // overlaps scanned!
            ("192.0.2.4".parse().unwrap(), 10_000), // fresh DNS only
            (
                "192.0.2.5".parse().unwrap(),
                10_000 - DEVICE_RECENCY_WINDOW_SECS - 1,
            ), // expired
        ];
        let c = compute_device_counts(
            &saved,
            &scanned,
            10_000,
            &seen,
            10_000,
            DEVICE_RECENCY_WINDOW_SECS,
        );
        // Distinct: .1, .2, .3, .4 = 4 (NOT saved/scan max + unsaved!)
        assert_eq!(c.distinct_total, 4);
        assert_eq!(c.new_dns_unseen, 2); // .3 and .4
        assert_eq!(c.active_recently, 3); // .2, .3, .4

        // NK-1010: Stale scan (>24h old) no longer keeps scanned devices active.
        let stale = compute_device_counts(
            &saved,
            &scanned,
            10_000 - DEVICE_RECENCY_WINDOW_SECS - 1,
            &seen,
            10_000,
            DEVICE_RECENCY_WINDOW_SECS,
        );
        assert_eq!(stale.active_recently, 2); // .3 and .4 from recent DNS only
        assert_eq!(stale.distinct_total, 4); // saved .1, .2 still counted as saved
    }

    #[test]
    fn verification_checks_gateway_freshness_logging_and_both_directions() {
        use super::{evaluate_device_verification, VERIFY_FRESH_WINDOW_SECS};
        let now = 20_000;

        assert!(
            !evaluate_device_verification(
                true,
                true,
                Some(now),
                5,
                5,
                now,
                VERIFY_FRESH_WINDOW_SECS
            )
            .verified
        );
        assert!(
            !evaluate_device_verification(
                false,
                false,
                Some(now),
                5,
                5,
                now,
                VERIFY_FRESH_WINDOW_SECS
            )
            .verified
        );
        assert!(
            !evaluate_device_verification(
                false,
                true,
                Some(now - VERIFY_FRESH_WINDOW_SECS - 10),
                0,
                0,
                now,
                VERIFY_FRESH_WINDOW_SECS
            )
            .verified
        );
        assert!(
            !evaluate_device_verification(
                false,
                true,
                Some(now),
                3,
                0,
                now,
                VERIFY_FRESH_WINDOW_SECS
            )
            .verified
        );
        assert!(
            !evaluate_device_verification(
                false,
                true,
                Some(now),
                0,
                2,
                now,
                VERIFY_FRESH_WINDOW_SECS
            )
            .verified
        );
        assert!(
            evaluate_device_verification(
                false,
                true,
                Some(now),
                3,
                2,
                now,
                VERIFY_FRESH_WINDOW_SECS
            )
            .verified
        );

        // NK-909 / NK-910: unrelated background traffic cannot pass designated-domain verification.
        let ip: std::net::IpAddr = "192.0.2.42".parse().unwrap();
        let entry = |ts, domain: &str, action| kaaval_dns::ActivityEntry {
            timestamp_unix: ts,
            client_ip: ip,
            profile_id: None,
            domain: domain.to_owned(),
            action,
            reason: "test".to_owned(),
        };
        let background_only = vec![
            entry(now, "news.example", kaaval_core::Action::Allow),
            entry(now, "ads.example", kaaval_core::Action::Block),
        ];
        assert!(
            !super::compute_device_verification_from_log(
                ip,
                false,
                true,
                Some(now),
                &background_only,
                super::VERIFY_CONTROL_DOMAIN,
                super::VERIFY_TEST_BLOCK_DOMAIN,
                now,
                VERIFY_FRESH_WINDOW_SECS,
            )
            .verified
        );

        // Failed control lookup (blocked) or missing control leaves the device unverified.
        let blocked_control = vec![
            entry(
                now,
                super::VERIFY_CONTROL_DOMAIN,
                kaaval_core::Action::Block,
            ),
            entry(
                now,
                super::VERIFY_TEST_BLOCK_DOMAIN,
                kaaval_core::Action::Block,
            ),
        ];
        assert!(
            !super::compute_device_verification_from_log(
                ip,
                false,
                true,
                Some(now),
                &blocked_control,
                super::VERIFY_CONTROL_DOMAIN,
                super::VERIFY_TEST_BLOCK_DOMAIN,
                now,
                VERIFY_FRESH_WINDOW_SECS,
            )
            .verified
        );

        // Both designated test domains confirmed within the fresh window pass.
        let valid_pair = vec![
            entry(
                now,
                super::VERIFY_CONTROL_DOMAIN,
                kaaval_core::Action::Allow,
            ),
            entry(
                now,
                super::VERIFY_TEST_BLOCK_DOMAIN,
                kaaval_core::Action::Block,
            ),
        ];
        assert!(
            super::compute_device_verification_from_log(
                ip,
                false,
                true,
                Some(now),
                &valid_pair,
                super::VERIFY_CONTROL_DOMAIN,
                super::VERIFY_TEST_BLOCK_DOMAIN,
                now,
                VERIFY_FRESH_WINDOW_SECS,
            )
            .verified
        );
    }

    #[test]
    fn scan_classification_separates_clean_heuristics_empty_cancelled_and_matches() {
        use super::classify_endpoint_scan_status;
        assert_eq!(
            classify_endpoint_scan_status(0, 0, 0, 0, false, false).badge_label,
            "Empty folder"
        );
        assert!(!classify_endpoint_scan_status(0, 0, 0, 0, false, false).is_clean);
        assert_eq!(
            classify_endpoint_scan_status(5, 0, 2, 0, false, false).badge_label,
            "Review needed"
        );
        assert!(!classify_endpoint_scan_status(5, 0, 2, 0, false, false).is_clean);
        assert_eq!(
            classify_endpoint_scan_status(5, 0, 0, 0, true, true).badge_label,
            "Cancelled"
        );
        assert_eq!(
            classify_endpoint_scan_status(5, 1, 0, 2, true, false).badge_label,
            "Matches found (incomplete)"
        );
        assert!(classify_endpoint_scan_status(5, 0, 0, 0, false, false).is_clean);
    }
}

fn parse_hhmm(raw: &str) -> Option<(u8, u8)> {
    let (h, m) = raw.trim().split_once(':')?;
    let hour = h.parse::<u8>().ok()?;
    let min = m.parse::<u8>().ok()?;
    if hour <= 23 && min <= 59 {
        Some((hour, min))
    } else {
        None
    }
}

struct ActivityDeviceOption {
    ip: String,
    label: String,
}

struct ActivityRow {
    time_label: String,
    age_label: String,
    client_ip: String,
    client_mac: String,
    device_label: String,
    is_self: bool,
    domain: String,
    profile_id: String,
    profile_label: String,
    is_allow: bool,
    reason: String,
}

struct GroupedActivityRow {
    domain: String,
    hit_count: usize,
    blocked_count: usize,
    last_time_label: String,
    last_age_label: String,
    profile_id: String,
    is_allow: bool,
    reason: String,
}

struct GroupedDeviceActivityRow {
    ip: String,
    mac: String,
    label: String,
    is_self: bool,
    allowed_count: usize,
    blocked_count: usize,
    total_count: usize,
    unique_domains: usize,
    top_domains: String,
    last_time_label: String,
    last_age_label: String,
}

struct DomainCount {
    domain: String,
    count: usize,
}

struct DeviceActivitySummary {
    ip: String,
    label: String,
    allowed: usize,
    blocked: usize,
}

#[derive(Template)]
#[template(path = "activity.html")]
struct ActivityTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    enabled: bool,
    total_count: usize,
    allowed_count: usize,
    blocked_count: usize,
    blocked_pct: u64,
    device_options: Vec<ActivityDeviceOption>,
    selected_device: String,
    selected_device_label: String,
    selected_decision: String,
    search_query: String,
    has_filters: bool,
    top_blocked: Vec<DomainCount>,
    top_allowed: Vec<DomainCount>,
    device_summaries: Vec<DeviceActivitySummary>,
    global_pause_remaining: Option<String>,
    view_mode: String,
    entries: Vec<ActivityRow>,
    grouped_entries: Vec<GroupedActivityRow>,
    grouped_by_device: Vec<GroupedDeviceActivityRow>,
    flash: Option<String>,
    error: Option<String>,
}

#[derive(serde::Deserialize, Default)]
pub(crate) struct ActivityQuery {
    #[serde(default)]
    device: String,
    #[serde(default)]
    decision: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    view: String,
    #[serde(default)]
    flash: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct ActivityToggleForm {
    csrf_token: String,
    enabled: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct ActivityQuickRuleForm {
    csrf_token: String,
    domain: String,
    action: String,
    #[serde(default)]
    profile_id: String,
    #[serde(default)]
    include_subdomains: String,
}

fn load_activity_enabled(state: &WebState) -> bool {
    state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_setting(ACTIVITY_LOG_SETTING).ok().flatten())
        .map(|v| v != "false")
        .unwrap_or(true)
}

pub(crate) fn format_relative_age(ts_unix: i64, now_unix: i64) -> String {
    let diff = now_unix.saturating_sub(ts_unix).max(0);
    if diff < 10 {
        "just now".to_owned()
    } else if diff < 60 {
        format!("{diff}s ago")
    } else if diff < 3_600 {
        format!("{}m ago", diff / 60)
    } else {
        format!("{}h ago", diff / 3_600)
    }
}

fn format_unix_hhmmss(unix_secs: i64, zone: LocalZone) -> String {
    let local = unix_secs.saturating_add(i64::from(zone.utc_offset_secs(unix_secs)));
    let secs_in_day = local.rem_euclid(86_400);
    let hour = secs_in_day / 3_600;
    let min = (secs_in_day % 3_600) / 60;
    let sec = secs_in_day % 60;
    format!("{hour:02}:{min:02}:{sec:02}")
}

pub(crate) async fn activity_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<ActivityQuery>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let flash = match query.flash.trim() {
        "blocked" => Some("Saved block rule and reloaded DNS policy.".to_owned()),
        "allowed" => Some("Saved allow rule and reloaded DNS policy.".to_owned()),
        "cleared" => Some("Cleared in-memory activity log.".to_owned()),
        _ => None,
    };
    render_activity_page(&state, &session, &query, flash, None, StatusCode::OK)
}

fn render_activity_page(
    state: &WebState,
    session: &Session,
    query: &ActivityQuery,
    flash: Option<String>,
    error: Option<String>,
    status: StatusCode,
) -> Response {
    let enabled = state
        .dns_handle
        .as_ref()
        .map(|h| h.activity_log_enabled())
        .unwrap_or_else(|| load_activity_enabled(state));
    let raw_entries = state
        .dns_handle
        .as_ref()
        .map(|h| h.activity_log())
        .unwrap_or_default();
    let total_count = raw_entries.len();

    let (devices, zone) = state
        .store
        .lock()
        .map(|s| {
            let devs = s.load_devices().unwrap_or_default();
            let offset = load_time_zone(&s);
            (devs, offset)
        })
        .unwrap_or_default();

    let mut device_names: std::collections::BTreeMap<IpAddr, String> =
        std::collections::BTreeMap::new();
    let mut device_macs: std::collections::BTreeMap<IpAddr, String> =
        std::collections::BTreeMap::new();
    // Seed with discovered scan names/MACs first so saved devices always take precedence.
    if let Ok(guard) = state.last_scan.lock() {
        if let Some(ref report) = *guard {
            for d in &report.devices {
                if !d.suggested_name.trim().is_empty() {
                    device_names.insert(d.ip, d.suggested_name.clone());
                }
                if let Some(mac) = d.mac {
                    device_macs.insert(d.ip, mac.to_string());
                }
            }
        }
    }
    let self_ip = host_lan_ip(state);
    if let Some(ip) = self_ip {
        device_names
            .entry(ip)
            .or_insert_with(|| "This computer".to_owned());
    }
    for d in &devices {
        device_names.insert(d.ip, d.display_name.clone());
        if let Some(mac) = d.mac {
            device_macs.insert(d.ip, mac.to_string());
        }
    }

    let mut option_map: std::collections::BTreeMap<IpAddr, String> =
        std::collections::BTreeMap::new();
    for d in &devices {
        option_map.insert(d.ip, format!("{} ({})", d.display_name, d.ip));
    }
    for e in &raw_entries {
        option_map.entry(e.client_ip).or_insert_with(|| {
            device_names
                .get(&e.client_ip)
                .map(|n| format!("{n} ({})", e.client_ip))
                .unwrap_or_else(|| e.client_ip.to_string())
        });
    }
    let device_options: Vec<ActivityDeviceOption> = option_map
        .into_iter()
        .map(|(ip, label)| ActivityDeviceOption {
            ip: ip.to_string(),
            label,
        })
        .collect();

    let (top_blocked, top_allowed, device_summaries) =
        summarize_activity(&raw_entries, &device_names);

    let selected_device = query.device.trim().to_owned();
    let selected_ip = selected_device.parse::<IpAddr>().ok();
    let selected_device_label = selected_ip
        .map(|ip| {
            device_names
                .get(&ip)
                .map(|n| format!("{n} ({ip})"))
                .unwrap_or_else(|| ip.to_string())
        })
        .unwrap_or_default();
    let selected_decision = match query.decision.trim() {
        "blocked" => "blocked".to_owned(),
        "allowed" => "allowed".to_owned(),
        _ => "all".to_owned(),
    };
    let search_query = query.q.trim().to_ascii_lowercase();
    let has_filters =
        !selected_device.is_empty() || selected_decision != "all" || !search_query.is_empty();

    let view_mode = match query.view.trim() {
        "grouped" => "grouped".to_owned(),
        "device" => "device".to_owned(),
        _ => "list".to_owned(),
    };
    let now_unix = state.wall_clock.unix_secs();
    let filtered: Vec<kaaval_dns::ActivityEntry> = raw_entries
        .into_iter()
        .filter(|e| match selected_ip {
            Some(ip) => e.client_ip == ip,
            None => true,
        })
        .filter(|e| match selected_decision.as_str() {
            "blocked" => e.action == Action::Block,
            "allowed" => e.action == Action::Allow,
            _ => true,
        })
        .filter(|e| {
            search_query.is_empty() || e.domain.to_ascii_lowercase().contains(&search_query)
        })
        .collect();

    let allowed_count = filtered
        .iter()
        .filter(|e| e.action == Action::Allow)
        .count();
    let blocked_count = filtered
        .iter()
        .filter(|e| e.action == Action::Block)
        .count();
    let filtered_total = allowed_count.saturating_add(blocked_count) as u64;
    let blocked_pct = (blocked_count as u64)
        .saturating_mul(100)
        .checked_div(filtered_total)
        .unwrap_or(0);
    let grouped_entries = group_activity_by_domain(&filtered, now_unix, zone);
    let grouped_by_device = group_activity_by_device(
        &filtered,
        &device_names,
        &device_macs,
        self_ip,
        now_unix,
        zone,
    );

    let entries: Vec<ActivityRow> = filtered
        .into_iter()
        .map(|e| {
            let device_label = device_names
                .get(&e.client_ip)
                .map(|name| format!("{name} ({})", e.client_ip))
                .unwrap_or_else(|| e.client_ip.to_string());
            let profile_id = e
                .profile_id
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default();
            let profile_label = if profile_id.is_empty() {
                "Everyone".to_owned()
            } else {
                profile_id.clone()
            };
            let client_mac = device_macs.get(&e.client_ip).cloned().unwrap_or_default();
            ActivityRow {
                time_label: format_unix_hhmmss(e.timestamp_unix, zone),
                age_label: format_relative_age(e.timestamp_unix, now_unix),
                client_ip: e.client_ip.to_string(),
                client_mac,
                device_label,
                is_self: self_ip == Some(e.client_ip),
                domain: e.domain,
                profile_id,
                profile_label,
                is_allow: e.action == Action::Allow,
                reason: e.reason,
            }
        })
        .collect();

    let global_pause_remaining = load_global_pause_remaining(state, now_unix);

    render_html(
        ActivityTemplate {
            title: "Recent activity",
            authenticated: true,
            active_nav: "activity",
            csrf_token: session.csrf_token.clone(),
            enabled,
            total_count,
            allowed_count,
            blocked_count,
            blocked_pct,
            device_options,
            selected_device,
            selected_device_label,
            selected_decision,
            search_query,
            has_filters,
            top_blocked,
            top_allowed,
            device_summaries,
            global_pause_remaining,
            view_mode,
            entries,
            grouped_entries,
            grouped_by_device,
            flash,
            error,
        },
        status,
    )
}

pub(crate) async fn activity_toggle_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ActivityToggleForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let enabled = matches!(form.enabled.trim(), "true" | "1" | "on");
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            s.set_setting(ACTIVITY_LOG_SETTING, if enabled { "true" } else { "false" })
                .map_err(|e| e.to_string())
        });
    match res {
        Ok(()) => {
            if let Some(ref handle) = state.dns_handle {
                handle.set_activity_log_enabled(enabled);
                if !enabled {
                    handle.clear_security_alerts();
                }
            }
            if !enabled {
                if let Some(ref act_store) = state.activity_store {
                    if let Ok(mut guard) = act_store.lock() {
                        let _ = guard.clear();
                    }
                }
            }
            Redirect::to("/activity").into_response()
        }
        Err(err) => render_activity_page(
            &state,
            &session,
            &ActivityQuery::default(),
            None,
            Some(err),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

pub(crate) async fn activity_clear_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    let _session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Some(ref handle) = state.dns_handle {
        handle.clear_activity_log();
    }
    if let Some(ref act_store) = state.activity_store {
        if let Ok(mut guard) = act_store.lock() {
            let _ = guard.clear();
        }
    }
    Redirect::to("/activity?flash=cleared").into_response()
}

struct ListRow {
    id: String,
    category_label: &'static str,
    domain_count: usize,
    version: u64,
    license: String,
    is_stale: bool,
    can_rollback: bool,
}

struct SecurityExceptionRow {
    domain: String,
    scope_key: String,
    scope_label: String,
    reason: String,
    expires_label: String,
    active: bool,
}

#[derive(serde::Deserialize, Default)]
pub(crate) struct ListsQuery {
    #[serde(default, alias = "domain")]
    exception_domain: String,
}

struct ThreatFeedRow {
    id: String,
    display_name: String,
    category_label: &'static str,
    license: String,
    url: String,
    min_domains: usize,
    last_success_label: String,
    is_stale: bool,
    last_error: String,
}

struct ProtectionPackRow {
    id: &'static str,
    display_name: &'static str,
    description: &'static str,
    license: &'static str,
    recommended: bool,
    enabled: bool,
    last_success_label: String,
    last_error: String,
    unavailable: &'static str,
    has_active_list: bool,
}

#[derive(serde::Deserialize)]
pub(crate) struct ToggleCatalogPackForm {
    csrf_token: String,
    id: String,
    enabled: String,
    #[serde(default)]
    ca_cert_path: String,
}

#[derive(Template)]
#[template(path = "lists.html")]
struct ListsTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    upstream_servers_label: String,
    upstream_protective_label: Option<&'static str>,
    catalog_packs: Vec<ProtectionPackRow>,
    lists: Vec<ListRow>,
    feeds: Vec<ThreatFeedRow>,
    exceptions: Vec<SecurityExceptionRow>,
    profile_ids: Vec<String>,
    prefill_exception_domain: String,
    exception_impact: Option<String>,
    flash: Option<String>,
    error: Option<String>,
}

#[derive(serde::Deserialize)]
pub(crate) struct AddFeedForm {
    csrf_token: String,
    id: String,
    display_name: String,
    category: String,
    license: String,
    url: String,
    #[serde(default)]
    expected_sha256: String,
    #[serde(default)]
    min_domains: usize,
    #[serde(default)]
    ca_cert_path: String,
    #[serde(default)]
    bearer_token_env: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct ImportListForm {
    csrf_token: String,
    id: String,
    category: String,
    license: String,
    raw_text: String,
    #[serde(default)]
    exceptions: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct ListIdForm {
    csrf_token: String,
    id: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct AddSecurityExceptionForm {
    csrf_token: String,
    domain: String,
    scope: String,
    reason: String,
    minutes: i64,
}

#[derive(serde::Deserialize)]
pub(crate) struct RevokeSecurityExceptionForm {
    csrf_token: String,
    domain: String,
    scope_key: String,
}

pub(crate) fn persist_lists_to_store(state: &WebState) -> Result<(), String> {
    let encoded = state
        .lists
        .lock()
        .map_err(|_| "Lists lock poisoned.".to_owned())
        .map(|map| crate::security_store::serialize_lists(&map))?;
    let mut store = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())?;
    store
        .set_setting(crate::security_store::IMPORTED_LISTS_SETTING, &encoded)
        .map_err(|e| e.to_string())
}

fn load_security_exceptions_from_store(
    state: &WebState,
) -> Vec<kaaval_policy::security::SecurityException> {
    state
        .store
        .lock()
        .ok()
        .and_then(|s| {
            s.get_setting(crate::security_store::SECURITY_EXCEPTIONS_SETTING)
                .ok()
                .flatten()
        })
        .map(|raw| crate::security_store::deserialize_security_exceptions(&raw))
        .unwrap_or_default()
}

pub(crate) fn collect_security_snapshot(
    lists: &std::collections::BTreeMap<String, kaaval_policy::lists::ManagedList>,
    exceptions: &[kaaval_policy::security::SecurityException],
) -> kaaval_policy::security::SecuritySnapshot {
    use kaaval_policy::lists::ListCategory;
    use kaaval_policy::security::{SecuritySnapshot, ThreatCategory};
    let mut snap = SecuritySnapshot::empty();
    for (list_id, managed) in lists {
        if let Some(active) = managed.active() {
            let threat_cat = match active.metadata.category {
                ListCategory::Malware => Some(ThreatCategory::Malware),
                ListCategory::Phishing => Some(ThreatCategory::Phishing),
                ListCategory::Botnet => Some(ThreatCategory::Botnet),
                ListCategory::MaliciousDomains => Some(ThreatCategory::MaliciousDomain),
                ListCategory::AdultContent | ListCategory::Educational => None,
            };
            if let Some(cat) = threat_cat {
                let covers_subdomains = crate::feed_catalog::list_covers_subdomains(list_id);
                let version = active.metadata.version;
                for d in active.domains().iter().filter(|d| active.matches(d)) {
                    if covers_subdomains {
                        snap.insert_threat_with_subdomains(d, cat, list_id.clone(), version);
                    } else {
                        snap.insert_threat(d, cat, list_id.clone(), version);
                    }
                }
            }
        }
    }
    for exc in exceptions {
        snap.insert_exception(exc.clone());
    }
    snap
}

pub(crate) fn collect_blocked_list_domains(
    lists: &std::collections::BTreeMap<String, kaaval_policy::lists::ManagedList>,
) -> std::collections::BTreeSet<String> {
    use kaaval_policy::lists::ListCategory;
    let mut out = std::collections::BTreeSet::new();
    for managed in lists.values() {
        if let Some(active) = managed.active() {
            if active.metadata.category == ListCategory::AdultContent {
                for d in active.domains() {
                    if active.matches(d) {
                        out.insert(d.as_str().to_owned());
                    }
                }
            }
        }
    }
    out
}

pub(crate) async fn lists_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<ListsQuery>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    render_lists_page(
        &state,
        &session,
        query.exception_domain.trim(),
        None,
        None,
        StatusCode::OK,
    )
}

fn render_lists_page(
    state: &WebState,
    session: &Session,
    prefill_exception_domain: &str,
    flash: Option<String>,
    error: Option<String>,
    status: StatusCode,
) -> Response {
    use kaaval_policy::lists::ListCategory;
    let now_unix_i64 = state.wall_clock.unix_secs();
    let now_unix = now_unix_i64.max(0) as u64;
    let raw_exceptions = load_security_exceptions_from_store(state);
    let profile_ids = state
        .store
        .lock()
        .map(|s| {
            s.load_profiles()
                .unwrap_or_default()
                .into_iter()
                .map(|p| p.id.to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let (rows, exception_impact) = state
        .lists
        .lock()
        .map(|map| {
            let rows = map
                .iter()
                .filter_map(|(id, managed)| {
                    let active = managed.active()?;
                    let category_label = match active.metadata.category {
                        ListCategory::AdultContent => "Adult content",
                        ListCategory::MaliciousDomains => "Malicious domains",
                        ListCategory::Malware => "Malware",
                        ListCategory::Phishing => "Phishing",
                        ListCategory::Botnet => "Botnet",
                        ListCategory::Educational => "Educational (reference)",
                    };
                    Some(ListRow {
                        id: id.clone(),
                        category_label,
                        domain_count: active.len(),
                        version: active.metadata.version,
                        license: active.metadata.license.clone(),
                        is_stale: active.is_stale(now_unix),
                        can_rollback: managed.can_rollback(),
                    })
                })
                .collect::<Vec<_>>();
            let impact = if prefill_exception_domain.is_empty() {
                None
            } else if let Ok(d) = kaaval_core::DomainName::parse(prefill_exception_domain) {
                let snap = collect_security_snapshot(&map, &raw_exceptions);
                match snap.threat_for(&d) {
                    Some(m) => Some(format!(
                        "Impact preview: '{}' currently matches {} (source '{}', rev {}). Adding an exception relaxes this domain, and any subdomains blocked with it, until expiry. If an upstream filtering DNS provider still blocks it, this exception cannot unblock it.",
                        d.as_str(),
                        m.category,
                        m.source,
                        m.revision
                    )),
                    None => Some(format!(
                        "Impact preview: '{}' does not currently match any active local security list. If it is still blocked, check family rules or your upstream DNS provider.",
                        d.as_str()
                    )),
                }
            } else {
                Some(format!(
                    "Impact preview: '{}' is not a valid exact domain name.",
                    prefill_exception_domain
                ))
            };
            (rows, impact)
        })
        .unwrap_or_default();

    let exceptions = raw_exceptions
        .into_iter()
        .map(|exc| {
            let active = exc.is_active(now_unix_i64);
            let remaining = exc.expires_at_unix.saturating_sub(now_unix_i64);
            let expires_label = if active {
                format_remaining_secs(remaining)
            } else {
                "Expired (re-blocked)".to_owned()
            };
            let scope_label = match &exc.scope {
                RuleScope::Household => "Everyone (household)".to_owned(),
                RuleScope::Profile(pid) => format!("Profile: {pid}"),
            };
            SecurityExceptionRow {
                domain: exc.domain.as_str().to_owned(),
                scope_key: exc.scope_key(),
                scope_label,
                reason: exc.reason,
                expires_label,
                active,
            }
        })
        .collect();

    let raw_feeds = state
        .store
        .lock()
        .ok()
        .and_then(|s| {
            s.get_setting(crate::security_store::THREAT_FEEDS_SETTING)
                .ok()
                .flatten()
        })
        .map(|raw| crate::security_store::deserialize_feed_sources(&raw))
        .unwrap_or_default();
    let feeds = raw_feeds
        .into_iter()
        .map(|f| {
            let category_label = match f.category {
                ListCategory::AdultContent => "Adult content",
                ListCategory::MaliciousDomains => "Malicious domains",
                ListCategory::Malware => "Malware",
                ListCategory::Phishing => "Phishing",
                ListCategory::Botnet => "Botnet",
                ListCategory::Educational => "Educational (reference)",
            };
            let is_stale = f.is_stale(now_unix);
            let last_success_label = if f.last_success_unix == 0 {
                "Never".to_owned()
            } else {
                format_relative_age(f.last_success_unix as i64, now_unix_i64)
            };
            ThreatFeedRow {
                id: f.id,
                display_name: f.display_name,
                category_label,
                license: f.license,
                url: f.url,
                min_domains: f.min_domains,
                last_success_label,
                is_stale,
                last_error: f.last_error.unwrap_or_default(),
            }
        })
        .collect();

    let raw_feeds_list: Vec<kaaval_policy::lists::ThreatFeedSource> = state
        .store
        .lock()
        .ok()
        .and_then(|s| {
            s.get_setting(crate::security_store::THREAT_FEEDS_SETTING)
                .ok()
                .flatten()
        })
        .map(|r| crate::security_store::deserialize_feed_sources(&r))
        .unwrap_or_default();

    let active_list_ids: std::collections::BTreeSet<String> = state
        .lists
        .lock()
        .map(|map| {
            map.iter()
                .filter(|(_, list)| list.active().is_some())
                .map(|(id, _)| id.clone())
                .collect()
        })
        .unwrap_or_default();
    let catalog_packs: Vec<ProtectionPackRow> = crate::feed_catalog::CURATED_PROTECTION_PACKS
        .iter()
        .map(|pack| {
            let existing = raw_feeds_list.iter().find(|f| f.id == pack.id);
            let enabled = existing.is_some_and(|f| f.enabled);
            let last_success_label = match existing.map(|f| f.last_success_unix).unwrap_or(0) {
                0 => "Not downloaded yet".to_owned(),
                ts => format_relative_age(ts as i64, now_unix_i64),
            };
            let last_error = existing
                .and_then(|f| f.last_error.clone())
                .unwrap_or_default();
            ProtectionPackRow {
                id: pack.id,
                display_name: pack.display_name,
                description: pack.description,
                license: pack.license,
                recommended: pack.recommended,
                enabled,
                last_success_label,
                last_error,
                unavailable: pack.unavailable.unwrap_or(""),
                has_active_list: active_list_ids.contains(pack.id),
            }
        })
        .collect();

    let (upstream_servers_label, upstream_protective_label) = state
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
            (servers, s.protective_provider)
        })
        .unwrap_or_else(|| ("DNS server not attached".to_owned(), None));

    render_html(
        ListsTemplate {
            title: "Network Security",
            authenticated: true,
            active_nav: "lists",
            csrf_token: session.csrf_token.clone(),
            upstream_servers_label,
            upstream_protective_label,
            catalog_packs,
            lists: rows,
            feeds,
            exceptions,
            profile_ids,
            prefill_exception_domain: prefill_exception_domain.to_owned(),
            exception_impact,
            flash,
            error,
        },
        status,
    )
}

pub(crate) async fn toggle_catalog_pack_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ToggleCatalogPackForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(pack) = crate::feed_catalog::find_pack(form.id.trim()) else {
        return render_lists_page(
            &state,
            &session,
            "",
            None,
            Some("Unknown protection pack.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let enable = matches!(form.enabled.trim(), "true" | "1" | "on");
    if let (true, Some(message)) = (enable, pack.enable_error()) {
        return render_lists_page(
            &state,
            &session,
            "",
            None,
            Some(message),
            StatusCode::CONFLICT,
        );
    }
    let ca_opt = {
        let trimmed = form.ca_cert_path.trim();
        if !trimmed.is_empty() {
            Some(trimmed.to_owned())
        } else {
            crate::https_feed::default_system_ca_bundle().map(|p| p.display().to_string())
        }
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            let mut sources = s
                .get_setting(crate::security_store::THREAT_FEEDS_SETTING)
                .ok()
                .flatten()
                .map(|r| crate::security_store::deserialize_feed_sources(&r))
                .unwrap_or_default();
            sources.retain(|f| f.id != pack.id);
            if enable {
                sources.push(pack.to_feed_source(ca_opt.clone()));
            }
            s.set_setting(
                crate::security_store::THREAT_FEEDS_SETTING,
                &crate::security_store::serialize_feed_sources(&sources),
            )
            .map_err(|e| e.to_string())?;
            if !enable {
                if let Ok(mut map) = state.lists.lock() {
                    map.remove(pack.id);
                    let encoded = crate::security_store::serialize_lists(&map);
                    s.set_setting(crate::security_store::IMPORTED_LISTS_SETTING, &encoded)
                        .map_err(|e| e.to_string())?;
                }
            }
            Ok(())
        });
    match res {
        Ok(()) if enable => {
            if ca_opt.is_some() {
                refresh_due_feeds_once_async(&state).await;
            }
            state.sync_live_state();
            let msg = if ca_opt.is_some() {
                format!("Enabled '{}' and started refresh.", pack.display_name)
            } else {
                format!(
                    "Enabled '{}'. Provide a CA certificate PEM path in Advanced feeds (or use Quad9 protective DNS) to download HTTPS feeds automatically.",
                    pack.display_name
                )
            };
            render_lists_page(&state, &session, "", Some(msg), None, StatusCode::OK)
        }
        Ok(()) => {
            state.sync_live_state();
            render_lists_page(
                &state,
                &session,
                "",
                Some(format!(
                    "Disabled '{}' and removed its active list.",
                    pack.display_name
                )),
                None,
                StatusCode::OK,
            )
        }
        Err(err) => render_lists_page(
            &state,
            &session,
            "",
            None,
            Some(err),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

pub(crate) async fn add_feed_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<AddFeedForm>,
) -> Response {
    use kaaval_policy::lists::{ListCategory, ThreatFeedSource};
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let id = slugify_id(&form.id, "feed");
    let license = form.license.trim();
    let url = form.url.trim();
    if license.is_empty() || url.is_empty() {
        return render_lists_page(
            &state,
            &session,
            "",
            None,
            Some("Feed license and URL are required.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    }
    let category = match form.category.trim() {
        "adult" => ListCategory::AdultContent,
        "malware" => ListCategory::Malware,
        "phishing" => ListCategory::Phishing,
        "botnet" => ListCategory::Botnet,
        "educational" => ListCategory::Educational,
        _ => ListCategory::MaliciousDomains,
    };
    let sha = form.expected_sha256.trim();
    let ca_cert = form.ca_cert_path.trim();
    let token_env = form.bearer_token_env.trim();
    if url.starts_with("https://") && ca_cert.is_empty() {
        return render_lists_page(
            &state,
            &session,
            "",
            None,
            Some("A pinned CA certificate PEM path is required for https:// feeds.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    }
    let src = ThreatFeedSource {
        id: id.clone(),
        display_name: if form.display_name.trim().is_empty() {
            id.clone()
        } else {
            form.display_name.trim().to_owned()
        },
        category,
        license: license.to_owned(),
        url: url.to_owned(),
        expected_sha256: (!sha.is_empty()).then(|| sha.to_ascii_lowercase()),
        refresh_interval_secs: 6 * 3_600,
        max_age_secs: 7 * 86_400,
        min_domains: form.min_domains.max(1),
        enabled: true,
        last_success_unix: 0,
        last_error: None,
        ca_cert_path: (!ca_cert.is_empty()).then(|| ca_cert.to_owned()),
        bearer_token_env: (!token_env.is_empty()).then(|| token_env.to_owned()),
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            let mut sources = s
                .get_setting(crate::security_store::THREAT_FEEDS_SETTING)
                .ok()
                .flatten()
                .map(|r| crate::security_store::deserialize_feed_sources(&r))
                .unwrap_or_default();
            sources.retain(|f| f.id != src.id);
            sources.push(src);
            s.set_setting(
                crate::security_store::THREAT_FEEDS_SETTING,
                &crate::security_store::serialize_feed_sources(&sources),
            )
            .map_err(|e| e.to_string())
        });
    match res {
        Ok(()) => render_lists_page(
            &state,
            &session,
            "",
            Some(format!("Registered opt-in feed source '{id}'. Click Refresh now to validate and activate it.")),
            None,
            StatusCode::OK,
        ),
        Err(err) => render_lists_page(
            &state,
            &session,
            "",
            None,
            Some(err),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

/// Persist updated list contents before feed metadata; roll back in-memory list on failure (NK-805).
fn commit_feed_update<FL, FM>(
    state: &WebState,
    target_id: &str,
    sources: &mut [kaaval_policy::lists::ThreatFeedSource],
    idx: usize,
    now_unix: u64,
    write_lists: FL,
    write_metadata: FM,
) -> Result<(), String>
where
    FL: FnOnce() -> Result<(), String>,
    FM: FnOnce(&[kaaval_policy::lists::ThreatFeedSource]) -> Result<(), String>,
{
    if let Err(err) = write_lists() {
        if let Ok(mut map) = state.lists.lock() {
            if let Some(entry) = map.get_mut(target_id) {
                let _ = entry.rollback();
            }
        }
        sources[idx].last_error = Some(format!("Failed to save list contents: {err}"));
        let _ = write_metadata(sources);
        return Err(format!(
            "Failed to save updated list contents (previous list kept): {err}"
        ));
    }
    let prev_success = sources[idx].last_success_unix;
    sources[idx].last_success_unix = now_unix;
    sources[idx].last_error = None;
    if let Err(err) = write_metadata(sources) {
        sources[idx].last_success_unix = prev_success;
        sources[idx].last_error = Some(format!("Failed to save feed metadata: {err}"));
        return Err(format!(
            "List saved, but failed to persist feed metadata: {err}"
        ));
    }
    Ok(())
}

fn apply_fetched_feed_bytes(
    state: &WebState,
    sources: &mut [kaaval_policy::lists::ThreatFeedSource],
    idx: usize,
    payload_res: Result<Vec<u8>, String>,
) -> Result<u64, String> {
    let target_id = sources[idx].id.clone();
    let now_unix = state.wall_clock.unix_secs().max(0) as u64;
    let outcome = payload_res.and_then(|bytes| {
        let digest = crate::security_store::sha256_hex(&bytes);
        let mut map = state
            .lists
            .lock()
            .map_err(|_| "Lists lock poisoned.".to_owned())?;
        let entry = map.entry(target_id.clone()).or_default();
        kaaval_policy::lists::validate_and_apply_feed_update(
            entry,
            &sources[idx],
            &bytes,
            &digest,
            now_unix,
            [],
        )
        .map_err(|e| e.to_string())
    });
    match outcome {
        Ok(ver) => {
            commit_feed_update(
                state,
                &target_id,
                sources,
                idx,
                now_unix,
                || persist_lists_to_store(state),
                |srcs| {
                    let mut s = state
                        .store
                        .lock()
                        .map_err(|_| "Store lock poisoned.".to_owned())?;
                    s.set_setting(
                        crate::security_store::THREAT_FEEDS_SETTING,
                        &crate::security_store::serialize_feed_sources(srcs),
                    )
                    .map_err(|e| e.to_string())
                },
            )?;
            state.sync_live_state();
            Ok(ver)
        }
        Err(err) => {
            sources[idx].last_error = Some(err.clone());
            if let Ok(mut s) = state.store.lock() {
                if let Err(write_err) = s.set_setting(
                    crate::security_store::THREAT_FEEDS_SETTING,
                    &crate::security_store::serialize_feed_sources(sources),
                ) {
                    return Err(format!(
                        "Feed update rejected (last good list kept): {err}; metadata write also failed: {write_err}"
                    ));
                }
            }
            Err(format!("Feed update rejected (last good list kept): {err}"))
        }
    }
}

fn load_feed_sources(state: &WebState) -> Vec<kaaval_policy::lists::ThreatFeedSource> {
    state
        .store
        .lock()
        .ok()
        .and_then(|s| {
            s.get_setting(crate::security_store::THREAT_FEEDS_SETTING)
                .ok()
                .flatten()
        })
        .map(|r| crate::security_store::deserialize_feed_sources(&r))
        .unwrap_or_default()
}

#[cfg(test)]
pub(crate) fn refresh_one_feed_sync(state: &WebState, target_id: &str) -> Result<u64, String> {
    let mut sources = load_feed_sources(state);
    let Some(idx) = sources.iter().position(|f| f.id == target_id) else {
        return Err("Feed source not found.".to_owned());
    };
    let url = sources[idx].url.clone();
    let payload_res = crate::security_store::read_local_feed_url(&url);
    apply_fetched_feed_bytes(state, &mut sources, idx, payload_res)
}

pub(crate) async fn refresh_one_feed(state: &WebState, target_id: &str) -> Result<u64, String> {
    let mut sources = load_feed_sources(state);
    let Some(idx) = sources.iter().position(|f| f.id == target_id) else {
        return Err("Feed source not found.".to_owned());
    };
    let url = sources[idx].url.clone();
    let payload_res = if url.starts_with("https://") {
        let Some(ca_path) = sources[idx].ca_cert_path.clone() else {
            return apply_fetched_feed_bytes(
                state,
                &mut sources,
                idx,
                Err("Missing pinned CA certificate path for https:// feed.".to_owned()),
            );
        };
        let token_env = sources[idx].bearer_token_env.clone();
        crate::https_feed::fetch_https_feed_with_ca(
            &url,
            std::path::Path::new(&ca_path),
            token_env.as_deref(),
        )
        .await
    } else {
        crate::security_store::read_local_feed_url(&url)
    };
    apply_fetched_feed_bytes(state, &mut sources, idx, payload_res)
}

#[cfg(test)]
pub(crate) fn refresh_due_feeds_once(state: &WebState) {
    let now_unix = state.wall_clock.unix_secs().max(0) as u64;
    let due_ids: Vec<String> = load_feed_sources(state)
        .into_iter()
        .filter(|f| f.is_due(now_unix) && f.url.starts_with("file://"))
        .map(|f| f.id)
        .collect();
    for id in due_ids {
        let _ = refresh_one_feed_sync(state, &id);
    }
}

pub(crate) async fn refresh_due_feeds_once_async(state: &WebState) {
    let now_unix = state.wall_clock.unix_secs().max(0) as u64;
    let due_ids: Vec<String> = load_feed_sources(state)
        .into_iter()
        .filter(|f| f.is_due(now_unix))
        .map(|f| f.id)
        .collect();
    for id in due_ids {
        let _ = refresh_one_feed(state, &id).await;
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct RefreshAllFeedsForm {
    csrf_token: String,
    #[serde(default)]
    return_to: String,
}

pub(crate) async fn refresh_all_feeds_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<RefreshAllFeedsForm>,
) -> Response {
    if let Err(resp) = validate_mutation(&state, &headers, &form.csrf_token) {
        return resp;
    }
    let feeds = state
        .store
        .lock()
        .ok()
        .and_then(|s| {
            s.get_setting(crate::security_store::THREAT_FEEDS_SETTING)
                .ok()
                .flatten()
        })
        .map(|r| crate::security_store::deserialize_feed_sources(&r))
        .unwrap_or_default();
    let enabled_ids: Vec<String> = feeds
        .into_iter()
        .filter(|f| f.enabled)
        .map(|f| f.id)
        .collect();
    for id in enabled_ids {
        let _ = refresh_one_feed(&state, &id).await;
    }
    let dest = match form.return_to.trim() {
        "/" => "/",
        "/wizard?step=3" => "/wizard?step=3",
        _ => "/lists",
    };
    Redirect::to(dest).into_response()
}

pub(crate) async fn refresh_feed_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ListIdForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let target_id = form.id.trim().to_owned();
    match refresh_one_feed(&state, &target_id).await {
        Ok(ver) => render_lists_page(
            &state,
            &session,
            "",
            Some(format!("Feed '{target_id}' updated atomically to v{ver}.")),
            None,
            StatusCode::OK,
        ),
        Err(msg) => render_lists_page(
            &state,
            &session,
            "",
            None,
            Some(msg),
            StatusCode::BAD_REQUEST,
        ),
    }
}

pub(crate) async fn delete_feed_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ListIdForm>,
) -> Response {
    if let Err(resp) = validate_mutation(&state, &headers, &form.csrf_token) {
        return resp;
    }
    let target_id = form.id.trim();
    if let Ok(mut s) = state.store.lock() {
        let mut sources = s
            .get_setting(crate::security_store::THREAT_FEEDS_SETTING)
            .ok()
            .flatten()
            .map(|r| crate::security_store::deserialize_feed_sources(&r))
            .unwrap_or_default();
        sources.retain(|f| f.id != target_id);
        let _ = s.set_setting(
            crate::security_store::THREAT_FEEDS_SETTING,
            &crate::security_store::serialize_feed_sources(&sources),
        );
    }
    Redirect::to("/lists").into_response()
}

pub(crate) async fn add_security_exception_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<AddSecurityExceptionForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let raw_domain = form.domain.trim();
    if raw_domain.starts_with("*.") {
        return render_lists_page(
            &state,
            &session,
            raw_domain,
            None,
            Some(
                "Security exceptions require an exact domain (wildcards are not allowed)."
                    .to_owned(),
            ),
            StatusCode::BAD_REQUEST,
        );
    }
    let domain = match kaaval_core::DomainName::parse(raw_domain) {
        Ok(d) => d,
        Err(err) => {
            return render_lists_page(
                &state,
                &session,
                raw_domain,
                None,
                Some(format!("Invalid exact domain: {err}")),
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let reason = form.reason.trim();
    if reason.is_empty() {
        return render_lists_page(
            &state,
            &session,
            domain.as_str(),
            None,
            Some("A reason is required for every security exception.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    }
    let scope_raw = form.scope.trim();
    let scope = if scope_raw.is_empty() || scope_raw == "household" {
        RuleScope::Household
    } else {
        let Some(pid) = ProfileId::new(scope_raw.strip_prefix("profile:").unwrap_or(scope_raw))
        else {
            return render_lists_page(
                &state,
                &session,
                domain.as_str(),
                None,
                Some("Invalid exception scope.".to_owned()),
                StatusCode::BAD_REQUEST,
            );
        };
        RuleScope::Profile(pid)
    };
    let minutes = match form.minutes {
        15 | 30 | 60 | 1440 | 10080 => form.minutes,
        _ => {
            return render_lists_page(
                &state,
                &session,
                domain.as_str(),
                None,
                Some(
                    "Expiry must be 15 minutes, 30 minutes, 1 hour, 24 hours, or 7 days."
                        .to_owned(),
                ),
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let expires_at_unix = state.wall_clock.unix_secs().saturating_add(minutes * 60);
    let new_exc = kaaval_policy::security::SecurityException {
        domain: domain.clone(),
        scope,
        reason: reason.to_owned(),
        expires_at_unix,
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            let mut list = s
                .get_setting(crate::security_store::SECURITY_EXCEPTIONS_SETTING)
                .ok()
                .flatten()
                .map(|r| crate::security_store::deserialize_security_exceptions(&r))
                .unwrap_or_default();
            let key = (new_exc.domain.as_str().to_owned(), new_exc.scope_key());
            list.retain(|e| (e.domain.as_str().to_owned(), e.scope_key()) != key);
            list.push(new_exc);
            s.set_setting(
                crate::security_store::SECURITY_EXCEPTIONS_SETTING,
                &crate::security_store::serialize_security_exceptions(&list),
            )
            .map_err(|e| e.to_string())
        });
    match res {
        Ok(()) => {
            state.sync_live_state();
            render_lists_page(
                &state,
                &session,
                "",
                Some(format!(
                    "Added temporary security exception for '{}'. It will re-block automatically when expired (an upstream filtering DNS may still block it).",
                    domain.as_str()
                )),
                None,
                StatusCode::OK,
            )
        }
        Err(err) => render_lists_page(
            &state,
            &session,
            domain.as_str(),
            None,
            Some(err),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

pub(crate) async fn revoke_security_exception_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<RevokeSecurityExceptionForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let target_domain = form.domain.trim().to_ascii_lowercase();
    let target_scope = form.scope_key.trim().to_owned();
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| {
            let mut list = s
                .get_setting(crate::security_store::SECURITY_EXCEPTIONS_SETTING)
                .ok()
                .flatten()
                .map(|r| crate::security_store::deserialize_security_exceptions(&r))
                .unwrap_or_default();
            list.retain(|e| !(e.domain.as_str() == target_domain && e.scope_key() == target_scope));
            s.set_setting(
                crate::security_store::SECURITY_EXCEPTIONS_SETTING,
                &crate::security_store::serialize_security_exceptions(&list),
            )
            .map_err(|e| e.to_string())
        });
    match res {
        Ok(()) => {
            state.sync_live_state();
            render_lists_page(
                &state,
                &session,
                "",
                Some(format!(
                    "Revoked security exception for '{target_domain}'. Protection is restored."
                )),
                None,
                StatusCode::OK,
            )
        }
        Err(err) => render_lists_page(
            &state,
            &session,
            "",
            None,
            Some(err),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    if !content_type
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
        return None;
    }
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        if let Some(val) = trimmed
            .strip_prefix("boundary=")
            .or_else(|| trimmed.strip_prefix("BOUNDARY="))
        {
            let cleaned = val.trim().trim_matches('"');
            if !cleaned.is_empty() && cleaned.len() <= 200 {
                return Some(cleaned.to_owned());
            }
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_multipart_fields(
    body: &[u8],
    boundary: &str,
) -> Result<std::collections::BTreeMap<String, Vec<u8>>, String> {
    let delim = format!("--{boundary}").into_bytes();
    let mut fields = std::collections::BTreeMap::new();
    let mut rest = body;
    // Advance to the first boundary marker.
    let start = find_subslice(rest, &delim).ok_or("Missing multipart boundary.")?;
    rest = &rest[start + delim.len()..];
    while !rest.is_empty() {
        if rest.starts_with(b"--") {
            break;
        }
        if let Some(after_crlf) = rest.strip_prefix(b"\r\n") {
            rest = after_crlf;
        } else if let Some(after_lf) = rest.strip_prefix(b"\n") {
            rest = after_lf;
        }
        let next_pos = find_subslice(rest, &delim).ok_or("Unterminated multipart section.")?;
        let part = &rest[..next_pos];
        rest = &rest[next_pos + delim.len()..];
        let (hdr_bytes, val_bytes) = if let Some(p) = find_subslice(part, b"\r\n\r\n") {
            (&part[..p], &part[p + 4..])
        } else if let Some(p) = find_subslice(part, b"\n\n") {
            (&part[..p], &part[p + 2..])
        } else {
            continue;
        };
        let hdr_str = std::str::from_utf8(hdr_bytes).unwrap_or("");
        let mut field_name = None;
        for line in hdr_str.lines() {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("content-disposition:") {
                if let Some(idx) = line.find("name=\"") {
                    let tail = &line[idx + 6..];
                    if let Some(end) = tail.find('"') {
                        field_name = Some(tail[..end].to_owned());
                    }
                }
            }
        }
        let Some(name) = field_name else {
            continue;
        };
        let val = val_bytes
            .strip_suffix(b"\r\n")
            .or_else(|| val_bytes.strip_suffix(b"\n"))
            .unwrap_or(val_bytes);
        if fields.len() >= 32 {
            return Err("Too many form fields in upload.".to_owned());
        }
        fields.insert(name, val.to_vec());
    }
    Ok(fields)
}

fn pct_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_urlencoded_form(body: &[u8]) -> Result<ImportListForm, String> {
    let text =
        std::str::from_utf8(body).map_err(|_| "Form body must be valid UTF-8.".to_owned())?;
    let mut map = std::collections::BTreeMap::new();
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(pct_decode(k), pct_decode(v));
    }
    let get = |k: &str| map.get(k).cloned().unwrap_or_default();
    let lic = get("license");
    Ok(ImportListForm {
        csrf_token: get("csrf_token"),
        id: get("id"),
        category: get("category"),
        license: if lic.trim().is_empty() {
            "CC0-1.0".to_owned()
        } else {
            lic
        },
        raw_text: get("raw_text"),
        exceptions: get("exceptions"),
    })
}

fn parse_list_import_body(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(ImportListForm, bool), String> {
    if body.len() > 2 * 1024 * 1024 {
        return Err("Upload exceeds the 2 MB limit.".to_owned());
    }
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if let Some(boundary) = extract_multipart_boundary(content_type) {
        let fields = parse_multipart_fields(body, &boundary)?;
        let get_str = |k: &str| -> String {
            fields
                .get(k)
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default()
        };
        let (raw_text, used_file) = if let Some(file_bytes) = fields.get("list_file") {
            if !file_bytes.is_empty() {
                let text = std::str::from_utf8(file_bytes)
                    .map_err(|_| "Uploaded list file must be valid UTF-8 text.".to_owned())?;
                (text.to_owned(), true)
            } else {
                (get_str("raw_text"), false)
            }
        } else {
            (get_str("raw_text"), false)
        };
        return Ok((
            ImportListForm {
                csrf_token: get_str("csrf_token"),
                id: get_str("id"),
                category: get_str("category"),
                license: {
                    let lic = get_str("license");
                    if lic.trim().is_empty() {
                        "CC0-1.0".to_owned()
                    } else {
                        lic
                    }
                },
                raw_text,
                exceptions: get_str("exceptions"),
            },
            used_file,
        ));
    }
    let form = parse_urlencoded_form(body)?;
    Ok((form, false))
}

pub(crate) async fn import_list_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    use kaaval_policy::lists::{ListCategory, ListMetadata};
    let (form, used_file) = match parse_list_import_body(&headers, &body) {
        Ok(pair) => pair,
        Err(err) => {
            let Some(session) = current_session(&state, &headers) else {
                return Redirect::to("/login").into_response();
            };
            return render_lists_page(
                &state,
                &session,
                "",
                None,
                Some(format!("Import rejected (previous list kept): {err}")),
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if form.raw_text.trim().is_empty() {
        return render_lists_page(
            &state,
            &session,
            "",
            None,
            Some("Paste domain lines or choose a UTF-8 list file to import.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    }
    let id = slugify_id(&form.id, "list");
    let category = match form.category.trim() {
        "adult" => ListCategory::AdultContent,
        "malware" => ListCategory::Malware,
        "phishing" => ListCategory::Phishing,
        "botnet" => ListCategory::Botnet,
        "educational" => ListCategory::Educational,
        _ => ListCategory::MaliciousDomains,
    };
    let mut exceptions = Vec::new();
    for line in form.exceptions.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match kaaval_core::DomainName::parse(trimmed) {
            Ok(d) => exceptions.push(d),
            Err(err) => {
                return render_lists_page(
                    &state,
                    &session,
                    "",
                    None,
                    Some(format!("Invalid exception domain '{trimmed}': {err}")),
                    StatusCode::BAD_REQUEST,
                );
            }
        }
    }
    let now_unix = state.wall_clock.unix_secs().max(0) as u64;
    let res = state
        .lists
        .lock()
        .map_err(|_| "Lists lock poisoned.".to_owned())
        .and_then(|mut map| {
            let entry = map.entry(id.clone()).or_default();
            let next_version = entry.active().map(|a| a.metadata.version + 1).unwrap_or(1);
            let meta = ListMetadata {
                id: id.clone(),
                category,
                source_name: if used_file {
                    "dashboard-file-upload".to_owned()
                } else {
                    "dashboard-import".to_owned()
                },
                license: form.license.trim().to_owned(),
                version: next_version,
                updated_at_unix: now_unix,
                max_age_secs: 7 * 86_400,
            };
            entry
                .try_import(meta, &form.raw_text, exceptions)
                .map_err(|e| e.to_string())?;
            Ok(next_version)
        });
    match res {
        Ok(ver) => {
            if let Err(err) = persist_lists_to_store(&state) {
                return render_lists_page(
                    &state,
                    &session,
                    "",
                    None,
                    Some(format!("List applied in memory, failed to persist: {err}")),
                    StatusCode::INTERNAL_SERVER_ERROR,
                );
            }
            state.sync_live_state();
            render_lists_page(
                &state,
                &session,
                "",
                Some(format!(
                    "Applied list '{id}' (v{ver}) and saved across restarts."
                )),
                None,
                StatusCode::OK,
            )
        }
        Err(err) => render_lists_page(
            &state,
            &session,
            "",
            None,
            Some(format!("Import rejected (previous list kept): {err}")),
            StatusCode::BAD_REQUEST,
        ),
    }
}

pub(crate) async fn rollback_list_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ListIdForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let ok = state
        .lists
        .lock()
        .ok()
        .and_then(|mut map| map.get_mut(form.id.trim()).map(|m| m.rollback()))
        .unwrap_or(false);
    if ok {
        let _ = persist_lists_to_store(&state);
        state.sync_live_state();
        render_lists_page(
            &state,
            &session,
            "",
            Some(format!(
                "Rolled back '{}' to previous revision.",
                form.id.trim()
            )),
            None,
            StatusCode::OK,
        )
    } else {
        render_lists_page(
            &state,
            &session,
            "",
            None,
            Some("No previous revision available to roll back to.".to_owned()),
            StatusCode::BAD_REQUEST,
        )
    }
}

pub(crate) async fn delete_list_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ListIdForm>,
) -> Response {
    let _session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Ok(mut map) = state.lists.lock() {
        map.remove(form.id.trim());
    }
    let _ = persist_lists_to_store(&state);
    state.sync_live_state();
    Redirect::to("/lists").into_response()
}

struct AlertRow {
    id: u64,
    client_ip: String,
    device_id: Option<String>,
    device_label: String,
    domain: String,
    category_label: &'static str,
    source: String,
    revision: u64,
    action_taken: String,
    recommended_step: &'static str,
    count: u64,
    first_seen_label: String,
    last_seen_label: String,
    last_age_label: String,
    status_key: &'static str,
    status_label: &'static str,
}

struct EndpointAlertSummaryRow {
    device_id: String,
    rule_id: String,
    severity_label: &'static str,
    action: String,
    resolution: String,
}

#[derive(Template)]
#[template(path = "alerts.html")]
struct AlertsTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    activity_enabled: bool,
    unacked_count: usize,
    alerts: Vec<AlertRow>,
    endpoint_alert_summaries: Vec<EndpointAlertSummaryRow>,
    flash: Option<String>,
    error: Option<String>,
}

#[derive(serde::Deserialize)]
pub(crate) struct AlertAckForm {
    csrf_token: String,
    id: u64,
    #[serde(default)]
    status: String,
}

pub(crate) async fn alerts_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let activity_enabled = state
        .dns_handle
        .as_ref()
        .map(|h| h.activity_log_enabled())
        .unwrap_or_else(|| load_activity_enabled(&state));
    let (devices, zone) = state
        .store
        .lock()
        .map(|s| {
            let devs = s.load_devices().unwrap_or_default();
            let offset = load_time_zone(&s);
            (devs, offset)
        })
        .unwrap_or_default();
    let device_info: std::collections::BTreeMap<IpAddr, (String, String)> = devices
        .iter()
        .map(|d| (d.ip, (d.id.to_string(), d.display_name.clone())))
        .collect();
    let now_unix = state.wall_clock.unix_secs();
    let raw_alerts = state
        .dns_handle
        .as_ref()
        .map(|h| h.security_alerts())
        .unwrap_or_default();
    let unacked_count = raw_alerts.iter().filter(|a| !a.acknowledged).count();
    let alerts = raw_alerts
        .into_iter()
        .map(|a| {
            let (device_id, device_label) = match device_info.get(&a.client_ip) {
                Some((id, name)) => (Some(id.clone()), format!("{name} ({})", a.client_ip)),
                None => (None, a.client_ip.to_string()),
            };
            let status_key = match a.status {
                kaaval_dns::AlertStatus::New => "new",
                kaaval_dns::AlertStatus::Acknowledged => "acknowledged",
                kaaval_dns::AlertStatus::Investigating => "investigating",
                kaaval_dns::AlertStatus::Closed => "closed",
            };
            AlertRow {
                id: a.id,
                client_ip: a.client_ip.to_string(),
                device_id,
                device_label,
                domain: a.domain,
                category_label: a.category.as_str(),
                source: a.source,
                revision: a.revision,
                action_taken: a.action_taken,
                recommended_step: a.recommended_step,
                count: a.count,
                first_seen_label: format_unix_hhmmss(a.first_seen_unix, zone),
                last_seen_label: format_unix_hhmmss(a.last_seen_unix, zone),
                last_age_label: format_relative_age(a.last_seen_unix, now_unix),
                status_key,
                status_label: a.status.as_str(),
            }
        })
        .collect();
    let endpoint_alert_summaries: Vec<EndpointAlertSummaryRow> = state
        .last_endpoint_scan
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .map(|scan| {
            scan.match_entries
                .iter()
                .map(|(rule_id, full_path)| {
                    let finding = kaaval_signatures::SignatureMatch {
                        rule_id: rule_id.clone(),
                        db_revision: scan.db_revision,
                        severity: kaaval_signatures::RuleSeverity::High,
                        label: "Confirmed match".to_owned(),
                    };
                    let shared = kaaval_scanner::reporting::summarize_for_household(
                        &state.node_id,
                        std::path::Path::new(full_path),
                        &finding,
                        now_unix,
                        "detected",
                        false,
                    );
                    let severity_label = match shared.severity {
                        kaaval_signatures::RuleSeverity::Low => "Low",
                        kaaval_signatures::RuleSeverity::Medium => "Medium",
                        kaaval_signatures::RuleSeverity::High => "High",
                        kaaval_signatures::RuleSeverity::Critical => "Critical",
                    };
                    EndpointAlertSummaryRow {
                        device_id: shared.device_id,
                        rule_id: shared.rule_id,
                        severity_label,
                        action: shared.action,
                        resolution: shared.resolution,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    render_html(
        AlertsTemplate {
            title: "Security alerts",
            authenticated: true,
            active_nav: "activity",
            csrf_token: session.csrf_token,
            activity_enabled,
            unacked_count,
            alerts,
            endpoint_alert_summaries,
            flash: None,
            error: None,
        },
        StatusCode::OK,
    )
}

pub(crate) async fn ack_alert_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<AlertAckForm>,
) -> Response {
    if let Err(resp) = validate_mutation(&state, &headers, &form.csrf_token) {
        return resp;
    }
    if let Some(ref handle) = state.dns_handle {
        let next = if form.status.trim().is_empty() {
            kaaval_dns::AlertStatus::Acknowledged
        } else {
            kaaval_dns::AlertStatus::parse(&form.status)
                .unwrap_or(kaaval_dns::AlertStatus::Acknowledged)
        };
        handle.set_alert_status(form.id, next);
    }
    Redirect::to("/alerts").into_response()
}

pub(crate) async fn clear_alerts_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    if let Err(resp) = validate_mutation(&state, &headers, &form.csrf_token) {
        return resp;
    }
    if let Some(ref handle) = state.dns_handle {
        handle.clear_security_alerts();
    }
    Redirect::to("/alerts").into_response()
}

/// Directory only this user can open. It is removed with its contents when dropped.
struct PrivateTempDir(std::path::PathBuf);

impl PrivateTempDir {
    fn create() -> std::io::Result<Self> {
        let name = format!("kaaval-backup-{}", crate::random_token_hex());
        let path = std::env::temp_dir().join(name);
        // Creating it fails if the path exists, so nobody else can prepare it.
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .create(&path)?;
        #[cfg(not(unix))]
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn backup_bytes(state: &WebState) -> Result<Vec<u8>, String> {
    let dir = PrivateTempDir::create().map_err(|e| e.to_string())?;
    let path = dir.0.join("kaaval-backup.db");
    state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())?
        .backup_to(&path)
        .map_err(|e| e.to_string())?;
    std::fs::read(&path).map_err(|e| e.to_string())
}

/// Backups hold password and session hashes, so downloading one needs a recent sign-in.
pub(crate) async fn backup_download_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    if let Err(resp) = crate::validate_recent_mutation(&state, &headers, &form.csrf_token) {
        return resp;
    }
    match backup_bytes(&state) {
        Ok(data) => (
            StatusCode::OK,
            [
                (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
                (
                    axum::http::header::CONTENT_DISPOSITION,
                    "attachment; filename=\"kaaval-backup.db\"",
                ),
            ],
            data,
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Backup failed: {err}"),
        )
            .into_response(),
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct BackupRestoreForm {
    csrf_token: String,
    backup_path: String,
}

pub(crate) async fn backup_restore_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<BackupRestoreForm>,
) -> Response {
    let _session = match crate::validate_recent_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let path_raw = form.backup_path.trim();
    if path_raw.is_empty() {
        return (StatusCode::BAD_REQUEST, "Backup file path is required.").into_response();
    }
    let path = std::path::Path::new(path_raw);
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| crate::restore_backup(&mut s, path).map_err(|e| e.to_string()));
    match res {
        Ok(_) => {
            state.clear_persisted_sessions();
            if let Ok(mut sessions) = state.sessions.lock() {
                sessions.clear();
            }
            state.reload_lists_from_store();
            state.sync_live_state();
            Redirect::to("/status").into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            format!("Restore rejected (live database unchanged): {err}"),
        )
            .into_response(),
    }
}

pub(crate) async fn activity_quick_rule_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ActivityQuickRuleForm>,
) -> Response {
    let session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(action) = parse_action(&form.action) else {
        return render_activity_page(
            &state,
            &session,
            &ActivityQuery::default(),
            None,
            Some("Action must be block or allow.".to_owned()),
            StatusCode::BAD_REQUEST,
        );
    };
    let include_subdomains = matches!(form.include_subdomains.trim(), "true" | "1" | "on");
    let raw_domain = form.domain.trim();
    // NK-822: A one-click family allow rule must never silently override a security threat block.
    if action == Action::Allow {
        if let Ok(exact) =
            kaaval_core::DomainName::parse(raw_domain.strip_prefix("*.").unwrap_or(raw_domain))
        {
            let now_unix = state.wall_clock.unix_secs();
            let exceptions = load_security_exceptions_from_store(&state);
            let threat_match = state
                .lists
                .lock()
                .ok()
                .map(|map| collect_security_snapshot(&map, &exceptions))
                .and_then(|snap| snap.evaluate(&exact, now_unix));
            if let Some(m) = threat_match {
                return render_activity_page(
                    &state,
                    &session,
                    &ActivityQuery::default(),
                    None,
                    Some(format!(
                        "Cannot allow '{}' with a family rule: {}.",
                        exact.as_str(),
                        m.block_reason()
                    )),
                    StatusCode::BAD_REQUEST,
                );
            }
        }
    }
    let candidate = if include_subdomains && !raw_domain.starts_with("*.") {
        format!("*.{raw_domain}")
    } else {
        raw_domain.to_owned()
    };
    let pattern = match DomainPattern::parse(&candidate) {
        Ok(p) => p,
        Err(err) => {
            return render_activity_page(
                &state,
                &session,
                &ActivityQuery::default(),
                None,
                Some(format!("Invalid domain: {err}")),
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let counterpart = {
        let bare = raw_domain.strip_prefix("*.").unwrap_or(raw_domain);
        let alt = if include_subdomains {
            bare.to_owned()
        } else {
            format!("*.{bare}")
        };
        DomainPattern::parse(&alt).ok()
    };
    let raw_profile = form.profile_id.trim();
    let (scope, scope_tag) = if raw_profile.is_empty() {
        (RuleScope::Household, "home".to_owned())
    } else {
        match ProfileId::new(raw_profile) {
            Some(pid) => (RuleScope::Profile(pid), raw_profile.to_owned()),
            None => {
                return render_activity_page(
                    &state,
                    &session,
                    &ActivityQuery::default(),
                    None,
                    Some("Invalid profile ID.".to_owned()),
                    StatusCode::BAD_REQUEST,
                );
            }
        }
    };

    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut store| {
            let existing_id = store.load_active_snapshot().ok().and_then(|snap| {
                snap.rules()
                    .iter()
                    .find(|r| {
                        r.scope == scope
                            && (r.pattern == pattern || counterpart.as_ref() == Some(&r.pattern))
                    })
                    .map(|r| r.id.clone())
            });
            let id = match existing_id {
                Some(id) => id,
                None => {
                    let slug = slugify_id(&format!("act-{scope_tag}-{pattern}"), "activity-rule");
                    RuleId::new(slug).ok_or_else(|| "Could not generate rule ID.".to_owned())?
                }
            };
            store
                .upsert_rule(Rule {
                    id,
                    scope,
                    pattern,
                    action,
                    note: Some("Added from Activity log".to_owned()),
                })
                .map_err(|e| e.to_string())
        });

    match res {
        Ok(_) => {
            state.sync_live_state();
            let flash = if action == Action::Block {
                "blocked"
            } else {
                "allowed"
            };
            Redirect::to(&format!("/activity?flash={flash}")).into_response()
        }
        Err(err) => render_activity_page(
            &state,
            &session,
            &ActivityQuery::default(),
            None,
            Some(err),
            StatusCode::BAD_REQUEST,
        ),
    }
}

fn format_remaining_secs(remaining_secs: i64) -> String {
    if remaining_secs >= 3_600 {
        let h = remaining_secs / 3_600;
        let m = (remaining_secs % 3_600) / 60;
        format!("{h}h {m}m remaining")
    } else if remaining_secs >= 60 {
        let m = remaining_secs / 60;
        let s = remaining_secs % 60;
        format!("{m}m {s}s remaining")
    } else {
        format!("{}s remaining", remaining_secs.max(1))
    }
}

fn load_global_pause_remaining(state: &WebState, now_unix: i64) -> Option<String> {
    let until = state
        .dns_handle
        .as_ref()
        .and_then(|h| h.filtering_paused_until())
        .or_else(|| {
            state
                .store
                .lock()
                .ok()
                .map(|s| load_family_pause_until(&s))
                .filter(|&ts| ts > now_unix)
        })?;
    let remaining = until.saturating_sub(now_unix);
    (remaining > 0).then(|| format_remaining_secs(remaining))
}

#[derive(serde::Deserialize)]
pub(crate) struct GlobalPauseForm {
    csrf_token: String,
    minutes: i64,
    #[serde(default)]
    return_to: String,
}

pub(crate) async fn global_pause_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<GlobalPauseForm>,
) -> Response {
    let _session = match validate_mutation(&state, &headers, &form.csrf_token) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let minutes = match form.minutes {
        0 | 5 | 15 | 60 => form.minutes,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                "Pause duration must be 0, 5, 15, or 60 minutes.",
            )
                .into_response()
        }
    };
    let until = if minutes == 0 {
        0
    } else {
        state.wall_clock.unix_secs().saturating_add(minutes * 60)
    };
    let res = state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())
        .and_then(|mut s| save_family_pause_until(&mut s, until));
    if let Err(err) = res {
        return (StatusCode::INTERNAL_SERVER_ERROR, err).into_response();
    }
    if let Some(ref handle) = state.dns_handle {
        handle.pause_filtering_until(until);
    }
    let dest = if form.return_to == "/activity" {
        "/activity"
    } else {
        "/"
    };
    Redirect::to(dest).into_response()
}

fn group_activity_by_domain(
    entries: &[kaaval_dns::ActivityEntry],
    now_unix: i64,
    zone: LocalZone,
) -> Vec<GroupedActivityRow> {
    let mut map: std::collections::BTreeMap<String, (usize, usize, i64, String, bool, String)> =
        std::collections::BTreeMap::new();
    for e in entries {
        let slot = map.entry(e.domain.clone()).or_insert_with(|| {
            (
                0,
                0,
                e.timestamp_unix,
                e.profile_id
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                e.action == Action::Allow,
                e.reason.clone(),
            )
        });
        slot.0 += 1;
        if e.action == Action::Block {
            slot.1 += 1;
        }
        if e.timestamp_unix >= slot.2 {
            slot.2 = e.timestamp_unix;
            slot.4 = e.action == Action::Allow;
            slot.5 = e.reason.clone();
        }
    }
    let mut rows: Vec<GroupedActivityRow> = map
        .into_iter()
        .map(
            |(domain, (hit_count, blocked_count, last_ts, profile_id, is_allow, reason))| {
                GroupedActivityRow {
                    domain,
                    hit_count,
                    blocked_count,
                    last_time_label: format_unix_hhmmss(last_ts, zone),
                    last_age_label: format_relative_age(last_ts, now_unix),
                    profile_id,
                    is_allow,
                    reason,
                }
            },
        )
        .collect();
    rows.sort_by(|a, b| {
        b.hit_count
            .cmp(&a.hit_count)
            .then_with(|| a.domain.cmp(&b.domain))
    });
    rows
}

fn group_activity_by_device(
    entries: &[kaaval_dns::ActivityEntry],
    device_names: &std::collections::BTreeMap<IpAddr, String>,
    device_macs: &std::collections::BTreeMap<IpAddr, String>,
    self_ip: Option<IpAddr>,
    now_unix: i64,
    zone: LocalZone,
) -> Vec<GroupedDeviceActivityRow> {
    struct Acc {
        allowed: usize,
        blocked: usize,
        last_ts: i64,
        domains: std::collections::BTreeMap<String, usize>,
    }
    let mut map: std::collections::BTreeMap<IpAddr, Acc> = std::collections::BTreeMap::new();
    for e in entries {
        let acc = map.entry(e.client_ip).or_insert_with(|| Acc {
            allowed: 0,
            blocked: 0,
            last_ts: e.timestamp_unix,
            domains: std::collections::BTreeMap::new(),
        });
        if e.action == Action::Block {
            acc.blocked += 1;
        } else {
            acc.allowed += 1;
        }
        if e.timestamp_unix > acc.last_ts {
            acc.last_ts = e.timestamp_unix;
        }
        *acc.domains.entry(e.domain.clone()).or_insert(0) += 1;
    }

    let mut rows: Vec<GroupedDeviceActivityRow> = map
        .into_iter()
        .map(|(ip, acc)| {
            let unique_domains = acc.domains.len();
            let mut dom_vec: Vec<(String, usize)> = acc.domains.into_iter().collect();
            dom_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let top_domains = dom_vec
                .into_iter()
                .take(3)
                .map(|(d, c)| format!("{d} ({c})"))
                .collect::<Vec<_>>()
                .join(", ");
            let label = device_names
                .get(&ip)
                .cloned()
                .unwrap_or_else(|| ip.to_string());
            let mac = device_macs.get(&ip).cloned().unwrap_or_default();
            GroupedDeviceActivityRow {
                ip: ip.to_string(),
                mac,
                label,
                is_self: self_ip == Some(ip),
                allowed_count: acc.allowed,
                blocked_count: acc.blocked,
                total_count: acc.allowed.saturating_add(acc.blocked),
                unique_domains,
                top_domains,
                last_time_label: format_unix_hhmmss(acc.last_ts, zone),
                last_age_label: format_relative_age(acc.last_ts, now_unix),
            }
        })
        .collect();
    rows.sort_by(|a, b| {
        b.total_count
            .cmp(&a.total_count)
            .then_with(|| a.ip.cmp(&b.ip))
    });
    rows
}

fn summarize_activity(
    entries: &[kaaval_dns::ActivityEntry],
    device_names: &std::collections::BTreeMap<IpAddr, String>,
) -> (
    Vec<DomainCount>,
    Vec<DomainCount>,
    Vec<DeviceActivitySummary>,
) {
    let mut blocked_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut allowed_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut dev_counts: std::collections::BTreeMap<IpAddr, (usize, usize)> =
        std::collections::BTreeMap::new();

    for e in entries {
        let slot = dev_counts.entry(e.client_ip).or_insert((0, 0));
        if e.action == Action::Block {
            slot.1 += 1;
            *blocked_counts.entry(e.domain.clone()).or_insert(0) += 1;
        } else {
            slot.0 += 1;
            *allowed_counts.entry(e.domain.clone()).or_insert(0) += 1;
        }
    }

    let top = |map: std::collections::BTreeMap<String, usize>| -> Vec<DomainCount> {
        let mut list: Vec<DomainCount> = map
            .into_iter()
            .map(|(domain, count)| DomainCount { domain, count })
            .collect();
        list.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
        list.truncate(5);
        list
    };

    let mut device_summaries: Vec<DeviceActivitySummary> = dev_counts
        .into_iter()
        .map(|(ip, (allowed, blocked))| {
            let label = device_names
                .get(&ip)
                .map(|n| format!("{n} ({ip})"))
                .unwrap_or_else(|| ip.to_string());
            DeviceActivitySummary {
                ip: ip.to_string(),
                label,
                allowed,
                blocked,
            }
        })
        .collect();
    device_summaries.sort_by(|a, b| {
        (b.allowed + b.blocked)
            .cmp(&(a.allowed + a.blocked))
            .then_with(|| a.ip.cmp(&b.ip))
    });
    device_summaries.truncate(8);

    (top(blocked_counts), top(allowed_counts), device_summaries)
}

#[cfg(any(target_os = "macos", test))]
fn parse_wifi_handoff(raw: &str) -> Vec<WifiRow> {
    raw.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '\t');
            let active = parts.next()? == "1";
            let rssi = parts.next()?.parse::<i32>().ok()?;
            let ssid = parts.next()?.trim();
            if ssid.is_empty() {
                return None;
            }
            // Convert typical RSSI (-100..-30 dBm) into an approximate 0..100% bar.
            let pct = ((rssi + 100) * 100 / 70).clamp(0, 100) as u8;
            Some(WifiRow {
                ssid: ssid.to_owned(),
                active,
                signal: Some(pct),
                security: String::new(),
            })
        })
        .collect()
}

fn load_macos_handoff_wifi() -> Vec<WifiRow> {
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
    #[cfg(target_os = "macos")]
    {
        let Ok(home) = std::env::var("HOME") else {
            return Vec::new();
        };
        let path = std::path::PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("Kaaval")
            .join("wifi-networks.txt");
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Vec::new();
        };
        parse_wifi_handoff(&raw)
    }
}

#[cfg(test)]
mod activity_tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn summarize_activity_ranks_domains_and_devices() {
        let ip_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let ip_b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));
        let mut names = std::collections::BTreeMap::new();
        names.insert(ip_a, "Kids iPad".to_owned());

        let mk = |ip, domain: &str, action| kaaval_dns::ActivityEntry {
            timestamp_unix: 1_000,
            client_ip: ip,
            profile_id: None,
            domain: domain.to_owned(),
            action,
            reason: "test".to_owned(),
        };

        let entries = vec![
            mk(ip_a, "ads.example", Action::Block),
            mk(ip_a, "ads.example", Action::Block),
            mk(ip_b, "tracker.example", Action::Block),
            mk(ip_a, "docs.example", Action::Allow),
        ];

        let (top_b, top_a, devs) = summarize_activity(&entries, &names);
        assert_eq!(top_b[0].domain, "ads.example");
        assert_eq!(top_b[0].count, 2);
        assert_eq!(top_a[0].domain, "docs.example");
        assert_eq!(top_a[0].count, 1);
        assert_eq!(devs[0].label, "Kids iPad (192.0.2.10)");
        assert_eq!(devs[0].allowed, 1);
        assert_eq!(devs[0].blocked, 2);
    }

    #[test]
    fn home_recommendations_rank_alerts_protection_stale_and_devices() {
        assert!(build_home_recommendations(false, 0, 0, 0, 0).is_empty());

        let recs = build_home_recommendations(true, 2, 1, 3, 4);
        assert_eq!(recs[0].action_href, "/alerts");
        assert_eq!(recs[1].action_href, "/wizard?step=3");
        assert_eq!(recs[2].action_href, "/lists");
        assert_eq!(recs[3].action_href, "/devices");
        assert_eq!(recs[4].action_href, "/verify");
        assert_eq!(recs.len(), 5);

        let verify_only = build_home_recommendations(false, 0, 0, 0, 2);
        assert_eq!(verify_only.len(), 1);
        assert_eq!(verify_only[0].action_href, "/verify");

        assert!(is_smart_home_hint("Living Room TV"));
        assert!(is_smart_home_hint("Front Door Camera"));
        assert!(!is_smart_home_hint("Jacob MacBook"));
    }

    #[test]
    fn security_feed_timestamp_ignores_family_feeds_and_schedules_pick_nearest_event() {
        use kaaval_policy::lists::{ListCategory, ThreatFeedSource};
        use kaaval_scheduler::{DaySet, ScheduleRule, TimeWindow};

        let mk_feed = |id: &str, cat: ListCategory, ts: u64| ThreatFeedSource {
            id: id.to_owned(),
            display_name: id.to_owned(),
            category: cat,
            license: "CC0-1.0".to_owned(),
            url: format!("https://example.test/{id}.txt"),
            expected_sha256: None,
            refresh_interval_secs: 86_400,
            max_age_secs: 7 * 86_400,
            min_domains: 1,
            enabled: true,
            last_success_unix: ts,
            last_error: None,
            ca_cert_path: None,
            bearer_token_env: None,
        };
        let feeds = vec![
            mk_feed("sec", ListCategory::Malware, 1_000),
            mk_feed("fam", ListCategory::AdultContent, 9_999),
            mk_feed("edu", ListCategory::Educational, 12_000),
        ];
        // NK-715: Family/educational refreshes must not advance the security timestamp.
        assert_eq!(super::latest_security_feed_success_unix(&feeds), 1_000);

        // NK-716: Schedules saved out of order pick the earliest upcoming window and respect pause/time.
        let kid = kaaval_core::ProfileId::new("kid").unwrap();
        let schedules = vec![
            ScheduleRule {
                id: "late".to_owned(),
                profile_id: kid.clone(),
                action: kaaval_core::Action::Block,
                window: TimeWindow::new(DaySet::Daily, 22, 0, 23, 0).unwrap(),
            },
            ScheduleRule {
                id: "soon".to_owned(),
                profile_id: kid,
                action: kaaval_core::Action::Block,
                window: TimeWindow::new(DaySet::Daily, 14, 30, 16, 0).unwrap(),
            },
        ];
        // At 12:00 UTC, 14:30 comes before 22:00; neither window is active yet.
        let noon_utc = 12 * 3_600;
        assert!(
            super::next_schedule_event_label(&schedules, noon_utc, LocalZone::default())
                .contains("14:30")
        );
        assert_eq!(
            super::count_active_restrictions(
                2,
                1,
                &schedules,
                false,
                noon_utc,
                LocalZone::default()
            ),
            3
        );
        // At 15:00 UTC, the 14:30-16:00 window is active, so its end (16:00) is the next event.
        let three_pm_utc = 15 * 3_600;
        assert_eq!(
            super::count_active_restrictions(
                2,
                1,
                &schedules,
                false,
                three_pm_utc,
                LocalZone::default()
            ),
            4
        );
        assert!(
            super::next_schedule_event_label(&schedules, three_pm_utc, LocalZone::default())
                .contains("ends 16:00")
        );
        // During global family pause, active family restrictions report 0.
        assert_eq!(
            super::count_active_restrictions(
                2,
                1,
                &schedules,
                true,
                three_pm_utc,
                LocalZone::default()
            ),
            0
        );
        // Overnight schedule end resolves to the next morning (07:00) when evaluated at 23:00.
        let overnight = vec![ScheduleRule {
            id: "night".to_owned(),
            profile_id: kaaval_core::ProfileId::new("kid").unwrap(),
            action: kaaval_core::Action::Block,
            window: TimeWindow::new(DaySet::Daily, 22, 0, 7, 0).unwrap(),
        }];
        let eleven_pm_utc = 23 * 3_600;
        assert!(
            super::next_schedule_event_label(&overnight, eleven_pm_utc, LocalZone::default())
                .contains("ends 07:00")
        );
    }

    #[test]
    fn damaged_lan_only_rows_stay_locked_until_saved_again() {
        let raw = "cam\t192.0.2.5\t1\t0\ntv\t192.0.2.6\tmaybe\t0\nbulb\t192.0\n";
        let mut stored = super::StoredIotLocks::parse(raw);
        assert!(stored.is_damaged("tv") && stored.is_damaged("bulb") && !stored.is_damaged("cam"));
        // Changing another device keeps them.
        stored.set("cam", None);
        assert_eq!(stored.serialize(), "tv\t192.0.2.6\tmaybe\t0\nbulb\t192.0\n");
        stored.set("tv", None);
        assert!(!stored.is_damaged("tv"));
    }

    #[test]
    fn feed_commit_rolls_back_on_list_write_failure_and_reports_metadata_error() {
        use kaaval_policy::lists::{ListCategory, ListMetadata, ManagedList, ThreatFeedSource};
        let store = kaaval_storage::Store::open_in_memory().unwrap();
        let state = crate::WebState::new(store, crate::DEFAULT_SESSION_TTL, false);
        let mut list = ManagedList::default();
        let mk_meta = |v| ListMetadata {
            id: "feed-a".to_owned(),
            category: ListCategory::Malware,
            source_name: "test".to_owned(),
            license: "CC0-1.0".to_owned(),
            version: v,
            updated_at_unix: 100 + v,
            max_age_secs: 86_400,
        };
        list.try_import(mk_meta(1), "v1.test\n", Vec::new())
            .unwrap();
        list.try_import(mk_meta(2), "v2.test\n", Vec::new())
            .unwrap();
        state
            .lists
            .lock()
            .unwrap()
            .insert("feed-a".to_owned(), list);
        let mut sources = vec![ThreatFeedSource {
            id: "feed-a".to_owned(),
            display_name: "Feed A".to_owned(),
            category: ListCategory::Malware,
            license: "CC0-1.0".to_owned(),
            url: "https://example.test/a.txt".to_owned(),
            expected_sha256: None,
            refresh_interval_secs: 86_400,
            max_age_secs: 86_400,
            min_domains: 1,
            enabled: true,
            last_success_unix: 100,
            last_error: None,
            ca_cert_path: None,
            bearer_token_env: None,
        }];

        // Simulated list write failure rolls back v2 -> v1 and leaves last_success_unix at 100.
        let err = super::commit_feed_update(
            &state,
            "feed-a",
            &mut sources,
            0,
            500,
            || Err("disk full".to_owned()),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(err.contains("disk full"));
        assert_eq!(sources[0].last_success_unix, 100);
        assert_eq!(
            state
                .lists
                .lock()
                .unwrap()
                .get("feed-a")
                .unwrap()
                .active()
                .unwrap()
                .metadata
                .version,
            1
        );

        // Simulated metadata write failure returns Err and preserves previous last_success_unix.
        let err = super::commit_feed_update(
            &state,
            "feed-a",
            &mut sources,
            0,
            600,
            || Ok(()),
            |_| Err("sqlite busy".to_owned()),
        )
        .unwrap_err();
        assert!(err.contains("sqlite busy"));
        assert_eq!(sources[0].last_success_unix, 100);
        assert!(sources[0]
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("sqlite busy"));
    }

    #[test]
    fn group_activity_by_device_counts_unique_and_top_domains() {
        let mk = |ip: &str, ts, domain: &str, action| kaaval_dns::ActivityEntry {
            timestamp_unix: ts,
            client_ip: ip.parse().unwrap(),
            profile_id: None,
            domain: domain.to_owned(),
            action,
            reason: "rule".to_owned(),
        };
        let entries = vec![
            mk("192.0.2.10", 100, "a.example", Action::Allow),
            mk("192.0.2.10", 120, "a.example", Action::Allow),
            mk("192.0.2.10", 150, "bad.example", Action::Block),
            mk("192.0.2.20", 140, "only.example", Action::Allow),
        ];
        let mut names = std::collections::BTreeMap::new();
        names.insert("192.0.2.10".parse().unwrap(), "Kids iPad".to_owned());
        let mut macs = std::collections::BTreeMap::new();
        macs.insert(
            "192.0.2.10".parse().unwrap(),
            "aa:bb:cc:dd:ee:ff".to_owned(),
        );
        let rows = group_activity_by_device(
            &entries,
            &names,
            &macs,
            Some("192.0.2.20".parse().unwrap()),
            160,
            LocalZone::default(),
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].label, "Kids iPad");
        assert_eq!(rows[0].mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(rows[0].allowed_count, 2);
        assert_eq!(rows[0].blocked_count, 1);
        assert_eq!(rows[0].unique_domains, 2);
        assert!(rows[0].top_domains.starts_with("a.example (2)"));
        assert!(rows[1].is_self);
    }

    #[test]
    fn parses_macos_wifi_handoff_lines() {
        let rows = parse_wifi_handoff("1\t-44\tHomeWiFi\n0\t-72\tGuestNet\n");
        assert_eq!(rows.len(), 2);
        assert!(rows[0].active);
        assert_eq!(rows[0].ssid, "HomeWiFi");
        assert!(!rows[1].active);
        assert_eq!(rows[1].ssid, "GuestNet");
    }

    #[test]
    fn formats_relative_age_and_groups_by_domain() {
        assert_eq!(format_relative_age(1_000, 1_005), "just now");
        assert_eq!(format_relative_age(1_000, 1_042), "42s ago");
        assert_eq!(format_relative_age(1_000, 1_185), "3m ago");
        assert_eq!(format_relative_age(1_000, 8_200), "2h ago");

        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let mk = |ts, domain: &str, action| kaaval_dns::ActivityEntry {
            timestamp_unix: ts,
            client_ip: ip,
            profile_id: None,
            domain: domain.to_owned(),
            action,
            reason: "test".to_owned(),
        };
        let grouped = group_activity_by_domain(
            &[
                mk(1_000, "chatgpt.com", Action::Allow),
                mk(1_030, "chatgpt.com", Action::Block),
                mk(1_010, "example.com", Action::Allow),
            ],
            1_060,
            LocalZone::default(),
        );
        assert_eq!(grouped[0].domain, "chatgpt.com");
        assert_eq!(grouped[0].hit_count, 2);
        assert_eq!(grouped[0].blocked_count, 1);
        assert!(!grouped[0].is_allow);
        assert_eq!(grouped[0].last_age_label, "30s ago");
    }

    #[test]
    fn refresh_due_feeds_activates_valid_file_and_keeps_last_good_on_error() {
        let dir = std::env::temp_dir().join(format!("nk-feed-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let feed_path = dir.join("malware.txt");
        let good_payload = b"bad1.example\nbad2.example\n";
        std::fs::write(&feed_path, good_payload).unwrap();
        let digest = crate::security_store::sha256_hex(good_payload);

        let mut store = kaaval_storage::Store::open_in_memory().unwrap();
        let src = kaaval_policy::lists::ThreatFeedSource {
            id: "fixture-feed".to_owned(),
            display_name: "Fixture Feed".to_owned(),
            category: kaaval_policy::lists::ListCategory::Malware,
            license: "CC0-1.0".to_owned(),
            url: format!("file://{}", feed_path.display()),
            expected_sha256: Some(digest),
            refresh_interval_secs: 3_600,
            max_age_secs: 7_200,
            min_domains: 2,
            enabled: true,
            last_success_unix: 0,
            last_error: None,
            ca_cert_path: None,
            bearer_token_env: None,
        };
        store
            .set_setting(
                crate::security_store::THREAT_FEEDS_SETTING,
                &crate::security_store::serialize_feed_sources(&[src]),
            )
            .unwrap();
        let state = WebState::new(store, std::time::Duration::from_secs(3600), false);

        refresh_due_feeds_once(&state);
        assert_eq!(
            state.lists.lock().unwrap()["fixture-feed"]
                .active()
                .unwrap()
                .metadata
                .version,
            1
        );

        // Tamper file so SHA-256 fails; v1 must remain active.
        std::fs::write(&feed_path, b"evil.example\n").unwrap();
        let err = refresh_one_feed_sync(&state, "fixture-feed").unwrap_err();
        assert!(err.contains("SHA-256 mismatch"));
        assert_eq!(
            state.lists.lock().unwrap()["fixture-feed"]
                .active()
                .unwrap()
                .metadata
                .version,
            1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discover_removable_volumes_skips_symlinks_and_dotfiles() {
        let dir = std::env::temp_dir().join(format!(
            "kaaval-vols-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("USB-Backup")).unwrap();
        std::fs::create_dir_all(dir.join("Recovery")).unwrap();
        std::fs::create_dir_all(dir.join("Preboot")).unwrap();
        std::fs::create_dir_all(dir.join(".hidden")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("USB-Backup"), dir.join("Macintosh HD")).unwrap();

        let vols = discover_removable_volumes(&[dir.as_path()]);
        assert_eq!(vols.len(), 1);
        assert_eq!(vols[0].label, "Drive: USB-Backup");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn https_defs_update_refuses_plaintext_http_and_keeps_existing_db() {
        let dir = std::env::temp_dir().join(format!(
            "kaaval-https-defs-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let active = dir.join("kaaval.kvsig");
        let hex1: String = b"KEEP-ME".iter().map(|b| format!("{b:02x}")).collect();
        let v1 = format!("KVSIG1\nrevision=1\nrule\tKV-KEEP\thigh\tKeep\t{hex1}\n");
        std::fs::write(&active, &v1).unwrap();

        let store = kaaval_storage::Store::open_in_memory().unwrap();
        let state = WebState::new(store, std::time::Duration::from_secs(3600), false)
            .with_endpoint_dir(dir.clone());
        let err = update_definitions_from_https(
            &state,
            "http://insecure.example/kaaval.kvsig",
            &dir.join("ca.pem"),
            2,
            "deadbeef",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(err.contains("https://"));
        assert_eq!(
            kaaval_updater::DefinitionUpdater::new(&active).current_revision(),
            Some(1)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_defs_manifest_validates_format_https_revision_and_sha256() {
        let valid_sha = "a".repeat(64);
        let ok = format!(
            "{{\"format\":\"KVSIG1\",\"revision\":2,\"sha256\":\"{valid_sha}\",\"url\":\"https://kaaval.pallattu.dev/data/kaaval.kvsig\"}}"
        );
        let parsed = parse_defs_manifest(&ok).unwrap();
        assert_eq!(parsed.revision, 2);
        assert_eq!(parsed.sha256, valid_sha);

        let insecure = ok.replace("https://", "http://");
        assert!(parse_defs_manifest(&insecure).is_err());

        let bad_fmt = ok.replace("KVSIG1", "BADFMT");
        assert!(parse_defs_manifest(&bad_fmt).is_err());

        let short_sha = ok.replace(&valid_sha, "deadbeef");
        assert!(parse_defs_manifest(&short_sha).is_err());

        let zero_rev = ok.replace("\"revision\":2", "\"revision\":0");
        assert!(parse_defs_manifest(&zero_rev).is_err());
    }

    #[test]
    fn evaluate_network_preflight_covers_pass_and_warning_states() {
        let all_ok = evaluate_network_preflight(&NetworkPreflightInput {
            mode: "one-device".to_owned(),
            listen_addr: Some("192.0.2.10:53".parse().unwrap()),
            scan_subnet: Some("192.0.2.0/24".to_owned()),
            gateway_ip: Some("192.0.2.1".to_owned()),
            dns_servers: vec!["192.0.2.1".to_owned()],
            ipv6_available: false,
            address_may_change: Some(false),
            on_battery: false,
        });
        assert_eq!(all_ok.len(), 6);
        assert!(all_ok.iter().all(|c| c.ok && c.fix.is_none()));

        let issues = evaluate_network_preflight(&NetworkPreflightInput {
            mode: "whole-home".to_owned(),
            listen_addr: Some("127.0.0.1:5354".parse().unwrap()),
            scan_subnet: None,
            gateway_ip: None,
            dns_servers: Vec::new(),
            ipv6_available: true,
            address_may_change: Some(true),
            on_battery: true,
        });
        assert_eq!(issues.len(), 6);
        assert!(issues.iter().all(|c| !c.ok && c.fix.is_some()));

        let unpriv_lan = evaluate_network_preflight(&NetworkPreflightInput {
            mode: "whole-home".to_owned(),
            listen_addr: Some("192.0.2.10:5353".parse().unwrap()),
            scan_subnet: Some("192.0.2.0/24".to_owned()),
            gateway_ip: Some("192.0.2.1".to_owned()),
            dns_servers: vec!["192.0.2.1".to_owned()],
            ipv6_available: false,
            address_may_change: Some(false),
            on_battery: false,
        });
        assert!(!unpriv_lan[3].ok);
        assert!(unpriv_lan[3].detail.contains("5353"));
        assert!(!unpriv_lan[5].ok); // whole-home sleep warning even on AC power
    }
}
