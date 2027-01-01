//! Endpoint scanning, scheduled scans, signed definition updates, and quarantine routes (`NK-949`..`NK-953`, `NK-1022`).

use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};

use crate::routes_v2::{
    format_relative_age, pct_encode, role_display_label, DEFAULT_DEFS_MANIFEST_URL,
    ENDPOINT_DEFS_LAST_UPDATE_SETTING, ENDPOINT_SCHEDULE_SETTING, KAAVAL_ROLE_SETTING,
};
use crate::{current_session, render_html, CsrfForm, WebState};

struct EndpointMatchRow {
    rule_id: String,
    path: String,
    label: String,
}

struct EndpointQuarantineRow {
    id: String,
    original_path: String,
    rule_id: String,
    byte_len: u64,
}

pub(crate) struct EndpointQuickFolder {
    pub(crate) label: String,
    path: String,
}

#[derive(Template)]
#[template(path = "endpoint.html")]
struct EndpointTemplate {
    title: &'static str,
    authenticated: bool,
    active_nav: &'static str,
    csrf_token: String,
    role_label: &'static str,
    endpoint_configured: bool,
    signatures_revision: Option<u64>,
    signatures_rule_count: Option<usize>,
    signatures_age_label: String,
    signatures_stale: bool,
    rollback_available: bool,
    scan_in_progress: bool,
    active_target_path: String,
    active_files_scanned: usize,
    active_current_path: String,
    quick_folders: Vec<EndpointQuickFolder>,
    schedule_enabled: bool,
    schedule_interval_hours: i64,
    schedule_pause_on_battery: bool,
    schedule_status: String,
    last_scan_status: Option<String>,
    last_scan_target: String,
    last_scan_files_scanned: usize,
    last_scan_skipped_count: usize,
    last_scan_elapsed_label: String,
    last_scan_clean: bool,
    last_scan_badge_kind: &'static str,
    last_scan_badge_label: &'static str,
    last_scan_matches: Vec<EndpointMatchRow>,
    last_scan_heuristics: Vec<crate::EndpointHeuristicView>,
    last_scan_skipped: Vec<crate::EndpointSkippedView>,
    permission_blocked: bool,
    in_desktop_app: bool,
    quarantine_items: Vec<EndpointQuarantineRow>,
    flash: Option<String>,
    error: Option<String>,
}

#[derive(serde::Deserialize)]
pub(crate) struct EndpointScheduleForm {
    csrf_token: String,
    #[serde(default)]
    enabled: String,
    interval_hours: i64,
    #[serde(default)]
    pause_on_battery: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct EndpointScanForm {
    csrf_token: String,
    path: String,
    #[serde(default)]
    signatures: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct EndpointDefsUpdateForm {
    csrf_token: String,
    payload_path: String,
    revision: u64,
    sha256: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct EndpointDefsRemoteForm {
    csrf_token: String,
    url: String,
    ca_path: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct EndpointQuarantineIsolateForm {
    csrf_token: String,
    path: String,
    rule_id: String,
    #[serde(default)]
    confirm: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct EndpointQuarantineActionForm {
    csrf_token: String,
    id: String,
    #[serde(default)]
    confirm: String,
}

#[derive(serde::Deserialize, Default)]
pub(crate) struct EndpointQuery {
    flash: Option<String>,
    error: Option<String>,
}

fn endpoint_defs_path(state: &WebState) -> Option<std::path::PathBuf> {
    state.endpoint_dir.as_ref().map(|d| d.join("kaaval.kvsig"))
}

fn endpoint_quarantine_dir(state: &WebState) -> Option<std::path::PathBuf> {
    state.endpoint_dir.as_ref().map(|d| d.join("quarantine"))
}

fn format_skipped_reason(reason: &kaaval_scanner::SkippedReason) -> String {
    match reason {
        kaaval_scanner::SkippedReason::Symlink => "Symbolic link skipped".to_owned(),
        kaaval_scanner::SkippedReason::TooLarge { size, limit } => {
            format!("File too large ({size} bytes; limit {limit} bytes)")
        }
        kaaval_scanner::SkippedReason::Unreadable(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("operation not permitted") || lower.contains("os error 1") {
                "Blocked by macOS Privacy permissions (Full Disk Access required)".to_owned()
            } else {
                format!("Unreadable: {msg}")
            }
        }
        kaaval_scanner::SkippedReason::NotRegularFile => "Not a regular file".to_owned(),
        kaaval_scanner::SkippedReason::DepthLimit => "Folder depth limit reached".to_owned(),
        kaaval_scanner::SkippedReason::FileLimit => "File count limit reached".to_owned(),
    }
}

const ENDPOINT_DEFS_STALE_SECS: i64 = 7 * 24 * 60 * 60;

pub(crate) fn format_defs_age(updated_unix: Option<i64>, now_unix: i64) -> (String, bool) {
    let Some(ts) = updated_unix else {
        return ("age unknown".to_owned(), false);
    };
    let age_secs = now_unix.saturating_sub(ts).max(0);
    let is_stale = age_secs > ENDPOINT_DEFS_STALE_SECS;
    let age_word = if age_secs >= 86_400 {
        format!("{}d ago", age_secs / 86_400)
    } else {
        format_relative_age(ts, now_unix)
    };
    if is_stale {
        (format!("updated {age_word}, stale"), true)
    } else {
        (format!("updated {age_word}"), false)
    }
}

pub(crate) fn endpoint_readiness(
    state: &WebState,
) -> (Option<u64>, Option<usize>, Option<i64>, bool, bool) {
    let (installed_rev, installed_rules, updated_unix, rollback_available) =
        match endpoint_defs_path(state) {
            Some(path) => {
                let mut prev = path.as_os_str().to_os_string();
                prev.push(".prev");
                let loaded = kaaval_signatures::SignatureDb::load_file(&path).ok();
                (
                    loaded.as_ref().map(|db| db.revision),
                    loaded.as_ref().map(|db| db.rule_count()),
                    loaded.as_ref().and_then(|db| db.updated_unix()),
                    std::path::Path::new(&prev).exists(),
                )
            }
            None => (None, None, None, false),
        };
    let scan_in_progress = state
        .endpoint_scan_in_progress
        .load(std::sync::atomic::Ordering::Relaxed);
    (
        installed_rev,
        installed_rules,
        updated_unix,
        rollback_available,
        scan_in_progress,
    )
}

pub(crate) fn classify_endpoint_scan_status(
    files_scanned: usize,
    match_count: usize,
    heuristic_count: usize,
    skipped_count: usize,
    incomplete: bool,
    cancelled: bool,
) -> kaaval_scanner::ScanStatus {
    kaaval_scanner::classify_scan_status(
        files_scanned,
        match_count,
        heuristic_count,
        skipped_count,
        incomplete,
        cancelled,
    )
}

pub(crate) fn detect_on_battery() -> bool {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("pmset")
            .args(["-g", "batt"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|s| s.contains("Battery Power"))
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_dir("/sys/class/power_supply")
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                let name = e.file_name().to_string_lossy().to_ascii_uppercase();
                name.starts_with("BAT")
                    && std::fs::read_to_string(e.path().join("status"))
                        .ok()
                        .is_some_and(|st| st.trim().eq_ignore_ascii_case("discharging"))
            })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

pub(crate) async fn endpoint_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<EndpointQuery>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let role = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_setting(KAAVAL_ROLE_SETTING).ok().flatten())
        .unwrap_or_default();
    let endpoint_configured = state.endpoint_dir.is_some();
    let (
        installed_rev,
        installed_rules,
        installed_updated_unix,
        rollback_available,
        scan_in_progress,
    ) = endpoint_readiness(&state);
    let quarantine_items = match endpoint_quarantine_dir(&state) {
        Some(qdir) => kaaval_quarantine::QuarantineStore::open(&qdir)
            .ok()
            .and_then(|qs| qs.list().ok())
            .unwrap_or_default()
            .into_iter()
            .map(|e| EndpointQuarantineRow {
                id: e.id,
                original_path: e.original_path.display().to_string(),
                rule_id: e.rule_id,
                byte_len: e.byte_len,
            })
            .collect(),
        None => Vec::new(),
    };
    let last_scan = state.last_endpoint_scan.lock().ok().and_then(|g| g.clone());
    // NK-1012: Always report live installed definition state, never a stale scan revision.
    let signatures_revision = installed_rev;
    let signatures_rule_count = installed_rules;
    let last_scan_status = last_scan.as_ref().map(|s| s.status_label.clone());
    let last_scan_target = last_scan
        .as_ref()
        .map(|s| s.target_path.clone())
        .unwrap_or_default();
    let last_scan_files_scanned = last_scan.as_ref().map_or(0, |s| s.files_scanned);
    let last_scan_skipped_count = last_scan.as_ref().map_or(0, |s| s.skipped_count);
    let last_scan_elapsed_label = last_scan
        .as_ref()
        .map(|s| {
            if s.elapsed_ms < 1000 {
                format!("{} ms", s.elapsed_ms)
            } else {
                format!("{:.1} s", s.elapsed_ms as f64 / 1000.0)
            }
        })
        .unwrap_or_default();
    let progress = state
        .endpoint_scan_progress
        .lock()
        .ok()
        .and_then(|g| g.clone());
    let active_target_path = progress
        .as_ref()
        .map(|p| p.target_path.clone())
        .unwrap_or_default();
    let active_files_scanned = progress.as_ref().map_or(0, |p| p.files_scanned);
    let active_current_path = progress
        .as_ref()
        .map(|p| p.current_path.clone())
        .unwrap_or_default();
    let scan_class = last_scan
        .as_ref()
        .map(|s| {
            classify_endpoint_scan_status(
                s.files_scanned,
                s.matches.len(),
                s.heuristic_findings.len(),
                s.skipped_count,
                s.incomplete,
                s.cancelled,
            )
        })
        .unwrap_or(kaaval_scanner::ScanStatus {
            is_clean: false,
            badge_kind: "warn",
            badge_label: "Not scanned yet",
            cli_label: "NOT_SCANNED",
            cli_exit_code: 3,
        });
    let last_scan_clean = scan_class.is_clean;
    let last_scan_badge_kind = scan_class.badge_kind;
    let last_scan_badge_label = scan_class.badge_label;
    let last_scan_matches = last_scan
        .as_ref()
        .map(|s| {
            s.match_entries
                .iter()
                .zip(s.matches.iter())
                .map(|((rule_id, path), label)| EndpointMatchRow {
                    rule_id: rule_id.clone(),
                    path: path.clone(),
                    label: label.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    let last_scan_heuristics = last_scan
        .as_ref()
        .map(|s| s.heuristic_findings.clone())
        .unwrap_or_default();
    let last_scan_skipped = last_scan.map(|s| s.skipped_items).unwrap_or_default();
    let permission_blocked = last_scan_skipped
        .iter()
        .any(|s| s.reason.contains("Full Disk Access") || s.reason.contains("not permitted"));
    let in_desktop_app = crate::is_desktop_app_request(&headers);
    let quick_folders = discover_quick_scan_folders(state.endpoint_dir.as_deref());
    let schedule = load_endpoint_schedule(&state);
    let now_unix = state.wall_clock.unix_secs();
    let (signatures_age_label, signatures_stale) =
        format_defs_age(installed_updated_unix, now_unix);
    let on_battery = detect_on_battery();
    let schedule_status = match schedule.evaluate(now_unix, on_battery) {
        kaaval_scanner::schedule::ScheduleDecision::Disabled => {
            "Scheduled scans are off.".to_owned()
        }
        kaaval_scanner::schedule::ScheduleDecision::DeferredBattery => {
            "Paused while running on battery power.".to_owned()
        }
        kaaval_scanner::schedule::ScheduleDecision::RunNow {
            missed_after_sleep: true,
        } => {
            if signatures_revision.is_some() {
                "A scheduled scan was missed while this computer slept and is queued to run."
                    .to_owned()
            } else {
                "Waiting for virus definitions before running the missed scheduled scan.".to_owned()
            }
        }
        kaaval_scanner::schedule::ScheduleDecision::RunNow {
            missed_after_sleep: false,
        } => {
            if signatures_revision.is_some() {
                "Next scheduled scan is due and queued to run.".to_owned()
            } else {
                "Waiting for virus definitions before running scheduled scans.".to_owned()
            }
        }
        kaaval_scanner::schedule::ScheduleDecision::WaitUntil { next_run_unix } => {
            let mins = next_run_unix.saturating_sub(now_unix).max(0) / 60;
            format!("Next scheduled scan due in about {mins} minute(s).")
        }
    };
    render_html(
        EndpointTemplate {
            title: "Antivirus & Endpoint",
            authenticated: true,
            active_nav: "endpoint",
            csrf_token: session.csrf_token,
            role_label: role_display_label(role.trim()),
            endpoint_configured,
            signatures_revision,
            signatures_rule_count,
            signatures_age_label,
            signatures_stale,
            rollback_available,
            scan_in_progress,
            active_target_path,
            active_files_scanned,
            active_current_path,
            quick_folders,
            schedule_enabled: schedule.enabled,
            schedule_interval_hours: (schedule.interval_secs / 3600).max(1),
            schedule_pause_on_battery: schedule.pause_on_battery,
            schedule_status,
            last_scan_status,
            last_scan_target,
            last_scan_files_scanned,
            last_scan_skipped_count,
            last_scan_elapsed_label,
            last_scan_clean,
            last_scan_badge_kind,
            last_scan_badge_label,
            last_scan_matches,
            last_scan_heuristics,
            last_scan_skipped,
            permission_blocked,
            in_desktop_app,
            quarantine_items,
            flash: query.flash,
            error: query.error,
        },
        StatusCode::OK,
    )
}

fn infer_user_home(endpoint_dir: Option<&std::path::Path>) -> Option<std::path::PathBuf> {
    if let Some(dir) = endpoint_dir {
        let s = dir.to_string_lossy();
        for prefix in ["/Users/", "/home/"] {
            if let Some(rest) = s.strip_prefix(prefix) {
                if let Some(user) = rest.split('/').next().filter(|u| !u.is_empty()) {
                    let candidate = std::path::PathBuf::from(format!("{prefix}{user}"));
                    if candidate.is_dir() {
                        return Some(candidate);
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(std::path::PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(std::path::PathBuf::from)
    }
}

fn discover_quick_scan_folders(endpoint_dir: Option<&std::path::Path>) -> Vec<EndpointQuickFolder> {
    let mut out = Vec::new();
    if let Some(home) = infer_user_home(endpoint_dir) {
        for (label, sub) in [
            ("Downloads", "Downloads"),
            ("Documents", "Documents"),
            ("Desktop", "Desktop"),
        ] {
            let p = home.join(sub);
            if p.is_dir() {
                out.push(EndpointQuickFolder {
                    label: label.to_owned(),
                    path: p.display().to_string(),
                });
            }
        }
    }
    let roots: &[&std::path::Path] = if cfg!(target_os = "macos") {
        &[std::path::Path::new("/Volumes")]
    } else if cfg!(target_os = "linux") {
        &[
            std::path::Path::new("/media"),
            std::path::Path::new("/run/media"),
        ]
    } else {
        &[]
    };
    out.extend(discover_removable_volumes(roots));
    out
}

/// Discover mounted removable volume directories while skipping symlinks and OS system volumes.
pub(crate) fn discover_removable_volumes(
    mount_roots: &[&std::path::Path],
) -> Vec<EndpointQuickFolder> {
    const SYSTEM_VOLUMES: &[&str] = &[
        "Recovery",
        "Preboot",
        "VM",
        "Update",
        "xarts",
        "iSCPreboot",
        "Hardware",
    ];
    let mut found = Vec::new();
    for root in mount_roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || SYSTEM_VOLUMES.contains(&name) {
                continue;
            }
            found.push(EndpointQuickFolder {
                label: format!("Drive: {name}"),
                path: path.display().to_string(),
            });
            if found.len() >= 8 {
                return found;
            }
        }
    }
    found
}

fn load_endpoint_schedule(state: &WebState) -> kaaval_scanner::schedule::ScanSchedule {
    let raw = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_setting(ENDPOINT_SCHEDULE_SETTING).ok().flatten())
        .unwrap_or_default();
    let parts: Vec<&str> = raw.split('|').collect();
    if parts.len() == 4 {
        let enabled = parts[0] == "1";
        let hours = parts[1].parse::<i64>().unwrap_or(24).clamp(1, 168);
        let pause_on_battery = parts[2] == "1";
        let last_run_unix = if parts[3].is_empty() {
            None
        } else {
            parts[3].parse::<i64>().ok()
        };
        return kaaval_scanner::schedule::ScanSchedule {
            enabled,
            interval_secs: hours * 3600,
            last_run_unix,
            pause_on_battery,
        };
    }
    kaaval_scanner::schedule::ScanSchedule {
        enabled: false,
        interval_secs: 24 * 3600,
        last_run_unix: None,
        pause_on_battery: true,
    }
}

fn save_endpoint_schedule(
    state: &WebState,
    schedule: &kaaval_scanner::schedule::ScanSchedule,
) -> Result<(), String> {
    let hours = (schedule.interval_secs / 3600).clamp(1, 168);
    let last_str = schedule
        .last_run_unix
        .map(|t| t.to_string())
        .unwrap_or_default();
    let encoded = format!(
        "{}|{hours}|{}|{last_str}",
        if schedule.enabled { "1" } else { "0" },
        if schedule.pause_on_battery { "1" } else { "0" }
    );
    state
        .store
        .lock()
        .map_err(|_| "Store lock poisoned.".to_owned())?
        .set_setting(ENDPOINT_SCHEDULE_SETTING, &encoded)
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum ScheduledScanTick {
    Disabled,
    DeferredBattery,
    NotDue,
    AlreadyRunning,
    DefinitionsMissing,
    NoTarget,
    Completed { missed_after_sleep: bool },
}

/// Execute at most one due scheduled endpoint scan (NK-1015).
/// Uses an explicit clock and battery flag so tests run deterministically without sleeping.
pub(crate) fn run_scheduled_endpoint_scan_tick(
    state: &Arc<WebState>,
    now_unix: i64,
    on_battery: bool,
    target_override: Option<std::path::PathBuf>,
) -> ScheduledScanTick {
    let mut schedule = load_endpoint_schedule(state);
    let missed_after_sleep = match schedule.evaluate(now_unix, on_battery) {
        kaaval_scanner::schedule::ScheduleDecision::Disabled => return ScheduledScanTick::Disabled,
        kaaval_scanner::schedule::ScheduleDecision::DeferredBattery => {
            return ScheduledScanTick::DeferredBattery
        }
        kaaval_scanner::schedule::ScheduleDecision::WaitUntil { .. } => {
            return ScheduledScanTick::NotDue
        }
        kaaval_scanner::schedule::ScheduleDecision::RunNow { missed_after_sleep } => {
            missed_after_sleep
        }
    };
    if state
        .endpoint_scan_in_progress
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_err()
    {
        return ScheduledScanTick::AlreadyRunning;
    }
    struct ScanInProgressGuard<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for ScanInProgressGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let _in_progress_guard = ScanInProgressGuard(&state.endpoint_scan_in_progress);
    let Some(defs_path) = endpoint_defs_path(state) else {
        return ScheduledScanTick::DefinitionsMissing;
    };
    let Ok(db) = kaaval_signatures::SignatureDb::load_file(&defs_path) else {
        return ScheduledScanTick::DefinitionsMissing;
    };
    let target = target_override.or_else(|| {
        discover_quick_scan_folders(state.endpoint_dir.as_deref())
            .into_iter()
            .next()
            .map(|f| std::path::PathBuf::from(f.path))
    });
    let Some(target_path) = target else {
        return ScheduledScanTick::NoTarget;
    };
    let cancel = Arc::clone(&state.endpoint_scan_cancel);
    cancel.store(false, std::sync::atomic::Ordering::Relaxed);
    let started = std::time::Instant::now();
    let report = kaaval_scanner::scan_path(
        &target_path,
        &db,
        &kaaval_scanner::ScanLimits::default(),
        &cancel,
        |_| {},
    );
    let matches: Vec<String> = report
        .matches
        .iter()
        .map(|m| {
            format!(
                "{} ({:?}): {}",
                m.finding.rule_id,
                m.finding.severity,
                m.path.display()
            )
        })
        .collect();
    let match_entries: Vec<(String, String)> = report
        .matches
        .iter()
        .map(|m| (m.finding.rule_id.clone(), m.path.display().to_string()))
        .collect();
    let skipped_items: Vec<crate::EndpointSkippedView> = report
        .skipped
        .iter()
        .take(50)
        .map(|s| crate::EndpointSkippedView {
            path: s.path.display().to_string(),
            reason: format_skipped_reason(&s.reason),
        })
        .collect();
    let status = kaaval_scanner::classify_scan_status(
        report.files_scanned,
        matches.len(),
        0,
        report.skipped.len(),
        report.incomplete,
        report.cancelled,
    );
    let summary = crate::EndpointScanSummary {
        target_path: target_path.display().to_string(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        db_revision: report.db_revision,
        files_scanned: report.files_scanned,
        skipped_count: report.skipped.len(),
        skipped_items,
        matches,
        match_entries,
        heuristic_findings: Vec::new(),
        incomplete: report.incomplete,
        cancelled: report.cancelled,
        status_label: format!(
            "Scheduled: {} ({} file(s), rev {})",
            status.badge_label, report.files_scanned, report.db_revision
        ),
    };
    if let Ok(mut guard) = state.last_endpoint_scan.lock() {
        *guard = Some(summary);
    }
    schedule.last_run_unix = Some(now_unix);
    let _ = save_endpoint_schedule(state, &schedule);
    ScheduledScanTick::Completed { missed_after_sleep }
}

pub(crate) async fn endpoint_schedule_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<EndpointScheduleForm>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !crate::constant_time_eq(session.csrf_token.as_bytes(), form.csrf_token.as_bytes()) {
        return Redirect::to("/endpoint?error=Session+check+failed").into_response();
    }
    let enabled = form.enabled == "yes";
    let hours = form.interval_hours.clamp(1, 168);
    let pause_on_battery = form.pause_on_battery == "yes";
    let existing = load_endpoint_schedule(&state);
    let updated = kaaval_scanner::schedule::ScanSchedule {
        enabled,
        interval_secs: hours.saturating_mul(3600),
        pause_on_battery,
        last_run_unix: existing.last_run_unix,
    };
    if let Err(e) = save_endpoint_schedule(&state, &updated) {
        return Redirect::to(&format!(
            "/endpoint?error={}",
            pct_encode(&format!("Could not save schedule: {e}"))
        ))
        .into_response();
    }
    let msg = if enabled {
        format!("Scan schedule saved (every {hours} hour(s)).")
    } else {
        "Scheduled scans turned off.".to_owned()
    };
    Redirect::to(&format!("/endpoint?flash={}", pct_encode(&msg))).into_response()
}

pub(crate) async fn endpoint_scan_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<EndpointScanForm>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !crate::constant_time_eq(session.csrf_token.as_bytes(), form.csrf_token.as_bytes()) {
        return Redirect::to("/endpoint?error=Session+check+failed").into_response();
    }
    let target = form.path.trim().to_owned();
    if target.is_empty() {
        return Redirect::to("/endpoint?error=Enter+a+folder+or+file+path").into_response();
    }
    let sig_input = form.signatures.trim().to_owned();
    let sig_path = if !sig_input.is_empty() {
        sig_input
    } else if let Some(default_defs) = endpoint_defs_path(&state).filter(|p| p.exists()) {
        default_defs.display().to_string()
    } else if let Ok(env_path) = std::env::var("KAAVAL_SIGNATURES_PATH") {
        env_path
    } else {
        return Redirect::to(
            "/endpoint?error=Scanning+unavailable:+no+definition+database+installed",
        )
        .into_response();
    };

    if state
        .endpoint_scan_in_progress
        .swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        return Redirect::to("/endpoint?error=A+scan+is+already+running").into_response();
    }
    state
        .endpoint_scan_cancel
        .store(false, std::sync::atomic::Ordering::Relaxed);
    if !std::path::Path::new(&sig_path).is_file() {
        state
            .endpoint_scan_in_progress
            .store(false, std::sync::atomic::Ordering::SeqCst);
        return Redirect::to(
            "/endpoint?error=Scanning+unavailable:+definition+database+file+not+found",
        )
        .into_response();
    }
    if let Ok(mut pg) = state.endpoint_scan_progress.lock() {
        *pg = Some(crate::EndpointScanProgress {
            target_path: target.clone(),
            files_scanned: 0,
            current_path: "Loading definitions...".to_owned(),
        });
    }

    let cancel = Arc::clone(&state.endpoint_scan_cancel);
    let progress_arc = Arc::clone(&state.endpoint_scan_progress);
    let summary_arc = Arc::clone(&state.last_endpoint_scan);
    let running_arc = Arc::clone(&state.endpoint_scan_in_progress);
    let target_bg = target.clone();

    tokio::task::spawn_blocking(move || {
        let started = std::time::Instant::now();
        let db = match kaaval_signatures::SignatureDb::load_file(std::path::Path::new(&sig_path)) {
            Ok(db) => db,
            Err(e) => {
                if let Ok(mut pg) = progress_arc.lock() {
                    *pg = None;
                }
                if let Ok(mut guard) = summary_arc.lock() {
                    *guard = Some(crate::EndpointScanSummary {
                        target_path: target_bg,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        db_revision: 0,
                        files_scanned: 0,
                        skipped_count: 0,
                        skipped_items: Vec::new(),
                        matches: Vec::new(),
                        match_entries: Vec::new(),
                        heuristic_findings: Vec::new(),
                        incomplete: true,
                        cancelled: false,
                        status_label: format!("Scanning unavailable: {e}"),
                    });
                }
                running_arc.store(false, std::sync::atomic::Ordering::SeqCst);
                return;
            }
        };
        let pg_cb = Arc::clone(&progress_arc);
        let target_cb = target_bg.clone();
        let report = kaaval_scanner::scan_path(
            std::path::Path::new(&target_bg),
            &db,
            &kaaval_scanner::ScanLimits::default(),
            &cancel,
            |p| {
                if let Ok(mut pg) = pg_cb.lock() {
                    *pg = Some(crate::EndpointScanProgress {
                        target_path: target_cb.clone(),
                        files_scanned: p.files_scanned,
                        current_path: p.current_path.display().to_string(),
                    });
                }
            },
        );
        let matches: Vec<String> = report
            .matches
            .iter()
            .map(|m| {
                format!(
                    "{} ({:?}): {}",
                    m.finding.rule_id,
                    m.finding.severity,
                    m.path.display()
                )
            })
            .collect();
        let match_entries: Vec<(String, String)> = report
            .matches
            .iter()
            .map(|m| (m.finding.rule_id.clone(), m.path.display().to_string()))
            .collect();
        let skipped_items: Vec<crate::EndpointSkippedView> = report
            .skipped
            .iter()
            .take(50)
            .map(|s| crate::EndpointSkippedView {
                path: s.path.display().to_string(),
                reason: format_skipped_reason(&s.reason),
            })
            .collect();
        let mut heuristic_findings = Vec::new();
        let mut scan_cancelled = report.cancelled;
        // NK-1013: Never run the heuristics pass after cancellation; share the cancel flag.
        if !scan_cancelled {
            let cancelled_in_heuristics = collect_heuristics_bounded(
                std::path::Path::new(&target_bg),
                200,
                64 * 1024,
                &cancel,
                &mut heuristic_findings,
            );
            if cancelled_in_heuristics {
                scan_cancelled = true;
            }
        }
        let incomplete_final = report.incomplete || scan_cancelled;
        let status_label = if scan_cancelled {
            format!(
                "Cancelled ({} file(s), {} skipped; not clean)",
                report.files_scanned,
                report.skipped.len()
            )
        } else if !matches.is_empty() {
            format!(
                "{} confirmed match(es) found ({} file(s), {} skipped, rev {})",
                matches.len(),
                report.files_scanned,
                report.skipped.len(),
                report.db_revision
            )
        } else if incomplete_final {
            format!(
                "Incomplete ({} file(s), {} skipped; not reported clean)",
                report.files_scanned,
                report.skipped.len()
            )
        } else if !heuristic_findings.is_empty() {
            format!(
                "Review needed: {} uncertain finding(s) ({} file(s), rev {})",
                heuristic_findings.len(),
                report.files_scanned,
                report.db_revision
            )
        } else if report.files_scanned == 0 {
            "No files scanned (empty folder)".to_owned()
        } else {
            format!(
                "Clean folder ({} file(s), rev {})",
                report.files_scanned, report.db_revision
            )
        };
        let summary = crate::EndpointScanSummary {
            target_path: target_bg,
            elapsed_ms: started.elapsed().as_millis() as u64,
            db_revision: report.db_revision,
            files_scanned: report.files_scanned,
            skipped_count: report.skipped.len(),
            skipped_items,
            matches,
            match_entries,
            heuristic_findings,
            incomplete: incomplete_final,
            cancelled: scan_cancelled,
            status_label,
        };
        if let Ok(mut guard) = summary_arc.lock() {
            *guard = Some(summary);
        }
        if let Ok(mut pg) = progress_arc.lock() {
            *pg = None;
        }
        running_arc.store(false, std::sync::atomic::Ordering::SeqCst);
    });

    Redirect::to(&format!(
        "/endpoint?flash={}",
        pct_encode(&format!("Scan started for {target}"))
    ))
    .into_response()
}

fn collect_heuristics_bounded(
    root: &std::path::Path,
    max_files: usize,
    sample_bytes: usize,
    cancel: &std::sync::atomic::AtomicBool,
    out: &mut Vec<crate::EndpointHeuristicView>,
) -> bool {
    use std::io::Read;
    let mut stack = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(path) = stack.pop() {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return true;
        }
        if seen >= max_files || out.len() >= 50 {
            break;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&path) {
                for entry in entries.flatten() {
                    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                        return true;
                    }
                    if stack.len() >= 1_000 {
                        break;
                    }
                    stack.push(entry.path());
                }
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        seen += 1;
        let Ok(mut f) = std::fs::File::open(&path) else {
            continue;
        };
        let mut buf = vec![0u8; sample_bytes];
        let Ok(n) = f.read(&mut buf) else {
            continue;
        };
        buf.truncate(n);
        for h in kaaval_heuristics::inspect(&path, &buf) {
            let confidence = match h.confidence {
                kaaval_heuristics::HeuristicConfidence::Low => "Low",
                kaaval_heuristics::HeuristicConfidence::Medium => "Medium",
            };
            out.push(crate::EndpointHeuristicView {
                path: path.display().to_string(),
                code: h.code.to_owned(),
                confidence: confidence.to_owned(),
                reason: h.reason,
            });
            if out.len() >= 50 {
                break;
            }
        }
    }
    false
}

pub(crate) async fn endpoint_scan_cancel_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !crate::constant_time_eq(session.csrf_token.as_bytes(), form.csrf_token.as_bytes()) {
        return Redirect::to("/endpoint?error=Session+check+failed").into_response();
    }
    state
        .endpoint_scan_cancel
        .store(true, std::sync::atomic::Ordering::Relaxed);
    Redirect::to("/endpoint?flash=Cancellation+requested+for+active+scan").into_response()
}

pub(crate) async fn endpoint_defs_update_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<EndpointDefsUpdateForm>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !crate::constant_time_eq(session.csrf_token.as_bytes(), form.csrf_token.as_bytes()) {
        return Redirect::to("/endpoint?error=Session+check+failed").into_response();
    }
    let Some(active_path) = endpoint_defs_path(&state) else {
        return Redirect::to("/endpoint?error=Local+definition+storage+is+not+configured")
            .into_response();
    };
    let payload_path = form.payload_path.trim().to_owned();
    let payload = match std::fs::read(&payload_path) {
        Ok(b) => b,
        Err(e) => {
            return Redirect::to(&format!(
                "/endpoint?error={}",
                pct_encode(&format!("Could not read update file: {e}"))
            ))
            .into_response();
        }
    };
    let manifest = kaaval_updater::UpdateManifest {
        revision: form.revision,
        sha256_hex: form.sha256.trim().to_owned(),
        format: kaaval_signatures::FORMAT_MAGIC.to_owned(),
        expires_unix: None,
    };
    let updater = kaaval_updater::DefinitionUpdater::new(&active_path);
    match updater.apply_update(&payload, &manifest) {
        Ok(outcome) => {
            let now = state.wall_clock.unix_secs().to_string();
            if let Ok(mut store) = state.store.lock() {
                let _ = store.set_setting(ENDPOINT_DEFS_LAST_UPDATE_SETTING, &now);
            }
            let msg = format!(
                "Definitions updated to revision {} ({} rules).",
                outcome.active_revision, outcome.rule_count
            );
            Redirect::to(&format!("/endpoint?flash={}", pct_encode(&msg))).into_response()
        }
        Err(e) => Redirect::to(&format!(
            "/endpoint?error={}",
            pct_encode(&format!("Update rejected; previous definitions kept: {e}"))
        ))
        .into_response(),
    }
}

/// Keys trusted for downloaded definitions: the built-in ones, unless the operator sets
/// `KAAVAL_DEFS_PUBKEY_HEX` (comma-separated) to trust their own instead.
fn trusted_definition_keys(configured: Option<&str>) -> Vec<String> {
    let own: Vec<String> = configured
        .unwrap_or_default()
        .split(',')
        .map(|key| key.trim().to_owned())
        .filter(|key| !key.is_empty())
        .collect();
    if own.is_empty() {
        kaaval_updater::DEFINITION_PUBLIC_KEYS
            .iter()
            .map(|key| (*key).to_owned())
            .collect()
    } else {
        own
    }
}

/// Download and atomically activate malware definitions over CA-pinned HTTPS (`NK-952`).
/// They must be signed by a trusted key and unexpired (`NK-1132`). The previous database stays
/// active on any download, TLS, signature, checksum, or format failure.
pub(crate) async fn update_definitions_from_https(
    state: &WebState,
    url: &str,
    ca_cert_path: &std::path::Path,
    expected_revision: u64,
    expected_sha256_hex: &str,
    signature_hex: Option<&str>,
    expires_unix: Option<i64>,
) -> Result<kaaval_updater::UpdateOutcome, String> {
    let active_path = endpoint_defs_path(state)
        .ok_or_else(|| "Local definition storage is not configured.".to_owned())?;
    let payload = crate::https_feed::fetch_https_feed_with_ca(url, ca_cert_path, None).await?;
    let manifest = kaaval_updater::UpdateManifest {
        revision: expected_revision,
        sha256_hex: expected_sha256_hex.trim().to_owned(),
        format: kaaval_signatures::FORMAT_MAGIC.to_owned(),
        expires_unix,
    };
    let updater = kaaval_updater::DefinitionUpdater::new(&active_path);
    let keys = trusted_definition_keys(std::env::var("KAAVAL_DEFS_PUBKEY_HEX").ok().as_deref());
    let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    let now_unix = state.wall_clock.unix_secs();
    let outcome = updater
        .apply_signed_update_at(&payload, &manifest, signature_hex, &key_refs, now_unix)
        .map_err(|e| format!("Update rejected; previous definitions kept: {e}"))?;
    let now = now_unix.to_string();
    if let Ok(mut store) = state.store.lock() {
        let _ = store.set_setting(ENDPOINT_DEFS_LAST_UPDATE_SETTING, &now);
    }
    Ok(outcome)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemoteDefsManifest {
    pub format: String,
    pub revision: u64,
    pub sha256: String,
    pub url: String,
    pub ed25519_signature: Option<String>,
    pub expires_unix: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DefsSyncOutcome {
    UpToDate {
        revision: u64,
    },
    /// The user rolled this revision back, so only a newer one installs automatically.
    RolledBack {
        revision: u64,
    },
    Updated {
        revision: u64,
        rule_count: usize,
    },
}

fn json_string_field(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = raw.find(&needle)? + needle.len();
    let rest = raw[start..].trim_start();
    let after_colon = rest.strip_prefix(':')?.trim_start();
    let inner = after_colon.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => out.push(chars.next()?),
            c => out.push(c),
        }
    }
    None
}

fn json_u64_field(raw: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let start = raw.find(&needle)? + needle.len();
    let rest = raw[start..].trim_start();
    let after_colon = rest.strip_prefix(':')?.trim_start();
    let digits: String = after_colon
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u64>().ok()
}

pub(crate) fn parse_defs_manifest(raw: &str) -> Result<RemoteDefsManifest, String> {
    let format =
        json_string_field(raw, "format").ok_or_else(|| "Manifest is missing format.".to_owned())?;
    if format.trim() != kaaval_signatures::FORMAT_MAGIC {
        return Err(format!("Unsupported definition format '{format}'."));
    }
    let revision = json_u64_field(raw, "revision")
        .ok_or_else(|| "Manifest is missing revision.".to_owned())?;
    if revision == 0 {
        return Err("Manifest revision must be at least 1.".to_owned());
    }
    let sha256 = json_string_field(raw, "sha256")
        .ok_or_else(|| "Manifest is missing sha256.".to_owned())?
        .trim()
        .to_ascii_lowercase();
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Manifest sha256 must be 64 hex characters.".to_owned());
    }
    let url = json_string_field(raw, "url").ok_or_else(|| "Manifest is missing url.".to_owned())?;
    if !url.trim().starts_with("https://") {
        return Err("Manifest download URL must use https://.".to_owned());
    }
    let ed25519_signature = json_string_field(raw, "ed25519Signature")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let expires_unix = json_u64_field(raw, "expiresUnix").map(|v| v as i64);
    Ok(RemoteDefsManifest {
        format,
        revision,
        sha256,
        url: url.trim().to_owned(),
        ed25519_signature,
        expires_unix,
    })
}

/// Decide whether a published revision needs no download: it is installed or was rolled back.
fn defs_already_settled(
    updater: &kaaval_updater::DefinitionUpdater,
    remote_revision: u64,
) -> Option<DefsSyncOutcome> {
    if let Some(revision) = updater
        .current_revision()
        .filter(|cur| *cur >= remote_revision)
    {
        return Some(DefsSyncOutcome::UpToDate { revision });
    }
    updater
        .skipped_revision()
        .filter(|skipped| *skipped >= remote_revision)
        .map(|_| DefsSyncOutcome::RolledBack {
            revision: remote_revision,
        })
}

pub(crate) async fn sync_definitions_from_manifest(
    state: &WebState,
    manifest_url: &str,
    ca_cert_path: Option<&std::path::Path>,
) -> Result<DefsSyncOutcome, String> {
    let active_path = endpoint_defs_path(state)
        .ok_or_else(|| "Local definition storage is not configured.".to_owned())?;
    let ca_bundle = match ca_cert_path {
        Some(path) => path,
        None => crate::https_feed::default_system_ca_bundle()
            .ok_or_else(|| "No system TLS CA bundle found on this computer.".to_owned())?,
    };
    let manifest_bytes =
        crate::https_feed::fetch_https_feed_with_ca(manifest_url, ca_bundle, None).await?;
    let manifest_text = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| "Definition manifest is not valid UTF-8.".to_owned())?;
    let remote = parse_defs_manifest(manifest_text)?;

    if let Some(outcome) = defs_already_settled(
        &kaaval_updater::DefinitionUpdater::new(&active_path),
        remote.revision,
    ) {
        return Ok(outcome);
    }
    let outcome = update_definitions_from_https(
        state,
        &remote.url,
        ca_bundle,
        remote.revision,
        &remote.sha256,
        remote.ed25519_signature.as_deref(),
        remote.expires_unix,
    )
    .await?;
    Ok(DefsSyncOutcome::Updated {
        revision: outcome.active_revision,
        rule_count: outcome.rule_count,
    })
}

pub(crate) async fn endpoint_defs_check_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !crate::constant_time_eq(session.csrf_token.as_bytes(), form.csrf_token.as_bytes()) {
        return Redirect::to("/endpoint?error=Session+check+failed").into_response();
    }
    let result = sync_definitions_from_manifest(&state, DEFAULT_DEFS_MANIFEST_URL, None).await;
    defs_sync_response(result)
}

fn defs_sync_response(result: Result<DefsSyncOutcome, String>) -> Response {
    match result {
        Ok(DefsSyncOutcome::UpToDate { revision }) => Redirect::to(&format!(
            "/endpoint?flash={}",
            pct_encode(&format!("Definitions are up to date (rev {revision})."))
        ))
        .into_response(),
        Ok(DefsSyncOutcome::RolledBack { revision }) => Redirect::to(&format!(
            "/endpoint?flash={}",
            pct_encode(&format!(
                "You rolled back revision {revision}. A newer revision will install automatically."
            ))
        ))
        .into_response(),
        Ok(DefsSyncOutcome::Updated {
            revision,
            rule_count,
        }) => Redirect::to(&format!(
            "/endpoint?flash={}",
            pct_encode(&format!(
                "Definitions updated to revision {revision} ({rule_count} rules)."
            ))
        ))
        .into_response(),
        Err(err) => Redirect::to(&format!("/endpoint?error={}", pct_encode(&err))).into_response(),
    }
}

pub(crate) async fn endpoint_defs_remote_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<EndpointDefsRemoteForm>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !crate::constant_time_eq(session.csrf_token.as_bytes(), form.csrf_token.as_bytes()) {
        return Redirect::to("/endpoint?error=Session+check+failed").into_response();
    }
    let ca_path = Some(form.ca_path.trim())
        .filter(|path| !path.is_empty())
        .map(std::path::Path::new);
    defs_sync_response(sync_definitions_from_manifest(&state, form.url.trim(), ca_path).await)
}

pub(crate) async fn endpoint_defs_rollback_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !crate::constant_time_eq(session.csrf_token.as_bytes(), form.csrf_token.as_bytes()) {
        return Redirect::to("/endpoint?error=Session+check+failed").into_response();
    }
    let Some(active_path) = endpoint_defs_path(&state) else {
        return Redirect::to("/endpoint?error=Local+definition+storage+is+not+configured")
            .into_response();
    };
    let updater = kaaval_updater::DefinitionUpdater::new(&active_path);
    match updater.rollback() {
        Ok(rev) => {
            let msg = format!(
                "Rolled back definitions to revision {rev}. Automatic updates wait for a newer revision."
            );
            Redirect::to(&format!("/endpoint?flash={}", pct_encode(&msg))).into_response()
        }
        Err(e) => Redirect::to(&format!(
            "/endpoint?error={}",
            pct_encode(&format!("Rollback failed: {e}"))
        ))
        .into_response(),
    }
}

pub(crate) async fn endpoint_quarantine_isolate_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<EndpointQuarantineIsolateForm>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !crate::constant_time_eq(session.csrf_token.as_bytes(), form.csrf_token.as_bytes()) {
        return Redirect::to("/endpoint?error=Session+check+failed").into_response();
    }
    if form.confirm != "yes" {
        return Redirect::to("/endpoint?error=Confirm+before+moving+a+file+to+quarantine")
            .into_response();
    }
    let Some(qdir) = endpoint_quarantine_dir(&state) else {
        return Redirect::to("/endpoint?error=Local+quarantine+storage+is+not+configured")
            .into_response();
    };
    let qs = match kaaval_quarantine::QuarantineStore::open(&qdir) {
        Ok(s) => s,
        Err(e) => {
            return Redirect::to(&format!("/endpoint?error={}", pct_encode(&e.to_string())))
                .into_response();
        }
    };
    let now = state.wall_clock.unix_secs();
    match qs.isolate_file(
        std::path::Path::new(form.path.trim()),
        form.rule_id.trim(),
        now,
    ) {
        Ok(entry) => {
            let msg = format!("File moved to quarantine ({}).", entry.id);
            Redirect::to(&format!("/endpoint?flash={}", pct_encode(&msg))).into_response()
        }
        Err(e) => {
            Redirect::to(&format!("/endpoint?error={}", pct_encode(&e.to_string()))).into_response()
        }
    }
}

pub(crate) async fn endpoint_quarantine_restore_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<EndpointQuarantineActionForm>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !crate::constant_time_eq(session.csrf_token.as_bytes(), form.csrf_token.as_bytes()) {
        return Redirect::to("/endpoint?error=Session+check+failed").into_response();
    }
    if form.confirm != "yes" {
        return Redirect::to("/endpoint?error=Confirm+before+restoring+a+quarantined+file")
            .into_response();
    }
    let Some(qdir) = endpoint_quarantine_dir(&state) else {
        return Redirect::to("/endpoint?error=Local+quarantine+storage+is+not+configured")
            .into_response();
    };
    let qs = match kaaval_quarantine::QuarantineStore::open(&qdir) {
        Ok(s) => s,
        Err(e) => {
            return Redirect::to(&format!("/endpoint?error={}", pct_encode(&e.to_string())))
                .into_response();
        }
    };
    let now = state.wall_clock.unix_secs();
    match qs.restore(form.id.trim(), now) {
        Ok(dest) => {
            let msg = format!("Restored to {}.", dest.display());
            Redirect::to(&format!("/endpoint?flash={}", pct_encode(&msg))).into_response()
        }
        Err(e) => {
            Redirect::to(&format!("/endpoint?error={}", pct_encode(&e.to_string()))).into_response()
        }
    }
}

pub(crate) async fn endpoint_quarantine_delete_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<EndpointQuarantineActionForm>,
) -> Response {
    if !state.is_configured() {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = current_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !crate::constant_time_eq(session.csrf_token.as_bytes(), form.csrf_token.as_bytes()) {
        return Redirect::to("/endpoint?error=Session+check+failed").into_response();
    }
    if form.confirm != "yes" {
        return Redirect::to(
            "/endpoint?error=Confirm+before+permanently+deleting+a+quarantined+file",
        )
        .into_response();
    }
    let Some(qdir) = endpoint_quarantine_dir(&state) else {
        return Redirect::to("/endpoint?error=Local+quarantine+storage+is+not+configured")
            .into_response();
    };
    let qs = match kaaval_quarantine::QuarantineStore::open(&qdir) {
        Ok(s) => s,
        Err(e) => {
            return Redirect::to(&format!("/endpoint?error={}", pct_encode(&e.to_string())))
                .into_response();
        }
    };
    let now = state.wall_clock.unix_secs();
    match qs.delete_permanently(form.id.trim(), now) {
        Ok(()) => {
            Redirect::to("/endpoint?flash=Quarantined+file+permanently+deleted").into_response()
        }
        Err(e) => {
            Redirect::to(&format!("/endpoint?error={}", pct_encode(&e.to_string()))).into_response()
        }
    }
}

#[cfg(test)]
mod definition_hold_tests {
    use super::{defs_already_settled, trusted_definition_keys, DefsSyncOutcome};
    use kaaval_updater::{sha256_hex, DefinitionUpdater, UpdateManifest};

    #[test]
    fn downloads_trust_the_built_in_key_unless_the_operator_sets_their_own() {
        for unset in [None, Some(""), Some(" , ")] {
            assert_eq!(
                trusted_definition_keys(unset),
                kaaval_updater::DEFINITION_PUBLIC_KEYS
            );
        }
        assert_eq!(trusted_definition_keys(Some(" aa, bb ")), ["aa", "bb"]);
    }

    #[test]
    fn the_published_definitions_are_signed_with_a_built_in_key() {
        let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../site/data");
        let text = std::fs::read_to_string(data.join("kaaval-defs.json")).unwrap();
        let remote = super::parse_defs_manifest(&text).unwrap();
        let payload = std::fs::read(data.join("kaaval.kvsig")).unwrap();
        let dir = std::env::temp_dir().join(format!("kaaval-defs-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let manifest = UpdateManifest {
            revision: remote.revision,
            sha256_hex: remote.sha256,
            format: remote.format,
            expires_unix: remote.expires_unix,
        };
        DefinitionUpdater::new(&dir.join("kaaval.kvsig"))
            .apply_signed_update_at(
                &payload,
                &manifest,
                remote.ed25519_signature.as_deref(),
                kaaval_updater::DEFINITION_PUBLIC_KEYS,
                remote.expires_unix.unwrap() - 1,
            )
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn automatic_updates_wait_for_a_newer_revision_after_a_rollback() {
        let dir = std::env::temp_dir().join(format!("kaaval-defs-hold-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let updater = DefinitionUpdater::new(&dir.join("kaaval.kvsig"));
        for revision in [1, 2] {
            let payload = format!("KVSIG1\nrevision={revision}\nrule\tKVL-U1\thigh\tTest\t4142\n");
            let manifest = UpdateManifest {
                revision,
                sha256_hex: sha256_hex(payload.as_bytes()),
                format: "KVSIG1".to_owned(),
                expires_unix: None,
            };
            updater.apply_update(payload.as_bytes(), &manifest).unwrap();
        }
        assert_eq!(
            defs_already_settled(&updater, 2),
            Some(DefsSyncOutcome::UpToDate { revision: 2 })
        );
        updater.rollback().unwrap();
        assert_eq!(
            defs_already_settled(&updater, 2),
            Some(DefsSyncOutcome::RolledBack { revision: 2 })
        );
        assert_eq!(defs_already_settled(&updater, 3), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
