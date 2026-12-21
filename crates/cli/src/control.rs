//! Local Unix domain socket control protocol for status, reload, and stop.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use kaaval_dns::{DnsHandle, DynamicProfileResolver};
use kaaval_storage::Store;
use kaaval_web::{apply_runtime_policy_state, load_runtime_policy_state, WebState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::config::AppConfig;

/// Maximum bytes read for a single local control request or response.
const MAX_CONTROL_MSG_LEN: usize = 4096;

/// Shared state served by the local Unix control socket.
pub struct ControlState {
    pub config_path: std::path::PathBuf,
    pub active_revision: AtomicU64,
    pub dns_handle: DnsHandle,
    pub profile_resolver: Arc<DynamicProfileResolver>,
    pub web_state: Option<Arc<WebState>>,
}

/// Bind the control socket with owner-only permissions (`0600` on Unix).
pub fn bind_control_socket(socket_path: &Path) -> std::io::Result<UnixListener> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(listener)
}

/// Run the local control accept loop until `STOP` or shutdown signal.
pub async fn serve_control(listener: UnixListener, state: Arc<ControlState>) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            break;
        };
        let mut buf = vec![0u8; MAX_CONTROL_MSG_LEN];
        let Ok(n) = stream.read(&mut buf).await else {
            continue;
        };
        let command = String::from_utf8_lossy(&buf[..n]).trim().to_owned();
        let (response, should_stop) = handle_command(&state, &command);
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.flush().await;
        if should_stop {
            state.dns_handle.shutdown();
            break;
        }
    }
}

fn handle_command(state: &ControlState, command: &str) -> (String, bool) {
    match command {
        "STATUS" => {
            let m = state.dns_handle.metrics();
            let rev = state.active_revision.load(Ordering::Relaxed);
            let paused_until = state.dns_handle.filtering_paused_until().unwrap_or(0);
            let paused = u8::from(paused_until > 0);
            (
                format!(
                    "OK status=running listen={} revision={} paused={} family_paused={} family_paused_until={} security_blocks={} allowed={} blocked={} cache_hits={} upstream_requests={} upstream_failures={} malformed={} tcp_fallbacks={}\n",
                    state.dns_handle.local_addr(),
                    rev,
                    paused,
                    paused,
                    paused_until,
                    m.security_blocks,
                    m.allowed_queries,
                    m.blocked_queries,
                    m.cache_hits,
                    m.upstream_requests,
                    m.upstream_failures,
                    m.malformed_queries,
                    m.tcp_fallbacks,
                ),
                false,
            )
        }
        cmd if cmd.starts_with("PAUSE ") => {
            let arg = cmd.trim_start_matches("PAUSE ").trim();
            let minutes = match arg.parse::<i64>() {
                Ok(m) if matches!(m, 0 | 5 | 15 | 60) => m,
                _ => {
                    return (
                        "ERR pause minutes must be 0, 5, 15, or 60\n".to_owned(),
                        false,
                    )
                }
            };
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let until = if minutes == 0 {
                0
            } else {
                now_unix.saturating_add(minutes * 60)
            };
            if let Ok(cfg) = AppConfig::load(&state.config_path) {
                if let Ok(mut store) = Store::open(&cfg.db_path) {
                    let _ = store.set_setting("filtering_paused_until_unix", &until.to_string());
                }
            }
            state.dns_handle.pause_filtering_until(until);
            (
                format!("OK family_restrictions_paused_until={until}\n"),
                false,
            )
        }
        "RELOAD" => {
            // Re-read and validate config + SQLite snapshot before swapping.
            // Any error leaves the previous revision untouched.
            let cfg = match AppConfig::load(&state.config_path) {
                Ok(c) => c,
                Err(err) => return (format!("ERR reload rejected: {err}\n"), false),
            };
            let store = match Store::open(&cfg.db_path) {
                Ok(s) => s,
                Err(err) => return (format!("ERR reload rejected: {err}\n"), false),
            };
            let runtime = match load_runtime_policy_state(&store, None) {
                Ok(r) => r,
                Err(err) => return (format!("ERR reload rejected: {err}\n"), false),
            };
            if let Some(ref ws) = state.web_state {
                ws.replace_lists(runtime.lists.clone());
            }
            let new_rev = apply_runtime_policy_state(
                runtime,
                &state.dns_handle,
                Some(&state.profile_resolver),
            );
            state.active_revision.store(new_rev, Ordering::Relaxed);
            (format!("OK reloaded revision={new_rev}\n"), false)
        }
        "CLEAR_SESSIONS" => {
            if let Some(ref ws) = state.web_state {
                ws.clear_persisted_sessions();
                if let Ok(mut sessions) = ws.sessions.lock() {
                    sessions.clear();
                }
            }
            ("OK sessions_cleared\n".to_owned(), false)
        }
        "STOP" => ("OK stopping\n".to_owned(), true),
        other => (format!("ERR unknown command '{other}'\n"), false),
    }
}

/// Send one command to the running instance over its Unix control socket.
pub async fn send_command(socket_path: &Path, command: &str) -> Result<String, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|err| format!("failed to connect to '{}': {err}", socket_path.display()))?;
    stream
        .write_all(command.as_bytes())
        .await
        .map_err(|err| format!("failed to send command: {err}"))?;
    stream
        .flush()
        .await
        .map_err(|err| format!("failed to flush command: {err}"))?;
    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .await
        .map_err(|err| format!("failed to read response: {err}"))?;
    Ok(String::from_utf8_lossy(&resp).trim().to_owned())
}
