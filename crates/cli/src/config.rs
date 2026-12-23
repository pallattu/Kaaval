//! Strict, human-readable configuration loader for Kaaval CLI commands.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use kaaval_dns::{
    BlockResponseMode, ClientCidr, DnsConfig, UpstreamConfig, UpstreamTlsConfig,
    DEFAULT_LOOPBACK_PORT,
};

/// Validated runtime configuration loaded from a key=value config file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppConfig {
    pub listen: SocketAddr,
    pub allow_lan: bool,
    pub allow_privileged_port: bool,
    pub allowed_clients: Vec<ClientCidr>,
    pub web_listen: Option<SocketAddr>,
    pub web_allow_lan: bool,
    pub web_tls_cert: Option<PathBuf>,
    pub web_tls_key: Option<PathBuf>,
    pub dot_listen: Option<SocketAddr>,
    pub upstreams: Vec<SocketAddr>,
    pub upstream_tls_server_name: Option<String>,
    pub upstream_tls_ca: Option<PathBuf>,
    pub upstream_timeout_ms: u64,
    pub upstream_retries: u8,
    pub block_mode: BlockResponseMode,
    pub db_path: PathBuf,
    pub state_dir: PathBuf,
    pub cache_max_entries: usize,
    pub cache_max_ttl_secs: u64,
    pub outage_policy: String,
}

impl AppConfig {
    /// Load and validate configuration from `path`.
    /// Relative paths (`db_path`, `state_dir`) resolve against the config file's parent directory.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        #[cfg(unix)]
        validate_config_permissions(path)?;
        let raw = std::fs::read_to_string(path).map_err(|err| {
            ConfigError::new(format!("failed to read config '{}': {err}", path.display()))
        })?;
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Self::parse(&raw, base_dir)
    }

    /// Parse and validate configuration text relative to `base_dir`.
    pub fn parse(raw: &str, base_dir: &Path) -> Result<Self, ConfigError> {
        let mut listen = SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_LOOPBACK_PORT));
        let mut allow_lan = false;
        let mut allow_privileged_port = false;
        let mut allowed_clients: Vec<ClientCidr> = Vec::new();
        let mut web_listen: Option<SocketAddr> = None;
        let mut web_allow_lan = false;
        let mut web_tls_cert: Option<PathBuf> = None;
        let mut web_tls_key: Option<PathBuf> = None;
        let mut dot_listen: Option<SocketAddr> = None;
        let mut upstreams: Vec<SocketAddr> = Vec::new();
        let mut upstream_tls_server_name: Option<String> = None;
        let mut upstream_tls_ca: Option<PathBuf> = None;
        let mut upstream_timeout_ms: u64 = 1500;
        let mut upstream_retries: u8 = 1;
        let mut block_mode = BlockResponseMode::NxDomain;
        let mut db_path: Option<PathBuf> = None;
        let mut state_dir: Option<PathBuf> = None;
        let mut cache_max_entries: usize = 1024;
        let mut cache_max_ttl_secs: u64 = 3600;
        let mut outage_policy: String = "recover".to_owned();
        let mut seen = BTreeSet::new();

        for (idx, line) in raw.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((key, value)) = trimmed.split_once('=') else {
                return Err(ConfigError::new(format!(
                    "line {line_no}: expected 'key = value'"
                )));
            };
            let key = key.trim();
            let value = value.trim();
            if !seen.insert(key.to_owned()) {
                return Err(ConfigError::new(format!(
                    "line {line_no}: duplicate setting '{key}'"
                )));
            }
            match key {
                "listen" => {
                    listen = value.parse::<SocketAddr>().map_err(|_| {
                        ConfigError::new(format!(
                            "line {line_no}: invalid socket address '{value}'"
                        ))
                    })?;
                }
                "allow_lan" => {
                    allow_lan = parse_bool(value).ok_or_else(|| {
                        ConfigError::new(format!("line {line_no}: allow_lan must be true or false"))
                    })?;
                }
                "allow_privileged_port" => {
                    allow_privileged_port = parse_bool(value).ok_or_else(|| {
                        ConfigError::new(format!(
                            "line {line_no}: allow_privileged_port must be true or false"
                        ))
                    })?;
                }
                "allowed_clients" => {
                    let mut list = Vec::new();
                    for part in value.split(',') {
                        let s = part.trim();
                        if s.is_empty() {
                            continue;
                        }
                        let cidr = ClientCidr::parse(s)
                            .map_err(|e| ConfigError::new(format!("line {line_no}: {e}")))?;
                        list.push(cidr);
                    }
                    allowed_clients = list;
                }
                "web_listen" => {
                    let addr = value.parse::<SocketAddr>().map_err(|_| {
                        ConfigError::new(format!(
                            "line {line_no}: invalid web_listen address '{value}'"
                        ))
                    })?;
                    web_listen = Some(addr);
                }
                "web_allow_lan" => {
                    web_allow_lan = parse_bool(value).ok_or_else(|| {
                        ConfigError::new(format!(
                            "line {line_no}: web_allow_lan must be true or false"
                        ))
                    })?;
                }
                "web_tls_cert" => {
                    if value.is_empty() {
                        return Err(ConfigError::new(format!(
                            "line {line_no}: web_tls_cert must not be empty"
                        )));
                    }
                    web_tls_cert = Some(resolve_path(base_dir, Path::new(value)));
                }
                "web_tls_key" => {
                    if value.is_empty() {
                        return Err(ConfigError::new(format!(
                            "line {line_no}: web_tls_key must not be empty"
                        )));
                    }
                    web_tls_key = Some(resolve_path(base_dir, Path::new(value)));
                }
                "dot_listen" => {
                    let addr = value.parse::<SocketAddr>().map_err(|_| {
                        ConfigError::new(format!(
                            "line {line_no}: invalid dot_listen address '{value}'"
                        ))
                    })?;
                    dot_listen = Some(addr);
                }
                "upstream" => {
                    let mut parsed = Vec::new();
                    for part in value.split(',') {
                        let addr_str = part.trim();
                        if addr_str.is_empty() {
                            continue;
                        }
                        let addr = addr_str.parse::<SocketAddr>().map_err(|_| {
                            ConfigError::new(format!(
                                "line {line_no}: invalid upstream address '{addr_str}'"
                            ))
                        })?;
                        parsed.push(addr);
                    }
                    upstreams = parsed;
                }
                "upstream_tls_server_name" => {
                    if value.is_empty() {
                        return Err(ConfigError::new(format!(
                            "line {line_no}: upstream_tls_server_name must not be empty"
                        )));
                    }
                    upstream_tls_server_name = Some(value.to_owned());
                }
                "upstream_tls_ca" => {
                    if value.is_empty() {
                        return Err(ConfigError::new(format!(
                            "line {line_no}: upstream_tls_ca must not be empty"
                        )));
                    }
                    upstream_tls_ca = Some(resolve_path(base_dir, Path::new(value)));
                }
                "upstream_timeout_ms" => {
                    upstream_timeout_ms = value.parse::<u64>().map_err(|_| {
                        ConfigError::new(format!("line {line_no}: invalid timeout '{value}'"))
                    })?;
                    if upstream_timeout_ms == 0 || upstream_timeout_ms > 30_000 {
                        return Err(ConfigError::new(format!(
                            "line {line_no}: upstream_timeout_ms must be between 1 and 30000"
                        )));
                    }
                }
                "upstream_retries" => {
                    upstream_retries = value.parse::<u8>().map_err(|_| {
                        ConfigError::new(format!("line {line_no}: invalid retry count '{value}'"))
                    })?;
                }
                "block_mode" => {
                    block_mode = match value.to_ascii_lowercase().as_str() {
                        "nxdomain" => BlockResponseMode::NxDomain,
                        "refused" => BlockResponseMode::Refused,
                        "unspecified_ip" => BlockResponseMode::UnspecifiedIp,
                        _ => {
                            return Err(ConfigError::new(format!(
                                "line {line_no}: block_mode must be nxdomain, refused, or unspecified_ip"
                            )));
                        }
                    };
                }
                "db_path" => {
                    if value.is_empty() {
                        return Err(ConfigError::new(format!(
                            "line {line_no}: db_path must not be empty"
                        )));
                    }
                    db_path = Some(resolve_path(base_dir, Path::new(value)));
                }
                "state_dir" => {
                    if value.is_empty() {
                        return Err(ConfigError::new(format!(
                            "line {line_no}: state_dir must not be empty"
                        )));
                    }
                    state_dir = Some(resolve_path(base_dir, Path::new(value)));
                }
                "cache_max_entries" => {
                    cache_max_entries = value.parse::<usize>().map_err(|_| {
                        ConfigError::new(format!(
                            "line {line_no}: invalid cache_max_entries '{value}'"
                        ))
                    })?;
                }
                "cache_max_ttl_secs" => {
                    cache_max_ttl_secs = value.parse::<u64>().map_err(|_| {
                        ConfigError::new(format!(
                            "line {line_no}: invalid cache_max_ttl_secs '{value}'"
                        ))
                    })?;
                }
                "outage_policy" => {
                    let lower = value.to_ascii_lowercase();
                    match lower.as_str() {
                        "recover" | "fail_open" | "auto_restore" => {
                            outage_policy = "recover".to_owned();
                        }
                        "strict" | "fail_closed" | "keep_filtering" => {
                            outage_policy = "strict".to_owned();
                        }
                        _ => {
                            return Err(ConfigError::new(format!(
                                "line {line_no}: outage_policy must be 'recover' or 'strict'"
                            )));
                        }
                    }
                }
                unknown => {
                    return Err(ConfigError::new(format!(
                        "line {line_no}: unknown setting '{unknown}'"
                    )));
                }
            }
        }

        if let Some(addr) = web_listen {
            if !addr.ip().is_loopback() {
                if !web_allow_lan {
                    return Err(ConfigError::new(format!(
                        "refusing non-loopback web_listen {addr} without web_allow_lan = true"
                    )));
                }
                if web_tls_cert.is_none() || web_tls_key.is_none() {
                    return Err(ConfigError::new(format!(
                        "refusing non-loopback web_listen {addr} without both web_tls_cert and web_tls_key"
                    )));
                }
            }
        }
        if dot_listen.is_some() && (web_tls_cert.is_none() || web_tls_key.is_none()) {
            return Err(ConfigError::new(
                "dot_listen requires both web_tls_cert and web_tls_key to be configured",
            ));
        }
        if upstream_tls_server_name.is_some() != upstream_tls_ca.is_some() {
            return Err(ConfigError::new(
                "upstream_tls_server_name and upstream_tls_ca must both be set for DNS-over-TLS",
            ));
        }
        let cfg = Self {
            listen,
            allow_lan,
            allow_privileged_port,
            allowed_clients,
            web_listen,
            web_allow_lan,
            web_tls_cert,
            web_tls_key,
            dot_listen,
            upstreams,
            upstream_tls_server_name,
            upstream_tls_ca,
            upstream_timeout_ms,
            upstream_retries,
            block_mode,
            db_path: db_path.unwrap_or_else(|| base_dir.join("kaaval.db")),
            state_dir: state_dir.unwrap_or_else(|| base_dir.join("state")),
            cache_max_entries,
            cache_max_ttl_secs,
            outage_policy,
        };
        cfg.to_dns_config()
            .validate()
            .map_err(|err| ConfigError::new(err.to_string()))?;
        Ok(cfg)
    }

    /// Convert to [`DnsConfig`].
    pub fn to_dns_config(&self) -> DnsConfig {
        DnsConfig {
            bind_addr: self.listen,
            allow_lan: self.allow_lan,
            allow_privileged_port: self.allow_privileged_port,
            allowed_clients: self.allowed_clients.clone(),
            upstream: UpstreamConfig {
                servers: self.upstreams.clone(),
                timeout: Duration::from_millis(self.upstream_timeout_ms),
                max_retries: self.upstream_retries,
                retry_backoff: Duration::from_millis(50),
                tls: match (&self.upstream_tls_server_name, &self.upstream_tls_ca) {
                    (Some(name), Some(ca)) => Some(UpstreamTlsConfig {
                        server_name: name.clone(),
                        ca_cert_path: ca.clone(),
                    }),
                    _ => None,
                },
            },
            block_mode: self.block_mode,
            block_dns_rebinding: true,
            per_client_qps_limit: 120,
            enable_0x20_randomization: false,
            cache_max_entries: self.cache_max_entries,
            cache_max_ttl: Duration::from_secs(self.cache_max_ttl_secs),
            max_in_flight: 128,
        }
    }

    /// Local Unix socket path used by `status`, `reload`, and `stop`.
    pub fn control_socket_path(&self) -> PathBuf {
        self.state_dir.join("control.sock")
    }
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Some(true),
        "false" | "no" | "0" => Some(false),
        _ => None,
    }
}

fn resolve_path(base_dir: &Path, candidate: &Path) -> PathBuf {
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        base_dir.join(candidate)
    }
}

/// Configuration loading or validation error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigError(String);

impl ConfigError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// Pure permission and ownership check for config files (NK-1039).
#[cfg_attr(not(unix), allow(dead_code))]
pub fn validate_config_mode_and_owner(
    path_display: &str,
    mode: u32,
    file_uid: u32,
    running_as_root: bool,
    allow_user_config: bool,
) -> Result<(), ConfigError> {
    if (mode & 0o002) != 0 {
        return Err(ConfigError::new(format!(
            "refusing world-writable config '{path_display}' (mode {:04o}); run chmod 600",
            mode & 0o7777
        )));
    }
    if running_as_root {
        if (mode & 0o020) != 0 {
            return Err(ConfigError::new(format!(
                "refusing group-writable config '{path_display}' while running as root (mode {:04o}); run chmod 600",
                mode & 0o7777
            )));
        }
        if file_uid != 0 && !allow_user_config {
            return Err(ConfigError::new(format!(
                "refusing config '{path_display}' owned by uid {file_uid} while running as root; move it to a root-owned directory or set KAAVAL_ALLOW_USER_CONFIG=1 during migration"
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn current_process_is_root() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let mut parts = rest.split_whitespace();
                    let _real = parts.next();
                    if let Some(eff) = parts.next() {
                        return eff == "0";
                    }
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|s| s.trim() == "0")
    }
}

#[cfg(unix)]
fn validate_config_permissions(path: &Path) -> Result<(), ConfigError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::metadata(path).map_err(|err| {
        ConfigError::new(format!("failed to read config '{}': {err}", path.display()))
    })?;
    let mode = meta.permissions().mode();
    let uid = meta.uid();
    let running_as_root = current_process_is_root();
    let allow_user_config = std::env::var("KAAVAL_ALLOW_USER_CONFIG")
        .ok()
        .is_some_and(|v| v.trim() == "1");
    validate_config_mode_and_owner(
        &path.display().to_string(),
        mode,
        uid,
        running_as_root,
        allow_user_config,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_config_mode_and_ownership() {
        // Non-root developer config with 0600 is allowed.
        assert!(validate_config_mode_and_owner("kaaval.conf", 0o600, 501, false, false).is_ok());
        // World-writable is always rejected.
        assert!(validate_config_mode_and_owner("kaaval.conf", 0o666, 501, false, true).is_err());
        assert!(validate_config_mode_and_owner("kaaval.conf", 0o602, 0, true, true).is_err());
        // Root-owned 0600 is allowed when running as root.
        assert!(validate_config_mode_and_owner("kaaval.conf", 0o600, 0, true, false).is_ok());
        // Group-writable is rejected when running as root.
        assert!(validate_config_mode_and_owner("kaaval.conf", 0o620, 0, true, true).is_err());
        // Non-root-owned config as root requires explicit migration override.
        assert!(validate_config_mode_and_owner("kaaval.conf", 0o600, 501, true, false).is_err());
        assert!(validate_config_mode_and_owner("kaaval.conf", 0o600, 501, true, true).is_ok());
    }
}
