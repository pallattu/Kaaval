//! Live encrypted TLS-pinned peer-to-peer policy synchronization (`NK-303`, `NK-304`, `NK-808`, `NK-913`, `NK-923`, `NK-924`).
//!
//! Uses only the Rust standard library and already-approved workspace crates (`rustls`, `tokio-rustls`,
//! `kaaval-signatures`). Refuses plaintext `http://`, pins the primary host's leaf DER SHA-256
//! fingerprint in constant time, reads bearer credentials from callers/env (never CLI argv),
//! validates all incoming rules before mutating SQLite, and refuses policy revision downgrades.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kaaval_core::{Action, DomainPattern, ProfileId, Rule, RuleId, RuleScope};
use kaaval_devices::{DeviceId, MacAddr};
use kaaval_policy::ProfilePolicy;
use kaaval_scheduler::{DaySet, ScheduleRule, TimeWindow};
use kaaval_storage::{HouseholdTables, Store, StoredDevice, StoredServiceGroup};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::https_feed::parse_https_url;
use crate::security_store::{escape_field, unescape_field};
use crate::{apply_runtime_policy_state, constant_time_eq, load_runtime_policy_state, WebState};

pub const LAST_PEER_SYNC_REV_SETTING: &str = "last_peer_sync_revision_v1";
pub const LAST_PEER_SYNC_UNIX_SETTING: &str = "last_peer_sync_unix_v1";
pub const LAST_PEER_SYNC_SECURITY_HASH_SETTING: &str = "last_peer_sync_security_hash_v1";
/// Fits every curated pack at once; each feed is capped at 8 MiB when downloaded.
const MAX_PEER_RESPONSE_BYTES: usize = 48 * 1024 * 1024;
const PEER_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSyncConfig {
    pub primary_url: String,
    pub pinned_fingerprint_hex: String,
    pub bearer_token: String,
    pub device_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePeerRule {
    pub id: String,
    pub pattern: String,
    pub action: String,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePeerSnapshot {
    pub schema_version: u64,
    pub node_id: String,
    pub revision: u64,
    pub default_action: String,
    pub rules: Vec<RemotePeerRule>,
    /// Household profiles as `<id>\t<allow|block>` lines. Absent from older primaries.
    pub profiles_tsv: Option<String>,
    /// Other mirrored household settings by field name. Empty from older primaries.
    pub household: BTreeMap<&'static str, String>,
    pub lists_tsv: Option<String>,
    pub security_exceptions_tsv: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSyncOutcome {
    pub primary_node_id: String,
    pub applied_revision: u64,
    pub rule_count: usize,
    pub updated: bool,
}

#[derive(Debug)]
struct PinnedFingerprintVerifier {
    expected_fp_hex: String,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let actual = kaaval_signatures::sha256_hex(end_entity.as_ref());
        if constant_time_eq(actual.as_bytes(), self.expected_fp_hex.as_bytes()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(CertificateError::BadSignature))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn normalize_fingerprint(raw: &str) -> Result<String, String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if cleaned.len() != 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("TLS fingerprint must be 64 hexadecimal SHA-256 characters.".to_owned());
    }
    Ok(cleaned)
}

fn pct_encode_form(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

async fn pinned_https_request(
    url: &str,
    pinned_fp_hex: &str,
    method: &str,
    bearer_token: &str,
    form_body: Option<&str>,
) -> Result<(u16, String), String> {
    let fp = normalize_fingerprint(pinned_fp_hex)?;
    if bearer_token.trim().is_empty() {
        return Err("Peer bearer token must not be empty.".to_owned());
    }
    let parsed = parse_https_url(url)?;
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let verifier = Arc::new(PinnedFingerprintVerifier {
        expected_fp_hex: fp,
        algorithms: provider.signature_verification_algorithms,
    });
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name = ServerName::try_from(parsed.host.clone())
        .map_err(|_| format!("Invalid TLS server name '{}'.", parsed.host))?;

    let addr = format!("{}:{}", parsed.host, parsed.port);
    let tcp = timeout(PEER_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| format!("Timed out connecting to primary peer {addr}"))?
        .map_err(|e| format!("Failed connecting to primary peer {addr}: {e}"))?;
    let mut tls = timeout(PEER_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "Timed out during pinned TLS handshake with primary peer.".to_owned())?
        .map_err(|e| format!("Pinned TLS verification failed: {e}"))?;

    let host_header = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n",
        parsed.path,
        bearer_token.trim()
    );
    if let Some(body) = form_body {
        req.push_str(&format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
    } else {
        req.push_str("\r\n");
    }

    timeout(PEER_TIMEOUT, tls.write_all(req.as_bytes()))
        .await
        .map_err(|_| "Timed out sending peer request.".to_owned())?
        .map_err(|e| format!("Failed sending peer request: {e}"))?;
    timeout(PEER_TIMEOUT, tls.flush())
        .await
        .map_err(|_| "Timed out flushing peer request.".to_owned())?
        .map_err(|e| format!("Failed flushing peer request: {e}"))?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = timeout(PEER_TIMEOUT, tls.read(&mut buf))
            .await
            .map_err(|_| "Timed out reading peer response.".to_owned())?
            .map_err(|e| format!("Failed reading peer response: {e}"))?;
        if n == 0 {
            break;
        }
        if raw.len() + n > MAX_PEER_RESPONSE_BYTES {
            return Err("Peer response exceeded 48 MiB limit.".to_owned());
        }
        raw.extend_from_slice(&buf[..n]);
    }
    let text =
        String::from_utf8(raw).map_err(|_| "Peer response was not valid UTF-8.".to_owned())?;
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return Err("Malformed HTTP response from peer.".to_owned());
    };
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "Missing HTTP status code from peer.".to_owned())?;
    Ok((status, body.to_owned()))
}

fn decode_json_string_at(raw: &str) -> Option<(String, usize)> {
    let inner = raw.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = inner.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, 1 + idx + 1)),
            '\\' => match chars.next()?.1 {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?.1);
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

fn parse_json_string(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)? + needle.len();
    let rest = raw[idx..].trim_start().strip_prefix(':')?.trim_start();
    decode_json_string_at(rest).map(|(val, _)| val)
}

/// Extract a string value strictly from a top-level JSON object key, tracking
/// brace/bracket nesting and string escaping so nested fields cannot spoof keys.
fn parse_top_level_json_string(raw: &str, key: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= bytes.len() || bytes[pos] != b'{' {
        return None;
    }
    pos += 1;
    let mut obj_depth = 1usize;
    let mut arr_depth = 0usize;

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        match bytes[pos] {
            b'"' => {
                let (decoded, consumed) = decode_json_string_at(&raw[pos..])?;
                pos += consumed;
                if obj_depth == 1 && arr_depth == 0 {
                    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    if pos < bytes.len() && bytes[pos] == b':' {
                        pos += 1;
                        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                            pos += 1;
                        }
                        if decoded == key {
                            return decode_json_string_at(&raw[pos..]).map(|(val, _)| val);
                        }
                    }
                }
            }
            b'{' => {
                obj_depth += 1;
                pos += 1;
            }
            b'}' => {
                obj_depth -= 1;
                pos += 1;
                if obj_depth == 0 {
                    break;
                }
            }
            b'[' => {
                arr_depth += 1;
                pos += 1;
            }
            b']' => {
                arr_depth = arr_depth.saturating_sub(1);
                pos += 1;
            }
            _ => {
                pos += 1;
            }
        }
    }
    None
}

fn parse_json_u64(raw: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)? + needle.len();
    let rest = raw[idx..].trim_start().strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn parse_peer_action(raw: &str) -> Option<Action> {
    match raw {
        "allow" => Some(Action::Allow),
        "block" => Some(Action::Block),
        _ => None,
    }
}

pub(crate) fn serialize_peer_profiles(profiles: &[ProfilePolicy]) -> String {
    profiles
        .iter()
        .map(|p| {
            let action = match p.default_action {
                Action::Allow => "allow",
                Action::Block => "block",
            };
            format!("{}\t{action}\n", p.id)
        })
        .collect()
}

const GROUPS_FIELD: &str = "service_groups_tsv";
const SCHEDULES_FIELD: &str = "schedules_tsv";
const DEVICES_FIELD: &str = "devices_tsv";
const UNKNOWN_POLICY_FIELD: &str = "unknown_device_policy";
const TIME_ZONE_FIELD: &str = "time_zone";
const HOUSEHOLD_FIELDS: [&str; 8] = [
    GROUPS_FIELD,
    SCHEDULES_FIELD,
    DEVICES_FIELD,
    UNKNOWN_POLICY_FIELD,
    "safe_search",
    "local_rewrites",
    "utc_offset",
    TIME_ZONE_FIELD,
];

/// Snapshot fields that map directly to one stored setting.
const SETTING_FIELDS: [(&str, &str); 5] = [
    (
        UNKNOWN_POLICY_FIELD,
        crate::routes_v2::UNKNOWN_DEVICE_POLICY_SETTING,
    ),
    ("safe_search", crate::routes_v2::SAFE_SEARCH_SETTING),
    ("local_rewrites", crate::routes_v2::LOCAL_REWRITES_SETTING),
    ("utc_offset", crate::routes_v2::UTC_OFFSET_SETTING),
    (TIME_ZONE_FIELD, crate::routes_v2::TIME_ZONE_SETTING),
];

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Block => "block",
    }
}

/// Build the household part of a peer snapshot as `"key":"value",` pairs.
pub(crate) fn household_json_fields(
    store: &Store,
    include_devices: bool,
    escape: fn(&str) -> String,
) -> Result<String, String> {
    use std::fmt::Write as _;
    let mut fields: Vec<(&str, String)> = Vec::new();
    let mut groups = String::new();
    for g in store.load_service_groups().map_err(|e| e.to_string())? {
        let profile = match &g.scope {
            RuleScope::Household => "",
            RuleScope::Profile(id) => id.as_str(),
        };
        let _ = writeln!(
            groups,
            "{profile}\t{}\t{}",
            g.group_id,
            action_name(g.action)
        );
    }
    fields.push((GROUPS_FIELD, groups));
    let mut schedules = String::new();
    for s in store.load_schedules().map_err(|e| e.to_string())? {
        let days = match s.window.days {
            DaySet::Weekdays => "weekdays",
            DaySet::Weekends => "weekends",
            DaySet::Daily | DaySet::Custom(_) => "daily",
        };
        let _ = writeln!(
            schedules,
            "{}\t{}\t{}\t{days}\t{}\t{}",
            escape_field(&s.id),
            s.profile_id,
            action_name(s.action),
            s.window.start_minute,
            s.window.end_minute
        );
    }
    fields.push((SCHEDULES_FIELD, schedules));
    if include_devices {
        let mut devices = String::new();
        for d in store.load_devices().map_err(|e| e.to_string())? {
            let _ = writeln!(
                devices,
                "{}\t{}\t{}\t{}\t{}",
                d.id,
                escape_field(&d.display_name),
                d.profile_id.as_ref().map_or("", ProfileId::as_str),
                d.mac.map(|m| m.to_string()).unwrap_or_default(),
                d.ip
            );
        }
        fields.push((DEVICES_FIELD, devices));
    }
    for (field, setting) in SETTING_FIELDS {
        // Blocking unknown devices is only safe together with the list of known ones.
        if field == UNKNOWN_POLICY_FIELD && !include_devices {
            continue;
        }
        let value = store
            .get_setting(setting)
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        fields.push((field, value));
    }
    Ok(fields
        .iter()
        .map(|(key, value)| format!("\"{key}\":\"{}\",", escape(value)))
        .collect())
}

/// Parse mirrored tables strictly: one bad row rejects the whole snapshot.
fn parse_household_tables(
    household: &BTreeMap<&'static str, String>,
) -> Result<HouseholdTables, String> {
    fn rows<T>(
        raw: Option<&String>,
        field: &str,
        parse: impl Fn(&[&str]) -> Option<T>,
    ) -> Result<Option<Vec<T>>, String> {
        raw.map(|text| {
            text.lines()
                .map(|line| parse(&line.split('\t').collect::<Vec<_>>()))
                .collect::<Option<Vec<T>>>()
                .ok_or_else(|| format!("Malformed {field} payload in peer snapshot."))
        })
        .transpose()
    }
    fn optional<T>(raw: &str, parse: impl Fn(&str) -> Option<T>) -> Option<Option<T>> {
        if raw.is_empty() {
            Some(None)
        } else {
            parse(raw).map(Some)
        }
    }
    Ok(HouseholdTables {
        service_groups: rows(household.get(GROUPS_FIELD), GROUPS_FIELD, |cols| {
            let [profile, group, action] = cols else {
                return None;
            };
            Some(StoredServiceGroup {
                scope: optional(profile, |p| ProfileId::new(p))?
                    .map_or(RuleScope::Household, RuleScope::Profile),
                group_id: (*group).to_owned(),
                action: parse_peer_action(action)?,
            })
        })?,
        schedules: rows(household.get(SCHEDULES_FIELD), SCHEDULES_FIELD, |cols| {
            let [id, profile, action, days, start, end] = cols else {
                return None;
            };
            let days = match *days {
                "daily" => DaySet::Daily,
                "weekdays" => DaySet::Weekdays,
                "weekends" => DaySet::Weekends,
                _ => return None,
            };
            let (start, end) = (start.parse::<u16>().ok()?, end.parse::<u16>().ok()?);
            if start >= 1_440 || end >= 1_440 {
                return None;
            }
            Some(ScheduleRule {
                id: unescape_field(id),
                profile_id: ProfileId::new(*profile)?,
                action: parse_peer_action(action)?,
                window: TimeWindow::new(
                    days,
                    (start / 60) as u8,
                    (start % 60) as u8,
                    (end / 60) as u8,
                    (end % 60) as u8,
                )?,
            })
        })?,
        devices: rows(household.get(DEVICES_FIELD), DEVICES_FIELD, |cols| {
            let [id, name, profile, mac, ip] = cols else {
                return None;
            };
            Some(StoredDevice {
                id: DeviceId::new(*id)?,
                display_name: unescape_field(name),
                profile_id: optional(profile, |p| ProfileId::new(p))?,
                mac: optional(mac, MacAddr::parse)?,
                ip: ip.parse().ok()?,
            })
        })?,
    })
}

fn parse_peer_profiles(raw: &str) -> Result<Vec<ProfilePolicy>, String> {
    raw.lines()
        .map(|line| {
            line.split_once('\t')
                .and_then(|(id, action)| {
                    Some(ProfilePolicy {
                        id: ProfileId::new(id)?,
                        default_action: parse_peer_action(action)?,
                    })
                })
                .ok_or_else(|| "Malformed profiles_tsv payload in peer snapshot.".to_owned())
        })
        .collect()
}

/// Parse the JSON payload returned by `GET /api/peer/snapshot`.
pub fn parse_peer_snapshot_json(raw: &str) -> Result<RemotePeerSnapshot, String> {
    let schema_version = parse_json_u64(raw, "schema_version")
        .ok_or_else(|| "Snapshot missing schema_version.".to_owned())?;
    if schema_version != 1 {
        return Err(format!(
            "Unsupported peer snapshot schema version {schema_version}."
        ));
    }
    let node_id =
        parse_json_string(raw, "node_id").ok_or_else(|| "Snapshot missing node_id.".to_owned())?;
    let revision =
        parse_json_u64(raw, "revision").ok_or_else(|| "Snapshot missing revision.".to_owned())?;
    let default_action = parse_json_string(raw, "default_action")
        .ok_or_else(|| "Snapshot missing default_action.".to_owned())?;

    let rules_start = raw
        .find("\"rules\"")
        .and_then(|i| raw[i..].find('[').map(|j| i + j + 1))
        .ok_or_else(|| "Snapshot missing rules array.".to_owned())?;
    let mut rules = Vec::new();
    let mut pos = rules_start;
    let bytes = raw.as_bytes();
    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] == b']' {
            break;
        }
        if bytes[pos] == b',' {
            pos += 1;
            continue;
        }
        if bytes[pos] != b'{' {
            return Err("Malformed rule object in peer snapshot.".to_owned());
        }
        let obj_start = pos;
        let mut depth = 0usize;
        let mut in_str = false;
        let mut esc = false;
        let mut obj_end = None;
        while pos < bytes.len() {
            let b = bytes[pos];
            pos += 1;
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else if b == b'"' {
                in_str = true;
            } else if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    obj_end = Some(pos);
                    break;
                }
            }
        }
        let Some(end) = obj_end else {
            return Err("Unterminated rule object in peer snapshot.".to_owned());
        };
        let obj = &raw[obj_start..end];
        let id = parse_json_string(obj, "id").ok_or_else(|| "Rule missing id.".to_owned())?;
        let pattern =
            parse_json_string(obj, "pattern").ok_or_else(|| "Rule missing pattern.".to_owned())?;
        let action =
            parse_json_string(obj, "action").ok_or_else(|| "Rule missing action.".to_owned())?;
        let scope =
            parse_json_string(obj, "scope").ok_or_else(|| "Rule missing scope.".to_owned())?;
        rules.push(RemotePeerRule {
            id,
            pattern,
            action,
            scope,
        });
    }

    let profiles_tsv = parse_top_level_json_string(raw, "profiles_tsv");
    let household = HOUSEHOLD_FIELDS
        .iter()
        .filter_map(|key| Some((*key, parse_top_level_json_string(raw, key)?)))
        .collect();
    let lists_tsv = parse_top_level_json_string(raw, "lists_tsv");
    let security_exceptions_tsv = parse_top_level_json_string(raw, "security_exceptions_tsv");

    Ok(RemotePeerSnapshot {
        schema_version,
        node_id,
        revision,
        default_action,
        rules,
        profiles_tsv,
        household,
        lists_tsv,
        security_exceptions_tsv,
    })
}

pub async fn fetch_peer_snapshot_pinned(
    cfg: &PeerSyncConfig,
) -> Result<RemotePeerSnapshot, String> {
    let base = cfg.primary_url.trim().trim_end_matches('/');
    let url = format!("{base}/api/peer/snapshot");
    let (status, body) = pinned_https_request(
        &url,
        &cfg.pinned_fingerprint_hex,
        "GET",
        &cfg.bearer_token,
        None,
    )
    .await?;
    if status != 200 {
        return Err(format!(
            "Primary snapshot request failed (HTTP {status}): {body}"
        ));
    }
    parse_peer_snapshot_json(&body)
}

pub async fn post_peer_checkin_pinned(
    cfg: &PeerSyncConfig,
    applied_revision: u64,
) -> Result<(), String> {
    let base = cfg.primary_url.trim().trim_end_matches('/');
    let url = format!("{base}/api/peer/checkin");
    let form = format!(
        "device_id={}&applied_revision={applied_revision}",
        pct_encode_form(&cfg.device_id)
    );
    let (status, body) = pinned_https_request(
        &url,
        &cfg.pinned_fingerprint_hex,
        "POST",
        &cfg.bearer_token,
        Some(&form),
    )
    .await?;
    if status != 200 {
        return Err(format!("Peer check-in failed (HTTP {status}): {body}"));
    }
    Ok(())
}

/// Validate the whole snapshot, then apply it in one transaction, enforcing monotonic revisions.
pub fn apply_remote_snapshot_to_store(
    store: &mut Store,
    snapshot: &RemotePeerSnapshot,
    now_unix: i64,
) -> Result<PeerSyncOutcome, String> {
    if snapshot.schema_version != 1 {
        return Err(format!(
            "Unsupported snapshot schema_version {}.",
            snapshot.schema_version
        ));
    }
    let last_synced = store
        .get_setting(LAST_PEER_SYNC_REV_SETTING)
        .ok()
        .flatten()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    if snapshot.revision < last_synced {
        return Err(format!(
            "Refusing policy revision downgrade from {last_synced} to {}.",
            snapshot.revision
        ));
    }
    let default_action = parse_peer_action(&snapshot.default_action)
        .ok_or_else(|| format!("Invalid default action '{}'.", snapshot.default_action))?;
    let remote_profiles = snapshot
        .profiles_tsv
        .as_deref()
        .map(parse_peer_profiles)
        .transpose()?;
    let tables = parse_household_tables(&snapshot.household)?;
    let security_digest = if snapshot.lists_tsv.is_some()
        || snapshot.security_exceptions_tsv.is_some()
        || !snapshot.household.is_empty()
    {
        let lists_part = snapshot.lists_tsv.as_deref().unwrap_or("");
        let exc_part = snapshot.security_exceptions_tsv.as_deref().unwrap_or("");
        let mut digest_input = Vec::with_capacity(lists_part.len() + exc_part.len() + 1);
        digest_input.extend_from_slice(lists_part.as_bytes());
        digest_input.push(0);
        digest_input.extend_from_slice(exc_part.as_bytes());
        // These settings do not raise the policy revision, so the digest must cover them.
        for (key, value) in &snapshot.household {
            digest_input.extend_from_slice(format!("\0{key}\0{value}").as_bytes());
        }
        Some(kaaval_signatures::sha256_hex(&digest_input))
    } else {
        None
    };
    let last_security_hash = store
        .get_setting(LAST_PEER_SYNC_SECURITY_HASH_SETTING)
        .ok()
        .flatten();
    if snapshot.revision == last_synced && last_synced > 0 {
        let security_unchanged = match &security_digest {
            None => true,
            Some(digest) => last_security_hash.as_deref() == Some(digest.as_str()),
        };
        // Backups synced by older versions may hold this revision without its default action.
        let default_unchanged = store
            .load_active_snapshot()
            .map_err(|e| format!("Failed loading local policy snapshot: {e}"))?
            .household_default()
            == default_action;
        if security_unchanged && default_unchanged {
            return Ok(PeerSyncOutcome {
                primary_node_id: snapshot.node_id.clone(),
                applied_revision: snapshot.revision,
                rule_count: snapshot.rules.len(),
                updated: false,
            });
        }
    }

    if let Some(ref raw_lists) = snapshot.lists_tsv {
        if !raw_lists.trim().is_empty()
            && crate::security_store::deserialize_lists(raw_lists).is_empty()
        {
            return Err("Malformed lists_tsv payload in peer snapshot.".to_owned());
        }
    }
    if let Some(ref raw_exc) = snapshot.security_exceptions_tsv {
        if !raw_exc.trim().is_empty()
            && crate::security_store::deserialize_security_exceptions(raw_exc).is_empty()
        {
            return Err("Malformed security_exceptions_tsv payload in peer snapshot.".to_owned());
        }
    }

    let mut validated = Vec::with_capacity(snapshot.rules.len());
    for r in &snapshot.rules {
        let id = RuleId::new(&r.id).ok_or_else(|| format!("Invalid rule id '{}'.", r.id))?;
        let pattern = DomainPattern::parse(&r.pattern)
            .map_err(|e| format!("Invalid rule pattern '{}': {e}", r.pattern))?;
        let action = parse_peer_action(&r.action)
            .ok_or_else(|| format!("Invalid rule action '{}'.", r.action))?;
        let scope = if r.scope == "household" {
            RuleScope::Household
        } else {
            RuleScope::Profile(
                ProfileId::new(&r.scope)
                    .ok_or_else(|| format!("Invalid profile scope '{}'.", r.scope))?,
            )
        };
        validated.push(Rule {
            id,
            scope,
            pattern,
            action,
            note: Some(format!("synced from {}", snapshot.node_id)),
        });
    }

    // Keep profiles that exist only here: devices on this host may be assigned to them.
    let mut profiles: BTreeMap<ProfileId, ProfilePolicy> = store
        .load_profiles()
        .map_err(|e| format!("Failed loading local profiles: {e}"))?
        .into_iter()
        .map(|p| (p.id.clone(), p))
        .collect();
    for profile in remote_profiles.into_iter().flatten() {
        profiles.insert(profile.id.clone(), profile);
    }
    if snapshot.profiles_tsv.is_none() {
        // Older primaries send profile rules without the profiles they refer to.
        for rule in &validated {
            if let RuleScope::Profile(id) = &rule.scope {
                profiles.entry(id.clone()).or_insert_with(|| ProfilePolicy {
                    id: id.clone(),
                    default_action,
                });
            }
        }
    }

    let revision = snapshot.revision.to_string();
    let synced_at = now_unix.to_string();
    let mut settings: Vec<(&str, &str)> = vec![
        (LAST_PEER_SYNC_REV_SETTING, &revision),
        (LAST_PEER_SYNC_UNIX_SETTING, &synced_at),
    ];
    if let Some(raw_lists) = &snapshot.lists_tsv {
        settings.push((crate::security_store::IMPORTED_LISTS_SETTING, raw_lists));
    }
    if let Some(raw_exc) = &snapshot.security_exceptions_tsv {
        settings.push((crate::security_store::SECURITY_EXCEPTIONS_SETTING, raw_exc));
    }
    if let Some(digest) = &security_digest {
        settings.push((LAST_PEER_SYNC_SECURITY_HASH_SETTING, digest));
    }
    for (field, setting) in SETTING_FIELDS {
        if let Some(value) = snapshot.household.get(field) {
            settings.push((setting, value));
        } else if field == TIME_ZONE_FIELD && snapshot.household.contains_key("utc_offset") {
            // An older primary sends only its offset, which a zone stored here would override.
            settings.push((setting, ""));
        }
    }
    // One transaction: a rejected snapshot leaves the last working policy untouched.
    store
        .commit_synced_snapshot(
            default_action,
            profiles.into_values().collect(),
            validated,
            &settings,
            &tables,
        )
        .map_err(|e| format!("Failed applying synced policy: {e}"))?;

    Ok(PeerSyncOutcome {
        primary_node_id: snapshot.node_id.clone(),
        applied_revision: snapshot.revision,
        rule_count: snapshot.rules.len(),
        updated: true,
    })
}

/// Pull a snapshot from the primary node over pinned TLS, apply atomically, reload DNS if attached,
/// and check in with the primary enrollment registry.
pub async fn sync_from_primary_once(
    state: &WebState,
    cfg: &PeerSyncConfig,
) -> Result<PeerSyncOutcome, String> {
    let snapshot = fetch_peer_snapshot_pinned(cfg).await?;
    let now_unix = state.wall_clock.unix_secs();
    let outcome = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "Store lock poisoned.".to_owned())?;
        apply_remote_snapshot_to_store(&mut store, &snapshot, now_unix)?
    };
    if outcome.updated {
        state.reload_lists_from_store();
        if let Some(ref handle) = state.dns_handle {
            let lists_snapshot = state.lists.lock().ok().map(|m| m.clone());
            let runtime = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "Store lock poisoned.".to_owned())?;
                load_runtime_policy_state(&store, lists_snapshot.as_ref())?
            };
            apply_runtime_policy_state(runtime, handle, state.profile_resolver.as_deref());
        }
    }
    post_peer_checkin_pinned(cfg, outcome.applied_revision).await?;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, tls, DEFAULT_SESSION_TTL};

    // Synthetic loopback test certificate (CN=127.0.0.1, SAN=IP:127.0.0.1) and EC P-256 key.
    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBbDCCAROgAwIBAgIUJHdT4j+TuzIfTAPyWBtpNFKcyOEwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MTIyMzA0MTkzNloXDTM2MTIyMDA0
MTkzNlowFDESMBAGA1UEAwwJMTI3LjAuMC4xMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEd5qkD0/7ACXFVm13N2Iox7c1Qd5U2CvrYbOTlBNogXCgwnLf/G2BnYjH
eEKIIlRhuCzG/liMaqpczFeQFQTDnqNDMEEwHQYDVR0OBBYEFJPfYxl55EnjOzxZ
fbg2dVa8SAfnMA8GA1UdEwEB/wQFMAMBAf8wDwYDVR0RBAgwBocEfwAAATAKBggq
hkjOPQQDAgNHADBEAiAIsrKuqihAbXSLZxAlIq+Ygz0L8QhUkYvNsN3zBk5MBAIg
EH4rNZozckObSFXJz5Peb0XMP4GsVLY/j/K5NQam1/M=
-----END CERTIFICATE-----
";
    const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgo3unnCXy39Py8HCq
YxseCBvbip7CiR/q8qqxrMHT1mChRANCAAR3mqQPT/sAJcVWbXc3YijHtzVB3lTY
K+ths5OUE2iBcKDCct/8bYGdiMd4QogiVGG4LMb+WIxqqlzMV5AVBMOe
-----END PRIVATE KEY-----
";

    #[tokio::test]
    async fn pinned_tls_peer_sync_rejects_wrong_pin_syncs_and_survives_primary_outage() {
        let dir = std::env::temp_dir().join(format!(
            "kaaval-peer-sync-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, TEST_CERT_PEM).unwrap();
        std::fs::write(&key_path, TEST_KEY_PEM).unwrap();
        let fp = tls::cert_sha256_fingerprint(&cert_path).unwrap();

        let peer_token = "synthetic-peer-bearer-token-1234";
        let primary_store = Store::open(&dir.join("primary.db")).unwrap();
        let primary_state = Arc::new(
            WebState::new(primary_store, DEFAULT_SESSION_TTL, true)
                .with_peer_token(Some(peer_token.to_owned())),
        );
        {
            let mut store = primary_state.store.lock().unwrap();
            store
                .upsert_rule(Rule {
                    id: RuleId::new("synced-1").unwrap(),
                    scope: RuleScope::Household,
                    pattern: DomainPattern::parse("synced-block.example").unwrap(),
                    action: Action::Block,
                    note: None,
                })
                .unwrap();
            let kids = ProfileId::new("kids").unwrap();
            store
                .upsert_profile(ProfilePolicy {
                    id: kids.clone(),
                    default_action: Action::Allow,
                })
                .unwrap();
            store
                .upsert_rule(Rule {
                    id: RuleId::new("synced-kids").unwrap(),
                    scope: RuleScope::Profile(kids),
                    pattern: DomainPattern::parse("kids-block.example").unwrap(),
                    action: Action::Block,
                    note: None,
                })
                .unwrap();
        }
        // Pre-enroll backup peer so /api/peer/checkin updates its applied revision.
        {
            let mut reg = crate::peer_api::load_enrollment_registry(&primary_state);
            let now = primary_state.wall_clock.unix_secs().max(0) as u64;
            let invite = "BACKUP-CODE-1234";
            reg.issue_token(
                invite,
                kaaval_cluster::enrollment::EnrolledRole::BackupDnsPeer,
                now + 300,
            );
            reg.enroll(invite, "backup-pi-1", "0.0.4", now).unwrap();
            crate::peer_api::save_enrollment_registry(&primary_state, &reg);
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // NK-1122: the TLS listener must record the client address for DoH and sign-in limits.
        let clients = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&clients);
        let primary_router =
            build_router(Arc::clone(&primary_state)).layer(axum::middleware::from_fn(
                move |client: crate::client::ClientAddr,
                      req: axum::extract::Request,
                      next: axum::middleware::Next| {
                    seen.lock().unwrap().push(client.0);
                    next.run(req)
                },
            ));
        let cert_c = cert_path.clone();
        let key_c = key_path.clone();
        let primary_srv = tokio::spawn(async move {
            let _ = tls::serve_tls_listener(listener, primary_router, &cert_c, &key_c).await;
        });

        let backup_db = dir.join("backup.db");
        let backup_store = Store::open(&backup_db).unwrap();
        let backup_state = WebState::new(backup_store, DEFAULT_SESSION_TTL, false);

        // 1. Mismatched fingerprint fails handshake and leaves backup store empty.
        let bad_cfg = PeerSyncConfig {
            primary_url: format!("https://{addr}"),
            pinned_fingerprint_hex: "0".repeat(64),
            bearer_token: peer_token.to_owned(),
            device_id: "backup-pi-1".to_owned(),
        };
        assert!(sync_from_primary_once(&backup_state, &bad_cfg)
            .await
            .is_err());
        assert_eq!(
            backup_state
                .store
                .lock()
                .unwrap()
                .load_active_snapshot()
                .unwrap()
                .rules()
                .len(),
            0
        );

        // 2. Valid pinned TLS sync pulls rules and checks in with primary.
        let good_cfg = PeerSyncConfig {
            primary_url: format!("https://{addr}"),
            pinned_fingerprint_hex: fp,
            bearer_token: peer_token.to_owned(),
            device_id: "backup-pi-1".to_owned(),
        };
        let out1 = sync_from_primary_once(&backup_state, &good_cfg)
            .await
            .expect("pinned sync succeeds");
        {
            let clients = clients.lock().unwrap();
            let is_client = |c: &Option<std::net::SocketAddr>| {
                c.is_some_and(|c| c.ip().is_loopback() && c.port() != 0 && c != addr)
            };
            assert!(
                !clients.is_empty() && clients.iter().all(is_client),
                "{clients:?}"
            );
        }
        assert!(out1.updated);
        assert_eq!(out1.rule_count, 2);

        // Verify primary enrollment registry recorded the backup peer's synced revision.
        {
            let reg = crate::peer_api::load_enrollment_registry(&primary_state);
            let dev = reg
                .devices()
                .find(|d| d.device_id == "backup-pi-1")
                .unwrap();
            assert_eq!(dev.applied_revision, out1.applied_revision);
        }

        // 3. Simulate primary outage and backup restart: last-known-good rules persist.
        primary_srv.abort();
        drop(backup_state);
        {
            let reopened = Store::open(&backup_db).unwrap();
            let snap = reopened.load_active_snapshot().unwrap();
            assert_eq!(
                snap.evaluate(
                    None,
                    &kaaval_core::DomainName::parse("synced-block.example").unwrap()
                )
                .action,
                Action::Block
            );
            assert_eq!(
                snap.evaluate(
                    None,
                    &kaaval_core::DomainName::parse("unrelated.example").unwrap()
                )
                .action,
                Action::Allow
            );
        }

        // 4. Primary returns with a newer revision; backup catches up monotonically.
        {
            let mut store = primary_state.store.lock().unwrap();
            store
                .upsert_rule(Rule {
                    id: RuleId::new("synced-2").unwrap(),
                    scope: RuleScope::Household,
                    pattern: DomainPattern::parse("synced-block-2.example").unwrap(),
                    action: Action::Block,
                    note: None,
                })
                .unwrap();
        }
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let primary_srv2 = tokio::spawn(async move {
            let _ = tls::serve_tls_listener(
                listener2,
                build_router(Arc::clone(&primary_state)),
                &cert_path,
                &key_path,
            )
            .await;
        });
        let backup_state2 =
            WebState::new(Store::open(&backup_db).unwrap(), DEFAULT_SESSION_TTL, false);
        let cfg2 = PeerSyncConfig {
            primary_url: format!("https://{addr2}"),
            ..good_cfg
        };
        let out2 = sync_from_primary_once(&backup_state2, &cfg2)
            .await
            .expect("catch-up sync succeeds");
        assert!(out2.updated);
        assert!(out2.applied_revision > out1.applied_revision);
        assert_eq!(out2.rule_count, 3);

        primary_srv2.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn snapshot_with(revision: u64, rules: &[(&str, &str, &str)]) -> RemotePeerSnapshot {
        RemotePeerSnapshot {
            schema_version: 1,
            node_id: "primary".to_owned(),
            revision,
            default_action: "allow".to_owned(),
            rules: rules
                .iter()
                .map(|(id, pattern, scope)| RemotePeerRule {
                    id: (*id).to_owned(),
                    pattern: (*pattern).to_owned(),
                    action: "block".to_owned(),
                    scope: (*scope).to_owned(),
                })
                .collect(),
            profiles_tsv: Some(String::new()),
            household: BTreeMap::new(),
            lists_tsv: None,
            security_exceptions_tsv: None,
        }
    }

    fn rule_ids(store: &Store) -> Vec<String> {
        store
            .load_active_snapshot()
            .unwrap()
            .rules()
            .iter()
            .map(|r| r.id.to_string())
            .collect()
    }

    #[test]
    fn sync_applies_profiles_profile_rules_and_default_action() {
        let mut store = Store::open_in_memory().unwrap();
        let local_only = ProfilePolicy {
            id: ProfileId::new("local-only").unwrap(),
            default_action: Action::Allow,
        };
        store.upsert_profile(local_only.clone()).unwrap();

        let mut snap = snapshot_with(5, &[("kid", "kid.example", "kids")]);
        snap.default_action = "block".to_owned();
        snap.profiles_tsv = Some("kids\tblock\n".to_owned());
        apply_remote_snapshot_to_store(&mut store, &snap, 1).unwrap();

        let active = store.load_active_snapshot().unwrap();
        assert_eq!(active.household_default(), Action::Block);
        assert_eq!(rule_ids(&store), ["kid"]);
        let profiles = store.load_profiles().unwrap();
        assert!(profiles.contains(&local_only));
        assert!(profiles.contains(&ProfilePolicy {
            id: ProfileId::new("kids").unwrap(),
            default_action: Action::Block,
        }));

        // The same revision is a no-op unless the local default action has drifted.
        assert!(
            !apply_remote_snapshot_to_store(&mut store, &snap, 2)
                .unwrap()
                .updated
        );
        let rules = active.rules().to_vec();
        store
            .commit_snapshot(Action::Allow, profiles, rules)
            .unwrap();
        assert!(
            apply_remote_snapshot_to_store(&mut store, &snap, 3)
                .unwrap()
                .updated
        );
    }

    #[test]
    fn sync_mirrors_household_settings_and_notices_changes_without_a_new_revision() {
        let mut primary = Store::open_in_memory().unwrap();
        let kids = ProfileId::new("kids").unwrap();
        primary
            .upsert_profile(ProfilePolicy {
                id: kids.clone(),
                default_action: Action::Allow,
            })
            .unwrap();
        primary
            .set_service_group(
                &RuleScope::Profile(kids.clone()),
                "youtube",
                Some(Action::Block),
            )
            .unwrap();
        primary
            .upsert_schedule(&ScheduleRule {
                id: "bedtime".to_owned(),
                profile_id: kids.clone(),
                action: Action::Block,
                window: TimeWindow::new(DaySet::Weekdays, 21, 30, 6, 15).unwrap(),
            })
            .unwrap();
        primary
            .upsert_device(&StoredDevice {
                id: DeviceId::new("tablet").unwrap(),
                display_name: "Tab\tlet \"A\"".to_owned(),
                profile_id: Some(kids.clone()),
                mac: MacAddr::parse("00:11:22:33:44:55"),
                ip: "192.0.2.10".parse().unwrap(),
            })
            .unwrap();
        for (setting, value) in [
            (crate::routes_v2::SAFE_SEARCH_SETTING, "kids"),
            (crate::routes_v2::UNKNOWN_DEVICE_POLICY_SETTING, "block_all"),
            (crate::routes_v2::UTC_OFFSET_SETTING, "-18000"),
            (crate::routes_v2::TIME_ZONE_SETTING, "America/New_York"),
        ] {
            primary.set_setting(setting, value).unwrap();
        }
        let fetch = |store: &Store, include_devices: bool| {
            let fields =
                household_json_fields(store, include_devices, crate::peer_api::json_escape)
                    .unwrap();
            parse_peer_snapshot_json(&format!(
                "{{\"schema_version\":1,\"node_id\":\"p\",\"revision\":5,\"default_action\":\"allow\",\"rules\":[],{fields}\"profiles_tsv\":\"kids\\tallow\\n\"}}"
            ))
            .unwrap()
        };

        let mut backup = Store::open_in_memory().unwrap();
        apply_remote_snapshot_to_store(&mut backup, &fetch(&primary, true), 1).unwrap();
        assert_eq!(
            backup.load_devices().unwrap(),
            primary.load_devices().unwrap()
        );
        assert_eq!(
            backup.load_schedules().unwrap(),
            primary.load_schedules().unwrap()
        );
        assert_eq!(
            backup.load_service_groups().unwrap(),
            primary.load_service_groups().unwrap()
        );
        for setting in SETTING_FIELDS.map(|(_, setting)| setting) {
            assert_eq!(
                backup.get_setting(setting).unwrap().unwrap_or_default(),
                primary.get_setting(setting).unwrap().unwrap_or_default()
            );
        }

        // Same revision: unchanged settings are a no-op and a removed schedule is not.
        let again = fetch(&primary, true);
        assert!(
            !apply_remote_snapshot_to_store(&mut backup, &again, 2)
                .unwrap()
                .updated
        );
        primary.delete_schedule("bedtime").unwrap();
        let changed = fetch(&primary, true);
        assert!(
            apply_remote_snapshot_to_store(&mut backup, &changed, 3)
                .unwrap()
                .updated
        );
        assert!(backup.load_schedules().unwrap().is_empty());

        // A console gets no device details, and a bad row changes nothing.
        let console = fetch(&primary, false);
        assert!(!console.household.contains_key(DEVICES_FIELD));
        assert!(!console.household.contains_key(UNKNOWN_POLICY_FIELD));
        let mut bad = fetch(&primary, true);
        bad.revision = 6;
        bad.household.insert(
            DEVICES_FIELD,
            "tablet\tT\tkids\tnot-a-mac\t192.0.2.10\n".into(),
        );
        assert!(apply_remote_snapshot_to_store(&mut backup, &bad, 4).is_err());
        assert_eq!(backup.load_devices().unwrap().len(), 1);
    }

    #[test]
    fn rejected_sync_keeps_the_last_working_policy() {
        let mut store = Store::open_in_memory().unwrap();
        let good = snapshot_with(5, &[("old", "old.example", "household")]);
        apply_remote_snapshot_to_store(&mut store, &good, 1).unwrap();

        let unknown_profile = snapshot_with(
            6,
            &[
                ("new", "new.example", "household"),
                ("kid", "kid.example", "kids"),
            ],
        );
        let duplicate = snapshot_with(
            6,
            &[
                ("a", "same.example", "household"),
                ("b", "same.example", "household"),
            ],
        );
        let mut bad_profiles = snapshot_with(6, &[]);
        bad_profiles.profiles_tsv = Some("kids\tmaybe\n".to_owned());
        for bad in [unknown_profile, duplicate, bad_profiles] {
            assert!(apply_remote_snapshot_to_store(&mut store, &bad, 2).is_err());
            assert_eq!(rule_ids(&store), ["old"]);
            assert_eq!(
                store
                    .get_setting(LAST_PEER_SYNC_REV_SETTING)
                    .unwrap()
                    .as_deref(),
                Some("5")
            );
        }
    }

    #[test]
    fn older_primary_without_profiles_still_syncs_profile_rules() {
        let mut store = Store::open_in_memory().unwrap();
        let mut snap = snapshot_with(5, &[("kid", "kid.example", "kids")]);
        snap.profiles_tsv = None;
        apply_remote_snapshot_to_store(&mut store, &snap, 1).unwrap();
        assert_eq!(rule_ids(&store), ["kid"]);
        assert_eq!(store.load_profiles().unwrap().len(), 1);
    }

    struct ManualWallClock(std::sync::atomic::AtomicI64);

    impl kaaval_dns::WallClock for ManualWallClock {
        fn unix_secs(&self) -> i64 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    fn encode_a_query_wire(id: u16, domain: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in domain.trim_end_matches('.').split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
        out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
        out
    }

    fn build_a_response_wire(query: &[u8], ipv4: [u8; 4]) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        let mut pos = 12usize;
        while pos < query.len() && query[pos] != 0 {
            let len = query[pos] as usize;
            pos = pos.checked_add(1 + len)?;
        }
        let qend = pos.checked_add(5)?;
        if qend > query.len() {
            return None;
        }
        let mut resp = Vec::with_capacity(qend + 16);
        resp.extend_from_slice(&query[0..2]); // tx id
        resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        resp.extend_from_slice(&query[12..qend]); // question
        resp.extend_from_slice(&[0xC0, 0x0C]); // pointer to qname
        resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        resp.extend_from_slice(&ipv4);
        Some(resp)
    }

    #[tokio::test]
    async fn peer_sync_propagates_threat_lists_and_expiring_exceptions_across_outage() {
        use kaaval_dns::{DnsServer, SystemClock};
        use kaaval_policy::lists::{ListCategory, ListMetadata, ManagedList, ValidatedList};
        use kaaval_policy::security::SecurityException;
        use kaaval_policy::PolicySnapshot;

        let dir = std::env::temp_dir().join(format!(
            "kaaval-peer-sec-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, TEST_CERT_PEM).unwrap();
        std::fs::write(&key_path, TEST_KEY_PEM).unwrap();
        let fp = tls::cert_sha256_fingerprint(&cert_path).unwrap();

        let base_ts: i64 = 1_800_000_000;
        let wall = Arc::new(ManualWallClock(std::sync::atomic::AtomicI64::new(
            base_ts + 60,
        )));

        // Legacy snapshot JSON without lists_tsv/security_exceptions_tsv stays compatible,
        // and malformed non-empty lists_tsv is rejected before touching SQLite.
        let legacy_json = r#"{"schema_version":1,"node_id":"old-node","revision":3,"default_action":"allow","rules":[]}"#;
        let parsed_legacy = parse_peer_snapshot_json(legacy_json).expect("legacy parses");
        assert!(parsed_legacy.lists_tsv.is_none());
        assert!(parsed_legacy.security_exceptions_tsv.is_none());

        let bad_lists_snap = RemotePeerSnapshot {
            schema_version: 1,
            node_id: "primary".to_owned(),
            revision: 4,
            default_action: "allow".to_owned(),
            rules: Vec::new(),
            profiles_tsv: None,
            household: BTreeMap::new(),
            lists_tsv: Some("corrupted-not-tsv".to_owned()),
            security_exceptions_tsv: Some(String::new()),
        };
        let mut scratch_store = Store::open(&dir.join("scratch.db")).unwrap();
        assert!(
            apply_remote_snapshot_to_store(&mut scratch_store, &bad_lists_snap, base_ts).is_err()
        );

        // Top-level key extractor must ignore spoofed nested keys inside rule fields.
        let spoof_json = r#"{"schema_version":1,"node_id":"p","revision":1,"default_action":"allow","rules":[{"id":"r1","pattern":"ok.example","action":"allow","scope":"household"}],"lists_tsv":"real-val"}"#;
        assert_eq!(
            parse_top_level_json_string(spoof_json, "lists_tsv").as_deref(),
            Some("real-val")
        );
        let spoof_nested = r#"{"schema_version":1,"node_id":"p","revision":1,"default_action":"allow","rules":[{"id":"\"lists_tsv\":\"fake\"","pattern":"ok.example","action":"allow","scope":"household"}]}"#;
        assert_eq!(parse_top_level_json_string(spoof_nested, "lists_tsv"), None);

        // Configure primary with a threat list (threat.example, botnet.example) and an exception
        // for threat.example expiring at base_ts + 300, plus a private activity entry.
        let peer_token = "synthetic-sec-peer-token-5678";
        let primary_store = Store::open(&dir.join("primary.db")).unwrap();
        let mut activity_store =
            kaaval_storage::ActivityStore::open(&dir.join("activity.db")).unwrap();
        activity_store
            .record_batch(
                &[kaaval_storage::StoredActivityEntry {
                    node_id: "primary".to_owned(),
                    timestamp_unix: base_ts,
                    client_ip: "192.0.2.15".to_owned(),
                    profile_id: None,
                    domain: "private-lookup.example".to_owned(),
                    action: "allow".to_owned(),
                    reason: "Allowed".to_owned(),
                }],
                base_ts + 60,
                86_400,
                1000,
            )
            .unwrap();
        let primary_state = Arc::new(
            WebState::new(primary_store, DEFAULT_SESSION_TTL, true)
                .with_activity_store(activity_store)
                .with_peer_token(Some(peer_token.to_owned()))
                .with_wall_clock(wall.clone()),
        );
        let meta_v1 = ListMetadata {
            id: "sec-main".to_owned(),
            category: ListCategory::Malware,
            version: 1,
            updated_at_unix: base_ts as u64,
            max_age_secs: 86_400,
            license: "CC0-1.0".to_owned(),
            source_name: "synthetic".to_owned(),
        };
        let mut lists_v1 = std::collections::BTreeMap::new();
        lists_v1.insert(
            "sec-main".to_owned(),
            ManagedList::from_parts(
                Some(
                    ValidatedList::parse(meta_v1, "threat.example\nbotnet.example\n", []).unwrap(),
                ),
                None,
            ),
        );
        let exc_v1 = vec![SecurityException {
            domain: kaaval_core::DomainName::parse("threat.example").unwrap(),
            scope: RuleScope::Household,
            reason: "Temporary review".to_owned(),
            expires_at_unix: base_ts + 300,
        }];
        {
            let mut store = primary_state.store.lock().unwrap();
            store
                .set_setting(
                    crate::security_store::IMPORTED_LISTS_SETTING,
                    &crate::security_store::serialize_lists(&lists_v1),
                )
                .unwrap();
            store
                .set_setting(
                    crate::security_store::SECURITY_EXCEPTIONS_SETTING,
                    &crate::security_store::serialize_security_exceptions(&exc_v1),
                )
                .unwrap();
        }
        {
            let mut reg = crate::peer_api::load_enrollment_registry(&primary_state);
            let now = wall.0.load(std::sync::atomic::Ordering::SeqCst) as u64;
            reg.issue_token(
                "SEC-BACKUP-1",
                kaaval_cluster::enrollment::EnrolledRole::BackupDnsPeer,
                now + 300,
            );
            reg.enroll("SEC-BACKUP-1", "backup-sec-1", "0.0.4", now)
                .unwrap();
            crate::peer_api::save_enrollment_registry(&primary_state, &reg);
        }

        // Start fake loopback upstream returning NOERROR A 192.0.2.99.
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = upstream.recv_from(&mut buf).await {
                if let Some(resp) = build_a_response_wire(&buf[..len], [192, 0, 2, 99]) {
                    let _ = upstream.send_to(&resp, peer).await;
                }
            }
        });

        // Start backup DNS server using the injectable wall clock.
        let resolver = Arc::new(kaaval_dns::DynamicProfileResolver::new(
            kaaval_devices::DeviceRegistry::new(
                kaaval_devices::UnknownDevicePolicy::UseHouseholdDefault,
            ),
        ));
        let dns_cfg = kaaval_dns::DnsConfig::loopback(0, vec![upstream_addr]);
        let dns_srv = DnsServer::bind_with_clocks(
            dns_cfg,
            PolicySnapshot::allow_all(),
            resolver.clone(),
            Arc::new(SystemClock),
            wall.clone(),
        )
        .await
        .unwrap();
        let dns_handle = dns_srv.handle();
        let dns_addr = dns_handle.local_addr();
        let dns_task = tokio::spawn(async move { dns_srv.serve().await });

        let backup_state = WebState::with_dependencies(
            Store::open(&dir.join("backup.db")).unwrap(),
            DEFAULT_SESSION_TTL,
            false,
            Arc::new(SystemClock),
            Some(dns_handle),
        )
        .with_profile_resolver(resolver)
        .with_wall_clock(wall.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cert_c = cert_path.clone();
        let key_c = key_path.clone();
        let primary_state_c = Arc::clone(&primary_state);
        let primary_srv = tokio::spawn(async move {
            let _ =
                tls::serve_tls_listener(listener, build_router(primary_state_c), &cert_c, &key_c)
                    .await;
        });

        // Confirm snapshot includes threat list & exception, never private activity.
        let raw_snap = pinned_https_request(
            &format!("https://{addr}/api/peer/snapshot"),
            &fp,
            "GET",
            peer_token,
            None,
        )
        .await
        .unwrap();
        assert_eq!(raw_snap.0, 200);
        assert!(raw_snap.1.contains("botnet.example"));
        assert!(raw_snap.1.contains("threat.example"));
        assert!(!raw_snap.1.contains("private-lookup.example"));

        let cfg = PeerSyncConfig {
            primary_url: format!("https://{addr}"),
            pinned_fingerprint_hex: fp.clone(),
            bearer_token: peer_token.to_owned(),
            device_id: "backup-sec-1".to_owned(),
        };
        let out1 = sync_from_primary_once(&backup_state, &cfg).await.unwrap();
        assert!(out1.updated);

        let query_rcode = |domain: &'static str, id: u16| async move {
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let wire = encode_a_query_wire(id, domain);
            client.send_to(&wire, dns_addr).await.unwrap();
            let mut buf = [0u8; 512];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n >= 4);
            buf[3] & 0x0F // RCODE: 0 = NOERROR, 3 = NXDOMAIN
        };

        // At base_ts + 60: threat.example allowed via synced exception; botnet.example blocked.
        assert_eq!(query_rcode("threat.example", 1).await, 0);
        assert_eq!(query_rcode("botnet.example", 2).await, 3);

        // Disconnect primary and advance clock past expiry (base_ts + 600).
        primary_srv.abort();
        wall.0
            .store(base_ts + 600, std::sync::atomic::Ordering::SeqCst);
        // Without contacting primary, backup re-blocks threat.example automatically!
        assert_eq!(query_rcode("threat.example", 3).await, 3);

        // Primary publishes v2 threat list (adding phish-v2.example) without adding a policy rule.
        let meta_v2 = ListMetadata {
            id: "sec-main".to_owned(),
            category: ListCategory::Phishing,
            version: 2,
            updated_at_unix: (base_ts + 600) as u64,
            max_age_secs: 86_400,
            license: "CC0-1.0".to_owned(),
            source_name: "synthetic".to_owned(),
        };
        let mut lists_v2 = std::collections::BTreeMap::new();
        lists_v2.insert(
            "sec-main".to_owned(),
            ManagedList::from_parts(
                Some(
                    ValidatedList::parse(
                        meta_v2,
                        "threat.example\nbotnet.example\nphish-v2.example\n",
                        [],
                    )
                    .unwrap(),
                ),
                None,
            ),
        );
        {
            let mut store = primary_state.store.lock().unwrap();
            store
                .set_setting(
                    crate::security_store::IMPORTED_LISTS_SETTING,
                    &crate::security_store::serialize_lists(&lists_v2),
                )
                .unwrap();
            store
                .set_setting(crate::security_store::SECURITY_EXCEPTIONS_SETTING, "")
                .unwrap();
        }
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let primary_srv2 = tokio::spawn(async move {
            let _ = tls::serve_tls_listener(
                listener2,
                build_router(Arc::clone(&primary_state)),
                &cert_path,
                &key_path,
            )
            .await;
        });
        let cfg2 = PeerSyncConfig {
            primary_url: format!("https://{addr2}"),
            ..cfg
        };
        let out2 = sync_from_primary_once(&backup_state, &cfg2).await.unwrap();
        assert!(out2.updated);
        assert_eq!(query_rcode("phish-v2.example", 4).await, 3);

        primary_srv2.abort();
        backup_state.dns_handle.as_ref().unwrap().shutdown();
        let _ = dns_task.await;
        up_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
