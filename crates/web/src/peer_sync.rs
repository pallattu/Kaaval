//! Live encrypted TLS-pinned peer-to-peer policy synchronization (`NK-303`, `NK-304`, `NK-808`, `NK-913`, `NK-923`, `NK-924`).
//!
//! Uses only the Rust standard library and already-approved workspace crates (`rustls`, `tokio-rustls`,
//! `kaaval-signatures`). Refuses plaintext `http://`, pins the primary host's leaf DER SHA-256
//! fingerprint in constant time, reads bearer credentials from callers/env (never CLI argv),
//! validates all incoming rules before mutating SQLite, and refuses policy revision downgrades.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use kaaval_core::{Action, DomainPattern, ProfileId, Rule, RuleId, RuleScope};
use kaaval_storage::Store;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::https_feed::parse_https_url;
use crate::{apply_runtime_policy_state, constant_time_eq, load_runtime_policy_state, WebState};

pub const LAST_PEER_SYNC_REV_SETTING: &str = "last_peer_sync_revision_v1";
pub const LAST_PEER_SYNC_UNIX_SETTING: &str = "last_peer_sync_unix_v1";
const MAX_PEER_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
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
            return Err("Peer response exceeded 4 MiB limit.".to_owned());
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

fn parse_json_string(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)? + needle.len();
    let rest = raw[idx..].trim_start().strip_prefix(':')?.trim_start();
    let inner = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?);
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

fn parse_json_u64(raw: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)? + needle.len();
    let rest = raw[idx..].trim_start().strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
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

    Ok(RemotePeerSnapshot {
        schema_version,
        node_id,
        revision,
        default_action,
        rules,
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

/// Validate all remote rules before mutating SQLite, enforcing monotonic revisions.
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
    if snapshot.revision == last_synced && last_synced > 0 {
        return Ok(PeerSyncOutcome {
            primary_node_id: snapshot.node_id.clone(),
            applied_revision: snapshot.revision,
            rule_count: snapshot.rules.len(),
            updated: false,
        });
    }

    let mut validated = Vec::with_capacity(snapshot.rules.len());
    let mut incoming_ids = BTreeSet::new();
    for r in &snapshot.rules {
        let id = RuleId::new(&r.id).ok_or_else(|| format!("Invalid rule id '{}'.", r.id))?;
        let pattern = DomainPattern::parse(&r.pattern)
            .map_err(|e| format!("Invalid rule pattern '{}': {e}", r.pattern))?;
        let action = match r.action.as_str() {
            "allow" => Action::Allow,
            "block" => Action::Block,
            other => return Err(format!("Invalid rule action '{other}'.")),
        };
        let scope = if r.scope == "household" {
            RuleScope::Household
        } else {
            RuleScope::Profile(
                ProfileId::new(&r.scope)
                    .ok_or_else(|| format!("Invalid profile scope '{}'.", r.scope))?,
            )
        };
        incoming_ids.insert(id.clone());
        validated.push(Rule {
            id,
            scope,
            pattern,
            action,
            note: Some(format!("synced from {}", snapshot.node_id)),
        });
    }

    let existing_rules = store
        .load_active_snapshot()
        .map_err(|e| format!("Failed loading local policy snapshot: {e}"))?
        .rules()
        .to_vec();
    for existing in existing_rules {
        if !incoming_ids.contains(&existing.id) {
            store
                .delete_rule(&existing.id)
                .map_err(|e| format!("Failed removing stale rule '{}': {e}", existing.id))?;
        }
    }
    for rule in validated {
        store
            .upsert_rule(rule)
            .map_err(|e| format!("Failed saving synced rule: {e}"))?;
    }
    store
        .set_setting(LAST_PEER_SYNC_REV_SETTING, &snapshot.revision.to_string())
        .map_err(|e| format!("Failed recording sync revision: {e}"))?;
    store
        .set_setting(LAST_PEER_SYNC_UNIX_SETTING, &now_unix.to_string())
        .map_err(|e| format!("Failed recording sync timestamp: {e}"))?;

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
        let primary_router = build_router(Arc::clone(&primary_state));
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
        assert!(out1.updated);
        assert_eq!(out1.rule_count, 1);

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
        assert_eq!(out2.rule_count, 2);

        primary_srv2.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
