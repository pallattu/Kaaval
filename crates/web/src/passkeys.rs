//! Passkey / WebAuthn foundation (ADR 0005): origin eligibility, single-use challenges,
//! and SQLite-backed credential storage with revocation.
//!
//! Full cryptographic COSE/ES256 assertion verification is staged separately so
//! `Cargo.lock` remains unchanged until a WebAuthn verifier is enabled.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::constant_time_eq;

pub const PASSKEYS_SETTING: &str = "passkeys_v1";
pub const CHALLENGE_TTL_SECS: i64 = 120;

/// Stored metadata and public key for a registered WebAuthn passkey.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredPasskey {
    pub credential_id: String,
    pub label: String,
    pub rp_id: String,
    pub public_key_b64: String,
    pub sign_count: u32,
    pub created_unix: i64,
}

/// Strip an optional `:port` suffix from an HTTP `Host` header value while
/// preserving bracketed IPv6 literals.
pub fn strip_host_port(host_header: &str) -> String {
    let trimmed = host_header.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((addr, _)) = rest.split_once(']') {
            return addr.to_ascii_lowercase();
        }
        return rest.to_ascii_lowercase();
    }
    match trimmed.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.chars().all(|c| c.is_ascii_digit()) => {
            host.to_ascii_lowercase()
        }
        _ => trimmed.to_ascii_lowercase(),
    }
}

/// True when `host` is eligible to act as a WebAuthn RP ID in modern browsers.
///
/// Browsers reject raw IPv4/IPv6 literals as RP IDs; only `localhost` or a DNS
/// hostname (over trusted HTTPS) is allowed.
pub fn is_passkey_rp_host_eligible(host: &str) -> bool {
    let h = strip_host_port(host);
    if h.is_empty() {
        return false;
    }
    if h == "localhost" {
        return true;
    }
    if h.parse::<IpAddr>().is_ok() {
        return false;
    }
    h.contains('.') && !h.contains(' ')
}

/// Bounded in-memory store for single-use, expiring WebAuthn challenges.
#[derive(Clone, Debug, Default)]
pub struct PasskeyChallengeStore {
    pending: BTreeMap<String, i64>,
}

impl PasskeyChallengeStore {
    pub fn issue(&mut self, challenge: String, now_unix: i64) {
        self.pending.retain(|_, &mut exp| exp > now_unix);
        self.pending
            .insert(challenge, now_unix.saturating_add(CHALLENGE_TTL_SECS));
    }

    pub fn consume(&mut self, supplied: &str, now_unix: i64) -> bool {
        self.pending.retain(|_, &mut exp| exp > now_unix);
        let matched_key = self
            .pending
            .keys()
            .find(|k| constant_time_eq(k.as_bytes(), supplied.as_bytes()))
            .cloned();
        if let Some(key) = matched_key {
            self.pending.remove(&key);
            return true;
        }
        false
    }
}

fn escape_tab(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn unescape_tab(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(o) => {
                    out.push('\\');
                    out.push(o);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn serialize_passkeys(keys: &[StoredPasskey]) -> String {
    let mut out = String::new();
    for k in keys {
        let fields = [
            escape_tab(&k.credential_id),
            escape_tab(&k.label),
            escape_tab(&k.rp_id),
            escape_tab(&k.public_key_b64),
            k.sign_count.to_string(),
            k.created_unix.to_string(),
        ];
        out.push_str(&fields.join("\t"));
        out.push('\n');
    }
    out
}

pub fn deserialize_passkeys(raw: &str) -> Vec<StoredPasskey> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() != 6 {
            continue;
        }
        let (Ok(sign_count), Ok(created_unix)) = (parts[4].parse::<u32>(), parts[5].parse::<i64>())
        else {
            continue;
        };
        out.push(StoredPasskey {
            credential_id: unescape_tab(parts[0]),
            label: unescape_tab(parts[1]),
            rp_id: unescape_tab(parts[2]),
            public_key_b64: unescape_tab(parts[3]),
            sign_count,
            created_unix,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_rp_host_eligibility_and_rejects_raw_ips() {
        assert!(is_passkey_rp_host_eligible("localhost"));
        assert!(is_passkey_rp_host_eligible("localhost:8080"));
        assert!(is_passkey_rp_host_eligible("netkaaval.home"));
        assert!(is_passkey_rp_host_eligible("netkaaval.home:443"));
        assert!(is_passkey_rp_host_eligible("netkaaval.local"));
        assert!(!is_passkey_rp_host_eligible("127.0.0.1"));
        assert!(!is_passkey_rp_host_eligible("127.0.0.1:8080"));
        assert!(!is_passkey_rp_host_eligible("192.168.68.51"));
        assert!(!is_passkey_rp_host_eligible("192.168.68.51:443"));
        assert!(!is_passkey_rp_host_eligible("[::1]"));
        assert!(!is_passkey_rp_host_eligible("[::1]:8080"));
        assert!(!is_passkey_rp_host_eligible(""));
    }

    #[test]
    fn challenge_store_is_single_use_and_expiring() {
        let mut store = PasskeyChallengeStore::default();
        store.issue("chal-abc".to_owned(), 1_000);
        assert!(!store.consume("wrong", 1_050));
        assert!(store.consume("chal-abc", 1_050));
        assert!(!store.consume("chal-abc", 1_050));

        store.issue("chal-exp".to_owned(), 2_000);
        assert!(!store.consume("chal-exp", 2_120));
    }

    #[test]
    fn round_trips_passkey_records() {
        let keys = vec![StoredPasskey {
            credential_id: "cred-123".to_owned(),
            label: "Parent iPhone".to_owned(),
            rp_id: "netkaaval.home".to_owned(),
            public_key_b64: "MFkwEwYHKoZIzj0CAQ==".to_owned(),
            sign_count: 7,
            created_unix: 1_700_000_000,
        }];
        let enc = serialize_passkeys(&keys);
        assert_eq!(deserialize_passkeys(&enc), keys);
    }
}
