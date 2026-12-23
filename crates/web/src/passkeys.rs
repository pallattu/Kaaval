//! Passkey / WebAuthn support (ADR 0005, NK-1041): origin eligibility, single-use challenges,
//! SQLite-backed credential storage with revocation, and ES256 assertion verification via `ring`.

use std::collections::BTreeMap;
use std::net::IpAddr;

use ring::digest::{digest, SHA256};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};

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

/// Decoded WebAuthn assertion payload presented by a browser during sign-in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebAuthnAssertion {
    pub credential_id: String,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature_der: Vec<u8>,
}

/// Specific reason a WebAuthn ES256 assertion was rejected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PasskeyVerifyError {
    CredentialNotFound,
    ChallengeInvalid,
    RpIdMismatch,
    OriginMismatch,
    TypeMismatch,
    UserPresenceRequired,
    InvalidPublicKey,
    InvalidAuthenticatorData,
    SignatureInvalid,
    SignCountRollback,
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

/// Decode standard Base64 or URL-safe Base64url (with or without `=` padding).
fn decode_base64_any(raw: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = raw.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    let mut vals = Vec::with_capacity(cleaned.len());
    for &b in &cleaned {
        if b == b'=' {
            break;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i < vals.len() {
        let a = vals[i];
        let b = vals[i + 1];
        out.push((a << 2) | (b >> 4));
        if i + 2 < vals.len() {
            let c = vals[i + 2];
            out.push((b << 4) | (c >> 2));
            if i + 3 < vals.len() {
                let d = vals[i + 3];
                out.push((c << 6) | d);
            }
        }
        i += 4;
    }
    Some(out)
}

/// Extract an uncompressed 65-byte SEC1 P-256 point (`0x04 || X || Y`) from either
/// a raw 65-byte encoding or a standard 91-byte P-256 SubjectPublicKeyInfo DER blob.
fn decode_p256_public_key(b64: &str) -> Result<Vec<u8>, PasskeyVerifyError> {
    const P256_SPKI_PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let bytes = decode_base64_any(b64).ok_or(PasskeyVerifyError::InvalidPublicKey)?;
    if bytes.len() == 65 && bytes[0] == 0x04 {
        return Ok(bytes);
    }
    if bytes.len() == 91 && bytes.starts_with(P256_SPKI_PREFIX) && bytes[26] == 0x04 {
        return Ok(bytes[26..].to_vec());
    }
    Err(PasskeyVerifyError::InvalidPublicKey)
}

/// Minimal exact string-field lookup for WebAuthn `clientDataJSON` without extra JSON crates.
fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut rest = json;
    while let Some(pos) = rest.find(&needle) {
        let after_key = rest[pos + needle.len()..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            let val_start = after_colon.trim_start();
            if let Some(content) = val_start.strip_prefix('"') {
                let mut out = String::new();
                let mut chars = content.chars();
                while let Some(ch) = chars.next() {
                    if ch == '"' {
                        return Some(out);
                    }
                    if ch == '\\' {
                        let esc = chars.next()?;
                        match esc {
                            '"' | '\\' | '/' => out.push(esc),
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            _ => return None,
                        }
                    } else {
                        out.push(ch);
                    }
                }
                return None;
            }
        }
        rest = &rest[pos + needle.len()..];
    }
    None
}

/// Verify a WebAuthn ES256 (`ECDSA_P256_SHA256_ASN1`) assertion and advance `sign_count`.
pub fn verify_es256_assertion(
    passkey: &mut StoredPasskey,
    assertion: &WebAuthnAssertion,
    expected_challenge_b64url: &str,
    expected_origin: &str,
) -> Result<u32, PasskeyVerifyError> {
    if assertion.credential_id != passkey.credential_id {
        return Err(PasskeyVerifyError::CredentialNotFound);
    }
    if assertion.authenticator_data.len() < 37 {
        return Err(PasskeyVerifyError::InvalidAuthenticatorData);
    }

    // Verify rpIdHash matches SHA-256(rp_id).
    let expected_rp_hash = digest(&SHA256, passkey.rp_id.as_bytes());
    if !constant_time_eq(
        &assertion.authenticator_data[..32],
        expected_rp_hash.as_ref(),
    ) {
        return Err(PasskeyVerifyError::RpIdMismatch);
    }

    // Verify User Present (UP) flag bit 0.
    if (assertion.authenticator_data[32] & 0x01) == 0 {
        return Err(PasskeyVerifyError::UserPresenceRequired);
    }

    let sign_count = u32::from_be_bytes([
        assertion.authenticator_data[33],
        assertion.authenticator_data[34],
        assertion.authenticator_data[35],
        assertion.authenticator_data[36],
    ]);

    let client_data = std::str::from_utf8(&assertion.client_data_json)
        .map_err(|_| PasskeyVerifyError::TypeMismatch)?;
    if extract_json_string_field(client_data, "type").as_deref() != Some("webauthn.get") {
        return Err(PasskeyVerifyError::TypeMismatch);
    }
    let Some(supplied_challenge) = extract_json_string_field(client_data, "challenge") else {
        return Err(PasskeyVerifyError::ChallengeInvalid);
    };
    if !constant_time_eq(
        supplied_challenge.as_bytes(),
        expected_challenge_b64url.as_bytes(),
    ) {
        return Err(PasskeyVerifyError::ChallengeInvalid);
    }
    if extract_json_string_field(client_data, "origin").as_deref() != Some(expected_origin) {
        return Err(PasskeyVerifyError::OriginMismatch);
    }

    let pub_key_sec1 = decode_p256_public_key(&passkey.public_key_b64)?;
    let client_data_hash = digest(&SHA256, &assertion.client_data_json);
    let mut signed_data = Vec::with_capacity(assertion.authenticator_data.len() + 32);
    signed_data.extend_from_slice(&assertion.authenticator_data);
    signed_data.extend_from_slice(client_data_hash.as_ref());

    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &pub_key_sec1)
        .verify(&signed_data, &assertion.signature_der)
        .map_err(|_| PasskeyVerifyError::SignatureInvalid)?;

    // Reject non-increasing signature counters (cloned authenticator detection).
    if (passkey.sign_count > 0 || sign_count > 0) && sign_count <= passkey.sign_count {
        return Err(PasskeyVerifyError::SignCountRollback);
    }
    passkey.sign_count = sign_count;
    Ok(sign_count)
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
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    fn b64_std(bytes: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn build_assertion(
        kp: &EcdsaKeyPair,
        rp_id: &str,
        flags: u8,
        sign_count: u32,
        typ: &str,
        challenge: &str,
        origin: &str,
    ) -> WebAuthnAssertion {
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(digest(&SHA256, rp_id.as_bytes()).as_ref());
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        let client_data_json =
            format!("{{\"type\":\"{typ}\",\"challenge\":\"{challenge}\",\"origin\":\"{origin}\"}}")
                .into_bytes();
        let mut signed = auth_data.clone();
        signed.extend_from_slice(digest(&SHA256, &client_data_json).as_ref());
        let rng = SystemRandom::new();
        let sig = kp.sign(&rng, &signed).expect("sign assertion");
        WebAuthnAssertion {
            credential_id: "cred-es256".to_owned(),
            authenticator_data: auth_data,
            client_data_json,
            signature_der: sig.as_ref().to_vec(),
        }
    }

    #[test]
    fn validates_rp_host_eligibility_and_rejects_raw_ips() {
        assert!(is_passkey_rp_host_eligible("localhost"));
        assert!(is_passkey_rp_host_eligible("localhost:8080"));
        assert!(is_passkey_rp_host_eligible("kaaval.home"));
        assert!(is_passkey_rp_host_eligible("kaaval.home:443"));
        assert!(is_passkey_rp_host_eligible("kaaval.local"));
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
            rp_id: "kaaval.home".to_owned(),
            public_key_b64: "MFkwEwYHKoZIzj0CAQ==".to_owned(),
            sign_count: 7,
            created_unix: 1_700_000_000,
        }];
        let enc = serialize_passkeys(&keys);
        assert_eq!(deserialize_passkeys(&enc), keys);
    }

    #[test]
    fn verifies_es256_webauthn_assertions_and_rejects_forgeries_and_clones() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_b64 = b64_std(kp.public_key().as_ref());

        let mut stored = StoredPasskey {
            credential_id: "cred-es256".to_owned(),
            label: "Passkey".to_owned(),
            rp_id: "kaaval.home".to_owned(),
            public_key_b64: pub_b64,
            sign_count: 1,
            created_unix: 1_700_000_000,
        };

        // Valid assertion advances sign_count.
        let good = build_assertion(
            &kp,
            "kaaval.home",
            0x01,
            2,
            "webauthn.get",
            "chal-1",
            "https://kaaval.home",
        );
        assert_eq!(
            verify_es256_assertion(&mut stored, &good, "chal-1", "https://kaaval.home"),
            Ok(2)
        );
        assert_eq!(stored.sign_count, 2);

        // Non-increasing sign_count triggers clone detection.
        assert_eq!(
            verify_es256_assertion(&mut stored, &good, "chal-1", "https://kaaval.home"),
            Err(PasskeyVerifyError::SignCountRollback)
        );

        // Wrong RP ID hash.
        let bad_rp = build_assertion(
            &kp,
            "evil.example",
            0x01,
            3,
            "webauthn.get",
            "chal-1",
            "https://kaaval.home",
        );
        assert_eq!(
            verify_es256_assertion(&mut stored, &bad_rp, "chal-1", "https://kaaval.home"),
            Err(PasskeyVerifyError::RpIdMismatch)
        );

        // Missing UP flag.
        let no_up = build_assertion(
            &kp,
            "kaaval.home",
            0x00,
            3,
            "webauthn.get",
            "chal-1",
            "https://kaaval.home",
        );
        assert_eq!(
            verify_es256_assertion(&mut stored, &no_up, "chal-1", "https://kaaval.home"),
            Err(PasskeyVerifyError::UserPresenceRequired)
        );

        // Wrong origin and challenge.
        assert_eq!(
            verify_es256_assertion(&mut stored, &good, "wrong-chal", "https://kaaval.home"),
            Err(PasskeyVerifyError::ChallengeInvalid)
        );
        assert_eq!(
            verify_es256_assertion(&mut stored, &good, "chal-1", "https://evil.example"),
            Err(PasskeyVerifyError::OriginMismatch)
        );

        // Tampered signature fails verification.
        let mut tampered = build_assertion(
            &kp,
            "kaaval.home",
            0x01,
            4,
            "webauthn.get",
            "chal-1",
            "https://kaaval.home",
        );
        let last = tampered.signature_der.len() - 1;
        tampered.signature_der[last] ^= 0x01;
        assert_eq!(
            verify_es256_assertion(&mut stored, &tampered, "chal-1", "https://kaaval.home"),
            Err(PasskeyVerifyError::SignatureInvalid)
        );
    }
}
