//! Single-use, expiring administration pairing invitations (NK-923, NK-926, NK-1027, NK-1028).
//!
//! Keeps pairing separate from DNS resolver enrollment: pairing a parent's phone
//! or desktop administrator never adds it as a DNS peer. Raw bearer tokens are
//! never stored here; callers persist only SHA-256 credential fingerprints.

use std::collections::BTreeMap;

use crate::qr::MAX_QR_PAYLOAD_BYTES;
use crate::{constant_time_eq, ClusterError, NodeId};

/// Maximum failed redemption attempts allowed before a pairing invitation is burned.
pub const MAX_PAIRING_ATTEMPTS: u32 = 5;

/// Parsed fields of a `kaaval://pair?h=<host:port>&f=<fp>&c=<code>` QR URI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingUri {
    pub host: String,
    pub fingerprint: String,
    pub code: String,
}

fn valid_uri_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 80
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        && !host.starts_with(':')
        && !host.ends_with(':')
}

fn valid_fingerprint(fp: &str) -> bool {
    fp.len() >= 16 && fp.len() <= 64 && fp.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 32
        && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn sanitize_field(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .take(max_len)
        .collect()
}

/// Build a compact QR-safe pairing URI (`kaaval://pair?h=...&f=...&c=...`).
pub fn build_pairing_uri(
    host: &str,
    fingerprint: &str,
    code: &str,
) -> Result<String, &'static str> {
    let host = host.trim();
    let fp = fingerprint.trim().to_ascii_lowercase();
    let code = code.trim();
    if !valid_uri_host(host) {
        return Err("invalid host:port for pairing URI");
    }
    if !valid_fingerprint(&fp) {
        return Err("invalid hex certificate fingerprint for pairing URI");
    }
    if !valid_code(code) {
        return Err("invalid pairing code for pairing URI");
    }
    let uri = format!("kaaval://pair?h={host}&f={fp}&c={code}");
    if uri.len() > MAX_QR_PAYLOAD_BYTES {
        return Err("pairing URI exceeds QR payload limit");
    }
    Ok(uri)
}

/// Strictly parse and validate a `kaaval://pair?h=...&f=...&c=...` URI.
pub fn parse_pairing_uri(raw: &str) -> Result<PairingUri, &'static str> {
    let trimmed = raw.trim();
    let Some(query) = trimmed.strip_prefix("kaaval://pair?") else {
        return Err("pairing URI must start with kaaval://pair?");
    };
    if trimmed.len() > MAX_QR_PAYLOAD_BYTES {
        return Err("pairing URI exceeds QR payload limit");
    }
    let mut host: Option<String> = None;
    let mut fp: Option<String> = None;
    let mut code: Option<String> = None;
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            return Err("malformed pairing URI parameter");
        };
        match k {
            "h" if host.is_none() => host = Some(v.to_owned()),
            "f" if fp.is_none() => fp = Some(v.to_ascii_lowercase()),
            "c" if code.is_none() => code = Some(v.to_owned()),
            _ => return Err("unexpected or duplicate pairing URI parameter"),
        }
    }
    let (Some(host), Some(fingerprint), Some(code)) = (host, fp, code) else {
        return Err("pairing URI requires h, f, and c parameters");
    };
    if !valid_uri_host(&host) {
        return Err("invalid host:port in pairing URI");
    }
    if !valid_fingerprint(&fingerprint) {
        return Err("invalid fingerprint in pairing URI");
    }
    if !valid_code(&code) {
        return Err("invalid code in pairing URI");
    }
    Ok(PairingUri {
        host,
        fingerprint,
        code,
    })
}

/// Single-use pairing invitation displayed by an authenticated desktop administrator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminPairingInvite {
    pub code: String,
    pub host_id: NodeId,
    pub host_fingerprint: String,
    pub expires_at_unix: u64,
    pub consumed: bool,
    pub failed_attempts: u32,
}

/// Revocable credential bound to one paired administrator device (phone or desktop).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairedAdminDevice {
    pub device_id: String,
    pub label: String,
    pub credential_fingerprint: String,
    pub enrolled_as_resolver: bool,
    pub revoked: bool,
}

/// Identity metadata presented by a device redeeming a pairing invitation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingClaim {
    pub device_id: String,
    pub label: String,
    pub credential_fingerprint: String,
}

/// Registry enforcing single-use invitations, pinned host identity, persistence, and revocation.
#[derive(Clone, Debug, Default)]
pub struct AdminPairingRegistry {
    invites: Vec<AdminPairingInvite>,
    admins: BTreeMap<String, PairedAdminDevice>,
}

impl AdminPairingRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a newly generated single-use pairing invitation and prune expired entries.
    pub fn issue_invite(
        &mut self,
        code: impl Into<String>,
        host_id: NodeId,
        host_fingerprint: impl Into<String>,
        now_unix: u64,
        ttl_secs: u64,
    ) -> AdminPairingInvite {
        self.prune_expired_invites(now_unix);
        let invite = AdminPairingInvite {
            code: sanitize_field(&code.into(), 32),
            host_id,
            host_fingerprint: sanitize_field(&host_fingerprint.into(), 80),
            expires_at_unix: now_unix.saturating_add(ttl_secs),
            consumed: false,
            failed_attempts: 0,
        };
        self.invites.push(invite.clone());
        invite
    }

    /// Drop expired or already-consumed invitations so the persisted store stays bounded.
    pub fn prune_expired_invites(&mut self, now_unix: u64) {
        self.invites
            .retain(|i| !i.consumed && now_unix < i.expires_at_unix);
    }

    /// Redeem one stored pending invitation matching `supplied_code` and `expected_host_fingerprint`.
    pub fn redeem_pending_invite(
        &mut self,
        supplied_code: &str,
        expected_host_fingerprint: &str,
        claim: PairingClaim,
        now_unix: u64,
    ) -> Result<&PairedAdminDevice, ClusterError> {
        let Some(pos) = self
            .invites
            .iter()
            .position(|i| constant_time_eq(i.code.as_bytes(), supplied_code.as_bytes()))
        else {
            // Burn active invites after repeated wrong code guesses to block brute force.
            for inv in &mut self.invites {
                if !inv.consumed && now_unix < inv.expires_at_unix {
                    inv.failed_attempts = inv.failed_attempts.saturating_add(1);
                    if inv.failed_attempts >= MAX_PAIRING_ATTEMPTS {
                        inv.consumed = true;
                    }
                }
            }
            return Err(ClusterError::InvalidPairingCode);
        };
        let mut invite = self.invites[pos].clone();
        if invite.consumed {
            return Err(ClusterError::PairingCodeUsed);
        }
        if now_unix >= invite.expires_at_unix {
            return Err(ClusterError::PairingCodeExpired);
        }
        if !constant_time_eq(
            invite.host_fingerprint.as_bytes(),
            expected_host_fingerprint.as_bytes(),
        ) {
            invite.failed_attempts = invite.failed_attempts.saturating_add(1);
            if invite.failed_attempts >= MAX_PAIRING_ATTEMPTS {
                invite.consumed = true;
            }
            self.invites[pos] = invite;
            return Err(ClusterError::UntrustedPeer(
                self.invites[pos].host_id.clone(),
            ));
        }
        invite.consumed = true;
        self.invites[pos] = invite;
        let device_id = sanitize_field(&claim.device_id, 64);
        let label = sanitize_field(&claim.label, 80);
        let credential_fingerprint = sanitize_field(&claim.credential_fingerprint, 128);
        self.admins.insert(
            device_id.clone(),
            PairedAdminDevice {
                device_id: device_id.clone(),
                label,
                credential_fingerprint,
                enrolled_as_resolver: false,
                revoked: false,
            },
        );
        Ok(&self.admins[&device_id])
    }

    /// Redeem an invitation if unexpired, unused, matching code, and matching host identity.
    pub fn redeem_invite(
        &mut self,
        invite: &mut AdminPairingInvite,
        supplied_code: &str,
        expected_host_fingerprint: &str,
        claim: PairingClaim,
        now_unix: u64,
    ) -> Result<&PairedAdminDevice, ClusterError> {
        if invite.consumed {
            return Err(ClusterError::PairingCodeUsed);
        }
        if now_unix >= invite.expires_at_unix {
            return Err(ClusterError::PairingCodeExpired);
        }
        if !constant_time_eq(invite.code.as_bytes(), supplied_code.as_bytes()) {
            return Err(ClusterError::InvalidPairingCode);
        }
        if !constant_time_eq(
            invite.host_fingerprint.as_bytes(),
            expected_host_fingerprint.as_bytes(),
        ) {
            return Err(ClusterError::UntrustedPeer(invite.host_id.clone()));
        }
        invite.consumed = true;
        let device_id = claim.device_id;
        self.admins.insert(
            device_id.clone(),
            PairedAdminDevice {
                device_id: device_id.clone(),
                label: claim.label,
                credential_fingerprint: claim.credential_fingerprint,
                enrolled_as_resolver: false,
                revoked: false,
            },
        );
        Ok(&self.admins[&device_id])
    }

    /// List all paired admin devices (active and revoked).
    pub fn list_devices(&self) -> Vec<&PairedAdminDevice> {
        self.admins.values().collect()
    }

    /// List currently active (unexpired, unconsumed) invitations.
    pub fn pending_invites(&self, now_unix: u64) -> Vec<&AdminPairingInvite> {
        self.invites
            .iter()
            .filter(|i| !i.consumed && now_unix < i.expires_at_unix)
            .collect()
    }

    /// Revoke a lost or removed phone/desktop administrator immediately.
    pub fn revoke(&mut self, device_id: &str) -> bool {
        if let Some(dev) = self.admins.get_mut(device_id) {
            dev.revoked = true;
            return true;
        }
        false
    }

    /// Authorize an incoming admin device credential hash.
    pub fn is_authorized(&self, device_id: &str, credential_fingerprint: &str) -> bool {
        self.admins.get(device_id).is_some_and(|dev| {
            !dev.revoked
                && constant_time_eq(
                    dev.credential_fingerprint.as_bytes(),
                    credential_fingerprint.as_bytes(),
                )
        })
    }

    /// Find an active (non-revoked) paired device matching `credential_fingerprint` (SHA-256 hash).
    pub fn find_authorized_by_credential(
        &self,
        credential_fingerprint: &str,
    ) -> Option<&PairedAdminDevice> {
        if credential_fingerprint.is_empty() {
            return None;
        }
        self.admins.values().find(|dev| {
            !dev.revoked
                && constant_time_eq(
                    dev.credential_fingerprint.as_bytes(),
                    credential_fingerprint.as_bytes(),
                )
        })
    }

    /// Serialize invitations and paired admin devices in a compact tab-separated format.
    pub fn serialize(&self) -> String {
        let mut lines = Vec::new();
        for inv in &self.invites {
            lines.push(format!(
                "I\t{}\t{}\t{}\t{}\t{}\t{}",
                sanitize_field(&inv.code, 32),
                sanitize_field(inv.host_id.as_str(), 64),
                sanitize_field(&inv.host_fingerprint, 80),
                inv.expires_at_unix,
                u8::from(inv.consumed),
                inv.failed_attempts,
            ));
        }
        for dev in self.admins.values() {
            lines.push(format!(
                "D\t{}\t{}\t{}\t{}",
                sanitize_field(&dev.device_id, 64),
                sanitize_field(&dev.label, 80),
                sanitize_field(&dev.credential_fingerprint, 128),
                u8::from(dev.revoked),
            ));
        }
        lines.join("\n")
    }

    /// Restore invitations and paired admin devices from [`Self::serialize`].
    /// Malformed lines are skipped; `enrolled_as_resolver` is always forced `false`.
    pub fn deserialize(raw: &str) -> Self {
        let mut reg = Self::new();
        for line in raw.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["I", code, host_id, host_fp, expires, consumed] => {
                    let (Ok(expires_at_unix), Some(host)) =
                        (expires.parse::<u64>(), NodeId::new(*host_id))
                    else {
                        continue;
                    };
                    reg.invites.push(AdminPairingInvite {
                        code: (*code).to_owned(),
                        host_id: host,
                        host_fingerprint: (*host_fp).to_owned(),
                        expires_at_unix,
                        consumed: *consumed == "1",
                        failed_attempts: 0,
                    });
                }
                ["I", code, host_id, host_fp, expires, consumed, failed] => {
                    let (Ok(expires_at_unix), Ok(failed_attempts), Some(host)) = (
                        expires.parse::<u64>(),
                        failed.parse::<u32>(),
                        NodeId::new(*host_id),
                    ) else {
                        continue;
                    };
                    reg.invites.push(AdminPairingInvite {
                        code: (*code).to_owned(),
                        host_id: host,
                        host_fingerprint: (*host_fp).to_owned(),
                        expires_at_unix,
                        consumed: *consumed == "1",
                        failed_attempts,
                    });
                }
                ["D", device_id, label, cred_fp, revoked] => {
                    if device_id.is_empty() || cred_fp.is_empty() {
                        continue;
                    }
                    reg.admins.insert(
                        (*device_id).to_owned(),
                        PairedAdminDevice {
                            device_id: (*device_id).to_owned(),
                            label: (*label).to_owned(),
                            credential_fingerprint: (*cred_fp).to_owned(),
                            enrolled_as_resolver: false,
                            revoked: *revoked == "1",
                        },
                    );
                }
                _ => {}
            }
        }
        reg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_single_use_expiry_host_identity_revocation_and_no_resolver_enrollment() {
        let host = NodeId::new("home-mac").unwrap();
        let mut reg = AdminPairingRegistry::new();
        let mut invite = AdminPairingInvite {
            code: "482-910".to_owned(),
            host_id: host,
            host_fingerprint: "sha256:host-fp-v1".to_owned(),
            expires_at_unix: 2_000,
            consumed: false,
            failed_attempts: 0,
        };

        let phone1 = || PairingClaim {
            device_id: "phone-1".to_owned(),
            label: "Parent iPhone".to_owned(),
            credential_fingerprint: "cred-1".to_owned(),
        };

        // Expired code rejected.
        assert_eq!(
            reg.redeem_invite(&mut invite, "482-910", "sha256:host-fp-v1", phone1(), 2_000),
            Err(ClusterError::PairingCodeExpired)
        );

        // Changed host identity rejected.
        assert!(matches!(
            reg.redeem_invite(&mut invite, "482-910", "sha256:wrong-host", phone1(), 1_500),
            Err(ClusterError::UntrustedPeer(_))
        ));

        // Valid redemption succeeds and does NOT enroll as a DNS resolver.
        let paired = reg
            .redeem_invite(&mut invite, "482-910", "sha256:host-fp-v1", phone1(), 1_500)
            .unwrap();
        assert!(!paired.enrolled_as_resolver);
        assert!(reg.is_authorized("phone-1", "cred-1"));
        assert!(!reg.is_authorized("phone-1", "wrong-cred"));

        // Replay rejected.
        assert_eq!(
            reg.redeem_invite(
                &mut invite,
                "482-910",
                "sha256:host-fp-v1",
                PairingClaim {
                    device_id: "phone-2".to_owned(),
                    label: "Other Phone".to_owned(),
                    credential_fingerprint: "cred-2".to_owned(),
                },
                1_510,
            ),
            Err(ClusterError::PairingCodeUsed)
        );

        // Revocation denies access immediately.
        assert!(reg.revoke("phone-1"));
        assert!(!reg.is_authorized("phone-1", "cred-1"));
    }

    #[test]
    fn round_trips_pairing_uri_and_registry_persistence() {
        let fp = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let uri = build_pairing_uri("192.168.68.51:8443", fp, "482-910").unwrap();
        assert!(uri.len() <= crate::qr::MAX_QR_PAYLOAD_BYTES);
        let parsed = parse_pairing_uri(&uri).unwrap();
        assert_eq!(parsed.host, "192.168.68.51:8443");
        assert_eq!(parsed.fingerprint, fp);
        assert_eq!(parsed.code, "482-910");
        assert!(crate::qr::encode_qr(uri.as_bytes()).is_ok());

        assert!(parse_pairing_uri("http://192.168.68.51:8443").is_err());
        assert!(build_pairing_uri("bad host", fp, "482-910").is_err());
        assert!(build_pairing_uri("192.168.68.51:8443", "not-hex!", "482-910").is_err());

        let mut reg = AdminPairingRegistry::new();
        let host = NodeId::new("home-mac").unwrap();
        reg.issue_invite("111-222", host.clone(), fp, 100, 900);
        reg.issue_invite("expired-1", host, fp, 100, 50);
        reg.prune_expired_invites(200);
        assert_eq!(reg.pending_invites(200).len(), 1);

        let dev = reg
            .redeem_pending_invite(
                "111-222",
                fp,
                PairingClaim {
                    device_id: "ios-parent".to_owned(),
                    label: "Parent iPhone".to_owned(),
                    credential_fingerprint: "sha256:tok-hash-1".to_owned(),
                },
                250,
            )
            .unwrap();
        assert!(!dev.enrolled_as_resolver);
        assert!(reg
            .find_authorized_by_credential("sha256:tok-hash-1")
            .is_some());

        let encoded = reg.serialize();
        let restored = AdminPairingRegistry::deserialize(&encoded);
        assert_eq!(restored.list_devices().len(), 1);
        assert!(restored
            .find_authorized_by_credential("sha256:tok-hash-1")
            .is_some());
        assert!(restored.pending_invites(250).is_empty());

        let mut rev = restored;
        assert!(rev.revoke("ios-parent"));
        assert!(rev
            .find_authorized_by_credential("sha256:tok-hash-1")
            .is_none());
    }

    #[test]
    fn burns_active_invite_after_max_failed_attempts_and_reads_legacy_rows() {
        let host = NodeId::new("home-mac").unwrap();
        let fp = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let mut reg = AdminPairingRegistry::new();
        reg.issue_invite("REALTOKEN2345678", host, fp, 100, 600);

        let claim = || PairingClaim {
            device_id: "phone-1".to_owned(),
            label: "Phone".to_owned(),
            credential_fingerprint: "hash-1".to_owned(),
        };

        for _ in 0..4 {
            assert_eq!(
                reg.redeem_pending_invite("WRONG", fp, claim(), 150),
                Err(ClusterError::InvalidPairingCode)
            );
        }
        // Round-trip persistence retains failed_attempts counter.
        let mut reloaded = AdminPairingRegistry::deserialize(&reg.serialize());
        assert_eq!(reloaded.pending_invites(150).len(), 1);
        assert_eq!(reloaded.pending_invites(150)[0].failed_attempts, 4);

        // 5th wrong guess burns the invite permanently.
        assert_eq!(
            reloaded.redeem_pending_invite("WRONG2", fp, claim(), 150),
            Err(ClusterError::InvalidPairingCode)
        );
        assert!(reloaded.pending_invites(150).is_empty());
        assert_eq!(
            reloaded.redeem_pending_invite("REALTOKEN2345678", fp, claim(), 150),
            Err(ClusterError::PairingCodeUsed)
        );

        // Legacy 6-column row remains readable with failed_attempts = 0.
        let legacy = format!("I\tLEGACY-1\thome-mac\t{fp}\t9999\t0\n");
        let parsed = AdminPairingRegistry::deserialize(&legacy);
        assert_eq!(parsed.pending_invites(100).len(), 1);
        assert_eq!(parsed.pending_invites(100)[0].failed_attempts, 0);
    }
}
