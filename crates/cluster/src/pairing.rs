//! Single-use, expiring administration pairing invitations (NK-923, NK-926).
//!
//! Keeps pairing separate from DNS resolver enrollment: pairing a parent's phone
//! or desktop administrator never adds it as a DNS peer.

use std::collections::BTreeMap;

use crate::{constant_time_eq, ClusterError, NodeId};

/// Single-use pairing invitation displayed by an authenticated desktop administrator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminPairingInvite {
    pub code: String,
    pub host_id: NodeId,
    pub host_fingerprint: String,
    pub expires_at_unix: u64,
    pub consumed: bool,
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

/// Registry enforcing single-use invitations, pinned host identity, and revocation.
#[derive(Clone, Debug, Default)]
pub struct AdminPairingRegistry {
    admins: BTreeMap<String, PairedAdminDevice>,
}

impl AdminPairingRegistry {
    pub fn new() -> Self {
        Self::default()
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

    /// Revoke a lost or removed phone/desktop administrator immediately.
    pub fn revoke(&mut self, device_id: &str) -> bool {
        if let Some(dev) = self.admins.get_mut(device_id) {
            dev.revoked = true;
            return true;
        }
        false
    }

    /// Authorize an incoming admin device credential.
    pub fn is_authorized(&self, device_id: &str, credential_fingerprint: &str) -> bool {
        self.admins.get(device_id).is_some_and(|dev| {
            !dev.revoked
                && constant_time_eq(
                    dev.credential_fingerprint.as_bytes(),
                    credential_fingerprint.as_bytes(),
                )
        })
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
}
