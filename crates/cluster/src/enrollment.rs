//! Managed-computer enrollment and least-privilege role sync (`NK-946`).
//!
//! Pure, explicit-clock registry. Tracks single-use enrollment tokens,
//! revocation, last check-in, software version, and offline last-known-good
//! policy revision sync without modifying any network settings.

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrolledRole {
    EndpointOnly,
    ConsoleOnly,
    HouseholdAdmin,
    BackupDnsPeer,
}

impl EnrolledRole {
    pub fn can_admin_household(self) -> bool {
        matches!(self, Self::HouseholdAdmin)
    }

    pub fn can_serve_backup_dns(self) -> bool {
        matches!(self, Self::BackupDnsPeer)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrolledDevice {
    pub device_id: String,
    pub role: EnrolledRole,
    pub software_version: String,
    pub applied_revision: u64,
    pub last_check_in_unix: u64,
    pub revoked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrollmentToken {
    pub code: String,
    pub role: EnrolledRole,
    pub expires_at_unix: u64,
    pub used: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnrollmentError {
    InvalidToken,
    ExpiredToken,
    TokenAlreadyUsed,
    UnknownDevice,
    RevokedDevice,
    StaleRevision { current: u64, incoming: u64 },
}

#[derive(Default)]
pub struct EnrollmentRegistry {
    tokens: BTreeMap<String, EnrollmentToken>,
    devices: BTreeMap<String, EnrolledDevice>,
    latest_revision: u64,
}

impl EnrollmentRegistry {
    pub fn new(latest_revision: u64) -> Self {
        Self {
            tokens: BTreeMap::new(),
            devices: BTreeMap::new(),
            latest_revision,
        }
    }

    pub fn issue_token(&mut self, code: &str, role: EnrolledRole, expires_at_unix: u64) {
        self.tokens.insert(
            code.to_owned(),
            EnrollmentToken {
                code: code.to_owned(),
                role,
                expires_at_unix,
                used: false,
            },
        );
    }

    pub fn enroll(
        &mut self,
        code: &str,
        device_id: &str,
        software_version: &str,
        now_unix: u64,
    ) -> Result<&EnrolledDevice, EnrollmentError> {
        let tok = self
            .tokens
            .get_mut(code)
            .ok_or(EnrollmentError::InvalidToken)?;
        if tok.used {
            return Err(EnrollmentError::TokenAlreadyUsed);
        }
        if now_unix >= tok.expires_at_unix {
            return Err(EnrollmentError::ExpiredToken);
        }
        tok.used = true;
        let role = tok.role;
        let entry = EnrolledDevice {
            device_id: device_id.to_owned(),
            role,
            software_version: software_version.to_owned(),
            applied_revision: self.latest_revision,
            last_check_in_unix: now_unix,
            revoked: false,
        };
        self.devices.insert(device_id.to_owned(), entry);
        Ok(self.devices.get(device_id).unwrap())
    }

    pub fn publish_revision(&mut self, rev: u64) {
        if rev > self.latest_revision {
            self.latest_revision = rev;
        }
    }

    /// Reconnect a managed device and return the target revision if it missed updates.
    pub fn check_in(
        &mut self,
        device_id: &str,
        reported_revision: u64,
        now_unix: u64,
    ) -> Result<Option<u64>, EnrollmentError> {
        let dev = self
            .devices
            .get_mut(device_id)
            .ok_or(EnrollmentError::UnknownDevice)?;
        if dev.revoked {
            return Err(EnrollmentError::RevokedDevice);
        }
        if reported_revision > self.latest_revision {
            return Err(EnrollmentError::StaleRevision {
                current: self.latest_revision,
                incoming: reported_revision,
            });
        }
        dev.last_check_in_unix = now_unix;
        if reported_revision < self.latest_revision {
            dev.applied_revision = self.latest_revision;
            Ok(Some(self.latest_revision))
        } else {
            dev.applied_revision = reported_revision;
            Ok(None)
        }
    }

    pub fn revoke(&mut self, device_id: &str) -> bool {
        if let Some(dev) = self.devices.get_mut(device_id) {
            dev.revoked = true;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_laptop_reconnects_catches_up_and_respects_revocation() {
        let mut reg = EnrollmentRegistry::new(10);
        reg.issue_token("INVITE-1", EnrolledRole::EndpointOnly, 2_000);
        let dev = reg.enroll("INVITE-1", "laptop-1", "0.0.3", 1_000).unwrap();
        assert!(!dev.role.can_admin_household());
        assert!(!dev.role.can_serve_backup_dns());
        assert_eq!(dev.applied_revision, 10);

        // Token replay rejected.
        assert_eq!(
            reg.enroll("INVITE-1", "laptop-2", "0.0.3", 1_050),
            Err(EnrollmentError::TokenAlreadyUsed)
        );

        // Controller publishes rev 12 while laptop is offline; reconnect catches up.
        reg.publish_revision(12);
        assert_eq!(reg.check_in("laptop-1", 10, 1_500), Ok(Some(12)));
        assert_eq!(reg.check_in("laptop-1", 12, 1_600), Ok(None));

        // Revoked device is rejected.
        assert!(reg.revoke("laptop-1"));
        assert_eq!(
            reg.check_in("laptop-1", 12, 1_700),
            Err(EnrollmentError::RevokedDevice)
        );
    }
}
