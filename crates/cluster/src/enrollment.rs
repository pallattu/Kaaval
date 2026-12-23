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

    pub fn can_read_status(self) -> bool {
        true
    }

    pub fn can_read_snapshot(self) -> bool {
        matches!(
            self,
            Self::BackupDnsPeer | Self::HouseholdAdmin | Self::ConsoleOnly
        )
    }

    pub fn can_read_activity(self) -> bool {
        matches!(self, Self::BackupDnsPeer | Self::HouseholdAdmin)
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
    pub credential_hash: Option<String>,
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
        self.enroll_with_credential(code, device_id, software_version, None, now_unix)
    }

    pub fn enroll_with_credential(
        &mut self,
        code: &str,
        device_id: &str,
        software_version: &str,
        credential_hash: Option<String>,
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
            credential_hash,
        };
        self.devices.insert(device_id.to_owned(), entry);
        Ok(self.devices.get(device_id).unwrap())
    }

    /// Look up an active (non-revoked) device matching a SHA-256 credential hash.
    pub fn find_authorized_by_credential(&self, credential_hash: &str) -> Option<&EnrolledDevice> {
        if credential_hash.is_empty() {
            return None;
        }
        self.devices.values().find(|dev| {
            !dev.revoked
                && dev.credential_hash.as_deref().is_some_and(|stored| {
                    crate::constant_time_eq(stored.as_bytes(), credential_hash.as_bytes())
                })
        })
    }

    /// True when at least one non-revoked enrolled device holds a per-device credential.
    pub fn has_credentialed_devices(&self) -> bool {
        self.devices.values().any(|dev| {
            !dev.revoked
                && dev
                    .credential_hash
                    .as_deref()
                    .is_some_and(|h| !h.is_empty())
        })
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

    pub fn devices(&self) -> impl Iterator<Item = &EnrolledDevice> {
        self.devices.values()
    }

    pub fn latest_revision(&self) -> u64 {
        self.latest_revision
    }

    /// Serialize registry state deterministically for SQLite settings persistence.
    pub fn serialize(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "REV\t{}", self.latest_revision);
        for d in self.devices.values() {
            let role = match d.role {
                EnrolledRole::EndpointOnly => "endpoint",
                EnrolledRole::ConsoleOnly => "console",
                EnrolledRole::HouseholdAdmin => "admin",
                EnrolledRole::BackupDnsPeer => "backup_dns",
            };
            let _ = writeln!(
                out,
                "DEV\t{}\t{role}\t{}\t{}\t{}\t{}\t{}",
                d.device_id,
                d.software_version,
                d.applied_revision,
                d.last_check_in_unix,
                d.revoked,
                d.credential_hash.as_deref().unwrap_or("")
            );
        }
        for t in self.tokens.values() {
            let role = match t.role {
                EnrolledRole::EndpointOnly => "endpoint",
                EnrolledRole::ConsoleOnly => "console",
                EnrolledRole::HouseholdAdmin => "admin",
                EnrolledRole::BackupDnsPeer => "backup_dns",
            };
            let _ = writeln!(
                out,
                "TOK\t{}\t{role}\t{}\t{}",
                t.code, t.expires_at_unix, t.used
            );
        }
        out
    }

    /// Restore registry state from `serialize()`, ignoring unknown lines safely.
    pub fn deserialize(raw: &str) -> Result<Self, String> {
        let mut reg = Self::default();
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            match parts[0] {
                "REV" if parts.len() == 2 => {
                    reg.latest_revision = parts[1]
                        .parse::<u64>()
                        .map_err(|_| "invalid enrollment revision".to_owned())?;
                }
                "DEV" if parts.len() == 7 || parts.len() == 8 => {
                    let role = parse_role(parts[2])?;
                    let applied_revision = parts[4]
                        .parse::<u64>()
                        .map_err(|_| "invalid applied revision".to_owned())?;
                    let last_check_in_unix = parts[5]
                        .parse::<u64>()
                        .map_err(|_| "invalid check-in timestamp".to_owned())?;
                    let revoked = parts[6]
                        .parse::<bool>()
                        .map_err(|_| "invalid revoked flag".to_owned())?;
                    let credential_hash = parts
                        .get(7)
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    reg.devices.insert(
                        parts[1].to_owned(),
                        EnrolledDevice {
                            device_id: parts[1].to_owned(),
                            role,
                            software_version: parts[3].to_owned(),
                            applied_revision,
                            last_check_in_unix,
                            revoked,
                            credential_hash,
                        },
                    );
                }
                "TOK" if parts.len() == 5 => {
                    let role = parse_role(parts[2])?;
                    let expires_at_unix = parts[3]
                        .parse::<u64>()
                        .map_err(|_| "invalid token expiry".to_owned())?;
                    let used = parts[4]
                        .parse::<bool>()
                        .map_err(|_| "invalid token used flag".to_owned())?;
                    reg.tokens.insert(
                        parts[1].to_owned(),
                        EnrollmentToken {
                            code: parts[1].to_owned(),
                            role,
                            expires_at_unix,
                            used,
                        },
                    );
                }
                _ => continue,
            }
        }
        Ok(reg)
    }
}

fn parse_role(raw: &str) -> Result<EnrolledRole, String> {
    match raw {
        "endpoint" => Ok(EnrolledRole::EndpointOnly),
        "console" => Ok(EnrolledRole::ConsoleOnly),
        "admin" => Ok(EnrolledRole::HouseholdAdmin),
        "backup_dns" => Ok(EnrolledRole::BackupDnsPeer),
        other => Err(format!("unknown enrolled role '{other}'")),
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

        // Round-trip persistence preserves revision, device revocation, and consumed token.
        let encoded = reg.serialize();
        let restored = EnrollmentRegistry::deserialize(&encoded).unwrap();
        assert_eq!(restored.latest_revision(), 12);
        let dev = restored.devices().next().unwrap();
        assert_eq!(dev.device_id, "laptop-1");
        assert!(dev.revoked);
    }

    #[test]
    fn credential_lookup_role_permissions_and_legacy_deserialization() {
        let mut reg = EnrollmentRegistry::new(5);
        reg.issue_token("EP-1", EnrolledRole::EndpointOnly, 2_000);
        reg.issue_token("BP-1", EnrolledRole::BackupDnsPeer, 2_000);

        reg.enroll_with_credential(
            "EP-1",
            "laptop-ep",
            "0.0.5",
            Some("hash-ep".to_owned()),
            1_000,
        )
        .unwrap();
        reg.enroll_with_credential(
            "BP-1",
            "pi-peer",
            "0.0.5",
            Some("hash-bp".to_owned()),
            1_000,
        )
        .unwrap();

        assert!(reg.has_credentialed_devices());
        let ep = reg.find_authorized_by_credential("hash-ep").unwrap();
        assert!(ep.role.can_read_status());
        assert!(!ep.role.can_read_snapshot());
        assert!(!ep.role.can_read_activity());

        let bp = reg.find_authorized_by_credential("hash-bp").unwrap();
        assert!(bp.role.can_read_status());
        assert!(bp.role.can_read_snapshot());
        assert!(bp.role.can_read_activity());

        // Revoked device credential stops matching immediately.
        assert!(reg.revoke("laptop-ep"));
        assert!(reg.find_authorized_by_credential("hash-ep").is_none());

        // Round-trip preserves credential_hash and reads legacy 7-column DEV rows.
        let reloaded = EnrollmentRegistry::deserialize(&reg.serialize()).unwrap();
        assert!(reloaded.find_authorized_by_credential("hash-bp").is_some());
        let legacy = "REV\t3\nDEV\told-mac\tendpoint\t0.0.4\t3\t1000\tfalse\n";
        let leg_reg = EnrollmentRegistry::deserialize(legacy).unwrap();
        assert_eq!(leg_reg.devices().next().unwrap().credential_hash, None);
    }
}
