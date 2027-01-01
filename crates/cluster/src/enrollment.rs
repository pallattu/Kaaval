//! Managed-computer enrollment and least-privilege role sync (`NK-946`).
//!
//! Pure, explicit-clock registry. Tracks single-use enrollment tokens,
//! revocation, last check-in, software version, and offline last-known-good
//! policy revision sync without modifying any network settings.

use std::collections::BTreeMap;

use crate::pairing::MAX_PAIRING_ATTEMPTS;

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
    /// Wrong codes entered while this one was pending. Too many cancel it.
    pub failed_attempts: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnrollmentError {
    InvalidToken,
    ExpiredToken,
    TokenAlreadyUsed,
    UnknownDevice,
    RevokedDevice,
    StaleRevision { current: u64, incoming: u64 },
    InvalidField(&'static str),
}

/// Maximum length of an enrolled computer's identifier.
pub const MAX_DEVICE_ID_LEN: usize = 64;
/// Maximum length of a reported software version.
pub const MAX_SOFTWARE_VERSION_LEN: usize = 32;

fn valid_device_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_DEVICE_ID_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

fn valid_software_version(raw: &str) -> bool {
    raw.len() <= MAX_SOFTWARE_VERSION_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

/// Remove row and column separators so no field can add or change a stored row.
fn tsv_field(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect()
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
                failed_attempts: 0,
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
        // Validate before consuming the code so a typo does not burn it.
        if !valid_device_id(device_id) {
            return Err(EnrollmentError::InvalidField("device_id"));
        }
        if !valid_software_version(software_version) {
            return Err(EnrollmentError::InvalidField("software_version"));
        }
        let matching = self
            .tokens
            .values_mut()
            .find(|tok| crate::constant_time_eq(tok.code.as_bytes(), code.as_bytes()));
        let Some(tok) = matching else {
            self.record_wrong_code(now_unix);
            return Err(EnrollmentError::InvalidToken);
        };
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

    /// Cancel pending codes after repeated wrong guesses. The caller must save the registry.
    fn record_wrong_code(&mut self, now_unix: u64) {
        for tok in self.tokens.values_mut() {
            if !tok.used && now_unix < tok.expires_at_unix {
                tok.failed_attempts = tok.failed_attempts.saturating_add(1);
                tok.used = tok.failed_attempts >= MAX_PAIRING_ATTEMPTS;
            }
        }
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
        dev.applied_revision = reported_revision;
        Ok((reported_revision < self.latest_revision).then_some(self.latest_revision))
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
                tsv_field(&d.device_id),
                tsv_field(&d.software_version),
                d.applied_revision,
                d.last_check_in_unix,
                d.revoked,
                tsv_field(d.credential_hash.as_deref().unwrap_or(""))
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
                "TOK\t{}\t{role}\t{}\t{}\t{}",
                tsv_field(&t.code),
                t.expires_at_unix,
                t.used,
                t.failed_attempts
            );
        }
        out
    }

    /// Restore registry state from `serialize()`. Malformed rows are skipped, so one damaged
    /// row cannot discard the other devices and their revocations.
    pub fn deserialize(raw: &str) -> Self {
        let mut reg = Self::default();
        for line in raw.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts[0] {
                "REV" if parts.len() == 2 => {
                    if let Ok(rev) = parts[1].parse::<u64>() {
                        reg.latest_revision = rev;
                    }
                }
                "DEV" => {
                    if let Some(dev) = parse_device_row(&parts) {
                        reg.devices.insert(dev.device_id.clone(), dev);
                    }
                }
                "TOK" => {
                    if let Some(tok) = parse_token_row(&parts) {
                        reg.tokens.insert(tok.code.clone(), tok);
                    }
                }
                _ => {}
            }
        }
        reg
    }
}

/// Parse a `DEV` row; rows from before per-device credentials have 7 columns.
fn parse_device_row(parts: &[&str]) -> Option<EnrolledDevice> {
    if parts.len() != 7 && parts.len() != 8 {
        return None;
    }
    Some(EnrolledDevice {
        device_id: parts[1].to_owned(),
        role: parse_role(parts[2])?,
        software_version: parts[3].to_owned(),
        applied_revision: parts[4].parse().ok()?,
        last_check_in_unix: parts[5].parse().ok()?,
        revoked: parts[6].parse().ok()?,
        credential_hash: parts
            .get(7)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    })
}

/// Parse a `TOK` row; rows from before failed attempts were counted have 5 columns.
fn parse_token_row(parts: &[&str]) -> Option<EnrollmentToken> {
    if parts.len() != 5 && parts.len() != 6 {
        return None;
    }
    Some(EnrollmentToken {
        code: parts[1].to_owned(),
        role: parse_role(parts[2])?,
        expires_at_unix: parts[3].parse().ok()?,
        used: parts[4].parse().ok()?,
        failed_attempts: parts.get(5).map_or(Some(0), |n| n.parse().ok())?,
    })
}

fn parse_role(raw: &str) -> Option<EnrolledRole> {
    match raw {
        "endpoint" => Some(EnrolledRole::EndpointOnly),
        "console" => Some(EnrolledRole::ConsoleOnly),
        "admin" => Some(EnrolledRole::HouseholdAdmin),
        "backup_dns" => Some(EnrolledRole::BackupDnsPeer),
        _ => None,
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
        assert_eq!(reg.devices().next().unwrap().applied_revision, 10);
        assert_eq!(reg.check_in("laptop-1", 12, 1_600), Ok(None));

        // Revoked device is rejected.
        assert!(reg.revoke("laptop-1"));
        assert_eq!(
            reg.check_in("laptop-1", 12, 1_700),
            Err(EnrollmentError::RevokedDevice)
        );

        // Round-trip persistence preserves revision, device revocation, and consumed token.
        let encoded = reg.serialize();
        let restored = EnrollmentRegistry::deserialize(&encoded);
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
        let reloaded = EnrollmentRegistry::deserialize(&reg.serialize());
        assert!(reloaded.find_authorized_by_credential("hash-bp").is_some());
        let legacy = "REV\t3\nDEV\told-mac\tendpoint\t0.0.4\t3\t1000\tfalse\n";
        let leg_reg = EnrollmentRegistry::deserialize(legacy);
        assert_eq!(leg_reg.devices().next().unwrap().credential_hash, None);
    }

    #[test]
    fn rejects_injected_fields_and_skips_only_damaged_rows() {
        let mut reg = EnrollmentRegistry::new(1);
        reg.issue_token("EP", EnrolledRole::EndpointOnly, 2_000);
        let injected = "1\t0\t0\tfalse\t\nTOK\tEVIL\tadmin\t9999\tfalse\nX";
        for (id, version, field) in [
            ("laptop", injected, "software_version"),
            ("a\tb", "1.0", "device_id"),
            ("a\rb", "1.0", "device_id"),
            ("", "1.0", "device_id"),
        ] {
            assert_eq!(
                reg.enroll("EP", id, version, 100),
                Err(EnrollmentError::InvalidField(field))
            );
        }
        assert!(reg
            .enroll("EP", &"a".repeat(MAX_DEVICE_ID_LEN + 1), "1.0", 100)
            .is_err());
        // Rejected input did not consume the code.
        reg.enroll("EP", "laptop", "0.0.6+build.1", 100).unwrap();
        assert!(reg.revoke("laptop"));

        // A code containing separators cannot create extra rows either.
        reg.issue_token("X\nTOK\tEVIL", EnrolledRole::EndpointOnly, 2_000);
        let raw = reg.serialize();
        assert_eq!(raw.lines().count(), 4, "{raw}");

        // One damaged row must not discard other devices or their revocations.
        let damaged = format!("REV\tbad\nDEV\tx\tnot-a-role\t1\t0\t0\tfalse\t\n{raw}");
        let restored = EnrollmentRegistry::deserialize(&damaged);
        let devices: Vec<_> = restored.devices().collect();
        assert_eq!(devices.len(), 1);
        assert!(devices[0].revoked);
    }

    #[test]
    fn repeated_wrong_codes_cancel_pending_ones_across_restarts() {
        let mut reg = EnrollmentRegistry::new(1);
        reg.issue_token("RIGHT", EnrolledRole::HouseholdAdmin, 2_000);
        for _ in 0..MAX_PAIRING_ATTEMPTS - 1 {
            assert_eq!(
                reg.enroll("WRONG", "laptop", "1", 100).unwrap_err(),
                EnrollmentError::InvalidToken
            );
            reg = EnrollmentRegistry::deserialize(&reg.serialize());
        }
        // One guess left: the right code still works.
        let mut last_chance = EnrollmentRegistry::deserialize(&reg.serialize());
        assert!(last_chance.enroll("RIGHT", "laptop", "1", 100).is_ok());

        let _ = reg.enroll("WRONG", "laptop", "1", 100);
        assert_eq!(
            reg.enroll("RIGHT", "laptop", "1", 100).unwrap_err(),
            EnrollmentError::TokenAlreadyUsed
        );
        // Rows saved by an older release still load.
        let mut old = EnrollmentRegistry::deserialize("TOK\tOLD\tendpoint\t2000\tfalse\n");
        assert!(old.enroll("OLD", "laptop", "1", 100).is_ok());
    }
}
