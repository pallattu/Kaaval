//! Schema v2 tables and CRUD helpers for devices, service groups, schedules, and overrides.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use kaaval_core::{Action, DomainPattern, ProfileId, Rule, RuleId, RuleScope};
use kaaval_devices::{Device, DeviceId, DeviceRegistry, MacAddr, UnknownDevicePolicy};
use kaaval_policy::groups::{find_service_group, BUILTIN_SERVICE_GROUPS};
use kaaval_policy::PolicySnapshot;
use kaaval_scheduler::{DaySet, ScheduleRule, TemporaryOverride, TimeWindow};
use rusqlite::params;

use crate::{action_from_str, action_to_str, load_snapshot_from_conn, StorageError, Store};

pub const MIGRATION_V2: &str = r#"
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    profile_id TEXT NULL REFERENCES profiles(id) ON DELETE SET NULL,
    mac TEXT NULL,
    ip TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS service_groups (
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('household', 'profile')),
    profile_id TEXT NOT NULL DEFAULT '',
    group_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('allow', 'block')),
    PRIMARY KEY (scope_kind, profile_id, group_id)
);

CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    action TEXT NOT NULL CHECK (action IN ('allow', 'block')),
    days TEXT NOT NULL CHECK (days IN ('daily', 'weekdays', 'weekends')),
    start_hour INTEGER NOT NULL CHECK (start_hour >= 0 AND start_hour <= 23),
    start_min INTEGER NOT NULL CHECK (start_min >= 0 AND start_min <= 59),
    end_hour INTEGER NOT NULL CHECK (end_hour >= 0 AND end_hour <= 23),
    end_min INTEGER NOT NULL CHECK (end_min >= 0 AND end_min <= 59)
);

CREATE TABLE IF NOT EXISTS overrides (
    id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    action TEXT NOT NULL CHECK (action IN ('allow', 'block')),
    expires_at_unix INTEGER NOT NULL,
    note TEXT NULL
);
"#;

/// Stored device record persisted in SQLite.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredDevice {
    pub id: DeviceId,
    pub display_name: String,
    pub profile_id: Option<ProfileId>,
    pub mac: Option<MacAddr>,
    pub ip: IpAddr,
}

/// Stored service group toggle (e.g., block `youtube` for profile `kids` or household).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredServiceGroup {
    pub scope: RuleScope,
    pub group_id: String,
    pub action: Action,
}

/// Household settings a backup DNS peer mirrors from its primary. `None` leaves a table as is.
#[derive(Clone, Debug, Default)]
pub struct HouseholdTables {
    pub service_groups: Option<Vec<StoredServiceGroup>>,
    pub schedules: Option<Vec<ScheduleRule>>,
    pub devices: Option<Vec<StoredDevice>>,
}

pub(crate) fn replace_household_tables(
    conn: &rusqlite::Connection,
    tables: &HouseholdTables,
) -> Result<(), StorageError> {
    if let Some(groups) = &tables.service_groups {
        conn.execute("DELETE FROM service_groups", [])?;
        for g in groups {
            write_service_group(conn, &g.scope, &g.group_id, g.action)?;
        }
    }
    if let Some(schedules) = &tables.schedules {
        conn.execute("DELETE FROM schedules", [])?;
        for rule in schedules {
            write_schedule(conn, rule)?;
        }
    }
    if let Some(devices) = &tables.devices {
        conn.execute("DELETE FROM devices", [])?;
        for dev in devices {
            write_device(conn, dev)?;
        }
    }
    Ok(())
}

fn service_group_key(scope: &RuleScope) -> (&'static str, &str) {
    match scope {
        RuleScope::Household => ("household", ""),
        RuleScope::Profile(pid) => ("profile", pid.as_str()),
    }
}

fn write_service_group(
    conn: &rusqlite::Connection,
    scope: &RuleScope,
    group_id: &str,
    action: Action,
) -> Result<(), StorageError> {
    let (scope_kind, profile_id) = service_group_key(scope);
    conn.execute(
        "INSERT INTO service_groups (scope_kind, profile_id, group_id, action)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(scope_kind, profile_id, group_id)
         DO UPDATE SET action = excluded.action",
        params![scope_kind, profile_id, group_id, action_to_str(action)],
    )?;
    Ok(())
}

fn write_device(conn: &rusqlite::Connection, dev: &StoredDevice) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO devices (id, display_name, profile_id, mac, ip)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               display_name = excluded.display_name,
               profile_id = excluded.profile_id,
               mac = excluded.mac,
               ip = excluded.ip",
        params![
            dev.id.as_str(),
            dev.display_name,
            dev.profile_id.as_ref().map(ProfileId::as_str),
            dev.mac.map(|m| m.to_string()),
            dev.ip.to_string(),
        ],
    )?;
    Ok(())
}

fn write_schedule(conn: &rusqlite::Connection, rule: &ScheduleRule) -> Result<(), StorageError> {
    let days_str = match rule.window.days {
        DaySet::Daily => "daily",
        DaySet::Weekdays => "weekdays",
        DaySet::Weekends => "weekends",
        DaySet::Custom(_) => "daily",
    };
    let sh = (rule.window.start_minute / 60) as i64;
    let sm = (rule.window.start_minute % 60) as i64;
    let eh = (rule.window.end_minute / 60) as i64;
    let em = (rule.window.end_minute % 60) as i64;
    conn.execute(
            "INSERT INTO schedules (id, profile_id, action, days, start_hour, start_min, end_hour, end_min)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
               profile_id = excluded.profile_id,
               action = excluded.action,
               days = excluded.days,
               start_hour = excluded.start_hour,
               start_min = excluded.start_min,
               end_hour = excluded.end_hour,
               end_min = excluded.end_min",
            params![
                rule.id,
                rule.profile_id.as_str(),
                action_to_str(rule.action),
                days_str,
                sh,
                sm,
                eh,
                em,
            ],
        )?;
    Ok(())
}

impl Store {
    /// Atomically delete a profile (cascades its profile rules, schedules, overrides, and unassigns devices).
    pub fn delete_profile(&mut self, id: &ProfileId) -> Result<bool, StorageError> {
        let changed = self
            .conn
            .execute("DELETE FROM profiles WHERE id = ?1", params![id.as_str()])?;
        self.conn.execute(
            "DELETE FROM service_groups WHERE scope_kind = 'profile' AND profile_id = ?1",
            params![id.as_str()],
        )?;
        Ok(changed > 0)
    }

    /// Save or update a manually registered device.
    pub fn upsert_device(&mut self, dev: &StoredDevice) -> Result<(), StorageError> {
        write_device(&self.conn, dev)
    }

    pub fn delete_device(&mut self, id: &DeviceId) -> Result<bool, StorageError> {
        let changed = self
            .conn
            .execute("DELETE FROM devices WHERE id = ?1", params![id.as_str()])?;
        Ok(changed > 0)
    }

    pub fn load_devices(&self) -> Result<Vec<StoredDevice>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, display_name, profile_id, mac, ip FROM devices ORDER BY id")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id_raw, display_name, profile_raw, mac_raw, ip_raw) = row?;
            let id = DeviceId::new(&id_raw).ok_or_else(|| {
                StorageError::CorruptData(format!("invalid device id '{id_raw}'"))
            })?;
            let profile_id = match profile_raw {
                Some(p) => Some(ProfileId::new(&p).ok_or_else(|| {
                    StorageError::CorruptData(format!("invalid profile id '{p}'"))
                })?),
                None => None,
            };
            let mac = match mac_raw {
                Some(m) => Some(MacAddr::parse(&m).ok_or_else(|| {
                    StorageError::CorruptData(format!("invalid MAC address '{m}'"))
                })?),
                None => None,
            };
            let ip: IpAddr = ip_raw
                .parse()
                .map_err(|_| StorageError::CorruptData(format!("invalid device IP '{ip_raw}'")))?;
            out.push(StoredDevice {
                id,
                display_name,
                profile_id,
                mac,
                ip,
            });
        }
        Ok(out)
    }

    /// Build a live [`DeviceRegistry`] from stored device records.
    pub fn load_device_registry(&self) -> Result<DeviceRegistry, StorageError> {
        let mut reg = DeviceRegistry::new(UnknownDevicePolicy::UseHouseholdDefault);
        for d in self.load_devices()? {
            let mut reserved_ips = BTreeSet::new();
            reserved_ips.insert(d.ip);
            reg.register_device(Device {
                id: d.id,
                display_name: d.display_name,
                profile_id: d.profile_id,
                mac: d.mac,
                reserved_ips,
                observed_ips: BTreeSet::new(),
                is_shared_proxy: false,
                is_new: false,
            });
        }
        Ok(reg)
    }

    /// Build a live [`DeviceRegistry`] including the saved `unknown_device_policy` (NK-1016).
    pub fn load_device_registry_with_policy(&self) -> Result<DeviceRegistry, StorageError> {
        let mut reg = self.load_device_registry()?;
        let block_all = self
            .get_setting("unknown_device_policy")?
            .is_some_and(|v| v.trim() == "block_all");
        if block_all {
            reg.set_unknown_policy(UnknownDevicePolicy::BlockAll);
        } else {
            reg.set_unknown_policy(UnknownDevicePolicy::UseHouseholdDefault);
        }
        Ok(reg)
    }

    /// Enable or clear a built-in service group toggle (e.g., `youtube`, `tiktok`, `roblox`).
    pub fn set_service_group(
        &mut self,
        scope: &RuleScope,
        group_id: &str,
        action: Option<Action>,
    ) -> Result<(), StorageError> {
        if find_service_group(group_id).is_none() {
            return Err(StorageError::CorruptData(format!(
                "unknown service group '{group_id}'"
            )));
        }
        match action {
            Some(act) => write_service_group(&self.conn, scope, group_id, act)?,
            None => {
                let (scope_kind, profile_id) = service_group_key(scope);
                self.conn.execute(
                    "DELETE FROM service_groups
                     WHERE scope_kind = ?1 AND profile_id = ?2 AND group_id = ?3",
                    params![scope_kind, profile_id, group_id],
                )?;
            }
        }
        Ok(())
    }

    pub fn load_service_groups(&self) -> Result<Vec<StoredServiceGroup>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT scope_kind, profile_id, group_id, action FROM service_groups ORDER BY scope_kind, profile_id, group_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (kind, pid_raw, group_id, action_raw) = row?;
            let scope = match kind.as_str() {
                "household" => RuleScope::Household,
                "profile" => RuleScope::Profile(ProfileId::new(&pid_raw).ok_or_else(|| {
                    StorageError::CorruptData(format!("invalid profile id '{pid_raw}'"))
                })?),
                other => {
                    return Err(StorageError::CorruptData(format!(
                        "invalid service group scope '{other}'"
                    )));
                }
            };
            let action = action_from_str(&action_raw)?;
            out.push(StoredServiceGroup {
                scope,
                group_id,
                action,
            });
        }
        Ok(out)
    }

    /// Build the effective [`PolicySnapshot`] combining explicit user rules with expanded
    /// service-group rules. Explicit user rules take precedence over generated group rules
    /// on identical `(scope, pattern)`.
    pub fn load_effective_snapshot(&self) -> Result<PolicySnapshot, StorageError> {
        let base = load_snapshot_from_conn(&self.conn)?;
        let profiles = self.load_profiles()?;
        let groups = self.load_service_groups()?;

        let mut rules = base.rules().to_vec();
        let mut occupied: HashMap<(RuleScope, DomainPattern), ()> = rules
            .iter()
            .map(|r| ((r.scope.clone(), r.pattern.clone()), ()))
            .collect();

        for g in groups {
            let Some(def) = find_service_group(&g.group_id) else {
                continue;
            };
            let scope_tag = match &g.scope {
                RuleScope::Household => "hh".to_owned(),
                RuleScope::Profile(pid) => format!("p-{}", pid.as_str()),
            };
            for (idx, raw_pat) in def.patterns.iter().enumerate() {
                let Ok(pattern) = DomainPattern::parse(raw_pat) else {
                    continue;
                };
                let key = (g.scope.clone(), pattern.clone());
                if occupied.contains_key(&key) {
                    continue;
                }
                let raw_id = format!("svc-{scope_tag}-{}-{idx}", g.group_id);
                let Some(id) = RuleId::new(raw_id) else {
                    continue;
                };
                occupied.insert(key, ());
                rules.push(Rule {
                    id,
                    scope: g.scope.clone(),
                    pattern,
                    action: g.action,
                    note: Some(format!("Service group: {}", def.display_name)),
                });
            }
        }

        Ok(PolicySnapshot::new(
            base.revision(),
            base.household_default(),
            profiles,
            rules,
        )?)
    }

    /// Save or update a recurring schedule rule.
    pub fn upsert_schedule(&mut self, rule: &ScheduleRule) -> Result<(), StorageError> {
        write_schedule(&self.conn, rule)
    }

    pub fn delete_schedule(&mut self, id: &str) -> Result<bool, StorageError> {
        let changed = self
            .conn
            .execute("DELETE FROM schedules WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    pub fn load_schedules(&self) -> Result<Vec<ScheduleRule>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, profile_id, action, days, start_hour, start_min, end_hour, end_min
             FROM schedules ORDER BY id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, pid_raw, act_raw, days_raw, sh, sm, eh, em) = row?;
            let profile_id = ProfileId::new(&pid_raw).ok_or_else(|| {
                StorageError::CorruptData(format!("invalid profile id '{pid_raw}'"))
            })?;
            let action = action_from_str(&act_raw)?;
            let days = match days_raw.as_str() {
                "daily" => DaySet::Daily,
                "weekdays" => DaySet::Weekdays,
                "weekends" => DaySet::Weekends,
                other => {
                    return Err(StorageError::CorruptData(format!(
                        "invalid schedule days '{other}'"
                    )));
                }
            };
            let window =
                TimeWindow::new(days, sh as u8, sm as u8, eh as u8, em as u8).ok_or_else(|| {
                    StorageError::CorruptData(format!("invalid time window on schedule '{id}'"))
                })?;
            out.push(ScheduleRule {
                id,
                profile_id,
                action,
                window,
            });
        }
        Ok(out)
    }

    /// Save a temporary pause or exception. It replaces any other override for the profile, so
    /// the newest choice wins even when an older one would expire later.
    pub fn upsert_override(&mut self, ov: &TemporaryOverride) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM overrides WHERE profile_id = ?1",
            params![ov.profile_id.as_str()],
        )?;
        tx.execute(
            "INSERT INTO overrides (id, profile_id, action, expires_at_unix, note)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               profile_id = excluded.profile_id,
               action = excluded.action,
               expires_at_unix = excluded.expires_at_unix,
               note = excluded.note",
            params![
                ov.id,
                ov.profile_id.as_str(),
                action_to_str(ov.action),
                ov.expires_at_unix,
                ov.note.as_deref(),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_overrides_for_profile(
        &mut self,
        profile_id: &ProfileId,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "DELETE FROM overrides WHERE profile_id = ?1",
            params![profile_id.as_str()],
        )?;
        Ok(())
    }

    pub fn load_overrides(&self) -> Result<Vec<TemporaryOverride>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, profile_id, action, expires_at_unix, note FROM overrides ORDER BY expires_at_unix DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, pid_raw, act_raw, expires_at_unix, note) = row?;
            let profile_id = ProfileId::new(&pid_raw).ok_or_else(|| {
                StorageError::CorruptData(format!("invalid profile id '{pid_raw}'"))
            })?;
            let action = action_from_str(&act_raw)?;
            out.push(TemporaryOverride {
                id,
                profile_id,
                action,
                expires_at_unix,
                note,
            });
        }
        Ok(out)
    }

    /// Return the list of built-in service group definitions.
    pub fn builtin_service_groups(&self) -> &'static [kaaval_policy::groups::ServiceGroup] {
        BUILTIN_SERVICE_GROUPS
    }
}

pub(crate) fn sync_profiles_preserving_fks(
    tx: &rusqlite::Transaction<'_>,
    profiles: &[kaaval_policy::ProfilePolicy],
) -> Result<(), rusqlite::Error> {
    let keep: BTreeSet<&str> = profiles.iter().map(|p| p.id.as_str()).collect();
    let existing: Vec<String> = {
        let mut stmt = tx.prepare("SELECT id FROM profiles")?;
        let rows = stmt
            .query_map([], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    for id in existing {
        if !keep.contains(id.as_str()) {
            tx.execute("DELETE FROM profiles WHERE id = ?1", params![id])?;
        }
    }
    for profile in profiles {
        tx.execute(
            "INSERT INTO profiles (id, default_action) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET default_action = excluded.default_action",
            params![profile.id.as_str(), action_to_str(profile.default_action)],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod policy_registry_tests {
    use crate::Store;

    #[test]
    fn load_device_registry_with_policy_preserves_block_all_and_loopback_safeguard() {
        let mut store = Store::open_in_memory().unwrap();
        let default_reg = store.load_device_registry_with_policy().unwrap();
        assert!(
            !default_reg
                .resolve_client("192.0.2.99".parse().unwrap())
                .block_all
        );

        store
            .set_setting("unknown_device_policy", "block_all")
            .unwrap();
        let block_reg = store.load_device_registry_with_policy().unwrap();
        assert!(
            block_reg
                .resolve_client("192.0.2.99".parse().unwrap())
                .block_all
        );
        assert!(
            !block_reg
                .resolve_client("127.0.0.1".parse().unwrap())
                .block_all
        );
    }

    #[test]
    fn load_device_registry_with_policy_fails_on_settings_read_error() {
        let store = Store::open_in_memory().unwrap();
        store.conn.execute("DROP TABLE settings", []).unwrap();
        assert!(store.load_device_registry_with_policy().is_err());
    }
}
