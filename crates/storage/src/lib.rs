//! Persist versioned policy snapshots and local settings. Own schema migrations.

mod activity;
mod v2;

use std::fmt;
use std::path::Path;

use kaaval_core::{Action, DomainPattern, ProfileId, Rule, RuleId, RuleScope};
use kaaval_policy::{PolicyError, PolicySnapshot, ProfilePolicy};
use rusqlite::backup::Backup;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};

pub use activity::{
    ActivityStore, StoredActivityEntry, DEFAULT_ACTIVITY_MAX_ROWS, DEFAULT_ACTIVITY_RETENTION_SECS,
};
pub use v2::{HouseholdTables, StoredDevice, StoredServiceGroup};

/// Latest SQLite schema version supported by this crate.
pub const CURRENT_SCHEMA_VERSION: u32 = 2;

const MIGRATION_V1: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY,
    default_action TEXT NOT NULL CHECK (default_action IN ('allow', 'block'))
);

CREATE TABLE IF NOT EXISTS rules (
    id TEXT PRIMARY KEY,
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('household', 'profile')),
    profile_id TEXT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    pattern TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('allow', 'block')),
    note TEXT NULL,
    CHECK (
        (scope_kind = 'household' AND profile_id IS NULL) OR
        (scope_kind = 'profile' AND profile_id IS NOT NULL)
    )
);

CREATE TABLE IF NOT EXISTS policy_revisions (
    revision INTEGER PRIMARY KEY,
    household_default TEXT NOT NULL CHECK (household_default IN ('allow', 'block')),
    rule_count INTEGER NOT NULL
);

INSERT OR IGNORE INTO meta (key, value) VALUES ('active_revision', '0');
INSERT OR IGNORE INTO meta (key, value) VALUES ('household_default', 'allow');
INSERT OR IGNORE INTO policy_revisions (revision, household_default, rule_count)
    VALUES (0, 'allow', 0);
"#;

/// Errors returned by the local SQLite storage layer.
#[derive(Debug)]
pub enum StorageError {
    Sqlite(rusqlite::Error),
    Policy(PolicyError),
    CorruptData(String),
    IncompatibleSchema { found: u32, max_supported: u32 },
    IntegrityCheckFailed(String),
    Io(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(err) => write!(f, "SQLite error: {err}"),
            Self::Policy(err) => write!(f, "policy validation error: {err}"),
            Self::CorruptData(msg) => write!(f, "corrupt stored data: {msg}"),
            Self::IncompatibleSchema {
                found,
                max_supported,
            } => write!(
                f,
                "unsupported schema version {found} (max supported {max_supported})"
            ),
            Self::IntegrityCheckFailed(msg) => write!(f, "SQLite integrity check failed: {msg}"),
            Self::Io(msg) => write!(f, "storage I/O error: {msg}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<rusqlite::Error> for StorageError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}

impl From<PolicyError> for StorageError {
    fn from(value: PolicyError) -> Self {
        Self::Policy(value)
    }
}

impl From<std::io::Error> for StorageError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

/// Create a database file, or tighten an existing one, so only its owner can read it (`NK-1124`).
///
/// It holds password, session, passkey and enrollment secrets. SQLite gives new `-wal` and
/// `-shm` files the same mode as the database; ones left by an older release are tightened here.
fn restrict_to_owner(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.as_os_str().to_owned();
            file.push(suffix);
            // Only the owner may change the mode. Another permitted user can still open it.
            let _ = std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Persistent SQLite store for Kaaval policy revisions and local settings.
///
/// No raw browsing history is stored in this database.
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Open (or create) a persistent SQLite database at `path` and run pending migrations.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        restrict_to_owner(path)?;
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        Self::init(conn)
    }

    /// Open an isolated in-memory database (useful for tests).
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(mut conn: Connection) -> Result<Self, StorageError> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        run_migrations(&mut conn)?;
        Ok(Self { conn })
    }

    /// Return the currently applied schema version.
    pub fn schema_version(&self) -> Result<u32, StorageError> {
        let exists: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
            [],
            |row| row.get(0),
        )?;
        if exists == 0 {
            return Ok(0);
        }
        let version: Option<u32> =
            self.conn
                .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                    row.get(0)
                })?;
        Ok(version.unwrap_or(0))
    }

    /// Load and re-validate the active [`PolicySnapshot`].
    pub fn load_active_snapshot(&self) -> Result<PolicySnapshot, StorageError> {
        load_snapshot_from_conn(&self.conn)
    }

    /// Return the current policy revision number.
    pub fn active_revision(&self) -> Result<u64, StorageError> {
        let raw: String = self.conn.query_row(
            "SELECT value FROM meta WHERE key = 'active_revision'",
            [],
            |row| row.get(0),
        )?;
        raw.parse::<u64>()
            .map_err(|_| StorageError::CorruptData(format!("invalid active_revision '{raw}'")))
    }

    /// Atomically replace the active policy snapshot and increment its revision.
    ///
    /// Returns the newly committed, validated [`PolicySnapshot`]. If validation or
    /// any write fails, the previous revision remains untouched.
    pub fn commit_snapshot(
        &mut self,
        household_default: Action,
        profiles: Vec<ProfilePolicy>,
        rules: Vec<Rule>,
    ) -> Result<PolicySnapshot, StorageError> {
        self.commit_synced_snapshot(
            household_default,
            profiles,
            rules,
            &[],
            &v2::HouseholdTables::default(),
        )
    }

    /// Like [`Self::commit_snapshot`], but also writes `settings` and mirrors `tables` in the
    /// same transaction.
    pub fn commit_synced_snapshot(
        &mut self,
        household_default: Action,
        profiles: Vec<ProfilePolicy>,
        rules: Vec<Rule>,
        settings: &[(&str, &str)],
        tables: &v2::HouseholdTables,
    ) -> Result<PolicySnapshot, StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_rev: String = tx.query_row(
            "SELECT value FROM meta WHERE key = 'active_revision'",
            [],
            |row| row.get(0),
        )?;
        let next_rev = current_rev
            .parse::<u64>()
            .map_err(|_| {
                StorageError::CorruptData(format!("invalid active_revision '{current_rev}'"))
            })?
            .saturating_add(1);

        // Validate completely before writing any row.
        let validated = PolicySnapshot::new(next_rev, household_default, profiles.clone(), rules)?;

        tx.execute("DELETE FROM rules", [])?;
        v2::sync_profiles_preserving_fks(&tx, &profiles)?;

        for rule in validated.rules() {
            let (scope_kind, profile_id) = match &rule.scope {
                RuleScope::Household => ("household", None),
                RuleScope::Profile(pid) => ("profile", Some(pid.as_str())),
            };
            tx.execute(
                "INSERT INTO rules (id, scope_kind, profile_id, pattern, action, note)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    rule.id.as_str(),
                    scope_kind,
                    profile_id,
                    rule.pattern.to_string(),
                    action_to_str(rule.action),
                    rule.note.as_deref(),
                ],
            )?;
        }

        tx.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'active_revision'",
            params![next_rev.to_string()],
        )?;
        tx.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'household_default'",
            params![action_to_str(household_default)],
        )?;
        tx.execute(
            "INSERT INTO policy_revisions (revision, household_default, rule_count)
             VALUES (?1, ?2, ?3)",
            params![
                next_rev as i64,
                action_to_str(household_default),
                validated.rules().len() as i64,
            ],
        )?;

        v2::replace_household_tables(&tx, tables)?;
        for (key, value) in settings {
            tx.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
        }

        tx.commit()?;
        Ok(validated)
    }

    /// Atomically add or update a rule against the current policy snapshot.
    pub fn upsert_rule(&mut self, rule: Rule) -> Result<PolicySnapshot, StorageError> {
        let current = self.load_active_snapshot()?;
        let profiles = self.load_profiles()?;
        let mut rules = current.rules().to_vec();
        if let Some(pos) = rules.iter().position(|existing| existing.id == rule.id) {
            rules[pos] = rule;
        } else {
            rules.push(rule);
        }
        self.commit_snapshot(current.household_default(), profiles, rules)
    }

    /// Atomically delete a rule by ID. Returns `Ok(None)` if the rule did not exist.
    pub fn delete_rule(&mut self, id: &RuleId) -> Result<Option<PolicySnapshot>, StorageError> {
        let current = self.load_active_snapshot()?;
        let profiles = self.load_profiles()?;
        let mut rules = current.rules().to_vec();
        let before = rules.len();
        rules.retain(|r| &r.id != id);
        if rules.len() == before {
            return Ok(None);
        }
        let updated = self.commit_snapshot(current.household_default(), profiles, rules)?;
        Ok(Some(updated))
    }

    /// Atomically add or update a profile policy.
    pub fn upsert_profile(
        &mut self,
        profile: ProfilePolicy,
    ) -> Result<PolicySnapshot, StorageError> {
        let current = self.load_active_snapshot()?;
        let mut profiles = self.load_profiles()?;
        if let Some(pos) = profiles.iter().position(|p| p.id == profile.id) {
            profiles[pos] = profile;
        } else {
            profiles.push(profile);
        }
        let rules = current.rules().to_vec();
        self.commit_snapshot(current.household_default(), profiles, rules)
    }

    /// List all stored profiles sorted by ID.
    pub fn load_profiles(&self) -> Result<Vec<ProfilePolicy>, StorageError> {
        load_profiles_from_conn(&self.conn)
    }

    /// Read a local setting value by key.
    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StorageError> {
        self.conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(StorageError::from)
    }

    /// Write or update a local setting value.
    pub fn set_setting(&mut self, key: &str, value: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Create a consistent online SQLite backup at `dest_path` and verify its integrity.
    pub fn backup_to(&self, dest_path: &Path) -> Result<(), StorageError> {
        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        restrict_to_owner(dest_path)?;
        let mut dest = Connection::open(dest_path)?;
        {
            let backup = Backup::new(&self.conn, &mut dest)?;
            backup.step(-1)?;
        }
        verify_integrity(&dest)?;
        Ok(())
    }

    /// Validate a backup file completely before restoring it atomically into this store.
    pub fn restore_from(&mut self, backup_path: &Path) -> Result<PolicySnapshot, StorageError> {
        self.restore_from_with_settings(backup_path, &[])
    }

    /// Like [`Self::restore_from`], but `settings` replace the backup's values. They are applied
    /// to a staged copy first, so live data never holds the backup's own values.
    ///
    /// The restored policy gets a revision above both the live one and the backup's, because
    /// backup DNS peers refuse a revision lower than the last one they applied.
    pub fn restore_from_with_settings(
        &mut self,
        backup_path: &Path,
        settings: &[(&str, String)],
    ) -> Result<PolicySnapshot, StorageError> {
        let src = Connection::open_with_flags(backup_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        verify_integrity(&src)?;
        let version = read_schema_version(&src)?;
        if version == 0 || version > CURRENT_SCHEMA_VERSION {
            return Err(StorageError::IncompatibleSchema {
                found: version,
                max_supported: CURRENT_SCHEMA_VERSION,
            });
        }
        // Validate the snapshot inside the backup before replacing live data.
        let _ = load_snapshot_from_conn(&src)?;

        let mut staged = Connection::open_in_memory()?;
        {
            let backup = Backup::new(&src, &mut staged)?;
            backup.step(-1)?;
        }
        let mut staged = Self::init(staged)?;
        for (key, value) in settings {
            staged.set_setting(key, value)?;
        }
        let revision = self
            .active_revision()?
            .max(staged.active_revision()?)
            .saturating_add(1);
        let snapshot = staged.load_active_snapshot()?;
        staged.conn.execute(
            "INSERT INTO policy_revisions (revision, household_default, rule_count)
             VALUES (?1, ?2, ?3)",
            params![
                revision as i64,
                action_to_str(snapshot.household_default()),
                snapshot.rules().len() as i64,
            ],
        )?;
        staged.conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'active_revision'",
            params![revision.to_string()],
        )?;
        {
            let backup = Backup::new(&staged.conn, &mut self.conn)?;
            backup.step(-1)?;
        }
        self.conn.pragma_update(None, "foreign_keys", "ON")?;
        self.load_active_snapshot()
    }
}

fn run_migrations(conn: &mut Connection) -> Result<(), StorageError> {
    let current = read_schema_version(conn)?;
    if current > CURRENT_SCHEMA_VERSION {
        return Err(StorageError::IncompatibleSchema {
            found: current,
            max_supported: CURRENT_SCHEMA_VERSION,
        });
    }
    if current < 1 {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(MIGRATION_V1)?;
        tx.execute("INSERT INTO schema_migrations (version) VALUES (1)", [])?;
        tx.commit()?;
    }
    if current < 2 {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(v2::MIGRATION_V2)?;
        tx.execute("INSERT INTO schema_migrations (version) VALUES (2)", [])?;
        tx.commit()?;
    }
    Ok(())
}

fn read_schema_version(conn: &Connection) -> Result<u32, StorageError> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
        [],
        |row| row.get(0),
    )?;
    if exists == 0 {
        return Ok(0);
    }
    let version: Option<u32> =
        conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })?;
    Ok(version.unwrap_or(0))
}

fn verify_integrity(conn: &Connection) -> Result<(), StorageError> {
    let result: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    if result != "ok" {
        return Err(StorageError::IntegrityCheckFailed(result));
    }
    Ok(())
}

fn load_profiles_from_conn(conn: &Connection) -> Result<Vec<ProfilePolicy>, StorageError> {
    let mut stmt = conn.prepare("SELECT id, default_action FROM profiles ORDER BY id")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut profiles = Vec::new();
    for row in rows {
        let (id_raw, default_raw) = row?;
        let id = ProfileId::new(&id_raw)
            .ok_or_else(|| StorageError::CorruptData(format!("invalid profile id '{id_raw}'")))?;
        let default_action = action_from_str(&default_raw)?;
        profiles.push(ProfilePolicy { id, default_action });
    }
    Ok(profiles)
}

fn load_snapshot_from_conn(conn: &Connection) -> Result<PolicySnapshot, StorageError> {
    let rev_raw: String = conn.query_row(
        "SELECT value FROM meta WHERE key = 'active_revision'",
        [],
        |row| row.get(0),
    )?;
    let revision = rev_raw
        .parse::<u64>()
        .map_err(|_| StorageError::CorruptData(format!("invalid active_revision '{rev_raw}'")))?;

    let default_raw: String = conn.query_row(
        "SELECT value FROM meta WHERE key = 'household_default'",
        [],
        |row| row.get(0),
    )?;
    let household_default = action_from_str(&default_raw)?;
    let profiles = load_profiles_from_conn(conn)?;

    let mut stmt = conn.prepare(
        "SELECT id, scope_kind, profile_id, pattern, action, note FROM rules ORDER BY id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, Option<String>>(5)?,
        ))
    })?;

    let mut rules = Vec::new();
    for row in rows {
        let (id_raw, scope_kind, profile_raw, pattern_raw, action_raw, note) = row?;
        let id = RuleId::new(&id_raw)
            .ok_or_else(|| StorageError::CorruptData(format!("invalid rule id '{id_raw}'")))?;
        let scope = match scope_kind.as_str() {
            "household" => RuleScope::Household,
            "profile" => {
                let raw_pid = profile_raw.ok_or_else(|| {
                    StorageError::CorruptData(format!("profile rule '{id}' missing profile_id"))
                })?;
                let pid = ProfileId::new(&raw_pid).ok_or_else(|| {
                    StorageError::CorruptData(format!("invalid profile id '{raw_pid}'"))
                })?;
                RuleScope::Profile(pid)
            }
            other => {
                return Err(StorageError::CorruptData(format!(
                    "unknown scope_kind '{other}'"
                )));
            }
        };
        let pattern = DomainPattern::parse(&pattern_raw).map_err(|e| {
            StorageError::CorruptData(format!("invalid pattern '{pattern_raw}': {e}"))
        })?;
        let action = action_from_str(&action_raw)?;
        rules.push(Rule {
            id,
            scope,
            pattern,
            action,
            note,
        });
    }

    Ok(PolicySnapshot::new(
        revision,
        household_default,
        profiles,
        rules,
    )?)
}

fn action_to_str(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Block => "block",
    }
}

fn action_from_str(raw: &str) -> Result<Action, StorageError> {
    match raw {
        "allow" => Ok(Action::Allow),
        "block" => Ok(Action::Block),
        other => Err(StorageError::CorruptData(format!(
            "invalid action '{other}'"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kaaval-storage-{name}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_rule(id: &str, scope: RuleScope, pattern: &str, action: Action) -> Rule {
        Rule {
            id: RuleId::new(id).unwrap(),
            scope,
            pattern: DomainPattern::parse(pattern).unwrap(),
            action,
            note: Some("synthetic".to_owned()),
        }
    }

    #[test]
    fn migrates_idempotently_and_persists_rules_and_settings() {
        let dir = temp_dir("persist");
        let db_path = dir.join("kaaval.db");

        {
            let mut store = Store::open(&db_path).unwrap();
            assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
            assert_eq!(store.active_revision().unwrap(), 0);

            store.set_setting("bind_addr", "127.0.0.1:5353").unwrap();
            let kids = ProfileId::new("kids").unwrap();
            store
                .upsert_profile(ProfilePolicy {
                    id: kids.clone(),
                    default_action: Action::Allow,
                })
                .unwrap();
            store
                .upsert_rule(sample_rule(
                    "r1",
                    RuleScope::Profile(kids),
                    "*.video.example",
                    Action::Block,
                ))
                .unwrap();
            let rev = store.active_revision().unwrap();
            assert_eq!(rev, 2);
        }

        // Re-open the same database file and confirm state persisted cleanly.
        let store = Store::open(&db_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(store.active_revision().unwrap(), 2);
        assert_eq!(
            store.get_setting("bind_addr").unwrap().as_deref(),
            Some("127.0.0.1:5353")
        );
        let snap = store.load_active_snapshot().unwrap();
        assert_eq!(snap.rules().len(), 1);
        assert_eq!(
            snap.evaluate_str(Some(&ProfileId::new("kids").unwrap()), "clip.video.example")
                .unwrap()
                .action,
            Action::Block
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_atomic_edit_preserves_previous_revision() {
        let mut store = Store::open_in_memory().unwrap();
        store
            .upsert_rule(sample_rule(
                "r1",
                RuleScope::Household,
                "video.example",
                Action::Block,
            ))
            .unwrap();
        assert_eq!(store.active_revision().unwrap(), 1);

        // Conflicting rule must fail and leave revision 1 untouched.
        let err = store.upsert_rule(sample_rule(
            "r2",
            RuleScope::Household,
            "VIDEO.EXAMPLE.",
            Action::Allow,
        ));
        assert!(matches!(
            err,
            Err(StorageError::Policy(PolicyError::ConflictingRule { .. }))
        ));
        assert_eq!(store.active_revision().unwrap(), 1);
        assert_eq!(store.load_active_snapshot().unwrap().rules().len(), 1);

        // Unknown profile must fail cleanly too.
        let err = store.upsert_rule(sample_rule(
            "r3",
            RuleScope::Profile(ProfileId::new("ghost").unwrap()),
            "school.example",
            Action::Allow,
        ));
        assert!(matches!(
            err,
            Err(StorageError::Policy(PolicyError::UnknownProfile { .. }))
        ));
        assert_eq!(store.active_revision().unwrap(), 1);

        // Deleting a missing rule returns Ok(None) without bumping revision.
        assert!(store
            .delete_rule(&RuleId::new("missing").unwrap())
            .unwrap()
            .is_none());
        assert_eq!(store.active_revision().unwrap(), 1);

        // Deleting r1 bumps revision cleanly.
        let after = store
            .delete_rule(&RuleId::new("r1").unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(after.revision(), 2);
        assert!(after.rules().is_empty());
    }

    #[test]
    fn backup_restore_and_corrupt_backup_rejection() {
        let dir = temp_dir("backup");
        let live_path = dir.join("live.db");
        let backup_path = dir.join("backup.db");
        let bad_backup = dir.join("corrupt.db");

        let mut store = Store::open(&live_path).unwrap();
        store
            .upsert_rule(sample_rule(
                "r1",
                RuleScope::Household,
                "video.example",
                Action::Block,
            ))
            .unwrap();
        store.set_setting("mode", "loopback").unwrap();
        store.backup_to(&backup_path).unwrap();

        // Modify live state after backup.
        store
            .delete_rule(&RuleId::new("r1").unwrap())
            .unwrap()
            .unwrap();
        assert!(store.load_active_snapshot().unwrap().rules().is_empty());

        // Attempt to restore corrupt file -> rejected, live DB stays valid.
        std::fs::write(&bad_backup, b"not a sqlite database").unwrap();
        assert!(store.restore_from(&bad_backup).is_err());
        assert_eq!(store.active_revision().unwrap(), 2);

        // Restore valid backup -> rule r1 returns under a revision newer than the live one.
        let restored = store.restore_from(&backup_path).unwrap();
        assert_eq!(restored.revision(), 3);
        assert_eq!(restored.rules().len(), 1);
        assert_eq!(
            store.get_setting("mode").unwrap().as_deref(),
            Some("loopback")
        );

        // Supplied settings replace the backup's values and survive reopening the file.
        store
            .restore_from_with_settings(&backup_path, &[("mode", "kept".to_owned())])
            .unwrap();
        drop(store);
        let reopened = Store::open(&live_path).unwrap();
        assert_eq!(reopened.active_revision().unwrap(), 4);
        assert_eq!(
            reopened.get_setting("mode").unwrap().as_deref(),
            Some("kept")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_persists_profiles_devices_groups_schedules_and_overrides() {
        let mut store = Store::open_in_memory().unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);

        let kids = ProfileId::new("kids").unwrap();
        store
            .upsert_profile(ProfilePolicy {
                id: kids.clone(),
                default_action: Action::Allow,
            })
            .unwrap();
        store
            .set_service_group(
                &RuleScope::Profile(kids.clone()),
                "youtube",
                Some(Action::Block),
            )
            .unwrap();
        let eff = store.load_effective_snapshot().unwrap();
        assert_eq!(
            eff.evaluate_str(Some(&kids), "www.youtube.com")
                .unwrap()
                .action,
            Action::Block
        );
        // Base user rules list stays uncluttered.
        assert!(store.load_active_snapshot().unwrap().rules().is_empty());

        let dev = StoredDevice {
            id: kaaval_devices::DeviceId::new("kids-ipad").unwrap(),
            display_name: "Kids iPad".to_owned(),
            profile_id: Some(kids.clone()),
            mac: kaaval_devices::MacAddr::parse("00:11:22:33:44:55"),
            ip: "192.0.2.25".parse().unwrap(),
        };
        store.upsert_device(&dev).unwrap();
        let reg = store.load_device_registry().unwrap();
        assert_eq!(
            reg.resolve_client("192.0.2.25".parse().unwrap()).profile_id,
            Some(kids.clone())
        );

        let sched = kaaval_scheduler::ScheduleRule {
            id: "bedtime".to_owned(),
            profile_id: kids.clone(),
            action: Action::Block,
            window: kaaval_scheduler::TimeWindow::new(
                kaaval_scheduler::DaySet::Weekdays,
                22,
                0,
                7,
                0,
            )
            .unwrap(),
        };
        store.upsert_schedule(&sched).unwrap();
        assert_eq!(store.load_schedules().unwrap().len(), 1);

        let ov = kaaval_scheduler::TemporaryOverride {
            id: "pause-kids".to_owned(),
            profile_id: kids.clone(),
            action: Action::Block,
            expires_at_unix: 9999,
            note: Some("Dinner".to_owned()),
        };
        // A newer, shorter choice replaces the older one.
        let older = kaaval_scheduler::TemporaryOverride {
            id: "allow-older".to_owned(),
            action: Action::Allow,
            expires_at_unix: ov.expires_at_unix + 7_200,
            ..ov.clone()
        };
        store.upsert_override(&older).unwrap();
        store.upsert_override(&ov).unwrap();
        assert_eq!(store.load_overrides().unwrap(), vec![ov.clone()]);
        assert_eq!(store.load_overrides().unwrap().len(), 1);

        // Updating profile default must NOT cascade-delete its schedules/devices/overrides.
        store
            .upsert_profile(ProfilePolicy {
                id: kids.clone(),
                default_action: Action::Block,
            })
            .unwrap();
        assert_eq!(store.load_schedules().unwrap().len(), 1);
        assert_eq!(store.load_overrides().unwrap().len(), 1);
        assert_eq!(store.load_devices().unwrap().len(), 1);

        // Toggling YouTube off lifts the block.
        store
            .set_service_group(&RuleScope::Profile(kids.clone()), "youtube", None)
            .unwrap();
        let eff2 = store.load_effective_snapshot().unwrap();
        assert_eq!(
            eff2.evaluate_str(Some(&kids), "www.youtube.com")
                .unwrap()
                .action,
            Action::Block // profile default is now Block
        );
    }

    #[cfg(unix)]
    #[test]
    fn databases_and_backups_are_readable_only_by_their_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kaaval-db-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mode = |name: &str| {
            let meta = std::fs::metadata(dir.join(name)).unwrap();
            meta.permissions().mode() & 0o777
        };
        let loosen = |name: &str| {
            let perms = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(dir.join(name), perms).unwrap();
        };

        let store = Store::open(&dir.join("main.db")).unwrap();
        for name in ["main.db", "main.db-wal", "main.db-shm"] {
            assert_eq!(mode(name), 0o600, "{name}");
            loosen(name);
        }
        // An install from an older release is tightened when it next opens.
        let _second = Store::open(&dir.join("main.db")).unwrap();
        for name in ["main.db", "main.db-wal", "main.db-shm"] {
            assert_eq!(mode(name), 0o600, "{name}");
        }

        std::fs::write(dir.join("backup.db"), b"").unwrap();
        loosen("backup.db");
        store.backup_to(&dir.join("backup.db")).unwrap();
        assert_eq!(mode("backup.db"), 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
