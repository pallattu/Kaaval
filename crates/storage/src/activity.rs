//! Dedicated lightweight SQLite store (`activity.db`) for recent DNS activity entries.
//!
//! Kept strictly separate from the policy database (`kaaval.db`) so configuration
//! backups never include browsing history, while enabling restart persistence and
//! optional multi-node deduplicated sync.

use std::path::Path;

use rusqlite::{params, Connection};

use crate::StorageError;

/// Maximum rows retained in `activity.db` after pruning.
pub const DEFAULT_ACTIVITY_MAX_ROWS: usize = 10_000;

/// Default retention window (24 hours) for persisted activity rows.
pub const DEFAULT_ACTIVITY_RETENTION_SECS: i64 = 86_400;

/// Single DNS activity record persisted for local restart durability and opt-in peer sync.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredActivityEntry {
    pub node_id: String,
    pub timestamp_unix: i64,
    pub client_ip: String,
    pub profile_id: Option<String>,
    pub domain: String,
    pub action: String,
    pub reason: String,
}

const ACTIVITY_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS activity_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id TEXT NOT NULL,
    timestamp_unix INTEGER NOT NULL,
    client_ip TEXT NOT NULL,
    profile_id TEXT NULL,
    domain TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('allow', 'block')),
    reason TEXT NOT NULL,
    UNIQUE (node_id, timestamp_unix, client_ip, domain, action)
);
CREATE INDEX IF NOT EXISTS idx_activity_ts ON activity_entries (timestamp_unix, id);
"#;

/// Lightweight SQLite-backed store for recent DNS activity entries.
pub struct ActivityStore {
    conn: Connection,
}

impl ActivityStore {
    /// Open or create `activity.db` at `path` with WAL mode and restrictive permissions on Unix.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(path) {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
        Self::init(conn)
    }

    /// Open an isolated in-memory activity database (used in tests).
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, StorageError> {
        conn.execute_batch(ACTIVITY_SCHEMA)?;
        Ok(Self { conn })
    }

    /// Persist a batch of entries (deduplicated per node), prune expired rows, and enforce `max_rows`.
    /// Returns the number of newly inserted rows.
    pub fn record_batch(
        &mut self,
        entries: &[StoredActivityEntry],
        now_unix: i64,
        retention_secs: i64,
        max_rows: usize,
    ) -> Result<usize, StorageError> {
        let tx = self.conn.transaction()?;
        let mut inserted = 0usize;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO activity_entries \
                 (node_id, timestamp_unix, client_ip, profile_id, domain, action, reason) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for e in entries {
                if e.action != "allow" && e.action != "block" {
                    continue;
                }
                let changed = stmt.execute(params![
                    e.node_id,
                    e.timestamp_unix,
                    e.client_ip,
                    e.profile_id,
                    e.domain,
                    e.action,
                    e.reason,
                ])?;
                inserted += changed;
            }
        }
        let cutoff = now_unix.saturating_sub(retention_secs);
        tx.execute(
            "DELETE FROM activity_entries WHERE timestamp_unix < ?1",
            params![cutoff],
        )?;
        if max_rows == 0 {
            tx.execute("DELETE FROM activity_entries", [])?;
        } else {
            let cap = i64::try_from(max_rows).unwrap_or(i64::MAX);
            tx.execute(
                "DELETE FROM activity_entries WHERE id NOT IN (\
                    SELECT id FROM activity_entries ORDER BY timestamp_unix DESC, id DESC LIMIT ?1\
                 )",
                params![cap],
            )?;
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// Return recent unexpired entries ordered newest first.
    pub fn recent(
        &mut self,
        now_unix: i64,
        retention_secs: i64,
        limit: usize,
    ) -> Result<Vec<StoredActivityEntry>, StorageError> {
        let cutoff = now_unix.saturating_sub(retention_secs);
        self.conn.execute(
            "DELETE FROM activity_entries WHERE timestamp_unix < ?1",
            params![cutoff],
        )?;
        let cap = i64::try_from(limit.clamp(1, DEFAULT_ACTIVITY_MAX_ROWS)).unwrap_or(1_000);
        let mut stmt = self.conn.prepare(
            "SELECT node_id, timestamp_unix, client_ip, profile_id, domain, action, reason \
             FROM activity_entries WHERE timestamp_unix >= ?1 \
             ORDER BY timestamp_unix DESC, id DESC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![cutoff, cap], row_to_entry)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Delete activity rows older than `retention_secs` relative to `now_unix` (NK-1019).
    pub fn prune_expired(
        &mut self,
        now_unix: i64,
        retention_secs: i64,
    ) -> Result<usize, StorageError> {
        let cutoff = now_unix.saturating_sub(retention_secs);
        let removed = self.conn.execute(
            "DELETE FROM activity_entries WHERE timestamp_unix < ?1",
            params![cutoff],
        )?;
        Ok(removed)
    }

    /// Return entries with `timestamp_unix >= max(since_unix, now_unix - retention_secs)`
    /// ordered oldest first for incremental peer sync, pruning expired rows first (NK-1019).
    pub fn since_retained(
        &mut self,
        since_unix: i64,
        now_unix: i64,
        retention_secs: i64,
        limit: usize,
    ) -> Result<Vec<StoredActivityEntry>, StorageError> {
        self.prune_expired(now_unix, retention_secs)?;
        let effective_since = since_unix.max(now_unix.saturating_sub(retention_secs));
        self.since(effective_since, limit)
    }

    /// Return entries with `timestamp_unix >= since_unix` ordered oldest first for incremental peer sync.
    pub fn since(
        &mut self,
        since_unix: i64,
        limit: usize,
    ) -> Result<Vec<StoredActivityEntry>, StorageError> {
        let cap = i64::try_from(limit.clamp(1, 1_000)).unwrap_or(200);
        let mut stmt = self.conn.prepare(
            "SELECT node_id, timestamp_unix, client_ip, profile_id, domain, action, reason \
             FROM activity_entries WHERE timestamp_unix >= ?1 \
             ORDER BY timestamp_unix ASC, id ASC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![since_unix, cap], row_to_entry)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Delete every stored activity record immediately.
    pub fn clear(&mut self) -> Result<(), StorageError> {
        self.conn.execute("DELETE FROM activity_entries", [])?;
        Ok(())
    }

    /// Return the total count of stored activity rows.
    pub fn count(&self) -> Result<usize, StorageError> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM activity_entries", [], |r| r.get(0))?;
        Ok(usize::try_from(n).unwrap_or(0))
    }
}

fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredActivityEntry> {
    Ok(StoredActivityEntry {
        node_id: row.get(0)?,
        timestamp_unix: row.get(1)?,
        client_ip: row.get(2)?,
        profile_id: row.get(3)?,
        domain: row.get(4)?,
        action: row.get(5)?,
        reason: row.get(6)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(node: &str, ts: i64, domain: &str, action: &str) -> StoredActivityEntry {
        StoredActivityEntry {
            node_id: node.to_owned(),
            timestamp_unix: ts,
            client_ip: "192.0.2.10".to_owned(),
            profile_id: Some("kids".to_owned()),
            domain: domain.to_owned(),
            action: action.to_owned(),
            reason: "rule".to_owned(),
        }
    }

    #[test]
    fn deduplicates_prunes_and_supports_incremental_sync() {
        let mut store = ActivityStore::open_in_memory().unwrap();
        let batch = vec![
            mk("node-a", 1_000, "old.example", "allow"),
            mk("node-a", 5_000, "a.example", "allow"),
            mk("node-a", 5_000, "a.example", "allow"), // duplicate ignored
            mk("node-b", 5_000, "a.example", "allow"), // different node kept
            mk("node-a", 5_100, "b.example", "block"),
        ];
        let inserted = store.record_batch(&batch, 5_200, 1_000, 10).unwrap();
        assert_eq!(inserted, 4);
        // old.example (1_000 < 4_200) pruned automatically
        assert_eq!(store.count().unwrap(), 3);

        let recent = store.recent(5_200, 1_000, 10).unwrap();
        assert_eq!(recent[0].domain, "b.example");

        let delta = store.since(5_050, 10).unwrap();
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].domain, "b.example");

        // NK-1019: Idle prune and retained peer reads enforce cutoff even for since_unix=0.
        let retained = store.since_retained(0, 100_000, 86_400, 50).unwrap();
        assert!(retained.is_empty());
        assert_eq!(store.count().unwrap(), 0);

        store.clear().unwrap();
        assert_eq!(store.count().unwrap(), 0);
    }

    #[test]
    fn enforces_max_rows_cap_keeping_newest() {
        let mut store = ActivityStore::open_in_memory().unwrap();
        let entries = vec![
            mk("n1", 100, "one.example", "allow"),
            mk("n1", 200, "two.example", "allow"),
            mk("n1", 300, "three.example", "allow"),
        ];
        store.record_batch(&entries, 300, 1_000, 2).unwrap();
        let kept = store.recent(300, 1_000, 10).unwrap();
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].domain, "three.example");
        assert_eq!(kept[1].domain, "two.example");
    }
}
