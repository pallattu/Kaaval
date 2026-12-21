//! Restricted local quarantine store (`NK-967`).
//!
//! Uses only the Rust standard library (`NK-962`). Moves matched files into a
//! private directory (`0700` / `0600` on Unix), refuses to overwrite existing
//! files during restore, and records an append-only audit trail.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub stored_name: String,
    pub rule_id: String,
    pub timestamp_unix: i64,
    pub byte_len: u64,
    /// Original Unix permission mode bits (e.g., `0o755`), restored on recovery.
    pub original_mode: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuarantineError {
    Io(String),
    NotFound(String),
    DestinationExists(PathBuf),
    InvalidEntry(String),
}

impl fmt::Display for QuarantineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "quarantine I/O error: {msg}"),
            Self::NotFound(id) => write!(f, "quarantine item '{id}' not found"),
            Self::DestinationExists(path) => write!(
                f,
                "refusing to overwrite existing file '{}'",
                path.display()
            ),
            Self::InvalidEntry(msg) => write!(f, "invalid quarantine entry: {msg}"),
        }
    }
}

impl std::error::Error for QuarantineError {}

pub struct QuarantineStore {
    root: PathBuf,
}

impl QuarantineStore {
    pub fn open(root: &Path) -> Result<Self, QuarantineError> {
        fs::create_dir_all(root).map_err(|e| QuarantineError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
        }
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    fn manifest_path(&self) -> PathBuf {
        self.root.join("manifest.tsv")
    }

    fn audit_path(&self) -> PathBuf {
        self.root.join("audit.log")
    }

    fn append_audit(
        &self,
        ts: i64,
        action: &str,
        id: &str,
        detail: &str,
    ) -> Result<(), QuarantineError> {
        use std::io::Write;
        let line = format!("{ts}\t{action}\t{id}\t{detail}\n");
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.audit_path())
            .map_err(|e| QuarantineError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(self.audit_path(), fs::Permissions::from_mode(0o600));
        }
        f.write_all(line.as_bytes())
            .map_err(|e| QuarantineError::Io(e.to_string()))
    }

    pub fn list(&self) -> Result<Vec<QuarantineEntry>, QuarantineError> {
        let path = self.manifest_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path).map_err(|e| QuarantineError::Io(e.to_string()))?;
        let mut out = Vec::new();
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() != 6 && parts.len() != 7 {
                return Err(QuarantineError::InvalidEntry(
                    "expected 6 or 7 columns".to_owned(),
                ));
            }
            let timestamp_unix = parts[4]
                .parse::<i64>()
                .map_err(|_| QuarantineError::InvalidEntry("bad timestamp".to_owned()))?;
            let byte_len = parts[5]
                .parse::<u64>()
                .map_err(|_| QuarantineError::InvalidEntry("bad byte length".to_owned()))?;
            let original_mode = if parts.len() == 7 && !parts[6].trim().is_empty() {
                Some(
                    u32::from_str_radix(parts[6].trim(), 8)
                        .map_err(|_| QuarantineError::InvalidEntry("bad octal mode".to_owned()))?,
                )
            } else {
                None
            };
            out.push(QuarantineEntry {
                id: parts[0].to_owned(),
                original_path: PathBuf::from(parts[1]),
                stored_name: parts[2].to_owned(),
                rule_id: parts[3].to_owned(),
                timestamp_unix,
                byte_len,
                original_mode,
            });
        }
        Ok(out)
    }

    fn save_manifest(&self, entries: &[QuarantineEntry]) -> Result<(), QuarantineError> {
        use std::fmt::Write as _;
        let mut raw = String::new();
        for e in entries {
            let mode_str = e
                .original_mode
                .map(|m| format!("{m:04o}"))
                .unwrap_or_default();
            let _ = writeln!(
                raw,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                e.id,
                e.original_path.display(),
                e.stored_name,
                e.rule_id,
                e.timestamp_unix,
                e.byte_len,
                mode_str
            );
        }
        let tmp = self.root.join("manifest.tsv.tmp");
        fs::write(&tmp, raw.as_bytes()).map_err(|e| QuarantineError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, self.manifest_path()).map_err(|e| QuarantineError::Io(e.to_string()))
    }

    pub fn isolate_file(
        &self,
        source: &Path,
        rule_id: &str,
        timestamp_unix: i64,
    ) -> Result<QuarantineEntry, QuarantineError> {
        let mut entries = self.list()?;
        let id = format!("q-{timestamp_unix}-{}", entries.len() + 1);
        let stored_name = format!("{id}.bin");
        let dest = self.root.join(&stored_name);

        let original_mode = capture_unix_mode(source);
        let bytes = fs::read(source).map_err(|e| QuarantineError::Io(e.to_string()))?;
        let byte_len = bytes.len() as u64;
        fs::write(&dest, &bytes).map_err(|e| QuarantineError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
        }
        fs::remove_file(source).map_err(|e| QuarantineError::Io(e.to_string()))?;

        let entry = QuarantineEntry {
            id: id.clone(),
            original_path: source.to_path_buf(),
            stored_name,
            rule_id: rule_id.to_owned(),
            timestamp_unix,
            byte_len,
            original_mode,
        };
        entries.push(entry.clone());
        self.save_manifest(&entries)?;
        self.append_audit(
            timestamp_unix,
            "ISOLATE",
            &id,
            &source.display().to_string(),
        )?;
        Ok(entry)
    }

    /// Restore a quarantined file ONLY if the destination path does not already exist.
    pub fn restore(&self, id: &str, timestamp_unix: i64) -> Result<PathBuf, QuarantineError> {
        let mut entries = self.list()?;
        let Some(pos) = entries.iter().position(|e| e.id == id) else {
            return Err(QuarantineError::NotFound(id.to_owned()));
        };
        let entry = entries[pos].clone();
        if entry.original_path.exists() {
            return Err(QuarantineError::DestinationExists(entry.original_path));
        }
        if let Some(parent) = entry.original_path.parent() {
            fs::create_dir_all(parent).map_err(|e| QuarantineError::Io(e.to_string()))?;
        }
        let stored = self.root.join(&entry.stored_name);
        let bytes = fs::read(&stored).map_err(|e| QuarantineError::Io(e.to_string()))?;
        fs::write(&entry.original_path, bytes).map_err(|e| QuarantineError::Io(e.to_string()))?;
        restore_unix_mode(&entry.original_path, entry.original_mode);
        let _ = fs::remove_file(&stored);

        entries.remove(pos);
        self.save_manifest(&entries)?;
        self.append_audit(
            timestamp_unix,
            "RESTORE",
            id,
            &entry.original_path.display().to_string(),
        )?;
        Ok(entry.original_path)
    }

    pub fn delete_permanently(&self, id: &str, timestamp_unix: i64) -> Result<(), QuarantineError> {
        let mut entries = self.list()?;
        let Some(pos) = entries.iter().position(|e| e.id == id) else {
            return Err(QuarantineError::NotFound(id.to_owned()));
        };
        let entry = entries.remove(pos);
        let stored = self.root.join(&entry.stored_name);
        if stored.exists() {
            fs::remove_file(&stored).map_err(|e| QuarantineError::Io(e.to_string()))?;
        }
        self.save_manifest(&entries)?;
        self.append_audit(
            timestamp_unix,
            "DELETE",
            id,
            &entry.original_path.display().to_string(),
        )
    }

    pub fn read_audit_log(&self) -> Result<String, QuarantineError> {
        let path = self.audit_path();
        if !path.exists() {
            return Ok(String::new());
        }
        fs::read_to_string(path).map_err(|e| QuarantineError::Io(e.to_string()))
    }
}

fn capture_unix_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .ok()
            .map(|m| m.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

fn restore_unix_mode(path: &Path, mode: Option<u32>) {
    #[cfg(unix)]
    {
        if let Some(bits) = mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(bits));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kaaval-quarantine-{tag}-{n}"));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn isolates_restores_without_overwrite_and_audits() {
        let base = tmp_dir("flow");
        let qdir = base.join("qstore");
        let file = base.join("sample.txt");
        fs::write(&file, b"harmless synthetic test content").expect("write");

        let store = QuarantineStore::open(&qdir).expect("open");
        let entry = store
            .isolate_file(&file, "KVL-SYNTH-1", 1000)
            .expect("isolate");
        assert!(!file.exists());
        assert_eq!(store.list().expect("list").len(), 1);

        // If a newer file now exists at the original path, restore must refuse.
        fs::write(&file, b"newer user file").expect("write newer");
        assert!(matches!(
            store.restore(&entry.id, 1005),
            Err(QuarantineError::DestinationExists(_))
        ));
        assert_eq!(fs::read(&file).expect("read newer"), b"newer user file");

        // Removing the newer file lets restore succeed.
        fs::remove_file(&file).expect("remove newer");
        let restored = store.restore(&entry.id, 1010).expect("restore");
        assert_eq!(restored, file);
        assert_eq!(
            fs::read(&file).expect("read restored"),
            b"harmless synthetic test content"
        );
        assert!(store.list().expect("list empty").is_empty());

        let log = store.read_audit_log().expect("audit");
        assert!(log.contains("ISOLATE"));
        assert!(log.contains("RESTORE"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn deletes_permanently_and_records_audit() {
        let base = tmp_dir("del");
        let file = base.join("drop.txt");
        fs::write(&file, b"delete me").expect("write");

        let store = QuarantineStore::open(&base.join("q")).expect("open");
        let entry = store
            .isolate_file(&file, "KVL-SYNTH-2", 2000)
            .expect("isolate");
        store.delete_permanently(&entry.id, 2005).expect("delete");
        assert!(store.list().expect("list").is_empty());
        assert!(store.read_audit_log().expect("audit").contains("DELETE"));

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn preserves_unix_mode_bits_and_reads_legacy_six_column_manifest() {
        use std::os::unix::fs::PermissionsExt;

        let base = tmp_dir("modes");
        let qdir = base.join("q");
        let file = base.join("helper.sh");
        fs::write(&file, b"#!/bin/sh\necho harmless\n").expect("write");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).expect("chmod");

        let store = QuarantineStore::open(&qdir).expect("open");
        let entry = store
            .isolate_file(&file, "KVL-SYNTH-MODE", 3000)
            .expect("isolate");
        assert_eq!(entry.original_mode, Some(0o755));

        // Stored copy must remain locked at 0o600 while quarantined.
        let stored_mode = fs::metadata(qdir.join(&entry.stored_name))
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(stored_mode, 0o600);

        store.restore(&entry.id, 3010).expect("restore");
        let restored_mode = fs::metadata(&file)
            .expect("restored meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(restored_mode, 0o755);

        // Legacy 6-column manifest remains readable.
        fs::write(
            qdir.join("manifest.tsv"),
            "q-old-1\t/tmp/old.txt\tq-old-1.bin\tKVL-OLD\t100\t12\n",
        )
        .expect("legacy");
        let legacy = store.list().expect("list legacy");
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].original_mode, None);

        let _ = fs::remove_dir_all(&base);
    }
}
