//! Restricted local quarantine store (`NK-967`, `NK-1038`).
//!
//! Uses only the Rust standard library and internal `kaaval-signatures` (`NK-962`).
//! - Rejects symlink and non-regular sources on isolation.
//! - Uses atomic exclusive creation (`create_new(true)` / `O_CREAT | O_EXCL`) on restore
//!   to avoid TOCTOU overwrite and dangling-symlink races.
//! - Escapes manifest and audit fields to prevent TSV/newline injection.
//! - Streams files in 64 KiB chunks into a `KVQ1` obfuscated envelope with SHA-256
//!   integrity verification on restore (while remaining compatible with legacy raw `.bin`).

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use kaaval_signatures::{is_same_file, sha256_bytes, Sha256Hasher};

const ENVELOPE_MAGIC: &[u8; 4] = b"KVQ1";
const ENVELOPE_HEADER_LEN: usize = 4 + 32 + 32;
const CHUNK_SIZE: usize = 64 * 1024;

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
    UnsafePath(String),
    IntegrityMismatch(String),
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
            Self::UnsafePath(msg) => write!(f, "refusing unsafe path: {msg}"),
            Self::IntegrityMismatch(id) => {
                write!(f, "quarantine item '{id}' failed integrity verification")
            }
            Self::InvalidEntry(msg) => write!(f, "invalid quarantine entry: {msg}"),
        }
    }
}

impl std::error::Error for QuarantineError {}

pub struct QuarantineStore {
    root: PathBuf,
}

fn escape_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn unescape_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn validate_stored_name(name: &str) -> Result<(), QuarantineError> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(QuarantineError::UnsafePath(format!(
            "invalid stored file name '{name}'"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(QuarantineError::UnsafePath(format!(
            "invalid stored file name '{name}'"
        ))),
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn derive_mask_key(source: &Path, rule_id: &str, timestamp_unix: i64, seq: usize) -> [u8; 32] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let mut h = Sha256Hasher::new();
    h.update(b"kaaval-kvq1-mask-key");
    h.update(&nanos.to_le_bytes());
    h.update(&pid.to_le_bytes());
    h.update(&timestamp_unix.to_le_bytes());
    h.update(&(seq as u64).to_le_bytes());
    h.update(rule_id.as_bytes());
    h.update(source.as_os_str().to_string_lossy().as_bytes());
    h.finalize()
}

fn xor_keystream(
    buf: &mut [u8],
    key: &[u8; 32],
    counter: &mut u64,
    ks: &mut [u8; 32],
    ks_pos: &mut usize,
) {
    for byte in buf.iter_mut() {
        if *ks_pos == 32 {
            let mut block_in = [0u8; 40];
            block_in[..32].copy_from_slice(key);
            block_in[32..].copy_from_slice(&counter.to_le_bytes());
            *ks = sha256_bytes(&block_in);
            *counter = counter.wrapping_add(1);
            *ks_pos = 0;
        }
        *byte ^= ks[*ks_pos];
        *ks_pos += 1;
    }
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
        let line = format!(
            "{ts}\t{}\t{}\t{}\n",
            escape_field(action),
            escape_field(id),
            escape_field(detail)
        );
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
            let stored_name = unescape_field(parts[2]);
            validate_stored_name(&stored_name)?;
            out.push(QuarantineEntry {
                id: unescape_field(parts[0]),
                original_path: PathBuf::from(unescape_field(parts[1])),
                stored_name,
                rule_id: unescape_field(parts[3]),
                timestamp_unix,
                byte_len,
                original_mode,
            });
        }
        Ok(out)
    }

    fn is_listed(&self, id: &str) -> bool {
        self.list()
            .map_or(true, |entries| entries.iter().any(|e| e.id == id))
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
                escape_field(&e.id),
                escape_field(&e.original_path.to_string_lossy()),
                escape_field(&e.stored_name),
                escape_field(&e.rule_id),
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
        let (mut src_file, meta) =
            kaaval_signatures::open_regular_file(source).map_err(|e| match e.kind() {
                io::ErrorKind::InvalidInput => QuarantineError::UnsafePath(format!(
                    "refusing to quarantine '{}': {e}",
                    source.display()
                )),
                _ => QuarantineError::Io(e.to_string()),
            })?;

        let mut entries = self.list()?;
        let seq = entries.len() + 1;
        let id = format!("q-{timestamp_unix}-{seq}");
        let stored_name = format!("{id}.bin");
        let dest = self.root.join(&stored_name);

        let original_mode = capture_unix_mode(&meta);
        let key = derive_mask_key(source, rule_id, timestamp_unix, seq);

        let mut dst_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .map_err(|e| QuarantineError::Io(e.to_string()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
        }

        // Write KVQ1 envelope header placeholder; patch SHA-256 digest after streaming.
        let write_result = (|| -> Result<(u64, [u8; 32]), QuarantineError> {
            let mut header = [0u8; ENVELOPE_HEADER_LEN];
            header[..4].copy_from_slice(ENVELOPE_MAGIC);
            header[4..36].copy_from_slice(&key);
            dst_file
                .write_all(&header)
                .map_err(|e| QuarantineError::Io(e.to_string()))?;

            let mut buf = [0u8; CHUNK_SIZE];
            let mut hasher = Sha256Hasher::new();
            let mut byte_len: u64 = 0;
            let mut counter: u64 = 0;
            let mut ks = [0u8; 32];
            let mut ks_pos: usize = 32;

            loop {
                let n = src_file
                    .read(&mut buf)
                    .map_err(|e| QuarantineError::Io(e.to_string()))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                byte_len = byte_len.saturating_add(n as u64);
                xor_keystream(&mut buf[..n], &key, &mut counter, &mut ks, &mut ks_pos);
                dst_file
                    .write_all(&buf[..n])
                    .map_err(|e| QuarantineError::Io(e.to_string()))?;
            }
            let digest = hasher.finalize();
            use std::io::Seek;
            dst_file
                .seek(io::SeekFrom::Start(36))
                .map_err(|e| QuarantineError::Io(e.to_string()))?;
            dst_file
                .write_all(&digest)
                .map_err(|e| QuarantineError::Io(e.to_string()))?;
            dst_file
                .sync_all()
                .map_err(|e| QuarantineError::Io(e.to_string()))?;
            Ok((byte_len, digest))
        })();

        let (byte_len, _digest) = match write_result {
            Ok(v) => v,
            Err(err) => {
                let _ = fs::remove_file(&dest);
                return Err(err);
            }
        };
        drop(src_file);
        drop(dst_file);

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
        // Record the item before removing the original, so a failure never leaves a stored copy
        // that is not listed. Undo everything if any step fails.
        let recorded = self
            .save_manifest(&entries)
            .and_then(|()| {
                self.append_audit(timestamp_unix, "ISOLATE", &id, &source.to_string_lossy())
            })
            .and_then(|()| {
                // Remove only the file that was copied, not one that replaced it meanwhile.
                let now =
                    fs::symlink_metadata(source).map_err(|e| QuarantineError::Io(e.to_string()))?;
                if !is_same_file(&meta, &now) {
                    return Err(QuarantineError::UnsafePath(format!(
                        "'{}' changed while it was being quarantined",
                        source.display()
                    )));
                }
                fs::remove_file(source).map_err(|e| QuarantineError::Io(e.to_string()))
            });
        if let Err(err) = recorded {
            entries.pop();
            if self.save_manifest(&entries).is_ok() || !self.is_listed(&id) {
                let _ = fs::remove_file(&dest);
            }
            let _ = self.append_audit(timestamp_unix, "ISOLATE_FAILED", &id, &err.to_string());
            return Err(err);
        }
        Ok(entry)
    }

    /// Restore a quarantined file atomically ONLY if the destination path does not exist.
    pub fn restore(&self, id: &str, timestamp_unix: i64) -> Result<PathBuf, QuarantineError> {
        let mut entries = self.list()?;
        let Some(pos) = entries.iter().position(|e| e.id == id) else {
            return Err(QuarantineError::NotFound(id.to_owned()));
        };
        let entry = entries[pos].clone();
        validate_stored_name(&entry.stored_name)?;

        let stored = self.root.join(&entry.stored_name);
        let mut src = fs::File::open(&stored).map_err(|e| QuarantineError::Io(e.to_string()))?;

        let target = prepare_restore_target(&entry.original_path)?;

        // Open exclusively (O_CREAT | O_EXCL on Unix) so existing files or dangling
        // symlinks fail atomically without a TOCTOU window.
        let mut dst = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(QuarantineError::DestinationExists(entry.original_path));
            }
            Err(e) => return Err(QuarantineError::Io(e.to_string())),
        };

        let restore_result = (|| -> Result<(), QuarantineError> {
            let mut prefix = [0u8; 4];
            let prefix_len = read_up_to(&mut src, &mut prefix)
                .map_err(|e| QuarantineError::Io(e.to_string()))?;
            let is_envelope = prefix_len == 4 && &prefix == ENVELOPE_MAGIC;

            if is_envelope {
                let mut rest_hdr = [0u8; ENVELOPE_HEADER_LEN - 4];
                src.read_exact(&mut rest_hdr)
                    .map_err(|_| QuarantineError::IntegrityMismatch(id.to_owned()))?;
                let key: [u8; 32] = rest_hdr[..32].try_into().expect("32 bytes");
                let expected_sha: [u8; 32] = rest_hdr[32..64].try_into().expect("32 bytes");

                let mut buf = [0u8; CHUNK_SIZE];
                let mut hasher = Sha256Hasher::new();
                let mut counter: u64 = 0;
                let mut ks = [0u8; 32];
                let mut ks_pos: usize = 32;

                loop {
                    let n = src
                        .read(&mut buf)
                        .map_err(|e| QuarantineError::Io(e.to_string()))?;
                    if n == 0 {
                        break;
                    }
                    xor_keystream(&mut buf[..n], &key, &mut counter, &mut ks, &mut ks_pos);
                    hasher.update(&buf[..n]);
                    dst.write_all(&buf[..n])
                        .map_err(|e| QuarantineError::Io(e.to_string()))?;
                }
                let actual_sha = hasher.finalize();
                if !ct_eq_32(&actual_sha, &expected_sha) {
                    return Err(QuarantineError::IntegrityMismatch(id.to_owned()));
                }
            } else {
                // Legacy raw `.bin` quarantine item fallback.
                if prefix_len > 0 {
                    dst.write_all(&prefix[..prefix_len])
                        .map_err(|e| QuarantineError::Io(e.to_string()))?;
                }
                let mut buf = [0u8; CHUNK_SIZE];
                loop {
                    let n = src
                        .read(&mut buf)
                        .map_err(|e| QuarantineError::Io(e.to_string()))?;
                    if n == 0 {
                        break;
                    }
                    dst.write_all(&buf[..n])
                        .map_err(|e| QuarantineError::Io(e.to_string()))?;
                }
            }
            dst.sync_all()
                .map_err(|e| QuarantineError::Io(e.to_string()))?;
            Ok(())
        })();

        if let Err(err) = restore_result {
            drop(dst);
            let _ = fs::remove_file(&target);
            return Err(err);
        }

        restore_unix_mode(&dst, entry.original_mode);
        drop(dst);
        let _ = fs::remove_file(&stored);

        entries.remove(pos);
        self.save_manifest(&entries)?;
        self.append_audit(
            timestamp_unix,
            "RESTORE",
            id,
            &entry.original_path.to_string_lossy(),
        )?;
        Ok(entry.original_path)
    }

    pub fn delete_permanently(&self, id: &str, timestamp_unix: i64) -> Result<(), QuarantineError> {
        let mut entries = self.list()?;
        let Some(pos) = entries.iter().position(|e| e.id == id) else {
            return Err(QuarantineError::NotFound(id.to_owned()));
        };
        let entry = entries.remove(pos);
        validate_stored_name(&entry.stored_name)?;
        let stored = self.root.join(&entry.stored_name);
        if stored.exists() {
            fs::remove_file(&stored).map_err(|e| QuarantineError::Io(e.to_string()))?;
        }
        self.save_manifest(&entries)?;
        self.append_audit(
            timestamp_unix,
            "DELETE",
            id,
            &entry.original_path.to_string_lossy(),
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

fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn capture_unix_mode(meta: &fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// Restore read, write and execute bits, but never setuid, setgid or sticky: Kaaval may run as
/// root, and would otherwise turn a quarantined file into a program that runs as root.
fn restore_unix_mode(file: &fs::File, mode: Option<u32>) {
    #[cfg(unix)]
    {
        if let Some(bits) = mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(bits & 0o777));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode);
    }
}

/// Create the folder for a restored file and return the path to write, without symlinks.
///
/// A symlink in the folder path could send the file somewhere else. Links owned by root, such
/// as `/tmp` on macOS, are part of the system and allowed.
fn prepare_restore_target(original: &Path) -> Result<PathBuf, QuarantineError> {
    let io_err = |e: io::Error| QuarantineError::Io(e.to_string());
    let (Some(parent), Some(name)) = (original.parent(), original.file_name()) else {
        return Err(QuarantineError::UnsafePath("no file name".to_owned()));
    };
    refuse_user_symlinks(parent)?;
    fs::create_dir_all(parent).map_err(io_err)?;
    // Check again: the folders may have been missing before.
    refuse_user_symlinks(parent)?;
    Ok(fs::canonicalize(parent).map_err(io_err)?.join(name))
}

fn refuse_user_symlinks(folder: &Path) -> Result<(), QuarantineError> {
    #[cfg(unix)]
    for part in folder.ancestors() {
        use std::os::unix::fs::MetadataExt;
        if fs::symlink_metadata(part).is_ok_and(|m| m.file_type().is_symlink() && m.uid() != 0) {
            return Err(QuarantineError::UnsafePath(format!(
                "'{}' is a symbolic link",
                part.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = folder;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn failed_manifest_or_audit_write_keeps_the_original_file() {
        for blocked in ["manifest.tsv.tmp", "audit.log"] {
            let base = tmp_dir("unrecorded");
            let qdir = base.join("qstore");
            let file = base.join("sample.txt");
            fs::write(&file, b"harmless").expect("write");
            let store = QuarantineStore::open(&qdir).expect("open");
            // A directory at this path makes the write fail on every platform.
            fs::create_dir(qdir.join(blocked)).expect("block");

            assert!(store.isolate_file(&file, "KVL-SYNTH-1", 1000).is_err());
            assert_eq!(fs::read(&file).expect("original kept"), b"harmless");
            assert!(store.list().expect("list").is_empty());
            assert!(!qdir.join("q-1000-1.bin").exists());
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn isolates_into_kvq1_envelope_restores_without_overwrite_and_audits() {
        let base = tmp_dir("flow");
        let qdir = base.join("qstore");
        let file = base.join("sample.txt");
        let marker = b"harmless synthetic quarantine payload marker";
        fs::write(&file, marker).expect("write");

        let store = QuarantineStore::open(&qdir).expect("open");
        let entry = store
            .isolate_file(&file, "KVL-SYNTH-1", 1000)
            .expect("isolate");
        assert!(!file.exists());
        assert_eq!(store.list().expect("list").len(), 1);

        // Stored bytes must use KVQ1 envelope and not contain raw marker text.
        let stored_bytes = fs::read(qdir.join(&entry.stored_name)).expect("read stored");
        assert!(stored_bytes.starts_with(ENVELOPE_MAGIC));
        assert!(!stored_bytes
            .windows(marker.len())
            .any(|w| w == marker.as_slice()));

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
        assert_eq!(fs::read(&file).expect("read restored"), marker);
        assert!(store.list().expect("list empty").is_empty());

        let log = store.read_audit_log().expect("audit");
        assert!(log.contains("ISOLATE"));
        assert!(log.contains("RESTORE"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn tampered_envelope_fails_integrity_check_and_cleans_up_destination() {
        let base = tmp_dir("tamper");
        let qdir = base.join("qstore");
        let file = base.join("sample.bin");
        fs::write(&file, b"original trusted bytes").expect("write");

        let store = QuarantineStore::open(&qdir).expect("open");
        let entry = store
            .isolate_file(&file, "KVL-SYNTH-TAMPER", 1500)
            .expect("isolate");

        let stored_path = qdir.join(&entry.stored_name);
        let mut bytes = fs::read(&stored_path).expect("read");
        *bytes.last_mut().expect("non-empty") ^= 0xff;
        fs::write(&stored_path, &bytes).expect("write tampered");

        assert!(matches!(
            store.restore(&entry.id, 1510),
            Err(QuarantineError::IntegrityMismatch(_))
        ));
        assert!(!file.exists());
        assert_eq!(store.list().expect("still listed").len(), 1);

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_source_and_dangling_symlink_restore_target() {
        let base = tmp_dir("symlink");
        let qdir = base.join("q");
        let target = base.join("victim.txt");
        let link = base.join("evil-link.txt");
        fs::write(&target, b"do not touch").expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let store = QuarantineStore::open(&qdir).expect("open");
        assert!(matches!(
            store.isolate_file(&link, "KVL-SYM", 1800),
            Err(QuarantineError::UnsafePath(_))
        ));
        assert_eq!(fs::read(&target).expect("target intact"), b"do not touch");

        let real = base.join("real.txt");
        fs::write(&real, b"real content").expect("write real");
        let entry = store
            .isolate_file(&real, "KVL-REAL", 1810)
            .expect("isolate real");

        // Replace original path with a dangling symlink before restore.
        let dangling_dest = base.join("nonexistent-target.txt");
        std::os::unix::fs::symlink(&dangling_dest, &real).expect("dangling link");
        assert!(matches!(
            store.restore(&entry.id, 1820),
            Err(QuarantineError::DestinationExists(_))
        ));
        assert!(!dangling_dest.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn escapes_manifest_fields_and_blocks_stored_name_traversal() {
        let sample = "dir/name\twith\nline\r\\end";
        assert_eq!(unescape_field(&escape_field(sample)), sample);

        let base = tmp_dir("escape");
        let qdir = base.join("q");
        let store = QuarantineStore::open(&qdir).expect("open");

        #[cfg(unix)]
        {
            let weird_file = base.join("name\twith\ncontrol.txt");
            fs::write(&weird_file, b"payload").expect("write");
            let _entry = store
                .isolate_file(&weird_file, "KVL\t1\n2", 2000)
                .expect("isolate");
            let listed = store.list().expect("list");
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].original_path, weird_file);
            assert_eq!(listed[0].rule_id, "KVL\t1\n2");
        }

        // Reject manifest rows with path traversal in stored_name.
        fs::write(
            qdir.join("manifest.tsv"),
            "q-bad\t/tmp/x\t../escape.bin\tKVL-BAD\t100\t12\n",
        )
        .expect("write traversal");
        assert!(matches!(store.list(), Err(QuarantineError::UnsafePath(_))));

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
    fn preserves_unix_mode_bits_and_reads_legacy_six_column_manifest_and_raw_bin() {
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

        // Legacy 6-column manifest + raw `.bin` remains readable and restorable.
        let legacy_dest = base.join("old.txt");
        fs::write(qdir.join("q-old-1.bin"), b"legacy plain").expect("raw bin");
        fs::write(
            qdir.join("manifest.tsv"),
            format!(
                "q-old-1\t{}\tq-old-1.bin\tKVL-OLD\t100\t12\n",
                legacy_dest.display()
            ),
        )
        .expect("legacy");
        let legacy = store.list().expect("list legacy");
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].original_mode, None);
        store.restore("q-old-1", 3020).expect("restore legacy");
        assert_eq!(
            fs::read(&legacy_dest).expect("read legacy"),
            b"legacy plain"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn restore_drops_setuid_and_refuses_a_symlinked_folder() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = tmp_dir("unsafe-restore");
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        let file = home.join("tool");
        fs::write(&file, b"synthetic").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o4755)).unwrap();
        let store = QuarantineStore::open(&root.join("store")).unwrap();
        let id = store.isolate_file(&file, "R", 1).unwrap().id;

        // The folder is replaced by a link to another place. This test may run as root, whose
        // links are allowed.
        let elsewhere = root.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::remove_dir(&home).unwrap();
        symlink(&elsewhere, &home).unwrap();
        if std::os::unix::fs::MetadataExt::uid(&fs::symlink_metadata(&home).unwrap()) != 0 {
            let err = store.restore(&id, 2).unwrap_err();
            assert!(matches!(err, QuarantineError::UnsafePath(_)), "{err}");
            assert!(!elsewhere.join("tool").exists());
        }

        fs::remove_file(&home).unwrap();
        store.restore(&id, 3).unwrap();
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o755);
        let _ = fs::remove_dir_all(&root);
    }
}
