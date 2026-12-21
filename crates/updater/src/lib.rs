//! Verified atomic definition database updater and rollback manager (`NK-966`).
//!
//! Uses only the Rust standard library and `kaaval-signatures` (`NK-962`).
//! Validates format compatibility, SHA-256 digest, `KVSIG1` syntax, and
//! monotonic revision before atomic activation, keeping `.prev` for rollback.

pub mod app_update;

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use kaaval_signatures::{SignatureDb, FORMAT_MAGIC};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateManifest {
    pub revision: u64,
    pub sha256_hex: String,
    pub format: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateOutcome {
    pub previous_revision: Option<u64>,
    pub active_revision: u64,
    pub rule_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    IncompatibleFormat(String),
    DigestMismatch,
    InvalidPayload(String),
    RevisionMismatch { expected: u64, actual: u64 },
    Downgrade { current: u64, incoming: u64 },
    NoRollbackAvailable,
    Io(String),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IncompatibleFormat(fmt_name) => write!(f, "incompatible format '{fmt_name}'"),
            Self::DigestMismatch => write!(f, "definition payload SHA-256 verification failed"),
            Self::InvalidPayload(msg) => write!(f, "invalid definition payload: {msg}"),
            Self::RevisionMismatch { expected, actual } => {
                write!(
                    f,
                    "revision mismatch: manifest={expected}, payload={actual}"
                )
            }
            Self::Downgrade { current, incoming } => {
                write!(f, "refusing downgrade from rev {current} to rev {incoming}")
            }
            Self::NoRollbackAvailable => write!(f, "no previous definition database for rollback"),
            Self::Io(msg) => write!(f, "updater I/O error: {msg}"),
        }
    }
}

impl std::error::Error for UpdateError {}

pub struct DefinitionUpdater {
    active_path: PathBuf,
}

impl DefinitionUpdater {
    pub fn new(active_path: &Path) -> Self {
        Self {
            active_path: active_path.to_path_buf(),
        }
    }

    pub fn active_path(&self) -> &Path {
        &self.active_path
    }

    fn backup_path(&self) -> PathBuf {
        let mut p = self.active_path.as_os_str().to_os_string();
        p.push(".prev");
        PathBuf::from(p)
    }

    fn temp_path(&self) -> PathBuf {
        let mut p = self.active_path.as_os_str().to_os_string();
        p.push(".tmp");
        PathBuf::from(p)
    }

    pub fn current_revision(&self) -> Option<u64> {
        SignatureDb::load_file(&self.active_path)
            .ok()
            .map(|db| db.revision)
    }

    pub fn apply_update(
        &self,
        payload: &[u8],
        manifest: &UpdateManifest,
    ) -> Result<UpdateOutcome, UpdateError> {
        if manifest.format.trim() != FORMAT_MAGIC {
            return Err(UpdateError::IncompatibleFormat(manifest.format.clone()));
        }

        let actual_hex = sha256_hex(payload);
        let expected_hex = manifest.sha256_hex.trim().to_ascii_lowercase();
        if !ct_eq(actual_hex.as_bytes(), expected_hex.as_bytes()) {
            return Err(UpdateError::DigestMismatch);
        }

        let text = std::str::from_utf8(payload)
            .map_err(|_| UpdateError::InvalidPayload("payload is not valid UTF-8".to_owned()))?;
        let db =
            SignatureDb::parse(text).map_err(|e| UpdateError::InvalidPayload(e.to_string()))?;
        if db.revision != manifest.revision {
            return Err(UpdateError::RevisionMismatch {
                expected: manifest.revision,
                actual: db.revision,
            });
        }

        let previous_revision = self.current_revision();
        if let Some(current) = previous_revision {
            if db.revision < current {
                return Err(UpdateError::Downgrade {
                    current,
                    incoming: db.revision,
                });
            }
        }

        if let Some(parent) = self.active_path.parent() {
            fs::create_dir_all(parent).map_err(|e| UpdateError::Io(e.to_string()))?;
        }

        if self.active_path.exists() {
            let bak = self.backup_path();
            fs::copy(&self.active_path, &bak).map_err(|e| UpdateError::Io(e.to_string()))?;
            set_private_perms(&bak);
        }

        let tmp = self.temp_path();
        fs::write(&tmp, payload).map_err(|e| UpdateError::Io(e.to_string()))?;
        set_private_perms(&tmp);
        fs::rename(&tmp, &self.active_path).map_err(|e| UpdateError::Io(e.to_string()))?;

        Ok(UpdateOutcome {
            previous_revision,
            active_revision: db.revision,
            rule_count: db.rules.len(),
        })
    }

    pub fn rollback(&self) -> Result<u64, UpdateError> {
        let bak = self.backup_path();
        if !bak.exists() {
            return Err(UpdateError::NoRollbackAvailable);
        }
        let db = SignatureDb::load_file(&bak)
            .map_err(|e| UpdateError::InvalidPayload(format!("backup invalid: {e}")))?;
        let tmp = self.temp_path();
        fs::copy(&bak, &tmp).map_err(|e| UpdateError::Io(e.to_string()))?;
        set_private_perms(&tmp);
        fs::rename(&tmp, &self.active_path).map_err(|e| UpdateError::Io(e.to_string()))?;
        Ok(db.revision)
    }
}

fn set_private_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Pure-Rust FIPS 180-4 SHA-256 returning lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for word in h {
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_path(tag: &str) -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir()
            .join(format!("kaaval-updater-{tag}-{n}"))
            .join("kaaval.kvsig")
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn activates_verified_update_rejects_tampering_and_rolls_back() {
        let active = tmp_path("flow");
        let updater = DefinitionUpdater::new(&active);

        let v1 = b"KVSIG1\nrevision=1\nrule\tKVL-U1\thigh\tTest\t4142\n";
        let m1 = UpdateManifest {
            revision: 1,
            sha256_hex: sha256_hex(v1),
            format: "KVSIG1".to_owned(),
        };
        let o1 = updater.apply_update(v1, &m1).expect("install v1");
        assert_eq!(o1.active_revision, 1);

        // Tampered payload must be rejected and leave v1 untouched.
        let tampered = b"KVSIG1\nrevision=2\nrule\tKVL-U2\thigh\tBad\t4143\n";
        let m_bad = UpdateManifest {
            revision: 2,
            sha256_hex: "00".repeat(32),
            format: "KVSIG1".to_owned(),
        };
        assert_eq!(
            updater.apply_update(tampered, &m_bad),
            Err(UpdateError::DigestMismatch)
        );
        assert_eq!(updater.current_revision(), Some(1));

        // Valid v2 upgrades cleanly and keeps v1 for rollback.
        let v2 = b"KVSIG1\nrevision=2\nrule\tKVL-U2\thigh\tGood\t4344\n";
        let m2 = UpdateManifest {
            revision: 2,
            sha256_hex: sha256_hex(v2),
            format: "KVSIG1".to_owned(),
        };
        let o2 = updater.apply_update(v2, &m2).expect("upgrade v2");
        assert_eq!(o2.previous_revision, Some(1));
        assert_eq!(o2.active_revision, 2);

        // Downgrade to v1 rejected.
        assert!(matches!(
            updater.apply_update(v1, &m1),
            Err(UpdateError::Downgrade {
                current: 2,
                incoming: 1
            })
        ));

        // Explicit rollback restores v1.
        assert_eq!(updater.rollback().expect("rollback"), 1);
        assert_eq!(updater.current_revision(), Some(1));

        if let Some(dir) = active.parent() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}
