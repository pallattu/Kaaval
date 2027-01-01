//! Verified atomic definition database updater and rollback manager (`NK-966`).
//!
//! Uses only the Rust standard library and `kaaval-signatures` (`NK-962`).
//! Validates format compatibility, SHA-256 digest, `KVSIG1` syntax, and
//! monotonic revision before atomic activation, keeping `.prev` for rollback.

pub mod app_update;
pub mod ed25519;

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

pub use kaaval_signatures::sha256_hex;
use kaaval_signatures::{SignatureDb, FORMAT_MAGIC};

/// Public halves of the keys that sign published definitions (`NK-1132`).
///
/// To rotate, release an app that lists both keys before signing with the new one.
/// `scripts/build_defs.py` reads this list and refuses to publish with any other key.
pub const DEFINITION_PUBLIC_KEYS: &[&str] =
    &["5dca2c45a4339e02719fedec036ae2fb223ff11880a7ea7469310d82f8048c37"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateManifest {
    pub revision: u64,
    pub sha256_hex: String,
    pub format: String,
    /// Optional TUF-style expiration timestamp (Unix seconds) to prevent freeze attacks.
    pub expires_unix: Option<i64>,
}

impl UpdateManifest {
    /// Canonical byte string signed by Ed25519 release keys (`NK-952`, `NK-966`, `NK-1043`).
    pub fn signing_payload(&self) -> Vec<u8> {
        match self.expires_unix {
            Some(exp) => format!(
                "kaaval-defs-v2\nformat={}\nrevision={}\nsha256={}\nexpires_unix={exp}\n",
                self.format.trim(),
                self.revision,
                self.sha256_hex.trim().to_ascii_lowercase()
            )
            .into_bytes(),
            None => format!(
                "kaaval-defs-v1\nformat={}\nrevision={}\nsha256={}\n",
                self.format.trim(),
                self.revision,
                self.sha256_hex.trim().to_ascii_lowercase()
            )
            .into_bytes(),
        }
    }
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
    SignatureMissing,
    SignatureInvalid,
    ManifestExpired { expires_unix: i64, now_unix: i64 },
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
            Self::SignatureMissing => {
                write!(
                    f,
                    "definition manifest is missing required Ed25519 signature"
                )
            }
            Self::SignatureInvalid => {
                write!(
                    f,
                    "definition manifest Ed25519 signature verification failed"
                )
            }
            Self::ManifestExpired {
                expires_unix,
                now_unix,
            } => {
                write!(
                    f,
                    "definition manifest expired (expires_unix={expires_unix}, now_unix={now_unix})"
                )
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

    fn skip_path(&self) -> PathBuf {
        let mut p = self.active_path.as_os_str().to_os_string();
        p.push(".skip");
        PathBuf::from(p)
    }

    /// Revision the user rolled back from. Automatic updates wait for a newer one.
    pub fn skipped_revision(&self) -> Option<u64> {
        fs::read_to_string(self.skip_path())
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    pub fn current_revision(&self) -> Option<u64> {
        SignatureDb::load_file(&self.active_path)
            .ok()
            .map(|db| db.revision)
    }

    /// Verify a signed manifest against any trusted key (key rotation) and enforce
    /// TUF-style expiration (`expires_unix > now_unix`) to block freeze attacks (`NK-1043`).
    pub fn apply_signed_update_at(
        &self,
        payload: &[u8],
        manifest: &UpdateManifest,
        signature_hex: Option<&str>,
        trusted_pubkeys_hex: &[&str],
        now_unix: i64,
    ) -> Result<UpdateOutcome, UpdateError> {
        let Some(sig) = signature_hex.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(UpdateError::SignatureMissing);
        };
        let signing_bytes = manifest.signing_payload();
        let valid_sig = trusted_pubkeys_hex
            .iter()
            .map(|k| k.trim())
            .filter(|k| !k.is_empty())
            .any(|pk| ed25519::verify_ed25519_hex(pk, &signing_bytes, sig));
        if !valid_sig {
            return Err(UpdateError::SignatureInvalid);
        }
        let Some(exp) = manifest.expires_unix else {
            return Err(UpdateError::ManifestExpired {
                expires_unix: 0,
                now_unix,
            });
        };
        if now_unix >= exp {
            return Err(UpdateError::ManifestExpired {
                expires_unix: exp,
                now_unix,
            });
        }
        self.apply_update(payload, manifest)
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

        // Reinstalling the active revision must not replace the older rollback copy.
        if self.active_path.exists() && previous_revision != Some(db.revision) {
            let bak = self.backup_path();
            fs::copy(&self.active_path, &bak).map_err(|e| UpdateError::Io(e.to_string()))?;
            set_private_perms(&bak);
        }

        let tmp = self.temp_path();
        fs::write(&tmp, payload).map_err(|e| UpdateError::Io(e.to_string()))?;
        set_private_perms(&tmp);
        fs::rename(&tmp, &self.active_path).map_err(|e| UpdateError::Io(e.to_string()))?;
        let _ = fs::remove_file(self.skip_path());

        Ok(UpdateOutcome {
            previous_revision,
            active_revision: db.revision,
            rule_count: db.rule_count(),
        })
    }

    pub fn rollback(&self) -> Result<u64, UpdateError> {
        let bak = self.backup_path();
        if !bak.exists() {
            return Err(UpdateError::NoRollbackAvailable);
        }
        let db = SignatureDb::load_file(&bak)
            .map_err(|e| UpdateError::InvalidPayload(format!("backup invalid: {e}")))?;
        if let Some(current) = self.current_revision().filter(|cur| *cur > db.revision) {
            let skip = self.skip_path();
            fs::write(&skip, current.to_string()).map_err(|e| UpdateError::Io(e.to_string()))?;
            set_private_perms(&skip);
        }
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
            expires_unix: None,
        };
        let o1 = updater.apply_update(v1, &m1).expect("install v1");
        assert_eq!(o1.active_revision, 1);

        // Tampered payload must be rejected and leave v1 untouched.
        let tampered = b"KVSIG1\nrevision=2\nrule\tKVL-U2\thigh\tBad\t4143\n";
        let m_bad = UpdateManifest {
            revision: 2,
            sha256_hex: "00".repeat(32),
            format: "KVSIG1".to_owned(),
            expires_unix: None,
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
            expires_unix: None,
        };
        let o2 = updater.apply_update(v2, &m2).expect("upgrade v2");
        assert_eq!(o2.previous_revision, Some(1));
        assert_eq!(o2.active_revision, 2);

        // Reinstalling v2 keeps v1 as the rollback copy.
        updater.apply_update(v2, &m2).expect("reinstall v2");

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
        assert_eq!(updater.skipped_revision(), Some(2));

        // Installing it again on purpose clears the hold.
        updater.apply_update(v2, &m2).expect("manual reinstall");
        assert_eq!(updater.skipped_revision(), None);

        if let Some(dir) = active.parent() {
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn signed_update_requires_a_trusted_signature_and_a_future_expiry() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let active = tmp_path("signed");
        let updater = DefinitionUpdater::new(&active);
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let public = hex(key.public_key().as_ref());
        let v1 = b"KVSIG1\nrevision=1\nrule\tKVL-U1\thigh\tTest\t4142\n";
        let manifest = |expires_unix| UpdateManifest {
            revision: 1,
            sha256_hex: sha256_hex(v1),
            format: "KVSIG1".to_owned(),
            expires_unix,
        };
        let sign = |m: &UpdateManifest| hex(key.sign(&m.signing_payload()).as_ref());
        let apply = |m: &UpdateManifest, sig: Option<&str>, keys: &[&str], now| {
            updater.apply_signed_update_at(v1, m, sig, keys, now)
        };

        let good = manifest(Some(100));
        let sig = sign(&good);
        for missing in [None, Some(" ")] {
            assert_eq!(
                apply(&good, missing, &[&public], 99),
                Err(UpdateError::SignatureMissing)
            );
        }
        // A valid signature from a key that is not trusted, no keys, or changed fields.
        for (m, keys) in [
            (&good, DEFINITION_PUBLIC_KEYS),
            (&good, &[]),
            (&manifest(Some(101)), &[public.as_str()]),
        ] {
            assert_eq!(
                apply(m, Some(&sig), keys, 99),
                Err(UpdateError::SignatureInvalid)
            );
        }
        assert_eq!(
            apply(&good, Some(&sig), &[&public], 100),
            Err(UpdateError::ManifestExpired {
                expires_unix: 100,
                now_unix: 100
            })
        );
        let endless = manifest(None);
        assert_eq!(
            apply(&endless, Some(&sign(&endless)), &[&public], 99),
            Err(UpdateError::ManifestExpired {
                expires_unix: 0,
                now_unix: 99
            })
        );
        assert_eq!(updater.current_revision(), None);

        // Any trusted key is enough, so keys can be rotated.
        let outcome = apply(&good, Some(&sig), &["00", &public], 99).expect("valid signed update");
        assert_eq!(outcome.active_revision, 1);
        if let Some(dir) = active.parent() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}
