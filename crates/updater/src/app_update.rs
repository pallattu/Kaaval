//! Verified application update manifest checks and rollback tracking (`NK-914`).
//!
//! Pure std-only module (`NK-962`). Validates target platform, monotonic semantic
//! version, and SHA-256 digest before staging an upgrade, and preserves the prior
//! known-good version for one-step rollback.

use crate::sha256_hex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUpdateManifest {
    pub version: String,
    pub target: String,
    pub sha256_hex: String,
    /// Optional TUF-style expiration timestamp (Unix seconds) to block freeze attacks.
    pub expires_unix: Option<i64>,
}

impl AppUpdateManifest {
    /// Canonical byte string signed by Ed25519 release keys (`NK-914`, `NK-1043`).
    pub fn signing_payload(&self) -> Vec<u8> {
        match self.expires_unix {
            Some(exp) => format!(
                "kaaval-app-v2\nversion={}\ntarget={}\nsha256={}\nexpires_unix={exp}\n",
                self.version.trim(),
                self.target.trim(),
                self.sha256_hex.trim().to_ascii_lowercase()
            )
            .into_bytes(),
            None => format!(
                "kaaval-app-v1\nversion={}\ntarget={}\nsha256={}\n",
                self.version.trim(),
                self.target.trim(),
                self.sha256_hex.trim().to_ascii_lowercase()
            )
            .into_bytes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUpdateState {
    pub current_version: String,
    pub previous_version: Option<String>,
    pub last_success_unix: Option<i64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppUpdateError {
    InvalidVersion(String),
    TargetMismatch { expected: String, found: String },
    NotNewer { current: String, incoming: String },
    DigestMismatch,
    SignatureInvalid,
    ManifestExpired { expires_unix: i64, now_unix: i64 },
    NoRollbackAvailable,
}

pub fn parse_semver(raw: &str) -> Result<(u64, u64, u64), AppUpdateError> {
    let cleaned = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let parts: Vec<&str> = cleaned.split('.').collect();
    if parts.len() != 3 {
        return Err(AppUpdateError::InvalidVersion(raw.to_owned()));
    }
    let maj = parts[0]
        .parse::<u64>()
        .map_err(|_| AppUpdateError::InvalidVersion(raw.to_owned()))?;
    let min = parts[1]
        .parse::<u64>()
        .map_err(|_| AppUpdateError::InvalidVersion(raw.to_owned()))?;
    let pat = parts[2]
        .parse::<u64>()
        .map_err(|_| AppUpdateError::InvalidVersion(raw.to_owned()))?;
    Ok((maj, min, pat))
}

impl AppUpdateState {
    pub fn new(current_version: impl Into<String>) -> Self {
        Self {
            current_version: current_version.into(),
            previous_version: None,
            last_success_unix: None,
            last_error: None,
        }
    }

    /// Verify an Ed25519 manifest signature against `trusted_pubkey_hex` before activating.
    pub fn verify_and_activate_signed(
        &mut self,
        manifest: &AppUpdateManifest,
        artifact_bytes: &[u8],
        expected_target: &str,
        signature_hex: &str,
        trusted_pubkey_hex: &str,
        now_unix: i64,
    ) -> Result<(), AppUpdateError> {
        if !crate::ed25519::verify_ed25519_hex(
            trusted_pubkey_hex,
            &manifest.signing_payload(),
            signature_hex,
        ) {
            self.last_error = Some("SignatureInvalid".to_owned());
            return Err(AppUpdateError::SignatureInvalid);
        }
        if let Some(exp) = manifest.expires_unix {
            if now_unix >= exp {
                let err = AppUpdateError::ManifestExpired {
                    expires_unix: exp,
                    now_unix,
                };
                self.last_error = Some(format!("{err:?}"));
                return Err(err);
            }
        }
        self.verify_and_activate(manifest, artifact_bytes, expected_target, now_unix)
    }

    /// Verify a signed manifest against multiple trusted rotation keys and require expiry.
    pub fn verify_and_activate_signed_with_keys(
        &mut self,
        manifest: &AppUpdateManifest,
        artifact_bytes: &[u8],
        expected_target: &str,
        signature_hex: &str,
        trusted_pubkeys_hex: &[&str],
        now_unix: i64,
    ) -> Result<(), AppUpdateError> {
        let payload = manifest.signing_payload();
        let ok = trusted_pubkeys_hex
            .iter()
            .map(|k| k.trim())
            .filter(|k| !k.is_empty())
            .any(|pk| crate::ed25519::verify_ed25519_hex(pk, &payload, signature_hex));
        if !ok {
            self.last_error = Some("SignatureInvalid".to_owned());
            return Err(AppUpdateError::SignatureInvalid);
        }
        let Some(exp) = manifest.expires_unix else {
            let err = AppUpdateError::ManifestExpired {
                expires_unix: 0,
                now_unix,
            };
            self.last_error = Some(format!("{err:?}"));
            return Err(err);
        };
        if now_unix >= exp {
            let err = AppUpdateError::ManifestExpired {
                expires_unix: exp,
                now_unix,
            };
            self.last_error = Some(format!("{err:?}"));
            return Err(err);
        }
        self.verify_and_activate(manifest, artifact_bytes, expected_target, now_unix)
    }

    /// Validate a staged artifact for `expected_target` and record activation atomically.
    pub fn verify_and_activate(
        &mut self,
        manifest: &AppUpdateManifest,
        artifact_bytes: &[u8],
        expected_target: &str,
        now_unix: i64,
    ) -> Result<(), AppUpdateError> {
        if manifest.target.trim() != expected_target.trim() {
            let err = AppUpdateError::TargetMismatch {
                expected: expected_target.to_owned(),
                found: manifest.target.clone(),
            };
            self.last_error = Some(format!("{err:?}"));
            return Err(err);
        }
        let cur = parse_semver(&self.current_version)?;
        let inc = parse_semver(&manifest.version)?;
        if inc <= cur {
            let err = AppUpdateError::NotNewer {
                current: self.current_version.clone(),
                incoming: manifest.version.clone(),
            };
            self.last_error = Some(format!("{err:?}"));
            return Err(err);
        }
        let actual_hex = sha256_hex(artifact_bytes);
        let expected_hex = manifest.sha256_hex.trim().to_ascii_lowercase();
        if actual_hex.len() != expected_hex.len()
            || actual_hex
                .bytes()
                .zip(expected_hex.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                != 0
        {
            self.last_error = Some("DigestMismatch".to_owned());
            return Err(AppUpdateError::DigestMismatch);
        }
        self.previous_version = Some(self.current_version.clone());
        self.current_version = manifest.version.trim().to_owned();
        self.last_success_unix = Some(now_unix);
        self.last_error = None;
        Ok(())
    }

    /// Roll back to the previous recorded version after a failed health check.
    pub fn rollback(&mut self) -> Result<String, AppUpdateError> {
        let Some(prev) = self.previous_version.take() else {
            return Err(AppUpdateError::NoRollbackAvailable);
        };
        self.current_version = prev.clone();
        Ok(prev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_target_version_digest_and_rolls_back() {
        let mut st = AppUpdateState::new("0.0.3");
        let payload = b"synthetic signed release artifact";
        let digest = sha256_hex(payload);

        let wrong_target = AppUpdateManifest {
            version: "0.0.4".to_owned(),
            target: "windows-x86_64".to_owned(),
            sha256_hex: digest.clone(),
            expires_unix: None,
        };
        assert!(matches!(
            st.verify_and_activate(&wrong_target, payload, "macos-arm64", 100),
            Err(AppUpdateError::TargetMismatch { .. })
        ));
        assert_eq!(st.current_version, "0.0.3");

        let downgrade = AppUpdateManifest {
            version: "0.0.2".to_owned(),
            target: "macos-arm64".to_owned(),
            sha256_hex: digest.clone(),
            expires_unix: None,
        };
        assert!(matches!(
            st.verify_and_activate(&downgrade, payload, "macos-arm64", 100),
            Err(AppUpdateError::NotNewer { .. })
        ));

        let tampered = AppUpdateManifest {
            version: "0.0.4".to_owned(),
            target: "macos-arm64".to_owned(),
            sha256_hex: "0".repeat(64),
            expires_unix: None,
        };
        assert_eq!(
            st.verify_and_activate(&tampered, payload, "macos-arm64", 100),
            Err(AppUpdateError::DigestMismatch)
        );

        let good = AppUpdateManifest {
            version: "0.0.4".to_owned(),
            target: "macos-arm64".to_owned(),
            sha256_hex: digest,
            expires_unix: None,
        };
        st.verify_and_activate(&good, payload, "macos-arm64", 200)
            .unwrap();
        assert_eq!(st.current_version, "0.0.4");
        assert_eq!(st.previous_version.as_deref(), Some("0.0.3"));
        assert_eq!(st.last_success_unix, Some(200));

        assert_eq!(st.rollback().unwrap(), "0.0.3");
        assert_eq!(st.current_version, "0.0.3");
        assert_eq!(st.rollback(), Err(AppUpdateError::NoRollbackAvailable));
    }

    #[test]
    fn signed_app_update_rejects_bad_signature_and_activates_valid() {
        let mut st = AppUpdateState::new("0.0.3");
        let payload = b"synthetic signed release artifact";
        let pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let sig = "3db9cd44808c4e1e58e086105ca3a63eb4e65e5df3ab0431f35676bc04fd9cabb5ae91a18555cf0084e6dbcea2931d813e14694e8287cea31e9d38600bb1c704";
        let manifest = AppUpdateManifest {
            version: "0.0.4".to_owned(),
            target: "macos-arm64".to_owned(),
            sha256_hex: sha256_hex(payload),
            expires_unix: None,
        };
        assert_eq!(
            st.verify_and_activate_signed(
                &manifest,
                payload,
                "macos-arm64",
                &"0".repeat(128),
                pk,
                100
            ),
            Err(AppUpdateError::SignatureInvalid)
        );
        assert_eq!(st.current_version, "0.0.3");
        st.verify_and_activate_signed(&manifest, payload, "macos-arm64", sig, pk, 200)
            .unwrap();
        assert_eq!(st.current_version, "0.0.4");

        // Key-rotation helper requires explicit expires_unix to prevent freeze attacks.
        let mut st2 = AppUpdateState::new("0.0.3");
        assert_eq!(
            st2.verify_and_activate_signed_with_keys(
                &manifest,
                payload,
                "macos-arm64",
                sig,
                &["00", pk],
                200
            ),
            Err(AppUpdateError::ManifestExpired {
                expires_unix: 0,
                now_unix: 200
            })
        );
    }
}
