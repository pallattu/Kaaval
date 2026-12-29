//! Authentication, Argon2id password hashing, expiring sessions, and CSRF protection.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand_core::{OsRng, RngCore};

/// Minimum length required for administrator passwords.
pub const MIN_PASSWORD_LEN: usize = 12;

/// Cookie name used for authenticated dashboard sessions.
pub const SESSION_COOKIE_NAME: &str = "nk_session";

/// SQLite settings key storing the Argon2id password hash.
pub const ADMIN_HASH_SETTING: &str = "admin_password_hash";

/// SQLite settings key storing SHA-256-hashed active session records across restarts.
pub const SESSIONS_SETTING: &str = "dashboard_sessions_v1";
pub const SESSION_EPOCH_SETTING: &str = "dashboard_session_epoch_v1";
pub const RECOVERY_CODE_HASH_SETTING: &str = "dashboard_recovery_code_hash_v1";
pub const RECOVERY_MAX_FAILURES: u32 = 5;
pub const RECOVERY_LOCKOUT_SECS: i64 = 15 * 60;
pub const LOGIN_MAX_FAILURES: u32 = 5;
pub const LOGIN_LOCKOUT_SECS: i64 = 15 * 60;
/// Sliding idle session timeout (2 hours of inactivity).
pub const DEFAULT_SESSION_IDLE_TTL: Duration = Duration::from_secs(2 * 60 * 60);
/// Minimum interval between persisted `last_seen` updates for an active session.
pub const SESSION_TOUCH_INTERVAL_SECS: i64 = 60;
/// Recent authentication window required for high-risk admin actions (15 minutes).
pub const RECENT_AUTH_WINDOW: Duration = Duration::from_secs(15 * 60);

/// Generate a 256-bit cryptographically random hex token using the OS RNG.
pub fn random_token_hex() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Generate a human-readable 128-bit one-time recovery code (unambiguous uppercase alphabet).
pub fn generate_recovery_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(39);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(ALPHABET[usize::from(*b) % ALPHABET.len()] as char);
    }
    out
}

/// Normalize a user-entered recovery code by uppercasing and removing spaces and dashes.
pub fn normalize_recovery_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// One persisted session entry (stores only the SHA-256 hash of the session cookie token).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersistedSession {
    pub token_hash: String,
    pub csrf_token: String,
    pub expires_at_unix: i64,
    pub created_at_unix: i64,
    /// Last request time, refreshed at most every [`SESSION_TOUCH_INTERVAL_SECS`].
    pub last_seen_unix: i64,
    /// Credential hash of the paired phone that opened this session, if any.
    pub phone_credential: Option<String>,
}

impl PersistedSession {
    /// True when no request arrived within `idle_ttl` of `now_unix`.
    pub fn is_idle_expired(&self, now_unix: i64, idle_ttl: Duration) -> bool {
        now_unix.saturating_sub(self.last_seen_unix) >= idle_ttl.as_secs() as i64
    }
}

/// Compute the SHA-256 hex digest of a session cookie token (raw tokens are never stored).
pub fn hash_session_token(token: &str) -> String {
    kaaval_signatures::sha256_hex(token.as_bytes())
}

/// Serialize persisted sessions as TSV
/// (`<sha256_hex>\t<csrf>\t<expires_unix>\t<created_unix>\t<last_seen_unix>\t<phone_credential>`).
pub fn serialize_persisted_sessions(entries: &[PersistedSession]) -> String {
    let mut out = String::new();
    for e in entries {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            e.token_hash,
            e.csrf_token,
            e.expires_at_unix,
            e.created_at_unix,
            e.last_seen_unix,
            e.phone_credential.as_deref().unwrap_or("")
        ));
    }
    out
}

/// Deserialize persisted sessions, skipping malformed lines and expired entries.
///
/// Rows from older releases record neither activity nor the phone that opened them, so idle
/// expiry and phone revocation cannot be enforced; they are dropped and need a new sign-in.
pub fn deserialize_persisted_sessions(raw: &str, now_unix: i64) -> Vec<PersistedSession> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        let [token_hash, csrf_token, exp_raw, created_raw, seen_raw, phone_raw] = parts[..] else {
            continue;
        };
        if token_hash.len() != 64
            || !token_hash.bytes().all(|b| b.is_ascii_hexdigit())
            || csrf_token.is_empty()
        {
            continue;
        }
        let (Ok(expires_at_unix), Ok(created_at_unix), Ok(last_seen_unix)) = (
            exp_raw.parse::<i64>(),
            created_raw.parse::<i64>(),
            seen_raw.parse::<i64>(),
        ) else {
            continue;
        };
        if expires_at_unix > now_unix {
            out.push(PersistedSession {
                token_hash: token_hash.to_owned(),
                csrf_token: csrf_token.to_owned(),
                expires_at_unix,
                created_at_unix,
                last_seen_unix,
                phone_credential: (!phone_raw.is_empty()).then(|| phone_raw.to_owned()),
            });
        }
    }
    out
}

/// Session metadata returned after validating a cookie.
#[derive(Clone, Debug)]
pub struct Session {
    pub id: String,
    pub csrf_token: String,
    pub created_at: Instant,
    pub last_seen: Instant,
    pub expires_at: Instant,
    pub step_up_valid: bool,
    /// Credential hash of the paired phone that opened this session, if any.
    pub phone_credential: Option<String>,
}

impl Session {
    /// True when the user authenticated within `window` of `now` (step-up check).
    pub fn is_recently_authenticated(&self, now: Instant, window: Duration) -> bool {
        self.step_up_valid && now.saturating_duration_since(self.created_at) < window
    }
}

/// In-memory expiring session store backed by an injectable [`Clock`].
pub struct SessionStore {
    ttl: Duration,
    idle_ttl: Duration,
    sessions: HashMap<String, Session>,
}

impl SessionStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            idle_ttl: DEFAULT_SESSION_IDLE_TTL.min(ttl),
            sessions: HashMap::new(),
        }
    }

    pub fn with_idle_ttl(mut self, idle_ttl: Duration) -> Self {
        self.idle_ttl = idle_ttl;
        self
    }

    /// Create a new authenticated session with random 256-bit session and CSRF tokens.
    pub fn create(&mut self, now: Instant) -> Session {
        self.prune_expired(now);
        let id = random_hex_token();
        let csrf_token = random_hex_token();
        let session = Session {
            id: id.clone(),
            csrf_token,
            created_at: now,
            last_seen: now,
            expires_at: now + self.ttl,
            step_up_valid: true,
            phone_credential: None,
        };
        self.sessions.insert(id, session.clone());
        session
    }

    /// Create a session for a paired phone. It is bound to the phone's credential, so revoking
    /// the phone ends it, and it never counts as a recent password sign-in.
    pub fn create_for_phone(&mut self, now: Instant, phone_credential: &str) -> Session {
        let mut session = self.create(now);
        session.step_up_valid = false;
        session.phone_credential = Some(phone_credential.to_owned());
        self.sessions.insert(session.id.clone(), session.clone());
        session
    }

    /// Remove `id` if it passed its absolute or idle limit; returns true when it was removed.
    pub fn evict_if_expired(&mut self, id: &str, now: Instant) -> bool {
        let expired = self.sessions.get(id).is_some_and(|s| {
            now >= s.expires_at || now.saturating_duration_since(s.last_seen) >= self.idle_ttl
        });
        if expired {
            self.sessions.remove(id);
        }
        expired
    }

    /// Return the session if present and within both absolute and idle TTLs; refresh `last_seen`.
    pub fn get(&mut self, id: &str, now: Instant) -> Option<Session> {
        if self.evict_if_expired(id, now) {
            return None;
        }
        let s = self.sessions.get_mut(id)?;
        s.last_seen = now;
        Some(s.clone())
    }

    /// Explicitly destroy a session (sign-out).
    pub fn remove(&mut self, id: &str) {
        self.sessions.remove(id);
    }

    /// Clear all active sessions (used after offline password recovery).
    pub fn clear(&mut self) {
        self.sessions.clear();
    }

    pub fn prune_expired(&mut self, now: Instant) {
        let idle_ttl = self.idle_ttl;
        self.sessions.retain(|_, s| {
            now < s.expires_at && now.saturating_duration_since(s.last_seen) < idle_ttl
        });
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn idle_ttl(&self) -> Duration {
        self.idle_ttl
    }

    /// Re-hydrate a session validated from persistent hashed storage after a restart.
    ///
    /// `auth_age` is the time since the original sign-in, so a restart never extends the
    /// step-up window. Pass `None` when it is unknown.
    pub fn restore(
        &mut self,
        id: String,
        csrf_token: String,
        now: Instant,
        remaining: Duration,
        auth_age: Option<Duration>,
        phone_credential: Option<String>,
    ) {
        self.prune_expired(now);
        let signed_in_at = auth_age.and_then(|age| now.checked_sub(age));
        let session = Session {
            id: id.clone(),
            csrf_token,
            created_at: signed_in_at.unwrap_or(now),
            last_seen: now,
            expires_at: now + remaining,
            step_up_valid: signed_in_at.is_some() && phone_credential.is_none(),
            phone_credential,
        };
        self.sessions.insert(id, session);
    }
}

/// Hash a password with Argon2id and a fresh random salt.
pub fn hash_password(password: &str) -> Result<String, String> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(format!(
            "Password must be at least {MIN_PASSWORD_LEN} characters."
        ));
    }
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| "Failed to hash password.".to_owned())
}

/// Verify a candidate password against a stored Argon2id PHC hash string.
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Constant-time comparison for CSRF tokens and secrets.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Extract the session token value from a `Cookie` header.
pub fn extract_session_cookie(cookie_header: Option<&str>) -> Option<String> {
    let raw = cookie_header?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

/// Build the `Set-Cookie` header for a new session.
pub fn session_cookie_header(token: &str, max_age: Duration, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{secure_attr}",
        max_age.as_secs()
    )
}

/// Build the `Set-Cookie` header that clears the session cookie on sign-out.
pub fn clear_session_cookie_header(secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure_attr}")
}

/// Reject cross-origin requests when an `Origin` header is present and does not match `Host`.
pub fn origin_matches_host(origin: Option<&str>, host: Option<&str>) -> bool {
    let Some(origin) = origin else {
        return true;
    };
    let Some(host) = host else {
        return false;
    };
    let origin_host = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .unwrap_or("");
    !origin_host.is_empty() && origin_host.eq_ignore_ascii_case(host)
}

/// Reject browser cross-site or same-site requests on unauthenticated auth mutations.
pub fn sec_fetch_site_allowed(val: Option<&str>) -> bool {
    matches!(
        val.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        None | Some("") | Some("same-origin") | Some("none")
    )
}

/// Return true when `ip` is a private, loopback, link-local, or ULA LAN address.
fn is_local_or_lan_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback() || mapped.is_private() || mapped.is_link_local();
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// Explicit `Host` header allowlist to block DNS rebinding attacks against the dashboard.
pub fn is_allowed_host(
    host_header: Option<&str>,
    allow_lan: bool,
    extra_hosts: &std::collections::BTreeSet<String>,
) -> bool {
    let Some(raw) = host_header else {
        return false;
    };
    let host = crate::passkeys::strip_host_port(raw);
    if host.is_empty()
        || host.contains('/')
        || host.contains('@')
        || host.chars().any(char::is_whitespace)
    {
        return false;
    }
    if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") {
        return true;
    }
    if extra_hosts.contains(&host) {
        return true;
    }
    if allow_lan {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return is_local_or_lan_ip(ip);
        }
        if host.ends_with(".home") || host.ends_with(".local") {
            return true;
        }
    }
    false
}

fn random_hex_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}
