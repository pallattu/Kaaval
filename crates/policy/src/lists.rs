//! Optional domain list parsing, validation, freshness tracking, and rollback.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use kaaval_core::DomainName;

/// Feeds may contain at most one malformed line per this many entries. A higher share suggests
/// the download is not a domain list at all (for example, an HTML error page).
const FEED_ENTRIES_PER_TOLERATED_BAD_LINE: usize = 100;

/// Names that standard hosts files map locally. They are never blocklist entries.
const LOCAL_HOSTS_NAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
];

/// True for an IP address, including a scoped one such as `fe80::1%lo0`.
fn is_ip_address(raw: &str) -> bool {
    raw.split('%')
        .next()
        .unwrap_or(raw)
        .parse::<IpAddr>()
        .is_ok()
}

/// True if `domain` or a parent of it is listed. A listed top-level name such as `com` covers
/// only itself, so one bad line cannot block most of the internet.
pub fn covers_domain(listed: &BTreeSet<String>, domain: &str) -> bool {
    let mut name = domain;
    loop {
        if listed.contains(name) && (name == domain || name.contains('.')) {
            return true;
        }
        match name.split_once('.') {
            Some((_, parent)) => name = parent,
            None => return false,
        }
    }
}

/// Category of an optional curated list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListCategory {
    AdultContent,
    MaliciousDomains,
    Malware,
    Phishing,
    Botnet,
    Educational,
}

/// Metadata required for any imported domain list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListMetadata {
    pub id: String,
    pub category: ListCategory,
    pub source_name: String,
    pub license: String,
    pub version: u64,
    pub updated_at_unix: u64,
    pub max_age_secs: u64,
}

/// A validated, immutable domain list revision with local exception support.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedList {
    pub metadata: ListMetadata,
    domains: BTreeSet<DomainName>,
    exceptions: BTreeSet<DomainName>,
}

impl ValidatedList {
    /// Parse a plain domain list or hosts-file format into a validated list.
    ///
    /// Lines starting with `#` are ignored. Blank lines are ignored. In hosts-file
    /// lines (`0.0.0.0 bad.example` or `127.0.0.1 bad.example`), the IP prefix is skipped.
    /// Standard hosts boilerplate (`::1 localhost`, `ff02::1 ip6-allnodes`) and bare IP
    /// addresses are not domains to block and are ignored.
    /// If any non-comment line is malformed, import fails cleanly so the caller can
    /// retain the previous known-good version.
    pub fn parse(
        metadata: ListMetadata,
        raw_text: &str,
        exceptions: impl IntoIterator<Item = DomainName>,
    ) -> Result<Self, ListImportError> {
        Self::parse_lines(metadata, raw_text, exceptions, false)
    }

    /// Like [`Self::parse`], but skips a small share of malformed lines so one bad upstream
    /// entry cannot disable a whole downloaded feed.
    pub fn parse_feed(
        metadata: ListMetadata,
        raw_text: &str,
        exceptions: impl IntoIterator<Item = DomainName>,
    ) -> Result<Self, ListImportError> {
        Self::parse_lines(metadata, raw_text, exceptions, true)
    }

    fn parse_lines(
        metadata: ListMetadata,
        raw_text: &str,
        exceptions: impl IntoIterator<Item = DomainName>,
        tolerate_bad_lines: bool,
    ) -> Result<Self, ListImportError> {
        if metadata.license.trim().is_empty() {
            return Err(ListImportError::MissingLicense);
        }
        let mut domains = BTreeSet::new();
        let mut entries = 0usize;
        let mut bad_lines = 0usize;
        let mut first_error = None;
        for (idx, line) in raw_text.lines().enumerate() {
            let line_no = idx + 1;
            let without_comment = line.split('#').next().unwrap_or("").trim();
            if without_comment.is_empty() {
                continue;
            }
            let candidate = {
                let mut parts = without_comment.split_whitespace();
                let first = parts.next().unwrap_or("");
                if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
                    parts.next().ok_or_else(|| ListImportError::InvalidLine {
                        line: line_no,
                        reason: "hosts entry missing domain name".to_owned(),
                    })?
                } else if is_ip_address(first) {
                    continue;
                } else {
                    first
                }
            };
            if is_ip_address(candidate)
                || LOCAL_HOSTS_NAMES
                    .iter()
                    .any(|name| candidate.eq_ignore_ascii_case(name))
            {
                continue;
            }
            entries += 1;
            match DomainName::parse(candidate) {
                Ok(domain) => {
                    domains.insert(domain);
                }
                Err(err) => {
                    bad_lines += 1;
                    first_error.get_or_insert(ListImportError::InvalidLine {
                        line: line_no,
                        reason: err.to_string(),
                    });
                }
            }
        }
        if let Some(err) = first_error {
            if !tolerate_bad_lines
                || bad_lines.saturating_mul(FEED_ENTRIES_PER_TOLERATED_BAD_LINE) > entries
            {
                return Err(err);
            }
        }
        if domains.is_empty() {
            return Err(ListImportError::EmptyList);
        }
        Ok(Self {
            metadata,
            domains,
            exceptions: exceptions.into_iter().collect(),
        })
    }

    /// True if `domain` is in the list and NOT exempted by a local exception.
    pub fn matches(&self, domain: &DomainName) -> bool {
        if self.exceptions.contains(domain) {
            return false;
        }
        self.domains.contains(domain)
    }

    /// True when the list is older than its configured freshness threshold.
    pub fn is_stale(&self, now_unix: u64) -> bool {
        now_unix.saturating_sub(self.metadata.updated_at_unix) > self.metadata.max_age_secs
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    pub fn domains(&self) -> &BTreeSet<DomainName> {
        &self.domains
    }

    pub fn exceptions(&self) -> &BTreeSet<DomainName> {
        &self.exceptions
    }
}

/// Errors produced when validating a list import.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ListImportError {
    MissingLicense,
    EmptyList,
    InvalidLine { line: usize, reason: String },
}

impl fmt::Display for ListImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingLicense => f.write_str("list metadata must declare a source license"),
            Self::EmptyList => f.write_str("imported list contains no valid domains"),
            Self::InvalidLine { line, reason } => {
                write!(f, "line {line}: invalid list entry ({reason})")
            }
        }
    }
}

impl std::error::Error for ListImportError {}

/// Holds an active validated list plus its previous known-good revision for rollback.
#[derive(Clone, Debug, Default)]
pub struct ManagedList {
    active: Option<ValidatedList>,
    previous: Option<ValidatedList>,
}

impl ManagedList {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reconstruct a managed list with an active revision and optional rollback revision.
    pub fn from_parts(active: Option<ValidatedList>, previous: Option<ValidatedList>) -> Self {
        Self { active, previous }
    }

    pub fn previous(&self) -> Option<&ValidatedList> {
        self.previous.as_ref()
    }

    /// Validate and atomically activate a new revision, preserving the previous one for rollback.
    pub fn apply(&mut self, next: ValidatedList) {
        self.previous = self.active.take();
        self.active = Some(next);
    }

    /// Attempt to parse and apply a new revision; on error the active list stays untouched.
    pub fn try_import(
        &mut self,
        metadata: ListMetadata,
        raw_text: &str,
        exceptions: impl IntoIterator<Item = DomainName>,
    ) -> Result<(), ListImportError> {
        let validated = ValidatedList::parse(metadata, raw_text, exceptions)?;
        self.apply(validated);
        Ok(())
    }

    /// Revert to the previous known-good revision. Returns `false` if none is stored.
    pub fn rollback(&mut self) -> bool {
        if let Some(prev) = self.previous.take() {
            self.active = Some(prev);
            return true;
        }
        false
    }

    pub fn active(&self) -> Option<&ValidatedList> {
        self.active.as_ref()
    }

    pub fn can_rollback(&self) -> bool {
        self.previous.is_some()
    }
}

/// Opt-in licensed threat intelligence source configuration and refresh state (NK-805).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ThreatFeedSource {
    pub id: String,
    pub display_name: String,
    pub category: ListCategory,
    pub license: String,
    pub url: String,
    pub expected_sha256: Option<String>,
    pub refresh_interval_secs: u64,
    pub max_age_secs: u64,
    pub min_domains: usize,
    pub enabled: bool,
    pub last_success_unix: u64,
    pub last_error: Option<String>,
    pub ca_cert_path: Option<String>,
    pub bearer_token_env: Option<String>,
}

impl ThreatFeedSource {
    pub fn is_due(&self, now_unix: u64) -> bool {
        self.enabled
            && (self.last_success_unix == 0
                || now_unix.saturating_sub(self.last_success_unix) >= self.refresh_interval_secs)
    }

    pub fn is_stale(&self, now_unix: u64) -> bool {
        self.last_success_unix == 0
            || now_unix.saturating_sub(self.last_success_unix) > self.max_age_secs
    }
}

/// Errors produced when validating an automated threat feed update.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FeedUpdateError {
    MissingLicense,
    InvalidUtf8,
    IntegrityMismatch { expected: String, actual: String },
    BelowMinimum { found: usize, minimum: usize },
    Import(ListImportError),
}

impl fmt::Display for FeedUpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingLicense => f.write_str("feed source must declare a license"),
            Self::InvalidUtf8 => f.write_str("feed payload is not valid UTF-8"),
            Self::IntegrityMismatch { expected, actual } => {
                write!(f, "SHA-256 mismatch (expected {expected}, got {actual})")
            }
            Self::BelowMinimum { found, minimum } => write!(
                f,
                "feed contains only {found} domains (minimum required: {minimum})"
            ),
            Self::Import(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for FeedUpdateError {}

/// Validate integrity, license, syntax, and minimum count before atomically activating a feed.
///
/// On any failure, `managed` stays untouched at its previous known-good revision.
pub fn validate_and_apply_feed_update(
    managed: &mut ManagedList,
    source: &ThreatFeedSource,
    raw_bytes: &[u8],
    actual_sha256_hex: &str,
    now_unix: u64,
    exceptions: impl IntoIterator<Item = DomainName>,
) -> Result<u64, FeedUpdateError> {
    if source.license.trim().is_empty() {
        return Err(FeedUpdateError::MissingLicense);
    }
    if let Some(ref expected) = source.expected_sha256 {
        let exp = expected.trim().to_ascii_lowercase();
        let act = actual_sha256_hex.trim().to_ascii_lowercase();
        if !exp.is_empty() && exp != act {
            return Err(FeedUpdateError::IntegrityMismatch {
                expected: exp,
                actual: act,
            });
        }
    }
    let text = std::str::from_utf8(raw_bytes).map_err(|_| FeedUpdateError::InvalidUtf8)?;
    let next_version = managed
        .active()
        .map(|a| a.metadata.version + 1)
        .unwrap_or(1);
    let meta = ListMetadata {
        id: source.id.clone(),
        category: source.category,
        source_name: source.display_name.clone(),
        license: source.license.clone(),
        version: next_version,
        updated_at_unix: now_unix,
        max_age_secs: source.max_age_secs,
    };
    let validated =
        ValidatedList::parse_feed(meta, text, exceptions).map_err(FeedUpdateError::Import)?;
    if validated.len() < source.min_domains.max(1) {
        return Err(FeedUpdateError::BelowMinimum {
            found: validated.len(),
            minimum: source.min_domains.max(1),
        });
    }
    managed.apply(validated);
    Ok(next_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(version: u64, license: &str, updated: u64) -> ListMetadata {
        ListMetadata {
            id: "malware-sample".to_owned(),
            category: ListCategory::MaliciousDomains,
            source_name: "synthetic-fixture".to_owned(),
            license: license.to_owned(),
            version,
            updated_at_unix: updated,
            max_age_secs: 3600,
        }
    }

    #[test]
    fn imports_hosts_and_plain_lines_respects_exceptions_and_freshness() {
        let raw = "\
# Synthetic fixture list
0.0.0.0 bad.example
MALWARE.EXAMPLE. # inline comment
";
        let exc = [DomainName::parse("bad.example").unwrap()];
        let list = ValidatedList::parse(meta(1, "CC0-1.0", 1000), raw, exc).unwrap();
        assert_eq!(list.len(), 2);
        assert!(!list.matches(&DomainName::parse("bad.example").unwrap()));
        assert!(list.matches(&DomainName::parse("malware.example").unwrap()));
        assert!(!list.is_stale(4000));
        assert!(list.is_stale(5000));
    }

    #[test]
    fn hosts_file_boilerplate_is_ignored_and_underscore_names_import() {
        let raw = "\
127.0.0.1 localhost
127.0.0.1 localhost.localdomain
127.0.0.1 local
255.255.255.255 broadcasthost
::1 ip6-localhost
fe80::1%lo0 localhost
ff00::0 ip6-localnet
ff02::1 ip6-allnodes
0.0.0.0 0.0.0.0
192.0.2.7
0.0.0.0 ads.example
0.0.0.0 under_score.example
";
        let list = ValidatedList::parse(meta(1, "MIT", 1), raw, []).unwrap();
        let names: Vec<&str> = list.domains().iter().map(DomainName::as_str).collect();
        assert_eq!(names, ["ads.example", "under_score.example"]);
    }

    #[test]
    fn feeds_skip_rare_bad_lines_but_reject_mostly_malformed_payloads() {
        let mut raw: String = (0..199).map(|i| format!("d{i}.example\n")).collect();
        raw.push_str("bad..example\n");
        assert!(ValidatedList::parse(meta(1, "MIT", 1), &raw, []).is_err());
        let list = ValidatedList::parse_feed(meta(1, "MIT", 1), &raw, []).unwrap();
        assert_eq!(list.len(), 199);

        raw.push_str("worse..example\nworst..example\n");
        assert!(ValidatedList::parse_feed(meta(1, "MIT", 1), &raw, []).is_err());
        let html = "<!DOCTYPE html>\n<html>\n<body>gone.example</body>\n</html>\n";
        assert!(ValidatedList::parse_feed(meta(1, "MIT", 1), html, []).is_err());
    }

    #[test]
    fn rejects_failed_import_without_replacing_known_good_and_rolls_back() {
        let mut managed = ManagedList::new();
        assert!(managed
            .try_import(meta(1, "", 100), "bad.example\n", [])
            .is_err());

        managed
            .try_import(meta(1, "MIT", 100), "one.example\n", [])
            .unwrap();
        assert_eq!(managed.active().unwrap().metadata.version, 1);

        // Failed import keeps v1 active.
        assert!(managed
            .try_import(meta(2, "MIT", 200), "good.example\nbad..example\n", [])
            .is_err());
        assert_eq!(managed.active().unwrap().metadata.version, 1);

        // Valid v2 replaces v1, and rollback restores v1.
        managed
            .try_import(meta(2, "MIT", 200), "two.example\n", [])
            .unwrap();
        assert_eq!(managed.active().unwrap().metadata.version, 2);
        assert!(managed.rollback());
        assert_eq!(managed.active().unwrap().metadata.version, 1);
        assert!(managed
            .active()
            .unwrap()
            .matches(&DomainName::parse("one.example").unwrap()));
    }

    #[test]
    fn feed_update_checks_integrity_minimum_count_freshness_and_rolls_back() {
        let mut managed = ManagedList::new();
        let mut src = ThreatFeedSource {
            id: "malware-feed".to_owned(),
            display_name: "Fixture Malware Feed".to_owned(),
            category: ListCategory::Malware,
            license: "CC0-1.0".to_owned(),
            url: "file:///synthetic/malware.txt".to_owned(),
            expected_sha256: Some("abc123".to_owned()),
            refresh_interval_secs: 3_600,
            max_age_secs: 7_200,
            min_domains: 2,
            enabled: true,
            last_success_unix: 0,
            last_error: None,
            ca_cert_path: None,
            bearer_token_env: None,
        };

        assert!(src.is_due(1_000));
        assert!(src.is_stale(1_000));

        // Integrity mismatch rejected.
        let err = validate_and_apply_feed_update(
            &mut managed,
            &src,
            b"a.example\nb.example\n",
            "wrong",
            1_000,
            [],
        )
        .unwrap_err();
        assert!(matches!(err, FeedUpdateError::IntegrityMismatch { .. }));
        assert!(managed.active().is_none());

        // Valid v1 applied.
        let v1 = validate_and_apply_feed_update(
            &mut managed,
            &src,
            b"a.example\nb.example\n",
            "abc123",
            1_000,
            [],
        )
        .unwrap();
        assert_eq!(v1, 1);
        src.last_success_unix = 1_000;
        assert!(!src.is_due(2_000));
        assert!(src.is_due(4_600));
        assert!(!src.is_stale(8_000));
        assert!(src.is_stale(8_201));

        // Unexpectedly small update keeps v1 active.
        src.expected_sha256 = None;
        let err = validate_and_apply_feed_update(
            &mut managed,
            &src,
            b"only-one.example\n",
            "",
            2_000,
            [],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            FeedUpdateError::BelowMinimum {
                found: 1,
                minimum: 2
            }
        ));
        assert_eq!(managed.active().unwrap().metadata.version, 1);

        // Valid v2 activates atomically and rolls back to v1 cleanly.
        let v2 = validate_and_apply_feed_update(
            &mut managed,
            &src,
            b"c.example\nd.example\n",
            "",
            5_000,
            [],
        )
        .unwrap();
        assert_eq!(v2, 2);
        assert!(managed.rollback());
        assert_eq!(managed.active().unwrap().metadata.version, 1);
        assert!(managed
            .active()
            .unwrap()
            .matches(&DomainName::parse("a.example").unwrap()));
    }

    #[test]
    fn listed_domains_cover_subdomains_but_not_lookalikes_or_whole_suffixes() {
        let listed = BTreeSet::from(["bad.example".to_owned(), "test".to_owned()]);
        for name in ["bad.example", "www.bad.example", "a.b.bad.example", "test"] {
            assert!(covers_domain(&listed, name), "{name}");
        }
        for name in ["example", "notbad.example", "bad.example.org", "any.test"] {
            assert!(!covers_domain(&listed, name), "{name}");
        }
    }
}
