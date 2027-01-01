//! Domain validation, canonicalization, and label-boundary matching.

use std::fmt;

/// Maximum length of a canonical ASCII domain name without a trailing dot (RFC 1035).
pub const MAX_DOMAIN_LEN: usize = 253;

/// Maximum length of a single DNS label (RFC 1035).
pub const MAX_LABEL_LEN: usize = 63;

/// Error returned when a domain name or pattern cannot be validated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainError {
    Empty,
    TooLong { len: usize },
    LabelTooLong { label: String, len: usize },
    EmptyLabel,
    InvalidCharacter { label: String, ch: char },
    InvalidHyphenPlacement { label: String },
    InvalidIdna,
    WildcardNotLeftmost,
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("domain name must not be empty"),
            Self::TooLong { len } => {
                write!(f, "domain name length {len} exceeds {MAX_DOMAIN_LEN} bytes")
            }
            Self::LabelTooLong { label, len } => {
                write!(
                    f,
                    "label '{label}' length {len} exceeds {MAX_LABEL_LEN} bytes"
                )
            }
            Self::EmptyLabel => f.write_str("domain name contains an empty label"),
            Self::InvalidCharacter { label, ch } => {
                write!(f, "label '{label}' contains invalid character '{ch}'")
            }
            Self::InvalidHyphenPlacement { label } => {
                write!(f, "label '{label}' must not start or end with a hyphen")
            }
            Self::InvalidIdna => f.write_str("domain name failed IDNA/UTS-46 normalization"),
            Self::WildcardNotLeftmost => {
                f.write_str("wildcard '*' is only allowed as the leftmost label ('*.example.com')")
            }
        }
    }
}

impl std::error::Error for DomainError {}

/// A validated, canonical ASCII domain name (lowercase, punycode for IDNs, no trailing dot).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DomainName(String);

impl DomainName {
    /// Validate and normalize a domain name string (Unicode or ASCII, optional single trailing dot).
    ///
    /// Underscores are accepted because real DNS names use them (`_dmarc`, `_sip._tcp`).
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DomainError::Empty);
        }

        // Allow at most a single trailing dot representing the DNS root.
        let without_root = match trimmed.strip_suffix('.') {
            Some(rest) => rest,
            None => trimmed,
        };
        if without_root.is_empty() {
            return Err(DomainError::Empty);
        }
        // Reject leading dot, double trailing dot, or consecutive dots early.
        if without_root.starts_with('.')
            || without_root.ends_with('.')
            || without_root.contains("..")
        {
            return Err(DomainError::EmptyLabel);
        }
        // Reject zero-width / invisible formatting characters before UTS-46 mapping.
        if without_root.chars().any(|c| {
            matches!(
                c,
                '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' | '\u{00ad}'
            )
        }) {
            return Err(DomainError::InvalidIdna);
        }

        let ascii = if without_root.is_ascii() {
            without_root.to_ascii_lowercase()
        } else {
            idna::domain_to_ascii_strict(without_root).map_err(|_| DomainError::InvalidIdna)?
        };

        // Re-check trailing dot/emptiness in case IDNA mapped fullwidth dots (e.g. "。" or "．").
        let ascii = ascii.strip_suffix('.').unwrap_or(&ascii);
        if ascii.is_empty() {
            return Err(DomainError::Empty);
        }
        if ascii.len() > MAX_DOMAIN_LEN {
            return Err(DomainError::TooLong { len: ascii.len() });
        }

        for label in ascii.split('.') {
            if label.is_empty() {
                return Err(DomainError::EmptyLabel);
            }
            if label.len() > MAX_LABEL_LEN {
                return Err(DomainError::LabelTooLong {
                    label: label.to_owned(),
                    len: label.len(),
                });
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(DomainError::InvalidHyphenPlacement {
                    label: label.to_owned(),
                });
            }
            for ch in label.chars() {
                if !ch.is_ascii_lowercase() && !ch.is_ascii_digit() && ch != '-' && ch != '_' {
                    return Err(DomainError::InvalidCharacter {
                        label: label.to_owned(),
                        ch,
                    });
                }
            }
        }

        Ok(Self(ascii.to_owned()))
    }

    /// Build a canonical name from the raw labels of a DNS query, excluding the root label.
    /// No labels means the DNS root, represented as `.`.
    ///
    /// DNS permits names that are not valid hostnames. This also accepts labels with leading or
    /// trailing hyphens and `/` (RFC 2317 reverse zones) so policy is evaluated for them. Dots
    /// inside a label stay rejected because they would make label boundaries ambiguous.
    pub fn from_query_labels<'a>(
        labels: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, DomainError> {
        let mut name = String::new();
        for raw in labels {
            let label: String = raw
                .iter()
                .map(|b| char::from(b.to_ascii_lowercase()))
                .collect();
            if label.is_empty() {
                return Err(DomainError::EmptyLabel);
            }
            if raw.len() > MAX_LABEL_LEN {
                return Err(DomainError::LabelTooLong {
                    len: raw.len(),
                    label,
                });
            }
            if let Some(ch) = label
                .chars()
                .find(|c| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '/'))
            {
                return Err(DomainError::InvalidCharacter { label, ch });
            }
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(&label);
        }
        if name.is_empty() {
            return Ok(Self(".".to_owned()));
        }
        if name.len() > MAX_DOMAIN_LEN {
            return Err(DomainError::TooLong { len: name.len() });
        }
        Ok(Self(name))
    }

    /// Borrow the canonical ASCII domain string without a trailing dot.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return the canonical FQDN string with a trailing dot.
    pub fn to_fqdn(&self) -> String {
        format!("{}.", self.0)
    }

    /// Count the number of labels separated by dots.
    pub fn label_count(&self) -> usize {
        self.0.bytes().filter(|&b| b == b'.').count() + 1
    }

    /// Returns true if `self` is equal to `suffix` or a strict subdomain of `suffix`
    /// respecting DNS label boundaries (`notexample.com` does NOT match `example.com`).
    pub fn matches_domain_or_subdomain(&self, suffix: &DomainName) -> bool {
        if self.0 == suffix.0 {
            return true;
        }
        if let Some(prefix) = self.0.strip_suffix(suffix.0.as_str()) {
            return prefix.ends_with('.');
        }
        false
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A rule pattern targeting either an exact domain or a wildcard suffix (`*.example.com`).
///
/// Per Kaaval's documented precedence, `*.example.com` matches both `example.com`
/// and any subdomain (`a.example.com`, `a.b.example.com`), respecting label boundaries.
/// An exact rule for `example.com` has higher rank than `*.example.com`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DomainPattern {
    WildcardSubdomain(DomainName),
    Exact(DomainName),
}

impl DomainPattern {
    /// Parse an exact domain or a leftmost wildcard pattern (`*.example.com`).
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("*.") {
            if rest.contains('*') {
                return Err(DomainError::WildcardNotLeftmost);
            }
            let base = DomainName::parse(rest)?;
            Ok(Self::WildcardSubdomain(base))
        } else if trimmed.contains('*') {
            Err(DomainError::WildcardNotLeftmost)
        } else {
            Ok(Self::Exact(DomainName::parse(trimmed)?))
        }
    }

    /// The canonical base domain of this pattern.
    pub fn base_domain(&self) -> &DomainName {
        match self {
            Self::Exact(d) | Self::WildcardSubdomain(d) => d,
        }
    }

    /// Whether this pattern matches the given canonical domain name.
    pub fn matches(&self, domain: &DomainName) -> bool {
        match self {
            Self::Exact(target) => domain == target,
            Self::WildcardSubdomain(suffix) => domain.matches_domain_or_subdomain(suffix),
        }
    }

    /// Rank key used to order competing matching patterns within the same scope.
    /// Higher tuple values are strictly more specific (longer label count, then exact over wildcard).
    pub fn specificity(&self) -> (usize, u8) {
        match self {
            Self::WildcardSubdomain(d) => (d.label_count(), 0),
            Self::Exact(d) => (d.label_count(), 1),
        }
    }
}

impl fmt::Display for DomainPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(d) => f.write_str(d.as_str()),
            Self::WildcardSubdomain(d) => write!(f, "*.{}", d.as_str()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_whitespace_and_trailing_dot() {
        let d = DomainName::parse("  Example.COM. ").unwrap();
        assert_eq!(d.as_str(), "example.com");
        assert_eq!(d.to_fqdn(), "example.com.");
        assert_eq!(d.label_count(), 2);
    }

    #[test]
    fn normalizes_international_domain_names_to_punycode() {
        let d = DomainName::parse("München.DE.").unwrap();
        assert_eq!(d.as_str(), "xn--mnchen-3ya.de");
        let same = DomainName::parse("xn--mnchen-3ya.de").unwrap();
        assert_eq!(d, same);

        let jp = DomainName::parse("例え.jp").unwrap();
        assert!(jp.as_str().starts_with("xn--"));
        assert!(jp.as_str().ends_with(".jp"));
    }

    #[test]
    fn rejects_malformed_domains() {
        assert_eq!(DomainName::parse(""), Err(DomainError::Empty));
        assert_eq!(DomainName::parse("   "), Err(DomainError::Empty));
        assert_eq!(DomainName::parse("."), Err(DomainError::Empty));
        assert_eq!(
            DomainName::parse(".example.com"),
            Err(DomainError::EmptyLabel)
        );
        assert_eq!(
            DomainName::parse("example..com"),
            Err(DomainError::EmptyLabel)
        );
        assert_eq!(
            DomainName::parse("example.com.."),
            Err(DomainError::EmptyLabel)
        );
        assert!(matches!(
            DomainName::parse("-bad.example"),
            Err(DomainError::InvalidHyphenPlacement { .. })
        ));
        assert!(matches!(
            DomainName::parse("bad-.example"),
            Err(DomainError::InvalidHyphenPlacement { .. })
        ));
        assert!(matches!(
            DomainName::parse("bad!char.example"),
            Err(DomainError::InvalidCharacter { .. })
        ));
        assert!(matches!(
            DomainName::parse("has space.example"),
            Err(DomainError::InvalidCharacter { .. })
        ));
        let long_label = "a".repeat(64);
        assert!(matches!(
            DomainName::parse(&format!("{long_label}.example")),
            Err(DomainError::LabelTooLong { .. })
        ));
        let too_long = format!(
            "{}.{}.{}.{}.com",
            "a".repeat(62),
            "b".repeat(62),
            "c".repeat(62),
            "d".repeat(62)
        );
        assert!(too_long.len() > MAX_DOMAIN_LEN);
        assert!(matches!(
            DomainName::parse(&too_long),
            Err(DomainError::TooLong { .. })
        ));
    }

    #[test]
    fn accepts_underscore_service_names() {
        for raw in [
            "_sip._tcp.example.com",
            "_DMARC.example.com",
            "my_host.example",
        ] {
            assert_eq!(
                DomainName::parse(raw).unwrap().as_str(),
                raw.to_ascii_lowercase()
            );
        }
        let wild = DomainPattern::parse("*.example.com").unwrap();
        assert!(wild.matches(&DomainName::parse("_sip._tcp.example.com").unwrap()));
    }

    #[test]
    fn query_labels_accept_non_hostname_names_without_hiding_label_boundaries() {
        let parse = |labels: &[&[u8]]| DomainName::from_query_labels(labels.iter().copied());
        assert_eq!(
            parse(&[b"R1---sn-", b"Example", b"com"]).unwrap().as_str(),
            "r1---sn-.example.com"
        );
        assert_eq!(
            parse(&[b"0/26", b"2", b"0", b"192", b"in-addr", b"arpa"])
                .unwrap()
                .as_str(),
            "0/26.2.0.192.in-addr.arpa"
        );
        assert_eq!(
            parse(&[b"xn--mnchen-3ya", b"de"]).unwrap(),
            DomainName::parse("münchen.de").unwrap()
        );
        let root = parse(&[]).unwrap();
        assert_eq!(root.as_str(), ".");
        assert!(!DomainPattern::parse("*.example").unwrap().matches(&root));
        for bad in [b"a.b".as_slice(), b"a b", b"a\nb", b"\xff"] {
            assert!(matches!(
                parse(&[bad, b"example"]),
                Err(DomainError::InvalidCharacter { .. })
            ));
        }
        let long = [b'a'; 63];
        assert!(matches!(
            parse(&[&long, &long, &long, &long]),
            Err(DomainError::TooLong { .. })
        ));
    }

    #[test]
    fn rejects_invalid_idna_sequences() {
        assert!(DomainName::parse("xn--not-valid-punycode-.example").is_err());
        assert!(DomainName::parse("a\u{200b}b.example").is_err());
    }

    #[test]
    fn suffix_matching_enforces_label_boundaries() {
        let base = DomainName::parse("example.com").unwrap();
        let exact = DomainName::parse("example.com").unwrap();
        let sub = DomainName::parse("video.example.com").unwrap();
        let deep = DomainName::parse("a.b.example.com").unwrap();
        let lookalike = DomainName::parse("notexample.com").unwrap();
        let suffix_lookalike = DomainName::parse("example.com.evil.org").unwrap();

        assert!(exact.matches_domain_or_subdomain(&base));
        assert!(sub.matches_domain_or_subdomain(&base));
        assert!(deep.matches_domain_or_subdomain(&base));
        assert!(!lookalike.matches_domain_or_subdomain(&base));
        assert!(!suffix_lookalike.matches_domain_or_subdomain(&base));
    }

    #[test]
    fn parses_and_validates_wildcard_patterns() {
        let wild = DomainPattern::parse("*.Example.COM.").unwrap();
        assert_eq!(wild.to_string(), "*.example.com");
        assert!(wild.matches(&DomainName::parse("example.com").unwrap()));
        assert!(wild.matches(&DomainName::parse("sub.example.com").unwrap()));
        assert!(!wild.matches(&DomainName::parse("badexample.com").unwrap()));

        let exact = DomainPattern::parse("example.com").unwrap();
        assert!(exact.specificity() > wild.specificity());

        assert_eq!(
            DomainPattern::parse("*.*.example.com"),
            Err(DomainError::WildcardNotLeftmost)
        );
        assert_eq!(
            DomainPattern::parse("sub.*.example.com"),
            Err(DomainError::WildcardNotLeftmost)
        );
        assert_eq!(
            DomainPattern::parse("example.*"),
            Err(DomainError::WildcardNotLeftmost)
        );
        assert_eq!(
            DomainPattern::parse("*"),
            Err(DomainError::WildcardNotLeftmost)
        );
    }

    #[test]
    fn accepts_max_valid_domain_and_label_lengths() {
        let label63 = "a".repeat(63);
        let max_domain = format!("{}.{}.{}.{}", label63, label63, label63, "b".repeat(61));
        assert_eq!(max_domain.len(), MAX_DOMAIN_LEN);
        assert!(DomainName::parse(&max_domain).is_ok());
    }
}
