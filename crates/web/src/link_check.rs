//! Zero-cloud local family link and domain safety checker (`NK-1067`).
//!
//! Checks pasted URLs or domains strictly offline against active local threat
//! lists, punycode/IDN homoglyph checks, credential-bait patterns, and
//! edit-distance-1 typosquats of high-value household sites. Never fetches or
//! resolves the submitted target.

use kaaval_core::DomainName;
use kaaval_policy::lists::ValidatedList;

const HIGH_VALUE_DOMAINS: &[&str] = &[
    "paypal.com",
    "apple.com",
    "google.com",
    "amazon.com",
    "microsoft.com",
    "chase.com",
    "irs.gov",
    "netflix.com",
    "bankofamerica.com",
    "wellsfargo.com",
];

/// Result classification for a locally inspected link or domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkVerdict {
    BlockedByLocalList,
    SuspiciousLookalike,
    UnknownNotGuaranteedSafe,
    InvalidInput,
}

impl LinkVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BlockedByLocalList => "blocked_by_local_list",
            Self::SuspiciousLookalike => "suspicious_lookalike",
            Self::UnknownNotGuaranteedSafe => "unknown_not_guaranteed_safe",
            Self::InvalidInput => "invalid_input",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::BlockedByLocalList => "Blocked by local threat list",
            Self::SuspiciousLookalike => "Suspicious lookalike or phishing pattern",
            Self::UnknownNotGuaranteedSafe => "Unknown (not guaranteed safe)",
            Self::InvalidInput => "Invalid link or domain",
        }
    }
}

/// Structured offline link-check result rendered safely in HTML.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinkCheckResult {
    pub normalized_domain: String,
    pub verdict: LinkVerdict,
    pub summary: String,
    pub signals: Vec<String>,
}

fn extract_host_and_userinfo(raw: &str) -> (bool, String) {
    let trimmed = raw.trim();
    let without_scheme = if let Some((_, rest)) = trimmed.split_once("://") {
        rest
    } else {
        trimmed
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let has_at_bait = authority.contains('@');
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    (has_at_bait, host.trim().trim_end_matches('.').to_owned())
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, &ac) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_chars.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        prev.copy_from_slice(&curr);
    }
    prev[b_chars.len()]
}

fn registrable_tail(domain: &str) -> &str {
    let parts: Vec<&str> = domain.split('.').collect();
    if parts.len() >= 2 {
        let len = parts[parts.len() - 2].len() + 1 + parts[parts.len() - 1].len();
        &domain[domain.len() - len..]
    } else {
        domain
    }
}

fn matches_domain_or_parent(domain: &str, entry: &str) -> bool {
    let clean = entry.trim().trim_end_matches('.').to_ascii_lowercase();
    !clean.is_empty() && (domain == clean || domain.ends_with(&format!(".{clean}")))
}

/// Evaluate a URL or domain strictly locally with zero network requests.
pub fn evaluate_link_locally(
    raw_input: &str,
    active_lists: &[&ValidatedList],
    extra_threat_domains: &[String],
) -> LinkCheckResult {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() || trimmed.len() > 2_048 {
        return LinkCheckResult {
            normalized_domain: String::new(),
            verdict: LinkVerdict::InvalidInput,
            summary: "Paste a valid domain name or URL (up to 2,048 characters).".to_owned(),
            signals: Vec::new(),
        };
    }

    let (has_at_bait, raw_host) = extract_host_and_userinfo(trimmed);
    let host = raw_host.to_ascii_lowercase();
    if host.is_empty() || host.contains(char::is_whitespace) || !host.contains('.') {
        return LinkCheckResult {
            normalized_domain: host,
            verdict: LinkVerdict::InvalidInput,
            summary: "Could not find a valid domain name in that text.".to_owned(),
            signals: Vec::new(),
        };
    }

    let mut signals = Vec::new();
    let mut blocked_match: Option<String> = None;

    for list in active_lists {
        if let Ok(dom) = DomainName::parse(&host) {
            if list.matches(&dom) {
                blocked_match = Some(list.metadata.source_name.clone());
                break;
            }
        }
        let mut cursor = host.as_str();
        while let Some((_, parent)) = cursor.split_once('.') {
            if let Ok(parent_dom) = DomainName::parse(parent) {
                if list.matches(&parent_dom) {
                    blocked_match = Some(list.metadata.source_name.clone());
                    break;
                }
            }
            cursor = parent;
        }
        if blocked_match.is_some() {
            break;
        }
    }

    if blocked_match.is_none() {
        for entry in extra_threat_domains {
            if matches_domain_or_parent(&host, entry) {
                blocked_match = Some("offline threat catalog".to_owned());
                break;
            }
        }
    }

    if let Some(list_name) = blocked_match {
        signals.push(format!("Matched local blocklist: {list_name}"));
        return LinkCheckResult {
            normalized_domain: host,
            verdict: LinkVerdict::BlockedByLocalList,
            summary: "Avoid opening this link. It matches an active local threat or block list."
                .to_owned(),
            signals,
        };
    }

    if has_at_bait {
        signals.push(
            "URL contains '@' before the hostname (common credential-bait trick).".to_owned(),
        );
    }
    if is_ip_literal(&host) {
        signals.push(
            "Link points directly to a raw IP address instead of a normal domain.".to_owned(),
        );
    }
    if host.split('.').any(|label| label.starts_with("xn--")) {
        signals.push("Uses punycode (xn--) internationalized label that may visually impersonate another site.".to_owned());
    }
    if !raw_host.is_ascii() {
        signals.push("Contains non-ASCII characters that may be homoglyph lookalikes.".to_owned());
    }
    if host.split('.').count() >= 5 {
        signals.push("Unusually deep subdomain chain (5+ labels).".to_owned());
    }

    if !is_ip_literal(&host) {
        let tail = registrable_tail(&host);
        for brand in HIGH_VALUE_DOMAINS {
            if tail == *brand {
                continue;
            }
            if levenshtein(tail, brand) == 1 {
                signals.push(format!(
                    "Closely resembles '{brand}' (possible typosquatting lookalike)."
                ));
                break;
            }
        }
    }

    if !signals.is_empty() {
        return LinkCheckResult {
            normalized_domain: host,
            verdict: LinkVerdict::SuspiciousLookalike,
            summary: "Use caution: this link shows lookalike or phishing-style warning signs."
                .to_owned(),
            signals,
        };
    }

    LinkCheckResult {
        normalized_domain: host,
        verdict: LinkVerdict::UnknownNotGuaranteedSafe,
        summary: "Not found in your local threat lists. Unknown domains are not guaranteed safe; verify the sender before clicking or signing in."
            .to_owned(),
        signals: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaaval_policy::lists::{ListCategory, ListMetadata};

    #[test]
    fn classifies_unknown_punycode_typosquat_and_local_blocklist_honestly() {
        let meta = ListMetadata {
            id: "test-mal".to_owned(),
            category: ListCategory::Malware,
            source_name: "Test Malware".to_owned(),
            license: "CC0-1.0".to_owned(),
            version: 1,
            updated_at_unix: 1_766_000_000,
            max_age_secs: 86_400,
        };
        let list = ValidatedList::parse(meta, "evil-phish.example\n", []).expect("parse list");
        let lists = [&list];

        // Known malicious local list hit (including subdomain).
        let hit = evaluate_link_locally("https://login.evil-phish.example/auth", &lists, &[]);
        assert_eq!(hit.verdict, LinkVerdict::BlockedByLocalList);

        // Punycode homoglyph.
        let idn = evaluate_link_locally("https://xn--pple-43d.com/login", &lists, &[]);
        assert_eq!(idn.verdict, LinkVerdict::SuspiciousLookalike);
        assert!(idn.signals.iter().any(|s| s.contains("punycode")));

        // Edit-distance-1 typosquat.
        let typo = evaluate_link_locally("https://paypa1.com/verify", &lists, &[]);
        assert_eq!(typo.verdict, LinkVerdict::SuspiciousLookalike);
        assert!(typo.signals.iter().any(|s| s.contains("paypal.com")));

        // '@' bait trick.
        let bait = evaluate_link_locally("https://google.com@192.0.2.9/login", &lists, &[]);
        assert_eq!(bait.verdict, LinkVerdict::SuspiciousLookalike);
        assert!(bait.signals.iter().any(|s| s.contains('@')));

        // Clean unknown domain is never claimed guaranteed safe.
        let unk = evaluate_link_locally("example.org", &lists, &[]);
        assert_eq!(unk.verdict, LinkVerdict::UnknownNotGuaranteedSafe);
        assert!(unk.summary.contains("not guaranteed safe"));
    }
}
