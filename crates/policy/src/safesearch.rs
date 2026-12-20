//! Pure DNS-based Safe Search CNAME target mapping (no TLS interception).

use netkaaval_core::DomainName;

/// Return the Safe Search CNAME target for supported search and video hostnames.
///
/// Only exact known hostnames are rewritten so unrelated domains and lookalikes
/// are never altered.
pub fn safe_search_cname(domain: &DomainName) -> Option<&'static str> {
    match domain.as_str() {
        "google.com" | "www.google.com" | "google.co.uk" | "www.google.co.uk" | "google.ca"
        | "www.google.ca" | "google.co.in" | "www.google.co.in" | "google.com.au"
        | "www.google.com.au" => Some("forcesafesearch.google.com."),
        "bing.com" | "www.bing.com" => Some("strict.bing.com."),
        "www.youtube.com"
        | "m.youtube.com"
        | "youtubei.googleapis.com"
        | "youtube.googleapis.com"
        | "www.youtube-nocookie.com" => Some("restrictmoderate.youtube.com."),
        "duckduckgo.com" | "www.duckduckgo.com" => Some("safe.duckduckgo.com."),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_supported_engines_and_ignores_lookalikes() {
        assert_eq!(
            safe_search_cname(&DomainName::parse("www.google.com").unwrap()),
            Some("forcesafesearch.google.com.")
        );
        assert_eq!(
            safe_search_cname(&DomainName::parse("bing.com").unwrap()),
            Some("strict.bing.com.")
        );
        assert_eq!(
            safe_search_cname(&DomainName::parse("www.youtube.com").unwrap()),
            Some("restrictmoderate.youtube.com.")
        );
        assert_eq!(
            safe_search_cname(&DomainName::parse("duckduckgo.com").unwrap()),
            Some("safe.duckduckgo.com.")
        );
        assert_eq!(
            safe_search_cname(&DomainName::parse("notgoogle.com").unwrap()),
            None
        );
        assert_eq!(
            safe_search_cname(&DomainName::parse("mybing.com").unwrap()),
            None
        );
    }
}
