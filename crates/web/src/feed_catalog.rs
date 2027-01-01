//! Curated, open-licensed public threat and ad blocklist catalog (NK-930).
//!
//! Gives regular homeowners plain-language, one-click Protection Packs without
//! hunting for feed URLs. Every source stays explicitly disclosed and toggleable.

use kaaval_policy::lists::{ListCategory, ThreatFeedSource};

/// Metadata describing a built-in Protection Pack shown on Network Security.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CuratedPack {
    pub id: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
    pub category: ListCategory,
    pub license: &'static str,
    pub url: &'static str,
    pub min_domains: usize,
    pub recommended: bool,
    /// Why the pack cannot be downloaded right now, if its publisher withdrew the feed.
    pub unavailable: Option<&'static str>,
}

impl CuratedPack {
    /// Convert this catalog entry into an enabled [`ThreatFeedSource`].
    pub fn to_feed_source(self, ca_cert_path: Option<String>) -> ThreatFeedSource {
        ThreatFeedSource {
            id: self.id.to_owned(),
            display_name: self.display_name.to_owned(),
            category: self.category,
            license: self.license.to_owned(),
            url: self.url.to_owned(),
            expected_sha256: None,
            refresh_interval_secs: 6 * 3_600,
            max_age_secs: 7 * 86_400,
            min_domains: self.min_domains,
            enabled: true,
            last_success_unix: 0,
            last_error: None,
            ca_cert_path,
            bearer_token_env: None,
        }
    }
}

/// Built-in curated catalog of open-licensed public blocklists.
pub const CURATED_PROTECTION_PACKS: &[CuratedPack] = &[
    CuratedPack {
        id: "malware-urlhaus",
        display_name: "Malware & Ransomware Shield",
        description: "Blocks active malware downloads and ransomware hosts (URLhaus by abuse.ch).",
        category: ListCategory::Malware,
        license: "abuse.ch Terms of Use",
        url: "https://urlhaus.abuse.ch/downloads/hostfile/",
        min_domains: 10,
        recommended: true,
        unavailable: Some(
            "abuse.ch now requires an account for this data, and its terms do not allow repackaged copies.",
        ),
    },
    CuratedPack {
        id: "phishing-army",
        display_name: "Phishing & Scam Shield",
        description: "Blocks known fake login pages, credential theft, and online scam domains.",
        category: ListCategory::Phishing,
        license: "BSD-2-Clause",
        url: "https://phishing.army/download/phishing_army_blocklist_extended.txt",
        min_domains: 50,
        recommended: true,
        unavailable: None,
    },
    CuratedPack {
        id: "ads-stevenblack",
        display_name: "Light Ads & Trackers",
        description: "Blocks common ads and tracking domains with very low website breakage (StevenBlack).",
        category: ListCategory::MaliciousDomains,
        license: "MIT",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        min_domains: 100,
        recommended: true,
        unavailable: None,
    },
    CuratedPack {
        id: "adult-stevenblack",
        display_name: "Adult Content Filter",
        description: "Optional filter blocking adult websites across the household or family setup (StevenBlack).",
        category: ListCategory::AdultContent,
        license: "MIT",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
        min_domains: 100,
        recommended: false,
        unavailable: None,
    },
    CuratedPack {
        id: "smart-tv-telemetry",
        display_name: "Smart-TV & IoT Telemetry",
        description: "Optional blocklist reducing Smart-TV ACR tracking and IoT phone-home metrics.",
        category: ListCategory::MaliciousDomains,
        license: "GPL-3.0-or-later",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.samsung-onlydomains.txt",
        min_domains: 20,
        recommended: false,
        unavailable: None,
    },
];

/// Addresses a publisher moved. Packs enabled before the move have the old one saved.
const MOVED_FEEDS: &[(&str, &str)] = &[(
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/native.samsung.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.samsung-onlydomains.txt",
)];

/// Return the current address for a saved feed URL.
pub fn current_feed_url(saved: &str) -> &str {
    MOVED_FEEDS
        .iter()
        .find(|(old, _)| *old == saved)
        .map_or(saved, |(_, new)| new)
}

/// Look up a curated pack by its stable ID.
pub fn find_pack(id: &str) -> Option<&'static CuratedPack> {
    CURATED_PROTECTION_PACKS.iter().find(|p| p.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moved_feeds_resolve_to_a_current_catalog_address() {
        for (old, new) in MOVED_FEEDS {
            assert_eq!(current_feed_url(old), *new);
            assert!(CURATED_PROTECTION_PACKS.iter().any(|p| p.url == *new));
        }
        assert_eq!(
            current_feed_url("https://feed.example/list.txt"),
            "https://feed.example/list.txt"
        );
    }

    #[test]
    fn curated_packs_have_unique_ids_licenses_and_https_urls() {
        let mut ids = std::collections::BTreeSet::new();
        for pack in CURATED_PROTECTION_PACKS {
            assert!(ids.insert(pack.id));
            assert!(!pack.license.is_empty());
            assert!(pack.url.starts_with("https://"));
            assert!(!pack.description.is_empty());
            let src = pack.to_feed_source(None);
            assert!(src.enabled);
            assert_eq!(src.id, pack.id);
        }
        assert!(find_pack("malware-urlhaus").is_some());
        assert!(find_pack("unknown-pack").is_none());
    }
}
