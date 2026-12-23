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
        license: "CC0-1.0",
        url: "https://urlhaus.abuse.ch/downloads/hostfile/",
        min_domains: 10,
        recommended: true,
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
    },
    CuratedPack {
        id: "smart-tv-telemetry",
        display_name: "Smart-TV & IoT Telemetry",
        description: "Optional blocklist reducing Smart-TV ACR tracking and IoT phone-home metrics.",
        category: ListCategory::MaliciousDomains,
        license: "GPL-3.0-or-later",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/native.samsung.txt",
        min_domains: 20,
        recommended: false,
    },
];

/// Look up a curated pack by its stable ID.
pub fn find_pack(id: &str) -> Option<&'static CuratedPack> {
    CURATED_PROTECTION_PACKS.iter().find(|p| p.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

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
