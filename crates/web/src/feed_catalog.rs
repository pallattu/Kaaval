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
    /// True when the publisher leaves subdomains out of the list because blocking them is implied.
    pub covers_subdomains: bool,
    /// Why the pack cannot be downloaded right now, if its publisher withdrew the feed.
    pub unavailable: Option<&'static str>,
}

impl CuratedPack {
    /// Message shown when someone tries to enable a pack whose publisher withdrew it.
    pub fn enable_error(&self) -> Option<String> {
        self.unavailable
            .map(|reason| format!("'{}' is unavailable. {reason}", self.display_name))
    }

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
        // The ID predates the switch from URLhaus. Saved settings and lists use it, so it stays.
        id: "malware-urlhaus",
        display_name: "Malware & Ransomware Shield",
        description: "Blocks sites linked to malware, phishing, and scams (HaGeZi Threat Intelligence Feeds, mini).",
        category: ListCategory::Malware,
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
        min_domains: 10_000,
        recommended: true,
        covers_subdomains: true,
        unavailable: None,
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
        covers_subdomains: false,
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
        covers_subdomains: false,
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
        covers_subdomains: true,
        unavailable: None,
    },
    CuratedPack {
        id: "smart-tv-telemetry",
        display_name: "Smart-TV & IoT Telemetry",
        description: "Optional blocklist reducing Smart-TV ACR tracking and IoT phone-home metrics.",
        category: ListCategory::MaliciousDomains,
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.samsung-onlydomains.txt",
        min_domains: 20,
        recommended: false,
        covers_subdomains: true,
        unavailable: None,
    },
];

/// Old addresses of packs whose source moved or was replaced. Enabled packs have them saved.
const REPLACED_FEED_URLS: &[(&str, &str)] = &[
    (
        "smart-tv-telemetry",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/native.samsung.txt",
    ),
    (
        "malware-urlhaus",
        "https://urlhaus.abuse.ch/downloads/hostfile/",
    ),
];

/// Point a saved pack at its current source. The refresh runs again because the list changed.
pub fn migrate_saved_feed(mut feed: ThreatFeedSource) -> ThreatFeedSource {
    let replaced = REPLACED_FEED_URLS
        .iter()
        .any(|(id, url)| *id == feed.id && *url == feed.url);
    if let (true, Some(pack)) = (replaced, find_pack(&feed.id)) {
        feed.url = pack.url.to_owned();
        feed.license = pack.license.to_owned();
        feed.min_domains = pack.min_domains;
        feed.last_success_unix = 0;
        feed.last_error = None;
    }
    feed
}

/// True when blocking a name on this list must also block its subdomains. Packs whose publisher
/// lists every host by name stay exact. Lists the household added itself cover subdomains.
pub fn list_covers_subdomains(list_id: &str) -> bool {
    find_pack(list_id).is_none_or(|pack| pack.covers_subdomains)
}

/// Look up a curated pack by its stable ID.
pub fn find_pack(id: &str) -> Option<&'static CuratedPack> {
    CURATED_PROTECTION_PACKS.iter().find(|p| p.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_packs_move_to_their_current_source_but_custom_feeds_do_not() {
        for (id, old_url) in REPLACED_FEED_URLS {
            let pack = find_pack(id).unwrap();
            let mut saved = pack.to_feed_source(None);
            saved.url = (*old_url).to_owned();
            saved.license = "old".to_owned();
            saved.last_success_unix = 5;
            saved.enabled = false;
            let mut expected = pack.to_feed_source(None);
            expected.enabled = false;
            assert_eq!(migrate_saved_feed(saved.clone()), expected);

            saved.id = "my-own-feed".to_owned();
            assert_eq!(migrate_saved_feed(saved.clone()), saved);
        }
    }

    #[test]
    fn a_withdrawn_pack_explains_why_it_cannot_be_enabled() {
        let mut pack = *find_pack("malware-urlhaus").unwrap();
        assert_eq!(pack.enable_error(), None);
        pack.unavailable = Some("The publisher closed it.");
        assert_eq!(
            pack.enable_error().unwrap(),
            "'Malware & Ransomware Shield' is unavailable. The publisher closed it."
        );
    }

    #[test]
    fn packs_published_without_subdomains_block_them() {
        for pack in CURATED_PROTECTION_PACKS {
            // An adult site is unwanted under any name.
            let expected =
                pack.url.contains("/wildcard/") || pack.category == ListCategory::AdultContent;
            assert_eq!(list_covers_subdomains(pack.id), expected, "{}", pack.id);
        }
        assert!(list_covers_subdomains("my-own-feed"));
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
