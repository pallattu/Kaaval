//! Built-in service group templates for common video, social, and gaming platforms.
//!
//! DNS-level service groups block or allow entire domains. They cannot filter
//! individual videos, channels, or URL paths on the same hostname.

use netkaaval_core::{DomainName, DomainPattern};

/// Category of a service group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceCategory {
    Video,
    Social,
    Gaming,
    BypassProtection,
}

/// Curated domain set and documented side effects for a household service group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceGroup {
    pub id: &'static str,
    pub display_name: &'static str,
    pub category: ServiceCategory,
    pub patterns: &'static [&'static str],
    pub side_effect_note: &'static str,
    pub supports_individual_item_filtering: bool,
}

/// Built-in service groups covering YouTube, TikTok, and Roblox.
pub const BUILTIN_SERVICE_GROUPS: &[ServiceGroup] = &[
    ServiceGroup {
        id: "youtube",
        display_name: "YouTube",
        category: ServiceCategory::Video,
        patterns: &[
            "*.youtube.com",
            "*.googlevideo.com",
            "*.ytimg.com",
            "*.youtu.be",
            "*.youtube-nocookie.com",
        ],
        side_effect_note: "Blocking YouTube also blocks embedded videos on school or documentation sites. Blocking googlevideo.com affects video playback across web and mobile apps. Individual videos or channels cannot be filtered via DNS.",
        supports_individual_item_filtering: false,
    },
    ServiceGroup {
        id: "tiktok",
        display_name: "TikTok",
        category: ServiceCategory::Social,
        patterns: &[
            "*.tiktok.com",
            "*.tiktokv.com",
            "*.tiktokcdn.com",
            "*.byteoversea.com",
            "*.musical.ly",
        ],
        side_effect_note: "Some CDN domains may be shared with other ByteDance apps and embedded links. Individual clips cannot be filtered via DNS.",
        supports_individual_item_filtering: false,
    },
    ServiceGroup {
        id: "roblox",
        display_name: "Roblox",
        category: ServiceCategory::Gaming,
        patterns: &[
            "*.roblox.com",
            "*.rbxcdn.com",
            "*.robloxlabs.com",
            "*.rbx.com",
        ],
        side_effect_note: "Blocks both browser and native client logins, game discovery, and asset downloads. Individual experiences inside Roblox cannot be filtered via DNS.",
        supports_individual_item_filtering: false,
    },
    ServiceGroup {
        id: "bypass-protection",
        display_name: "Encrypted DNS & Relay Bypass",
        category: ServiceCategory::BypassProtection,
        patterns: &[
            "use-application-dns.net",
            "mask.icloud.com",
            "mask-h2.icloud.com",
            "dns.google",
            "dns.quad9.net",
            "cloudflare-dns.com",
            "*.dns.nextdns.io",
        ],
        side_effect_note: "Signals Firefox DoH and iCloud Private Relay to use local DNS filtering. Devices using a full VPN or cellular data can still bypass DNS filtering. Blocking public DoH hostnames may affect apps configured to use them directly.",
        supports_individual_item_filtering: false,
    },
];

/// Look up a built-in service group by its stable ID.
pub fn find_service_group(id: &str) -> Option<&'static ServiceGroup> {
    BUILTIN_SERVICE_GROUPS.iter().find(|g| g.id == id)
}

/// Parse all patterns in a service group into validated [`DomainPattern`] values.
pub fn compile_group_patterns(group: &ServiceGroup) -> Vec<DomainPattern> {
    group
        .patterns
        .iter()
        .filter_map(|raw| DomainPattern::parse(raw).ok())
        .collect()
}

/// Test whether a domain matches any pattern inside the given service group.
pub fn group_matches_domain(group: &ServiceGroup, domain: &DomainName) -> bool {
    group.patterns.iter().any(|raw| {
        DomainPattern::parse(raw)
            .map(|p| p.matches(domain))
            .unwrap_or(false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_video_social_and_gaming_subdomains_without_lookalikes() {
        let yt = find_service_group("youtube").unwrap();
        assert!(!yt.supports_individual_item_filtering);
        assert!(group_matches_domain(
            yt,
            &DomainName::parse("www.youtube.com").unwrap()
        ));
        assert!(group_matches_domain(
            yt,
            &DomainName::parse("rr1.sn-test.googlevideo.com").unwrap()
        ));
        assert!(!group_matches_domain(
            yt,
            &DomainName::parse("notyoutube.com").unwrap()
        ));

        let tt = find_service_group("tiktok").unwrap();
        assert!(group_matches_domain(
            tt,
            &DomainName::parse("v16.tiktokcdn.com").unwrap()
        ));
        assert!(!group_matches_domain(
            tt,
            &DomainName::parse("faketiktok.com").unwrap()
        ));

        let rbx = find_service_group("roblox").unwrap();
        assert!(group_matches_domain(
            rbx,
            &DomainName::parse("tr.rbxcdn.com").unwrap()
        ));
        assert!(!group_matches_domain(
            rbx,
            &DomainName::parse("myroblox.com").unwrap()
        ));

        let bypass = find_service_group("bypass-protection").unwrap();
        assert_eq!(bypass.category, ServiceCategory::BypassProtection);
        assert!(group_matches_domain(
            bypass,
            &DomainName::parse("use-application-dns.net").unwrap()
        ));
        assert!(group_matches_domain(
            bypass,
            &DomainName::parse("mask.icloud.com").unwrap()
        ));
        assert!(group_matches_domain(
            bypass,
            &DomainName::parse("abc123.dns.nextdns.io").unwrap()
        ));
        assert!(!group_matches_domain(
            bypass,
            &DomainName::parse("icloud.com").unwrap()
        ));

        for group in BUILTIN_SERVICE_GROUPS {
            assert!(!compile_group_patterns(group).is_empty());
            assert!(!group.side_effect_note.is_empty());
        }
    }
}
