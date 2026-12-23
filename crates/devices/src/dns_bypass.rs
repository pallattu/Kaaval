//! Per-device hardcoded-DNS and DoH/DoT bypass detection (`NK-1066`).
//!
//! Identifies devices attempting to bypass Kaaval's local DNS filtering either
//! via known public DoH/DoT resolver hostnames observed in DNS logs or via
//! gateway-redirected port 53 traffic aimed at hardcoded public DNS IPs.

use std::collections::BTreeSet;
use std::net::IpAddr;

/// Well-known DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) bypass hostnames.
pub const KNOWN_DOH_DOT_BYPASS_DOMAINS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "doh.opendns.com",
    "dns.quad9.net",
    "dns.nextdns.io",
    "dns.adguard-dns.com",
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "doh.cleanbrowsing.org",
];

/// Well-known public resolver IPs frequently hardcoded in smart TVs and IoT firmware.
pub const KNOWN_PUBLIC_DNS_IPS: &[&str] = &[
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "2001:4860:4860::8888",
    "2606:4700:4700::1111",
];

/// Classification of how a device attempted to bypass local DNS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BypassDetectionKind {
    DohOrDotDomainLookup,
    HardcodedPublicDnsRedirect,
}

/// One detected bypass endpoint for a specific device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BypassAttempt {
    pub kind: BypassDetectionKind,
    pub target: String,
}

/// Per-device DNS bypass summary surfaced on `/devices` and `/devices/{id}`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeviceBypassReport {
    pub bypassing: bool,
    pub doh_dot_domains: Vec<String>,
    pub hardcoded_dns_ips: Vec<String>,
    pub attempts: Vec<BypassAttempt>,
}

/// Detect whether a device queried known DoH/DoT endpoints or sent hardcoded
/// port 53 traffic to public DNS resolvers.
pub fn detect_device_dns_bypass(
    queried_domains: &[String],
    redirected_dns_targets: &[IpAddr],
) -> DeviceBypassReport {
    let mut doh_set: BTreeSet<String> = BTreeSet::new();
    for raw in queried_domains {
        let dom = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        let matched = KNOWN_DOH_DOT_BYPASS_DOMAINS
            .iter()
            .any(|known| dom == *known || dom.ends_with(&format!(".{known}")));
        if matched {
            doh_set.insert(dom);
        }
    }

    let mut ip_set: BTreeSet<String> = BTreeSet::new();
    for target in redirected_dns_targets {
        let s = target.to_string();
        if KNOWN_PUBLIC_DNS_IPS.contains(&s.as_str()) {
            ip_set.insert(s);
        }
    }

    let doh_dot_domains: Vec<String> = doh_set.into_iter().collect();
    let hardcoded_dns_ips: Vec<String> = ip_set.into_iter().collect();
    let mut attempts = Vec::with_capacity(doh_dot_domains.len() + hardcoded_dns_ips.len());
    for d in &doh_dot_domains {
        attempts.push(BypassAttempt {
            kind: BypassDetectionKind::DohOrDotDomainLookup,
            target: d.clone(),
        });
    }
    for ip in &hardcoded_dns_ips {
        attempts.push(BypassAttempt {
            kind: BypassDetectionKind::HardcodedPublicDnsRedirect,
            target: ip.clone(),
        });
    }

    DeviceBypassReport {
        bypassing: !attempts.is_empty(),
        doh_dot_domains,
        hardcoded_dns_ips,
        attempts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn flags_smart_tv_doh_and_hardcoded_dns_and_leaves_normal_devices_clean() {
        let tv_domains = vec![
            "example.com".to_owned(),
            "dns.google".to_owned(),
            "sub.cloudflare-dns.com.".to_owned(),
        ];
        let tv_redirects = vec![
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        ];
        let tv = detect_device_dns_bypass(&tv_domains, &tv_redirects);
        assert!(tv.bypassing);
        assert_eq!(
            tv.doh_dot_domains,
            vec!["dns.google".to_owned(), "sub.cloudflare-dns.com".to_owned()]
        );
        assert_eq!(tv.hardcoded_dns_ips, vec!["8.8.8.8".to_owned()]);
        assert_eq!(tv.attempts.len(), 3);

        let laptop = detect_device_dns_bypass(
            &["example.com".to_owned(), "google.com".to_owned()],
            &[IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
        );
        assert!(!laptop.bypassing);
        assert!(laptop.attempts.is_empty());
    }
}
