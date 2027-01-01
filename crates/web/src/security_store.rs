//! Persistence helpers for imported domain lists (NK-205) and security exceptions (NK-807).
//!
//! Uses a lossless, line-oriented format stored inside SQLite `settings` so no new
//! dependencies or schema migrations are required.

use std::collections::BTreeMap;

use kaaval_core::{DomainName, ProfileId, RuleScope};
use kaaval_policy::lists::{
    ListCategory, ListMetadata, ManagedList, ThreatFeedSource, ValidatedList,
};
use kaaval_policy::security::SecurityException;

pub const IMPORTED_LISTS_SETTING: &str = "imported_lists_v1";
pub const SECURITY_EXCEPTIONS_SETTING: &str = "security_exceptions_v1";
pub const THREAT_FEEDS_SETTING: &str = "threat_feed_sources_v1";

pub(crate) fn escape_field(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn unescape_field(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn category_to_str(cat: ListCategory) -> &'static str {
    match cat {
        ListCategory::AdultContent => "adult",
        ListCategory::MaliciousDomains => "malicious",
        ListCategory::Malware => "malware",
        ListCategory::Phishing => "phishing",
        ListCategory::Botnet => "botnet",
        ListCategory::Educational => "educational",
    }
}

fn category_from_str(s: &str) -> Option<ListCategory> {
    match s {
        "adult" => Some(ListCategory::AdultContent),
        "malicious" => Some(ListCategory::MaliciousDomains),
        "malware" => Some(ListCategory::Malware),
        "phishing" => Some(ListCategory::Phishing),
        "botnet" => Some(ListCategory::Botnet),
        "educational" => Some(ListCategory::Educational),
        _ => None,
    }
}

fn write_list_section(out: &mut String, tag: char, list: &ValidatedList) {
    let m = &list.metadata;
    out.push(tag);
    out.push('\t');
    out.push_str(&escape_field(&m.id));
    out.push('\t');
    out.push_str(category_to_str(m.category));
    out.push('\t');
    out.push_str(&m.version.to_string());
    out.push('\t');
    out.push_str(&m.updated_at_unix.to_string());
    out.push('\t');
    out.push_str(&m.max_age_secs.to_string());
    out.push('\t');
    out.push_str(&escape_field(&m.license));
    out.push('\t');
    out.push_str(&escape_field(&m.source_name));
    out.push('\n');
    for d in list.domains() {
        out.push_str("D\t");
        out.push_str(d.as_str());
        out.push('\n');
    }
    for e in list.exceptions() {
        out.push_str("E\t");
        out.push_str(e.as_str());
        out.push('\n');
    }
}

/// Serialize all managed lists (active plus optional rollback revision).
pub fn serialize_lists(lists: &BTreeMap<String, ManagedList>) -> String {
    let mut out = String::new();
    for managed in lists.values() {
        if let Some(active) = managed.active() {
            write_list_section(&mut out, 'A', active);
        }
        if let Some(prev) = managed.previous() {
            write_list_section(&mut out, 'P', prev);
        }
    }
    out
}

/// Keep only active sections of a serialized list set. Backup peers do not need rollback copies.
pub(crate) fn active_sections(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut keep = false;
    for line in raw.lines() {
        if line.starts_with("A\t") {
            keep = true;
        } else if line.starts_with("P\t") {
            keep = false;
        }
        if keep {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

struct PendingList {
    is_active: bool,
    metadata: ListMetadata,
    domains: Vec<String>,
    exceptions: Vec<DomainName>,
}

fn flush_pending(
    pending: Option<PendingList>,
    active_map: &mut BTreeMap<String, ValidatedList>,
    prev_map: &mut BTreeMap<String, ValidatedList>,
) {
    let Some(item) = pending else {
        return;
    };
    let raw = item.domains.join("\n");
    if let Ok(validated) = ValidatedList::parse(item.metadata.clone(), &raw, item.exceptions) {
        if item.is_active {
            active_map.insert(item.metadata.id, validated);
        } else {
            prev_map.insert(item.metadata.id, validated);
        }
    }
}

/// Deserialize persisted managed lists, skipping any corrupted section cleanly.
pub fn deserialize_lists(raw: &str) -> BTreeMap<String, ManagedList> {
    let mut active_map = BTreeMap::new();
    let mut prev_map = BTreeMap::new();
    let mut current: Option<PendingList> = None;

    for line in raw.lines() {
        if let Some(rest) = line
            .strip_prefix("A\t")
            .or_else(|| line.strip_prefix("P\t"))
        {
            let is_active = line.starts_with("A\t");
            flush_pending(current.take(), &mut active_map, &mut prev_map);
            let parts: Vec<&str> = rest.split('\t').collect();
            if parts.len() != 7 {
                continue;
            }
            let Some(category) = category_from_str(parts[1]) else {
                continue;
            };
            let (Ok(version), Ok(updated_at_unix), Ok(max_age_secs)) = (
                parts[2].parse::<u64>(),
                parts[3].parse::<u64>(),
                parts[4].parse::<u64>(),
            ) else {
                continue;
            };
            current = Some(PendingList {
                is_active,
                metadata: ListMetadata {
                    id: unescape_field(parts[0]),
                    category,
                    version,
                    updated_at_unix,
                    max_age_secs,
                    license: unescape_field(parts[5]),
                    source_name: unescape_field(parts[6]),
                },
                domains: Vec::new(),
                exceptions: Vec::new(),
            });
        } else if let Some(d) = line.strip_prefix("D\t") {
            if let Some(ref mut cur) = current {
                cur.domains.push(d.trim().to_owned());
            }
        } else if let Some(e) = line.strip_prefix("E\t") {
            if let (Some(ref mut cur), Ok(domain)) = (current.as_mut(), DomainName::parse(e.trim()))
            {
                cur.exceptions.push(domain);
            }
        }
    }
    flush_pending(current.take(), &mut active_map, &mut prev_map);

    let mut ids: std::collections::BTreeSet<String> = active_map.keys().cloned().collect();
    ids.extend(prev_map.keys().cloned());

    let mut out = BTreeMap::new();
    for id in ids {
        let active = active_map.remove(&id);
        let prev = prev_map.remove(&id);
        if active.is_some() || prev.is_some() {
            out.insert(id, ManagedList::from_parts(active, prev));
        }
    }
    out
}

/// Serialize security exceptions with exact domain, scope, expiry, and reason.
pub fn serialize_security_exceptions(exceptions: &[SecurityException]) -> String {
    let mut out = String::new();
    for exc in exceptions {
        let scope = match &exc.scope {
            RuleScope::Household => "household".to_owned(),
            RuleScope::Profile(pid) => format!("profile:{pid}"),
        };
        out.push_str(exc.domain.as_str());
        out.push('\t');
        out.push_str(&escape_field(&scope));
        out.push('\t');
        out.push_str(&exc.expires_at_unix.to_string());
        out.push('\t');
        out.push_str(&escape_field(&exc.reason));
        out.push('\n');
    }
    out
}

/// Deserialize security exceptions, ignoring malformed lines safely.
pub fn deserialize_security_exceptions(raw: &str) -> Vec<SecurityException> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() != 4 {
            continue;
        }
        let Ok(domain) = DomainName::parse(parts[0]) else {
            continue;
        };
        let scope_raw = unescape_field(parts[1]);
        let scope = if scope_raw == "household" {
            RuleScope::Household
        } else if let Some(pid_raw) = scope_raw.strip_prefix("profile:") {
            let Some(pid) = ProfileId::new(pid_raw) else {
                continue;
            };
            RuleScope::Profile(pid)
        } else {
            continue;
        };
        let Ok(expires_at_unix) = parts[2].parse::<i64>() else {
            continue;
        };
        let reason = unescape_field(parts[3]);
        out.push(SecurityException {
            domain,
            scope,
            reason,
            expires_at_unix,
        });
    }
    out
}

/// Serialize opt-in threat feed source definitions (no credentials stored).
pub fn serialize_feed_sources(sources: &[ThreatFeedSource]) -> String {
    let mut out = String::new();
    for s in sources {
        let fields = [
            escape_field(&s.id),
            escape_field(&s.display_name),
            category_to_str(s.category).to_owned(),
            escape_field(&s.license),
            escape_field(&s.url),
            escape_field(s.expected_sha256.as_deref().unwrap_or("")),
            s.refresh_interval_secs.to_string(),
            s.max_age_secs.to_string(),
            s.min_domains.to_string(),
            if s.enabled { "1" } else { "0" }.to_owned(),
            s.last_success_unix.to_string(),
            escape_field(s.last_error.as_deref().unwrap_or("")),
            escape_field(s.ca_cert_path.as_deref().unwrap_or("")),
            escape_field(s.bearer_token_env.as_deref().unwrap_or("")),
        ];
        out.push_str(&fields.join("\t"));
        out.push('\n');
    }
    out
}

/// Deserialize opt-in threat feed source definitions, skipping malformed lines safely.
pub fn deserialize_feed_sources(raw: &str) -> Vec<ThreatFeedSource> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() != 12 && parts.len() != 14 {
            continue;
        }
        let Some(category) = category_from_str(parts[2]) else {
            continue;
        };
        let (Ok(refresh_interval_secs), Ok(max_age_secs), Ok(min_domains), Ok(last_success_unix)) = (
            parts[6].parse::<u64>(),
            parts[7].parse::<u64>(),
            parts[8].parse::<usize>(),
            parts[10].parse::<u64>(),
        ) else {
            continue;
        };
        let sha = unescape_field(parts[5]);
        let err = unescape_field(parts[11]);
        let ca_cert = (parts.len() == 14)
            .then(|| unescape_field(parts[12]))
            .filter(|v| !v.is_empty());
        let token_env = (parts.len() == 14)
            .then(|| unescape_field(parts[13]))
            .filter(|v| !v.is_empty());
        out.push(ThreatFeedSource {
            id: unescape_field(parts[0]),
            display_name: unescape_field(parts[1]),
            category,
            license: unescape_field(parts[3]),
            url: crate::feed_catalog::current_feed_url(&unescape_field(parts[4])).to_owned(),
            expected_sha256: (!sha.is_empty()).then_some(sha),
            refresh_interval_secs,
            max_age_secs,
            min_domains: min_domains.max(1),
            enabled: parts[9] == "1",
            last_success_unix,
            last_error: (!err.is_empty()).then_some(err),
            ca_cert_path: ca_cert,
            bearer_token_env: token_env,
        });
    }
    out
}

/// Read a local `file://` threat feed payload safely (bounded to 8 MiB).
pub fn read_local_feed_url(url: &str) -> Result<Vec<u8>, String> {
    let Some(path_str) = url.strip_prefix("file://") else {
        return Err(
            "Only local file:// feed URLs are fetched automatically in this offline-first build; use manual import for remote HTTPS lists."
                .to_owned(),
        );
    };
    let path = std::path::Path::new(path_str);
    if !path.is_absolute() {
        return Err("file:// feed path must be absolute.".to_owned());
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("file:// feed path must not contain '..' segments.".to_owned());
    }
    let meta = std::fs::metadata(path).map_err(|e| format!("Cannot read feed file: {e}"))?;
    if meta.len() > 8 * 1024 * 1024 {
        return Err("Feed file exceeds 8 MiB safety limit.".to_owned());
    }
    std::fs::read(path).map_err(|e| format!("Failed reading feed file: {e}"))
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero external crates, zero unsafe code).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_lists_with_active_previous_and_exceptions() {
        let mut lists = BTreeMap::new();
        let mut managed = ManagedList::new();
        managed
            .try_import(
                ListMetadata {
                    id: "malware-guard".to_owned(),
                    category: ListCategory::Malware,
                    source_name: "local\timport".to_owned(),
                    license: "CC0-1.0".to_owned(),
                    version: 1,
                    updated_at_unix: 1_000,
                    max_age_secs: 3_600,
                },
                "old.example\nshared.example\n",
                [DomainName::parse("shared.example").unwrap()],
            )
            .unwrap();
        managed
            .try_import(
                ListMetadata {
                    id: "malware-guard".to_owned(),
                    category: ListCategory::Malware,
                    source_name: "local\timport".to_owned(),
                    license: "CC0-1.0".to_owned(),
                    version: 2,
                    updated_at_unix: 2_000,
                    max_age_secs: 3_600,
                },
                "new.example\n",
                [],
            )
            .unwrap();
        lists.insert("malware-guard".to_owned(), managed);

        let encoded = serialize_lists(&lists);
        let decoded = deserialize_lists(&encoded);
        let restored = decoded.get("malware-guard").unwrap();
        assert_eq!(restored.active().unwrap().metadata.version, 2);
        assert_eq!(
            restored.active().unwrap().metadata.source_name,
            "local\timport"
        );
        assert!(restored.can_rollback());
        assert_eq!(restored.previous().unwrap().metadata.version, 1);
        assert!(!restored
            .previous()
            .unwrap()
            .matches(&DomainName::parse("shared.example").unwrap()));
    }

    #[test]
    fn skips_corrupt_list_section_without_losing_valid_ones() {
        let raw = "\
A\tbad\tunknown\t1\t10\t10\tMIT\tsrc
D\tbad.example
A\tgood\tphishing\t3\t100\t3600\tMIT\tsrc
D\tphish.example
";
        let decoded = deserialize_lists(raw);
        assert!(!decoded.contains_key("bad"));
        assert_eq!(decoded["good"].active().unwrap().metadata.version, 3);
    }

    #[test]
    fn round_trips_security_exceptions_with_scopes_and_reasons() {
        let items = vec![
            SecurityException {
                domain: DomainName::parse("fp.example").unwrap(),
                scope: RuleScope::Household,
                reason: "verified vendor\tCDN".to_owned(),
                expires_at_unix: 5_000,
            },
            SecurityException {
                domain: DomainName::parse("work.example").unwrap(),
                scope: RuleScope::Profile(ProfileId::new("adult").unwrap()),
                reason: "work portal".to_owned(),
                expires_at_unix: 9_000,
            },
        ];
        let encoded = serialize_security_exceptions(&items);
        let decoded = deserialize_security_exceptions(&encoded);
        assert_eq!(decoded, items);
    }

    #[test]
    fn sha256_matches_nist_vectors_and_feed_sources_round_trip() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let feeds = vec![ThreatFeedSource {
            id: "local-malware".to_owned(),
            display_name: "Local Malware Fixture".to_owned(),
            category: ListCategory::Malware,
            license: "CC0-1.0".to_owned(),
            url: "file:///var/lib/kaaval/feeds/malware.txt".to_owned(),
            expected_sha256: Some(sha256_hex(b"bad.example\n")),
            refresh_interval_secs: 3_600,
            max_age_secs: 86_400,
            min_domains: 1,
            enabled: true,
            last_success_unix: 1_234,
            last_error: None,
            ca_cert_path: Some("/etc/ssl/certs/ca-bundle.pem".to_owned()),
            bearer_token_env: Some("KAAVAL_FEED_TOKEN".to_owned()),
        }];
        let enc = serialize_feed_sources(&feeds);
        let dec = deserialize_feed_sources(&enc);
        assert_eq!(dec, feeds);

        // Reject path traversal and non-file URLs.
        assert!(read_local_feed_url("file:///tmp/../etc/passwd").is_err());
        assert!(read_local_feed_url("https://example.invalid/feed.txt").is_err());
    }
}
