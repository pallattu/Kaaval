//! Persistence helpers for imported domain lists (NK-205) and security exceptions (NK-807).
//!
//! Uses a lossless, line-oriented format stored inside SQLite `settings` so no new
//! dependencies or schema migrations are required.

use std::collections::BTreeMap;

use netkaaval_core::{DomainName, ProfileId, RuleScope};
use netkaaval_policy::lists::{ListCategory, ListMetadata, ManagedList, ValidatedList};
use netkaaval_policy::security::SecurityException;

pub const IMPORTED_LISTS_SETTING: &str = "imported_lists_v1";
pub const SECURITY_EXCEPTIONS_SETTING: &str = "security_exceptions_v1";

fn escape_field(input: &str) -> String {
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

fn unescape_field(input: &str) -> String {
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
}
