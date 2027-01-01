//! Bounded TTL-aware DNS record cache with an injectable clock.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use hickory_proto::rr::{DNSClass, Record, RecordType};
use kaaval_core::DomainName;

/// Time source abstraction so TTL expiration tests run deterministically.
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> Instant;
}

/// Production clock backed by `std::time::Instant`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Cache key scoped to canonical query name, record type, and class.
///
/// The cache is only consulted *after* policy evaluation returns `Allow`,
/// so profile decisions remain strictly isolated.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CacheKey {
    pub name: DomainName,
    pub record_type: RecordType,
    pub dns_class: DNSClass,
}

#[derive(Clone, Debug)]
struct CacheEntry {
    answers: Vec<Record>,
    inserted_at: Instant,
    expires_at: Instant,
    original_ttl: u32,
    /// Insertion number, which identifies the entry in both indexes.
    seq: u64,
}

/// Bounded in-memory DNS response cache that respects record TTLs.
pub struct DnsCache {
    max_entries: usize,
    max_ttl: Duration,
    entries: HashMap<CacheKey, CacheEntry>,
    /// Keys in insertion order, and the same entries by expiry, so eviction needs no scan.
    order: BTreeMap<u64, CacheKey>,
    by_expiry: BTreeSet<(Instant, u64)>,
    next_seq: u64,
}

impl DnsCache {
    pub fn new(max_entries: usize, max_ttl: Duration) -> Self {
        Self {
            max_entries,
            max_ttl,
            entries: HashMap::new(),
            order: BTreeMap::new(),
            by_expiry: BTreeSet::new(),
            next_seq: 0,
        }
    }

    /// Look up unexpired cached answers and adjust their TTL to the remaining lifetime.
    pub fn get(&mut self, key: &CacheKey, now: Instant) -> Option<Vec<Record>> {
        if self.max_entries == 0 {
            return None;
        }
        let expired = now >= self.entries.get(key)?.expires_at;
        if expired {
            self.remove(key);
            return None;
        }

        let entry = self.entries.get(key)?;
        let elapsed = now.saturating_duration_since(entry.inserted_at);
        let remaining_secs = entry
            .original_ttl
            .saturating_sub(elapsed.as_secs().min(u64::from(u32::MAX)) as u32);
        if remaining_secs == 0 {
            self.remove(key);
            return None;
        }

        let adjusted = entry
            .answers
            .iter()
            .cloned()
            .map(|mut rec| {
                let rec_remaining = rec
                    .ttl
                    .saturating_sub(elapsed.as_secs().min(u64::from(u32::MAX)) as u32);
                rec.ttl = rec_remaining.min(remaining_secs).max(1);
                rec
            })
            .collect();
        Some(adjusted)
    }

    /// Insert answer records using the minimum TTL across answers (bounded by `max_ttl`).
    /// Answers with a minimum TTL of `0` are not cached.
    pub fn insert(&mut self, key: CacheKey, answers: Vec<Record>, now: Instant) {
        if self.max_entries == 0 || answers.is_empty() {
            return;
        }
        let min_ttl = answers.iter().map(|r| r.ttl).min().unwrap_or(0);
        if min_ttl == 0 {
            return;
        }
        let capped_secs = Duration::from_secs(u64::from(min_ttl))
            .min(self.max_ttl)
            .as_secs()
            .min(u64::from(u32::MAX)) as u32;
        if capped_secs == 0 {
            return;
        }

        self.remove(&key);
        if self.entries.len() >= self.max_entries {
            self.evict_one(now);
        }

        let seq = self.next_seq;
        self.next_seq += 1;
        let expires_at = now + Duration::from_secs(u64::from(capped_secs));
        self.order.insert(seq, key.clone());
        self.by_expiry.insert((expires_at, seq));
        self.entries.insert(
            key,
            CacheEntry {
                answers,
                inserted_at: now,
                expires_at,
                original_ttl: capped_secs,
                seq,
            },
        );
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.by_expiry.clear();
    }

    fn remove(&mut self, key: &CacheKey) {
        if let Some(entry) = self.entries.remove(key) {
            self.order.remove(&entry.seq);
            self.by_expiry.remove(&(entry.expires_at, entry.seq));
        }
    }

    /// Drop an expired entry if there is one, or else the oldest.
    fn evict_one(&mut self, now: Instant) {
        let expired = self
            .by_expiry
            .first()
            .filter(|(expires_at, _)| now >= *expires_at)
            .and_then(|(_, seq)| self.order.get(seq));
        let target = expired.or_else(|| self.order.values().next()).cloned();
        if let Some(key) = target {
            self.remove(&key);
        }
    }
}

/// Make room in a full per-client map by dropping the eighth of it seen longest ago. Dropping
/// several at once keeps the average cost per new client constant.
pub(crate) fn evict_oldest<K: Ord + Clone, V, T: Ord + Copy>(
    map: &mut BTreeMap<K, V>,
    age: impl Fn(&V) -> T,
) {
    let mut ages: Vec<(T, K)> = map.iter().map(|(k, v)| (age(v), k.clone())).collect();
    let count = (ages.len() / 8).max(1);
    if count < ages.len() {
        ages.select_nth_unstable(count - 1);
    }
    for (_, key) in ages.into_iter().take(count) {
        map.remove(&key);
    }
}
