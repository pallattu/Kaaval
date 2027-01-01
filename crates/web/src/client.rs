//! Network address of the client behind a dashboard request, and per-client failure limits.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;

/// Address of the connected client, recorded by both dashboard listeners.
///
/// Forwarding headers are ignored because any client can send them. It is `None` only when a
/// listener did not record an address; callers must not assume loopback in that case.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClientAddr(pub Option<SocketAddr>);

impl<S: Sync> FromRequestParts<S> for ClientAddr {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        Ok(Self(parts.extensions.get::<ConnectInfo<SocketAddr>>().map(
            |info| SocketAddr::new(info.0.ip().to_canonical(), info.0.port()),
        )))
    }
}

/// Most clients tracked at once, so a flood of addresses cannot use unbounded memory.
const MAX_TRACKED_CLIENTS: usize = 1_024;

/// Counts failed attempts per client, so one device cannot lock out everyone else.
#[derive(Debug)]
pub(crate) struct FailureLimiter {
    max_failures: u32,
    window_secs: i64,
    /// Failures and the time they are forgotten, by client.
    clients: HashMap<Option<IpAddr>, (u32, i64)>,
}

impl FailureLimiter {
    pub(crate) fn new(max_failures: u32, window_secs: i64) -> Self {
        Self {
            max_failures,
            window_secs,
            clients: HashMap::new(),
        }
    }

    /// One IPv6 device can use any address in its /64, so the whole prefix counts as one client.
    fn key(client: ClientAddr) -> Option<IpAddr> {
        client.0.map(|addr| match addr.ip() {
            IpAddr::V6(ip) if !ip.is_loopback() => {
                IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)))
            }
            ip => ip,
        })
    }

    /// Count an attempt before checking it, so parallel guesses cannot exceed the limit.
    /// Returns false when the client must wait. Call [`Self::succeeded`] if the attempt passes.
    pub(crate) fn begin_attempt(&mut self, client: ClientAddr, now_unix: i64) -> bool {
        let key = Self::key(client);
        if !self.clients.contains_key(&key) && self.clients.len() >= MAX_TRACKED_CLIENTS {
            self.clients.retain(|_, (_, until)| *until > now_unix);
            if self.clients.len() >= MAX_TRACKED_CLIENTS {
                let oldest = self.clients.iter().min_by_key(|(_, (_, until))| *until);
                if let Some(oldest) = oldest.map(|(key, _)| *key) {
                    self.clients.remove(&oldest);
                }
            }
        }
        let entry = self.clients.entry(key).or_insert((0, 0));
        if now_unix >= entry.1 {
            entry.0 = 0;
        } else if entry.0 >= self.max_failures {
            return false;
        }
        *entry = (entry.0 + 1, now_unix.saturating_add(self.window_secs));
        true
    }

    /// Forget a client's failures after a successful attempt.
    pub(crate) fn succeeded(&mut self, client: ClientAddr) {
        self.clients.remove(&Self::key(client));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(ip: &str) -> ClientAddr {
        ClientAddr(Some(SocketAddr::new(ip.parse().unwrap(), 1_000)))
    }

    #[test]
    fn one_client_reaching_the_limit_does_not_block_another() {
        let mut limiter = FailureLimiter::new(2, 60);
        let (attacker, admin) = (client("192.0.2.66"), client("127.0.0.1"));
        assert!(limiter.begin_attempt(attacker, 0));
        assert!(limiter.begin_attempt(attacker, 10));
        assert!(!limiter.begin_attempt(attacker, 69));
        assert!(limiter.begin_attempt(admin, 69));
        // The wait ends a full window after the last counted failure.
        assert!(limiter.begin_attempt(attacker, 70));
        limiter.succeeded(attacker);
        assert!(limiter.begin_attempt(attacker, 71));
        assert!(limiter.begin_attempt(attacker, 71));
        assert!(!limiter.begin_attempt(attacker, 71));
    }

    #[test]
    fn addresses_in_one_ipv6_prefix_share_a_limit() {
        let mut limiter = FailureLimiter::new(1, 60);
        assert!(limiter.begin_attempt(client("2001:db8::1"), 0));
        assert!(!limiter.begin_attempt(client("2001:db8::ffff"), 0));
        assert!(limiter.begin_attempt(client("2001:db8:0:1::1"), 0));
        assert!(limiter.begin_attempt(client("::1"), 0));
    }

    #[test]
    fn tracked_clients_stay_bounded() {
        let mut limiter = FailureLimiter::new(1, 10_000);
        for i in 0..(MAX_TRACKED_CLIENTS as u32 + 10) {
            let ip = IpAddr::from(u32::to_be_bytes(0x0a00_0000 + i));
            let addr = ClientAddr(Some(SocketAddr::new(ip, 1)));
            assert!(limiter.begin_attempt(addr, i64::from(i)));
        }
        assert_eq!(limiter.clients.len(), MAX_TRACKED_CLIENTS);
    }
}
