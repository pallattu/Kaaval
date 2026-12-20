//! Translate DNS questions into policy inputs and forward allowed queries.

mod cache;
mod server;

pub use cache::{CacheKey, Clock, DnsCache, SystemClock};
pub use server::{
    BlockResponseMode, ClientMapProfileResolver, DnsConfig, DnsError, DnsHandle,
    DnsMetricsSnapshot, DnsServer, ProfileResolver, StaticProfileResolver, UpstreamConfig,
    DEFAULT_LOOPBACK_PORT,
};
