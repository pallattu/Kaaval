//! Translate DNS questions into policy inputs and forward allowed queries.

mod cache;
mod runtime_policy;
mod server;

pub use cache::{CacheKey, Clock, DnsCache, SystemClock};
pub use runtime_policy::{
    ClientCidr, DynamicProfileResolver, ScheduleState, SystemWallClock, WallClock,
};
pub use server::{
    ActivityEntry, BlockResponseMode, ClientMapProfileResolver, DnsConfig, DnsError, DnsHandle,
    DnsMetricsSnapshot, DnsServer, ProfileResolver, StaticProfileResolver, UpstreamConfig,
    UpstreamTlsConfig, DEFAULT_ACTIVITY_RETENTION_SECS, DEFAULT_LOOPBACK_PORT,
    MAX_ACTIVITY_LOG_ENTRIES,
};
