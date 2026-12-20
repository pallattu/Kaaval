//! Translate DNS questions into policy inputs and forward allowed queries.

mod cache;
mod runtime_policy;
mod server;

pub use cache::{CacheKey, Clock, DnsCache, SystemClock};
pub use runtime_policy::{
    ClientCidr, DynamicProfileResolver, ScheduleState, SystemWallClock, WallClock,
};
pub use server::{
    BlockResponseMode, ClientMapProfileResolver, DnsConfig, DnsError, DnsHandle,
    DnsMetricsSnapshot, DnsServer, ProfileResolver, StaticProfileResolver, UpstreamConfig,
    DEFAULT_LOOPBACK_PORT,
};
