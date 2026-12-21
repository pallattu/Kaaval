//! Translate DNS questions into policy inputs and forward allowed queries.

mod alerts;
mod cache;
mod runtime_policy;
mod server;

pub use alerts::{
    recommended_next_step, AlertStatus, SecurityAlert, SecurityAlertStore,
    DEFAULT_ALERT_WINDOW_SECS, MAX_SECURITY_ALERTS,
};
pub use cache::{CacheKey, Clock, DnsCache, SystemClock};
pub use runtime_policy::{
    ClientCidr, DynamicProfileResolver, ScheduleState, SystemWallClock, WallClock,
};
pub use server::{
    classify_protective_upstream, ActivityEntry, BlockResponseMode, ClientMapProfileResolver,
    DnsConfig, DnsError, DnsHandle, DnsMetricsSnapshot, DnsServer, ProfileResolver,
    StaticProfileResolver, UpstreamConfig, UpstreamSummary, UpstreamTlsConfig,
    DEFAULT_ACTIVITY_RETENTION_SECS, DEFAULT_LOOPBACK_PORT, HEALTH_MAX_AGE_SECS,
    MAX_ACTIVITY_LOG_ENTRIES,
};
