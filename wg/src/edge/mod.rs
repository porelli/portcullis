//! internal/edge: admission, caps, pressure, sessions, recheck and the
//! splice to Traefik. Ported in Task 10; the defaults (edge.go) are here
//! for the config (Task 7).

/// Go `DefaultMaxPerProvider`.
pub const DEFAULT_MAX_PER_PROVIDER: i64 = 1024;
/// Go `DefaultMaxPerUser`.
pub const DEFAULT_MAX_PER_USER: i64 = 128;
/// Go `DefaultMaxPerClient`.
pub const DEFAULT_MAX_PER_CLIENT: i64 = 32;
/// Go `DefaultPressurePercent`.
pub const DEFAULT_PRESSURE_PERCENT: i64 = 90;
/// Go `DefaultPressureIdle` (2 min) in nanoseconds.
pub const DEFAULT_PRESSURE_IDLE_NS: i64 = 2 * 60 * 1_000_000_000;
