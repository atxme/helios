//! Deadlines: a clock reading plus a timeout.

use std::ops::Add;
use std::time::Duration;

/// Returns `base + timeout`: the moment a wait of `timeout`, started at
/// `base`, ends.
///
/// Every timeout passed here is a constant, or a number of seconds read from
/// a `u16` or `u32` field. At most about 136 years, it stays far below the
/// range of the monotonic clock, so the addition cannot overflow.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "a timeout is a constant or a u16/u32 seconds field, far below the monotonic clock range"
)]
pub(crate) fn after<T: Add<Duration, Output = T>>(base: T, timeout: Duration) -> T {
    base + timeout
}
