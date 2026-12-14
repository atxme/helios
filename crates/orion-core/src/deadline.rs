//! Deadlines: a clock reading plus a timeout.

use std::ops::Add;
use std::time::Duration;

/// Returns `base + timeout`: the moment a wait of `timeout`, started at
/// `base`, ends.
///
/// Every timeout passed here is bounded by construction, whatever the caller
/// class: a constant, a number of seconds read from a `u16` or `u32` field
/// (at most about 136 years, far below the range of the monotonic clock), a
/// back-off from `renewal::retry_delay`, or the stagger of
/// `endpoint_resolution::race`, which clamps it to `MAX_ATTEMPT_DELAY`. So the
/// addition cannot overflow.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "every caller passes a constant, a u16/u32 seconds field, a bounded back-off or the clamped race stagger, all far below the monotonic clock range"
)]
pub(crate) fn after<T: Add<Duration, Output = T>>(base: T, timeout: Duration) -> T {
    base + timeout
}
