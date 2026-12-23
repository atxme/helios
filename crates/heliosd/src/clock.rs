//! The clocks a gateway deadline is judged on.
//!
//! `Instant` is `CLOCK_MONOTONIC` on Linux, which stands still while the system
//! is suspended, and the wall clock can be stepped. Deadlines that must run
//! through a suspend read `CLOCK_BOOTTIME` as well (§12.3).

use std::time::{Duration, Instant, SystemTime};

/// One reading of the three clocks, passed to the rules that judge an age so
/// that a test can choose each of them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Clocks {
    pub(crate) monotonic: Instant,
    /// Time elapsed on a clock that runs through a suspend, from an arbitrary
    /// origin. `None` when it could not be read: whoever judges an age with it
    /// must then fail closed.
    pub(crate) boot: Option<Duration>,
    pub(crate) wall: SystemTime,
}

impl Clocks {
    pub(crate) fn read() -> Self {
        Self {
            monotonic: Instant::now(),
            boot: suspend_inclusive_now(),
            wall: SystemTime::now(),
        }
    }
}

#[cfg(target_os = "linux")]
fn suspend_inclusive_now() -> Option<Duration> {
    read_clock(libc::CLOCK_BOOTTIME)
}

#[cfg(target_os = "linux")]
fn read_clock(clock: libc::clockid_t) -> Option<Duration> {
    // Not a struct literal: some targets give `timespec` private padding.
    // SAFETY: `timespec` is a C struct of integers, for which all zeroes is a
    // valid value.
    let mut read: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: `read` is a valid, writable `timespec` for the whole call, and
    // `clock_gettime` writes nothing else.
    let status = unsafe { libc::clock_gettime(clock, &raw mut read) };
    if status != 0 {
        report_unreadable(&std::io::Error::last_os_error());
        return None;
    }
    Some(Duration::new(
        u64::try_from(read.tv_sec).ok()?,
        u32::try_from(read.tv_nsec).ok()?,
    ))
}

/// At most one report per poller round, however many deadlines read the clock.
#[cfg(target_os = "linux")]
const REPORT_EVERY: Duration = Duration::from_secs(10);

#[cfg(target_os = "linux")]
fn report_unreadable(error: &std::io::Error) {
    static LAST: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);
    // The guard is dropped with this statement: logging is not done under it.
    let due = report_is_due(
        &mut LAST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        Instant::now(),
    );
    if due {
        tracing::error!(
            %error,
            "could not read the suspend-inclusive clock: negotiated PSKs are retired and \
             handshakes read as stale"
        );
    }
}

#[cfg(target_os = "linux")]
fn report_is_due(last: &mut Option<Instant>, now: Instant) -> bool {
    let due = last.is_none_or(|then| now.saturating_duration_since(then) >= REPORT_EVERY);
    if due {
        *last = Some(now);
    }
    due
}

/// Other platforms expose no such clock here: the monotonic time since the
/// first reading, which leaves the wall clock to cover a suspend.
#[cfg(not(target_os = "linux"))]
fn suspend_inclusive_now() -> Option<Duration> {
    static ORIGIN: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    Some(ORIGIN.elapsed())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// `/proc/uptime` counts suspended time, as `CLOCK_BOOTTIME` does.
    #[test]
    fn the_boot_reading_is_the_time_since_boot() {
        let uptime = std::fs::read_to_string("/proc/uptime").expect("Linux uptime");
        let uptime: f64 = uptime
            .split_whitespace()
            .next()
            .and_then(|field| field.parse().ok())
            .expect("seconds since boot");
        let boot = Clocks::read().boot.expect("CLOCK_BOOTTIME is readable");
        assert!(
            (boot.as_secs_f64() - uptime).abs() < 5.0,
            "{boot:?} against an uptime of {uptime} s"
        );
    }

    #[test]
    fn an_unreadable_clock_is_reported_once_per_round() {
        let (mut last, start) = (None, Instant::now());
        assert!(report_is_due(&mut last, start));
        assert!(!report_is_due(&mut last, start + REPORT_EVERY / 2));
        assert!(report_is_due(&mut last, start + REPORT_EVERY));
    }

    #[test]
    fn an_unreadable_clock_gives_no_reading() {
        assert_eq!(read_clock(libc::clockid_t::MAX), None);
    }
}
