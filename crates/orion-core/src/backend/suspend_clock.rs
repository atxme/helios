//! The clock that runs through a suspend, for the lifetime of a PSK (§12.3).
//!
//! `Instant` does not promise it: it is `CLOCK_MONOTONIC` on Linux, which
//! stands still while the system is suspended.

use std::time::Duration;

/// Time elapsed on the platform's suspend-inclusive clock, from an arbitrary
/// origin. `None` when it cannot be read, which is logged once.
///
/// `clock_gettime(2)`: `CLOCK_BOOTTIME` is `CLOCK_MONOTONIC` "except that it
/// also includes any time that the system is suspended".
#[cfg(target_os = "linux")]
pub(super) fn suspend_inclusive_now() -> Option<Duration> {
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
        report_unavailable(&std::io::Error::last_os_error());
        return None;
    }
    Some(Duration::new(
        u64::try_from(read.tv_sec).ok()?,
        u32::try_from(read.tv_nsec).ok()?,
    ))
}

/// Microsoft, "Interrupt Time": "To retrieve elapsed time that accounts for
/// sleep or hibernation, use the GetTickCount or GetTickCount64 function".
/// The function has no failure return.
#[cfg(windows)]
pub(super) fn suspend_inclusive_now() -> Option<Duration> {
    // SAFETY: `GetTickCount64` takes no argument and touches no memory of ours.
    let millis = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() };
    Some(Duration::from_millis(millis))
}

/// No other platform is a target of Orion: no source is claimed for them.
#[cfg(not(any(target_os = "linux", windows)))]
pub(super) fn suspend_inclusive_now() -> Option<Duration> {
    report_unavailable(&"no suspend-inclusive clock is read on this platform");
    None
}

/// Once per process: the clock is read at every renewal tick.
#[cfg(not(windows))]
fn report_unavailable(reason: &dyn std::fmt::Display) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing::warn!(
            %reason,
            "no suspend-inclusive clock: the PSK lifetime relies on the monotonic and wall clocks"
        );
    });
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// `/proc/uptime` counts suspended time, as `CLOCK_BOOTTIME` does.
    #[test]
    fn the_suspend_inclusive_reading_is_the_time_since_boot() {
        let uptime = std::fs::read_to_string("/proc/uptime").expect("Linux uptime");
        let uptime: f64 = uptime
            .split_whitespace()
            .next()
            .and_then(|field| field.parse().ok())
            .expect("seconds since boot");
        let read = suspend_inclusive_now().expect("CLOCK_BOOTTIME is readable");
        assert!(
            (read.as_secs_f64() - uptime).abs() < 5.0,
            "{read:?} against an uptime of {uptime} s"
        );
    }

    #[test]
    fn an_unreadable_clock_gives_no_reading() {
        assert_eq!(read_clock(libc::clockid_t::MAX), None);
    }
}
