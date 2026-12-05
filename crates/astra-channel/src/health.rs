//! Whether the gateway can reach Astra over the private channel, as the
//! gateway itself last saw it.
//!
//! Only exchanges the gateway starts are counted: the console shows the state
//! of Astra's side of the veth as this process experienced it, not a probe.
//! The outcome is recorded in one place, [`PinnedHttpClient`](crate::transport),
//! so no route can forget to report.

use std::sync::Mutex;

use super::transport::ChannelError;

/// The last successful and failed exchanges, as Unix seconds.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct ChannelHealthSnapshot {
    pub last_success_unix: Option<u64>,
    pub last_failure_unix: Option<u64>,
    /// The class of the last failure, as [`ChannelError::reachability_class`]
    /// names it. Never the reason text: that can carry the peer's sentence.
    pub last_failure_class: Option<&'static str>,
}

/// Shared by every client built on the same channel, so the console reads the
/// one answer the relay and the renewal routes produced.
#[derive(Default, Debug)]
pub struct ChannelHealth {
    inner: Mutex<ChannelHealthSnapshot>,
}

impl ChannelHealth {
    pub(crate) fn record_success(&self, at_unix: u64) {
        self.lock().last_success_unix = Some(at_unix);
    }

    pub(crate) fn record_failure(&self, class: &'static str, at_unix: u64) {
        let mut inner = self.lock();
        inner.last_failure_unix = Some(at_unix);
        inner.last_failure_class = Some(class);
    }

    pub fn snapshot(&self) -> ChannelHealthSnapshot {
        *self.lock()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ChannelHealthSnapshot> {
        // The only writes are whole-field assignments: a poisoned lock still
        // holds a coherent snapshot.
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl ChannelError {
    /// `Some` when the failure says the channel itself is unreachable, `None`
    /// when Astra answered and the channel is therefore up. A refused step
    /// (`Status`, `Plan`) or an unreadable answer (`Body`) is a reachable
    /// authority saying something the gateway did not expect.
    pub fn reachability_class(&self) -> Option<&'static str> {
        match self {
            Self::Tls(_) => Some("tls"),
            Self::Pin(_) => Some("pin"),
            Self::Io(_) => Some("io"),
            Self::Status(_) | Self::Body(_) | Self::Plan(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_then_success_keeps_both_times() {
        let health = ChannelHealth::default();
        health.record_failure("io", 100);
        health.record_success(200);

        let snapshot = health.snapshot();
        assert_eq!(snapshot.last_success_unix, Some(200));
        assert_eq!(snapshot.last_failure_unix, Some(100));
        assert_eq!(snapshot.last_failure_class, Some("io"));
    }

    #[test]
    fn status_and_plan_errors_count_as_reachable() {
        let status = ChannelError::Status(axum::http::StatusCode::CONFLICT);
        let plan = ChannelError::Plan("the operation awaits its operator".to_string());
        let body = ChannelError::Body("not json".to_string());

        assert_eq!(status.reachability_class(), None);
        assert_eq!(plan.reachability_class(), None);
        assert_eq!(body.reachability_class(), None);
    }

    #[test]
    fn io_error_is_unreachable() {
        let error = ChannelError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        ));
        assert_eq!(error.reachability_class(), Some("io"));
    }
}
