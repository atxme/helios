use std::io::Write;
use std::sync::{Arc, Mutex};

use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

use super::log_subscriber;

#[derive(Clone, Default)]
struct Journal(Arc<Mutex<Vec<u8>>>);

impl Journal {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// The gateway's journal, as this thread sees it until the guard drops.
    /// `set_default` also installs the bridge from the `log` crate, which is
    /// how the WireGuard library reaches it.
    fn install(filter: &str) -> (Self, tracing::subscriber::DefaultGuard) {
        let journal = Self::default();
        let writer = journal.clone();
        let guard = log_subscriber(EnvFilter::new(filter), move || writer.clone()).set_default();
        (journal, guard)
    }
}

impl Write for Journal {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn no_filter_opens_the_key_bearing_netlink_trace() {
    for filter in [
        "trace",
        "info,defguard_wireguard_rs=trace",
        "defguard_wireguard_rs=trace,defguard_wireguard_rs::netlink=trace",
    ] {
        let (journal, _guard) = Journal::install(filter);

        log::trace!(target: "defguard_wireguard_rs::netlink", "bridged-netlink-trace");
        tracing::trace!(target: "defguard_wireguard_rs::netlink", "native-netlink-trace");
        log::debug!(target: "defguard_wireguard_rs::netlink", "netlink-debug");
        log::trace!(target: "defguard_wireguard_rs::utils", "other-module-trace");

        let text = journal.text();
        assert!(!text.contains("bridged-netlink-trace"), "{filter}: {text}");
        assert!(!text.contains("native-netlink-trace"), "{filter}: {text}");
        assert!(text.contains("netlink-debug"), "{filter}: {text}");
        assert!(text.contains("other-module-trace"), "{filter}: {text}");
    }
}

/// The same through the library itself, so that a module it renames is noticed.
/// The kernel answers a read of an interface that does not exist, with or
/// without privileges and with or without the WireGuard module.
#[cfg(all(target_os = "linux", feature = "wireguard"))]
#[tokio::test]
async fn the_netlink_answers_the_library_reads_stay_out_of_the_journal() {
    use helios_wireguard::{KernelBackend, WireguardBackend};

    const ANSWER: &str = "Read netlink response";
    let backend = KernelBackend::new("hlsabsent0").unwrap();

    let uncapped = Journal::default();
    let writer = uncapped.clone();
    let guard = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("trace"))
        .with_writer(move || writer.clone())
        .finish()
        .set_default();
    assert!(backend.peers().await.is_err());
    drop(guard);
    assert!(uncapped.text().contains(ANSWER), "{}", uncapped.text());

    let (journal, _guard) = Journal::install("trace");
    assert!(backend.peers().await.is_err());
    assert!(!journal.text().contains(ANSWER), "{}", journal.text());
}
