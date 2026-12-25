//! The journal of the gateway: what `RUST_LOG` selects, written to `writer`,
//! under a cap that it does not lift.

use tracing::{Level, Metadata};
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

/// At `trace`, this module of the WireGuard library writes every netlink answer
/// it reads. Those carry the private key and the PSKs: in what an interface
/// read returns, and in a refused write, which the kernel echoes back.
const KEY_BEARING_TARGET: &str = "defguard_wireguard_rs::netlink";

fn carries_no_key(metadata: &Metadata<'_>) -> bool {
    !metadata.target().starts_with(KEY_BEARING_TARGET) || *metadata.level() <= Level::DEBUG
}

pub(crate) fn log_subscriber<W>(filter: EnvFilter, writer: W) -> impl SubscriberInitExt
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer)
        .finish()
        // A second filter, not a directive of the first: `RUST_LOG` would
        // override a directive.
        .with(filter_fn(carries_no_key))
}

#[cfg(test)]
mod tests;
