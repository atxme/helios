//! **Astra** — the certificate authority coordinator of the v5 negotiation
//! PKI ([ADR-008](../../../docs/adr/ADR-008-ASTRA-AUTORITE-CERTIFICATS.md)).
//!
//! Astra runs in its own container on the same machine as `heliosd`. That
//! co-location answers an operational fact — without this gateway, the trust
//! domain serves no traffic — and it is **not** a boundary against `root`. It
//! separates processes, files, capabilities and interfaces; it does not
//! separate the authority from whoever owns the kernel.
//!
//! # What Astra holds, and what it deliberately does not
//!
//! It holds the registry, the audit chain, the delegated issuer and the
//! encrypted master vault. It never holds `CA-PQ` in the clear: the vault is
//! opened on the operator's machine by the former `astra-signer` companion, now run by Orion, against a
//! hardware credential, which signs and zeroizes. The only key usable here
//! without a human is [`issuer::DelegatedIssuer`], and every consumer checks
//! its scope before its signature.
//!
//! That bounds a host compromise rather than preventing one. An attacker with
//! `root` can use the delegated key until it expires, and can present a lying
//! campaign to the companion — which is why the companion displays the exact
//! manifest before signing. Protecting the operational issuer from the host
//! kernel too would need an HSM or an attested execution environment carrying
//! ML-DSA-87; no container, veth, mTLS or host-controlled vTPM provides it.
//!
//! # Limites connues
//!
//! One route of ADR-008 is not implemented, and is refused explicitly rather
//! than approximated: **opening a campaign from the public origin**. The
//! approval itself is live in both directions — in the tunnel through
//! [`renewal`], and out of it through [`signing`] and the three
//! capability-bound routes of §8.2. What stays `501` is `POST /v1/campaigns`,
//! because §11.6 has that route *resolve* a campaign over the fleet's current
//! targets: on an unauthenticated public route, that answers every caller with
//! the domain's inventory, and the authentication it would need is not settled
//! anywhere. Campaigns are opened by [`door`] instead, inside this service,
//! for the two connectors that already establish who is asking: the local
//! console over the service's Unix socket, and an administrator peer relayed
//! by the gateway over the private channel ([`operator`]).
//!
//! Both directions of the private veth channel are served. [`gateway`] dials
//! `heliosd`'s `/internal/v1/certificates/*` listener under mutually
//! authenticated TLS 1.3 with pinned identities, no resumption and no 0-RTT,
//! and `astra run` opens it — and checks its pin — at startup; the reverse
//! relay of the 15 August 2026 amendment, in which `heliosd` forwards an
//! active Orion's canonical request, is [`renewal::router`] on
//! `ASTRA_PRIVATE_BIND`. Its absence is a degraded authority, not a dead one:
//! the public endpoint comes up either way and the gateway answers `503` to
//! every client renewal.
//!
//! See [`docs/testing/TESTING.md`](../../../docs/testing/TESTING.md) for what
//! a WSL2 build does and does not prove.
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unwrap_in_result,
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "test code: a panic or an overflow fails the test and never reaches a shipped binary"
    )
)]

pub mod audit;
pub mod chain;
pub mod distribution;
pub mod door;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
pub mod gateway;
pub mod issuer;
pub mod operations;
pub mod operator;
pub mod planner;
pub mod reconciliation;
pub mod recovery;
pub mod registry;
pub mod renewal;
pub mod service;
pub mod signing;
#[cfg(test)]
mod test_journal;

pub use audit::{AuditChain, AuditEvent};
pub use issuer::DelegatedIssuer;
pub use registry::{AstraRegistry, AstraState, PeerRecord};
