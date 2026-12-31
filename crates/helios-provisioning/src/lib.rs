//! Enrollment of Orion clients on the Helios gateway side (ADR-001, §4).
//!
//! WireGuard provides neither rich authentication (X.509/EAP) nor built-in
//! dynamic addressing: this crate explicitly provides what WireGuard doesn't
//! give for free. It runs **on the gateway** — its client is Orion, but the
//! service lives here. The primitives shared by both ends (the ML-KEM
//! exchange) live in [`aether::pq`], not here, so `orion-core` never has to
//! depend on a `helios-*` crate.
//!
//! # Enrollment = admission + provisioning
//!
//! The two are not automated the same way, and conflating them leads to an
//! impossible design:
//!
//! * **Admission** (first contact) — a client whose public key is unknown
//!   cannot bring up the tunnel: WireGuard is built on Noise_IK, the
//!   responder rejects an initiator it doesn't know. Admission is therefore
//!   **necessarily out of band**: an operator declares the public key in
//!   `peers`, via [`admission`]. Its VIPs are chosen by [`ipam`] — derived
//!   from the key, collisions resolved — and written to `network.toml`.
//! * **Provisioning** ([`session`]) — once the classical tunnel is up, the
//!   control channel *inside* the tunnel automates the ML-KEM exchange, the
//!   derivation of the post-quantum PSK, and confirmation of the VIPs
//!   admission persisted.
//!
//! The protocol messages and PSK derivation live in [`aether::enroll`], since
//! the client has to share them.
//!
//! # Transport: no TLS, and it's deliberate
//!
//! ADR-001 planned a dedicated TLS 1.3 channel, TPM-anchored. It was
//! **dropped at implementation time**: the channel lives inside the
//! WireGuard tunnel anyway, which already provides confidentiality and
//! mutual authentication. The full reasoning is at the top of
//! `helios-api::provision` and `orion_core::provisioning`. The real
//! transport is therefore `POST /api/provision` on the existing HTTP server,
//! itself also behind the tunnel.
//!
//! The TPM intent remains valid but targets a different secret:
//! `wg_private_key`, the gateway's real identity. The nominal storage is the
//! TPM-sealed vault; a plaintext value in `network.toml` remains accepted only
//! as a legacy fallback and is sealed automatically when possible.
//!
//! # PSK installation: the order is a safety invariant
//!
//! The derived PSK is installed on the data plane **before** being announced
//! to the client. WireGuard has only one PSK slot per peer: a value present
//! on only one side makes *every* subsequent handshake fail, and the control
//! channel that would allow recovery lives precisely in the tunnel that just
//! died.
//!
//! The chain is therefore fail-closed end to end: `helios-api::provision`
//! forwards the PSK to the orchestrator via [`aether::InstallPskRequest`] and
//! waits for its acknowledgement; the orchestrator only acknowledges it after
//! the data plane accepted the peer's new PSK (`configure_peer`), and rolls
//! back its in-memory change otherwise.
//! Any failure results in a refused request, leaving the classical tunnel
//! intact rather than creating an orphaned PSK.
//!
//! On the client side, `orion_core::backend` only installs the PSK once this
//! response is received, via an idempotent `up()` that never tears down the
//! adapter.
//!
//! # One IPAM, one truth about addresses
//!
//! The IPAM runs at admission only, through one collision view and one
//! allocation point shared by every admission path
//! (`ADRESSAGE-IPV6.md` §3 bis). What admission writes to `network.toml` is
//! the peer's address from then on: provisioning returns it and never derives
//! one, so the address announced to a client is the one the gateway routes.
//! A divergence can now only come from the client side — a profile emitted
//! for another address — and Orion reports it as a stale profile.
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

pub mod admission;
pub mod certificates;
pub mod ipam;
pub mod rotation;
pub mod session;

pub use admission::{
    admit_with_key_negotiation, returns_removed_key, revoke, Admission, AdmissionError,
    AdmissionOutcome,
};
pub use ipam::{
    derive_cgnat_ip, derive_ula_iid, IpamError, LivePeer, IPV6_DOMAIN, MAX_VIP_PROBES, POOL_SIZE,
};
pub use rotation::{RotationAction, RotationState, REVERT_AFTER};
pub use session::{
    handle_request, AdmittedPeers, GatewayIdentity, Provisioned, DEFAULT_PSK_LIFETIME_SECS,
};
