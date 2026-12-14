//! Channel between the privileged Orion engine and its unprivileged UI.
//!
//! F11 splits the client into two processes: an elevated engine that brings
//! up the tunnel, and an unprivileged UI. This crate carries the only link
//! between them: one JSON object per line, size-bounded on both reading and
//! writing.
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

pub mod client;
pub mod command;
pub mod events;
pub mod legacy_cleanup;
pub mod lifecycle;
pub mod lock_watch;
pub mod pipe;
pub mod serve;
pub mod service;
pub mod session;
pub mod view;
pub mod wire;

pub use command::{EngineCommand, EngineReply, ProfileDraft, SecretInput, SubmittedApproval};
pub use orion_core::vault::{PassphraseSource, PromptPurpose};
pub use view::{
    AboutView, ActionOutcome, ConfigView, ImportOutcome, InvitationPreviewView,
    KeyNegotiationSupport, LockedProfileView, ProfileCertificates, ProfileView, RenewalProgress,
};
pub use wire::{
    limits, read_frame, write_frame, ClientFrame, EngineFrame, Hello, WireError, PROTOCOL_VERSION,
};
