//! The process-wide test sealing. It lives in its own test binary: installing
//! it is one-shot per process, and the unit tests of `identity_store` rely on
//! the global `seal` refusing.
#![cfg(all(feature = "headless", not(windows)))]
#![allow(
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
)]

use orion_core::identity_store::{install_test_sealing, seal, unseal};
use zeroize::Zeroizing;

#[test]
fn installed_test_sealing_round_trips_and_is_one_shot() {
    install_test_sealing(Zeroizing::new([4u8; 32])).expect("first install");

    let sealed = seal(b"x").expect("seal");
    assert_eq!(unseal(&sealed).expect("unseal").as_slice(), b"x");

    assert!(
        install_test_sealing(Zeroizing::new([5u8; 32])).is_err(),
        "a second install must be refused"
    );
}
