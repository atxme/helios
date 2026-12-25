//! X25519 on AWS-LC: the one door to Curve25519 key agreement.
//!
//! WireGuard keys, the escrow and the enrollment proof all go through these
//! two functions, so that no other crate names the library that computes them
//! (ADR-009).

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use zeroize::Zeroizing;

/// Length of an X25519 key, private or public, and of a shared secret.
pub const KEY_LEN: usize = 32;

/// What can refuse an X25519 operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum X25519Error {
    /// AWS-LC did not load the private key. Any 32 bytes are a valid scalar,
    /// so this reports a failure of the library, not of the key.
    #[error("the X25519 private key could not be loaded")]
    PrivateKey,
    /// The agreement failed. AWS-LC refuses the all-zero result a low-order
    /// peer key produces: it would be a secret everybody knows.
    #[error("the X25519 agreement was refused")]
    Agreement,
}

fn load(private_key: &[u8; KEY_LEN]) -> Result<PrivateKey, X25519Error> {
    PrivateKey::from_private_key(&X25519, private_key).map_err(|_| X25519Error::PrivateKey)
}

/// Clamps a scalar (RFC 7748 §5), so the stored key is the one `wg genkey`
/// would have written.
pub fn clamp(private_key: &mut [u8; KEY_LEN]) {
    private_key[0] &= 0b1111_1000;
    private_key[KEY_LEN - 1] &= 0b0111_1111;
    private_key[KEY_LEN - 1] |= 0b0100_0000;
}

/// The public half of a private key, clamped or not.
pub fn public_key(private_key: &[u8; KEY_LEN]) -> Result<[u8; KEY_LEN], X25519Error> {
    let public = load(private_key)?
        .compute_public_key()
        .map_err(|_| X25519Error::PrivateKey)?;
    public
        .as_ref()
        .try_into()
        .map_err(|_| X25519Error::PrivateKey)
}

/// The secret shared with `peer_public_key`. Never all zeros.
pub fn agree(
    private_key: &[u8; KEY_LEN],
    peer_public_key: &[u8; KEY_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, X25519Error> {
    agreement::agree(
        &load(private_key)?,
        UnparsedPublicKey::new(&X25519, peer_public_key),
        X25519Error::Agreement,
        |shared| {
            let mut out = Zeroizing::new([0u8; KEY_LEN]);
            if shared.len() != KEY_LEN {
                return Err(X25519Error::Agreement);
            }
            out.copy_from_slice(shared);
            Ok(out)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(text: &str) -> [u8; KEY_LEN] {
        hex::decode(text)
            .expect("hex")
            .try_into()
            .expect("32 bytes")
    }

    /// RFC 7748 §6.1.
    #[test]
    fn the_rfc_7748_exchange_is_reproduced_from_both_sides() {
        let alice = key("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob = key("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let alice_public = public_key(&alice).expect("alice");
        let bob_public = public_key(&bob).expect("bob");
        assert_eq!(
            alice_public,
            key("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            bob_public,
            key("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        let shared = key("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(*agree(&alice, &bob_public).expect("alice"), shared);
        assert_eq!(*agree(&bob, &alice_public).expect("bob"), shared);
    }

    /// RFC 7748 §5.2: the high bit of a peer key is ignored, not refused.
    #[test]
    fn the_high_bit_of_a_peer_key_is_ignored() {
        let scalar = key("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let peer = key("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        assert_eq!(
            *agree(&scalar, &peer).expect("agreement"),
            key("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")
        );
    }

    #[test]
    fn clamping_changes_the_text_of_a_key_and_not_its_identity() {
        let raw = [0xffu8; KEY_LEN];
        let mut clamped = raw;
        clamp(&mut clamped);
        assert_eq!(clamped[0], 0xf8);
        assert_eq!(clamped[KEY_LEN - 1], 0x7f);
        assert_eq!(public_key(&raw), public_key(&clamped));
    }

    #[test]
    fn a_low_order_peer_key_never_yields_a_shared_secret() {
        for peer in [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            assert_eq!(
                agree(&[7; KEY_LEN], &key(peer)).err(),
                Some(X25519Error::Agreement),
                "{peer}"
            );
        }
    }
}
