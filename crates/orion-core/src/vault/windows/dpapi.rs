//! DPAPI user-scope envelope (ADR-006 §3, layer 2).
//!
//! # What this layer is, and what it is not
//!
//! It is **defence in depth over the TPM**, never a recovery path. The ADR
//! closed that ambiguity explicitly: DPAPI protects the TPM blob and its public
//! metadata, and **never holds a second envelope of the installation root**.
//! Holding a domain's DPAPI backup keys therefore buys nothing without the TPM
//! itself.
//!
//! It binds access to the Windows account, which is what stops another local
//! user from reading the wrapped material. It does **not** stop code running as
//! that same account — see ADR-006's T9. Nothing here claims otherwise.
//!
//! The domain entropy plays the same role as in `identity_store`: another
//! Helios secret sealed by the same user cannot be opened through this path.

use zeroize::Zeroizing;

use crate::vault::VaultError;

/// Domain separation of this envelope. A blob sealed here cannot be opened by
/// another Helios code path, and vice versa.
#[cfg_attr(
    not(windows),
    allow(
        dead_code,
        reason = "only the Windows DPAPI implementation seals with this entropy"
    )
)]
const ENTROPY: &[u8] = b"helios-orion-device-root-v1";

#[cfg(windows)]
mod imp {
    // Glob rather than a named list: this module only compiles on Windows,
    // so an item added to the parent and forgotten here fails on the target
    // and nowhere else. See the note in `tpm.rs`.
    use super::*;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    /// Wraps a `CRYPT_INTEGER_BLOB` the OS allocated, so every exit path frees it.
    struct OwnedBlob(CRYPT_INTEGER_BLOB);

    impl OwnedBlob {
        fn as_slice(&self) -> &[u8] {
            if self.0.pbData.is_null() {
                return &[];
            }
            // SAFETY: the API guarantees `pbData` holds `cbData` valid bytes on
            // success, and we only build this wrapper after a success.
            unsafe { std::slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) }
        }
    }

    impl Drop for OwnedBlob {
        fn drop(&mut self) {
            if !self.0.pbData.is_null() {
                // Zeroize before returning the memory: the plaintext root key
                // passes through this buffer on the unwrap path.
                // SAFETY: on success the API guarantees `pbData` holds `cbData`
                // writable bytes, and nothing else uses them.
                unsafe { std::ptr::write_bytes(self.0.pbData, 0, self.0.cbData as usize) };
                // SAFETY: `pbData` was allocated by the API with LocalAlloc and
                // is freed exactly once, here.
                unsafe { LocalFree(self.0.pbData.cast()) };
            }
        }
    }

    fn input(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB, VaultError> {
        let length = u32::try_from(bytes.len())
            .map_err(|_| VaultError::Dpapi("donnée trop longue pour DPAPI".to_string()))?;
        Ok(CRYPT_INTEGER_BLOB {
            cbData: length,
            pbData: bytes.as_ptr().cast_mut(),
        })
    }

    pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // `CRYPTPROTECT_UI_FORBIDDEN`: this runs in a service-like path and
        // must fail rather than raise a dialog nobody is there to answer.
        let plaintext_blob = input(plaintext)?;
        let entropy_blob = input(ENTROPY)?;
        // SAFETY: the two input blobs describe live slices, read only (DPAPI
        // does not write through `pbData` of an input blob); the optional
        // pointers are null where allowed; `out` is a valid out-parameter whose
        // buffer is freed by `OwnedBlob`.
        let ok = unsafe {
            CryptProtectData(
                &plaintext_blob,
                std::ptr::null(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(VaultError::Dpapi(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        let owned = OwnedBlob(out);
        Ok(owned.as_slice().to_vec())
    }

    pub fn unprotect(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ciphertext_blob = input(ciphertext)?;
        let entropy_blob = input(ENTROPY)?;
        // SAFETY: as in `protect`: the input blobs describe live read-only
        // slices, the optional pointers are null, and `out` is a valid
        // out-parameter whose buffer is freed by `OwnedBlob`.
        let ok = unsafe {
            CryptUnprotectData(
                &ciphertext_blob,
                std::ptr::null_mut(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(VaultError::Dpapi(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        let owned = OwnedBlob(out);
        Ok(Zeroizing::new(owned.as_slice().to_vec()))
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{VaultError, Zeroizing};

    pub fn protect(_plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::NoHardwareRoot)
    }

    pub fn unprotect(_ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        Err(VaultError::NoHardwareRoot)
    }
}

/// Seals `plaintext` to the current Windows account.
pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    imp::protect(plaintext)
}

/// Opens what [`protect`] sealed, on the same account and machine.
pub fn unprotect(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    imp::unprotect(ciphertext)
}

#[cfg(test)]
#[cfg(not(windows))]
mod tests {
    use super::*;

    /// Off Windows the refusal is the contract, not a stub.
    #[test]
    fn both_directions_refuse_without_dpapi() {
        assert!(matches!(protect(b"x"), Err(VaultError::NoHardwareRoot)));
        assert!(matches!(unprotect(b"x"), Err(VaultError::NoHardwareRoot)));
    }
}

#[cfg(test)]
#[cfg(windows)]
mod windows_tests {
    use super::*;

    #[test]
    fn account_scoped_envelopes_round_trip_without_plaintext() {
        let plaintext = b"device root material with enough bytes";
        let first = protect(plaintext).expect("DPAPI must be available to a Windows test account");
        let second = protect(plaintext).expect("a second DPAPI envelope must succeed");

        assert_ne!(first, second, "DPAPI envelopes must be randomized");
        for ciphertext in [&first, &second] {
            assert!(
                !ciphertext
                    .windows(plaintext.len())
                    .any(|window| window == plaintext),
                "the account envelope must not expose the root"
            );
            assert_eq!(unprotect(ciphertext).unwrap().as_slice(), plaintext);
        }
    }

    #[test]
    fn modified_envelopes_are_rejected() {
        let mut ciphertext = protect(b"authenticated device root").unwrap();
        let middle = ciphertext.len() / 2;
        ciphertext[middle] ^= 0x40;

        assert!(matches!(unprotect(&ciphertext), Err(VaultError::Dpapi(_))));
    }
}
