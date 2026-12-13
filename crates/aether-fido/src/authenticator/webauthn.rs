//! The Windows transport: `webauthn.dll` rather than raw HID.
//!
//! # Why this exists at all
//!
//! Windows reserves opening a FIDO HID device to elevated processes, and has
//! done since Windows 10 1903. Talking CTAP directly therefore meant running
//! `astra-signer` as Administrator — a program that held `CA-PQ` in the clear
//! for the length of an operation, run with the widest privileges the machine
//! has. That is the exact opposite of what ADR-008 §4 asks for.
//!
//! The platform API needs no elevation: it is what browsers call, and browsers
//! are not Administrator. It also collects the PIN **itself**, in its own
//! dialog, so the PIN never enters this process — one secret fewer to hold,
//! zeroize and get wrong.
//!
//! # Same credentials, either way
//!
//! A credential is the authenticator's, not the API's. One created through
//! `webauthn.dll` is opened by the raw CTAP path and the other way round, as
//! long as the RP ID matches — which the vault pins. Switching transports
//! migrates nothing.
//!
//! # One salt for every credential offered
//!
//! `pGlobalHmacSalt` applies the same salt to the whole allow-list, which is
//! exactly the vault's model: one salt per vault, the credential's own
//! `CredRandom` making each output different. The per-credential list
//! (`pCredWithHmacSecretSaltList`) would express something the vault does not
//! have.
//!
//! # Limite connue : `hmac-secret` exige l'API version 4
//!
//! Les sels `hmac-secret` ne sont exposés qu'à partir de
//! [`WEBAUTHN_API_VERSION_4`]. Sur un Windows antérieur, [`connect`] refuse en
//! nommant la version trouvée et renvoie vers `--transport hid`, qui marche
//! partout au prix de l'élévation. Pas de repli implicite : un coffre ouvert
//! par un chemin que l'opérateur n'a pas choisi est un coffre dont il ne sait
//! plus ce qui le protège.
//!
//! # Limite connue : ce module ne se compile pas ailleurs que sous Windows
//!
//! Et il ne s'exerce que sur une vraie machine, avec une vraie clé. Ce qui est
//! au-dessus de la frontière [`super::Authenticator`] est éprouvé par
//! `tests/enrolment.rs` contre des clés simulées ; ce qui est en dessous est
//! *target-only*, comme DPAPI et le TPM.

use windows_sys::core::HRESULT;
use windows_sys::Win32::Foundation::{BOOL, FALSE, HWND, TRUE};
use windows_sys::Win32::Networking::WindowsWebServices::*;
use windows_sys::Win32::System::Console::GetConsoleWindow;

use super::{
    Approval, ApprovedOpening, Authenticator, AuthenticatorError, CredentialSubject, Opened,
    Registration, Result, HMAC_SECRET_LEN,
};
use super::{SlotSecret, SALT_LEN};
use aether::certificates::webauthn::WebAuthnAssertion;

/// Longest an operator is asked to look for their key before we give up.
const TIMEOUT_MS: u32 = 120_000;

pub struct WebAuthnAuthenticator {
    /// The window the platform dialog attaches to. A console application has
    /// one; without it the prompt would have no owner and could open behind
    /// everything.
    window: HWND,
    /// Selects the newest options structure this Windows actually reads.
    ///
    /// API 4 already accepts PRF salts through GetAssertion v6, but only API
    /// 6 accepts `bEnablePrf` through MakeCredential v6. Keeping the runtime
    /// version prevents a field from looking set in Rust while Windows
    /// silently ignores it because `dwVersion` ends before that field.
    api_version: u32,
}

impl WebAuthnAuthenticator {
    pub fn connect(owner: super::DialogOwner) -> Result<Self> {
        // SAFETY: WebAuthNGetApiVersionNumber takes no argument and returns a
        // plain number.
        let version = unsafe { WebAuthNGetApiVersionNumber() };
        if version < WEBAUTHN_API_VERSION_4 {
            return Err(AuthenticatorError::Device(format!(
                "l'API WebAuthn de ce Windows est en version {version}, or les sels \
                 `hmac-secret` exigent la version {WEBAUTHN_API_VERSION_4} : mettre Windows à \
                 jour, ou utiliser `--transport hid` dans une console administrateur"
            )));
        }
        // A null owner is refused rather than passed on. Windows accepts it and
        // opens the dialog unowned, which is the failure that cannot be seen:
        // the prompt exists, behind something, and the operator is told to
        // touch a key for a box that is not on screen.
        let window = match owner {
            super::DialogOwner::Console => {
                // SAFETY: GetConsoleWindow takes no argument and returns the
                // console's window handle, or null, which is checked below.
                unsafe { GetConsoleWindow() }
            }
            super::DialogOwner::Window(handle) => handle as HWND,
        };
        if window.is_null() {
            return Err(AuthenticatorError::Device(
                "ce processus n'a aucune fenêtre à laquelle attacher la boîte WebAuthn : elle \
                 s'ouvrirait sans propriétaire, et donc possiblement derrière la fenêtre que \
                 l'opérateur regarde"
                    .to_string(),
            ));
        }
        Ok(Self {
            window,
            api_version: version,
        })
    }
}

impl Authenticator for WebAuthnAuthenticator {
    /// Windows collects it, in its own dialog. It never reaches this process.
    fn needs_pin(&self) -> bool {
        false
    }

    fn register(
        &self,
        rp_id: &str,
        subject: &CredentialSubject,
        exclude: &[Vec<u8>],
        _pin: &str,
    ) -> Result<Registration> {
        let rp_id_w = wide(rp_id);
        let rp_name_w = wide("Helios");
        let user_name_w = wide(&subject.user_name);
        let display_name_w = wide(&subject.display_name);
        let mut user_id = subject.user_id.clone();
        let mut client_data_json = client_data(rp_id, "webauthn.create")?;

        let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
            pwszId: rp_id_w.as_ptr(),
            pwszName: rp_name_w.as_ptr(),
            pwszIcon: std::ptr::null(),
        };
        let user = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
            cbId: len_u32(user_id.len())?,
            pbId: user_id.as_mut_ptr(),
            pwszName: user_name_w.as_ptr(),
            pwszIcon: std::ptr::null(),
            pwszDisplayName: display_name_w.as_ptr(),
        };
        let mut algorithms = [WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
            dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
        }];
        let parameters = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
            cCredentialParameters: len_u32(algorithms.len())?,
            pCredentialParameters: algorithms.as_mut_ptr(),
        };
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: len_u32(client_data_json.len())?,
            pbClientDataJSON: client_data_json.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };

        // API 4 introduced the assertion-side PRF salts but still accepts only
        // MakeCredential options v5. On API 4 and 5, request the authenticator
        // extension that creates CredRandom. API 6 introduced options v6 and
        // `bEnablePrf`, so use that spelling there. Never send both: they name
        // the same capability, and Windows has rejected that ambiguous input
        // on real machines.
        let enable_prf = self.api_version >= WEBAUTHN_API_VERSION_6;
        let mut enable_hmac_secret: BOOL = TRUE;
        let mut hmac_secret_extension = WEBAUTHN_EXTENSION {
            pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
            cbExtension: len_u32(std::mem::size_of_val(&enable_hmac_secret))?,
            pvExtension: (&mut enable_hmac_secret as *mut BOOL).cast(),
        };
        let extensions = if enable_prf {
            WEBAUTHN_EXTENSIONS {
                cExtensions: 0,
                pExtensions: std::ptr::null_mut(),
            }
        } else {
            WEBAUTHN_EXTENSIONS {
                cExtensions: 1,
                pExtensions: &mut hmac_secret_extension,
            }
        };

        // The exclusion list keeps one token from taking two slots of the same
        // vault: two slots on one object is not a recovery, though it reads as
        // one in `list`.
        let mut excluded = CredentialList::new(exclude)?;
        let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
            dwVersion: make_credential_options_version(self.api_version),
            dwTimeoutMilliseconds: TIMEOUT_MS,
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: 0,
                pCredentials: std::ptr::null_mut(),
            },
            Extensions: extensions,
            // Cross-platform, or Windows offers Hello — a platform
            // authenticator bound to this machine, which is not a key an
            // operator can carry to the recovery site.
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            // Non-discoverable: a YubiKey holds about twenty-five discoverable
            // credentials, and the vault stores the identifier anyway.
            bRequireResidentKey: FALSE,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            dwFlags: 0,
            pCancellationId: std::ptr::null_mut(),
            pExcludeCredentialList: excluded.as_ptr(),
            dwEnterpriseAttestation: 0,
            dwLargeBlobSupport: 0,
            bPreferResidentKey: FALSE,
            bBrowserInPrivateMode: FALSE,
            bEnablePrf: if enable_prf { TRUE } else { FALSE },
            pLinkedDevice: std::ptr::null_mut(),
            cbJsonExt: 0,
            pbJsonExt: std::ptr::null_mut(),
        };

        let mut attestation: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = std::ptr::null_mut();
        // SAFETY: `self.window` is a non-null window handle (checked in
        // `connect`); `rp`, `user`, `parameters`, `client` and `options` are
        // live for the call, and so is everything they point at (the wide
        // strings, `user_id`, `algorithms`, `client_data_json`,
        // `hmac_secret_extension` and `excluded`); `attestation` is a valid
        // out-parameter.
        let status = unsafe {
            WebAuthNAuthenticatorMakeCredential(
                self.window,
                &rp,
                &user,
                &parameters,
                &client,
                &options,
                &mut attestation,
            )
        };
        if status != 0 || attestation.is_null() {
            return Err(AuthenticatorError::Device(error_name(status)));
        }

        // From here every exit must free the attestation: it is Windows'
        // allocation, and returning early would leak it. Both values are
        // copied out first, and the allocation is released before anything can
        // fail.
        // SAFETY: the call succeeded and `attestation` is non-null, so it
        // points at an attestation Windows allocated, valid until it is freed
        // below.
        let attested = unsafe { &*attestation };
        // SAFETY: `pbCredentialId` and `cbCredentialId` describe one buffer
        // owned by the attestation, still allocated.
        let credential_id = unsafe { copy_out(attested.pbCredentialId, attested.cbCredentialId) };
        // SAFETY: as above, for `pbAuthenticatorData` and `cbAuthenticatorData`.
        let authenticator_data =
            unsafe { copy_out(attested.pbAuthenticatorData, attested.cbAuthenticatorData) };
        // SAFETY: `attestation` came from MakeCredential and is freed exactly
        // once, here; `attested` is not used after this call.
        unsafe { WebAuthNFreeCredentialAttestation(attestation) };
        // A null buffer with a length is a malformed answer; it is refused only
        // now that the allocation is released.
        let credential_id = credential_id.ok_or_else(null_buffer)?;
        let authenticator_data = authenticator_data.ok_or_else(null_buffer)?;
        if credential_id.is_empty() {
            return Err(AuthenticatorError::Device(
                "la clé n'a rendu aucun identifiant de credential".into(),
            ));
        }
        // Windows publishes no COSE key of its own, so the binding's material
        // is read out of the authenticator data — the same bytes, and the same
        // parser, as the raw CTAP transport.
        let attested = super::attested_credential(&authenticator_data)?;
        if attested.credential_id != credential_id {
            return Err(AuthenticatorError::NoAttestedCredential(
                "l'identifiant attesté diffère de celui rendu",
            ));
        }
        // `bPrfEnabled` is deliberately **not** consulted. Every caller derives
        // a secret from this credential immediately afterwards, and that
        // assertion is the proof — it either yields the bytes or it does not.
        // Refusing on the flag instead turned a YubiKey 5 that works into a
        // key the tool declared incapable.
        Ok(Registration {
            credential_id,
            credential_public_key: attested.credential_public_key,
            aaguid: attested.aaguid,
        })
    }

    fn derive(
        &self,
        rp_id: &str,
        credentials: &[Vec<u8>],
        salt: &[u8; SALT_LEN],
        _pin: &str,
    ) -> Result<Opened> {
        if credentials.is_empty() {
            return Err(AuthenticatorError::UnknownCredential);
        }
        let rp_id_w = wide(rp_id);
        let mut client_data_json = client_data(rp_id, "webauthn.get")?;
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: len_u32(client_data_json.len())?,
            pbClientDataJSON: client_data_json.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };

        let mut salt_bytes = *salt;
        let mut global_salt = WEBAUTHN_HMAC_SECRET_SALT {
            cbFirst: len_u32(salt_bytes.len())?,
            pbFirst: salt_bytes.as_mut_ptr(),
            cbSecond: 0,
            pbSecond: std::ptr::null_mut(),
        };
        // One salt for the whole allow-list: the vault draws one per vault,
        // and each credential's own `CredRandom` makes the outputs differ.
        let mut salt_values = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
            pGlobalHmacSalt: &mut global_salt,
            cCredWithHmacSecretSaltList: 0,
            pCredWithHmacSecretSaltList: std::ptr::null_mut(),
        };

        let mut allowed = CredentialList::new(credentials)?;
        let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            // API 4 is the first runtime exposing this v6 structure. Version
            // 5 ends before `pHmacSecretSaltValues` and silently drops the
            // only output that can open the vault.
            dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
            dwTimeoutMilliseconds: TIMEOUT_MS,
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: 0,
                pCredentials: std::ptr::null_mut(),
            },
            Extensions: WEBAUTHN_EXTENSIONS {
                cExtensions: 0,
                pExtensions: std::ptr::null_mut(),
            },
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            dwFlags: 0,
            pwszU2fAppId: std::ptr::null(),
            pbU2fAppId: std::ptr::null_mut(),
            pCancellationId: std::ptr::null_mut(),
            pAllowCredentialList: allowed.as_ptr(),
            dwCredLargeBlobOperation: 0,
            cbCredLargeBlob: 0,
            pbCredLargeBlob: std::ptr::null_mut(),
            pHmacSecretSaltValues: &mut salt_values,
            bBrowserInPrivateMode: FALSE,
            pLinkedDevice: std::ptr::null_mut(),
            bAutoFill: FALSE,
            cbJsonExt: 0,
            pbJsonExt: std::ptr::null_mut(),
        };

        let mut assertion: *mut WEBAUTHN_ASSERTION = std::ptr::null_mut();
        // SAFETY: `self.window` is a non-null window handle (checked in
        // `connect`); `rp_id_w` is NUL-terminated; `client` and `options` are
        // live for the call, and so is everything they point at (the client
        // data, the salts, the allow-list in `allowed`); `assertion` is a
        // valid out-parameter.
        let status = unsafe {
            WebAuthNAuthenticatorGetAssertion(
                self.window,
                rp_id_w.as_ptr(),
                &client,
                &options,
                &mut assertion,
            )
        };
        if status != 0 || assertion.is_null() {
            return Err(AuthenticatorError::Device(error_name(status)));
        }

        // SAFETY: the call succeeded and `assertion` is non-null, so it points
        // at an assertion Windows allocated, valid until it is freed below.
        let asserted = unsafe { &*assertion };
        // SAFETY: `Credential.pbId` and `Credential.cbId` describe one buffer
        // owned by the assertion, still allocated.
        let credential_id = unsafe { copy_out(asserted.Credential.pbId, asserted.Credential.cbId) };
        // SAFETY: `asserted` is the assertion Windows returned, not yet freed.
        let secret = unsafe { read_hmac_secret(asserted) };
        // SAFETY: `assertion` came from GetAssertion and is freed exactly
        // once, here; `asserted` is not used after this call.
        unsafe { WebAuthNFreeAssertion(assertion) };
        // A null buffer with a length is a malformed answer; it is refused only
        // now that the allocation is released.
        let credential_id = credential_id.ok_or_else(null_buffer)?;

        let secret = secret.ok_or(AuthenticatorError::NoHmacOutput)?;
        // The token answers with the credential it holds among those offered.
        // Comparing here keeps a caller from proceeding with one the vault
        // does not know.
        if !credentials.contains(&credential_id) {
            return Err(AuthenticatorError::UnknownCredential);
        }
        Ok(Opened {
            credential_id,
            secret: SlotSecret::new(secret),
        })
    }

    fn approve(
        &self,
        rp_id: &str,
        credentials: &[Vec<u8>],
        client_data_json: &[u8],
        _pin: &str,
    ) -> Result<Approval> {
        if credentials.is_empty() {
            return Err(AuthenticatorError::UnknownCredential);
        }
        let rp_id_w = wide(rp_id);
        // The caller's bytes, unchanged: they carry the challenge of the exact
        // operation being approved, and a verifier re-derives it from them.
        let mut client_data_json = client_data_json.to_vec();
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: len_u32(client_data_json.len())?,
            pbClientDataJSON: client_data_json.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };

        let mut allowed = CredentialList::new(credentials)?;
        let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
            dwTimeoutMilliseconds: TIMEOUT_MS,
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: 0,
                pCredentials: std::ptr::null_mut(),
            },
            Extensions: WEBAUTHN_EXTENSIONS {
                cExtensions: 0,
                pExtensions: std::ptr::null_mut(),
            },
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            dwFlags: 0,
            pwszU2fAppId: std::ptr::null(),
            pbU2fAppId: std::ptr::null_mut(),
            pCancellationId: std::ptr::null_mut(),
            pAllowCredentialList: allowed.as_ptr(),
            dwCredLargeBlobOperation: 0,
            cbCredLargeBlob: 0,
            pbCredLargeBlob: std::ptr::null_mut(),
            // Null, and that is the whole difference with `derive`: an
            // approval asks for no PRF output, so Windows returns none and no
            // key-slot can be opened by this ceremony (spec §14.1).
            pHmacSecretSaltValues: std::ptr::null_mut(),
            bBrowserInPrivateMode: FALSE,
            pLinkedDevice: std::ptr::null_mut(),
            bAutoFill: FALSE,
            cbJsonExt: 0,
            pbJsonExt: std::ptr::null_mut(),
        };

        let mut assertion: *mut WEBAUTHN_ASSERTION = std::ptr::null_mut();
        // SAFETY: `self.window` is a non-null window handle (checked in
        // `connect`); `rp_id_w` is NUL-terminated; `client` and `options` are
        // live for the call, and so is everything they point at (the client
        // data, the allow-list in `allowed`); `assertion` is a
        // valid out-parameter.
        let status = unsafe {
            WebAuthNAuthenticatorGetAssertion(
                self.window,
                rp_id_w.as_ptr(),
                &client,
                &options,
                &mut assertion,
            )
        };
        if status != 0 || assertion.is_null() {
            return Err(AuthenticatorError::Device(error_name(status)));
        }

        // SAFETY: the call succeeded and `assertion` is non-null, so it points
        // at an assertion Windows allocated, valid until it is freed below.
        let asserted = unsafe { &*assertion };
        // SAFETY: `Credential.pbId` and `Credential.cbId` describe one buffer
        // owned by the assertion, still allocated.
        let credential_id = unsafe { copy_out(asserted.Credential.pbId, asserted.Credential.cbId) };
        // SAFETY: as above, for `pbAuthenticatorData` and `cbAuthenticatorData`.
        let authenticator_data =
            unsafe { copy_out(asserted.pbAuthenticatorData, asserted.cbAuthenticatorData) };
        // SAFETY: as above, for `pbSignature` and `cbSignature`.
        let signature = unsafe { copy_out(asserted.pbSignature, asserted.cbSignature) };
        // SAFETY: `assertion` came from GetAssertion and is freed exactly
        // once, here; `asserted` is not used after this call.
        unsafe { WebAuthNFreeAssertion(assertion) };
        // A null buffer with a length is a malformed answer; it is refused only
        // now that the allocation is released.
        let credential_id = credential_id.ok_or_else(null_buffer)?;
        let authenticator_data = authenticator_data.ok_or_else(null_buffer)?;
        let signature = signature.ok_or_else(null_buffer)?;
        if !credentials.contains(&credential_id) {
            return Err(AuthenticatorError::UnknownCredential);
        }

        Ok(Approval {
            credential_id,
            assertion: WebAuthnAssertion {
                authenticator_data,
                client_data_json,
                signature,
            },
        })
    }

    fn approve_and_derive(
        &self,
        rp_id: &str,
        credentials: &[Vec<u8>],
        client_data_json: &[u8],
        salt: &[u8; SALT_LEN],
        _pin: &str,
    ) -> Result<ApprovedOpening> {
        if credentials.is_empty() {
            return Err(AuthenticatorError::UnknownCredential);
        }
        let rp_id_w = wide(rp_id);
        // `approve`'s client data — the caller's bytes, unchanged — and
        // `derive`'s salt, in the same call.
        let mut client_data_json = client_data_json.to_vec();
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: len_u32(client_data_json.len())?,
            pbClientDataJSON: client_data_json.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };

        // Raw, as in `derive`: Windows applies the PRF conversion itself.
        let mut salt_bytes = *salt;
        let mut global_salt = WEBAUTHN_HMAC_SECRET_SALT {
            cbFirst: len_u32(salt_bytes.len())?,
            pbFirst: salt_bytes.as_mut_ptr(),
            cbSecond: 0,
            pbSecond: std::ptr::null_mut(),
        };
        let mut salt_values = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
            pGlobalHmacSalt: &mut global_salt,
            cCredWithHmacSecretSaltList: 0,
            pCredWithHmacSecretSaltList: std::ptr::null_mut(),
        };

        let mut allowed = CredentialList::new(credentials)?;
        let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            // Same reason as `derive`: version 5 ends before
            // `pHmacSecretSaltValues`.
            dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
            dwTimeoutMilliseconds: TIMEOUT_MS,
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: 0,
                pCredentials: std::ptr::null_mut(),
            },
            Extensions: WEBAUTHN_EXTENSIONS {
                cExtensions: 0,
                pExtensions: std::ptr::null_mut(),
            },
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            dwFlags: 0,
            pwszU2fAppId: std::ptr::null(),
            pbU2fAppId: std::ptr::null_mut(),
            pCancellationId: std::ptr::null_mut(),
            pAllowCredentialList: allowed.as_ptr(),
            dwCredLargeBlobOperation: 0,
            cbCredLargeBlob: 0,
            pbCredLargeBlob: std::ptr::null_mut(),
            pHmacSecretSaltValues: &mut salt_values,
            bBrowserInPrivateMode: FALSE,
            pLinkedDevice: std::ptr::null_mut(),
            bAutoFill: FALSE,
            cbJsonExt: 0,
            pbJsonExt: std::ptr::null_mut(),
        };

        let mut assertion: *mut WEBAUTHN_ASSERTION = std::ptr::null_mut();
        // SAFETY: `self.window` is a non-null window handle (checked in
        // `connect`); `rp_id_w` is NUL-terminated; `client` and `options` are
        // live for the call, and so is everything they point at (the client
        // data, the salts, the allow-list in `allowed`); `assertion` is a
        // valid out-parameter.
        let status = unsafe {
            WebAuthNAuthenticatorGetAssertion(
                self.window,
                rp_id_w.as_ptr(),
                &client,
                &options,
                &mut assertion,
            )
        };
        if status != 0 || assertion.is_null() {
            return Err(AuthenticatorError::Device(error_name(status)));
        }

        // SAFETY: the call succeeded and `assertion` is non-null, so it points
        // at an assertion Windows allocated, valid until it is freed below.
        let asserted = unsafe { &*assertion };
        // SAFETY: `Credential.pbId` and `Credential.cbId` describe one buffer
        // owned by the assertion, still allocated.
        let credential_id = unsafe { copy_out(asserted.Credential.pbId, asserted.Credential.cbId) };
        // SAFETY: as above, for `pbAuthenticatorData` and `cbAuthenticatorData`.
        let authenticator_data =
            unsafe { copy_out(asserted.pbAuthenticatorData, asserted.cbAuthenticatorData) };
        // SAFETY: as above, for `pbSignature` and `cbSignature`.
        let signature = unsafe { copy_out(asserted.pbSignature, asserted.cbSignature) };
        // SAFETY: `asserted` is the assertion Windows returned, not yet freed.
        let secret = unsafe { read_hmac_secret(asserted) };
        // SAFETY: `assertion` came from GetAssertion and is freed exactly
        // once, here; `asserted` is not used after this call.
        unsafe { WebAuthNFreeAssertion(assertion) };
        // A null buffer with a length is a malformed answer; it is refused only
        // now that the allocation is released.
        let credential_id = credential_id.ok_or_else(null_buffer)?;
        let authenticator_data = authenticator_data.ok_or_else(null_buffer)?;
        let signature = signature.ok_or_else(null_buffer)?;

        let secret = secret.ok_or(AuthenticatorError::NoHmacOutput)?;
        if !credentials.contains(&credential_id) {
            return Err(AuthenticatorError::UnknownCredential);
        }
        Ok(ApprovedOpening {
            approval: Approval {
                credential_id: credential_id.clone(),
                assertion: WebAuthnAssertion {
                    authenticator_data,
                    client_data_json,
                    signature,
                },
            },
            opened: Opened {
                credential_id,
                secret: SlotSecret::new(secret),
            },
        })
    }
}

/// Highest MakeCredential options version supported by the runtime features
/// this companion uses.
///
/// API 4 and 5 stop at options v5, where the legacy `hmac-secret` extension
/// creates CredRandom. API 6 adds options v6 and `bEnablePrf`.
fn make_credential_options_version(api_version: u32) -> u32 {
    debug_assert!(api_version >= WEBAUTHN_API_VERSION_4);
    if api_version >= WEBAUTHN_API_VERSION_6 {
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6
    } else {
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_5
    }
}

/// Owns the `WEBAUTHN_CREDENTIAL_EX` array and the pointers into it.
///
/// The API takes a list of *pointers* to entries, so both the entries and the
/// identifiers they point at must outlive the call. Keeping them in one value
/// is what makes that visible rather than accidental.
struct CredentialList {
    /// Owned so the `pbId` pointers below stay valid for the whole call.
    /// Never read again — its job is to exist.
    #[expect(
        dead_code,
        reason = "held only so the `pbId` pointers in `entries` stay valid; never read"
    )]
    identifiers: Vec<Vec<u8>>,
    entries: Vec<WEBAUTHN_CREDENTIAL_EX>,
    pointers: Vec<*mut WEBAUTHN_CREDENTIAL_EX>,
    list: WEBAUTHN_CREDENTIAL_LIST,
    empty: bool,
}

impl CredentialList {
    fn new(identifiers: &[Vec<u8>]) -> Result<Self> {
        let mut identifiers = identifiers.to_vec();
        let entries: Vec<WEBAUTHN_CREDENTIAL_EX> = identifiers
            .iter_mut()
            .map(|id| {
                Ok(WEBAUTHN_CREDENTIAL_EX {
                    dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
                    cbId: len_u32(id.len())?,
                    pbId: id.as_mut_ptr(),
                    pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                    // USB only: a vault key is an object one carries, not a
                    // credential synchronised into somebody's cloud — which
                    // ADR-008 §4 refuses outright.
                    dwTransports: WEBAUTHN_CTAP_TRANSPORT_USB,
                })
            })
            .collect::<Result<_>>()?;
        let mut list = Self {
            empty: entries.is_empty(),
            identifiers,
            entries,
            pointers: Vec::new(),
            list: WEBAUTHN_CREDENTIAL_LIST {
                cCredentials: 0,
                ppCredentials: std::ptr::null_mut(),
            },
        };
        list.pointers = list
            .entries
            .iter_mut()
            .map(|entry| entry as *mut WEBAUTHN_CREDENTIAL_EX)
            .collect();
        list.list = WEBAUTHN_CREDENTIAL_LIST {
            cCredentials: len_u32(list.pointers.len())?,
            ppCredentials: list.pointers.as_mut_ptr(),
        };
        Ok(list)
    }

    /// Null for an empty list: a zero-length list is not the same thing as no
    /// list, and the API reads the pointer before the count.
    fn as_ptr(&mut self) -> *mut WEBAUTHN_CREDENTIAL_LIST {
        if self.empty {
            std::ptr::null_mut()
        } else {
            &mut self.list
        }
    }
}

/// The client data the platform hashes and the authenticator signs.
///
/// Its `challenge` is fresh per operation: WebAuthn's replay defence, and it
/// costs nothing to keep. The origin is derived from the RP ID because the RP
/// ID must be a registrable suffix of it — anything else is refused by the
/// platform, and rightly.
fn client_data(rp_id: &str, operation: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    let challenge = super::random_challenge()?;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge);
    Ok(format!(
        r#"{{"type":"{operation}","challenge":"{challenge}","origin":"https://{rp_id}","crossOrigin":false}}"#
    )
    .into_bytes())
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A buffer length as the `u32` the WebAuthn structures carry.
fn len_u32(length: usize) -> Result<u32> {
    u32::try_from(length).map_err(|_| {
        AuthenticatorError::Device("une longueur dépasse ce que l'API WebAuthn accepte".into())
    })
}

/// Copies `length` bytes at `pointer` out of an allocation Windows owns.
///
/// An empty buffer, which Windows may describe with a null pointer, yields an
/// empty vector without any read. A null pointer with a non-zero length is a
/// malformed answer and yields `None`.
///
/// # Safety
///
/// Unless `length` is zero or `pointer` is null, `pointer` must be valid for
/// reads of `length` bytes for the duration of the call.
unsafe fn copy_out(pointer: *const u8, length: u32) -> Option<Vec<u8>> {
    if length == 0 {
        return Some(Vec::new());
    }
    if pointer.is_null() {
        return None;
    }
    // SAFETY: `pointer` is non-null and, by the caller's contract, valid for
    // reads of `length` bytes; `u8` has no alignment requirement.
    Some(unsafe { std::slice::from_raw_parts(pointer, length as usize) }.to_vec())
}

/// The refusal for a buffer Windows described with a null pointer and a length.
fn null_buffer() -> AuthenticatorError {
    AuthenticatorError::Device("Windows returned a null buffer with a non-zero length".into())
}

/// The PRF output of an assertion, or `None` when Windows dropped the
/// extension or returned an output that is not `HMAC_SECRET_LEN` bytes.
///
/// # Safety
///
/// `asserted` must be an assertion Windows returned and has not yet been
/// freed: its `pHmacSecret`, when non-null, and the buffer that points at,
/// must be valid for reads.
unsafe fn read_hmac_secret(asserted: &WEBAUTHN_ASSERTION) -> Option<Vec<u8>> {
    // `pHmacSecret` null means Windows dropped the extension — an
    // assertion that authenticates but unwraps nothing.
    if asserted.pHmacSecret.is_null() {
        return None;
    }
    // SAFETY: `pHmacSecret` is non-null and, by the caller's contract, points
    // at a salt structure owned by the live assertion.
    let output = unsafe { &*asserted.pHmacSecret };
    if output.pbFirst.is_null() || output.cbFirst as usize != HMAC_SECRET_LEN {
        return None;
    }
    // SAFETY: `pbFirst` is non-null and `cbFirst` is the length of the
    // buffer it points at, owned by the same live assertion.
    unsafe { copy_out(output.pbFirst, output.cbFirst) }
}

/// Windows' own name for a failure, which is more useful than its number.
fn error_name(status: HRESULT) -> String {
    // SAFETY: WebAuthNGetErrorName takes a plain HRESULT and returns null or a
    // pointer to a static NUL-terminated UTF-16 string.
    let name = unsafe { WebAuthNGetErrorName(status) };
    if name.is_null() {
        return format!("WebAuthn a échoué (HRESULT {status:#010x})");
    }
    let mut length = 0usize;
    loop {
        let unit = name.wrapping_add(length);
        // SAFETY: `name` is NUL-terminated and every unit before `length` was
        // non-zero, so `unit` is at most the terminator, inside the string.
        if unsafe { *unit } == 0 {
            break;
        }
        length = length.saturating_add(1);
    }
    // SAFETY: `name` is non-null and its first `length` units were just read.
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(name, length) });
    format!("WebAuthn : {text} (HRESULT {status:#010x})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn make_credential_version_follows_the_runtime_capability() {
        assert_eq!(
            make_credential_options_version(WEBAUTHN_API_VERSION_4),
            WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_5
        );
        assert_eq!(
            make_credential_options_version(WEBAUTHN_API_VERSION_5),
            WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_5
        );
        assert_eq!(
            make_credential_options_version(WEBAUTHN_API_VERSION_6),
            WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6
        );
        assert_eq!(
            make_credential_options_version(WEBAUTHN_API_VERSION_7),
            WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6
        );
    }
}
