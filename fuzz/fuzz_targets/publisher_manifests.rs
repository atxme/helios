#![no_main]

use aether::sig::{SignedBinaryRelease, SignedBundle};
use helios_update::{bundle, verify_manifest, UpdateLayout};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(manifest) = serde_json::from_slice::<SignedBundle>(data) {
        let _ = manifest.payload.validate();
        let _ = bundle::verify_manifest(&manifest, "testing", "x86_64-unknown-linux-gnu");
    }
    if let Ok(manifest) = serde_json::from_slice::<SignedBinaryRelease>(data) {
        let _ = verify_manifest(&manifest, &UpdateLayout::system("testing"));
    }
});
