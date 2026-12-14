#![no_main]

use orion_core::profile_import::parse_profile_import;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_profile_import(text, "profile.orion");
        let _ = parse_profile_import(text, "profile.conf");
    }
});
