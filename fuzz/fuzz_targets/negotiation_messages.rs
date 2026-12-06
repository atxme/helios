#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    aether_key_negotiation::fuzzing::messages(data);
});
