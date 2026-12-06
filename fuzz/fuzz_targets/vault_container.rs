#![no_main]

use aether_vault::{open, peek_context, seal, Context, Unlock};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    const DOMAIN: &str = "helios-fuzz/vault";
    let unlock = Unlock::Key(&[0x42; 32]);
    if let Ok(context) = peek_context(data) {
        let _ = open(DOMAIN, &Context::from_encoded(context), &unlock, data);
    }

    let plaintext = &data[..data.len().min(4096)];
    let context = Context::new().field("fixture", b"orion");
    let sealed = seal(DOMAIN, &context, &unlock, plaintext).expect("bounded fixture must seal");
    let opened = open(DOMAIN, &context, &unlock, &sealed).expect("sealed fixture must open");
    assert!(opened.as_slice() == plaintext);
    assert!(open("helios-fuzz/other", &context, &unlock, &sealed).is_err());
});
