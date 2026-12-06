#![no_main]

use orion_engine::wire::{limits, read_frame, ClientFrame, EngineFrame, Hello};
use serde::{de::DeserializeOwned, Serialize};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    helios_fuzz::block_on(async {
        let first_line_len = data.iter().position(|byte| *byte == b'\n');
        round_trip::<Hello>(data, limits::HELLO_BYTES, first_line_len).await;
        round_trip::<ClientFrame>(data, limits::REQUEST_BYTES, first_line_len).await;
        round_trip::<EngineFrame>(data, limits::REPLY_BYTES, first_line_len).await;
    });
});

async fn round_trip<T>(data: &[u8], limit: usize, first_line_len: Option<usize>)
where
    T: DeserializeOwned + Serialize,
{
    let Ok(Some(frame)) = read_frame::<_, T>(&mut &data[..], limit).await else {
        return;
    };
    assert!(first_line_len.is_some_and(|len| len <= limit));
    let expected = serde_json::to_value(&frame).expect("a decoded IPC frame must serialize");
    let mut encoded = serde_json::to_vec(&frame).expect("a decoded IPC frame must encode");
    assert!(encoded.len() <= limit);
    encoded.push(b'\n');
    let decoded = read_frame::<_, T>(&mut &encoded[..], limit)
        .await
        .expect("an encoded IPC frame must be readable")
        .expect("an encoded IPC frame is not an empty stream");
    assert_eq!(
        serde_json::to_value(decoded).expect("the IPC round trip must serialize"),
        expected
    );
}
