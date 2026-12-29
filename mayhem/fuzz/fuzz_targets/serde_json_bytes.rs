#![no_main]
//! serde `Deserialize`/`Serialize` for `Bytes` and `BytesMut`, driven through serde_json.
use bytes::{Bytes, BytesMut};
use libfuzzer_sys::{fuzz_target, Corpus};

fuzz_target!(|data: &[u8]| -> Corpus {
    let mut accepted = false;
    if let Ok(b) = serde_json::from_slice::<Bytes>(data) {
        accepted = true;
        let out = serde_json::to_vec(&b).expect("serialize Bytes");
        let back: Bytes = serde_json::from_slice(&out).expect("round trip Bytes");
        assert_eq!(b, back);
    }
    if let Ok(b) = serde_json::from_slice::<BytesMut>(data) {
        accepted = true;
        let out = serde_json::to_vec(&b).expect("serialize BytesMut");
        let back: BytesMut = serde_json::from_slice(&out).expect("round trip BytesMut");
        assert_eq!(b, back);
    }
    if accepted {
        Corpus::Keep
    } else {
        Corpus::Reject
    }
});
