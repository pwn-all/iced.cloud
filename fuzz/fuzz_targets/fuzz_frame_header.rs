#![no_main]

use iced_crypto::FrameHeader;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(hdr) = FrameHeader::from_bytes(data) {
        let reencoded = hdr.to_bytes();
        let reparsed = FrameHeader::from_bytes(&reencoded).expect("roundtrip must parse");
        assert_eq!(hdr, reparsed);
    }
});
