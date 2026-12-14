#![no_main]

use iced_crypto::sanitize_relative_path;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        if let Ok(clean) = sanitize_relative_path(raw) {
            assert!(!clean.is_empty());
            assert!(!clean.starts_with('/'));
            assert!(!clean.contains('\0'));
            assert!(!clean.contains('\\'));
            for seg in clean.split('/') {
                assert!(!seg.is_empty());
                assert_ne!(seg, ".");
                assert_ne!(seg, "..");
            }
        }
    }
});
