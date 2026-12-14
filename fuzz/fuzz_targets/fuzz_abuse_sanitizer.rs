#![no_main]

use iced_security::{
    normalize_referrer_host, sanitize_admin_search_query, validate_and_sanitize_note,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        if let Ok(note) = validate_and_sanitize_note(raw, 500) {
            assert!(note.chars().count() <= 500);
            assert!(!note.contains('<'));
            assert!(!note.contains('>'));
            let lower = note.to_ascii_lowercase();
            assert!(!lower.contains("javascript:"));
            assert!(!lower.contains("vbscript:"));
        }
        if let Ok(Some(q)) = sanitize_admin_search_query(raw) {
            assert!(q.chars().count() <= 64);
        }
        if let Some(host) = normalize_referrer_host(Some(raw)) {
            assert!(!host.contains('/'));
            assert!(!host.contains('<'));
        }
    }
});
