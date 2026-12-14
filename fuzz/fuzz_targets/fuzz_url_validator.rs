#![no_main]

use iced_links::url_validator::validate_destination_url;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        if let Ok(validated) = validate_destination_url(raw, "iced.cloud") {
            let scheme = validated.url.scheme();
            assert!(scheme == "http" || scheme == "https");
            assert!(validated.url.username().is_empty());
            assert!(validated.url.password().is_none());
        }
    }
});
