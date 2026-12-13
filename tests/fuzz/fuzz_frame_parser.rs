// Fuzz harness blueprint for iced-crypto binary frame headers & manifest path validation.
// Run with `cargo +nightly fuzz run` once cargo-fuzz is initialized in this directory.

#![allow(dead_code)]

use iced_crypto::{sanitize_relative_path, FrameHeader};

pub fn fuzz_frame_header(data: &[u8]) {
    let _ = FrameHeader::from_bytes(data);
}

pub fn fuzz_manifest_path(data: &[u8]) {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = sanitize_relative_path(s);
    }
}
