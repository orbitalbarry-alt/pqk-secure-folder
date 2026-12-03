#![no_main]

use libfuzzer_sys::fuzz_target;
use pqk_format::decode_manifest;

// Fuzz tree-manifest plaintext parsing. Must not panic on malformed input.
fuzz_target!(|data: &[u8]| {
    let _ = decode_manifest(data);
});
