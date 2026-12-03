#![no_main]

use libfuzzer_sys::fuzz_target;
use pqk_format::{decode_public_key, decode_wrapped_key};

// Fuzz public and wrapped-key file parsers.
// Wrapped-key decode only parses framing; it never unwraps or materializes private keys.
fuzz_target!(|data: &[u8]| {
    let _ = decode_public_key(data);
    let _ = decode_wrapped_key(data);
});
