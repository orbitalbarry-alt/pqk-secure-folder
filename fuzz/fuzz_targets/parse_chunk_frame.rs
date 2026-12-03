#![no_main]

use libfuzzer_sys::fuzz_target;
use pqk_format::decode_chunk_frame;

// Fuzz chunk frame parsing. Must not panic on malformed input.
// Body bytes are treated as opaque ciphertext; no decryption is attempted.
fuzz_target!(|data: &[u8]| {
    let _ = decode_chunk_frame(data);
});
