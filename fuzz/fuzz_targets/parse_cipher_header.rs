#![no_main]

use libfuzzer_sys::fuzz_target;
use pqk_format::decode_cipher_header_prefix;

// Fuzz ciphertext header parsing. Must not panic on malformed input.
// Does not touch private keys or AEAD secrets — structure decode only.
fuzz_target!(|data: &[u8]| {
    let _ = decode_cipher_header_prefix(data);
});
