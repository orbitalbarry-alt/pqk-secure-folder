//! ChaCha20-Poly1305 helpers (no AES).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

use crate::error::CryptoError;

pub const KEY_LEN: usize = 32;
pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;

/// Encrypt `plaintext` with associated data `aad`. Returns ciphertext || tag.
pub fn aead_encrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadAuth)
}

/// Decrypt `ciphertext_and_tag` with associated data `aad`.
pub fn aead_decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut pt = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadAuth)?;
    // Caller owns plaintext; nothing extra to zeroize here beyond drop of locals.
    let _ = &mut pt;
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_aad() {
        let key = [7u8; 32];
        let nonce = [3u8; 12];
        let aad = b"header-bytes";
        let pt = b"hello pqk";
        let ct = aead_encrypt(&key, &nonce, aad, pt).unwrap();
        assert_eq!(ct.len(), pt.len() + AEAD_TAG_LEN);
        let out = aead_decrypt(&key, &nonce, aad, &ct).unwrap();
        assert_eq!(out, pt);
    }

    #[test]
    fn rejects_tampered_aad() {
        let key = [7u8; 32];
        let nonce = [3u8; 12];
        let ct = aead_encrypt(&key, &nonce, b"aad1", b"data").unwrap();
        assert!(aead_decrypt(&key, &nonce, b"aad2", &ct).is_err());
    }
}
