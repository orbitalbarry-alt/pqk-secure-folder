use thiserror::Error;

/// Errors from the crypto core.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key or ciphertext length")]
    InvalidLength,
    #[error("AEAD authentication failed")]
    AeadAuth,
    #[error("KEM operation failed")]
    Kem,
    #[error("Argon2 parameter or hashing error: {0}")]
    Argon2(String),
    #[error("HKDF expand failed")]
    Hkdf,
    #[error("invalid identity material")]
    Identity,
}
