use thiserror::Error;

use pqk_crypto::CryptoError;

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("unsupported or invalid magic")]
    BadMagic,
    #[error("unsupported format version {0}")]
    UnsupportedVersion(u16),
    #[error("unsupported object type {0}")]
    UnsupportedObjectType(u8),
    #[error("unsupported or unknown flags 0x{0:02x}")]
    UnknownFlags(u8),
    #[error("unsupported algorithm id")]
    UnsupportedAlgorithm,
    #[error("invalid header: {0}")]
    InvalidHeader(String),
    #[error("invalid chunk framing: {0}")]
    InvalidChunk(String),
    #[error("plaintext length mismatch")]
    LengthMismatch,
    #[error("recipient count must be 1 in v0")]
    MultiRecipient,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("path rejected: {0}")]
    BadPath(String),
    #[error("manifest error: {0}")]
    Manifest(String),
    #[error("fingerprint mismatch")]
    FingerprintMismatch,
}
