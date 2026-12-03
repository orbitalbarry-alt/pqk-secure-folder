//! PQK cryptographic core: hybrid KEM, HKDF, ChaCha20-Poly1305, Argon2id wrap.
//!
//! No AES. Secrets are zeroized on drop where practical.

mod aead;
mod error;
mod hybrid;
mod identity;
mod kdf;
mod wrap;

pub use aead::{aead_decrypt, aead_encrypt, AEAD_NONCE_LEN, AEAD_TAG_LEN, KEY_LEN};
pub use error::CryptoError;
pub use hybrid::{
    generate_mlkem_keypair, hybrid_decapsulate, hybrid_encapsulate, HybridCapsule, MLKEM_CT_LEN,
    MLKEM_DK_LEN, MLKEM_EK_LEN, X25519_LEN,
};
pub use identity::{
    decode_private_blob, encode_private_blob, fingerprint_public, generate_identity,
    IdentityKeypair, PrivateIdentity, PublicIdentity,
};
pub use kdf::{
    derive_chunk_key_nonce, derive_content_key, derive_root_key, ChunkKeyMaterial, ContentKey,
    RootKey, ALG_IDS_CANONICAL,
};
pub use wrap::{
    unwrap_private_blob, wrap_private_blob, wrap_private_blob_with_salt_nonce, Argon2Params,
    DEFAULT_ARGON2_MEMORY_KIB, DEFAULT_ARGON2_PARALLELISM, DEFAULT_ARGON2_TIME, SALT_LEN,
    WRAP_NONCE_LEN,
};
