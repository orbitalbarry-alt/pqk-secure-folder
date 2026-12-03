//! PQK Secure Folder format v0: headers, chunks, AAD, keys, tree manifest.

mod aad;
mod chunk;
mod constants;
mod error;
mod header;
mod keys;
mod manifest;
mod stream;

pub use aad::build_chunk_aad;
pub use chunk::{decode_chunk_frame, encode_chunk_frame, ChunkFrame};
pub use constants::*;
pub use error::FormatError;
pub use header::{
    decode_cipher_header_prefix, encode_cipher_header, header_fingerprint, CipherHeader,
    ObjectType, RecipientCapsule, FLAG_HAS_FILENAME,
};
pub use keys::{
    build_wrapped_key_file, decode_private_blob, decode_public_key, decode_wrapped_key,
    encode_private_blob, encode_public_key, encode_wrapped_key, wrapped_key_aad_prefix,
    PublicKeyFile, WrappedKeyFile,
};
pub use manifest::{decode_manifest, encode_manifest, Manifest, ManifestEntry};
pub use stream::{
    decrypt_reader_to_writer, encrypt_reader_to_writer, encrypt_seekable_to_writer, inspect_path,
    DecryptOptions, EncryptOptions, InspectInfo,
};
