//! Format constants for PQK v0.

pub const MAGIC_CIPHER: &[u8; 8] = b"PQKFldr0";
pub const MAGIC_PUBLIC: &[u8; 8] = b"PQKPub00";
pub const MAGIC_WRAPPED: &[u8; 8] = b"PQKKey00";

pub const FORMAT_VERSION: u16 = 0;

pub const KEM_ID: u8 = 0x01;
pub const ECDH_ID: u8 = 0x02;
pub const AEAD_ID: u8 = 0x10;
pub const KDF_ID: u8 = 0x20;
pub const PWD_KDF_ID: u8 = 0x30;

pub const DEFAULT_CHUNK_SIZE: u32 = 1_048_576;
pub const MIN_CHUNK_SIZE: u32 = 1;
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

pub const TREE_MANIFEST_NAME: &str = "__pqk_tree__.pqk";
pub const CHUNK_AAD_LABEL: &[u8] = b"PQK-CHUNK-AAD-v0";
