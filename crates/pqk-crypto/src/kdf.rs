//! HKDF-SHA-256 helpers for hybrid combine and chunk keys.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;
use crate::KEY_LEN;

/// Canonical algorithm ID bytes bound into hybrid info: kem|ecdh|aead|kdf.
pub const ALG_IDS_CANONICAL: [u8; 4] = [0x01, 0x02, 0x10, 0x20];

const HYBRID_SALT: &[u8] = b"PQK-HYBRID-v0";
const HYBRID_INFO_PREFIX: &[u8] = b"pqk-file-root-v0";
const CONTENT_SALT: &[u8] = b"PQK-CONTENT-v0";
const CONTENT_INFO: &[u8] = b"content";
const CHUNK_SALT: &[u8] = b"PQK-CHUNK-v0";

/// 32-byte root key from hybrid encapsulation.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RootKey(pub [u8; KEY_LEN]);

/// 32-byte content key derived from root.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ContentKey(pub [u8; KEY_LEN]);

/// Per-chunk key (32) + nonce (12).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChunkKeyMaterial {
    pub key: [u8; KEY_LEN],
    pub nonce: [u8; 12],
}

fn hkdf_expand(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out).map_err(|_| CryptoError::Hkdf)
}

/// `K_root = HKDF-SHA-256(salt="PQK-HYBRID-v0", IKM=ss_kem||ss_x, info="pqk-file-root-v0"||alg_ids, L=32)`
pub fn derive_root_key(ss_kem: &[u8; 32], ss_x: &[u8; 32]) -> Result<RootKey, CryptoError> {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(ss_kem);
    ikm[32..].copy_from_slice(ss_x);

    let mut info = Vec::with_capacity(HYBRID_INFO_PREFIX.len() + ALG_IDS_CANONICAL.len());
    info.extend_from_slice(HYBRID_INFO_PREFIX);
    info.extend_from_slice(&ALG_IDS_CANONICAL);

    let mut out = [0u8; KEY_LEN];
    let result = hkdf_expand(HYBRID_SALT, &ikm, &info, &mut out);
    ikm.zeroize();
    result?;
    Ok(RootKey(out))
}

/// `K_content = HKDF-SHA-256(salt="PQK-CONTENT-v0", IKM=K_root, info="content", L=32)`
pub fn derive_content_key(k_root: &RootKey) -> Result<ContentKey, CryptoError> {
    let mut out = [0u8; KEY_LEN];
    hkdf_expand(CONTENT_SALT, &k_root.0, CONTENT_INFO, &mut out)?;
    Ok(ContentKey(out))
}

/// Derive 32-byte key + 12-byte nonce for chunk index `i` (u64 LE in info).
pub fn derive_chunk_key_nonce(
    k_content: &ContentKey,
    chunk_index: u64,
) -> Result<ChunkKeyMaterial, CryptoError> {
    let mut info = Vec::with_capacity(5 + 8);
    info.extend_from_slice(b"chunk");
    info.extend_from_slice(&chunk_index.to_le_bytes());

    let mut out = [0u8; KEY_LEN + 12];
    hkdf_expand(CHUNK_SALT, &k_content.0, &info, &mut out)?;

    let mut key = [0u8; KEY_LEN];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&out[..KEY_LEN]);
    nonce.copy_from_slice(&out[KEY_LEN..]);
    out.zeroize();
    Ok(ChunkKeyMaterial { key, nonce })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn root_key_deterministic_and_domain_separated() {
        let ss_kem = [0x11u8; 32];
        let ss_x = [0x22u8; 32];
        let a = derive_root_key(&ss_kem, &ss_x).unwrap();
        let b = derive_root_key(&ss_kem, &ss_x).unwrap();
        assert_eq!(a.0, b.0);

        let mut ss_x2 = ss_x;
        ss_x2[0] ^= 1;
        let c = derive_root_key(&ss_kem, &ss_x2).unwrap();
        assert_ne!(a.0, c.0);
    }

    #[test]
    fn chunk_keys_unique_per_index() {
        let root = derive_root_key(&[9u8; 32], &[8u8; 32]).unwrap();
        let content = derive_content_key(&root).unwrap();
        let c0 = derive_chunk_key_nonce(&content, 0).unwrap();
        let c1 = derive_chunk_key_nonce(&content, 1).unwrap();
        assert_ne!(c0.key, c1.key);
        assert_ne!(c0.nonce, c1.nonce);
    }

    #[test]
    fn known_answer_hybrid_kdf() {
        let ss_kem = [0x01u8; 32];
        let ss_x = [0x02u8; 32];
        let root = derive_root_key(&ss_kem, &ss_x).unwrap();
        let content = derive_content_key(&root).unwrap();
        let chunk = derive_chunk_key_nonce(&content, 0).unwrap();
        assert_eq!(
            to_hex(&root.0),
            "5f0a8aa0b6fa4aa8b9f9b7f54cd45f49a463ce53b7ce341015a62de6328237cb"
        );
        assert_eq!(
            to_hex(&content.0),
            "4f5b2b6a8ade4a0b52739a67cffa692dcd6a9e02a60fec18e60ae5c1143b6640"
        );
        assert_eq!(
            to_hex(&chunk.key),
            "53f3c90eb3301e527fb551090ba83934e770a6cb925545936b09f8a5c217b8f2"
        );
        assert_eq!(to_hex(&chunk.nonce), "e8e060ad52a9649b28b8b610");
    }
}
