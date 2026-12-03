//! Chunk AAD construction (architecture §3.7).

use crate::constants::CHUNK_AAD_LABEL;

/// Build AAD for chunk `i`:
/// `HeaderBytes || "PQK-CHUNK-AAD-v0" || chunk_index_u32_le || pt_len_u32_le || plaintext_len_u64_le`
pub fn build_chunk_aad(
    header_bytes: &[u8],
    chunk_index: u32,
    pt_len: u32,
    plaintext_len: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header_bytes.len() + CHUNK_AAD_LABEL.len() + 4 + 4 + 8);
    aad.extend_from_slice(header_bytes);
    aad.extend_from_slice(CHUNK_AAD_LABEL);
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    aad.extend_from_slice(&pt_len.to_le_bytes());
    aad.extend_from_slice(&plaintext_len.to_le_bytes());
    aad
}
