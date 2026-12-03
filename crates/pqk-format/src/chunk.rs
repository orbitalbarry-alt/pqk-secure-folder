//! Chunk frame encode/decode (architecture §3.5).

use crate::error::FormatError;
use pqk_crypto::AEAD_TAG_LEN;

#[derive(Clone, Debug)]
pub struct ChunkFrame {
    pub chunk_index: u32,
    pub pt_len: u32,
    pub body: Vec<u8>, // ciphertext || tag
}

/// Encode: u32 index | u32 pt_len | u32 ct_len | body
pub fn encode_chunk_frame(frame: &ChunkFrame) -> Result<Vec<u8>, FormatError> {
    let ct_len = frame.body.len() as u32;
    if ct_len != frame.pt_len.saturating_add(AEAD_TAG_LEN as u32) {
        return Err(FormatError::InvalidChunk(
            "ct_len must equal pt_len + 16".into(),
        ));
    }
    let mut out = Vec::with_capacity(12 + frame.body.len());
    out.extend_from_slice(&frame.chunk_index.to_le_bytes());
    out.extend_from_slice(&frame.pt_len.to_le_bytes());
    out.extend_from_slice(&ct_len.to_le_bytes());
    out.extend_from_slice(&frame.body);
    Ok(out)
}

/// Decode one chunk frame from the front of `data`; returns frame + bytes consumed.
pub fn decode_chunk_frame(data: &[u8]) -> Result<(ChunkFrame, usize), FormatError> {
    if data.len() < 12 {
        return Err(FormatError::InvalidChunk("truncated frame header".into()));
    }
    let chunk_index = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let pt_len = u32::from_le_bytes(data[4..8].try_into().unwrap());
    let ct_len = u32::from_le_bytes(data[8..12].try_into().unwrap());
    if ct_len != pt_len.saturating_add(AEAD_TAG_LEN as u32) {
        return Err(FormatError::InvalidChunk(
            "ct_len must equal pt_len + 16".into(),
        ));
    }
    let total = 12usize
        .checked_add(ct_len as usize)
        .ok_or_else(|| FormatError::InvalidChunk("ct_len overflow".into()))?;
    if data.len() < total {
        return Err(FormatError::InvalidChunk("truncated frame body".into()));
    }
    let body = data[12..total].to_vec();
    Ok((
        ChunkFrame {
            chunk_index,
            pt_len,
            body,
        },
        total,
    ))
}

/// Read exactly one chunk frame from a reader.
pub fn read_chunk_frame<R: std::io::Read>(
    reader: &mut R,
) -> Result<Option<ChunkFrame>, FormatError> {
    let mut hdr = [0u8; 12];
    match std::io::Read::read_exact(reader, &mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let chunk_index = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let pt_len = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let ct_len = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    if ct_len != pt_len.saturating_add(AEAD_TAG_LEN as u32) {
        return Err(FormatError::InvalidChunk(
            "ct_len must equal pt_len + 16".into(),
        ));
    }
    let mut body = vec![0u8; ct_len as usize];
    reader.read_exact(&mut body)?;
    Ok(Some(ChunkFrame {
        chunk_index,
        pt_len,
        body,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_inputs_do_not_panic() {
        // Mirror of cargo-fuzz parse_chunk_frame: Result only, never panic.
        let samples: &[&[u8]] = &[
            &[],
            &[0u8; 11],
            &[0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0], // ct_len != pt_len+16
            &[0xff; 64],
        ];
        for s in samples {
            let _ = decode_chunk_frame(s);
        }
    }
}
