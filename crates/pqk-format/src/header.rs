//! Ciphertext header encode/decode.

use sha2::{Digest, Sha256};

use crate::constants::*;
use crate::error::FormatError;
use pqk_crypto::HybridCapsule;

pub const FLAG_HAS_FILENAME: u8 = 1 << 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ObjectType {
    CipherFile = 1,
    CipherTree = 2,
    PublicKey = 3,
    WrappedKey = 4,
}

impl ObjectType {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::CipherFile),
            2 => Ok(Self::CipherTree),
            3 => Ok(Self::PublicKey),
            4 => Ok(Self::WrappedKey),
            other => Err(FormatError::UnsupportedObjectType(other)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RecipientCapsule {
    pub capsule_version: u16,
    pub ct_kem: Vec<u8>,
    pub eph_pk: [u8; 32],
}

impl From<&HybridCapsule> for RecipientCapsule {
    fn from(c: &HybridCapsule) -> Self {
        Self {
            capsule_version: 0,
            ct_kem: c.ct_kem.clone(),
            eph_pk: c.eph_pk,
        }
    }
}

impl RecipientCapsule {
    pub fn to_hybrid(&self) -> HybridCapsule {
        HybridCapsule {
            ct_kem: self.ct_kem.clone(),
            eph_pk: self.eph_pk,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CipherHeader {
    pub object_type: ObjectType,
    pub flags: u8,
    pub recipient_fingerprint: [u8; 32],
    pub capsule: RecipientCapsule,
    pub chunk_size: u32,
    pub plaintext_len: u64,
    pub path_aad: Vec<u8>,
}

fn write_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn write_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

/// Encode full ciphertext header (HeaderBytes).
pub fn encode_cipher_header(h: &CipherHeader) -> Result<Vec<u8>, FormatError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&h.chunk_size) {
        return Err(FormatError::InvalidHeader("chunk_size out of range".into()));
    }
    // v0: only HAS_FILENAME (bit 0) allowed; reserved bits must be 0.
    if h.flags & !FLAG_HAS_FILENAME != 0 {
        return Err(FormatError::UnknownFlags(h.flags));
    }
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC_CIPHER);
    write_u16(&mut out, FORMAT_VERSION);
    out.push(h.object_type as u8);
    out.push(h.flags);
    out.push(KEM_ID);
    out.push(ECDH_ID);
    out.push(AEAD_ID);
    out.push(KDF_ID);
    write_u32(&mut out, 1); // recipient_count
    out.extend_from_slice(&h.recipient_fingerprint);
    write_u16(&mut out, 0); // reserved0
    write_u32(&mut out, 0); // header_extensions_len

    // recipient capsule
    write_u16(&mut out, h.capsule.capsule_version);
    write_u16(&mut out, h.capsule.ct_kem.len() as u16);
    out.extend_from_slice(&h.capsule.ct_kem);
    out.extend_from_slice(&h.capsule.eph_pk);

    write_u32(&mut out, h.chunk_size);
    write_u64(&mut out, h.plaintext_len);
    write_u32(&mut out, h.path_aad.len() as u32);
    out.extend_from_slice(&h.path_aad);
    Ok(out)
}

/// Decode ciphertext header from a byte buffer; returns header + HeaderBytes length.
pub fn decode_cipher_header_prefix(data: &[u8]) -> Result<(CipherHeader, usize), FormatError> {
    if data.len() < 58 {
        return Err(FormatError::InvalidHeader("truncated".into()));
    }
    if &data[0..8] != MAGIC_CIPHER {
        return Err(FormatError::BadMagic);
    }
    let format_version = u16::from_le_bytes(data[8..10].try_into().unwrap());
    if format_version != FORMAT_VERSION {
        return Err(FormatError::UnsupportedVersion(format_version));
    }
    let object_type = ObjectType::from_u8(data[10])?;
    if !matches!(object_type, ObjectType::CipherFile | ObjectType::CipherTree) {
        return Err(FormatError::UnsupportedObjectType(data[10]));
    }
    let flags = data[11];
    if flags & !FLAG_HAS_FILENAME != 0 {
        return Err(FormatError::UnknownFlags(flags));
    }
    if data[12] != KEM_ID || data[13] != ECDH_ID || data[14] != AEAD_ID || data[15] != KDF_ID {
        return Err(FormatError::UnsupportedAlgorithm);
    }
    let recipient_count = u32::from_le_bytes(data[16..20].try_into().unwrap());
    if recipient_count != 1 {
        return Err(FormatError::MultiRecipient);
    }
    let mut recipient_fingerprint = [0u8; 32];
    recipient_fingerprint.copy_from_slice(&data[20..52]);
    let reserved0 = u16::from_le_bytes(data[52..54].try_into().unwrap());
    if reserved0 != 0 {
        return Err(FormatError::InvalidHeader("reserved0 must be 0".into()));
    }
    let ext_len = u32::from_le_bytes(data[54..58].try_into().unwrap()) as usize;
    let mut offset = 58usize
        .checked_add(ext_len)
        .ok_or_else(|| FormatError::InvalidHeader("header_extensions_len overflow".into()))?;
    let capsule_hdr_end = offset
        .checked_add(4)
        .ok_or_else(|| FormatError::InvalidHeader("capsule header overflow".into()))?;
    if data.len() < capsule_hdr_end {
        return Err(FormatError::InvalidHeader("truncated capsule".into()));
    }
    let capsule_version = u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap());
    offset += 2;
    let kem_ct_len = u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap()) as usize;
    offset += 2;
    let after_kem = offset
        .checked_add(kem_ct_len)
        .and_then(|n| n.checked_add(32))
        .ok_or_else(|| FormatError::InvalidHeader("kem ct length overflow".into()))?;
    if data.len() < after_kem {
        return Err(FormatError::InvalidHeader("truncated kem ct".into()));
    }
    let ct_kem = data[offset..offset + kem_ct_len].to_vec();
    offset += kem_ct_len;
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&data[offset..offset + 32]);
    offset += 32;

    let content_end = offset
        .checked_add(4 + 8 + 4)
        .ok_or_else(|| FormatError::InvalidHeader("content params overflow".into()))?;
    if data.len() < content_end {
        return Err(FormatError::InvalidHeader(
            "truncated content params".into(),
        ));
    }
    let chunk_size = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
    offset += 4;
    let plaintext_len = u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
    offset += 8;
    let path_aad_len = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
    offset += 4;
    let path_end = offset
        .checked_add(path_aad_len)
        .ok_or_else(|| FormatError::InvalidHeader("path_aad length overflow".into()))?;
    if data.len() < path_end {
        return Err(FormatError::InvalidHeader("truncated path_aad".into()));
    }
    let path_aad = data[offset..offset + path_aad_len].to_vec();
    offset = path_end;

    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(FormatError::InvalidHeader("chunk_size out of range".into()));
    }

    Ok((
        CipherHeader {
            object_type,
            flags,
            recipient_fingerprint,
            capsule: RecipientCapsule {
                capsule_version,
                ct_kem,
                eph_pk,
            },
            chunk_size,
            plaintext_len,
            path_aad,
        },
        offset,
    ))
}

/// SHA-256 of HeaderBytes (for tree manifest membership binding).
pub fn header_fingerprint(header_bytes: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(header_bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Read a full ciphertext header from a reader by buffering until path_aad is complete.
pub fn read_cipher_header<R: std::io::Read>(
    reader: &mut R,
) -> Result<(CipherHeader, Vec<u8>), FormatError> {
    // Read fixed prefix through header_extensions_len
    let mut prefix = vec![0u8; 58];
    reader.read_exact(&mut prefix)?;
    let ext_len = u32::from_le_bytes(prefix[54..58].try_into().unwrap()) as usize;
    let mut ext = vec![0u8; ext_len];
    if ext_len > 0 {
        reader.read_exact(&mut ext)?;
    }
    let mut capsule_hdr = [0u8; 4];
    reader.read_exact(&mut capsule_hdr)?;
    let kem_ct_len = u16::from_le_bytes(capsule_hdr[2..4].try_into().unwrap()) as usize;
    let mut ct_kem = vec![0u8; kem_ct_len];
    reader.read_exact(&mut ct_kem)?;
    let mut eph_pk = [0u8; 32];
    reader.read_exact(&mut eph_pk)?;
    let mut content = [0u8; 16]; // chunk_size u32 + plaintext_len u64 + path_aad_len u32 = 16
    reader.read_exact(&mut content)?;
    let path_aad_len = u32::from_le_bytes(content[12..16].try_into().unwrap()) as usize;
    let mut path_aad = vec![0u8; path_aad_len];
    if path_aad_len > 0 {
        reader.read_exact(&mut path_aad)?;
    }

    let mut header_bytes =
        Vec::with_capacity(58 + ext_len + 4 + kem_ct_len + 32 + 16 + path_aad_len);
    header_bytes.extend_from_slice(&prefix);
    header_bytes.extend_from_slice(&ext);
    header_bytes.extend_from_slice(&capsule_hdr);
    header_bytes.extend_from_slice(&ct_kem);
    header_bytes.extend_from_slice(&eph_pk);
    header_bytes.extend_from_slice(&content);
    header_bytes.extend_from_slice(&path_aad);

    let (header, len) = decode_cipher_header_prefix(&header_bytes)?;
    if len != header_bytes.len() {
        return Err(FormatError::InvalidHeader(
            "internal length mismatch".into(),
        ));
    }
    Ok((header, header_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_inputs_do_not_panic() {
        let samples: &[&[u8]] = &[&[], &[0u8; 57], b"PQKFldr0", &[0xff; 128]];
        for s in samples {
            let _ = decode_cipher_header_prefix(s);
        }
    }
}
