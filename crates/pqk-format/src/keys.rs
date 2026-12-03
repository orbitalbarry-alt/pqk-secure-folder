//! Public and wrapped private key file formats.

use crate::constants::*;
use crate::error::FormatError;
use pqk_crypto::{fingerprint_public, Argon2Params, PublicIdentity, MLKEM_EK_LEN, X25519_LEN};

#[derive(Clone, Debug)]
pub struct PublicKeyFile {
    pub identity: PublicIdentity,
}

#[derive(Clone, Debug)]
pub struct WrappedKeyFile {
    pub flags: u8,
    pub params: Argon2Params,
    pub salt: Vec<u8>,
    pub wrap_nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub fingerprint: [u8; 32],
}

pub fn encode_public_key(file: &PublicKeyFile) -> Result<Vec<u8>, FormatError> {
    let id = &file.identity;
    if id.ek_kem.len() != MLKEM_EK_LEN {
        return Err(FormatError::InvalidHeader("ek_kem length".into()));
    }
    let comment = id.comment.as_bytes();
    if comment.len() > u16::MAX as usize {
        return Err(FormatError::InvalidHeader("comment too long".into()));
    }
    let fp = fingerprint_public(&id.ek_kem, &id.pk_x);
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC_PUBLIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.push(OBJECT_TYPE_PUBLIC);
    out.push(0); // flags
    out.push(KEM_ID);
    out.push(ECDH_ID);
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    out.extend_from_slice(&(id.ek_kem.len() as u16).to_le_bytes());
    out.extend_from_slice(&id.ek_kem);
    out.extend_from_slice(&id.pk_x);
    out.extend_from_slice(&fp);
    Ok(out)
}

const OBJECT_TYPE_PUBLIC: u8 = 3;
const OBJECT_TYPE_WRAPPED: u8 = 4;

pub fn decode_public_key(data: &[u8]) -> Result<PublicKeyFile, FormatError> {
    if data.len() < 14 {
        return Err(FormatError::InvalidHeader("truncated public key".into()));
    }
    if &data[0..8] != MAGIC_PUBLIC {
        return Err(FormatError::BadMagic);
    }
    let ver = u16::from_le_bytes(data[8..10].try_into().unwrap());
    if ver != FORMAT_VERSION {
        return Err(FormatError::UnsupportedVersion(ver));
    }
    if data[10] != OBJECT_TYPE_PUBLIC {
        return Err(FormatError::UnsupportedObjectType(data[10]));
    }
    if data[11] != 0 {
        return Err(FormatError::UnknownFlags(data[11]));
    }
    if data[12] != KEM_ID || data[13] != ECDH_ID {
        return Err(FormatError::UnsupportedAlgorithm);
    }
    let mut offset = 14;
    if data.len() < offset + 2 {
        return Err(FormatError::InvalidHeader("truncated comment".into()));
    }
    let comment_len = u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap()) as usize;
    offset += 2;
    let after_comment = offset
        .checked_add(comment_len)
        .and_then(|n| n.checked_add(2))
        .ok_or_else(|| FormatError::InvalidHeader("comment length overflow".into()))?;
    if data.len() < after_comment {
        return Err(FormatError::InvalidHeader("truncated comment body".into()));
    }
    let comment = std::str::from_utf8(&data[offset..offset + comment_len])
        .map_err(|_| FormatError::InvalidHeader("comment utf-8".into()))?
        .to_string();
    offset += comment_len;
    let ek_len = u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap()) as usize;
    offset += 2;
    let after_keys = offset
        .checked_add(ek_len)
        .and_then(|n| n.checked_add(X25519_LEN))
        .and_then(|n| n.checked_add(32))
        .ok_or_else(|| FormatError::InvalidHeader("ek/pk length overflow".into()))?;
    if ek_len != MLKEM_EK_LEN || data.len() < after_keys {
        return Err(FormatError::InvalidHeader("ek/pk truncated".into()));
    }
    let ek_kem = data[offset..offset + ek_len].to_vec();
    offset += ek_len;
    let mut pk_x = [0u8; X25519_LEN];
    pk_x.copy_from_slice(&data[offset..offset + X25519_LEN]);
    offset += X25519_LEN;
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&data[offset..offset + 32]);
    let expected = fingerprint_public(&ek_kem, &pk_x);
    if fp != expected {
        return Err(FormatError::FingerprintMismatch);
    }
    Ok(PublicKeyFile {
        identity: PublicIdentity {
            ek_kem,
            pk_x,
            comment,
        },
    })
}

/// Encode wrapped key. `header_aad` is everything before ct_len||ciphertext (for wrap AEAD AAD).
/// Returns (file_bytes).
pub fn encode_wrapped_key(file: &WrappedKeyFile) -> Result<Vec<u8>, FormatError> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC_WRAPPED);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.push(OBJECT_TYPE_WRAPPED);
    out.push(file.flags);
    out.push(KEM_ID);
    out.push(ECDH_ID);
    out.push(AEAD_ID);
    out.push(PWD_KDF_ID);
    out.extend_from_slice(&file.params.memory_kib.to_le_bytes());
    out.extend_from_slice(&file.params.iterations.to_le_bytes());
    out.extend_from_slice(&file.params.parallelism.to_le_bytes());
    out.extend_from_slice(&(file.salt.len() as u16).to_le_bytes());
    out.extend_from_slice(&file.salt);
    out.extend_from_slice(&file.wrap_nonce);
    out.extend_from_slice(&(file.ciphertext.len() as u32).to_le_bytes());
    out.extend_from_slice(&file.ciphertext);
    out.extend_from_slice(&file.fingerprint);
    Ok(out)
}

/// Bytes used as wrap AAD: everything from magic through wrap_nonce inclusive (before ct_len).
pub fn wrapped_key_aad_prefix(file: &WrappedKeyFile) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC_WRAPPED);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.push(OBJECT_TYPE_WRAPPED);
    out.push(file.flags);
    out.push(KEM_ID);
    out.push(ECDH_ID);
    out.push(AEAD_ID);
    out.push(PWD_KDF_ID);
    out.extend_from_slice(&file.params.memory_kib.to_le_bytes());
    out.extend_from_slice(&file.params.iterations.to_le_bytes());
    out.extend_from_slice(&file.params.parallelism.to_le_bytes());
    out.extend_from_slice(&(file.salt.len() as u16).to_le_bytes());
    out.extend_from_slice(&file.salt);
    out.extend_from_slice(&file.wrap_nonce);
    out
}

pub fn decode_wrapped_key(data: &[u8]) -> Result<(WrappedKeyFile, Vec<u8>), FormatError> {
    if data.len() < 16 {
        return Err(FormatError::InvalidHeader("truncated wrapped key".into()));
    }
    if &data[0..8] != MAGIC_WRAPPED {
        return Err(FormatError::BadMagic);
    }
    let ver = u16::from_le_bytes(data[8..10].try_into().unwrap());
    if ver != FORMAT_VERSION {
        return Err(FormatError::UnsupportedVersion(ver));
    }
    if data[10] != OBJECT_TYPE_WRAPPED {
        return Err(FormatError::UnsupportedObjectType(data[10]));
    }
    let flags = data[11];
    if data[12] != KEM_ID || data[13] != ECDH_ID || data[14] != AEAD_ID || data[15] != PWD_KDF_ID {
        return Err(FormatError::UnsupportedAlgorithm);
    }
    let mut offset = 16;
    if data.len() < offset + 12 + 2 {
        return Err(FormatError::InvalidHeader("truncated argon params".into()));
    }
    let memory_kib = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
    offset += 4;
    let iterations = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
    offset += 4;
    let parallelism = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
    offset += 4;
    let salt_len = u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap()) as usize;
    offset += 2;
    let after_salt_nonce = offset
        .checked_add(salt_len)
        .and_then(|n| n.checked_add(12 + 4 + 32))
        .ok_or_else(|| FormatError::InvalidHeader("salt length overflow".into()))?;
    if data.len() < after_salt_nonce {
        return Err(FormatError::InvalidHeader("truncated salt/nonce".into()));
    }
    let salt = data[offset..offset + salt_len].to_vec();
    offset += salt_len;
    let mut wrap_nonce = [0u8; 12];
    wrap_nonce.copy_from_slice(&data[offset..offset + 12]);
    offset += 12;
    // AAD ends here
    let aad = data[..offset].to_vec();
    let ct_len = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
    offset += 4;
    let after_ct = offset
        .checked_add(ct_len)
        .and_then(|n| n.checked_add(32))
        .ok_or_else(|| FormatError::InvalidHeader("ciphertext length overflow".into()))?;
    if data.len() < after_ct {
        return Err(FormatError::InvalidHeader("truncated ciphertext".into()));
    }
    let ciphertext = data[offset..offset + ct_len].to_vec();
    offset += ct_len;
    let mut fingerprint = [0u8; 32];
    fingerprint.copy_from_slice(&data[offset..offset + 32]);

    Ok((
        WrappedKeyFile {
            flags,
            params: Argon2Params {
                memory_kib,
                iterations,
                parallelism,
            },
            salt,
            wrap_nonce,
            ciphertext,
            fingerprint,
        },
        aad,
    ))
}

/// Convenience: build wrapped file after crypto wrap (aad must match prefix).
pub fn build_wrapped_key_file(
    flags: u8,
    params: Argon2Params,
    salt: Vec<u8>,
    wrap_nonce: [u8; 12],
    ciphertext: Vec<u8>,
    fingerprint: [u8; 32],
) -> WrappedKeyFile {
    WrappedKeyFile {
        flags,
        params,
        salt,
        wrap_nonce,
        ciphertext,
        fingerprint,
    }
}

/// Re-export for callers that unwrap then decode PrivateBlob.
pub use pqk_crypto::{decode_private_blob, encode_private_blob};
