//! Streaming encrypt/decrypt for single ciphertext objects.

use std::io::{Read, Write};

use pqk_crypto::{
    aead_decrypt, aead_encrypt, derive_chunk_key_nonce, derive_content_key, hybrid_decapsulate,
    hybrid_encapsulate, PrivateIdentity, PublicIdentity,
};
use rand_core::CryptoRngCore;
use zeroize::Zeroize;

use crate::aad::build_chunk_aad;
use crate::chunk::{encode_chunk_frame, read_chunk_frame, ChunkFrame};
use crate::constants::*;
use crate::error::FormatError;
use crate::header::{
    encode_cipher_header, header_fingerprint, read_cipher_header, CipherHeader, ObjectType,
    RecipientCapsule, FLAG_HAS_FILENAME,
};

#[derive(Clone, Debug)]
pub struct EncryptOptions {
    pub object_type: ObjectType,
    pub chunk_size: u32,
    pub path_aad: String,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            object_type: ObjectType::CipherFile,
            chunk_size: DEFAULT_CHUNK_SIZE,
            path_aad: String::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct DecryptOptions {
    pub expect_object: Option<ObjectType>,
}

#[derive(Clone, Debug)]
pub struct InspectInfo {
    pub object_type: ObjectType,
    pub format_version: u16,
    pub flags: u8,
    pub recipient_fingerprint: [u8; 32],
    pub chunk_size: u32,
    pub plaintext_len: u64,
    pub path_aad: String,
    pub header_fingerprint: [u8; 32],
}

/// Encrypt all bytes from `reader` into `writer` as a PQK ciphertext object.
pub fn encrypt_reader_to_writer<R: Read, W: Write>(
    rng: &mut impl CryptoRngCore,
    recipient: &PublicIdentity,
    reader: &mut R,
    writer: &mut W,
    opts: &EncryptOptions,
) -> Result<[u8; 32], FormatError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&opts.chunk_size) {
        return Err(FormatError::InvalidHeader("chunk_size".into()));
    }

    // Buffer plaintext for length (v0 stores plaintext_len in header).
    // For large trees this is per-file; streaming AEAD still processes chunk-wise after.
    let mut plaintext = Vec::new();
    reader.read_to_end(&mut plaintext)?;
    let plaintext_len = plaintext.len() as u64;

    let (capsule, mut k_root) = hybrid_encapsulate(rng, &recipient.ek_kem, &recipient.pk_x)?;
    let mut k_content = derive_content_key(&k_root)?;
    k_root.zeroize();

    let path_bytes = opts.path_aad.as_bytes().to_vec();
    let mut flags = 0u8;
    if !path_bytes.is_empty() {
        flags |= FLAG_HAS_FILENAME;
    }

    let header = CipherHeader {
        object_type: opts.object_type,
        flags,
        recipient_fingerprint: recipient.fingerprint(),
        capsule: RecipientCapsule::from(&capsule),
        chunk_size: opts.chunk_size,
        plaintext_len,
        path_aad: path_bytes,
    };
    let header_bytes = encode_cipher_header(&header)?;
    let hdr_fp = header_fingerprint(&header_bytes);
    writer.write_all(&header_bytes)?;

    if plaintext_len == 0 {
        k_content.zeroize();
        return Ok(hdr_fp);
    }

    let chunk_size = opts.chunk_size as usize;
    let mut index: u32 = 0;
    let mut offset = 0usize;
    while offset < plaintext.len() {
        let end = (offset + chunk_size).min(plaintext.len());
        let pt = &plaintext[offset..end];
        let pt_len = pt.len() as u32;
        let material = derive_chunk_key_nonce(&k_content, u64::from(index))?;
        let aad = build_chunk_aad(&header_bytes, index, pt_len, plaintext_len);
        let body = aead_encrypt(&material.key, &material.nonce, &aad, pt)?;
        let frame = ChunkFrame {
            chunk_index: index,
            pt_len,
            body,
        };
        let encoded = encode_chunk_frame(&frame)?;
        writer.write_all(&encoded)?;
        offset = end;
        index = index
            .checked_add(1)
            .ok_or_else(|| FormatError::InvalidChunk("chunk index overflow".into()))?;
    }

    plaintext.zeroize();
    k_content.zeroize();
    Ok(hdr_fp)
}

/// Decrypt a PQK ciphertext object from `reader` into `writer`.
pub fn decrypt_reader_to_writer<R: Read, W: Write>(
    identity: &PrivateIdentity,
    public_fingerprint: &[u8; 32],
    reader: &mut R,
    writer: &mut W,
    opts: &DecryptOptions,
) -> Result<(CipherHeader, [u8; 32]), FormatError> {
    let (header, header_bytes) = read_cipher_header(reader)?;
    if let Some(expect) = opts.expect_object {
        if header.object_type != expect {
            return Err(FormatError::UnsupportedObjectType(header.object_type as u8));
        }
    }
    if &header.recipient_fingerprint != public_fingerprint {
        return Err(FormatError::FingerprintMismatch);
    }

    let mut k_root = hybrid_decapsulate(
        &identity.dk_kem,
        &identity.sk_x,
        &header.capsule.to_hybrid(),
    )?;
    let mut k_content = derive_content_key(&k_root)?;
    k_root.zeroize();

    let hdr_fp = header_fingerprint(&header_bytes);
    let mut written: u64 = 0;
    let mut expected_index: u32 = 0;

    if header.plaintext_len == 0 {
        k_content.zeroize();
        return Ok((header, hdr_fp));
    }

    while let Some(frame) = read_chunk_frame(reader)? {
        if frame.chunk_index != expected_index {
            return Err(FormatError::InvalidChunk(format!(
                "expected index {expected_index}, got {}",
                frame.chunk_index
            )));
        }
        if frame.pt_len == 0 {
            return Err(FormatError::InvalidChunk(
                "zero pt_len forbidden unless empty file".into(),
            ));
        }
        if frame.pt_len as u64 > header.chunk_size as u64 {
            return Err(FormatError::InvalidChunk("pt_len > chunk_size".into()));
        }
        let material = derive_chunk_key_nonce(&k_content, u64::from(frame.chunk_index))?;
        let aad = build_chunk_aad(
            &header_bytes,
            frame.chunk_index,
            frame.pt_len,
            header.plaintext_len,
        );
        let mut pt = aead_decrypt(&material.key, &material.nonce, &aad, &frame.body)?;
        if pt.len() != frame.pt_len as usize {
            pt.zeroize();
            return Err(FormatError::InvalidChunk("pt length mismatch".into()));
        }
        writer.write_all(&pt)?;
        written += pt.len() as u64;
        pt.zeroize();
        expected_index = expected_index
            .checked_add(1)
            .ok_or_else(|| FormatError::InvalidChunk("chunk index overflow".into()))?;
        if written >= header.plaintext_len {
            break;
        }
    }

    if written != header.plaintext_len {
        return Err(FormatError::LengthMismatch);
    }
    k_content.zeroize();
    Ok((header, hdr_fp))
}

/// Inspect a ciphertext path without decrypting content.
pub fn inspect_path(path: &std::path::Path) -> Result<InspectInfo, FormatError> {
    let mut f = std::fs::File::open(path)?;
    let (header, header_bytes) = read_cipher_header(&mut f)?;
    let path_aad =
        String::from_utf8(header.path_aad.clone()).unwrap_or_else(|_| "<invalid utf-8>".into());
    Ok(InspectInfo {
        object_type: header.object_type,
        format_version: FORMAT_VERSION,
        flags: header.flags,
        recipient_fingerprint: header.recipient_fingerprint,
        chunk_size: header.chunk_size,
        plaintext_len: header.plaintext_len,
        path_aad,
        header_fingerprint: header_fingerprint(&header_bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqk_crypto::generate_identity;
    use rand::rngs::OsRng;
    use std::io::Cursor;

    #[test]
    fn empty_and_multichunk_roundtrip() {
        let kp = generate_identity(&mut OsRng, "t").unwrap();
        for data in [Vec::<u8>::new(), b"hi".to_vec(), vec![0xABu8; 2_000_000]] {
            let mut out = Vec::new();
            let opts = EncryptOptions {
                object_type: ObjectType::CipherFile,
                chunk_size: 64 * 1024,
                path_aad: "x/y.bin".into(),
            };
            encrypt_reader_to_writer(
                &mut OsRng,
                &kp.public,
                &mut Cursor::new(&data),
                &mut out,
                &opts,
            )
            .unwrap();
            let mut recovered = Vec::new();
            let fp = kp.public.fingerprint();
            decrypt_reader_to_writer(
                &kp.private,
                &fp,
                &mut Cursor::new(&out),
                &mut recovered,
                &DecryptOptions::default(),
            )
            .unwrap();
            assert_eq!(recovered, data);
        }
    }
}
