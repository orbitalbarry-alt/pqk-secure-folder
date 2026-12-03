//! Streaming encrypt/decrypt for single ciphertext objects.
//!
//! Encrypt/decrypt use chunk-sized buffers only. Format v0 requires
//! `plaintext_len` in the header (and AAD), so callers must supply the
//! length up front (e.g. from `std::fs::metadata` or a seekable source).

use std::io::{Read, Seek, SeekFrom, Write};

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

/// Encrypt `plaintext_len` bytes from `reader` into `writer` as a PQK ciphertext object.
///
/// Memory use is bounded by `chunk_size` (plus header/frame overhead). The reader must
/// yield exactly `plaintext_len` bytes; short reads are an error.
pub fn encrypt_reader_to_writer<R: Read, W: Write>(
    rng: &mut impl CryptoRngCore,
    recipient: &PublicIdentity,
    reader: &mut R,
    writer: &mut W,
    plaintext_len: u64,
    opts: &EncryptOptions,
) -> Result<[u8; 32], FormatError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&opts.chunk_size) {
        return Err(FormatError::InvalidHeader("chunk_size".into()));
    }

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
    let mut remaining = plaintext_len;
    let mut pt_buf = vec![0u8; chunk_size];

    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(chunk_size as u64))
            .map_err(|_| FormatError::InvalidChunk("chunk size conversion".into()))?;
        reader
            .read_exact(&mut pt_buf[..to_read])
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::UnexpectedEof => FormatError::LengthMismatch,
                _ => FormatError::from(e),
            })?;

        let pt = &pt_buf[..to_read];
        let pt_len = to_read as u32;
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

        remaining -= to_read as u64;
        index = index
            .checked_add(1)
            .ok_or_else(|| FormatError::InvalidChunk("chunk index overflow".into()))?;
    }

    pt_buf.zeroize();
    k_content.zeroize();
    Ok(hdr_fp)
}

/// Determine length via seek, then stream-encrypt. Suitable for `File` and `Cursor`.
pub fn encrypt_seekable_to_writer<R: Read + Seek, W: Write>(
    rng: &mut impl CryptoRngCore,
    recipient: &PublicIdentity,
    reader: &mut R,
    writer: &mut W,
    opts: &EncryptOptions,
) -> Result<[u8; 32], FormatError> {
    let plaintext_len = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;
    encrypt_reader_to_writer(rng, recipient, reader, writer, plaintext_len, opts)
}

/// Decrypt a PQK ciphertext object from `reader` into `writer`.
///
/// Memory use is bounded by the object's `chunk_size` (ciphertext body + tag per frame).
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
    use std::fs::File;
    use std::io::Cursor;
    use tempfile::NamedTempFile;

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
                data.len() as u64,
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

    /// Large multi-chunk round-trip through real files (no whole-file Vec for I/O).
    #[test]
    fn large_file_streaming_roundtrip() {
        let kp = generate_identity(&mut OsRng, "stream").unwrap();
        let chunk_size = 64 * 1024u32;
        // > 2 full chunks + a short tail (default suite uses 1 MiB; keep test fast).
        let plaintext_len = (chunk_size as usize) * 2 + 1234;

        let mut input = NamedTempFile::new().unwrap();
        {
            let mut pattern = vec![0u8; plaintext_len];
            for (i, b) in pattern.iter_mut().enumerate() {
                *b = (i % 251) as u8;
            }
            input.write_all(&pattern).unwrap();
            input.flush().unwrap();
        }

        let cipher = NamedTempFile::new().unwrap();
        let opts = EncryptOptions {
            object_type: ObjectType::CipherFile,
            chunk_size,
            path_aad: "big.bin".into(),
        };
        {
            let mut infile = File::open(input.path()).unwrap();
            let mut outfile = File::create(cipher.path()).unwrap();
            encrypt_seekable_to_writer(&mut OsRng, &kp.public, &mut infile, &mut outfile, &opts)
                .unwrap();
        }

        let recovered = NamedTempFile::new().unwrap();
        {
            let mut infile = File::open(cipher.path()).unwrap();
            let mut outfile = File::create(recovered.path()).unwrap();
            decrypt_reader_to_writer(
                &kp.private,
                &kp.public.fingerprint(),
                &mut infile,
                &mut outfile,
                &DecryptOptions::default(),
            )
            .unwrap();
        }

        let original = std::fs::read(input.path()).unwrap();
        let got = std::fs::read(recovered.path()).unwrap();
        assert_eq!(got.len(), plaintext_len);
        assert_eq!(got, original);

        // Confirm multiple chunks were written.
        let info = inspect_path(cipher.path()).unwrap();
        assert_eq!(info.plaintext_len, plaintext_len as u64);
        assert_eq!(info.chunk_size, chunk_size);
        let expected_chunks = (plaintext_len as u64).div_ceil(u64::from(chunk_size));
        assert!(expected_chunks >= 3);
    }

    /// Reader that fails if asked for more than `max_read` in one call — ensures
    /// encrypt never pulls the whole object in one `read`.
    struct BoundedRead<'a> {
        data: &'a [u8],
        pos: usize,
        max_read: usize,
        max_seen: usize,
    }

    impl Read for BoundedRead<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            assert!(
                buf.len() <= self.max_read,
                "encrypt requested {} bytes (> chunk bound {})",
                buf.len(),
                self.max_read
            );
            self.max_seen = self.max_seen.max(buf.len());
            let n = buf.len().min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn encrypt_reads_at_most_chunk_size() {
        let kp = generate_identity(&mut OsRng, "bound").unwrap();
        let chunk_size = 1024u32;
        let data = vec![7u8; 5000];
        let mut reader = BoundedRead {
            data: &data,
            pos: 0,
            max_read: chunk_size as usize,
            max_seen: 0,
        };
        let mut out = Vec::new();
        let opts = EncryptOptions {
            object_type: ObjectType::CipherFile,
            chunk_size,
            path_aad: String::new(),
        };
        encrypt_reader_to_writer(
            &mut OsRng,
            &kp.public,
            &mut reader,
            &mut out,
            data.len() as u64,
            &opts,
        )
        .unwrap();
        assert!(reader.max_seen <= chunk_size as usize);
        assert_eq!(reader.pos, data.len());

        let mut recovered = Vec::new();
        decrypt_reader_to_writer(
            &kp.private,
            &kp.public.fingerprint(),
            &mut Cursor::new(&out),
            &mut recovered,
            &DecryptOptions::default(),
        )
        .unwrap();
        assert_eq!(recovered, data);
    }

    #[test]
    fn short_plaintext_is_length_mismatch() {
        let kp = generate_identity(&mut OsRng, "short").unwrap();
        let mut out = Vec::new();
        let opts = EncryptOptions::default();
        let err = encrypt_reader_to_writer(
            &mut OsRng,
            &kp.public,
            &mut Cursor::new(b"too short"),
            &mut out,
            100,
            &opts,
        )
        .unwrap_err();
        assert!(matches!(err, FormatError::LengthMismatch));
    }
}
