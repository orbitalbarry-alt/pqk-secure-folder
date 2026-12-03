//! Argon2id passphrase wrapping for private identity blobs.

use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::CryptoRngCore;
use zeroize::Zeroize;

use crate::aead::{aead_decrypt, aead_encrypt, KEY_LEN};
use crate::error::CryptoError;

pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 65_536; // 64 MiB
pub const DEFAULT_ARGON2_TIME: u32 = 3;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 1;
pub const WRAP_NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 16;

/// Argon2id parameters used for key wrap.
#[derive(Clone, Debug)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
            iterations: DEFAULT_ARGON2_TIME,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }
}

/// Build Argon2 password input: passphrase || 0x00 || keyfile_bytes (keyfile optional).
pub fn argon2_password(passphrase: &[u8], keyfile: Option<&[u8]>) -> Vec<u8> {
    match keyfile {
        Some(kf) => {
            let mut v = Vec::with_capacity(passphrase.len() + 1 + kf.len());
            v.extend_from_slice(passphrase);
            v.push(0x00);
            v.extend_from_slice(kf);
            v
        }
        None => passphrase.to_vec(),
    }
}

fn derive_kw(
    password: &[u8],
    salt: &[u8],
    params: &Argon2Params,
) -> Result<[u8; KEY_LEN], CryptoError> {
    let p = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| CryptoError::Argon2(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut kw = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password, salt, &mut kw)
        .map_err(|e| CryptoError::Argon2(e.to_string()))?;
    Ok(kw)
}

/// Result of wrapping a private blob.
pub struct WrapResult {
    pub salt: Vec<u8>,
    pub nonce: [u8; WRAP_NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub params: Argon2Params,
}

/// Wrap with caller-provided salt and nonce (for AAD that includes those fields).
pub fn wrap_private_blob_with_salt_nonce(
    passphrase: &[u8],
    keyfile: Option<&[u8]>,
    params: &Argon2Params,
    salt: &[u8],
    nonce: &[u8; WRAP_NONCE_LEN],
    private_blob: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut password = argon2_password(passphrase, keyfile);
    let mut kw = derive_kw(&password, salt, params)?;
    password.zeroize();
    let ciphertext = aead_encrypt(&kw, nonce, aad, private_blob)?;
    kw.zeroize();
    Ok(ciphertext)
}

/// Wrap `private_blob` under passphrase (+ optional keyfile). `aad` binds header bytes.
///
/// Note: salt/nonce are chosen inside this function. If AAD must include salt/nonce,
/// generate them first, build AAD, then call [`wrap_private_blob_with_salt_nonce`].
pub fn wrap_private_blob(
    rng: &mut impl CryptoRngCore,
    passphrase: &[u8],
    keyfile: Option<&[u8]>,
    params: &Argon2Params,
    private_blob: &[u8],
    aad: &[u8],
) -> Result<WrapResult, CryptoError> {
    let mut salt = vec![0u8; SALT_LEN];
    rng.fill_bytes(&mut salt);
    let mut nonce = [0u8; WRAP_NONCE_LEN];
    rng.fill_bytes(&mut nonce);

    let ciphertext = wrap_private_blob_with_salt_nonce(
        passphrase,
        keyfile,
        params,
        &salt,
        &nonce,
        private_blob,
        aad,
    )?;

    Ok(WrapResult {
        salt,
        nonce,
        ciphertext,
        params: params.clone(),
    })
}

/// Unwrap private blob ciphertext.
pub fn unwrap_private_blob(
    passphrase: &[u8],
    keyfile: Option<&[u8]>,
    params: &Argon2Params,
    salt: &[u8],
    nonce: &[u8; WRAP_NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut password = argon2_password(passphrase, keyfile);
    let mut kw = derive_kw(&password, salt, params)?;
    password.zeroize();
    let pt = aead_decrypt(&kw, nonce, aad, ciphertext)?;
    kw.zeroize();
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn wrap_unwrap_roundtrip() {
        // Faster params for unit tests.
        let params = Argon2Params {
            memory_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        };
        let blob = b"private-blob-bytes-for-test!!!!!!!!!!!!";
        let aad = b"wrap-aad-header";
        let wrapped =
            wrap_private_blob(&mut OsRng, b"correct horse", None, &params, blob, aad).unwrap();
        let out = unwrap_private_blob(
            b"correct horse",
            None,
            &params,
            &wrapped.salt,
            &wrapped.nonce,
            &wrapped.ciphertext,
            aad,
        )
        .unwrap();
        assert_eq!(out, blob);
        assert!(unwrap_private_blob(
            b"wrong",
            None,
            &params,
            &wrapped.salt,
            &wrapped.nonce,
            &wrapped.ciphertext,
            aad,
        )
        .is_err());
    }
}
