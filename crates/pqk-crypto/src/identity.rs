//! Long-term identity keypairs (ML-KEM-1024 + X25519).

use rand_core::CryptoRngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;
use crate::hybrid::{generate_mlkem_keypair, MLKEM_DK_LEN, MLKEM_EK_LEN, X25519_LEN};

/// Public half of an identity (shareable).
#[derive(Clone, Debug)]
pub struct PublicIdentity {
    pub ek_kem: Vec<u8>,
    pub pk_x: [u8; X25519_LEN],
    pub comment: String,
}

/// Private half of an identity (must be wrapped before disk).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PrivateIdentity {
    pub dk_kem: Vec<u8>,
    pub sk_x: [u8; X25519_LEN],
}

/// Fresh identity keypair.
#[derive(Clone)]
pub struct IdentityKeypair {
    pub public: PublicIdentity,
    pub private: PrivateIdentity,
}

/// Canonical public blob for fingerprint: kem_id||ecdh_id||ek_kem||pk_x
pub fn canonical_public_blob(ek_kem: &[u8], pk_x: &[u8; X25519_LEN]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + ek_kem.len() + X25519_LEN);
    v.push(0x01); // kem_id ML-KEM-1024
    v.push(0x02); // ecdh_id X25519
    v.extend_from_slice(ek_kem);
    v.extend_from_slice(pk_x);
    v
}

/// SHA-256 fingerprint of the canonical public blob.
pub fn fingerprint_public(ek_kem: &[u8], pk_x: &[u8; X25519_LEN]) -> [u8; 32] {
    let blob = canonical_public_blob(ek_kem, pk_x);
    let digest = Sha256::digest(&blob);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

impl PublicIdentity {
    pub fn fingerprint(&self) -> [u8; 32] {
        fingerprint_public(&self.ek_kem, &self.pk_x)
    }
}

/// Generate a new long-term identity.
pub fn generate_identity(
    rng: &mut impl CryptoRngCore,
    comment: impl Into<String>,
) -> Result<IdentityKeypair, CryptoError> {
    let (dk_kem, ek_kem) = generate_mlkem_keypair(rng);
    if dk_kem.len() != MLKEM_DK_LEN || ek_kem.len() != MLKEM_EK_LEN {
        return Err(CryptoError::Identity);
    }
    let sk = StaticSecret::random_from_rng(&mut *rng);
    let pk = X25519Public::from(&sk);
    Ok(IdentityKeypair {
        public: PublicIdentity {
            ek_kem,
            pk_x: *pk.as_bytes(),
            comment: comment.into(),
        },
        private: PrivateIdentity {
            dk_kem,
            sk_x: sk.to_bytes(),
        },
    })
}

/// Serialize PrivateBlob (architecture §3.9).
pub fn encode_private_blob(private: &PrivateIdentity) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 2 + private.dk_kem.len() + 32);
    out.extend_from_slice(&0u16.to_le_bytes()); // blob_version
    out.extend_from_slice(&(private.dk_kem.len() as u16).to_le_bytes());
    out.extend_from_slice(&private.dk_kem);
    out.extend_from_slice(&private.sk_x);
    out
}

/// Parse PrivateBlob.
pub fn decode_private_blob(bytes: &[u8]) -> Result<PrivateIdentity, CryptoError> {
    if bytes.len() < 4 + MLKEM_DK_LEN + X25519_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let version = u16::from_le_bytes([bytes[0], bytes[1]]);
    if version != 0 {
        return Err(CryptoError::Identity);
    }
    let dk_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    if dk_len != MLKEM_DK_LEN || bytes.len() != 4 + dk_len + X25519_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let mut dk_kem = bytes[4..4 + dk_len].to_vec();
    let mut sk_x = [0u8; X25519_LEN];
    sk_x.copy_from_slice(&bytes[4 + dk_len..]);
    let identity = PrivateIdentity {
        dk_kem: dk_kem.clone(),
        sk_x,
    };
    dk_kem.zeroize();
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn identity_fingerprint_stable() {
        let kp = generate_identity(&mut OsRng, "test").unwrap();
        let fp1 = kp.public.fingerprint();
        let fp2 = fingerprint_public(&kp.public.ek_kem, &kp.public.pk_x);
        assert_eq!(fp1, fp2);
        let blob = encode_private_blob(&kp.private);
        let decoded = decode_private_blob(&blob).unwrap();
        assert_eq!(decoded.dk_kem, kp.private.dk_kem);
        assert_eq!(decoded.sk_x, kp.private.sk_x);
    }
}
