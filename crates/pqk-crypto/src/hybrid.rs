//! Hybrid ML-KEM-1024 + X25519 encapsulation.

use kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem1024};
use rand_core::CryptoRngCore;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::Zeroize;

use crate::error::CryptoError;
use crate::kdf::{derive_root_key, RootKey};

pub const MLKEM_EK_LEN: usize = 1568;
pub const MLKEM_DK_LEN: usize = 3168;
pub const MLKEM_CT_LEN: usize = 1568;
pub const X25519_LEN: usize = 32;

type Ek = <MlKem1024 as KemCore>::EncapsulationKey;
type Dk = <MlKem1024 as KemCore>::DecapsulationKey;

/// Public capsule stored in ciphertext headers.
#[derive(Clone, Debug)]
pub struct HybridCapsule {
    pub ct_kem: Vec<u8>,
    pub eph_pk: [u8; X25519_LEN],
}

fn ek_from_bytes(bytes: &[u8]) -> Result<Ek, CryptoError> {
    if bytes.len() != MLKEM_EK_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let mut enc = Encoded::<Ek>::default();
    enc.copy_from_slice(bytes);
    Ok(Ek::from_bytes(&enc))
}

fn dk_from_bytes(bytes: &[u8]) -> Result<Dk, CryptoError> {
    if bytes.len() != MLKEM_DK_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let mut enc = Encoded::<Dk>::default();
    enc.copy_from_slice(bytes);
    Ok(Dk::from_bytes(&enc))
}

/// Encode ML-KEM encapsulation key bytes.
pub fn encode_ek(ek: &Ek) -> Vec<u8> {
    ek.as_bytes().to_vec()
}

/// Encode ML-KEM decapsulation key bytes.
pub fn encode_dk(dk: &Dk) -> Vec<u8> {
    dk.as_bytes().to_vec()
}

/// Generate an ML-KEM-1024 keypair (raw encoded bytes).
pub fn generate_mlkem_keypair(rng: &mut impl CryptoRngCore) -> (Vec<u8>, Vec<u8>) {
    let (dk, ek) = MlKem1024::generate(rng);
    (encode_dk(&dk), encode_ek(&ek))
}

/// Encapsulate to recipient public keys; returns capsule + `K_root`.
pub fn hybrid_encapsulate(
    rng: &mut impl CryptoRngCore,
    ek_kem: &[u8],
    pk_x: &[u8; X25519_LEN],
) -> Result<(HybridCapsule, RootKey), CryptoError> {
    let ek = ek_from_bytes(ek_kem)?;
    let (ct, ss_kem_arr) = ek.encapsulate(rng).map_err(|_| CryptoError::Kem)?;
    let mut ss_kem = [0u8; 32];
    ss_kem.copy_from_slice(ss_kem_arr.as_slice());

    let eph_sk = StaticSecret::random_from_rng(&mut *rng);
    let eph_pk = X25519Public::from(&eph_sk);
    let their_pk = X25519Public::from(*pk_x);
    let ss_x_shared = eph_sk.diffie_hellman(&their_pk);
    let mut ss_x = [0u8; 32];
    ss_x.copy_from_slice(ss_x_shared.as_bytes());
    // eph_sk drops and zeroizes via dalek zeroize feature

    let root = derive_root_key(&ss_kem, &ss_x)?;
    ss_kem.zeroize();
    ss_x.zeroize();

    Ok((
        HybridCapsule {
            ct_kem: ct.to_vec(),
            eph_pk: *eph_pk.as_bytes(),
        },
        root,
    ))
}

/// Decapsulate capsule with private keys; returns `K_root`.
pub fn hybrid_decapsulate(
    dk_kem: &[u8],
    sk_x: &[u8; X25519_LEN],
    capsule: &HybridCapsule,
) -> Result<RootKey, CryptoError> {
    if capsule.ct_kem.len() != MLKEM_CT_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let dk = dk_from_bytes(dk_kem)?;
    let mut ct = Ciphertext::<MlKem1024>::default();
    ct.copy_from_slice(&capsule.ct_kem);
    let ss_kem_arr = dk.decapsulate(&ct).map_err(|_| CryptoError::Kem)?;
    let mut ss_kem = [0u8; 32];
    ss_kem.copy_from_slice(ss_kem_arr.as_slice());

    let sk = StaticSecret::from(*sk_x);
    let eph_pk = X25519Public::from(capsule.eph_pk);
    let ss_x_shared = sk.diffie_hellman(&eph_pk);
    let mut ss_x = [0u8; 32];
    ss_x.copy_from_slice(ss_x_shared.as_bytes());

    let root = derive_root_key(&ss_kem, &ss_x)?;
    ss_kem.zeroize();
    ss_x.zeroize();
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn hybrid_roundtrip() {
        let (dk, ek) = generate_mlkem_keypair(&mut OsRng);
        let sk_x = StaticSecret::random_from_rng(OsRng);
        let pk_x = X25519Public::from(&sk_x);
        let pk_bytes = *pk_x.as_bytes();
        let sk_bytes = sk_x.to_bytes();

        let (capsule, root1) = hybrid_encapsulate(&mut OsRng, &ek, &pk_bytes).unwrap();
        let root2 = hybrid_decapsulate(&dk, &sk_bytes, &capsule).unwrap();
        assert_eq!(root1.0, root2.0);
        assert_eq!(capsule.ct_kem.len(), MLKEM_CT_LEN);
    }
}
