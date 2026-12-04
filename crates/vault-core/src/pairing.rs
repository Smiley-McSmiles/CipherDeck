use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, VaultError};

/// Combined hybrid X25519 + ML-KEM-768 public key (32 + 1184 = 1216 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    pub x25519_pk: [u8; 32],
    pub ml_kem_ek: Vec<u8>,
}

/// Hybrid X25519 + ML-KEM-768 keypair.
pub struct HybridKemKeypair {
    x25519_sk: Zeroizing<[u8; 32]>,
    pub x25519_pk: [u8; 32],
    ml_kem_dk: Zeroizing<[u8; ml_kem_768::DK_LEN]>,
    pub ml_kem_ek: Vec<u8>,
}

/// Hybrid KEM encapsulation ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridCiphertext {
    pub x25519_ephemeral_pk: [u8; 32],
    pub ml_kem_ct: Vec<u8>,
}

/// Encrypted recovery key slot stored inside a v2 PQ vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySlot {
    pub slot_id: uuid::Uuid,
    pub created_at_ms: u64,
    pub kem_ct: HybridCiphertext,
    pub nonce: [u8; 24],
    pub wrapped_payload: Vec<u8>,
}

impl HybridKemKeypair {
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(seed.as_mut());
        Self::from_seed(&seed)
    }

    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        let hk = Hkdf::<Sha512>::new(None, seed);
        let mut okm = Zeroizing::new([0u8; 96]);
        hk.expand(b"cipherdeck-v2-hybrid-kem-keygen", okm.as_mut())
            .map_err(|e| VaultError::Crypto(format!("HKDF KEM keygen failed: {e}")))?;

        let mut x25519_bytes = Zeroizing::new([0u8; 32]);
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        x25519_bytes.copy_from_slice(&okm[0..32]);
        d.copy_from_slice(&okm[32..64]);
        z.copy_from_slice(&okm[64..96]);

        let x_secret = X25519StaticSecret::from(*x25519_bytes);
        let x_pub = X25519PublicKey::from(&x_secret);

        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
        Ok(Self {
            x25519_sk: x25519_bytes,
            x25519_pk: x_pub.to_bytes(),
            ml_kem_dk: Zeroizing::new(dk.into_bytes()),
            ml_kem_ek: ek.into_bytes().to_vec(),
        })
    }

    pub fn public_key(&self) -> HybridKemPublicKey {
        HybridKemPublicKey {
            x25519_pk: self.x25519_pk,
            ml_kem_ek: self.ml_kem_ek.clone(),
        }
    }
}

/// Encapsulate a 32-byte hybrid shared secret to a recipient's `HybridKemPublicKey`.
pub fn hybrid_encapsulate(
    recipient: &HybridKemPublicKey,
) -> Result<(HybridCiphertext, Zeroizing<[u8; 32]>)> {
    let ek_arr: [u8; ml_kem_768::EK_LEN] = recipient
        .ml_kem_ek
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::InvalidFormat("invalid ML-KEM-768 encapsulation key length".into()))?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|_| VaultError::InvalidFormat("invalid ML-KEM-768 encapsulation key".into()))?;
    let (ml_ss, ml_ct) = ek
        .try_encaps()
        .map_err(|_| VaultError::Crypto("ML-KEM-768 encaps failed".into()))?;

    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(eph_bytes.as_mut());
    let eph_sk = X25519StaticSecret::from(*eph_bytes);
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let peer_pk = X25519PublicKey::from(recipient.x25519_pk);
    let x_ss = eph_sk.diffie_hellman(&peer_pk);

    let shared = combine_hybrid_secrets(
        x_ss.as_bytes(),
        &ml_ss.into_bytes(),
        &eph_pk.to_bytes(),
        &recipient.x25519_pk,
    )?;

    Ok((
        HybridCiphertext {
            x25519_ephemeral_pk: eph_pk.to_bytes(),
            ml_kem_ct: ml_ct.into_bytes().to_vec(),
        },
        shared,
    ))
}

/// Decapsulate a `HybridCiphertext` using the recipient's `HybridKemKeypair`.
pub fn hybrid_decapsulate(
    kp: &HybridKemKeypair,
    ct: &HybridCiphertext,
) -> Result<Zeroizing<[u8; 32]>> {
    let ct_arr: [u8; ml_kem_768::CT_LEN] = ct
        .ml_kem_ct
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::InvalidFormat("invalid ML-KEM-768 ciphertext length".into()))?;
    let ml_ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
        .map_err(|_| VaultError::InvalidFormat("invalid ML-KEM-768 ciphertext".into()))?;
    let dk = ml_kem_768::DecapsKey::try_from_bytes(*kp.ml_kem_dk)
        .map_err(|_| VaultError::Crypto("invalid ML-KEM-768 decapsulation key".into()))?;
    let ml_ss = dk
        .try_decaps(&ml_ct)
        .map_err(|_| VaultError::AuthenticationFailed)?;

    let x_sk = X25519StaticSecret::from(*kp.x25519_sk);
    let eph_pk = X25519PublicKey::from(ct.x25519_ephemeral_pk);
    let x_ss = x_sk.diffie_hellman(&eph_pk);

    combine_hybrid_secrets(
        x_ss.as_bytes(),
        &ml_ss.into_bytes(),
        &ct.x25519_ephemeral_pk,
        &kp.x25519_pk,
    )
}

fn combine_hybrid_secrets(
    x_ss: &[u8; 32],
    ml_ss: &[u8; 32],
    eph_pk: &[u8; 32],
    recip_pk: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(128));
    ikm.extend_from_slice(x_ss);
    ikm.extend_from_slice(ml_ss);
    ikm.extend_from_slice(eph_pk);
    ikm.extend_from_slice(recip_pk);

    let hk = Hkdf::<Sha512>::new(None, &ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(b"cipherdeck-v2-x25519-mlkem768-shared", out.as_mut())
        .map_err(|e| VaultError::Crypto(format!("HKDF combine failed: {e}")))?;
    Ok(out)
}

/// Derive a 6-digit Short Authentication String (SAS) for pairing verification.
pub fn sas_6_digits(shared_secret: &[u8; 32]) -> String {
    let derived = blake3::derive_key("cipherdeck-v2-pairing-sas", shared_secret);
    let n = u32::from_be_bytes([derived[0], derived[1], derived[2], derived[3]]) % 1_000_000;
    format!("{n:06}")
}

/// Generate a fresh 256-bit recovery secret and wrap a payload using hybrid X25519 + ML-KEM-768.
pub fn create_recovery_slot(
    recovery_secret: &[u8; 32],
    payload: &[u8],
    created_at_ms: u64,
) -> Result<RecoverySlot> {
    let kp = HybridKemKeypair::from_seed(recovery_secret)?;
    let (kem_ct, shared) = hybrid_encapsulate(&kp.public_key())?;

    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);

    let cipher = XChaCha20Poly1305::new_from_slice(shared.as_slice())
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    let wrapped_payload = cipher
        .encrypt(XNonce::from_slice(&nonce), payload)
        .map_err(|_| VaultError::Crypto("recovery wrap failed".into()))?;

    Ok(RecoverySlot {
        slot_id: uuid::Uuid::new_v4(),
        created_at_ms,
        kem_ct,
        nonce,
        wrapped_payload,
    })
}

/// Unwrap a `RecoverySlot` using the 256-bit recovery secret.
pub fn unwrap_recovery_slot(
    recovery_secret: &[u8; 32],
    slot: &RecoverySlot,
) -> Result<Zeroizing<Vec<u8>>> {
    let kp = HybridKemKeypair::from_seed(recovery_secret)?;
    let shared = hybrid_decapsulate(&kp, &slot.kem_ct)?;
    let cipher = XChaCha20Poly1305::new_from_slice(shared.as_slice())
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    let pt = cipher
        .decrypt(XNonce::from_slice(&slot.nonce), slot.wrapped_payload.as_slice())
        .map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(Zeroizing::new(pt))
}

const B32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Format a 32-byte recovery secret as grouped Base32 (`XXXX-XXXX-...`) with a 1-byte BLAKE3 checksum.
pub fn format_recovery_code(secret: &[u8; 32]) -> String {
    let csum = blake3::hash(secret);
    let mut data = [0u8; 33];
    data[..32].copy_from_slice(secret);
    data[32] = csum.as_bytes()[0];

    let mut chars = String::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in &data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            chars.push(B32_ALPHABET[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        chars.push(B32_ALPHABET[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }

    let mut grouped = String::new();
    for (i, ch) in chars.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            grouped.push('-');
        }
        grouped.push(ch);
    }
    data.zeroize();
    grouped
}

/// Parse and checksum-verify a grouped Base32 recovery code back into a 32-byte secret.
pub fn parse_recovery_code(code: &str) -> Result<[u8; 32]> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for ch in code.chars() {
        if ch == '-' || ch.is_whitespace() {
            continue;
        }
        let val: u32 = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => return Err(VaultError::Validation("invalid character in recovery code".into())),
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    if out.len() != 33 {
        return Err(VaultError::Validation("invalid recovery code length".into()));
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&out[..32]);
    let expected = blake3::hash(&secret).as_bytes()[0];
    if out[32] != expected {
        secret.zeroize();
        return Err(VaultError::Validation("recovery code checksum mismatch".into()));
    }
    Ok(secret)
}
