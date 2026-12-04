use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as MlDsaKeyGen, SerDes as MlDsaSerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, VaultError};
use crate::model::{now_unix_ms, SnapshotSignature, Vault};

pub const FILE_MAGIC: [u8; 8] = *b"CDECK\x00\x01\x00";
pub const FILE_MAGIC_V2: [u8; 8] = *b"CDECK\x00\x02\x00";
pub const LEGACY_FILE_MAGIC: [u8; 8] = *b"WSAFE\x00\x01\x00";
pub const HEADER_LEN: usize = 96;
pub const HEADER_LEN_V2: usize = 128;
pub const PADDING_BUCKET: usize = 4096;
pub const FLAG_KEYFILE_USED: u32 = 1 << 0;
pub const FLAG_PQ_HYBRID: u32 = 1 << 1;
pub const FLAG_RECOVERY_WRAPPED: u32 = 1 << 2;
const ML_DSA_CONTEXT: &[u8] = b"cipherdeck-v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB (default: 65536 = 64 MiB, strong: 131072 = 128 MiB).
    pub m_cost_kib: u32,
    /// Time cost (iterations).
    pub t_cost: u32,
    /// Parallelism (lanes).
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::strong()
    }
}

impl KdfParams {
    pub fn strong() -> Self {
        Self {
            m_cost_kib: 131_072, // 128 MiB
            t_cost: 3,
            p_cost: 4,
        }
    }

    pub fn balanced() -> Self {
        Self {
            m_cost_kib: 65_536, // 64 MiB
            t_cost: 3,
            p_cost: 4,
        }
    }

    /// Fast preset for unit tests only.
    pub fn test_fast() -> Self {
        Self {
            m_cost_kib: 1024, // 1 MiB
            t_cost: 1,
            p_cost: 1,
        }
    }

    pub fn validate(&self) -> Result<()> {
        const MAX_M_COST_KIB: u32 = 1_048_576; // 1 GiB cap to prevent OOM from corrupted headers
        const MAX_T_COST: u32 = 64;
        const MAX_P_COST: u32 = 64;
        if !(8..=MAX_M_COST_KIB).contains(&self.m_cost_kib)
            || !(1..=MAX_T_COST).contains(&self.t_cost)
            || !(1..=MAX_P_COST).contains(&self.p_cost)
        {
            return Err(VaultError::InvalidFormat(format!(
                "out-of-bounds Argon2id parameters: m={} KiB, t={}, p={}",
                self.m_cost_kib, self.t_cost, self.p_cost
            )));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Credentials {
    pub password: Zeroizing<String>,
    pub keyfile_bytes: Option<Zeroizing<Vec<u8>>>,
}

impl Credentials {
    pub fn from_password(password: impl Into<String>) -> Self {
        Self {
            password: Zeroizing::new(password.into()),
            keyfile_bytes: None,
        }
    }

    pub fn with_keyfile(mut self, bytes: Vec<u8>) -> Self {
        self.keyfile_bytes = Some(Zeroizing::new(bytes));
        self
    }

    pub fn from_password_and_keyfile_path(
        password: impl Into<String>,
        keyfile: Option<&Path>,
    ) -> Result<Self> {
        let mut creds = Self::from_password(password);
        if let Some(kf) = keyfile {
            let data = fs::read(kf)?;
            creds = creds.with_keyfile(data);
        }
        Ok(creds)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureVerification {
    VerifiedTrusted,
    VerifiedUnknownDevice,
    InvalidSignature,
    Unsigned,
}

struct DerivedKeys {
    aes_key: Zeroizing<[u8; 32]>,
    chacha_key: Zeroizing<[u8; 32]>,
    commit_key: Zeroizing<[u8; 32]>,
}

fn derive_keys_v1(
    creds: &Credentials,
    salt: &[u8; 32],
    kdf: KdfParams,
) -> Result<DerivedKeys> {
    if creds.password.is_empty() && creds.keyfile_bytes.is_none() {
        return Err(VaultError::Validation(
            "password or keyfile is required".into(),
        ));
    }
    kdf.validate()?;

    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| VaultError::Crypto(format!("invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut argon_out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(creds.password.as_bytes(), salt, argon_out.as_mut())
        .map_err(|e| VaultError::Crypto(format!("Argon2id failure: {e}")))?;

    let mut kf_digest = Zeroizing::new([0u8; 32]);
    let hkdf_salt: Option<&[u8]> = if let Some(kf) = &creds.keyfile_bytes {
        let hash = blake3::hash(kf.as_slice());
        kf_digest.copy_from_slice(hash.as_bytes());
        Some(kf_digest.as_slice())
    } else {
        None
    };

    let hk = Hkdf::<Sha512>::new(hkdf_salt, argon_out.as_slice());
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(b"wsafe-v1-aes256gcm-xchacha20poly1305", okm.as_mut())
        .map_err(|e| VaultError::Crypto(format!("HKDF expansion failed: {e}")))?;

    let mut aes_key = Zeroizing::new([0u8; 32]);
    let mut chacha_key = Zeroizing::new([0u8; 32]);
    aes_key.copy_from_slice(&okm[0..32]);
    chacha_key.copy_from_slice(&okm[32..64]);

    Ok(DerivedKeys {
        aes_key,
        chacha_key,
        commit_key: Zeroizing::new([0u8; 32]),
    })
}

fn derive_keys_v2(
    creds: &Credentials,
    salt: &[u8; 32],
    kdf: KdfParams,
) -> Result<DerivedKeys> {
    if creds.password.is_empty() && creds.keyfile_bytes.is_none() {
        return Err(VaultError::Validation(
            "password or keyfile is required".into(),
        ));
    }
    kdf.validate()?;

    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(64))
        .map_err(|e| VaultError::Crypto(format!("invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut argon_out = Zeroizing::new([0u8; 64]);
    argon2
        .hash_password_into(creds.password.as_bytes(), salt, argon_out.as_mut())
        .map_err(|e| VaultError::Crypto(format!("Argon2id failure: {e}")))?;

    let mut kf_digest = Zeroizing::new([0u8; 64]);
    let hkdf_salt: Option<&[u8]> = if let Some(kf) = &creds.keyfile_bytes {
        let mut hasher = blake3::Hasher::new();
        hasher.update(kf.as_slice());
        hasher.finalize_xof().fill(kf_digest.as_mut());
        Some(kf_digest.as_slice())
    } else {
        None
    };

    let hk = Hkdf::<Sha512>::new(hkdf_salt, argon_out.as_slice());
    let mut okm = Zeroizing::new([0u8; 96]);
    hk.expand(b"cdeck-v2-pq-aes256gcm-xchacha20poly1305", okm.as_mut())
        .map_err(|e| VaultError::Crypto(format!("HKDF expansion failed: {e}")))?;

    let mut aes_key = Zeroizing::new([0u8; 32]);
    let mut chacha_key = Zeroizing::new([0u8; 32]);
    let mut commit_key = Zeroizing::new([0u8; 32]);
    aes_key.copy_from_slice(&okm[0..32]);
    chacha_key.copy_from_slice(&okm[32..64]);
    commit_key.copy_from_slice(&okm[64..96]);

    Ok(DerivedKeys {
        aes_key,
        chacha_key,
        commit_key,
    })
}

/// Canonical view of the vault for hybrid Ed25519 + ML-DSA-65 signing (excludes `snapshot_signature`).
#[derive(Serialize)]
struct VaultSignableV1<'a> {
    format_version: u32,
    vault_name: &'a crate::model::LwwField<String>,
    device_id: &'a uuid::Uuid,
    device_name: &'a str,
    trusted_devices: &'a std::collections::BTreeMap<uuid::Uuid, crate::model::DeviceIdentity>,
    cards: &'a std::collections::BTreeMap<uuid::Uuid, crate::model::Card>,
    blobs: &'a std::collections::BTreeMap<String, Vec<u8>>,
}

#[derive(Serialize)]
struct VaultSignableV2<'a> {
    format_version: u32,
    vault_name: &'a crate::model::LwwField<String>,
    device_id: &'a uuid::Uuid,
    device_name: &'a str,
    trusted_devices: &'a std::collections::BTreeMap<uuid::Uuid, crate::model::DeviceIdentity>,
    cards: &'a std::collections::BTreeMap<uuid::Uuid, crate::model::Card>,
    purged_cards: &'a std::collections::BTreeMap<uuid::Uuid, crate::model::Hlc>,
    blobs: &'a std::collections::BTreeMap<String, Vec<u8>>,
    recovery_slots: &'a [crate::pairing::RecoverySlot],
}

fn canonical_vault_bytes(vault: &Vault, v2: bool) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    if v2 {
        let view = VaultSignableV2 {
            format_version: vault.format_version,
            vault_name: &vault.vault_name,
            device_id: &vault.device_id,
            device_name: &vault.device_name,
            trusted_devices: &vault.trusted_devices,
            cards: &vault.cards,
            purged_cards: &vault.purged_cards,
            blobs: &vault.blobs,
            recovery_slots: &vault.recovery_slots,
        };
        ciborium::into_writer(&view, &mut buf)
            .map_err(|e| VaultError::Serialization(e.to_string()))?;
    } else {
        let view = VaultSignableV1 {
            format_version: vault.format_version,
            vault_name: &vault.vault_name,
            device_id: &vault.device_id,
            device_name: &vault.device_name,
            trusted_devices: &vault.trusted_devices,
            cards: &vault.cards,
            blobs: &vault.blobs,
        };
        ciborium::into_writer(&view, &mut buf)
            .map_err(|e| VaultError::Serialization(e.to_string()))?;
    }
    Ok(buf)
}

/// Sign the vault's current state using hybrid Ed25519 + ML-DSA-65 (FIPS 204).
pub fn sign_vault(vault: &mut Vault) -> Result<()> {
    vault.format_version = Vault::CURRENT_FORMAT_VERSION;
    if vault.pq_signing_seed == [0u8; 32] {
        OsRng.fill_bytes(&mut vault.pq_signing_seed);
    }

    let signing_key = SigningKey::from_bytes(&vault.signing_seed);
    let verifying_key = signing_key.verifying_key();
    let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&vault.pq_signing_seed);
    let ml_pk_bytes = ml_pk.into_bytes().to_vec();

    // Ensure local device entry in trusted_devices carries our ML-DSA-65 pubkey
    if let Some(dev) = vault.trusted_devices.get_mut(&vault.device_id) {
        if dev.ml_dsa_pubkey.is_empty() {
            dev.ml_dsa_pubkey = ml_pk_bytes.clone();
        }
    }

    let payload = canonical_vault_bytes(vault, true)?;
    let sig = signing_key.sign(&payload);
    let pq_sig = ml_sk
        .try_sign(&payload, ML_DSA_CONTEXT)
        .map_err(|_| VaultError::Crypto("ML-DSA-65 signing failed".into()))?;

    vault.snapshot_signature = Some(SnapshotSignature {
        signer_device_id: vault.device_id,
        signer_name: vault.device_name.clone(),
        signer_pubkey: verifying_key.to_bytes(),
        signer_pq_pubkey: ml_pk_bytes,
        signed_at_ms: now_unix_ms(),
        signature: sig.to_bytes().to_vec(),
        pq_signature: pq_sig.to_vec(),
    });
    Ok(())
}

/// Verify the hybrid Ed25519 + ML-DSA-65 (or legacy v1 Ed25519) signature on a decrypted vault.
pub fn verify_vault_signature(vault: &Vault) -> SignatureVerification {
    let Some(snap) = &vault.snapshot_signature else {
        return SignatureVerification::Unsigned;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&snap.signer_pubkey) else {
        return SignatureVerification::InvalidSignature;
    };
    let Ok(sig) = Signature::from_slice(&snap.signature) else {
        return SignatureVerification::InvalidSignature;
    };

    let is_hybrid = !snap.pq_signature.is_empty() && !snap.signer_pq_pubkey.is_empty();
    let Ok(payload) = canonical_vault_bytes(vault, is_hybrid) else {
        return SignatureVerification::InvalidSignature;
    };
    if verifying_key.verify(&payload, &sig).is_err() {
        return SignatureVerification::InvalidSignature;
    }

    if is_hybrid {
        let Ok(pk_arr): std::result::Result<[u8; ml_dsa_65::PK_LEN], _> =
            snap.signer_pq_pubkey.as_slice().try_into()
        else {
            return SignatureVerification::InvalidSignature;
        };
        let Ok(ml_pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
            return SignatureVerification::InvalidSignature;
        };
        let Ok(sig_arr): std::result::Result<[u8; ml_dsa_65::SIG_LEN], _> =
            snap.pq_signature.as_slice().try_into()
        else {
            return SignatureVerification::InvalidSignature;
        };
        if !ml_pk.verify(&payload, &sig_arr, ML_DSA_CONTEXT) {
            return SignatureVerification::InvalidSignature;
        }
    }

    match vault.trusted_devices.get(&snap.signer_device_id) {
        Some(dev) if dev.ed25519_pubkey == snap.signer_pubkey => {
            if is_hybrid && !dev.ml_dsa_pubkey.is_empty() && dev.ml_dsa_pubkey != snap.signer_pq_pubkey {
                SignatureVerification::InvalidSignature
            } else {
                SignatureVerification::VerifiedTrusted
            }
        }
        _ => SignatureVerification::VerifiedUnknownDevice,
    }
}

fn pad_to_bucket(compressed: &[u8]) -> Vec<u8> {
    let raw_len = compressed.len();
    let total_needed = 4 + raw_len;
    let padded_len = total_needed.div_ceil(PADDING_BUCKET) * PADDING_BUCKET;
    let mut out = vec![0u8; padded_len];
    out[0..4].copy_from_slice(&(raw_len as u32).to_le_bytes());
    out[4..4 + raw_len].copy_from_slice(compressed);
    if padded_len > total_needed {
        OsRng.fill_bytes(&mut out[total_needed..]);
    }
    out
}

fn unpad_from_bucket(padded: &[u8]) -> Result<&[u8]> {
    if padded.len() < 4 {
        return Err(VaultError::InvalidFormat("truncated padded payload".into()));
    }
    let raw_len = u32::from_le_bytes(padded[0..4].try_into().unwrap()) as usize;
    if 4 + raw_len > padded.len() {
        return Err(VaultError::InvalidFormat("invalid padded payload length".into()));
    }
    Ok(&padded[4..4 + raw_len])
}

#[derive(Debug, Clone, Copy)]
pub struct VaultHeaderInfo {
    pub version: u32,
    pub kdf: KdfParams,
    pub keyfile_used: bool,
    pub pq_hybrid: bool,
}

pub fn peek_header(bytes: &[u8]) -> Result<VaultHeaderInfo> {
    if bytes.len() < HEADER_LEN {
        return Err(VaultError::InvalidFormat("file too short for header".into()));
    }
    let magic = &bytes[0..8];
    let is_v2 = magic == FILE_MAGIC_V2;
    let is_v1 = magic == FILE_MAGIC || magic == LEGACY_FILE_MAGIC;
    if !is_v2 && !is_v1 {
        return Err(VaultError::InvalidFormat("not a .cdeck vault file".into()));
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if is_v2 {
        if version != Vault::CURRENT_FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        if bytes.len() < HEADER_LEN_V2 {
            return Err(VaultError::InvalidFormat("file too short for v2 header".into()));
        }
    } else if version != Vault::V1_FORMAT_VERSION {
        return Err(VaultError::UnsupportedVersion(version));
    }
    let m_cost_kib = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let t_cost = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let p_cost = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
    let kdf = KdfParams {
        m_cost_kib,
        t_cost,
        p_cost,
    };
    kdf.validate()?;
    Ok(VaultHeaderInfo {
        version,
        kdf,
        keyfile_used: (flags & FLAG_KEYFILE_USED) != 0,
        pq_hybrid: is_v2 || (flags & FLAG_PQ_HYBRID) != 0,
    })
}

/// Sign (hybrid Ed25519 + ML-DSA-65) and encrypt a vault into the `.cdeck` v2 PQ binary format.
pub fn encrypt_vault(
    vault: &mut Vault,
    creds: &Credentials,
    kdf: KdfParams,
) -> Result<Vec<u8>> {
    sign_vault(vault)?;

    let mut cbor = Zeroizing::new(Vec::new());
    ciborium::into_writer(vault, &mut *cbor)
        .map_err(|e| VaultError::Serialization(e.to_string()))?;

    let compressed = Zeroizing::new(
        zstd::encode_all(cbor.as_slice(), 3)
            .map_err(|e| VaultError::Serialization(format!("zstd compress: {e}")))?,
    );
    let mut padded = pad_to_bucket(&compressed);

    let mut salt = [0u8; 32];
    let mut inner_nonce = [0u8; 12];
    let mut outer_nonce = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut inner_nonce);
    OsRng.fill_bytes(&mut outer_nonce);

    let mut flags: u32 = FLAG_PQ_HYBRID;
    if creds.keyfile_bytes.is_some() {
        flags |= FLAG_KEYFILE_USED;
    }
    if !vault.recovery_slots.is_empty() {
        flags |= FLAG_RECOVERY_WRAPPED;
    }

    let keys = derive_keys_v2(creds, &salt, kdf)?;

    let mut header = [0u8; HEADER_LEN_V2];
    header[0..8].copy_from_slice(&FILE_MAGIC_V2);
    header[8..12].copy_from_slice(&Vault::CURRENT_FORMAT_VERSION.to_le_bytes());
    header[12..16].copy_from_slice(&kdf.m_cost_kib.to_le_bytes());
    header[16..20].copy_from_slice(&kdf.t_cost.to_le_bytes());
    header[20..24].copy_from_slice(&kdf.p_cost.to_le_bytes());
    header[24..28].copy_from_slice(&flags.to_le_bytes());
    header[28..60].copy_from_slice(&salt);
    header[60..72].copy_from_slice(&inner_nonce);
    header[72..96].copy_from_slice(&outer_nonce);
    let commit_tag = blake3::keyed_hash(&keys.commit_key, &header[0..96]);
    header[96..128].copy_from_slice(commit_tag.as_bytes());

    let aes = Aes256Gcm::new_from_slice(keys.aes_key.as_slice())
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    let mut inner_ct = aes
        .encrypt(
            AesNonce::from_slice(&inner_nonce),
            Payload {
                msg: &padded,
                aad: &header,
            },
        )
        .map_err(|_| VaultError::Crypto("inner AES-256-GCM encryption failed".into()))?;
    padded.zeroize();

    let chacha = XChaCha20Poly1305::new_from_slice(keys.chacha_key.as_slice())
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    let outer_ct = chacha
        .encrypt(
            XNonce::from_slice(&outer_nonce),
            Payload {
                msg: &inner_ct,
                aad: &header,
            },
        )
        .map_err(|_| VaultError::Crypto("outer XChaCha20-Poly1305 encryption failed".into()))?;
    inner_ct.zeroize();

    let mut out = Vec::with_capacity(HEADER_LEN_V2 + outer_ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&outer_ct);
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct DecryptedVault {
    pub vault: Vault,
    pub header: VaultHeaderInfo,
    pub signature: SignatureVerification,
}

/// Decrypt a `.cdeck` (v1 or v2 PQ) vault file and verify its AEAD tags + signature.
pub fn decrypt_vault(bytes: &[u8], creds: &Credentials) -> Result<DecryptedVault> {
    let header_info = peek_header(bytes)?;
    let hdr_len = if header_info.version >= 2 {
        HEADER_LEN_V2
    } else {
        HEADER_LEN
    };
    let header = &bytes[0..hdr_len];
    let outer_ct = &bytes[hdr_len..];

    let mut salt = [0u8; 32];
    let mut inner_nonce = [0u8; 12];
    let mut outer_nonce = [0u8; 24];
    salt.copy_from_slice(&header[28..60]);
    inner_nonce.copy_from_slice(&header[60..72]);
    outer_nonce.copy_from_slice(&header[72..96]);

    let keys = if header_info.version >= 2 {
        let k = derive_keys_v2(creds, &salt, header_info.kdf)?;
        let expected_tag = blake3::keyed_hash(&k.commit_key, &header[0..96]);
        let actual_tag = blake3::Hash::from_bytes(header[96..128].try_into().unwrap());
        if expected_tag != actual_tag {
            return Err(VaultError::AuthenticationFailed);
        }
        k
    } else {
        derive_keys_v1(creds, &salt, header_info.kdf)?
    };

    let chacha = XChaCha20Poly1305::new_from_slice(keys.chacha_key.as_slice())
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    let mut inner_ct = chacha
        .decrypt(
            XNonce::from_slice(&outer_nonce),
            Payload {
                msg: outer_ct,
                aad: header,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;

    let aes = Aes256Gcm::new_from_slice(keys.aes_key.as_slice())
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    let padded = Zeroizing::new(
        aes.decrypt(
            AesNonce::from_slice(&inner_nonce),
            Payload {
                msg: &inner_ct,
                aad: header,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?,
    );
    inner_ct.zeroize();

    let compressed = unpad_from_bucket(padded.as_slice())?;
    let cbor = Zeroizing::new(
        zstd::decode_all(compressed)
            .map_err(|e| VaultError::InvalidFormat(format!("zstd decompress: {e}")))?,
    );
    let vault: Vault = ciborium::from_reader(cbor.as_slice())
        .map_err(|e| VaultError::InvalidFormat(format!("cbor decode: {e}")))?;

    let signature = verify_vault_signature(&vault);
    Ok(DecryptedVault {
        vault,
        header: header_info,
        signature,
    })
}

/// Atomically save an encrypted `.cdeck` v2 file with `0600` permissions.
/// If an existing `v1` file is being auto-upgraded, writes a `.v1.bak` backup first
/// and round-trip verifies the new `v2` payload before replacing the live file.
pub fn save_vault_file(
    path: &Path,
    vault: &mut Vault,
    creds: &Credentials,
    kdf: KdfParams,
) -> Result<()> {
    let bytes = encrypt_vault(vault, creds, kdf)?;
    // Round-trip verify before overwriting the live vault file
    let _ = decrypt_vault(&bytes, creds)?;

    if let Ok(existing) = fs::read(path) {
        if existing.len() >= 8
            && (existing[0..8] == FILE_MAGIC || existing[0..8] == LEGACY_FILE_MAGIC)
        {
            let bak_path = path.with_extension("cdeck.v1.bak");
            if !bak_path.exists() {
                write_bytes_0600_atomic(&bak_path, &existing)?;
            }
        }
    }

    write_bytes_0600_atomic(path, &bytes)
}

fn write_bytes_0600_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("vault"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

pub fn load_vault_file(path: &Path, creds: &Credentials) -> Result<DecryptedVault> {
    let bytes = fs::read(path)?;
    decrypt_vault(&bytes, creds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Card, EmbeddedSyncConfig, LwwField};

    #[test]
    fn legacy_cdeck_without_sync_config_loads_and_upgrades_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.cdeck");
        let creds = Credentials::from_password("master-password-123");

        let mut vault = Vault::new("Legacy Vault", "workstation");
        let mut card = Card::new_login(vault.device_id, &vault.device_name, "GitHub");
        card.username = LwwField::new("alice".into(), card.title.hlc, &vault.device_name);
        card.password = LwwField::new("s3cr3t!".into(), card.title.hlc, &vault.device_name);
        let card_id = vault.add_card(card);
        vault.sync_config = None;

        // With skip_serializing_if = "Option::is_none", the CBOR payload has no `sync_config` key.
        save_vault_file(&path, &mut vault, &creds, KdfParams::test_fast()).unwrap();

        let dec_legacy = load_vault_file(&path, &creds).unwrap();
        assert_eq!(dec_legacy.signature, SignatureVerification::VerifiedTrusted);
        assert!(dec_legacy.vault.sync_config.is_none());
        assert_eq!(dec_legacy.vault.vault_name.value, "Legacy Vault");
        let loaded_card = dec_legacy.vault.cards.get(&card_id).unwrap();
        assert_eq!(loaded_card.title.value, "GitHub");
        assert_eq!(loaded_card.username.value, "alice");
        assert_eq!(loaded_card.password.value, "s3cr3t!");

        // Upgrade by attaching EmbeddedSyncConfig and saving again.
        let mut upgraded = dec_legacy.vault;
        let emb = EmbeddedSyncConfig {
            server_url: "https://vault.example.com".into(),
            vault_id: "legacy".into(),
            username: "alice".into(),
            auth_token: "cds_token_123".into(),
        };
        upgraded.sync_config = Some(emb.clone());
        save_vault_file(&path, &mut upgraded, &creds, KdfParams::test_fast()).unwrap();

        let dec_upgraded = load_vault_file(&path, &creds).unwrap();
        assert_eq!(dec_upgraded.signature, SignatureVerification::VerifiedTrusted);
        assert_eq!(dec_upgraded.vault.sync_config, Some(emb));
        assert_eq!(dec_upgraded.vault.vault_name.value, "Legacy Vault");
        assert_eq!(dec_upgraded.vault.cards.len(), 1);
        let reloaded_card = dec_upgraded.vault.cards.get(&card_id).unwrap();
        assert_eq!(reloaded_card.title.value, "GitHub");
        assert_eq!(reloaded_card.username.value, "alice");
        assert_eq!(reloaded_card.password.value, "s3cr3t!");
    }
}
