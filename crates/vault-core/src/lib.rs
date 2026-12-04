pub mod crypto;
pub mod error;
pub mod kdbx_import;
pub mod merge;
pub mod model;
pub mod pairing;
pub mod password_gen;
pub mod totp;

pub use crypto::{
    decrypt_vault, encrypt_vault, load_vault_file, peek_header, save_vault_file, sign_vault,
    verify_vault_signature, Credentials, DecryptedVault, KdfParams, SignatureVerification,
    VaultHeaderInfo,
};
pub use error::{Result, VaultError};
pub use kdbx_import::import_kdbx;
pub use merge::{
    merge_vaults, DedupeScope, MergeChange, MergeChangeKind, MergeOptions, MergeOutcome,
    SourceSummary, SourceVaultInput,
};
pub use model::{
    AttachmentRef, Card, CardKind, CustomFieldValue, DeviceIdentity, EmbeddedSyncConfig,
    FieldRevision, Hlc, LwwField, PasskeyCredential, SnapshotSignature, Vault,
    MAX_ATTACHMENT_BYTES,
};
pub use pairing::{
    create_recovery_slot, format_recovery_code, hybrid_decapsulate, hybrid_encapsulate,
    parse_recovery_code, sas_6_digits, unwrap_recovery_slot, HybridCiphertext, HybridKemKeypair,
    HybridKemPublicKey, RecoverySlot,
};
pub use password_gen::{
    estimate_entropy_bits, generate_password, strength_from_entropy, GeneratedPassword,
    GeneratorMode, PasswordGenConfig, StrengthLevel,
};
pub use totp::{decode_base32, generate_totp, parse_otpauth_uri, TotpAlgorithm, TotpCode, TotpConfig};
