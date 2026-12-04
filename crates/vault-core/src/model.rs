use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, VaultError};
use crate::pairing::RecoverySlot;
use crate::totp::TotpConfig;

/// Maximum allowed size of a single attachment in bytes (strictly less than 1 MiB).
pub const MAX_ATTACHMENT_BYTES: usize = 1024 * 1024;

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Hybrid Logical Clock for deterministic, total-ordered field-level CRDT merges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Hlc {
    pub unix_ms: u64,
    pub counter: u32,
    pub device_id: Uuid,
}

impl Hlc {
    pub fn new(unix_ms: u64, counter: u32, device_id: Uuid) -> Self {
        Self {
            unix_ms,
            counter,
            device_id,
        }
    }

    pub fn now(device_id: Uuid) -> Self {
        Self {
            unix_ms: now_unix_ms(),
            counter: 0,
            device_id,
        }
    }

    /// Advance the local clock monotonically past any observed HLC.
    pub fn tick(prev: Option<Hlc>, device_id: Uuid) -> Self {
        let physical = now_unix_ms();
        match prev {
            Some(p) if p.unix_ms >= physical => Self {
                unix_ms: p.unix_ms,
                counter: p.counter.saturating_add(1),
                device_id,
            },
            _ => Self {
                unix_ms: physical,
                counter: 0,
                device_id,
            },
        }
    }
}

/// A historical revision of a single field when overwritten by a newer edit or merge conflict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldRevision<T> {
    pub value: T,
    pub hlc: Hlc,
    pub author_device: String,
}

/// Last-Write-Wins Register with bounded per-field revision history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LwwField<T> {
    pub value: T,
    pub hlc: Hlc,
    pub author_device: String,
    #[serde(default)]
    pub history: Vec<FieldRevision<T>>,
}

impl<T: Clone + PartialEq> LwwField<T> {
    pub fn new(value: T, hlc: Hlc, author_device: impl Into<String>) -> Self {
        Self {
            value,
            hlc,
            author_device: author_device.into(),
            history: Vec::new(),
        }
    }

    pub fn set(&mut self, new_value: T, device_id: Uuid, device_name: &str, max_history: usize) -> bool {
        if self.value == new_value {
            return false;
        }
        let next_hlc = Hlc::tick(Some(self.hlc), device_id);
        let prev = FieldRevision {
            value: self.value.clone(),
            hlc: self.hlc,
            author_device: self.author_device.clone(),
        };
        self.history.insert(0, prev);
        if max_history > 0 && self.history.len() > max_history {
            self.history.truncate(max_history);
        }
        self.value = new_value;
        self.hlc = next_hlc;
        self.author_device = device_name.to_string();
        true
    }

    /// Merge another LWW field into self. Returns `true` if `self.value` changed.
    pub fn merge_from(&mut self, other: &LwwField<T>, max_history: usize) -> bool {
        let mut changed = false;

        // Combine histories without duplicating identical (hlc, value) entries
        let mut all_revs: Vec<FieldRevision<T>> = Vec::with_capacity(
            self.history.len() + other.history.len() + 1,
        );
        all_revs.extend(self.history.iter().cloned());
        all_revs.extend(other.history.iter().cloned());

        if other.hlc > self.hlc {
            if self.value != other.value {
                all_revs.push(FieldRevision {
                    value: self.value.clone(),
                    hlc: self.hlc,
                    author_device: self.author_device.clone(),
                });
                changed = true;
            }
            self.value = other.value.clone();
            self.hlc = other.hlc;
            self.author_device = other.author_device.clone();
        } else if other.hlc < self.hlc && other.value != self.value {
            all_revs.push(FieldRevision {
                value: other.value.clone(),
                hlc: other.hlc,
                author_device: other.author_device.clone(),
            });
        }

        // Deduplicate & sort newest first, excluding current value if same HLC
        all_revs.sort_by(|a, b| b.hlc.cmp(&a.hlc));
        all_revs.dedup_by(|a, b| a.hlc == b.hlc && a.value == b.value);
        all_revs.retain(|r| r.hlc != self.hlc);
        if max_history > 0 && all_revs.len() > max_history {
            all_revs.truncate(max_history);
        }
        self.history = all_revs;
        changed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CardKind {
    #[default]
    Login,
    Note,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CustomFieldValue {
    pub value: String,
    pub secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AttachmentRef {
    pub blake3_hex: String,
    pub filename: String,
    pub size: u64,
}

fn default_empty_lww_string() -> LwwField<String> {
    LwwField::new(String::new(), Hlc::new(0, 0, Uuid::nil()), "")
}

fn default_none_lww_totp() -> LwwField<Option<TotpConfig>> {
    LwwField::new(None, Hlc::new(0, 0, Uuid::nil()), "")
}

fn is_default_none_lww_totp(f: &LwwField<Option<TotpConfig>>) -> bool {
    f.value.is_none()
        && f.hlc == Hlc::new(0, 0, Uuid::nil())
        && f.author_device.is_empty()
        && f.history.is_empty()
}

fn default_empty_lww_passkeys() -> LwwField<Vec<PasskeyCredential>> {
    LwwField::new(Vec::new(), Hlc::new(0, 0, Uuid::nil()), "")
}

fn is_default_empty_lww_passkeys(f: &LwwField<Vec<PasskeyCredential>>) -> bool {
    f.value.is_empty()
        && f.hlc == Hlc::new(0, 0, Uuid::nil())
        && f.author_device.is_empty()
        && f.history.is_empty()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredential {
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: String,
    pub credential_id: Vec<u8>,
    #[serde(default)]
    pub user_handle: Vec<u8>,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub private_key_pkcs8: Vec<u8>,
    #[serde(default)]
    pub sign_count: u32,
    #[serde(default)]
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    pub id: Uuid,
    pub kind: LwwField<CardKind>,
    pub title: LwwField<String>,
    pub username: LwwField<String>,
    pub password: LwwField<String>,
    #[serde(default = "default_empty_lww_string")]
    pub email: LwwField<String>,
    pub url: LwwField<String>,
    pub notes_markdown: LwwField<String>,
    pub folder: LwwField<String>,
    pub tags: LwwField<Vec<String>>,
    pub favorite: LwwField<bool>,
    #[serde(default = "default_empty_lww_string")]
    pub icon_color: LwwField<String>,
    #[serde(default)]
    pub custom_fields: BTreeMap<String, LwwField<CustomFieldValue>>,
    #[serde(default)]
    pub attachments: BTreeMap<String, LwwField<AttachmentRef>>,
    #[serde(default = "default_none_lww_totp", skip_serializing_if = "is_default_none_lww_totp")]
    pub totp: LwwField<Option<TotpConfig>>,
    #[serde(default = "default_empty_lww_passkeys", skip_serializing_if = "is_default_empty_lww_passkeys")]
    pub passkeys: LwwField<Vec<PasskeyCredential>>,
    pub created_at_ms: u64,
    #[serde(default)]
    pub deleted: Option<Hlc>,
}

impl Card {
    pub fn new_login(device_id: Uuid, device_name: &str, title: impl Into<String>) -> Self {
        Self::new(CardKind::Login, device_id, device_name, title)
    }

    pub fn new_note(device_id: Uuid, device_name: &str, title: impl Into<String>) -> Self {
        Self::new(CardKind::Note, device_id, device_name, title)
    }

    pub fn new(
        kind: CardKind,
        device_id: Uuid,
        device_name: &str,
        title: impl Into<String>,
    ) -> Self {
        let hlc = Hlc::now(device_id);
        let created_at_ms = hlc.unix_ms;
        Self {
            id: Uuid::new_v4(),
            kind: LwwField::new(kind, hlc, device_name),
            title: LwwField::new(title.into(), hlc, device_name),
            username: LwwField::new(String::new(), hlc, device_name),
            password: LwwField::new(String::new(), hlc, device_name),
            email: LwwField::new(String::new(), hlc, device_name),
            url: LwwField::new(String::new(), hlc, device_name),
            notes_markdown: LwwField::new(String::new(), hlc, device_name),
            folder: LwwField::new(String::new(), hlc, device_name),
            tags: LwwField::new(Vec::new(), hlc, device_name),
            favorite: LwwField::new(false, hlc, device_name),
            icon_color: LwwField::new(String::new(), hlc, device_name),
            custom_fields: BTreeMap::new(),
            attachments: BTreeMap::new(),
            totp: default_none_lww_totp(),
            passkeys: default_empty_lww_passkeys(),
            created_at_ms,
            deleted: None,
        }
    }

    /// Highest HLC across all fields of this card.
    pub fn max_field_hlc(&self) -> Hlc {
        let mut max_hlc = self
            .kind
            .hlc
            .max(self.title.hlc)
            .max(self.username.hlc)
            .max(self.password.hlc)
            .max(self.email.hlc)
            .max(self.url.hlc)
            .max(self.notes_markdown.hlc)
            .max(self.folder.hlc)
            .max(self.tags.hlc)
            .max(self.favorite.hlc)
            .max(self.icon_color.hlc)
            .max(self.totp.hlc)
            .max(self.passkeys.hlc);
        for f in self.custom_fields.values() {
            max_hlc = max_hlc.max(f.hlc);
        }
        for a in self.attachments.values() {
            max_hlc = max_hlc.max(a.hlc);
        }
        max_hlc
    }

    pub fn max_hlc(&self) -> Hlc {
        let m = self.max_field_hlc();
        match self.deleted {
            Some(d) => m.max(d),
            None => m,
        }
    }

    pub fn is_deleted(&self) -> bool {
        match self.deleted {
            Some(del_hlc) => del_hlc >= self.max_field_hlc(),
            None => false,
        }
    }

    pub fn mark_deleted(&mut self, device_id: Uuid) {
        let next = Hlc::tick(Some(self.max_hlc()), device_id);
        self.deleted = Some(next);
    }

    pub fn restore(&mut self, device_id: Uuid, device_name: &str) {
        self.deleted = None;
        let next = Hlc::tick(Some(self.max_hlc()), device_id);
        self.title.hlc = next;
        self.title.author_device = device_name.to_string();
    }

    pub fn total_revisions(&self) -> usize {
        self.title.history.len()
            + self.username.history.len()
            + self.password.history.len()
            + self.email.history.len()
            + self.url.history.len()
            + self.notes_markdown.history.len()
            + self.folder.history.len()
            + self.tags.history.len()
    }

    pub fn active_attachments(&self) -> impl Iterator<Item = (&str, &AttachmentRef)> {
        self.attachments
            .iter()
            .filter(|(_, f)| !f.value.blake3_hex.is_empty())
            .map(|(k, f)| (k.as_str(), &f.value))
    }

    pub fn is_completely_empty(&self) -> bool {
        self.title.value.trim().is_empty()
            && self.username.value.trim().is_empty()
            && self.password.value.trim().is_empty()
            && self.email.value.trim().is_empty()
            && self.url.value.trim().is_empty()
            && self.notes_markdown.value.trim().is_empty()
            && self.folder.value.trim().is_empty()
            && self.tags.value.is_empty()
            && self.custom_fields.iter().all(|(k, v)| {
                k.trim().is_empty() && v.value.value.trim().is_empty()
            })
            && self.totp.value.is_none()
            && self.passkeys.value.is_empty()
            && self.active_attachments().next().is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub device_id: Uuid,
    pub device_name: String,
    pub ed25519_pubkey: [u8; 32],
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ml_dsa_pubkey: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pq_kem_pubkey: Vec<u8>,
    pub first_seen_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSignature {
    pub signer_device_id: Uuid,
    pub signer_name: String,
    pub signer_pubkey: [u8; 32],
    #[serde(default)]
    pub signer_pq_pubkey: Vec<u8>,
    pub signed_at_ms: u64,
    pub signature: Vec<u8>,
    #[serde(default)]
    pub pq_signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EmbeddedSyncConfig {
    pub server_url: String,
    pub vault_id: String,
    pub username: String,
    pub auth_token: String,
}

/// Canonical vault body signed by Ed25519 (excludes the signature field itself).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vault {
    pub format_version: u32,
    pub vault_name: LwwField<String>,
    pub device_id: Uuid,
    pub device_name: String,
    /// 32-byte Ed25519 signing seed for this vault/device.
    pub signing_seed: [u8; 32],
    /// 32-byte FIPS 204 ML-DSA-65 signing seed for this vault/device.
    #[serde(default)]
    pub pq_signing_seed: [u8; 32],
    /// Trusted hybrid device public keys seen in this vault or merged into it.
    #[serde(default)]
    pub trusted_devices: BTreeMap<Uuid, DeviceIdentity>,
    #[serde(default)]
    pub cards: BTreeMap<Uuid, Card>,
    /// CRDT tombstones for permanently purged cards (card UUID -> purge HLC).
    #[serde(default)]
    pub purged_cards: BTreeMap<Uuid, Hlc>,
    /// Content-addressed attachment blobs keyed by BLAKE3 hex digest.
    #[serde(default)]
    pub blobs: BTreeMap<String, Vec<u8>>,
    /// Hybrid X25519 + ML-KEM-768 recovery slots.
    #[serde(default)]
    pub recovery_slots: Vec<RecoverySlot>,
    /// Hybrid Ed25519 + ML-DSA-65 signature over the canonical CBOR of the vault content.
    #[serde(default)]
    pub snapshot_signature: Option<SnapshotSignature>,
    /// Optional encrypted sync metadata (never included in plaintext header or signing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_config: Option<EmbeddedSyncConfig>,
}

impl Vault {
    pub const V1_FORMAT_VERSION: u32 = 1;
    pub const CURRENT_FORMAT_VERSION: u32 = 2;

    pub fn new(vault_name: impl Into<String>, device_name: impl Into<String>) -> Self {
        use fips204::ml_dsa_65;
        use fips204::traits::{KeyGen, SerDes};
        use rand::RngCore;
        let device_id = Uuid::new_v4();
        let device_name = device_name.into();
        let mut signing_seed = [0u8; 32];
        let mut pq_signing_seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut signing_seed);
        rand::rngs::OsRng.fill_bytes(&mut pq_signing_seed);
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&signing_seed);
        let pubkey = signing_key.verifying_key().to_bytes();
        let (ml_pk, _) = ml_dsa_65::KG::keygen_from_seed(&pq_signing_seed);

        let hlc = Hlc::now(device_id);
        let mut trusted_devices = BTreeMap::new();
        trusted_devices.insert(
            device_id,
            DeviceIdentity {
                device_id,
                device_name: device_name.clone(),
                ed25519_pubkey: pubkey,
                ml_dsa_pubkey: ml_pk.into_bytes().to_vec(),
                pq_kem_pubkey: Vec::new(),
                first_seen_ms: hlc.unix_ms,
            },
        );

        Self {
            format_version: Self::CURRENT_FORMAT_VERSION,
            vault_name: LwwField::new(vault_name.into(), hlc, &device_name),
            device_id,
            device_name,
            signing_seed,
            pq_signing_seed,
            trusted_devices,
            cards: BTreeMap::new(),
            purged_cards: BTreeMap::new(),
            blobs: BTreeMap::new(),
            recovery_slots: Vec::new(),
            snapshot_signature: None,
            sync_config: None,
        }
    }

    pub fn active_cards(&self) -> impl Iterator<Item = &Card> {
        self.cards.values().filter(|c| !c.is_deleted())
    }

    pub fn trashed_cards(&self) -> impl Iterator<Item = &Card> {
        self.cards.values().filter(|c| c.is_deleted())
    }

    pub fn add_card(&mut self, card: Card) -> Uuid {
        let id = card.id;
        self.cards.insert(id, card);
        id
    }

    /// Permanently remove a card and record a CRDT purge tombstone so older copies
    /// are not resurrected during sync. Returns whether the card was present.
    pub fn purge_card(&mut self, id: Uuid) -> bool {
        let removed = self.cards.remove(&id);
        let prev = removed
            .as_ref()
            .map(|c| c.max_hlc())
            .into_iter()
            .chain(self.purged_cards.get(&id).copied())
            .max();
        self.purged_cards
            .insert(id, Hlc::tick(prev, self.device_id));
        removed.is_some()
    }

    /// Store an attachment blob deduplicated by BLAKE3 hash.
    pub fn store_blob(&mut self, data: &[u8]) -> String {
        let hex = blake3::hash(data).to_hex().to_string();
        self.blobs.entry(hex.clone()).or_insert_with(|| data.to_vec());
        hex
    }

    /// Validate and attach a file (strictly `< MAX_ATTACHMENT_BYTES`) to a card.
    pub fn add_attachment(
        &mut self,
        card_id: Uuid,
        filename: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Result<AttachmentRef> {
        if bytes.len() >= MAX_ATTACHMENT_BYTES {
            return Err(VaultError::Validation(format!(
                "attachment size {} bytes exceeds maximum (< {} bytes)",
                bytes.len(),
                MAX_ATTACHMENT_BYTES
            )));
        }
        let filename = filename.into();
        if filename.trim().is_empty() {
            return Err(VaultError::Validation(
                "attachment filename cannot be empty".into(),
            ));
        }
        if !self.cards.contains_key(&card_id) {
            return Err(VaultError::Validation(format!("card {card_id} not found")));
        }

        let size = bytes.len() as u64;
        let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
        self.blobs.entry(blake3_hex.clone()).or_insert(bytes);

        let att_ref = AttachmentRef {
            blake3_hex,
            filename,
            size,
        };
        let key = Uuid::new_v4().to_string();
        let field = LwwField::new(att_ref.clone(), Hlc::now(self.device_id), &self.device_name);
        self.cards
            .get_mut(&card_id)
            .expect("checked card existence")
            .attachments
            .insert(key, field);

        Ok(att_ref)
    }

    /// Tombstone an attachment on a card so CRDT merges propagate deletion, then GC blobs.
    pub fn remove_attachment(&mut self, card_id: Uuid, attachment_key: &str) -> bool {
        let Some(card) = self.cards.get_mut(&card_id) else {
            return false;
        };
        let Some(att) = card.attachments.get_mut(attachment_key) else {
            return false;
        };
        if att.value.blake3_hex.is_empty() {
            return false;
        }
        let tombstone = AttachmentRef {
            blake3_hex: String::new(),
            filename: String::new(),
            size: 0,
        };
        att.set(tombstone, self.device_id, &self.device_name, 0);
        self.gc_blobs();
        true
    }

    /// Remove blobs no longer referenced by any active attachment on any card (including trash).
    pub fn gc_blobs(&mut self) {
        let mut referenced = std::collections::BTreeSet::new();
        for card in self.cards.values() {
            for att in card.attachments.values() {
                if !att.value.blake3_hex.is_empty() {
                    referenced.insert(att.value.blake3_hex.clone());
                }
            }
        }
        self.blobs.retain(|k, _| referenced.contains(k));
    }

    /// Promote legacy KeePass-imported `E-Mail` / `Email` custom fields into `Card.email`.
    pub fn normalize_legacy_email_fields(&mut self) -> bool {
        let mut changed = false;
        for card in self.cards.values_mut() {
            if card.email.value.trim().is_empty() {
                let email_key = card
                    .custom_fields
                    .keys()
                    .find(|k| matches!(k.trim().to_ascii_lowercase().as_str(), "email" | "e-mail" | "e_mail"))
                    .cloned();
                if let Some(k) = email_key {
                    if let Some(cf) = card.custom_fields.remove(&k) {
                        card.email = LwwField::new(cf.value.value, cf.hlc, cf.author_device);
                        changed = true;
                    }
                }
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_sync_config_cbor_backward_compat() {
        let mut v_none = Vault::new("test", "dev");
        let mut buf_none = Vec::new();
        ciborium::into_writer(&v_none, &mut buf_none).unwrap();

        let mut v_some = v_none.clone();
        v_some.sync_config = Some(EmbeddedSyncConfig {
            server_url: "https://vault.example.com".into(),
            vault_id: "personal".into(),
            username: "alice".into(),
            auth_token: "cds_tok".into(),
        });
        let mut buf_some = Vec::new();
        ciborium::into_writer(&v_some, &mut buf_some).unwrap();
        assert!(buf_some.len() > buf_none.len());

        let dec_none: Vault = ciborium::from_reader(buf_none.as_slice()).unwrap();
        assert!(dec_none.sync_config.is_none());

        let dec_some: Vault = ciborium::from_reader(buf_some.as_slice()).unwrap();
        assert_eq!(dec_some.sync_config, v_some.sync_config);

        v_none.sync_config = None;
        assert!(v_none.sync_config.is_none());
    }
}
