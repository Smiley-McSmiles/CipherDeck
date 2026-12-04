use std::collections::BTreeMap;
use tempfile::TempDir;
use uuid::Uuid;
use vault_core::{
    decrypt_vault, encrypt_vault, generate_password, load_vault_file, merge_vaults,
    save_vault_file, Card, CardKind, Credentials, GeneratorMode, Hlc, KdfParams, LwwField,
    MergeChangeKind, MergeOptions, PasswordGenConfig, SignatureVerification, SourceVaultInput,
    StrengthLevel, Vault, VaultError, MAX_ATTACHMENT_BYTES,
};

#[test]
fn cascade_encrypt_decrypt_sign_and_padding() {
    let mut vault = Vault::new("Personal Safe", "Desktop");
    let dev_id = vault.device_id;
    let mut card = Card::new_login(dev_id, "Desktop", "GitHub");
    card.username
        .set("alice".into(), dev_id, "Desktop", 8);
    card.password
        .set("S3cur3-P@ss!".into(), dev_id, "Desktop", 8);
    card.url
        .set("https://github.com".into(), dev_id, "Desktop", 8);
    vault.add_card(card);

    let creds = Credentials::from_password("master-pw-123").with_keyfile(b"keyfile-bytes".to_vec());
    let ct = encrypt_vault(&mut vault, &creds, KdfParams::test_fast()).unwrap();

    // Header v2 (128) + padded_len (multiple of 4096) + AES-GCM tag (16) + XChaCha20-Poly1305 tag (16)
    let payload_len = ct.len() - vault_core::crypto::HEADER_LEN_V2 - 32;
    assert_eq!(payload_len % vault_core::crypto::PADDING_BUCKET, 0);

    let dec = decrypt_vault(&ct, &creds).unwrap();
    assert_eq!(dec.signature, SignatureVerification::VerifiedTrusted);
    assert_eq!(dec.vault.active_cards().count(), 1);
    let loaded = dec.vault.active_cards().next().unwrap();
    assert_eq!(loaded.title.value, "GitHub");
    assert_eq!(loaded.password.value, "S3cur3-P@ss!");

    // Wrong password fails
    let bad_pw = Credentials::from_password("wrong").with_keyfile(b"keyfile-bytes".to_vec());
    assert!(matches!(
        decrypt_vault(&ct, &bad_pw),
        Err(VaultError::AuthenticationFailed)
    ));

    // Missing keyfile fails
    let no_kf = Credentials::from_password("master-pw-123");
    assert!(matches!(
        decrypt_vault(&ct, &no_kf),
        Err(VaultError::AuthenticationFailed)
    ));

    // Flip 1 bit in header salt (AAD) -> fails authentication
    let mut tampered_header = ct.clone();
    tampered_header[30] ^= 0x01;
    assert!(matches!(
        decrypt_vault(&tampered_header, &creds),
        Err(VaultError::AuthenticationFailed)
    ));

    // Flip 1 bit in m_cost_kib MSB (would otherwise request 16 GiB) -> rejected safely
    let mut tampered_kdf = ct.clone();
    tampered_kdf[15] ^= 0x01;
    assert!(matches!(
        decrypt_vault(&tampered_kdf, &creds),
        Err(VaultError::InvalidFormat(_))
    ));

    // Flip 1 bit in ciphertext -> fails authentication
    let mut tampered_ct = ct.clone();
    let last = tampered_ct.len() - 1;
    tampered_ct[last] ^= 0x80;
    assert!(matches!(
        decrypt_vault(&tampered_ct, &creds),
        Err(VaultError::AuthenticationFailed)
    ));
}

#[test]
fn atomic_save_and_load_with_0600_permissions() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("test.cdeck");
    let mut vault = Vault::new("Atomic Vault", "Laptop");
    let dev_id = vault.device_id;
    let mut note = Card::new_note(dev_id, "Laptop", "Recovery Codes");
    note.notes_markdown
        .set("# Codes\n- `1234-5678`".into(), dev_id, "Laptop", 8);
    vault.add_card(note);

    let creds = Credentials::from_password("pw");
    save_vault_file(&path, &mut vault, &creds, KdfParams::test_fast()).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let dec = load_vault_file(&path, &creds).unwrap();
    assert_eq!(dec.signature, SignatureVerification::VerifiedTrusted);
    assert_eq!(dec.vault.active_cards().count(), 1);
}

#[test]
fn field_level_crdt_merge_keeps_both_device_edits_and_tombstones() {
    let dev_desktop = Uuid::new_v4();
    let dev_phone = Uuid::new_v4();
    let card_id = Uuid::new_v4();
    let deleted_id = Uuid::new_v4();

    let t0 = Hlc::new(1_700_000_000_000, 0, dev_desktop);
    let t1_pw = Hlc::new(1_700_000_010_000, 0, dev_phone);
    let t2_notes = Hlc::new(1_700_000_020_000, 0, dev_desktop);
    let t3_del = Hlc::new(1_700_000_030_000, 0, dev_phone);

    let make_base_card = |id: Uuid| Card {
        id,
        kind: LwwField::new(CardKind::Login, t0, "Desktop"),
        title: LwwField::new("Fastmail".into(), t0, "Desktop"),
        username: LwwField::new("user@fastmail.com".into(), t0, "Desktop"),
        password: LwwField::new("old-pw".into(), t0, "Desktop"),
        email: LwwField::new(String::new(), t0, "Desktop"),
        url: LwwField::new("https://fastmail.com".into(), t0, "Desktop"),
        notes_markdown: LwwField::new("Initial note".into(), t0, "Desktop"),
        folder: LwwField::new("Email".into(), t0, "Desktop"),
        tags: LwwField::new(vec!["mail".into()], t0, "Desktop"),
        favorite: LwwField::new(false, t0, "Desktop"),
        icon_color: LwwField::new(String::new(), t0, "Desktop"),
        custom_fields: BTreeMap::new(),
        attachments: BTreeMap::new(),
        totp: LwwField::new(None, t0, "Desktop"),
        passkeys: LwwField::new(Vec::new(), t0, "Desktop"),
        created_at_ms: t0.unix_ms,
        deleted: None,
    };

    // Desktop edited notes_markdown at t2, still has old-pw
    let mut desktop_vault = Vault::new("Main", "Desktop");
    let mut c_desktop = make_base_card(card_id);
    c_desktop.notes_markdown = LwwField::new("Updated markdown from Desktop".into(), t2_notes, "Desktop");
    desktop_vault.cards.insert(card_id, c_desktop);
    let mut c_del_desktop = make_base_card(deleted_id);
    c_del_desktop.title = LwwField::new("Old Service".into(), t0, "Desktop");
    desktop_vault.cards.insert(deleted_id, c_del_desktop);

    // Phone edited password at t1, and deleted deleted_id at t3
    let mut phone_vault = Vault::new("Main", "Phone");
    let mut c_phone = make_base_card(card_id);
    c_phone.password = LwwField::new("SUPER-NEW-PHONE-PW".into(), t1_pw, "Phone");
    phone_vault.cards.insert(card_id, c_phone);

    let mut c_del = make_base_card(deleted_id);
    c_del.title = LwwField::new("Old Service".into(), t0, "Desktop");
    c_del.deleted = Some(t3_del);
    phone_vault.cards.insert(deleted_id, c_del);

    let outcome = merge_vaults(
        &[
            SourceVaultInput {
                label: "Desktop".into(),
                vault: desktop_vault,
            },
            SourceVaultInput {
                label: "Phone".into(),
                vault: phone_vault,
            },
        ],
        Some("Merged"),
        "Desktop",
        &MergeOptions::default(),
    );

    let merged_card = outcome.merged.cards.get(&card_id).unwrap();
    assert!(!merged_card.is_deleted());
    // Both edits survive!
    assert_eq!(merged_card.password.value, "SUPER-NEW-PHONE-PW");
    assert_eq!(merged_card.notes_markdown.value, "Updated markdown from Desktop");
    // Old password preserved in field history
    assert_eq!(merged_card.password.history.len(), 1);
    assert_eq!(merged_card.password.history[0].value, "old-pw");

    // Deleted card stays deleted
    assert!(outcome.merged.cards.get(&deleted_id).unwrap().is_deleted());
    assert_eq!(outcome.merged.active_cards().count(), 1);

    // Raw password must never appear in MergeChange log
    for ch in &outcome.changes {
        assert!(!ch.details.contains("SUPER-NEW-PHONE-PW"));
        assert!(!ch.details.contains("old-pw"));
    }
}

#[test]
fn heuristic_dedupe_merges_distinct_uuids() {
    let mut v1 = Vault::new("A", "Desktop");
    let mut c1 = Card::new_login(v1.device_id, "Desktop", "GitLab");
    c1.username.value = "dev".into();
    c1.password.value = "pw1".into();
    v1.add_card(c1);

    let mut v2 = Vault::new("B", "Phone");
    let mut c2 = Card::new_login(v2.device_id, "Phone", "  gitlab ");
    c2.username.value = "DEV".into();
    c2.password.value = "pw2".into();
    c2.password.hlc = Hlc::new(u64::MAX / 2, 0, v2.device_id);
    v2.add_card(c2);

    let outcome = merge_vaults(
        &[
            SourceVaultInput {
                label: "A".into(),
                vault: v1,
            },
            SourceVaultInput {
                label: "B".into(),
                vault: v2,
            },
        ],
        None,
        "Desktop",
        &MergeOptions::default(),
    );

    assert_eq!(outcome.merged.active_cards().count(), 1);
    let only = outcome.merged.active_cards().next().unwrap();
    assert_eq!(only.password.value, "pw2");
    assert!(outcome
        .changes
        .iter()
        .any(|c| c.kind == MergeChangeKind::Deduplicated));
}

#[test]
fn password_generator_constraints_and_entropy() {
    let cfg = PasswordGenConfig {
        mode: GeneratorMode::RandomChars,
        length: 24,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: false,
        exclude_ambiguous: true,
        ..Default::default()
    };
    let gen = generate_password(&cfg);
    assert_eq!(gen.password.len(), 24);
    for ch in ['0', 'O', '1', 'l', 'I'] {
        assert!(!gen.password.contains(ch), "contained ambiguous char {ch}");
    }
    assert!(gen.entropy_bits > 100.0);
    assert_eq!(gen.strength, StrengthLevel::VeryStrong);

    let pp = generate_password(&PasswordGenConfig {
        mode: GeneratorMode::Passphrase,
        word_count: 5,
        separator: "-".into(),
        capitalize_words: true,
        append_number: true,
        ..Default::default()
    });
    assert_eq!(pp.password.split('-').count(), 5);
    assert!(pp.entropy_bits > 40.0);
}

#[test]
fn purge_card_removes_card_and_records_tombstone() {
    let mut vault = Vault::new("Main", "Desktop");
    let card = Card::new_login(vault.device_id, "Desktop", "Example");
    let card_id = card.id;
    let card_hlc = card.max_hlc();
    vault.add_card(card);

    assert!(vault.purge_card(card_id));
    assert!(!vault.cards.contains_key(&card_id));
    let purge_hlc = vault.purged_cards.get(&card_id).copied().unwrap();
    assert!(purge_hlc >= card_hlc);
    assert_eq!(purge_hlc.device_id, vault.device_id);

    // Purging an absent card returns false and updates tombstone
    let missing_id = Uuid::new_v4();
    assert!(!vault.purge_card(missing_id));
    assert!(vault.purged_cards.contains_key(&missing_id));
}

#[test]
fn merge_vaults_respects_purge_tombstone_and_newer_edits() {
    let dev_a = Uuid::new_v4();
    let dev_b = Uuid::new_v4();
    let t_old = Hlc::new(1_700_000_000_000, 0, dev_a);
    let t_purge = Hlc::new(1_700_000_010_000, 0, dev_b);
    let t_newer_edit = Hlc::new(1_700_000_020_000, 0, dev_a);

    let make_card = |id: Uuid, hlc: Hlc| Card {
        id,
        kind: LwwField::new(CardKind::Login, hlc, "Desktop"),
        title: LwwField::new("Service".into(), hlc, "Desktop"),
        username: LwwField::new("user".into(), hlc, "Desktop"),
        password: LwwField::new("pw".into(), hlc, "Desktop"),
        email: LwwField::new(String::new(), hlc, "Desktop"),
        url: LwwField::new(String::new(), hlc, "Desktop"),
        notes_markdown: LwwField::new(String::new(), hlc, "Desktop"),
        folder: LwwField::new(String::new(), hlc, "Desktop"),
        tags: LwwField::new(Vec::new(), hlc, "Desktop"),
        favorite: LwwField::new(false, hlc, "Desktop"),
        icon_color: LwwField::new(String::new(), hlc, "Desktop"),
        custom_fields: BTreeMap::new(),
        attachments: BTreeMap::new(),
        totp: LwwField::new(None, hlc, "Desktop"),
        passkeys: LwwField::new(Vec::new(), hlc, "Desktop"),
        created_at_ms: hlc.unix_ms,
        deleted: None,
    };

    let purged_id = Uuid::new_v4();
    let revived_id = Uuid::new_v4();

    let mut vault_a = Vault::new("Main", "A");
    let mut c_purged = make_card(purged_id, t_old);
    c_purged.title = LwwField::new("Purged Service".into(), t_old, "Desktop");
    vault_a.cards.insert(purged_id, c_purged);
    vault_a
        .cards
        .insert(revived_id, make_card(revived_id, t_newer_edit));

    let mut vault_b = Vault::new("Main", "B");
    vault_b.purged_cards.insert(purged_id, t_purge);
    vault_b.purged_cards.insert(revived_id, t_purge);

    // Check both input orders for symmetry
    for (first, second) in [
        (("A", vault_a.clone()), ("B", vault_b.clone())),
        (("B", vault_b), ("A", vault_a)),
    ] {
        let outcome = merge_vaults(
            &[
                SourceVaultInput {
                    label: first.0.into(),
                    vault: first.1,
                },
                SourceVaultInput {
                    label: second.0.into(),
                    vault: second.1,
                },
            ],
            None,
            "Local",
            &MergeOptions::default(),
        );

        // Purged card stays deleted and retains its tombstone
        assert!(!outcome.merged.cards.contains_key(&purged_id));
        assert_eq!(outcome.merged.purged_cards.get(&purged_id), Some(&t_purge));

        // Card edited after an older purge survives and drops the stale tombstone
        assert!(outcome.merged.cards.contains_key(&revived_id));
        assert!(!outcome.merged.purged_cards.contains_key(&revived_id));
    }
}

#[test]
fn vault_json_without_purged_cards_defaults_to_empty() {
    let vault = Vault::new("Legacy", "Desktop");
    let mut json_val = serde_json::to_value(&vault).unwrap();
    json_val.as_object_mut().unwrap().remove("purged_cards");
    let json_str = serde_json::to_string(&json_val).unwrap();

    let decoded: Vault = serde_json::from_str(&json_str).unwrap();
    assert!(decoded.purged_cards.is_empty());
    assert_eq!(decoded.vault_name.value, "Legacy");
}

#[test]
fn attachment_size_limit_enforced() {
    let mut vault = Vault::new("Main", "Desktop");
    let card = Card::new_login(vault.device_id, "Desktop", "Keys");
    let card_id = vault.add_card(card);

    // Exactly 1 MiB (1_048_576 bytes) must be rejected (strictly < 1 MiB).
    let exact_limit = vec![0x42u8; MAX_ATTACHMENT_BYTES];
    assert!(matches!(
        vault.add_attachment(card_id, "too_big.bin", exact_limit),
        Err(VaultError::Validation(_))
    ));

    // Larger than 1 MiB must be rejected.
    let over_limit = vec![0x42u8; MAX_ATTACHMENT_BYTES + 1];
    assert!(matches!(
        vault.add_attachment(card_id, "way_too_big.bin", over_limit),
        Err(VaultError::Validation(_))
    ));

    // Empty filename must be rejected.
    assert!(matches!(
        vault.add_attachment(card_id, "   ", b"hello".to_vec()),
        Err(VaultError::Validation(_))
    ));

    // Strictly less than 1 MiB (1_048_575 bytes) must be accepted.
    let max_valid = vec![0x5Au8; MAX_ATTACHMENT_BYTES - 1];
    let att = vault
        .add_attachment(card_id, "recovery.txt", max_valid.clone())
        .unwrap();
    assert_eq!(att.size as usize, MAX_ATTACHMENT_BYTES - 1);
    assert_eq!(att.filename, "recovery.txt");
    assert_eq!(vault.blobs.get(&att.blake3_hex), Some(&max_valid));
    assert_eq!(vault.cards[&card_id].active_attachments().count(), 1);
}

#[test]
fn attachment_add_remove_and_gc_blobs() {
    let mut vault = Vault::new("Main", "Desktop");
    let card = Card::new_login(vault.device_id, "Desktop", "SSH");
    let card_id = vault.add_card(card);

    let att1 = vault
        .add_attachment(card_id, "id_ed25519", b"private-key-bytes".to_vec())
        .unwrap();
    let att2 = vault
        .add_attachment(card_id, "id_ed25519.pub", b"public-key-bytes".to_vec())
        .unwrap();
    assert_eq!(vault.blobs.len(), 2);
    assert_eq!(vault.cards[&card_id].active_attachments().count(), 2);

    let key1 = vault.cards[&card_id]
        .active_attachments()
        .find(|(_, a)| a.blake3_hex == att1.blake3_hex)
        .map(|(k, _)| k.to_string())
        .unwrap();

    // Remove first attachment: tombstone stays in card.attachments, blob is GC'd.
    assert!(vault.remove_attachment(card_id, &key1));
    // Removing an already-tombstoned attachment returns false.
    assert!(!vault.remove_attachment(card_id, &key1));

    assert_eq!(vault.cards[&card_id].attachments.len(), 2);
    let active: Vec<_> = vault.cards[&card_id].active_attachments().collect();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].1.blake3_hex, att2.blake3_hex);

    assert!(!vault.blobs.contains_key(&att1.blake3_hex));
    assert!(vault.blobs.contains_key(&att2.blake3_hex));
}

#[test]
fn merge_vaults_propagates_attachment_additions_and_removals() {
    let mut vault_a = Vault::new("Main", "Desktop");
    let card = Card::new_login(vault_a.device_id, "Desktop", "Shared");
    let card_id = vault_a.add_card(card);

    let att1 = vault_a
        .add_attachment(card_id, "old.txt", b"old-secret".to_vec())
        .unwrap();
    let att2 = vault_a
        .add_attachment(card_id, "keep.txt", b"keep-secret".to_vec())
        .unwrap();

    // Clone to Device B with its own device identity
    let mut vault_b = vault_a.clone();
    vault_b.device_id = Uuid::new_v4();
    vault_b.device_name = "Phone".into();

    // Device A removes att1; Device B adds att3
    let key1 = vault_a.cards[&card_id]
        .active_attachments()
        .find(|(_, a)| a.blake3_hex == att1.blake3_hex)
        .map(|(k, _)| k.to_string())
        .unwrap();
    assert!(vault_a.remove_attachment(card_id, &key1));

    let att3 = vault_b
        .add_attachment(card_id, "new.txt", b"new-secret".to_vec())
        .unwrap();

    // Verify symmetry across both merge orders
    for (first, second) in [
        (("Desktop", vault_a.clone()), ("Phone", vault_b.clone())),
        (("Phone", vault_b), ("Desktop", vault_a)),
    ] {
        let outcome = merge_vaults(
            &[
                SourceVaultInput {
                    label: first.0.into(),
                    vault: first.1,
                },
                SourceVaultInput {
                    label: second.0.into(),
                    vault: second.1,
                },
            ],
            None,
            "Local",
            &MergeOptions::default(),
        );

        let merged_card = &outcome.merged.cards[&card_id];
        let active_names: Vec<&str> = merged_card
            .active_attachments()
            .map(|(_, a)| a.filename.as_str())
            .collect();
        assert_eq!(active_names.len(), 2);
        assert!(active_names.contains(&"keep.txt"));
        assert!(active_names.contains(&"new.txt"));
        assert!(!active_names.contains(&"old.txt"));

        // Tombstoned attachment's blob must be GC'd in merged vault
        assert!(!outcome.merged.blobs.contains_key(&att1.blake3_hex));
        assert!(outcome.merged.blobs.contains_key(&att2.blake3_hex));
        assert!(outcome.merged.blobs.contains_key(&att3.blake3_hex));
    }
}

#[test]
fn pq_v2_hybrid_signature_tamper_detection_and_header_check() {
    let creds = Credentials::from_password("pq-pass-123").with_keyfile(b"kf-bytes".to_vec());
    let mut vault = Vault::new("PQ Vault", "Workstation");
    let card = Card::new_login(vault.device_id, &vault.device_name, "Proton");
    vault.add_card(card);

    let enc = encrypt_vault(&mut vault, &creds, KdfParams::test_fast()).unwrap();
    assert_eq!(&enc[0..8], vault_core::crypto::FILE_MAGIC_V2.as_slice());
    let hdr = vault_core::peek_header(&enc).unwrap();
    assert_eq!(hdr.version, 2);
    assert!(hdr.pq_hybrid);
    assert!(hdr.keyfile_used);

    let dec = decrypt_vault(&enc, &creds).unwrap();
    assert_eq!(dec.signature, SignatureVerification::VerifiedTrusted);
    assert!(!dec.vault.snapshot_signature.as_ref().unwrap().pq_signature.is_empty());

    // Tampering with the key-commitment tag in header[96..128] must fail authentication
    let mut tampered = enc.clone();
    tampered[100] ^= 0xFF;
    assert!(decrypt_vault(&tampered, &creds).is_err());

    // Tampering with ML-DSA-65 signature inside decrypted vault must yield InvalidSignature
    let mut sig_tampered = dec.vault.clone();
    sig_tampered.snapshot_signature.as_mut().unwrap().pq_signature[0] ^= 0x01;
    assert_eq!(
        vault_core::verify_vault_signature(&sig_tampered),
        SignatureVerification::InvalidSignature
    );
}

#[test]
fn totp_rfc6238_and_otpauth_parsing() {
    let uri = "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30";
    let cfg = vault_core::parse_otpauth_uri(uri).unwrap();
    assert_eq!(cfg.issuer, "GitHub");
    assert_eq!(cfg.account, "alice@example.com");
    assert_eq!(cfg.digits, 6);
    assert_eq!(cfg.period, 30);

    // Known RFC 6238 vector (secret "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    let rfc_cfg = vault_core::TotpConfig {
        secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
        issuer: "RFC".into(),
        account: "test".into(),
        algorithm: vault_core::TotpAlgorithm::Sha1,
        digits: 8,
        period: 30,
    };
    let code = vault_core::generate_totp(&rfc_cfg, 59).unwrap();
    assert_eq!(code.code, "94287082");
}

#[test]
fn pq_hybrid_kem_pairing_sas_and_recovery_slot_round_trip() {
    let alice = vault_core::HybridKemKeypair::generate().unwrap();
    let (ct, ss_bob) = vault_core::hybrid_encapsulate(&alice.public_key()).unwrap();
    let ss_alice = vault_core::hybrid_decapsulate(&alice, &ct).unwrap();
    assert_eq!(ss_bob.as_slice(), ss_alice.as_slice());
    assert_eq!(vault_core::sas_6_digits(&ss_bob), vault_core::sas_6_digits(&ss_alice));

    // Recovery code formatting, checksum, and slot wrap/unwrap
    let secret = [0x42u8; 32];
    let formatted = vault_core::format_recovery_code(&secret);
    let parsed = vault_core::parse_recovery_code(&formatted).unwrap();
    assert_eq!(parsed, secret);

    let slot = vault_core::create_recovery_slot(&secret, b"master-key-material", 1_700_000_000_000).unwrap();
    let unwrapped = vault_core::unwrap_recovery_slot(&parsed, &slot).unwrap();
    assert_eq!(unwrapped.as_slice(), b"master-key-material");
}

#[test]
fn android_rust_pq_v2_cross_platform_interop() {
    let android_path = std::path::Path::new("/tmp/opencode/android_test.cdeck");
    if android_path.exists() {
        let creds = Credentials::from_password("interop-secret");
        let dec = load_vault_file(android_path, &creds).expect("Rust must decrypt Android PQ v2 vault");
        assert_eq!(dec.header.version, 2);
        assert!(dec.header.pq_hybrid);
        assert_eq!(dec.vault.vault_name.value, "Android Interop");
        assert_eq!(
            dec.signature,
            SignatureVerification::VerifiedTrusted,
            "Rust fips204 must verify Android BouncyCastle ML-DSA-65 + Ed25519 signature"
        );
    }
}

#[test]
fn v1_vault_signature_verifies_without_invalid_signature() {
    use ed25519_dalek::{Signer, SigningKey};
    let mut vault = Vault::new("V1 Vault", "Desktop");
    vault.format_version = Vault::V1_FORMAT_VERSION;
    vault.pq_signing_seed = [0u8; 32];
    vault.trusted_devices.get_mut(&vault.device_id).unwrap().ml_dsa_pubkey.clear();

    let mut card = Card::new_login(vault.device_id, &vault.device_name, "GitHub");
    card.totp = LwwField::new(None, Hlc::new(0, 0, Uuid::nil()), "");
    card.passkeys = LwwField::new(Vec::new(), Hlc::new(0, 0, Uuid::nil()), "");
    vault.add_card(card);

    // Sign using v1 canonical view (7 fields, Ed25519 only, no PQ fields)
    #[derive(serde::Serialize)]
    struct V1Signable<'a> {
        format_version: u32,
        vault_name: &'a LwwField<String>,
        device_id: &'a Uuid,
        device_name: &'a str,
        trusted_devices: &'a BTreeMap<Uuid, vault_core::DeviceIdentity>,
        cards: &'a BTreeMap<Uuid, Card>,
        blobs: &'a BTreeMap<String, Vec<u8>>,
    }
    let view = V1Signable {
        format_version: 1,
        vault_name: &vault.vault_name,
        device_id: &vault.device_id,
        device_name: &vault.device_name,
        trusted_devices: &vault.trusted_devices,
        cards: &vault.cards,
        blobs: &vault.blobs,
    };
    let mut payload = Vec::new();
    ciborium::into_writer(&view, &mut payload).unwrap();
    let sk = SigningKey::from_bytes(&vault.signing_seed);
    let sig = sk.sign(&payload);
    vault.snapshot_signature = Some(vault_core::SnapshotSignature {
        signer_device_id: vault.device_id,
        signer_name: vault.device_name.clone(),
        signer_pubkey: sk.verifying_key().to_bytes(),
        signer_pq_pubkey: Vec::new(),
        signed_at_ms: 1_700_000_000_000,
        signature: sig.to_bytes().to_vec(),
        pq_signature: Vec::new(),
    });

    assert_eq!(
        vault_core::verify_vault_signature(&vault),
        SignatureVerification::VerifiedTrusted
    );
}
