use super::*;

fn test_directory(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "orion-identity-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    directory
}

fn bundle() -> ClientIdentityBundle {
    let encoder = base64::engine::general_purpose::STANDARD;
    ClientIdentityBundle {
        identity: "orion-portable".into(),
        certificate_chain: vec![encoder.encode([0x30, 0x82, 0x01, 0x00])],
        private_key: encoder.encode([0x30, 0x81, 0x87, 0x02]).into(),
        pq_certificate: encoder.encode(br#"{"version":1}"#),
        pq_private_key: encoder.encode([7u8; 64]).into(),
    }
}

/// A bundle that only failed at connection time would leave the user with
/// a profile that looks imported and never connects.
#[test]
fn an_undecodable_bundle_is_refused_before_sealing() {
    for broken in [
        ClientIdentityBundle {
            identity: "  ".into(),
            ..bundle()
        },
        ClientIdentityBundle {
            certificate_chain: Vec::new(),
            ..bundle()
        },
        ClientIdentityBundle {
            certificate_chain: vec![String::new()],
            ..bundle()
        },
        ClientIdentityBundle {
            certificate_chain: vec!["not base64".into()],
            ..bundle()
        },
        ClientIdentityBundle {
            private_key: "pas du base64 !".into(),
            ..bundle()
        },
        ClientIdentityBundle {
            private_key: SecretString::default(),
            ..bundle()
        },
        ClientIdentityBundle {
            pq_certificate: String::new(),
            ..bundle()
        },
        ClientIdentityBundle {
            pq_private_key: SecretString::default(),
            ..bundle()
        },
        ClientIdentityBundle {
            pq_private_key: "not base64".into(),
            ..bundle()
        },
        // Decodable base64, but not the JSON document a PQ certificate is.
        ClientIdentityBundle {
            pq_certificate: base64::engine::general_purpose::STANDARD.encode([1u8, 2, 3]),
            ..bundle()
        },
    ] {
        assert!(broken.validate().is_err(), "{broken:?} should be refused");
    }
    assert!(bundle().validate().is_ok());
}

#[test]
fn debug_never_prints_private_material() {
    let bundle = bundle();
    let rendered = format!("{bundle:?}");

    assert!(rendered.contains("orion-portable"));
    assert!(rendered.contains("private_key: \"***\""));
    assert!(rendered.contains("pq_private_key: \"***\""));
    assert!(!rendered.contains(bundle.private_key.expose()));
    assert!(!rendered.contains(bundle.pq_private_key.expose()));
}

#[test]
fn serialized_bundles_reject_unknown_fields() {
    let mut value =
        serde_json::from_slice::<serde_json::Value>(&bundle().encode().unwrap()).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("unexpected".into(), serde_json::Value::Bool(true));

    assert!(serde_json::from_value::<ClientIdentityBundle>(value).is_err());
}

#[test]
fn explicit_encoding_preserves_both_identity_slots_and_their_selector() {
    let outgoing = bundle();
    let mut incoming = outgoing.duplicate();
    incoming.pq_private_key = base64::engine::general_purpose::STANDARD
        .encode([9u8; 64])
        .into();
    let mut record = ProtectedIdentityRecord::new(outgoing);
    record.promote(incoming, 2_000, 3_000).unwrap();
    record.select_previous(2_500).unwrap();
    let encoded = record.encode().unwrap();
    let decoded: ProtectedIdentityRecord = serde_json::from_slice(&encoded).unwrap();
    assert!(record == decoded);
    assert!(decoded.previous_status(2_500).unwrap().selected);
    record.retire_previous(3_000);
    let decoded: ProtectedIdentityRecord =
        serde_json::from_slice(&record.encode().unwrap()).unwrap();
    assert!(record == decoded);
}

#[test]
fn identity_encoding_escapes_public_names_and_refuses_oversized_records() {
    let mut original = bundle();
    original.identity = "identity\"\\\n".into();
    let encoded = original.encode().unwrap();
    let decoded: ClientIdentityBundle = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(original, decoded);
    original.identity = "x".repeat(MAX_SEALED_BYTES);
    assert!(original.encode().is_err());
    assert!(ProtectedIdentityRecord::new(original).encode().is_err());
}

/// The identity name comes from an operator-written document: it must not
/// be able to designate a file outside the store.
#[test]
fn an_identity_name_cannot_escape_the_store_directory() {
    let store = ProtectedIdentityStore::at(PathBuf::from("/var/lib/orion"));

    for hostile in ["../../etc/passwd", "..", "a/b", r"..\\windows"] {
        // Refusing outright is just as good as sanitizing: nothing is
        // written either way. What must never happen is a path that
        // leaves the store directory.
        if let Ok(path) = store.path_of(hostile) {
            assert_eq!(
                path.parent(),
                Some(Path::new("/var/lib/orion")),
                "{hostile} escaped the store"
            );
            assert!(!path.to_string_lossy().contains(".."));
        }
    }
    assert_eq!(
        store.path_of("orion-portable").unwrap(),
        Path::new("/var/lib/orion/orion-portable.identity")
    );
    assert!(store.path_of("...").is_err());

    let long = "a".repeat(128);
    let path = store.path_of(&long).unwrap();
    assert_eq!(
        path.file_stem().unwrap().to_string_lossy().len(),
        96,
        "identity filenames are bounded"
    );
}

#[test]
fn contains_only_accepts_a_regular_identity_file() {
    let directory = test_directory("contains");
    std::fs::create_dir_all(&directory).unwrap();
    let store = ProtectedIdentityStore::at(directory.clone());
    let path = store.path_of("portable").unwrap();

    assert!(!store.contains("portable"));
    std::fs::create_dir(&path).unwrap();
    assert!(
        !store.contains("portable"),
        "a directory is not a sealed identity"
    );
    std::fs::remove_dir(&path).unwrap();
    std::fs::write(&path, b"sealed").unwrap();
    assert!(store.contains("portable"));

    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn bounded_reads_distinguish_the_limit_from_an_oversized_blob() {
    let directory = test_directory("bounded");
    std::fs::create_dir_all(&directory).unwrap();
    let exact = directory.join("exact.identity");
    let oversized = directory.join("oversized.identity");
    std::fs::write(&exact, vec![0x5a; MAX_SEALED_BYTES]).unwrap();
    std::fs::write(&oversized, vec![0x5a; MAX_SEALED_BYTES + 1]).unwrap();

    assert_eq!(read_bounded(&exact).unwrap().len(), MAX_SEALED_BYTES);
    let error = read_bounded(&oversized).expect_err("oversized identity must be refused");
    assert!(error.to_string().contains("anormalement volumineuse"));
    assert!(read_bounded(&directory.join("missing.identity")).is_err());

    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn promotion_keeps_the_outgoing_bundle_until_the_overlap_ends() {
    let outgoing = bundle();
    let mut incoming = outgoing.duplicate();
    incoming.pq_private_key = base64::engine::general_purpose::STANDARD
        .encode([9u8; 64])
        .into();
    let mut record = ProtectedIdentityRecord::new(outgoing.duplicate());

    assert!(record
        .promote(incoming.duplicate(), 2_000, 3_000)
        .expect("promoted"));
    assert_eq!(record.current, incoming);
    assert_eq!(
        record.previous.as_ref().map(|slot| &slot.bundle),
        Some(&outgoing)
    );
    assert_eq!(
        record.previous_status(2_000).map(|status| status.phase),
        Some(PreviousIdentityPhase::Available)
    );

    record
        .select_previous(2_100)
        .expect("selected during overlap");
    assert_eq!(record.served_at(2_100), &outgoing);
    assert_eq!(
        record.previous_status(2_100).map(|status| status.selected),
        Some(true)
    );

    assert_ne!(record.served_at(3_000), &outgoing);
    assert!(record.select_previous(3_000).is_err());
    assert!(record.retire_previous(3_000));
    assert!(record.previous.is_none());
    assert!(!record.serve_previous);
    let retired_record =
        String::from_utf8(record.encode().expect("serialized tombstone").to_vec()).unwrap();
    assert!(!retired_record.contains(outgoing.pq_private_key.expose()));
    assert_eq!(
        record.previous_status(3_001).map(|status| status.phase),
        Some(PreviousIdentityPhase::Expired)
    );
}

#[test]
fn replaying_promotion_preserves_an_explicit_service_rollback() {
    let outgoing = bundle();
    let mut incoming = outgoing.duplicate();
    incoming.pq_private_key = base64::engine::general_purpose::STANDARD
        .encode([9u8; 64])
        .into();
    let mut record = ProtectedIdentityRecord::new(outgoing.duplicate());
    record
        .promote(incoming.duplicate(), 2_000, 3_000)
        .expect("promoted");
    record.select_previous(2_100).expect("selected");

    assert!(!record
        .promote(incoming, 2_000, 3_000)
        .expect("idempotent promotion"));
    assert_eq!(record.served_at(2_200), &outgoing);
}

#[test]
fn a_second_previous_slot_is_refused_while_the_first_is_live() {
    let outgoing = bundle();
    let mut first = outgoing.duplicate();
    first.pq_private_key = base64::engine::general_purpose::STANDARD
        .encode([8u8; 64])
        .into();
    let mut second = outgoing.duplicate();
    second.pq_private_key = base64::engine::general_purpose::STANDARD
        .encode([9u8; 64])
        .into();
    let mut record = ProtectedIdentityRecord::new(outgoing);
    record.promote(first, 2_000, 3_000).expect("first");

    assert!(record.promote(second, 2_500, 4_000).is_err());
}

#[test]
fn protected_record_validation_rejects_inconsistent_envelopes() {
    let mut record = ProtectedIdentityRecord::new(bundle());
    assert!(record.validate("orion-portable").is_ok());

    let mut unsupported = ProtectedIdentityRecord::new(bundle());
    unsupported.format_version += 1;
    assert!(unsupported.validate("orion-portable").is_err());

    let mut wrong_current = ProtectedIdentityRecord::new(bundle());
    wrong_current.current.identity = "another-identity".into();
    assert!(wrong_current.validate("orion-portable").is_err());

    record.serve_previous = true;
    assert!(record.validate("orion-portable").is_err());

    let mut wrong_previous = ProtectedIdentityRecord::new(bundle());
    let mut previous = bundle().duplicate();
    previous.identity = "another-identity".into();
    wrong_previous.previous = Some(PreviousIdentitySlot {
        bundle: previous,
        available_from: 2_000,
        available_until: 3_000,
    });
    assert!(wrong_previous.validate("orion-portable").is_err());

    let mut empty_window = ProtectedIdentityRecord::new(bundle());
    empty_window.previous = Some(PreviousIdentitySlot {
        bundle: bundle(),
        available_from: 3_000,
        available_until: 3_000,
    });
    assert!(empty_window.validate("orion-portable").is_err());

    let mut conflicting_tombstone = ProtectedIdentityRecord::new(bundle());
    conflicting_tombstone.previous = Some(PreviousIdentitySlot {
        bundle: bundle(),
        available_from: 2_000,
        available_until: 3_000,
    });
    conflicting_tombstone.retired_previous = Some(RetiredIdentityWindow {
        available_from: 1_000,
        available_until: 1_500,
    });
    assert!(conflicting_tombstone.validate("orion-portable").is_err());

    let mut invalid_tombstone = ProtectedIdentityRecord::new(bundle());
    invalid_tombstone.retired_previous = Some(RetiredIdentityWindow {
        available_from: 1_500,
        available_until: 1_000,
    });
    assert!(invalid_tombstone.validate("orion-portable").is_err());
}

#[test]
fn previous_slot_status_is_exact_at_each_window_boundary() {
    let mut record = ProtectedIdentityRecord::new(bundle());
    assert!(record.previous_status(1_999).is_none());
    let mut incoming = bundle().duplicate();
    incoming.pq_private_key = base64::engine::general_purpose::STANDARD
        .encode([9u8; 64])
        .into();
    record.promote(incoming, 2_000, 3_000).expect("promoted");

    assert_eq!(
        record.previous_status(1_999).unwrap().phase,
        PreviousIdentityPhase::NotYetAvailable
    );
    assert!(!record.previous_status(1_999).unwrap().selected);
    assert_eq!(
        record.previous_status(2_000).unwrap().phase,
        PreviousIdentityPhase::Available
    );
    assert_eq!(
        record.previous_status(3_000).unwrap().phase,
        PreviousIdentityPhase::Expired
    );
    assert_eq!(record.served_at(1_999), &record.current);
    assert_eq!(record.served_at(3_000), &record.current);

    record.retire_previous(3_000);
    assert_eq!(
        record.previous_status(2_500).unwrap().phase,
        PreviousIdentityPhase::Expired,
        "a retired tombstone remains an expired historical window"
    );
    assert!(!record.retire_previous(3_001), "retiring is idempotent");
}

#[test]
fn named_record_listing_and_removal_are_bounded_to_matching_files() {
    let directory = test_directory("named-records");
    std::fs::create_dir_all(&directory).unwrap();
    let store = ProtectedIdentityStore::at(directory.clone());

    assert!(store.names_with_prefix("pending-").unwrap().is_empty());
    for name in ["pending-z", "pending-a", "other"] {
        std::fs::write(store.path_of(name).unwrap(), b"sealed fixture").unwrap();
    }
    std::fs::write(directory.join("pending-not-sealed.tmp"), b"ignore").unwrap();
    std::fs::create_dir(directory.join(format!("pending-directory{SEALED_SUFFIX}"))).unwrap();

    assert_eq!(
        store.names_with_prefix("pending-").unwrap(),
        vec!["pending-a".to_string(), "pending-z".to_string()]
    );
    assert!(store.remove_named("pending-a").is_ok());
    assert!(
        store.remove_named("pending-a").is_ok(),
        "absent removal is safe"
    );
    assert!(store.remove_named("pending-directory").is_err());
    assert_eq!(
        store.names_with_prefix("pending-").unwrap(),
        vec!["pending-z".to_string()]
    );

    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn named_record_reads_keep_invalid_names_and_oversized_files_distinct() {
    let directory = test_directory("named-read-bounds");
    std::fs::create_dir_all(&directory).unwrap();
    let store = ProtectedIdentityStore::at(directory.clone());

    assert!(
        store.open_named("...").is_err(),
        "invalid names are refused"
    );
    let oversized = store.path_of("pending-large").unwrap();
    std::fs::File::create(&oversized)
        .unwrap()
        .set_len((MAX_SEALED_BYTES + 1) as u64)
        .unwrap();
    let error = store
        .open_named("pending-large")
        .expect_err("oversized records are refused before unsealing");
    assert!(!matches!(
        error.downcast_ref::<IdentityStoreError>(),
        Some(IdentityStoreError::NotFound(_))
    ));

    let not_directory = directory.join("file-not-directory");
    std::fs::write(&not_directory, b"fixture").unwrap();
    let invalid_store = ProtectedIdentityStore::at(not_directory);
    assert!(invalid_store.names_with_prefix("pending-").is_err());

    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn loading_an_absent_identity_reports_its_name() {
    let store = ProtectedIdentityStore::at(test_directory("missing"));
    let error = store.load("workstation").expect_err("identity is absent");
    assert!(
        error.downcast_ref::<IdentityStoreError>().is_some_and(
            |error| matches!(error, IdentityStoreError::NotFound(name) if name == "workstation")
        ),
        "unexpected error: {error}"
    );
}

/// Exercises the actual Windows account boundary rather than the
/// non-Windows refusal compiled on the Linux runner.
#[cfg(windows)]
#[test]
fn dpapi_sealing_round_trips_and_hides_the_plaintext() {
    let plaintext = b"orion identity private material";
    let sealed = seal(plaintext).expect("DPAPI must seal for the current test account");

    assert_ne!(sealed, plaintext);
    assert!(
        !sealed
            .windows(plaintext.len())
            .any(|window| window == plaintext),
        "the DPAPI envelope must not contain the plaintext"
    );
    assert_eq!(unseal(&sealed).unwrap().as_slice(), plaintext);
}

/// Covers validation, DPAPI, the atomic replacement and decoding as one
/// operation on the platform Orion actually ships for.
#[cfg(windows)]
#[test]
fn protected_store_round_trips_and_replaces_an_identity() {
    let directory = test_directory("windows-round-trip");
    let store = ProtectedIdentityStore::at(directory.clone());
    let first = bundle();

    let path = store.store(&first).unwrap();
    let ciphertext = std::fs::read(&path).unwrap();
    assert!(!ciphertext
        .windows(first.private_key.expose().len())
        .any(|window| { window == first.private_key.expose().as_bytes() }));
    assert!(store.contains(&first.identity));
    let loaded = store.load(&first.identity).unwrap();
    assert_eq!(loaded.private_key, first.private_key);
    assert_eq!(loaded.pq_private_key, first.pq_private_key);

    let mut replacement = first;
    replacement.pq_private_key = base64::engine::general_purpose::STANDARD
        .encode([9u8; 64])
        .into();
    store.store(&replacement).unwrap();
    assert_eq!(
        store.load(&replacement.identity).unwrap().pq_private_key,
        replacement.pq_private_key
    );
    assert!(std::fs::read_dir(&directory).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")
    }));

    std::fs::remove_dir_all(directory).unwrap();
}

/// DPAPI authentication must turn a modified blob into an explicit
/// decryption failure, never partially decoded identity material.
#[cfg(windows)]
#[test]
fn a_tampered_identity_blob_is_refused() {
    let directory = test_directory("windows-tamper");
    let store = ProtectedIdentityStore::at(directory.clone());
    let identity = bundle();
    let path = store.store(&identity).unwrap();
    let mut sealed = std::fs::read(&path).unwrap();
    let last = sealed.last_mut().expect("DPAPI produced a non-empty blob");
    *last ^= 0x80;
    std::fs::write(&path, sealed).unwrap();

    let error = store
        .load(&identity.identity)
        .expect_err("modified DPAPI material must not open");
    assert!(
        error
            .downcast_ref::<IdentityStoreError>()
            .is_some_and(|error| matches!(error, IdentityStoreError::Unseal(_))),
        "unexpected error: {error}"
    );

    std::fs::remove_dir_all(directory).unwrap();
}

/// The refusal must be explicit rather than a silent plaintext fallback:
/// a screen promising a protected store must not be served by a file
/// anyone can read.
#[cfg(not(windows))]
#[test]
fn sealing_fails_loudly_where_no_protected_store_exists() {
    let error = seal(b"secret").expect_err("no protected store outside Windows");
    assert!(
        error
            .downcast_ref::<IdentityStoreError>()
            .is_some_and(|e| matches!(e, IdentityStoreError::UnsupportedPlatform)),
        "unexpected error: {error}"
    );
    assert!(unseal(b"secret").is_err());
}

/// Storing must not write anything when the platform cannot seal: a
/// plaintext bundle left behind would be worse than no import at all.
#[cfg(not(windows))]
#[test]
fn a_refused_seal_leaves_no_file_behind() {
    let directory = test_directory("refused-seal");
    let store = ProtectedIdentityStore::at(directory.clone());

    assert!(store.store(&bundle()).is_err());
    assert!(!store.contains("orion-portable"));
    assert!(
        std::fs::read_dir(&directory).is_err(),
        "nothing must have been created"
    );
}

/// A record that exists but cannot be read is not an absent one: the
/// enrollment completion reads "absent" as "no pending request on this
/// machine", and would blame the document for a permission or disk error.
#[test]
fn an_unreadable_named_record_is_not_reported_absent() {
    let directory = tempfile::tempdir().expect("tempdir");
    let store = ProtectedIdentityStore::at(directory.path().to_path_buf());
    std::fs::create_dir(directory.path().join(format!("pending-x{SEALED_SUFFIX}")))
        .expect("a directory where the record should be");

    let error = store.open_named("pending-x").expect_err("unreadable");
    assert!(
        !matches!(
            error.downcast_ref::<IdentityStoreError>(),
            Some(IdentityStoreError::NotFound(_))
        ),
        "{error:#}"
    );
    let absent = store.open_named("pending-y").expect_err("absent");
    assert!(matches!(
        absent.downcast_ref::<IdentityStoreError>(),
        Some(IdentityStoreError::NotFound(_))
    ));
}

/// Without an installed test key, sealing keeps refusing exactly as before.
/// The decision is tested on its own, so no test order can change the answer.
#[cfg(all(feature = "headless", not(windows)))]
#[test]
fn test_sealing_refuses_when_no_test_key_is_installed() {
    let error = seal_via(None, b"secret").expect_err("no key installed");
    assert!(
        error
            .downcast_ref::<IdentityStoreError>()
            .is_some_and(|e| matches!(e, IdentityStoreError::UnsupportedPlatform)),
        "unexpected error: {error}"
    );
    assert!(unseal_via(None, b"secret").is_err());
}

#[cfg(all(feature = "headless", not(windows)))]
#[test]
fn test_sealing_round_trips_through_its_key() {
    let key = [9u8; 32];
    let sealed = seal_with(&key, b"x").expect("seal");
    assert_eq!(unseal_with(&key, &sealed).expect("unseal").as_slice(), b"x");
}

#[cfg(all(feature = "headless", not(windows)))]
#[test]
fn test_sealed_blob_is_not_plaintext_and_is_domain_bound() {
    let key = [9u8; 32];
    let plaintext = b"private-key-material-for-the-test";
    let sealed = seal_with(&key, plaintext).expect("seal");

    assert!(
        !sealed
            .windows(plaintext.len())
            .any(|window| window == plaintext),
        "the plaintext is readable in the sealed blob"
    );
    let other_domain = aether_vault::open(
        "orion-other-domain-v1",
        &aether_vault::Context::new(),
        &aether_vault::Unlock::Key(&key),
        &sealed,
    );
    assert!(other_domain.is_err(), "a blob opened under another domain");
    assert!(
        unseal_with(&[8u8; 32], &sealed).is_err(),
        "a blob opened under another key"
    );
}
