//! Integration tests against `tests/fixture.sh`'s `fixture-ssh.kdbx`:
//! `ssh::keys::scan` against a real database, and `parse_private_key`
//! against each of its key types.

mod common;

use kpa::ssh::keys::{self, SkipReason};
use kpa_core::databases::{Databases, Value};

/// The ssh fixture, unlocked.
fn fixture() -> Databases {
    common::unlocked_fixture(&common::ssh_db())
}

/// Scanning finds exactly the three usable OpenSSH keys (Ed25519, ECDSA
/// and RSA) and reports the passphrase-protected and PEM ones as skipped —
/// the key attachments on `"Historical"` and `"Recycled"` are invisible,
/// since one lives only in history and the other only in the recycle bin.
#[test]
fn scan_finds_the_three_usable_keys_and_skips_the_encrypted_and_pem_ones() {
    let result = keys::scan(&fixture().open("fixture").expect("unlocked"));

    let mut found_names: Vec<&str> = result
        .found
        .iter()
        .map(|k| k.attachment_name.as_str())
        .collect();
    found_names.sort_unstable();
    assert_eq!(found_names, vec!["id_ecdsa", "id_ed25519", "id_rsa"]);

    let mut skipped: Vec<_> = result
        .skipped
        .iter()
        .map(|s| (s.attachment_name.as_str(), s.reason.clone()))
        .collect();
    skipped.sort_by_key(|(name, _)| *name);
    assert_eq!(
        skipped,
        vec![
            ("id_encrypted", SkipReason::Encrypted),
            ("id_rsa_pem", SkipReason::Pem),
        ]
    );

    // Neither the historical nor the recycled key attachment shows up
    // anywhere, found or skipped.
    for entry in result.found.iter().map(|k| k.entry_title.as_deref()) {
        assert_ne!(entry, Some("Historical"));
        assert_ne!(entry, Some("Recycled"));
    }
}

/// History and the recycle bin are ignored at the `Entry::attachments`
/// level already: `"Historical"` and `"Recycled"` have no attachments at all
/// to scan.
#[test]
fn history_and_recycle_bin_attachments_are_never_visited() {
    let databases = fixture();
    let open = databases.open("fixture").expect("unlocked");
    let mut checked = 0;
    for entry in open.entries() {
        let title = entry
            .fields()
            .find(|field| field.key == "Title")
            .and_then(|field| field.value.shareable());
        if matches!(title, Some("Historical" | "Recycled")) {
            checked += 1;
            assert_eq!(entry.attachments().count(), 0, "{title:?}");
        }
    }
    assert_eq!(checked, 2, "the fixture's Historical and Recycled entries");
}

/// `parse_private_key` reads every served key type, and refuses the
/// encrypted one.
#[test]
#[allow(clippy::disallowed_methods)] // The test parses the keys of its own fixture.
fn parse_private_key_reads_every_found_key_type() {
    let databases = fixture();
    let db = databases.open("fixture").expect("unlocked");
    let parses = |attachment_name: &str| {
        db.entries()
            .flat_map(|entry| {
                entry
                    .attachments()
                    .filter(|a| a.name == attachment_name)
                    .map(|a| match a.value {
                        Value::DeriveOnly(secret) => {
                            keys::parse_private_key(secret.reveal()).is_some()
                        }
                        Value::Shareable(_) => panic!("an attachment only derives"),
                    })
                    .collect::<Vec<_>>()
            })
            .next()
            .unwrap_or_else(|| panic!("no attachment named {attachment_name}"))
    };

    for name in ["id_ed25519", "id_rsa", "id_ecdsa"] {
        assert!(parses(name), "{name}");
    }
    assert!(!parses("id_encrypted"));
}

/// A KDBX3 file pools its attachments in the metadata and has each entry
/// name its own by number, so scanning serves each entry's key under that
/// entry's title: `"EntryA"` its Ed25519 key and `"EntryB"` its ECDSA one.
#[test]
fn kdbx3_attachments_stay_with_their_own_entries() {
    let databases = common::unlocked_fixture(&common::ssh_kdbx3_db());
    let result = keys::scan(&databases.open("fixture").expect("unlocked"));

    let mut found: Vec<(&str, &str, String)> = result
        .found
        .iter()
        .map(|key| {
            (
                key.entry_title.as_deref().expect("entry title"),
                key.attachment_name.as_str(),
                key.public_key.algorithm().to_string(),
            )
        })
        .collect();
    found.sort();
    assert_eq!(
        found,
        vec![
            ("EntryA", "id_ed25519", "ssh-ed25519".to_string()),
            ("EntryB", "id_ecdsa", "ecdsa-sha2-nistp256".to_string()),
        ]
    );
    assert!(result.skipped.is_empty());
}
