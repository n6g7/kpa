#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use keepass::config::KdfConfig;
use keepass::{Database, DatabaseKey};
use kpa::config::DatabaseConfig;
use kpa_core::databases::{Begin, Databases, Settings};
use kpa_core::passkeys::Assertion;
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

// Scans a database for passkeys (`kpa_core::passkeys::scan`) as the daemon does:
// one entry holding the attributes a KeePass client writes for a passkey,
// whose values are what the fuzzer makes of them, saved as a real database,
// unlocked, and read through its guard. The text of the private key, the ids
// and the site's id are all read from there, so the input reaches the parsers
// by the one way a database's text can: through the XML of a database, which
// holds no control characters.
//
// Whatever the bytes are, the answer is a passkey, a reason the entry is
// skipped, or no passkey at all, never a panic or an unbounded hang. A
// database that can't be written or opened with those values (a character
// XML can't hold) is not an input of this target.
//
// The sign-in reads the same entry: `kpa_core::passkeys::answering` for the site the
// entry names and for the site the fuzzer names, with the entry's credential id
// on the allow list and without, and `Assertion::sign` for what it finds. A
// key the fuzzer makes is rarely one that parses, so part of the inputs has its
// attributes replaced by well-formed ones made from them (a host name, ids in
// base64url and a valid Ed25519 key), and those reach the signature.
//
// It writes one small file in the temporary directory, which each input
// overwrites.
type Entry<'a> = (
    // The relying party, credential id, user handle and private key.
    (&'a str, &'a str, &'a str, &'a str),
    // The username, its older name, the older name of the credential id, and
    // the entry's own username and title.
    (
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
    ),
    // Which of the attributes the user marked protected, bit by bit.
    u16,
    // Whether the site, the ids and the key are made well-formed, in place of
    // the text above.
    bool,
);

const PASSWORD: &str = "fuzz";

fn database_path() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        std::env::temp_dir().join(format!(
            "kpa-fuzz-passkey-entry-{}.kdbx",
            std::process::id()
        ))
    })
}

/// `bytes` in base64, in the alphabet that ends in `last_two`, padded or not.
fn base64(bytes: &[u8], last_two: &[u8; 2], padded: bool) -> String {
    let mut alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789".to_vec();
    alphabet.extend(last_two);
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .fold(0u32, |n, byte| (n << 8) | u32::from(*byte))
            << (8 * (3 - chunk.len()));
        for index in 0..=chunk.len() {
            text.push(alphabet[(n >> (18 - 6 * index)) as usize & 63] as char);
        }
        if padded {
            for _ in chunk.len()..3 {
                text.push('=');
            }
        }
    }
    text
}

/// The bare base64 of the PKCS#8 of an Ed25519 key whose seed is 32 bytes of
/// `seed`, which a client may store as it is, without the PEM lines.
fn ed25519_key_text(seed: u8) -> String {
    // PKCS#8: a version, the algorithm 1.3.101.112, and the seed as an octet
    // string in an octet string.
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend([seed; 32]);
    base64(&der, b"+/", true)
}

/// An id in base64url of up to `max` bytes of `text`, one at least.
fn id_text(text: &str, max: usize) -> String {
    let bytes = text.as_bytes();
    let bytes = if bytes.is_empty() { b"id" } else { bytes };
    base64(&bytes[..bytes.len().min(max)], b"-_", false)
}

/// A host name made from the letters and digits of `text`.
fn host_name(text: &str) -> String {
    let label: String = text
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        .take(20)
        .collect();
    format!("{}.example", if label.is_empty() { "a" } else { &label })
}

fuzz_target!(|input: Entry<'_>| {
    let ((relying_party, credential_id, user_handle, private_key), optional, protected, valid) =
        input;
    let (relying_party, credential_id, user_handle, private_key) = if valid {
        (
            host_name(relying_party),
            id_text(credential_id, 1023),
            id_text(user_handle, 64),
            ed25519_key_text(credential_id.len() as u8),
        )
    } else {
        (
            relying_party.to_string(),
            credential_id.to_string(),
            user_handle.to_string(),
            private_key.to_string(),
        )
    };
    let (username, older_username, older_credential_id, entry_username, title) = optional;

    let named = [
        ("KPEX_PASSKEY_RELYING_PARTY", Some(relying_party.as_str())),
        ("KPEX_PASSKEY_CREDENTIAL_ID", Some(credential_id.as_str())),
        ("KPEX_PASSKEY_USER_HANDLE", Some(user_handle.as_str())),
        ("KPEX_PASSKEY_PRIVATE_KEY_PEM", Some(private_key.as_str())),
        ("KPEX_PASSKEY_USERNAME", username),
        ("KPXC_PASSKEY_USERNAME", older_username),
        ("KPEX_PASSKEY_GENERATED_USER_ID", older_credential_id),
        ("UserName", entry_username),
        ("Title", title),
    ];

    let mut db = Database::new();
    {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        for (bit, (key, value)) in named.iter().enumerate() {
            let Some(value) = value else { continue };
            if protected & (1 << bit) != 0 {
                entry.set_protected(*key, *value);
            } else {
                entry.set_unprotected(*key, *value);
            }
        }
    }
    db.config.kdf_config = KdfConfig::Aes { rounds: 1 };
    let path = database_path();
    let Ok(mut file) = std::fs::File::create(path) else {
        return;
    };
    if db
        .save(&mut file, DatabaseKey::new().with_password(PASSWORD))
        .is_err()
    {
        return;
    }
    drop(file);

    let databases = Databases::new(Settings {
        databases: vec![
            DatabaseConfig {
                name: "fuzz".to_string(),
                path: path.clone(),
                keyfile: None,
                serve_ssh_keys: false,
                serve_passkeys: false,
                autofill_passkeys: false,
                quick_unlock_ttl: None,
                serve_logins: false,
                ssh_keys: Vec::new(),
                passkeys: Vec::new(),
            }
            .settings(),
        ],
        idle_timeout: Duration::from_secs(3600),
    });
    let password = Zeroizing::new(PASSWORD.to_string());
    let Ok(Begin::Started(unlocking)) = databases.begin_unlock("fuzz") else {
        return;
    };
    if unlocking.finish(Some(&password)).is_err() {
        return;
    }
    let open = databases.open("fuzz").expect("it was just unlocked");

    let scan = kpa_core::passkeys::scan(&open);
    assert!(scan.found.len() + scan.skipped.len() <= 1);
    for found in &scan.found {
        // What is shown of a site id is never one the user marked protected.
        assert_eq!(
            found.passkey.shown_relying_party().is_none(),
            protected & 1 != 0
        );
        assert!(!found.passkey.account.is_empty());

        // The request for the site a passkey is for finds it, whatever the
        // allow list names of its credential id, and what it finds signs
        // without a panic.
        if let Some(site) = found.passkey.shown_relying_party() {
            let answering = kpa_core::passkeys::answering(&open, site, &[]);
            assert!(
                answering
                    .iter()
                    .any(|passkey| passkey.entry == found.passkey.entry)
            );
            let allow = [found.passkey.credential_id.to_vec()];
            assert!(!kpa_core::passkeys::answering(&open, site, &allow).is_empty());
            for passkey in &answering {
                let _ = Assertion::sign(&open, passkey, &[7; 32]);
            }
        }
    }
    // Whatever site a request names and whatever it lists, nothing answers
    // that the scan did not find.
    for allow in [
        vec![],
        vec![credential_id.as_bytes().to_vec()],
        vec![Vec::new()],
    ] {
        let answering = kpa_core::passkeys::answering(&open, &relying_party, &allow);
        assert!(answering.len() <= scan.found.len());
        for passkey in &answering {
            assert!(
                scan.found
                    .iter()
                    .any(|found| found.passkey.entry == passkey.entry)
            );
            let _ = Assertion::sign(&open, passkey, &[0; 32]);
        }
    }
});
