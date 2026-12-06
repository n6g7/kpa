#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use keepass::config::KdfConfig;
use keepass::{Database, DatabaseKey};
use kpa::config::DatabaseConfig;
use kpa::databases::{Begin, Databases};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

// Scans a database for passkeys (`kpa::passkeys::scan`) as the daemon does:
// one entry holding the attributes a KeePass client writes for a passkey,
// whose values are what the fuzzer makes of them, saved as a real database,
// unlocked, and read through its guard. The text of the private key, the ids
// and the site's id are all read from there, so the input reaches the parsers
// by the one way a vault's text can: through the XML of a database, which
// holds no control characters.
//
// Whatever the bytes are, the answer is a passkey, a reason the entry is
// skipped, or no passkey at all, never a panic or an unbounded hang. A
// database that can't be written or opened with those values (a character
// XML can't hold) is not an input of this target.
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
);

const PASSWORD: &str = "fuzz";

fn database_path() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        std::env::temp_dir().join(format!("kpa-fuzz-passkey-entry-{}.kdbx", std::process::id()))
    })
}

fuzz_target!(|input: Entry<'_>| {
    let ((relying_party, credential_id, user_handle, private_key), optional, protected) = input;
    let (username, older_username, older_credential_id, entry_username, title) = optional;

    let named = [
        ("KPEX_PASSKEY_RELYING_PARTY", Some(relying_party)),
        ("KPEX_PASSKEY_CREDENTIAL_ID", Some(credential_id)),
        ("KPEX_PASSKEY_USER_HANDLE", Some(user_handle)),
        ("KPEX_PASSKEY_PRIVATE_KEY_PEM", Some(private_key)),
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

    let databases = Databases::new(
        vec![DatabaseConfig {
            name: "fuzz".to_string(),
            path: path.clone(),
            keyfile: None,
            serve_ssh_keys: false,
            serve_passkeys: false,
            serve_logins: false,
            ssh_keys: Vec::new(),
        }],
        Duration::from_secs(3600),
    );
    let password = Zeroizing::new(PASSWORD.to_string());
    let Ok(Begin::Started(unlocking)) = databases.begin_unlock("fuzz") else {
        return;
    };
    if unlocking.finish(Some(&password)).is_err() {
        return;
    }
    let open = databases.open("fuzz").expect("it was just unlocked");

    let scan = kpa::passkeys::scan(&open);
    assert!(scan.found.len() + scan.skipped.len() <= 1);
    for found in &scan.found {
        // What is shown of a site id is never one the user marked protected.
        assert_eq!(
            found.passkey.shown_relying_party().is_none(),
            protected & 1 != 0
        );
        assert!(!found.passkey.account.is_empty());
    }
});
