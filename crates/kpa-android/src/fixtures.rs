//! Databases and documents for the tests of this crate, and the writer of the
//! fixtures the emulator tests read.

use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use keepass::config::KdfConfig;
use keepass::{Database, DatabaseKey};
use kpa_core::databases::Databases;

use crate::settings::{self, Settings};
use crate::source::Documents;
use crate::source::testing::FakeDocuments;
use crate::unlock::{self, testing::Script};

pub(crate) const PASSWORD: &str = "hunter2";
/// The bytes of the keyfile of [`Fixture::with_keyfile`].
pub(crate) const KEYFILE: &[u8] = b"a keyfile that is not xml, so its bytes are hashed";

/// A database with one entry, written with a one-round key derivation so
/// that reading it is quick, and opened by [`PASSWORD`] and `keyfile`.
pub(crate) fn database_bytes(title: &str, keyfile: Option<&[u8]>) -> Vec<u8> {
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 1 };
    db.root_mut()
        .add_entry()
        .set_unprotected(keepass::db::fields::TITLE, title.to_string());
    let mut key = DatabaseKey::new().with_password(PASSWORD);
    if let Some(keyfile) = keyfile {
        key = key
            .with_keyfile(&mut Cursor::new(keyfile))
            .expect("keyfile");
    }
    let mut bytes = Vec::new();
    db.save(&mut bytes, key).expect("saves");
    bytes
}

/// A core over fake documents: every database `content://docs/<name>`, and
/// its keyfile `content://docs/<name>.key`.
pub(crate) struct Fixture {
    pub(crate) documents: Arc<FakeDocuments>,
    pub(crate) databases: Arc<Databases>,
}

impl Fixture {
    pub(crate) fn with(names: &[&str]) -> Fixture {
        Fixture::build(names, &[])
    }

    /// One database, `name`, that a keyfile opens with the password.
    pub(crate) fn with_keyfile(name: &str) -> Fixture {
        Fixture::build(&[], &[name])
    }

    fn build(plain: &[&str], with_keyfile: &[&str]) -> Fixture {
        let documents = Arc::new(FakeDocuments::default());
        let mut settings = Settings::default();
        for (name, keyfile) in plain
            .iter()
            .map(|n| (n, false))
            .chain(with_keyfile.iter().map(|n| (n, true)))
        {
            let uri = format!("content://docs/{name}");
            let key_uri = format!("{uri}.key");
            documents.put(&uri, &database_bytes(name, keyfile.then_some(KEYFILE)));
            if keyfile {
                documents.put(&key_uri, KEYFILE);
            }
            settings
                .add(settings::Database {
                    name: name.to_string(),
                    document: uri,
                    keyfile: keyfile.then_some(key_uri),
                    serves_logins: true,
                    serves_passkeys: false,
                    quick_unlock_secs: None,
                })
                .expect("valid");
        }
        let as_documents: Arc<dyn Documents> = documents.clone();
        let databases = Arc::new(Databases::new(settings.for_core(&as_documents)));
        Fixture {
            documents,
            databases,
        }
    }

    pub(crate) fn document(&self, name: &str) -> String {
        format!("content://docs/{name}")
    }

    pub(crate) fn keyfile(&self, name: &str) -> String {
        format!("content://docs/{name}.key")
    }

    /// Unlocks `name` with [`PASSWORD`].
    pub(crate) fn unlock_with_password(&self, name: &str) {
        let outcome = unlock::unlock(
            &self.databases,
            &kpa_core::password_cache::PasswordCache::off(),
            name,
            &Script::default().typed(PASSWORD),
        );
        assert_eq!(outcome, unlock::Outcome::Unlocked);
    }
}

/// Writes the databases the emulator tests pick through the system's picker
/// to the directory in `KPA_WRITE_FIXTURES`:
/// `KPA_WRITE_FIXTURES=android/app/src/androidTest/assets cargo test -p
/// kpa-android write_emulator_fixtures -- --ignored`. Their password is
/// [`PASSWORD`].
#[test]
#[ignore = "writes files"]
fn write_emulator_fixtures() {
    let dir = std::env::var("KPA_WRITE_FIXTURES").expect("KPA_WRITE_FIXTURES");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("personal.kdbx"), database_bytes("Example", None)).unwrap();
    std::fs::write(
        dir.join("vault.kdbx"),
        database_bytes("Vaulted", Some(KEYFILE)),
    )
    .unwrap();
    std::fs::write(dir.join("vault.key"), KEYFILE).unwrap();
}
