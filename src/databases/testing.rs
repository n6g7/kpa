//! In-memory databases for unit tests in any subsystem: the real core with a
//! database installed at the file read, so locks, tokens and observers behave
//! as in production. No test names a `keepass` type.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use keepass::DatabaseKey;
use keepass::config::KdfConfig;
use keepass::db::{Value, fields};

use super::decrypted::Decrypted;
use super::file;
use super::{DatabaseSettings, Databases, FileSource, Observer, Serves, Settings, Slot};
use crate::lock_cause::LockCause;

/// Records the cause of every lock it is told of, for a test of a front end
/// that locks: which cause it names.
#[derive(Default)]
pub(crate) struct LockCauses(std::sync::Mutex<Vec<(String, LockCause)>>);

impl LockCauses {
    /// What was told since the last call, in order.
    pub(crate) fn take(&self) -> Vec<(String, LockCause)> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl Observer for LockCauses {
    fn during_lock(&self, db: &str, cause: LockCause) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((db.to_string(), cause));
    }
}

/// The password of the databases [`Databases::write_for_test`] writes.
pub(crate) const PASSWORD: &str = "hunter2";

/// One entry of an in-memory database.
#[derive(Clone)]
pub(crate) struct TestEntry {
    title: String,
    /// Key, value, and whether the user marked it protected.
    fields: Vec<(String, String, bool)>,
    attachments: Vec<(String, Vec<u8>)>,
    in_recycle_bin: bool,
    hidden_from_browsers: bool,
    group_hidden_from_browsers: bool,
    icon: Option<TestIcon>,
}

#[derive(Clone)]
enum TestIcon {
    Standard(usize),
    Custom(Vec<u8>),
}

impl TestEntry {
    pub(crate) fn new(title: &str) -> TestEntry {
        TestEntry {
            title: title.to_string(),
            fields: Vec::new(),
            attachments: Vec::new(),
            in_recycle_bin: false,
            hidden_from_browsers: false,
            group_hidden_from_browsers: false,
            icon: None,
        }
    }

    pub(crate) fn field(mut self, key: &str, value: &str) -> TestEntry {
        self.fields
            .push((key.to_string(), value.to_string(), false));
        self
    }

    /// A field the user marked protected in their KeePass client. One keyed
    /// `Title` replaces the title.
    pub(crate) fn protected_field(mut self, key: &str, value: &str) -> TestEntry {
        self.fields.push((key.to_string(), value.to_string(), true));
        self
    }

    /// One of KeePass's own icons, by its number.
    pub(crate) fn standard_icon(mut self, number: usize) -> TestEntry {
        self.icon = Some(TestIcon::Standard(number));
        self
    }

    /// A custom icon holding `data`, whatever it is.
    pub(crate) fn custom_icon(mut self, data: impl Into<Vec<u8>>) -> TestEntry {
        self.icon = Some(TestIcon::Custom(data.into()));
        self
    }

    pub(crate) fn attachment(mut self, name: &str, data: impl Into<Vec<u8>>) -> TestEntry {
        self.attachments.push((name.to_string(), data.into()));
        self
    }

    pub(crate) fn in_recycle_bin(mut self) -> TestEntry {
        self.in_recycle_bin = true;
        self
    }

    /// The entry carries the custom data `BrowserHideEntry` = `true`.
    pub(crate) fn hidden_from_browsers(mut self) -> TestEntry {
        self.hidden_from_browsers = true;
        self
    }

    /// The group the entry is in carries the custom data `BrowserHideEntry`
    /// = `true`.
    pub(crate) fn in_group_hidden_from_browsers(mut self) -> TestEntry {
        self.group_hidden_from_browsers = true;
        self
    }
}

pub(super) fn build(entries: Vec<TestEntry>) -> keepass::Database {
    let mut db = keepass::Database::new();
    let mut bin_id = None;
    let mut shared = std::collections::HashMap::new();
    {
        let mut root = db.root_mut();
        for entry in entries {
            let mut group = if entry.in_recycle_bin {
                let bin = root.add_group();
                bin_id = Some(bin.id());
                bin
            } else {
                root.add_group()
            };
            if entry.group_hidden_from_browsers {
                group.custom_data.insert(
                    "BrowserHideEntry".to_string(),
                    keepass::db::CustomDataItem {
                        value: Some(keepass::db::CustomDataValue::String("true".to_string())),
                        last_modification_time: None,
                    },
                );
            }
            let mut added = group.add_entry();
            if entry.hidden_from_browsers {
                added.custom_data.insert(
                    "BrowserHideEntry".to_string(),
                    keepass::db::CustomDataItem {
                        value: Some(keepass::db::CustomDataValue::String("true".to_string())),
                        last_modification_time: None,
                    },
                );
            }
            match entry.icon {
                Some(TestIcon::Standard(number)) => added.set_icon_builtin(number),
                // Entries given the same bytes share one custom icon, as
                // KeePass does.
                Some(TestIcon::Custom(data)) => match shared.get(&data) {
                    Some(id) => added
                        .set_icon_custom(*id)
                        .expect("a custom icon of the database"),
                    None => {
                        let id = added.set_icon_custom_new(data.clone()).id();
                        shared.insert(data, id);
                    }
                },
                None => {}
            }
            added.set_unprotected(fields::TITLE, entry.title);
            for (key, value, protected) in entry.fields {
                if protected {
                    added.set_protected(key, value);
                } else {
                    added.set_unprotected(key, value);
                }
            }
            for (name, data) in entry.attachments {
                added.add_attachment(name, Value::unprotected(data));
            }
        }
    }
    if let Some(bin_id) = bin_id {
        db.meta.recyclebin_uuid = Some(bin_id.uuid());
    }
    db
}

impl Databases {
    /// A core with one database, `personal`, unlocked and holding `entries`.
    pub(crate) fn with_entries_for_test(entries: Vec<TestEntry>) -> Databases {
        let databases = Databases::for_test(
            vec![database_for_test("personal", Serves::LOGINS)],
            Duration::from_secs(3600),
        );
        databases.install_for_test("personal", entries);
        databases
    }

    /// Like `new`, with each database's source replaced by a placeholder
    /// file in a temp directory that a field of `Databases` keeps alive, and
    /// no keyfile.
    pub(crate) fn for_test(
        mut databases: Vec<DatabaseSettings>,
        idle_timeout: Duration,
    ) -> Databases {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut paths = Vec::new();
        for database in &mut databases {
            let path = dir.path().join(format!("{}.kdbx", database.name));
            std::fs::write(&path, b"placeholder").expect("placeholder file");
            database.source = Arc::new(FileSource::new(path.clone()));
            database.keyfile = None;
            paths.push(path);
        }
        let mut databases = Databases::new(Settings {
            databases,
            idle_timeout,
        });
        databases.scratch = Some(dir);
        databases.scratch_paths = paths;
        databases
    }

    /// Installs an in-memory database through the same path as `finish`.
    pub(crate) fn install_for_test(&self, name: &str, entries: Vec<TestEntry>) {
        let index = self.index(name).expect("a configured database");
        let stamp = file::Stamp::of(self.sources[index].database.as_ref())
            .expect("`for_test` made the placeholder file");
        let token = {
            let mut slots = self.slots();
            let slot: &mut Slot = &mut slots[index];
            let token = slot.source.token();
            assert!(slot.install(&token, Decrypted::new(build(entries)), stamp));
            token
        };
        self.installed(index, &token);
    }

    /// Writes a real database holding `entries` to `name`'s file, which
    /// [`PASSWORD`] opens: an unlock reads it as it reads any file. Its key
    /// derivation is a single round, so reading it is quick.
    pub(crate) fn write_for_test(&self, name: &str, entries: Vec<TestEntry>) {
        let index = self.index(name).expect("a configured database");
        let mut db = build(entries);
        db.config.kdf_config = KdfConfig::Aes { rounds: 1 };
        let mut file = std::fs::File::create(&self.scratch_paths[index]).expect("the file");
        db.save(&mut file, DatabaseKey::new().with_password(PASSWORD))
            .expect("saves");
    }

    /// How many freshness checks `open` and the rest have run so far.
    pub(crate) fn freshness_checks_for_test(&self) -> usize {
        self.freshness_checks
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Rewrites the placeholder file, so the freshness guard sees a change.
    pub(crate) fn change_file_for_test(&self, name: &str) {
        let index = self.index(name).expect("a configured database");
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.scratch_paths[index])
            .expect("placeholder file");
        file.write_all(b"changed").expect("write");
    }
}

/// A database named `name` that serves `serves`. Its source is a path that
/// doesn't exist, which `Databases::for_test` replaces.
pub(crate) fn database_for_test(name: &str, serves: Serves) -> DatabaseSettings {
    DatabaseSettings {
        name: name.to_string(),
        source: Arc::new(FileSource::new(std::path::PathBuf::new())),
        keyfile: None,
        serves,
    }
}

impl Serves {
    /// A database that serves logins only, which is what a config's
    /// `[[database]]` does unless it says more.
    pub(crate) const LOGINS: Serves = Serves {
        logins: true,
        passkeys: false,
    };
}
