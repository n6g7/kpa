//! The app's settings, kept in its private storage (`docs/android.md` § 4.1):
//! each database's name, document, keyfile and what it serves, and the idle
//! timeout. The file is in a directory that backups leave out.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kpa_core::databases::{DatabaseSettings, Serves};
use serde::{Deserialize, Serialize};

use crate::source::{DocumentSource, Documents};

/// The idle timeout a fresh install has.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// What a settings file, a name or a URI may hold, so that nothing read from
/// storage or typed is allocated or shown unbounded.
const MAX_FILE_BYTES: u64 = 1 << 20;
const MAX_DATABASES: usize = 64;
const MAX_NAME_CHARS: usize = 64;
const MAX_URI_BYTES: usize = 4096;

/// How long a quick unlock lasts unless the user picks a time, and the
/// longest they can pick: the desktop's limit (`quick_unlock_ttl`).
pub const DEFAULT_QUICK_UNLOCK: Duration = Duration::from_secs(3 * 24 * 60 * 60);
const MAX_QUICK_UNLOCK: Duration = Duration::from_secs(30 * 24 * 60 * 60);

const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const FILE_NAME: &str = "settings.json";

/// Every database and the idle timeout, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub databases: Vec<Database>,
    pub idle_timeout_secs: u64,
}

/// One database as stored: the URIs of the documents the user picked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Database {
    pub name: String,
    pub document: String,
    pub keyfile: Option<String>,
    pub serves_logins: bool,
    pub serves_passkeys: bool,
    /// How long a quick unlock lasts, in seconds, when it is on for the
    /// database.
    #[serde(default)]
    pub quick_unlock_secs: Option<u64>,
}

/// A change the settings refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Invalid {
    #[error("the name is empty, too long or holds a control character")]
    Name,
    #[error("another database has that name")]
    NameTaken,
    #[error("no such database")]
    UnknownDatabase,
    #[error("not a document the system's picker gave")]
    Document,
    #[error("too many databases")]
    TooMany,
    #[error("the idle timeout is zero or above a week")]
    IdleTimeout,
    #[error("the time of a quick unlock is zero or above 30 days")]
    QuickUnlockTime,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            databases: Vec::new(),
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT.as_secs(),
        }
    }
}

impl Settings {
    pub fn add(&mut self, database: Database) -> Result<(), Invalid> {
        check_name(&database.name)?;
        check_document(&database.document)?;
        if let Some(keyfile) = &database.keyfile {
            check_document(keyfile)?;
        }
        if self.databases.iter().any(|d| d.name == database.name) {
            return Err(Invalid::NameTaken);
        }
        if self.databases.len() >= MAX_DATABASES {
            return Err(Invalid::TooMany);
        }
        check_quick_unlock(database.quick_unlock())?;
        self.databases.push(database);
        Ok(())
    }

    pub fn remove(&mut self, name: &str) -> Result<Database, Invalid> {
        let index = self.index(name)?;
        Ok(self.databases.remove(index))
    }

    /// Changes the database `name`, which must exist; `change` says what to.
    pub fn change(
        &mut self,
        name: &str,
        change: impl FnOnce(&mut Database) -> Result<(), Invalid>,
    ) -> Result<(), Invalid> {
        let index = self.index(name)?;
        let mut changed = self.databases[index].clone();
        change(&mut changed)?;
        if let Some(keyfile) = &changed.keyfile {
            check_document(keyfile)?;
        }
        check_document(&changed.document)?;
        self.databases[index] = changed;
        Ok(())
    }

    pub fn set_idle_timeout(&mut self, timeout: Duration) -> Result<(), Invalid> {
        if timeout.is_zero() || timeout > MAX_IDLE_TIMEOUT {
            return Err(Invalid::IdleTimeout);
        }
        self.idle_timeout_secs = timeout.as_secs();
        Ok(())
    }

    /// Turns quick unlock on for `name` for `time`, or off (`None`).
    pub fn set_quick_unlock(&mut self, name: &str, time: Option<Duration>) -> Result<(), Invalid> {
        check_quick_unlock(time)?;
        let index = self.index(name)?;
        self.databases[index].quick_unlock_secs = time.map(|time| time.as_secs());
        Ok(())
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }

    fn index(&self, name: &str) -> Result<usize, Invalid> {
        self.databases
            .iter()
            .position(|d| d.name == name)
            .ok_or(Invalid::UnknownDatabase)
    }

    /// What the core is built from: each database read through `documents`.
    pub fn for_core(&self, documents: &Arc<dyn Documents>) -> kpa_core::databases::Settings {
        let source = |uri: &String| -> Arc<dyn kpa_core::databases::Source> {
            Arc::new(DocumentSource::new(Arc::clone(documents), uri.clone()))
        };
        kpa_core::databases::Settings {
            databases: self
                .databases
                .iter()
                .map(|d| DatabaseSettings {
                    name: d.name.clone(),
                    source: source(&d.document),
                    keyfile: d.keyfile.as_ref().map(source),
                    serves: Serves {
                        logins: d.serves_logins,
                        passkeys: d.serves_passkeys,
                    },
                })
                .collect(),
            idle_timeout: self.idle_timeout(),
        }
    }
}

impl Database {
    /// How long a quick unlock lasts, if it is on.
    pub fn quick_unlock(&self) -> Option<Duration> {
        self.quick_unlock_secs.map(Duration::from_secs)
    }
}

fn check_quick_unlock(time: Option<Duration>) -> Result<(), Invalid> {
    match time {
        Some(time) if time.as_secs() == 0 || time > MAX_QUICK_UNLOCK => {
            Err(Invalid::QuickUnlockTime)
        }
        _ => Ok(()),
    }
}

pub fn check_name(name: &str) -> Result<(), Invalid> {
    let chars = name.chars().count();
    if name.trim() != name
        || chars == 0
        || chars > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(Invalid::Name);
    }
    Ok(())
}

/// The picker gives `content://` URIs; nothing else is a document kpa reads,
/// and a `file://` URI least of all.
pub fn check_document(uri: &str) -> Result<(), Invalid> {
    if uri.len() > MAX_URI_BYTES
        || !uri.starts_with("content://")
        || uri.chars().any(char::is_control)
    {
        return Err(Invalid::Document);
    }
    Ok(())
}

/// The settings file in the app's private storage.
pub struct Store {
    path: PathBuf,
    /// The file exists and couldn't be read for a reason that may pass: a
    /// save would overwrite what it holds.
    blocked: std::sync::atomic::AtomicBool,
}

impl Store {
    /// `dir` is the app's private directory that backups leave out.
    pub fn new(dir: &Path) -> Store {
        Store {
            path: dir.join(FILE_NAME),
            blocked: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The stored settings, or the defaults if there are none. A file that
    /// isn't settings is moved aside, not deleted, and the defaults are
    /// returned: the next save would overwrite it. A file that can't be read
    /// for another reason (the storage failed) is left as it is, and saving
    /// is refused until the next process reads it.
    pub fn load(&self) -> Settings {
        match self.read() {
            Ok(settings) => settings,
            Err(err) if err.kind() == io::ErrorKind::NotFound => Settings::default(),
            Err(err) => {
                kpa_core::log::warn(format_args!("settings unreadable: {}", err.kind()));
                if err.kind() == io::ErrorKind::InvalidData {
                    let _ = fs::rename(&self.path, self.path.with_extension("json.unreadable"));
                } else {
                    self.blocked
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
                Settings::default()
            }
        }
    }

    fn read(&self) -> io::Result<Settings> {
        let file = fs::File::open(&self.path)?;
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "settings file too large",
            ));
        }
        let settings: Settings = serde_json::from_slice(&bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "settings file"))?;
        // A file someone edited is held to the same rules as a change.
        let mut checked = Settings {
            databases: Vec::new(),
            idle_timeout_secs: settings.idle_timeout_secs,
        };
        checked
            .set_idle_timeout(checked.idle_timeout())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "idle timeout"))?;
        for database in settings.databases {
            checked
                .add(database)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "database"))?;
        }
        Ok(checked)
    }

    /// Writes the file whole, then renames it over the old one, so a crash
    /// leaves one or the other.
    pub fn save(&self, settings: &Settings) -> io::Result<()> {
        if self.blocked.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(io::Error::other("the stored settings were not read"));
        }
        let json = serde_json::to_vec_pretty(settings).map_err(io::Error::other)?;
        let temporary = self.path.with_extension("json.new");
        let mut file = fs::File::create(&temporary)?;
        file.write_all(&json)?;
        file.sync_all()?;
        fs::rename(&temporary, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database(name: &str) -> Database {
        Database {
            name: name.to_string(),
            document: format!("content://docs/{name}"),
            keyfile: None,
            serves_logins: true,
            serves_passkeys: false,
            quick_unlock_secs: None,
        }
    }

    #[test]
    fn the_file_round_trips_and_defaults_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        assert_eq!(store.load(), Settings::default());

        let mut settings = Settings::default();
        settings.add(database("personal")).unwrap();
        settings
            .add(Database {
                keyfile: Some("content://docs/key".into()),
                ..database("work")
            })
            .unwrap();
        settings.set_idle_timeout(Duration::from_secs(90)).unwrap();
        store.save(&settings).unwrap();
        assert_eq!(store.load(), settings);
    }

    #[test]
    fn a_file_that_cannot_be_read_is_set_aside_and_the_defaults_come_back() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(FILE_NAME), b"{ not json").unwrap();
        let store = Store::new(dir.path());
        assert_eq!(store.load(), Settings::default());
        assert!(dir.path().join("settings.json.unreadable").exists());
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    #[test]
    fn a_file_that_cannot_be_opened_is_left_and_blocks_saving() {
        let dir = tempfile::tempdir().unwrap();
        // Not a failure of the file's content: reading a directory fails otherwise.
        fs::create_dir(dir.path().join(FILE_NAME)).unwrap();
        let store = Store::new(dir.path());
        assert_eq!(store.load(), Settings::default());
        assert!(dir.path().join(FILE_NAME).is_dir());
        assert!(store.save(&Settings::default()).is_err());
    }

    #[test]
    fn a_file_with_a_bad_database_is_unreadable_too() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings::default();
        settings.databases.push(Database {
            document: "file:///etc/passwd".into(),
            ..database("evil")
        });
        let store = Store::new(dir.path());
        store.save(&settings).unwrap();
        assert_eq!(store.load(), Settings::default());
    }

    #[test]
    fn names_and_documents_are_checked() {
        let mut settings = Settings::default();
        for name in ["", " x", "x ", "a\nb", &"n".repeat(65)] {
            assert_eq!(settings.add(database(name)), Err(Invalid::Name), "{name:?}");
        }
        for uri in ["", "/sdcard/x.kdbx", "file:///x", "content://a\nb"] {
            let bad = Database {
                document: uri.into(),
                ..database("x")
            };
            assert_eq!(settings.add(bad), Err(Invalid::Document), "{uri:?}");
        }
        settings.add(database("x")).unwrap();
        assert_eq!(settings.add(database("x")), Err(Invalid::NameTaken));
        assert_eq!(settings.remove("y"), Err(Invalid::UnknownDatabase));
    }

    #[test]
    fn databases_are_capped() {
        let mut settings = Settings::default();
        for n in 0..MAX_DATABASES {
            settings.add(database(&n.to_string())).unwrap();
        }
        assert_eq!(settings.add(database("one more")), Err(Invalid::TooMany));
    }

    #[test]
    fn a_change_that_fails_leaves_the_database_as_it_was() {
        let mut settings = Settings::default();
        settings.add(database("x")).unwrap();
        let before = settings.clone();
        let failed = settings.change("x", |d| {
            d.document = "file:///x".into();
            Ok(())
        });
        assert_eq!(failed, Err(Invalid::Document));
        assert_eq!(settings, before);
        settings
            .change("x", |d| {
                d.keyfile = Some("content://docs/k".into());
                Ok(())
            })
            .unwrap();
        assert_eq!(
            settings.databases[0].keyfile.as_deref(),
            Some("content://docs/k")
        );
    }

    #[test]
    fn a_quick_unlock_is_on_for_a_time_up_to_30_days_or_off() {
        let mut settings = Settings::default();
        settings.add(database("x")).unwrap();
        let days = |n: u64| Duration::from_secs(n * 24 * 60 * 60);
        settings
            .set_quick_unlock("x", Some(DEFAULT_QUICK_UNLOCK))
            .unwrap();
        assert_eq!(settings.databases[0].quick_unlock(), Some(days(3)));
        settings.set_quick_unlock("x", Some(days(30))).unwrap();
        assert_eq!(
            settings.set_quick_unlock("x", Some(days(31))),
            Err(Invalid::QuickUnlockTime)
        );
        assert_eq!(
            settings.set_quick_unlock("x", Some(Duration::ZERO)),
            Err(Invalid::QuickUnlockTime)
        );
        assert_eq!(settings.databases[0].quick_unlock(), Some(days(30)));
        assert_eq!(
            settings.set_quick_unlock("y", None),
            Err(Invalid::UnknownDatabase)
        );
        settings.set_quick_unlock("x", None).unwrap();
        assert_eq!(settings.databases[0].quick_unlock(), None);
    }

    #[test]
    fn a_settings_file_from_before_quick_unlock_reads_with_it_off() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(FILE_NAME),
            br#"{"databases":[{"name":"a","document":"content://d/a","keyfile":null,"serves_logins":true,"serves_passkeys":false}],"idle_timeout_secs":60}"#,
        )
        .unwrap();
        let settings = Store::new(dir.path()).load();
        assert_eq!(settings.databases[0].quick_unlock_secs, None);
    }

    #[test]
    fn a_file_with_a_quick_unlock_time_out_of_range_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings::default();
        settings.databases.push(Database {
            quick_unlock_secs: Some(0),
            ..database("x")
        });
        let store = Store::new(dir.path());
        store.save(&settings).unwrap();
        assert_eq!(store.load(), Settings::default());
    }

    #[test]
    fn the_idle_timeout_is_between_zero_and_a_week() {
        let mut settings = Settings::default();
        assert_eq!(
            settings.set_idle_timeout(Duration::ZERO),
            Err(Invalid::IdleTimeout)
        );
        assert_eq!(
            settings.set_idle_timeout(MAX_IDLE_TIMEOUT + Duration::from_secs(1)),
            Err(Invalid::IdleTimeout)
        );
        settings.set_idle_timeout(MAX_IDLE_TIMEOUT).unwrap();
        settings.set_idle_timeout(DEFAULT_IDLE_TIMEOUT).unwrap();
        assert_eq!(settings.idle_timeout(), DEFAULT_IDLE_TIMEOUT);
    }
}
