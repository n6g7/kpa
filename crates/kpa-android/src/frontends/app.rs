//! The app's own screen (`docs/android.md` § 3.1): each database's state,
//! adding, changing and removing one, unlock, and lock for one or all. It is
//! the phone's counterpart of the desktop's tray.

use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kpa_core::cancel::CancelToken;
use kpa_core::databases::FileKind;
use kpa_core::lock_cause::LockCause;
use rustix::event::{PollFd, PollFlags, poll};

use crate::enclave::KeystoreError;
use crate::master_password::MasterPassword;
use crate::session::{ChangeError, Session};
use crate::settings::{self, Invalid};
use crate::unlock::{self, Answer, Ask, Failure, Outcome, Question};

/// The secure password screen, which Kotlin draws.
#[uniffi::export(with_foreign)]
pub trait PasswordScreen: Send + Sync {
    /// Shows the screen for `database` and returns once the user has typed the
    /// master password (empty for a keyfile alone), pushed into a fresh
    /// [`MasterPassword`] a byte at a time, or `None` once the user backed out
    /// or [`PasswordScreen::dismiss`] was called. Runs in the thread that
    /// called [`App::unlock`], which it holds until then.
    fn ask(&self, database: String) -> Option<Arc<MasterPassword>>;

    /// A lock of the database ends the question: the screen goes, and `ask`
    /// returns `None`. Runs in a thread of its own.
    fn dismiss(&self);
}

/// Told when a database is unlocked or locked, whoever did it, in the thread
/// that did: the screen reads [`App::databases`] again.
#[uniffi::export(with_foreign)]
pub trait AppListener: Send + Sync {
    fn changed(&self);
}

/// One of the two files of a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocumentKind {
    Database,
    Keyfile,
}

impl From<FileKind> for DocumentKind {
    fn from(kind: FileKind) -> DocumentKind {
        match kind {
            FileKind::Database => DocumentKind::Database,
            FileKind::Keyfile => DocumentKind::Keyfile,
        }
    }
}

/// What the screen shows of a database.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DatabaseState {
    pub name: String,
    /// The URI of the database's document, which the app holds a grant to.
    pub document: String,
    /// The URI of its keyfile's document, if it has one.
    pub keyfile: Option<String>,
    pub unlocked: bool,
    /// The number of entries, while it is unlocked.
    pub entries: Option<u32>,
    pub serves_logins: bool,
    pub serves_passkeys: bool,
    /// How long a quick unlock lasts, in seconds, when it is on.
    pub quick_unlock_secs: Option<u64>,
    /// How long the biometric dialog would still be offered, in seconds: none
    /// when nothing is sealed, the time has run out or the user cancelled the
    /// dialog a moment ago.
    pub quick_unlock_left_secs: Option<u64>,
}

/// How an unlock ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UnlockResult {
    Unlocked,
    /// The user backed out. No failure.
    Declined,
    UnknownDatabase,
    InProgress,
    /// A lock came in while the screen was up or the file was read.
    Locked,
    /// The app can't read this file: the grant is gone, or the document.
    /// The screen asks the user to pick it again.
    MissingFile {
        file: DocumentKind,
    },
    WrongCredentials,
    /// The file isn't a database kpa reads.
    Unreadable,
    Io,
    Changed,
}

/// Why the app's settings refused a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error, thiserror::Error)]
pub enum AppError {
    #[error("the name is empty, too long or holds a control character")]
    InvalidName,
    #[error("another database has that name")]
    NameTaken,
    #[error("no such database")]
    UnknownDatabase,
    #[error("not a document the system's picker gave")]
    InvalidDocument,
    #[error("too many databases")]
    TooManyDatabases,
    #[error("the idle timeout is zero")]
    InvalidIdleTimeout,
    #[error("the settings could not be stored")]
    Storage,
    #[error("the time of a quick unlock is zero or above 30 days")]
    InvalidQuickUnlockTime,
    /// A quick unlock needs a strong biometric enrolled and a screen lock.
    #[error("no strong biometric is enrolled")]
    NoBiometric,
    #[error("Keystore failed")]
    Keystore,
}

impl From<ChangeError> for AppError {
    fn from(err: ChangeError) -> AppError {
        match err {
            ChangeError::Invalid(Invalid::Name) => AppError::InvalidName,
            ChangeError::Invalid(Invalid::NameTaken) => AppError::NameTaken,
            ChangeError::Invalid(Invalid::UnknownDatabase) => AppError::UnknownDatabase,
            ChangeError::Invalid(Invalid::Document) => AppError::InvalidDocument,
            ChangeError::Invalid(Invalid::TooMany) => AppError::TooManyDatabases,
            ChangeError::Invalid(Invalid::IdleTimeout) => AppError::InvalidIdleTimeout,
            ChangeError::Invalid(Invalid::QuickUnlockTime) => AppError::InvalidQuickUnlockTime,
            ChangeError::Storage => AppError::Storage,
            ChangeError::Keystore(KeystoreError::NoBiometric) => AppError::NoBiometric,
            ChangeError::Keystore(KeystoreError::Failed) => AppError::Keystore,
        }
    }
}

/// The app's screen.
#[derive(uniffi::Object)]
pub struct App {
    session: Arc<Session>,
}

impl App {
    pub(crate) fn new(session: Arc<Session>) -> Arc<App> {
        Arc::new(App { session })
    }
}

#[uniffi::export]
impl App {
    /// Every database, in the settings' order. It checks that each unlocked
    /// one's file is as it was read, and locks one that changed or that its
    /// provider doesn't answer for (`docs/android.md` § 4.2).
    pub fn databases(&self) -> Vec<DatabaseState> {
        let (databases, settings) = self.session.current();
        databases.drop_stale(settings.databases.iter().map(|d| d.name.as_str()));
        let snapshot = databases.snapshot();
        settings
            .databases
            .into_iter()
            .zip(snapshot)
            .map(|(stored, state)| DatabaseState {
                unlocked: state.entries.is_some(),
                entries: state.entries.map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
                document: stored.document,
                keyfile: stored.keyfile,
                serves_logins: stored.serves_logins,
                serves_passkeys: stored.serves_passkeys,
                quick_unlock_secs: stored.quick_unlock_secs,
                quick_unlock_left_secs: self
                    .session
                    .password_cache()
                    .expires_in(&stored.name)
                    .map(|left| left.as_secs()),
                name: stored.name,
            })
            .collect()
    }

    /// Adds a database read from `document` (and `keyfile`), which the picker
    /// gave. Every database is locked by this: see [`Session::change`].
    pub fn add_database(
        &self,
        name: String,
        document: String,
        keyfile: Option<String>,
        serves_logins: bool,
        serves_passkeys: bool,
    ) -> Result<(), AppError> {
        Ok(self.session.change(|settings| {
            settings.add(settings::Database {
                name,
                document,
                keyfile,
                serves_logins,
                serves_passkeys,
                quick_unlock_secs: None,
            })
        })?)
    }

    pub fn remove_database(&self, name: String) -> Result<(), AppError> {
        Ok(self
            .session
            .change(|settings| settings.remove(&name).map(drop))?)
    }

    /// Reads `name` from a document the user picked again.
    pub fn replace_document(&self, name: String, document: String) -> Result<(), AppError> {
        Ok(self.session.change(|settings| {
            settings.change(&name, |database| {
                database.document = document;
                Ok(())
            })
        })?)
    }

    /// Reads `name`'s keyfile from a document the user picked again, or none.
    pub fn replace_keyfile(&self, name: String, keyfile: Option<String>) -> Result<(), AppError> {
        Ok(self.session.change(|settings| {
            settings.change(&name, |database| {
                database.keyfile = keyfile;
                Ok(())
            })
        })?)
    }

    pub fn set_serves(&self, name: String, logins: bool, passkeys: bool) -> Result<(), AppError> {
        Ok(self.session.change(|settings| {
            settings.change(&name, |database| {
                database.serves_logins = logins;
                database.serves_passkeys = passkeys;
                Ok(())
            })
        })?)
    }

    /// How long a quick unlock lasts unless the user picks another time.
    pub fn default_quick_unlock_seconds(&self) -> u64 {
        settings::DEFAULT_QUICK_UNLOCK.as_secs()
    }

    /// Turns quick unlock on for `name` for `seconds` (at most 30 days), or
    /// off (`None`). Turning it on makes the database's key pair in Keystore,
    /// which needs a strong biometric enrolled; it seals at the next unlock
    /// with the password. Turning it off discards the sealed password. No
    /// database is locked by it.
    pub fn set_quick_unlock(&self, name: String, seconds: Option<u64>) -> Result<(), AppError> {
        Ok(self
            .session
            .set_quick_unlock(&name, seconds.map(Duration::from_secs))?)
    }

    pub fn idle_timeout_seconds(&self) -> u64 {
        self.session.settings().idle_timeout_secs
    }

    pub fn set_idle_timeout_seconds(&self, seconds: u64) -> Result<(), AppError> {
        Ok(self
            .session
            .change(|settings| settings.set_idle_timeout(Duration::from_secs(seconds)))?)
    }

    /// Unlocks `name`, asking for its master password on `screen`. Blocks
    /// while the screen is up and while the key is derived: call it from a
    /// thread that isn't the screen's.
    pub fn unlock(&self, name: String, screen: Arc<dyn PasswordScreen>) -> UnlockResult {
        let databases = self.session.databases();
        let outcome = unlock::unlock(
            &databases,
            self.session.password_cache(),
            &name,
            &OnScreen { screen },
        );
        // A settings change while the screen was up or the key was derived
        // locked `databases` and built another: what this unlock made
        // can't be reached, so it doesn't stay.
        if !self.session.is_current(&databases) {
            databases.lock_all(LockCause::UserRequest);
            return UnlockResult::Locked;
        }
        match outcome {
            Outcome::Unlocked => UnlockResult::Unlocked,
            Outcome::Declined => UnlockResult::Declined,
            Outcome::Failed(failure) => match failure {
                Failure::UnknownDatabase => UnlockResult::UnknownDatabase,
                Failure::InProgress => UnlockResult::InProgress,
                Failure::Locked => UnlockResult::Locked,
                Failure::MissingFile(kind) => UnlockResult::MissingFile { file: kind.into() },
                Failure::WrongCredentials => UnlockResult::WrongCredentials,
                Failure::Unreadable => UnlockResult::Unreadable,
                Failure::Io => UnlockResult::Io,
                Failure::Changed => UnlockResult::Changed,
            },
        }
    }

    /// Locks `name`, unlocked or not (which ends a question that waits on
    /// it). The app's Lock button, so the cause is the user's request.
    pub fn lock(&self, name: String) -> Result<(), AppError> {
        self.session
            .databases()
            .lock(&name, LockCause::UserRequest)
            .map_err(|_| AppError::UnknownDatabase)
    }

    pub fn lock_all(&self) {
        self.session.databases().lock_all(LockCause::UserRequest);
    }

    /// `listener` replaces the one before.
    pub fn watch(&self, listener: Arc<dyn AppListener>) {
        self.session.listen(Arc::new(move || listener.changed()));
    }
}

/// Asks on the secure password screen. A lock ends the question: a thread
/// waits on the unlock's token and closes the screen.
struct OnScreen {
    screen: Arc<dyn PasswordScreen>,
}

impl Ask for OnScreen {
    fn ask(&self, question: &Question<'_>, ends: &CancelToken) -> Answer {
        let answered = AtomicBool::new(false);
        // Dropping `answered_wake`'s write end is what says the question is
        // over, and wakes the thread that waits.
        let (answered_wake, answered_read) = match UnixStream::pair() {
            Ok(pair) => pair,
            Err(_) => return Answer::Declined,
        };
        let locked_read = match ends.watch() {
            Ok(Some(read)) => read,
            // Already locked: nothing to ask.
            Ok(None) => return Answer::Declined,
            Err(_) => return Answer::Declined,
        };
        let typed = std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut fds = [
                    PollFd::new(&*locked_read, PollFlags::IN),
                    PollFd::new(&answered_read, PollFlags::IN),
                ];
                // Either end of file: the lock, or the answer.
                while poll(&mut fds, None).is_err() {}
                if !answered.load(Ordering::SeqCst) {
                    self.screen.dismiss();
                }
            });
            let typed = self.screen.ask(question.database.to_string());
            answered.store(true, Ordering::SeqCst);
            drop(answered_wake);
            typed
        });
        // What isn't UTF-8 is not what a text field gives: declined, and wiped.
        match typed.and_then(|password| password.take()) {
            Some(password) => Answer::Password(password),
            None => Answer::Declined,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc;

    use super::*;
    use crate::fixtures::{PASSWORD, database_bytes};
    use crate::source::testing::FakeDocuments;

    /// A screen that answers from a closure.
    struct Screen {
        answer: Box<dyn Fn() -> Option<Arc<MasterPassword>> + Send + Sync>,
        closed: Mutex<usize>,
    }

    impl Screen {
        fn typing(password: &str) -> Arc<Screen> {
            let password = password.to_string();
            Arc::new(Screen {
                answer: Box::new(move || Some(MasterPassword::of(&password))),
                closed: Mutex::new(0),
            })
        }
    }

    impl PasswordScreen for Screen {
        fn ask(&self, _database: String) -> Option<Arc<MasterPassword>> {
            (self.answer)()
        }
        fn dismiss(&self) {
            *self.closed.lock().unwrap() += 1;
        }
    }

    struct Setup {
        app: Arc<App>,
        documents: Arc<FakeDocuments>,
        _dir: tempfile::TempDir,
    }

    fn setup() -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let documents = Arc::new(FakeDocuments::default());
        documents.put("content://docs/personal", &database_bytes("p", None));
        let keystore = Arc::new(crate::enclave::testing::FakeKeystore::default());
        let app = App::new(Session::new(dir.path(), documents.clone(), keystore, 1));
        Setup {
            app,
            documents,
            _dir: dir,
        }
    }

    fn add(setup: &Setup, name: &str) {
        setup
            .app
            .add_database(
                name.into(),
                "content://docs/personal".into(),
                None,
                true,
                false,
            )
            .unwrap();
    }

    #[test]
    fn a_database_is_listed_locked_then_unlocked_then_locked() {
        let setup = setup();
        add(&setup, "personal");
        let listed = setup.app.databases();
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].unlocked);
        assert!(listed[0].serves_logins && !listed[0].serves_passkeys);

        let result = setup
            .app
            .unlock("personal".into(), Screen::typing(PASSWORD));
        assert_eq!(result, UnlockResult::Unlocked);
        let listed = setup.app.databases();
        assert!(listed[0].unlocked);
        assert_eq!(listed[0].entries, Some(1));

        setup.app.lock("personal".into()).unwrap();
        assert!(!setup.app.databases()[0].unlocked);
        assert_eq!(
            setup.app.lock("nope".into()),
            Err(AppError::UnknownDatabase)
        );
    }

    #[test]
    fn lock_all_locks_every_database() {
        let setup = setup();
        add(&setup, "one");
        add(&setup, "two");
        for name in ["one", "two"] {
            assert_eq!(
                setup.app.unlock(name.into(), Screen::typing(PASSWORD)),
                UnlockResult::Unlocked
            );
        }
        setup.app.lock_all();
        assert!(setup.app.databases().iter().all(|d| !d.unlocked));
    }

    #[test]
    fn a_file_replaced_underneath_locks_the_database_at_the_next_listing() {
        let setup = setup();
        add(&setup, "personal");
        setup
            .app
            .unlock("personal".into(), Screen::typing(PASSWORD));
        assert!(setup.app.databases()[0].unlocked);

        setup
            .documents
            .replace("content://docs/personal", &database_bytes("other", None));
        assert!(!setup.app.databases()[0].unlocked);
    }

    #[test]
    fn a_revoked_grant_fails_the_unlock_naming_the_file_and_a_new_pick_fixes_it() {
        let setup = setup();
        add(&setup, "personal");
        setup.documents.revoke("content://docs/personal");
        assert_eq!(
            setup
                .app
                .unlock("personal".into(), Screen::typing(PASSWORD)),
            UnlockResult::MissingFile {
                file: DocumentKind::Database
            }
        );

        setup
            .documents
            .put("content://docs/again", &database_bytes("p", None));
        setup
            .app
            .replace_document("personal".into(), "content://docs/again".into())
            .unwrap();
        assert_eq!(setup.app.databases()[0].document, "content://docs/again");
        assert_eq!(
            setup
                .app
                .unlock("personal".into(), Screen::typing(PASSWORD)),
            UnlockResult::Unlocked
        );
    }

    #[test]
    fn a_wrong_password_and_a_dismissed_screen_leave_it_locked() {
        let setup = setup();
        add(&setup, "personal");
        assert_eq!(
            setup.app.unlock("personal".into(), Screen::typing("wrong")),
            UnlockResult::WrongCredentials
        );
        let dismissed = Arc::new(Screen {
            answer: Box::new(|| None),
            closed: Mutex::new(0),
        });
        assert_eq!(
            setup.app.unlock("personal".into(), dismissed.clone()),
            UnlockResult::Declined
        );
        assert_eq!(*dismissed.closed.lock().unwrap(), 0);
        assert!(!setup.app.databases()[0].unlocked);
    }

    #[test]
    fn a_lock_while_the_screen_is_up_closes_it() {
        let setup = Arc::new(setup());
        add(&setup, "personal");
        let (up_tx, up_rx) = mpsc::channel::<()>();
        let (close_tx, close_rx) = mpsc::channel::<()>();
        struct Waiting {
            up: mpsc::Sender<()>,
            closed: Mutex<mpsc::Receiver<()>>,
            close: mpsc::Sender<()>,
        }
        impl PasswordScreen for Waiting {
            fn ask(&self, _database: String) -> Option<Arc<MasterPassword>> {
                self.up.send(()).unwrap();
                // Returns once `close` is called, as Kotlin's does.
                self.closed.lock().unwrap().recv().ok();
                None
            }
            fn dismiss(&self) {
                self.close.send(()).unwrap();
            }
        }
        let screen = Arc::new(Waiting {
            up: up_tx,
            closed: Mutex::new(close_rx),
            close: close_tx,
        });
        let unlocking = {
            let setup = Arc::clone(&setup);
            std::thread::spawn(move || setup.app.unlock("personal".into(), screen))
        };
        up_rx.recv().unwrap();
        // A lock of the database, even a locked one, ends the question.
        setup.app.lock("personal".into()).unwrap();
        assert_eq!(unlocking.join().unwrap(), UnlockResult::Locked);
    }

    #[test]
    fn an_unlock_that_a_settings_change_overtakes_leaves_nothing_unlocked() {
        let setup = setup();
        add(&setup, "personal");
        let app = Arc::clone(&setup.app);
        let screen = Arc::new(Screen {
            answer: Box::new(move || {
                // While the screen is up, the user changes a setting.
                app.set_serves("personal".into(), false, false).unwrap();
                Some(MasterPassword::of(PASSWORD))
            }),
            closed: Mutex::new(0),
        });
        assert_eq!(
            setup.app.unlock("personal".into(), screen),
            UnlockResult::Locked
        );
        assert!(!setup.app.databases()[0].unlocked);
    }

    #[test]
    fn a_settings_change_is_checked_and_locks_everything() {
        let setup = setup();
        add(&setup, "personal");
        setup
            .app
            .unlock("personal".into(), Screen::typing(PASSWORD));

        assert_eq!(
            setup
                .app
                .add_database("personal".into(), "content://x".into(), None, true, true),
            Err(AppError::NameTaken)
        );
        assert_eq!(
            setup
                .app
                .add_database("new".into(), "file:///x".into(), None, true, true),
            Err(AppError::InvalidDocument)
        );
        assert!(
            setup.app.databases()[0].unlocked,
            "a refusal changes nothing"
        );

        setup
            .app
            .set_serves("personal".into(), false, true)
            .unwrap();
        let listed = setup.app.databases();
        assert!(!listed[0].unlocked);
        assert!(!listed[0].serves_logins && listed[0].serves_passkeys);

        assert_eq!(
            setup.app.set_idle_timeout_seconds(0),
            Err(AppError::InvalidIdleTimeout)
        );
        setup.app.set_idle_timeout_seconds(120).unwrap();
        assert_eq!(setup.app.idle_timeout_seconds(), 120);

        setup.app.remove_database("personal".into()).unwrap();
        assert!(setup.app.databases().is_empty());
        assert_eq!(
            setup.app.remove_database("personal".into()),
            Err(AppError::UnknownDatabase)
        );
    }

    #[test]
    fn the_listener_hears_of_an_unlock_and_a_lock() {
        let setup = setup();
        add(&setup, "personal");
        struct Count(Mutex<usize>);
        impl AppListener for Count {
            fn changed(&self) {
                *self.0.lock().unwrap() += 1;
            }
        }
        let count = Arc::new(Count(Mutex::new(0)));
        setup.app.watch(count.clone());
        setup
            .app
            .unlock("personal".into(), Screen::typing(PASSWORD));
        setup.app.lock("personal".into()).unwrap();
        assert_eq!(*count.0.lock().unwrap(), 2);
    }
}
