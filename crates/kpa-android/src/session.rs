//! The session of the app's process: its settings and the `Databases` built from
//! them (`docs/android.md` § 3.1). The front ends call it directly.
//!
//! `Databases` is built once from its settings and doesn't change after. A
//! change of the app's settings (a database added, its file picked again, the
//! idle timeout) builds a new one, and locks the old one first, so the
//! databases that were unlocked are locked: the core keeps nothing of them
//! across the change.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use kpa_core::cancel::CancelToken;
use kpa_core::databases::{Databases, Observer};
use kpa_core::lock_cause::LockCause;
use kpa_core::log;

use crate::settings::{Invalid, Settings, Store};
use crate::source::Documents;

/// Why a change of the settings didn't happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeError {
    Invalid(Invalid),
    /// The settings could not be written to the app's storage.
    Storage,
}

impl From<Invalid> for ChangeError {
    fn from(invalid: Invalid) -> ChangeError {
        ChangeError::Invalid(invalid)
    }
}

pub struct Session {
    store: Store,
    documents: Arc<dyn Documents>,
    changes: Arc<Changes>,
    state: Mutex<State>,
}

struct State {
    settings: Settings,
    databases: Arc<Databases>,
}

/// What a screen registers to hear that a database was unlocked or locked.
type Listener = Arc<dyn Fn() + Send + Sync>;

/// Tells the listener of every unlock and lock. It is an observer of every
/// `Databases` the core builds, and the listener outlives them.
#[derive(Default)]
struct Changes(Mutex<Option<Listener>>);

impl Changes {
    fn tell(&self) {
        // Cloned out, so the listener runs with no lock of ours held.
        let listener = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(listener) = listener {
            listener();
        }
    }
}

impl Observer for Changes {
    fn unlocked(&self, _databases: &Databases, _db: &str, _unlock: &CancelToken) {
        self.tell();
    }

    fn locked(&self, _databases: &Databases, _db: &str, _unlock: &CancelToken) {
        self.tell();
    }
}

impl Session {
    /// Reads the settings from `storage` and builds the databases, all
    /// locked.
    pub fn new(storage: &Path, documents: Arc<dyn Documents>) -> Arc<Session> {
        let store = Store::new(storage);
        let settings = store.load();
        let changes = Arc::new(Changes::default());
        let databases = build(&settings, &documents, &changes);
        Arc::new(Session {
            store,
            documents,
            changes,
            state: Mutex::new(State {
                settings,
                databases,
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The databases as of now. A change of the settings gives the next call
    /// another and locks this one: a front end that holds it across a wait
    /// asks [`Session::is_current`] when the wait ends.
    pub fn databases(&self) -> Arc<Databases> {
        Arc::clone(&self.state().databases)
    }

    pub fn settings(&self) -> Settings {
        self.state().settings.clone()
    }

    /// The databases and the settings they were built from, as of one
    /// moment: the i-th of one is the i-th of the other.
    pub fn current(&self) -> (Arc<Databases>, Settings) {
        let state = self.state();
        (Arc::clone(&state.databases), state.settings.clone())
    }

    /// Whether `databases` is still the session's: a settings change since
    /// it was taken has built another, and locked this one.
    pub fn is_current(&self, databases: &Arc<Databases>) -> bool {
        Arc::ptr_eq(&self.state().databases, databases)
    }

    /// Runs `change` on a copy of the settings, stores the result and makes
    /// it the core's. Nothing changes if `change` refuses or the storage
    /// fails.
    pub fn change<T>(
        &self,
        change: impl FnOnce(&mut Settings) -> Result<T, Invalid>,
    ) -> Result<T, ChangeError> {
        let (result, old) = {
            let mut state = self.state();
            let mut settings = state.settings.clone();
            let result = change(&mut settings)?;
            self.store.save(&settings).map_err(|err| {
                log::warn(format_args!("settings not saved: {}", err.kind()));
                ChangeError::Storage
            })?;
            let databases = build(&settings, &self.documents, &self.changes);
            state.settings = settings;
            (result, std::mem::replace(&mut state.databases, databases))
        };
        // With the core's state released: the lock tells the listener, which
        // may ask for the databases.
        old.lock_all(LockCause::UserRequest);
        Ok(result)
    }

    /// `listener` runs after every unlock and lock, in the thread that made
    /// it, and replaces the one before.
    pub fn listen(&self, listener: Listener) {
        *self.changes.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(listener);
    }
}

fn build(
    settings: &Settings,
    documents: &Arc<dyn Documents>,
    changes: &Arc<Changes>,
) -> Arc<Databases> {
    let mut databases = Databases::new(settings.for_core(documents));
    databases.observe(Arc::clone(changes) as Arc<dyn Observer>);
    Arc::new(databases)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::fixtures::database_bytes;
    use crate::settings::Database;
    use crate::source::testing::FakeDocuments;

    fn core() -> (Arc<Session>, Arc<FakeDocuments>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let documents = Arc::new(FakeDocuments::default());
        documents.put("content://docs/a", &database_bytes("a", None));
        let core = Session::new(dir.path(), documents.clone());
        (core, documents, dir)
    }

    fn database(name: &str) -> Database {
        Database {
            name: name.into(),
            document: "content://docs/a".into(),
            keyfile: None,
            serves_logins: true,
            serves_passkeys: true,
        }
    }

    #[test]
    fn a_change_is_stored_and_read_again_by_the_next_process() {
        let (core, documents, dir) = core();
        core.change(|s| s.add(database("one"))).unwrap();
        assert_eq!(core.databases().served().len(), 1);

        let next = Session::new(dir.path(), documents);
        assert_eq!(next.settings(), core.settings());
        assert_eq!(next.databases().served()[0].name, "one");
    }

    #[test]
    fn a_refused_change_changes_nothing() {
        let (core, _documents, _dir) = core();
        core.change(|s| s.add(database("one"))).unwrap();
        let before = Arc::as_ptr(&core.databases());
        let refused = core.change(|s| s.add(database("one")));
        assert_eq!(refused, Err(ChangeError::Invalid(Invalid::NameTaken)));
        assert_eq!(Arc::as_ptr(&core.databases()), before);
    }

    #[test]
    fn a_change_locks_what_was_unlocked_and_the_listener_hears_of_it() {
        let (core, _documents, _dir) = core();
        core.change(|s| s.add(database("one"))).unwrap();
        let heard = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&heard);
        core.listen(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
        let old = core.databases();
        crate::unlock::unlock(
            &old,
            "one",
            &crate::unlock::testing::Script::default().typed(crate::fixtures::PASSWORD),
        );
        assert_eq!(heard.load(Ordering::SeqCst), 1);
        assert!(old.any_unlocked());

        core.change(|s| s.set_idle_timeout(std::time::Duration::from_secs(60)))
            .unwrap();
        assert!(!old.any_unlocked());
        assert!(!core.databases().any_unlocked());
        assert!(heard.load(Ordering::SeqCst) >= 2);
    }

    #[test]
    fn a_change_that_cannot_be_stored_changes_nothing() {
        let (core, _documents, dir) = core();
        // The storage is a directory that is no more.
        drop(dir);
        let refused = core.change(|s| s.add(database("one")));
        assert_eq!(refused, Err(ChangeError::Storage));
        assert!(core.settings().databases.is_empty());
    }
}
