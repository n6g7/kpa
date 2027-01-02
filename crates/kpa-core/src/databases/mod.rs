//! The databases: which are unlocked, and what locks them. The one stateful
//! part of kpa; front ends call it, and it knows nothing of sockets, prompts,
//! the clipboard or the display session.
//!
//! - An unlocked database is read through an [`Open`] guard, which holds the
//!   core's lock and runs the freshness guard first. The guard's look at the
//!   database's [`Source`] runs without that lock, under a deadline: a source
//!   that doesn't answer reads as changed.
//! - Unlocking is [`Databases::begin_unlock`], whatever the front end does to
//!   get a password, then [`Unlocking::finish`].
//! - Every lock replaces the database's cancel source, which cancels the
//!   [`CancelToken`] of the unlock it ends. An unlock installs only if its
//!   token is still live, so a lock beats an unlock.
//! - Every lock names its [`LockCause`]. What must die with a lock lives in
//!   the front ends and the daemon's wiring, which register an [`Observer`]:
//!   it is told, with the core's lock held, which cause locked a database
//!   (`during_lock`), and after the lock is released, which unlock it ended
//!   (`locked`).

mod attachments;
mod decrypted;
mod entry;
mod file;
mod file_source;
mod freshness;
mod kdf;
mod observer;
mod secret;
mod settings;
mod source;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[cfg(test)]
mod tests;
mod unlock;

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use uuid::Uuid;

use crate::cancel::{CancelSource, CancelToken};
use crate::clock::Moment;
use crate::lock_cause::LockCause;
use crate::log;
use decrypted::Decrypted;
use file::Stamp;

pub use entry::{Attachment, Entry, Field, StoredIcon, StoredImage};
pub use observer::Observer;
pub use secret::{Opaque, Value};
pub use unlock::{Begin, BeginError, UnlockFailure, Unlocking};

/// The keys of the fields KeePass names: the standard ones every entry can
/// have, the one-time-password seeds and settings, and the fields a KeePass
/// client keeps a passkey in.
pub mod fields {
    pub use keepass::db::fields::{NOTES, OTP, PASSWORD, TITLE, URL, USERNAME};

    /// The prefix of the custom fields in which Android KeePass clients keep
    /// an entry's extra URLs (`KP2A_URL`, `KP2A_URL_1`, …).
    const EXTRA_URL_PREFIX: &str = "KP2A_URL";

    /// Whether a field of this key holds one of the entry's URLs: `URL` or
    /// an extra one (`KP2A_URL*`).
    pub fn is_url(key: &str) -> bool {
        key == URL || key.starts_with(EXTRA_URL_PREFIX)
    }

    /// The seed of KeePass 2.x's built-in TOTP, as the text's own bytes.
    pub const TIME_OTP_SECRET: &str = "TimeOtp-Secret";
    /// The seed of KeePass 2.x's built-in TOTP, in hex.
    pub const TIME_OTP_SECRET_HEX: &str = "TimeOtp-Secret-Hex";
    /// The seed of KeePass 2.x's built-in TOTP, in base32.
    pub const TIME_OTP_SECRET_BASE32: &str = "TimeOtp-Secret-Base32";
    /// The seed of KeePass 2.x's built-in TOTP, in base64.
    pub const TIME_OTP_SECRET_BASE64: &str = "TimeOtp-Secret-Base64";
    /// The keys of KeePass 2.x's seeds, in the order an entry that has more
    /// than one is read in.
    pub const TIME_OTP_SEEDS: [&str; 4] = [
        TIME_OTP_SECRET_BASE32,
        TIME_OTP_SECRET_HEX,
        TIME_OTP_SECRET_BASE64,
        TIME_OTP_SECRET,
    ];
    /// The number of digits of a code made from a `TimeOtp-Secret*` seed.
    pub const TIME_OTP_LENGTH: &str = "TimeOtp-Length";
    /// The seconds a code made from a `TimeOtp-Secret*` seed lasts.
    pub const TIME_OTP_PERIOD: &str = "TimeOtp-Period";
    /// The hash of a code made from a `TimeOtp-Secret*` seed.
    pub const TIME_OTP_ALGORITHM: &str = "TimeOtp-Algorithm";

    /// The id of the site a passkey is for, as text.
    pub const PASSKEY_RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";
    /// A passkey's credential id, in base64url.
    pub const PASSKEY_CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
    /// What an older client calls the credential id.
    pub const OLDER_PASSKEY_CREDENTIAL_ID: &str = "KPEX_PASSKEY_GENERATED_USER_ID";
    /// The user handle the site gave a passkey's account, in base64url.
    pub const PASSKEY_USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
    /// The name of a passkey's account.
    pub const PASSKEY_USERNAME: &str = "KPEX_PASSKEY_USERNAME";
    /// What an older client calls the passkey's username.
    pub const OLDER_PASSKEY_USERNAME: &str = "KPXC_PASSKEY_USERNAME";
    /// A passkey's private key, as PKCS#8 text.
    pub const PASSKEY_PRIVATE_KEY_PEM: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
    /// Whether a passkey is backup-eligible, as a KeePass client writes it.
    pub const PASSKEY_FLAG_BE: &str = "KPEX_PASSKEY_FLAG_BE";
    /// Whether a passkey is backed up, as a KeePass client writes it.
    pub const PASSKEY_FLAG_BS: &str = "KPEX_PASSKEY_FLAG_BS";

    /// The keys of the fields that only derive: the TOTP seeds and a passkey's
    /// private key. An entry hands out the text of any other field as it is.
    pub const DERIVE_ONLY: [&str; 6] = [
        OTP,
        TIME_OTP_SECRET_BASE32,
        TIME_OTP_SECRET_HEX,
        TIME_OTP_SECRET_BASE64,
        TIME_OTP_SECRET,
        PASSKEY_PRIVATE_KEY_PEM,
    ];
}
pub use file::{FileError, FileKind};
pub use file_source::FileSource;
pub use kdf::KdfCeiling;
pub use settings::{DatabaseSettings, Served, Serves, Settings};
pub use source::{Metadata, Source, SourceError};

/// Every configured database and the lifecycle around it. `Send + Sync`,
/// built once, shared as an `Arc`.
pub struct Databases {
    served: Vec<Served>,
    /// What each database and keyfile are read through, in the settings'
    /// order.
    sources: Vec<Sources>,
    idle_timeout: Duration,
    /// One slot per config, in config order.
    slots: Mutex<Vec<Slot>>,
    observers: Vec<Arc<dyn Observer>>,
    /// Keeps the placeholder files of [`Databases::for_test`] alive.
    #[cfg(any(test, feature = "testing"))]
    scratch: Option<tempfile::TempDir>,
    /// The placeholder file of each database, in the settings' order.
    #[cfg(any(test, feature = "testing"))]
    scratch_paths: Vec<std::path::PathBuf>,
    /// How many freshness checks have run, for tests that count them.
    #[cfg(any(test, feature = "testing"))]
    freshness_checks: std::sync::atomic::AtomicUsize,
}

/// Where one database, and its keyfile, are read from.
struct Sources {
    database: Arc<dyn Source>,
    keyfile: Option<Arc<dyn Source>>,
}

struct Slot {
    loaded: Option<Loaded>,
    /// Replaced by every lock that covers this database, which cancels every
    /// token taken from the one before, so a prompt waiting on one ends. A
    /// token of the current source is the token of the unlock the database
    /// is in, or the one that is starting.
    source: CancelSource,
    /// An unlock holds the claim: it is prompting or deriving the key.
    unlocking: bool,
}

/// What an unlocked database holds.
struct Loaded {
    db: Decrypted,
    /// The database's stamp when `db` was read.
    stamp: Stamp,
    /// Where this database's idle timer runs from, on a clock that counts
    /// the machine's sleep.
    last_activity: Moment,
}

impl Slot {
    /// Drops the database and replaces the source, even for a database that
    /// is already locked. Returns the token of the unlock this ended, which
    /// is cancelled by the time this returns.
    fn lock(&mut self) -> CancelToken {
        self.loaded = None;
        let ended = self.source.token();
        // Assigning drops the old source, which cancels `ended`.
        self.source = CancelSource::new();
        ended
    }

    /// Installs `db` unless a lock has ended the unlock `token` belongs to.
    fn install(&mut self, token: &CancelToken, db: Decrypted, stamp: Stamp) -> bool {
        if token.is_cancelled() {
            return false;
        }
        self.loaded = Some(Loaded {
            db,
            stamp,
            last_activity: Moment::now(),
        });
        true
    }
}

/// A database a lock covered, and the token of the unlock the lock ended.
struct Covered {
    name: String,
    token: CancelToken,
}

impl Databases {
    /// One slot per database in `settings`, all locked.
    pub fn new(settings: Settings) -> Databases {
        let Settings {
            databases,
            idle_timeout,
        } = settings;
        let slots = databases
            .iter()
            .map(|_| Slot {
                loaded: None,
                source: CancelSource::new(),
                unlocking: false,
            })
            .collect();
        let (served, sources) = databases
            .into_iter()
            .map(|database| {
                (
                    Served {
                        name: database.name,
                        serves: database.serves,
                    },
                    Sources {
                        database: database.source,
                        keyfile: database.keyfile,
                    },
                )
            })
            .unzip();
        Databases {
            served,
            sources,
            idle_timeout,
            slots: Mutex::new(slots),
            observers: Vec::new(),
            #[cfg(any(test, feature = "testing"))]
            scratch: None,
            #[cfg(any(test, feature = "testing"))]
            scratch_paths: Vec::new(),
            #[cfg(any(test, feature = "testing"))]
            freshness_checks: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Before the core is shared. Observers are told in registration order.
    pub fn observe(&mut self, observer: Arc<dyn Observer>) {
        self.observers.push(observer);
    }

    /// Every database, in the settings' order, with what it serves.
    pub fn served(&self) -> &[Served] {
        &self.served
    }

    /// Holds the core's lock while the guard lives. The freshness guard runs
    /// first, and a changed file, or one that doesn't answer in time, locks
    /// the database and says `Stale`. A lock that came in meanwhile says
    /// `Locked`.
    pub fn open(&self, name: &str) -> Result<Open<'_>, OpenError> {
        let index = self.index(name).ok_or(OpenError::UnknownDb)?;
        let (slots, stale) = self.checked_slots(index);
        if let Some(ended) = stale {
            drop(slots);
            self.tell_locked(&[self.logged(index, ended)]);
            return Err(OpenError::Stale);
        }
        if slots[index].loaded.is_none() {
            return Err(OpenError::Locked);
        }
        Ok(Open {
            databases: self,
            slots,
            index,
        })
    }

    /// Name and entry count (None = locked) per database, in config order.
    /// Runs no freshness guard.
    pub fn snapshot(&self) -> Vec<Snapshot> {
        let slots = self.slots();
        self.served
            .iter()
            .zip(slots.iter())
            .map(|(served, slot)| Snapshot {
                name: served.name.clone(),
                entries: slot.loaded.as_ref().map(|loaded| entry::count(&loaded.db)),
            })
            .collect()
    }

    pub fn any_unlocked(&self) -> bool {
        self.slots().iter().any(|slot| slot.loaded.is_some())
    }

    /// A token that the next lock of `name` cancels, a lock that finds it
    /// already locked included: for a prompt that offers the database, whether
    /// or not it is unlocked, and ends with a lock of it.
    pub fn until_locked(&self, name: &str) -> Result<CancelToken, UnknownDb> {
        let index = self.index(name).ok_or(UnknownDb)?;
        Ok(self.slots()[index].source.token())
    }

    /// Locks one database for `cause`, a locked one included (that ends a
    /// prompt waiting on it), then tells observers.
    pub fn lock(&self, name: &str, cause: LockCause) -> Result<(), UnknownDb> {
        let index = self.index(name).ok_or(UnknownDb)?;
        let token = self.lock_slot(&mut self.slots()[index], index, cause);
        self.tell_locked(&[self.covered(index, token)]);
        Ok(())
    }

    /// Locks every database for `cause` in one hold; observers are told of
    /// each, in config order, before the call returns.
    pub fn lock_all(&self, cause: LockCause) {
        let covered: Vec<Covered> = {
            let mut slots = self.slots();
            slots
                .iter_mut()
                .enumerate()
                .map(|(index, slot)| {
                    let token = self.lock_slot(slot, index, cause);
                    self.covered(index, token)
                })
                .collect()
        };
        self.tell_locked(&covered);
    }

    /// Locks each unlocked database idle for `idle_timeout` as of `now`.
    pub fn expire_idle(&self, now: Moment) {
        let covered: Vec<Covered> = {
            let mut slots = self.slots();
            let mut covered = Vec::new();
            for (index, slot) in slots.iter_mut().enumerate() {
                let idle = slot.loaded.as_ref().is_some_and(|loaded| {
                    now.saturating_duration_since(loaded.last_activity) >= self.idle_timeout
                });
                if idle {
                    let token = self.lock_slot(slot, index, LockCause::Idle);
                    covered.push(self.covered(index, token));
                }
            }
            covered
        };
        for locked in &covered {
            log::info(format_args!(
                "locked {:?} after idle timeout ({:?})",
                locked.name, self.idle_timeout
            ));
        }
        self.tell_locked(&covered);
    }

    /// A poisoned mutex is recovered: a panic on one thread must not make
    /// every later call panic too.
    fn slots(&self) -> MutexGuard<'_, Vec<Slot>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn index(&self, name: &str) -> Option<usize> {
        self.served.iter().position(|served| served.name == name)
    }

    /// Locks `slot`, which is slot `index` and is held under the core's lock,
    /// and tells each observer's [`Observer::during_lock`] before that lock is
    /// released. Every lock goes through here.
    fn lock_slot(&self, slot: &mut Slot, index: usize, cause: LockCause) -> CancelToken {
        let token = slot.lock();
        let name = &self.served[index].name;
        for observer in &self.observers {
            observer.during_lock(name, cause);
        }
        token
    }

    fn covered(&self, index: usize, token: CancelToken) -> Covered {
        Covered {
            name: self.served[index].name.clone(),
            token,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    UnknownDb,
    Locked,
    /// The file changed since it was read; the database is locked now.
    Stale,
}

/// The name is not a configured database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownDb;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub name: String,
    /// The entry count, or `None` if the database is locked.
    pub entries: Option<usize>,
}

impl Snapshot {
    pub fn is_locked(&self) -> bool {
        self.entries.is_none()
    }
}

/// An unlocked database, read while the guard holds the core's lock: don't
/// call the core while it lives.
pub struct Open<'a> {
    databases: &'a Databases,
    slots: MutexGuard<'a, Vec<Slot>>,
    index: usize,
}

impl Open<'_> {
    fn slot(&self) -> &Slot {
        &self.slots[self.index]
    }

    fn loaded(&self) -> &Loaded {
        self.slot()
            .loaded
            .as_ref()
            .expect("`open` checks the database is unlocked, and the guard keeps the core's lock")
    }

    /// The configured name of this database.
    pub fn name(&self) -> &str {
        &self.databases.served[self.index].name
    }

    /// The token of the unlock this database is in: the lock that ends the
    /// unlock cancels it, for good.
    pub fn unlock_token(&self) -> CancelToken {
        self.slot().source.token()
    }

    /// How long, as of `now`, before the core locks this database for being
    /// idle, if nothing uses it. A read: it doesn't reset the idle timer.
    pub fn idle_left(&self, now: Moment) -> Duration {
        self.databases
            .idle_timeout
            .saturating_sub(now.saturating_duration_since(self.loaded().last_activity))
    }

    /// Counts as activity: resets the idle timer.
    pub fn touch(&mut self) {
        let index = self.index;
        if let Some(loaded) = self.slots[index].loaded.as_mut() {
            loaded.last_activity = Moment::now();
        }
    }

    /// Every entry, the recycle bin's included, in tree order.
    pub fn entries(&self) -> impl Iterator<Item = Entry<'_>> {
        entry::entries(&self.loaded().db)
    }

    pub fn entry_count(&self) -> usize {
        entry::count(&self.loaded().db)
    }

    /// None: no such entry.
    pub fn entry(&self, uuid: Uuid) -> Option<Entry<'_>> {
        entry::find(&self.loaded().db, uuid)
    }
}
