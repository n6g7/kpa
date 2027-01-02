//! Quick unlock through a session: the policy and lock-cause table of
//! `docs/android.md` § 5.2, over a fake Keystore and its scripted dialogs.

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use kpa_core::lock_cause::LockCause;
use zeroize::Zeroizing;

use crate::enclave::DialogEnd;
use crate::enclave::testing::{Dialog, FakeKeystore};
use crate::fixtures::{PASSWORD, database_bytes};
use crate::session::{ChangeError, Session};
use crate::settings::Database;
use crate::source::testing::FakeDocuments;
use crate::unlock::testing::Script;
use crate::unlock::{self, Failure, Outcome};

const HOUR: Duration = Duration::from_secs(3600);

struct Setup {
    session: Arc<Session>,
    keystore: FakeKeystore,
    documents: Arc<FakeDocuments>,
    dir: tempfile::TempDir,
}

fn database(name: &str) -> Database {
    Database {
        name: name.into(),
        document: "content://docs/a".into(),
        keyfile: None,
        serves_logins: true,
        serves_passkeys: true,
        quick_unlock_secs: None,
    }
}

/// A session with the database `one`, its quick unlock on for an hour.
fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let documents = Arc::new(FakeDocuments::default());
    documents.put("content://docs/a", &database_bytes("a", None));
    let keystore = FakeKeystore::default();
    let session = Session::new(dir.path(), documents.clone(), Arc::new(keystore.clone()), 1);
    session.change(|s| s.add(database("one"))).unwrap();
    session.set_quick_unlock("one", Some(HOUR)).unwrap();
    Setup {
        session,
        keystore,
        documents,
        dir,
    }
}

impl Setup {
    fn unlock(&self, script: &Script) -> Outcome {
        unlock::unlock(
            &self.session.databases(),
            self.session.password_cache(),
            "one",
            script,
        )
    }

    fn unlock_typing(&self, password: &str) -> Outcome {
        self.unlock(&Script::default().typed(password))
    }

    fn lock(&self, cause: LockCause) {
        self.session.databases().lock("one", cause).unwrap();
    }

    fn sealed(&self) -> bool {
        self.session.password_cache().expires_in("one").is_some()
    }

    /// A process that ends leaves its records and Keystore's keys, and runs
    /// no drop.
    fn restart(self, boot: i64) -> Setup {
        let Setup {
            session,
            keystore,
            documents,
            dir,
        } = self;
        std::mem::forget(session);
        let session = Session::new(
            dir.path(),
            documents.clone(),
            Arc::new(keystore.clone()),
            boot,
        );
        Setup {
            session,
            keystore,
            documents,
            dir,
        }
    }
}

#[test]
fn turning_it_on_makes_the_key_and_off_deletes_it_without_locking() {
    let s = setup();
    assert_eq!(s.keystore.keys().len(), 1);
    assert_eq!(s.unlock_typing(PASSWORD), Outcome::Unlocked);
    assert!(s.sealed());

    s.session.set_quick_unlock("one", Some(2 * HOUR)).unwrap();
    assert!(
        s.session.databases().any_unlocked(),
        "not locked by a change of time"
    );
    assert!(s.sealed(), "the sealed password stays under the new time");

    s.session.set_quick_unlock("one", None).unwrap();
    assert!(s.keystore.keys().is_empty());
    assert!(!s.sealed());
    assert!(s.session.databases().any_unlocked());
}

#[test]
fn a_boot_count_android_did_not_give_keeps_nothing() {
    let s = setup();
    s.unlock_typing(PASSWORD);
    assert!(s.sealed());
    let s = s.restart(-1);
    assert!(!s.sealed(), "nothing tells this boot from another");
    s.lock(LockCause::ScreenLock);
    s.unlock_typing(PASSWORD);
    assert!(!s.sealed(), "and nothing is sealed");
}

#[test]
fn a_phone_with_no_strong_biometric_refuses_it_and_nothing_changes() {
    let s = setup();
    s.session.set_quick_unlock("one", None).unwrap();
    s.keystore.refuse_keys();

    assert_eq!(
        s.session.set_quick_unlock("one", Some(HOUR)),
        Err(ChangeError::NoBiometric)
    );
    assert_eq!(s.session.settings().databases[0].quick_unlock_secs, None);
    assert_eq!(s.unlock_typing(PASSWORD), Outcome::Unlocked);
    assert!(!s.sealed());
}

#[test]
fn a_time_of_zero_or_past_30_days_is_refused() {
    let s = setup();
    let days = |n: u64| Some(Duration::from_secs(n * 24 * 3600));
    assert!(s.session.set_quick_unlock("one", days(30)).is_ok());
    assert!(s.session.set_quick_unlock("one", days(31)).is_err());
    assert!(
        s.session
            .set_quick_unlock("one", Some(Duration::ZERO))
            .is_err()
    );
    assert!(s.session.set_quick_unlock("nope", days(1)).is_err());
}

#[test]
fn a_typed_unlock_seals_and_the_next_one_is_the_dialogs_with_no_password_field() {
    let s = setup();
    assert_eq!(s.unlock_typing(PASSWORD), Outcome::Unlocked);
    s.lock(LockCause::ScreenLock);

    let script = Script::default();
    assert_eq!(s.unlock(&script), Outcome::Unlocked);

    assert!(
        script.asked.borrow().is_empty(),
        "the password was not asked"
    );
    assert_eq!(s.keystore.reasons(), ["Unlock one"]);
    assert!(s.sealed(), "a recall keeps it, and doesn't move its time");
}

#[test]
fn a_database_without_quick_unlock_shows_no_dialog_and_seals_nothing() {
    let s = setup();
    s.session.set_quick_unlock("one", None).unwrap();

    assert_eq!(s.unlock_typing(PASSWORD), Outcome::Unlocked);
    s.lock(LockCause::ScreenLock);
    let script = Script::default().typed(PASSWORD);
    assert_eq!(s.unlock(&script), Outcome::Unlocked);

    assert_eq!(*script.asked.borrow(), ["one"]);
    assert!(s.keystore.reasons().is_empty());
}

#[test]
fn a_cancel_falls_to_the_password_and_cools_until_a_typed_password_ends_it() {
    let s = setup();
    s.unlock_typing(PASSWORD);
    s.lock(LockCause::ScreenLock);

    s.keystore.push(Dialog::Ends(DialogEnd::Error { code: 10 }));
    let script = Script::default().typed(PASSWORD);
    assert_eq!(s.unlock(&script), Outcome::Unlocked);
    assert_eq!(*script.asked.borrow(), ["one"], "after the dialog");
    assert_eq!(s.keystore.reasons().len(), 1);

    // That typed password sealed anew, which ended the cooldown.
    s.lock(LockCause::ScreenLock);
    let script = Script::default();
    assert_eq!(s.unlock(&script), Outcome::Unlocked);
    assert!(script.asked.borrow().is_empty());
    assert_eq!(s.keystore.reasons().len(), 2);

    // A cancel with no password typed after it: the next unlock has no dialog.
    s.lock(LockCause::ScreenLock);
    s.keystore.push(Dialog::Ends(DialogEnd::Error { code: 13 }));
    let declined = Script::default();
    assert_eq!(s.unlock(&declined), Outcome::Declined);
    assert_eq!(declined.asked.borrow().len(), 1);
    let again = Script::default().typed(PASSWORD);
    assert_eq!(s.unlock(&again), Outcome::Unlocked);
    assert_eq!(s.keystore.reasons().len(), 3, "30 seconds with no dialog");
}

#[test]
fn a_lockout_or_a_missing_biometric_keeps_the_password_and_asks_for_it() {
    let s = setup();
    s.unlock_typing(PASSWORD);
    for code in [7, 9, 11, 12, 1, 5, 3] {
        s.lock(LockCause::ScreenLock);
        s.keystore.push(Dialog::Ends(DialogEnd::Error { code }));
        let script = Script::default().typed(PASSWORD);
        assert_eq!(s.unlock(&script), Outcome::Unlocked, "{code}");
        assert_eq!(script.asked.borrow().len(), 1, "{code}");
        // The typed password sealed anew; what matters is it was kept to that
        // point and nothing failed.
        assert!(s.sealed(), "{code}");
    }
}

#[test]
fn a_key_android_invalidated_or_any_other_error_discards_it_and_asks() {
    for end in [
        DialogEnd::KeyInvalidated,
        DialogEnd::DecryptFailed,
        DialogEnd::Error { code: 8 },
    ] {
        let s = setup();
        s.unlock_typing(PASSWORD);
        s.lock(LockCause::ScreenLock);
        s.keystore.push(Dialog::Ends(end.clone()));
        // Nothing types: what the user is asked shows the password came next.
        let script = Script::default();
        assert_eq!(s.unlock(&script), Outcome::Declined, "{end:?}");
        assert_eq!(script.asked.borrow().len(), 1, "{end:?}");
        assert!(!s.sealed(), "{end:?}");
    }
}

#[test]
fn a_password_the_database_rejects_is_discarded_and_the_typed_one_replaces_it() {
    let s = setup();
    // What an earlier unlock sealed, and another client has since changed.
    let (_source, token) = {
        let source = kpa_core::cancel::CancelSource::new();
        let token = source.token();
        (source, token)
    };
    s.session
        .password_cache()
        .remember("one", &Zeroizing::new("stale".to_string()), &token);

    let script = Script::default().typed(PASSWORD);
    assert_eq!(s.unlock(&script), Outcome::Unlocked);

    assert_eq!(s.keystore.reasons().len(), 1, "the dialog came first");
    assert_eq!(*script.asked.borrow(), ["one"], "then the password");
    assert!(s.sealed(), "the typed password is sealed");
    s.lock(LockCause::ScreenLock);
    assert_eq!(s.unlock(&Script::default()), Outcome::Unlocked);
}

#[test]
fn a_lock_while_the_dialog_is_up_ends_the_unlock_and_discards_the_password() {
    let s = setup();
    s.unlock_typing(PASSWORD);
    s.lock(LockCause::ScreenLock);
    s.keystore.push(Dialog::UntilClosed);
    let databases = s.session.databases();
    let keystore = s.keystore.clone();
    let locker = thread::spawn(move || {
        while !keystore.waiting() {
            thread::sleep(Duration::from_millis(2));
        }
        // The screen turning off, a cause that discards nothing otherwise.
        databases.lock("one", LockCause::ScreenLock).unwrap();
    });

    // A lock of a database with no unlock under way ends nothing: the unlock
    // begins after the first lock, so this one's token is the one cancelled.
    let outcome = s.unlock(&Script::default());
    locker.join().unwrap();

    assert_eq!(outcome, Outcome::Failed(Failure::Locked));
    assert!(!s.sealed());
    assert!(!s.session.databases().any_unlocked());
}

#[test]
fn each_cause_discards_or_keeps_as_the_table_says() {
    for cause in LockCause::ALL {
        let s = setup();
        s.unlock_typing(PASSWORD);
        s.lock(cause);
        let discards = matches!(cause, LockCause::UserRequest | LockCause::UserSwitch);
        assert_eq!(s.sealed(), !discards, "{cause:?}");
    }
}

#[test]
fn the_time_running_out_ends_the_offer() {
    let s = setup();
    s.session
        .set_quick_unlock("one", Some(Duration::from_secs(1)))
        .unwrap();
    s.unlock_typing(PASSWORD);
    s.lock(LockCause::ScreenLock);
    thread::sleep(Duration::from_millis(1100));

    let script = Script::default();
    assert_eq!(s.unlock(&script), Outcome::Declined);
    assert_eq!(script.asked.borrow().len(), 1);
    assert!(s.keystore.reasons().is_empty(), "no dialog");
    assert!(!s.sealed());
}

#[test]
fn a_record_outlasts_the_process_within_its_boot_and_not_a_reboot() {
    let s = setup();
    s.unlock_typing(PASSWORD);
    let s = s.restart(1);
    assert!(s.sealed(), "seeded from the record");
    let script = Script::default();
    assert_eq!(s.unlock(&script), Outcome::Unlocked);
    assert!(script.asked.borrow().is_empty());

    let s = s.restart(2);
    assert!(!s.sealed());
    let script = Script::default().typed(PASSWORD);
    assert_eq!(s.unlock(&script), Outcome::Unlocked);
    assert_eq!(*script.asked.borrow(), ["one"]);
    assert_eq!(
        s.keystore.reasons().len(),
        1,
        "only the first restart's recall"
    );
}

#[test]
fn a_database_removed_takes_its_key_and_its_sealed_password() {
    let s = setup();
    s.unlock_typing(PASSWORD);
    s.session
        .change(|settings| settings.remove("one").map(drop))
        .unwrap();
    assert!(s.keystore.keys().is_empty());
    let records = s.dir.path().join("quick-unlock");
    assert_eq!(
        std::fs::read_dir(records).map(|d| d.count()).unwrap_or(0),
        0
    );
}
