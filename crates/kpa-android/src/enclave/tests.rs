use std::fs;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use kpa_core::cancel::{CancelSource, CancelToken};
use kpa_core::password_cache::{PasswordCache, TouchIdSheetTurn, Verdict};
use zeroize::Zeroizing;

use super::testing::{Dialog, FakeKeystore};
use super::verdict::verdict_of;
use super::*;

const TTL: Duration = Duration::from_secs(3 * 24 * 3600);

struct Setup {
    keystore: FakeKeystore,
    enclave: KeystoreEnclave,
    dir: tempfile::TempDir,
}

fn setup(boot: i64) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let keystore = FakeKeystore::default();
    let records = Arc::new(Records::new(dir.path(), boot));
    let enclave = KeystoreEnclave::new(Arc::new(keystore.clone()), records);
    Setup {
        keystore,
        enclave,
        dir,
    }
}

fn cache(enclave: &KeystoreEnclave) -> PasswordCache {
    PasswordCache::with_enclave(
        Box::new(enclave.clone()),
        [("personal".to_string(), TTL)],
        Box::new(DialogTurn),
        DIALOG_TIMEOUT,
    )
}

fn password(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_string())
}

fn cancel_pair() -> (CancelSource, CancelToken) {
    let source = CancelSource::new();
    let token = source.token();
    (source, token)
}

fn recalled(cache: &PasswordCache) -> Option<String> {
    use kpa_core::password_cache::Recalled;
    let (_source, token) = cancel_pair();
    match cache.recall("personal", "Unlock personal", &token) {
        Recalled::Password(password) => Some(password.to_string()),
        _ => None,
    }
}

fn files(setup: &Setup) -> usize {
    fs::read_dir(setup.dir.path().join("quick-unlock"))
        .map(|dir| dir.count())
        .unwrap_or(0)
}

#[test]
fn every_way_the_dialog_ends_has_its_verdict() {
    let error = |code| verdict_of(&DialogEnd::Error { code });
    // Success.
    assert_eq!(
        verdict_of(&DialogEnd::Unwrapped { key: vec![] }),
        Verdict::Opened
    );
    // The user's cancel and the negative button.
    assert_eq!(error(10), Verdict::Cancelled);
    assert_eq!(error(13), Verdict::Cancelled);
    // Kpa's own cancel.
    assert_eq!(verdict_of(&DialogEnd::Closed), Verdict::Interrupted);
    // A lockout, temporary and permanent; no strong biometric; no
    // hardware, and hardware unavailable; the system's cancel; a timeout.
    assert_eq!(error(7), Verdict::Unavailable);
    assert_eq!(error(9), Verdict::Unavailable);
    assert_eq!(error(11), Verdict::Unavailable);
    assert_eq!(error(12), Verdict::Unavailable);
    assert_eq!(error(1), Verdict::Unavailable);
    assert_eq!(error(5), Verdict::Unavailable);
    assert_eq!(error(3), Verdict::Unavailable);
    // A key Android invalidated and a decrypt that fails.
    assert_eq!(verdict_of(&DialogEnd::KeyInvalidated), Verdict::Unusable);
    assert_eq!(verdict_of(&DialogEnd::DecryptFailed), Verdict::Unusable);
}

#[test]
fn an_error_not_listed_is_unusable_and_none_is_a_miss() {
    // UNABLE_TO_PROCESS, NO_SPACE, VENDOR, NO_DEVICE_CREDENTIAL,
    // SECURITY_UPDATE_REQUIRED, and codes nobody defined.
    for code in [2, 4, 8, 14, 15, 0, 6, 16, 1000, -1] {
        let verdict = verdict_of(&DialogEnd::Error { code });
        assert_eq!(verdict, Verdict::Unusable, "{code}");
        assert_ne!(verdict, Verdict::NoMatch);
    }
}

#[test]
fn a_sealed_password_is_recalled_by_the_dialog_and_never_handed_to_keystore() {
    let setup = setup(1);
    let cache = cache(&setup.enclave);
    let (_source, token) = cancel_pair();
    cache.remember("personal", &password("hunter2"), &token);

    assert_eq!(recalled(&cache).as_deref(), Some("hunter2"));
    assert_eq!(recalled(&cache).as_deref(), Some("hunter2"), "again");
    assert_eq!(setup.keystore.reasons(), ["Unlock personal"; 2]);
    // What the record holds is not the password.
    let stored = fs::read_dir(setup.dir.path().join("quick-unlock"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(!fs::read_to_string(stored).unwrap().contains("hunter2"));
}

#[test]
fn a_record_outlasts_the_core_that_sealed_it_within_its_boot() {
    let setup = setup(7);
    let first = cache(&setup.enclave);
    let (_source, token) = cancel_pair();
    first.remember("personal", &password("hunter2"), &token);
    // The process ends: nothing runs to drop what it holds.
    std::mem::forget(first);

    let records = Arc::new(Records::new(setup.dir.path(), 7));
    let next = KeystoreEnclave::new(Arc::new(setup.keystore.clone()), records);
    let second = cache(&next);
    assert_eq!(recalled(&second), None, "nothing is seeded yet");
    next.seed(&second, ["personal"].into_iter());
    assert_eq!(recalled(&second).as_deref(), Some("hunter2"));
    assert!(second.expires_in("personal").unwrap() <= TTL);
}

#[test]
fn a_record_from_another_boot_is_deleted_unread() {
    let setup = setup(7);
    let first = cache(&setup.enclave);
    let (_source, token) = cancel_pair();
    first.remember("personal", &password("hunter2"), &token);
    std::mem::forget(first);
    assert_eq!(files(&setup), 1);

    let records = Arc::new(Records::new(setup.dir.path(), 8));
    let next = KeystoreEnclave::new(Arc::new(setup.keystore.clone()), records);
    let second = cache(&next);
    next.seed(&second, ["personal"].into_iter());

    assert_eq!(recalled(&second), None);
    assert_eq!(files(&setup), 0);
    assert!(setup.keystore.reasons().is_empty(), "no dialog, no read");
}

#[test]
fn a_record_of_a_database_without_quick_unlock_or_past_its_time_is_deleted() {
    let setup = setup(1);
    let first = cache(&setup.enclave);
    let (_source, token) = cancel_pair();
    first.remember("personal", &password("hunter2"), &token);
    std::mem::forget(first);

    let next = cache(&setup.enclave);
    setup.enclave.seed(&next, ["other"].into_iter());
    assert_eq!(files(&setup), 0, "no such database");

    let (_source, token) = cancel_pair();
    let first = cache(&setup.enclave);
    first.remember("personal", &password("hunter2"), &token);
    std::mem::forget(first);
    let short = PasswordCache::with_enclave(
        Box::new(setup.enclave.clone()),
        [("personal".to_string(), Duration::from_nanos(1))],
        Box::new(DialogTurn),
        DIALOG_TIMEOUT,
    );
    thread::sleep(Duration::from_millis(5));
    setup.enclave.seed(&short, ["personal"].into_iter());
    assert_eq!(files(&setup), 0, "past its time");
}

#[test]
fn an_unreadable_record_is_deleted() {
    let setup = setup(1);
    let records = &setup.enclave.records;
    fs::create_dir_all(&records.dir).unwrap();
    fs::write(records.path(&alias_of("personal")), b"not json").unwrap();
    let cache = cache(&setup.enclave);
    setup.enclave.seed(&cache, ["personal"].into_iter());
    assert_eq!(files(&setup), 0);
}

#[test]
fn a_discard_deletes_the_record_and_a_new_seal_keeps_its_own() {
    let setup = setup(1);
    let cache = cache(&setup.enclave);
    let (_source, token) = cancel_pair();
    cache.remember("personal", &password("one"), &token);
    cache.remember("personal", &password("two"), &token);
    assert_eq!(
        files(&setup),
        1,
        "the first seal's drop leaves the second's"
    );
    assert_eq!(recalled(&cache).as_deref(), Some("two"));

    cache.forget("personal");
    assert_eq!(files(&setup), 0);
}

#[test]
fn a_cancel_keeps_the_record_and_a_lock_while_the_dialog_is_up_discards_it() {
    use kpa_core::password_cache::Recalled;
    let setup = setup(1);
    let cache = Arc::new(cache(&setup.enclave));
    let (_source, token) = cancel_pair();
    cache.remember("personal", &password("hunter2"), &token);

    setup
        .keystore
        .push(Dialog::Ends(DialogEnd::Error { code: 10 }));
    assert!(matches!(
        cache.recall("personal", "Unlock", &token),
        Recalled::AskPassword
    ));
    assert_eq!(files(&setup), 1);
    assert!(cache.expires_in("personal").is_none(), "cooling");

    // A lock while the dialog is up: the unlock's token is cancelled.
    cache.remember("personal", &password("hunter2"), &token);
    setup.keystore.push(Dialog::UntilClosed);
    let (source, unlock) = cancel_pair();
    let locker = thread::spawn({
        let keystore = setup.keystore.clone();
        move || {
            while !keystore.waiting() {
                thread::sleep(Duration::from_millis(2));
            }
            drop(source);
        }
    });
    assert!(matches!(
        cache.recall("personal", "Unlock", &unlock),
        Recalled::Interrupted
    ));
    locker.join().unwrap();
    assert_eq!(files(&setup), 0);
}

#[test]
fn a_dialog_past_its_deadline_ends_and_times_out() {
    let setup = setup(1);
    let cache = PasswordCache::with_enclave(
        Box::new(setup.enclave.clone()),
        [("personal".to_string(), TTL)],
        Box::new(DialogTurn),
        Duration::from_millis(50),
    );
    let (_source, token) = cancel_pair();
    cache.remember("personal", &password("hunter2"), &token);
    setup.keystore.push(Dialog::UntilClosed);

    assert!(matches!(
        cache.recall("personal", "Unlock", &token),
        kpa_core::password_cache::Recalled::TimedOut
    ));
}

#[test]
fn a_dialog_that_ends_without_the_password_leaves_the_sealed_one_as_the_policy_says() {
    let setup = setup(1);
    let cache = cache(&setup.enclave);
    let (_source, token) = cancel_pair();
    let kept = |end: DialogEnd| {
        cache.remember("personal", &password("hunter2"), &token);
        setup.keystore.push(Dialog::Ends(end));
        let _ = cache.recall("personal", "Unlock", &token);
        files(&setup) == 1
    };
    // Lockouts and a missing biometric keep it; so does a cancel.
    assert!(kept(DialogEnd::Error { code: 7 }));
    assert!(kept(DialogEnd::Error { code: 11 }));
    assert!(kept(DialogEnd::Error { code: 13 }));
    // A key Android invalidated, a failed decrypt and an unknown error
    // discard it.
    assert!(!kept(DialogEnd::KeyInvalidated));
    assert!(!kept(DialogEnd::DecryptFailed));
    assert!(!kept(DialogEnd::Error { code: 8 }));
}

#[test]
fn a_key_that_decrypts_nothing_is_unusable() {
    let setup = setup(1);
    let cache = cache(&setup.enclave);
    let (_source, token) = cancel_pair();
    cache.remember("personal", &password("hunter2"), &token);
    setup
        .keystore
        .push(Dialog::Ends(DialogEnd::Unwrapped { key: vec![1; 32] }));

    assert_eq!(recalled(&cache), None);
    assert_eq!(files(&setup), 0);
}

#[test]
fn the_reason_is_made_safe_to_show() {
    assert_eq!(
        DialogTurn.sanitize("Unlock \u{202e}per\nsonal"),
        "Unlock  per sonal"
    );
    assert_eq!(DialogTurn.sanitize(&"x".repeat(500)).chars().count(), 120);
}

#[test]
fn aliases_differ_by_database_and_hold_no_name() {
    assert_ne!(alias_of("a"), alias_of("b"));
    assert!(!alias_of("personal").contains("personal"));
}
