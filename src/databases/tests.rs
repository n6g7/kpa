//! The core alone: the state machine, with in-memory databases and observers
//! that record what they are told.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use super::decrypted::Decrypted;
use super::file::Stamp;
use super::source::{Metadata, Source, SourceError};
use super::testing::{PASSWORD, TestEntry, build};
use super::{
    Begin, BeginError, Databases, Entry, FileError, Observer, OpenError, UnknownDb, UnlockFailure,
    Unlocking, Value,
};
use zeroize::Zeroizing;

use crate::lock_cause::LockCause;

use crate::cancel::CancelToken;
use crate::clock::Moment;
use crate::config::DatabaseConfig;

const HOUR: Duration = Duration::from_secs(3600);

fn config(name: &str) -> DatabaseConfig {
    DatabaseConfig {
        name: name.to_string(),
        path: PathBuf::new(),
        keyfile: None,
        serve_ssh_keys: false,
        serve_passkeys: false,
        autofill_passkeys: false,
        quick_unlock_ttl: None,
        serve_logins: true,
        ssh_keys: Vec::new(),
        passkeys: Vec::new(),
    }
}

fn databases(names: &[&str]) -> Databases {
    Databases::for_test(names.iter().map(|name| config(name)).collect(), HOUR)
}

fn started<'a>(databases: &'a Databases, name: &str) -> Unlocking<'a> {
    match databases.begin_unlock(name) {
        Ok(Begin::Started(unlocking)) => unlocking,
        _ => panic!("expected to start an unlock of {name}"),
    }
}

/// What `finish` would install, for an unlock that skips the file read.
fn opened(databases: &Databases, name: &str) -> (Decrypted, Stamp) {
    let index = databases.index(name).unwrap();
    (
        Decrypted::new(build(Vec::new())),
        Stamp::of(databases.sources[index].database.as_ref()).unwrap(),
    )
}

fn is_unlocked(databases: &Databases, name: &str) -> bool {
    databases
        .snapshot()
        .iter()
        .any(|snapshot| snapshot.name == name && !snapshot.is_locked())
}

/// Records every notification as `"<observer>:<event>:<db>"`, and what
/// `open` says about the database from inside a `locked` call.
struct Recorder {
    id: &'static str,
    log: Arc<Mutex<Vec<String>>>,
    tokens: Mutex<Vec<(String, CancelToken)>>,
}

impl Recorder {
    fn new(id: &'static str, log: &Arc<Mutex<Vec<String>>>) -> Arc<Recorder> {
        Arc::new(Recorder {
            id,
            log: Arc::clone(log),
            tokens: Mutex::new(Vec::new()),
        })
    }

    fn tokens(&self) -> Vec<(String, CancelToken)> {
        self.tokens.lock().unwrap().clone()
    }
}

impl Observer for Recorder {
    fn unlocked(&self, _databases: &Databases, db: &str, unlock: &CancelToken) {
        self.log
            .lock()
            .unwrap()
            .push(format!("{}:unlocked:{db}", self.id));
        self.tokens
            .lock()
            .unwrap()
            .push((db.to_string(), unlock.clone()));
    }

    fn locked(&self, databases: &Databases, db: &str, unlock: &CancelToken) {
        // The core's lock is free: this would deadlock otherwise.
        let seen = match databases.open(db) {
            Ok(_) => "open",
            Err(OpenError::Locked) => "locked",
            Err(_) => "other",
        };
        self.log
            .lock()
            .unwrap()
            .push(format!("{}:locked:{db}:{seen}", self.id));
        self.tokens
            .lock()
            .unwrap()
            .push((db.to_string(), unlock.clone()));
    }
}

fn observed(names: &[&str]) -> (Databases, Arc<Recorder>, Arc<Mutex<Vec<String>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let recorder = Recorder::new("a", &log);
    let mut databases = databases(names);
    databases.observe(recorder.clone());
    (databases, recorder, log)
}

#[test]
fn a_lock_beats_an_unlock() {
    let (databases, recorder, _) = observed(&["work"]);
    let unlocking = started(&databases, "work");
    databases.lock("work", LockCause::UserRequest).unwrap();

    let (db, stamp) = opened(&databases, "work");
    let result = unlocking.install(db, stamp);

    assert!(matches!(result, Err(UnlockFailure::LockedMeanwhile)));
    assert!(!is_unlocked(&databases, "work"));
    assert!(
        recorder
            .tokens()
            .iter()
            .all(|(_, token)| token.is_cancelled())
    );
    assert!(!databases.any_unlocked());
}

#[test]
fn an_unlock_without_a_lock_installs_and_tells_observers() {
    let (databases, _, log) = observed(&["work"]);
    let unlocking = started(&databases, "work");
    let (db, stamp) = opened(&databases, "work");
    unlocking.install(db, stamp).unwrap();

    assert!(is_unlocked(&databases, "work"));
    assert_eq!(*log.lock().unwrap(), ["a:unlocked:work"]);
}

#[test]
fn a_token_is_cancelled_for_good_by_the_lock_that_ends_its_unlock() {
    let (databases, recorder, _) = observed(&["work"]);
    let begun = started(&databases, "work").unlock_token().clone();
    databases.install_for_test("work", vec![]);
    let token = databases.open("work").ok().unwrap().unlock_token();
    // One unlock: the token begin_unlock took, the one Open reports and the
    // one the observer heard are equal.
    assert_eq!(begun, token);
    assert_eq!(recorder.tokens()[0].1, token);
    assert!(!token.is_cancelled());

    databases.lock("work", LockCause::UserRequest).unwrap();
    assert!(token.is_cancelled());
    assert_eq!(recorder.tokens()[1].1, token);

    // The next unlock has another token, and the cancelled one stays so.
    databases.install_for_test("work", vec![]);
    let next = databases.open("work").ok().unwrap().unlock_token();
    assert_ne!(next, token);
    assert!(token.is_cancelled());
    assert!(!next.is_cancelled());
}

#[test]
fn a_lock_replaces_the_source_even_for_a_locked_database() {
    let databases = databases(&["work", "home"]);
    let unlocking = started(&databases, "work");
    let token = unlocking.unlock_token().clone();

    databases.lock("work", LockCause::UserRequest).unwrap();
    assert!(token.is_cancelled(), "the database was locked all along");

    // A lock of another database leaves it be.
    let other = started(&databases, "home").unlock_token().clone();
    databases.lock("work", LockCause::UserRequest).unwrap();
    assert!(!other.is_cancelled());
    databases.lock_all(LockCause::UserRequest);
    assert!(other.is_cancelled());
    assert_eq!(
        databases.lock("nope", LockCause::UserRequest),
        Err(UnknownDb)
    );
}

#[test]
fn until_locked_is_cancelled_by_the_next_lock_of_that_database_only() {
    let databases = databases(&["work", "home"]);
    let locked = databases.until_locked("work").unwrap();
    let other = databases.until_locked("home").unwrap();

    databases.lock("home", LockCause::UserRequest).unwrap();
    assert!(!locked.is_cancelled());
    assert!(other.is_cancelled());

    databases.lock_all(LockCause::ScreenLock);
    assert!(locked.is_cancelled());
    assert!(!databases.until_locked("work").unwrap().is_cancelled());
    assert_eq!(databases.until_locked("nope"), Err(UnknownDb));
}

#[test]
fn one_unlock_at_a_time_and_every_way_out_clears_the_claim() {
    let databases = databases(&["work"]);
    fn begin(databases: &Databases) -> Result<Begin<'_>, BeginError> {
        databases.begin_unlock("work")
    }

    // Dropped without finishing.
    let first = started(&databases, "work");
    assert!(matches!(begin(&databases), Err(BeginError::InProgress)));
    drop(first);
    assert!(matches!(begin(&databases), Ok(Begin::Started(_))));

    // `finish` that fails: the placeholder file is no database.
    let failed = started(&databases, "work").finish(None);
    assert!(matches!(failed, Err(UnlockFailure::File(_))));
    assert!(matches!(begin(&databases), Ok(Begin::Started(_))));

    // A panic while the claim is held.
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let _claim = started(&databases, "work");
        panic!("the front end failed");
    }));
    assert!(panicked.is_err());
    assert!(matches!(begin(&databases), Ok(Begin::Started(_))));

    // Overtaken by a lock.
    let unlocking = started(&databases, "work");
    databases.lock("work", LockCause::UserRequest).unwrap();
    let (db, stamp) = opened(&databases, "work");
    assert!(unlocking.install(db, stamp).is_err());
    assert!(matches!(begin(&databases), Ok(Begin::Started(_))));

    // Done: the next begin finds it unlocked, and after a lock can claim.
    let (db, stamp) = opened(&databases, "work");
    started(&databases, "work").install(db, stamp).unwrap();
    assert!(matches!(begin(&databases), Ok(Begin::AlreadyUnlocked)));
    databases.lock("work", LockCause::UserRequest).unwrap();
    assert!(matches!(begin(&databases), Ok(Begin::Started(_))));

    assert!(matches!(
        databases.begin_unlock("nope"),
        Err(BeginError::UnknownDb)
    ));
}

/// The claim is readable without taking it: held from `begin_unlock` until the
/// unlock is dropped, finished or overtaken, and never for a database that is
/// unlocked or isn't configured.
#[test]
fn the_claim_on_an_unlock_can_be_read() {
    let databases = databases(&["work", "home"]);
    assert!(!databases.unlock_in_progress("work"));

    let unlocking = started(&databases, "work");
    assert!(databases.unlock_in_progress("work"));
    assert!(!databases.unlock_in_progress("home"));
    assert!(!databases.unlock_in_progress("nope"));
    // The read takes nothing: the claim is still the unlock's.
    assert!(matches!(
        databases.begin_unlock("work"),
        Err(BeginError::InProgress)
    ));

    drop(unlocking);
    assert!(!databases.unlock_in_progress("work"));

    let unlocking = started(&databases, "work");
    let (db, stamp) = opened(&databases, "work");
    unlocking.install(db, stamp).unwrap();
    assert!(!databases.unlock_in_progress("work"));
}

#[test]
fn a_late_drop_does_not_clear_a_newer_claim() {
    let databases = databases(&["work"]);
    let old = started(&databases, "work");
    // Overtaken and installed, then locked and claimed again by another
    // unlock before `old` is dropped: its drop must leave that claim alone.
    let (db, stamp) = opened(&databases, "work");
    old.install(db, stamp).unwrap();
    databases.lock("work", LockCause::UserRequest).unwrap();
    let _newer = started(&databases, "work");
    assert!(matches!(
        databases.begin_unlock("work"),
        Err(BeginError::InProgress)
    ));
}

#[test]
fn a_changed_file_is_locked_first_by_open() {
    let (databases, recorder, log) = observed(&["work"]);
    databases.install_for_test("work", vec![]);
    databases.change_file_for_test("work");

    assert_eq!(databases.open("work").err(), Some(OpenError::Stale));
    assert!(!is_unlocked(&databases, "work"));
    assert_eq!(databases.open("work").err(), Some(OpenError::Locked));
    assert_eq!(log.lock().unwrap()[1], "a:locked:work:locked");
    assert!(recorder.tokens()[1].1.is_cancelled());
    assert_eq!(databases.open("nope").err(), Some(OpenError::UnknownDb));
}

#[test]
fn a_changed_file_is_locked_first_by_begin_unlock() {
    let (databases, _, log) = observed(&["work"]);
    databases.install_for_test("work", vec![]);
    databases.change_file_for_test("work");

    // Not `AlreadyUnlocked`: the stale database was locked first.
    assert!(matches!(
        databases.begin_unlock("work"),
        Ok(Begin::Started(_))
    ));
    assert_eq!(log.lock().unwrap()[1], "a:locked:work:locked");
}

#[test]
fn a_changed_file_is_locked_first_by_drop_stale() {
    let (databases, _, log) = observed(&["work", "home"]);
    databases.install_for_test("work", vec![]);
    databases.install_for_test("home", vec![]);
    databases.change_file_for_test("work");

    databases.drop_stale(["work", "home", "nope"]);

    assert!(!is_unlocked(&databases, "work"));
    assert!(is_unlocked(&databases, "home"));
    let told: Vec<_> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.contains(":locked:"))
        .cloned()
        .collect();
    assert_eq!(told, ["a:locked:work:locked"]);
}

#[test]
fn snapshot_runs_no_freshness_guard() {
    let databases = databases(&["work"]);
    databases.install_for_test("work", vec![TestEntry::new("one")]);
    databases.change_file_for_test("work");
    assert_eq!(databases.snapshot()[0].entries, Some(1));
}

#[test]
fn idle_expiry_is_per_database_and_touch_resets_it() {
    let databases = databases(&["work", "home"]);
    databases.install_for_test("work", vec![]);
    databases.install_for_test("home", vec![]);
    let after_install = Moment::now();

    std::thread::sleep(Duration::from_millis(20));
    databases.open("home").ok().unwrap().touch();

    // Just short of the timeout since the installs: nothing is idle.
    databases.expire_idle(after_install + HOUR - Duration::from_secs(1));
    assert!(databases.any_unlocked() && is_unlocked(&databases, "work"));

    // At the timeout since the installs, only the untouched one is idle.
    databases.expire_idle(after_install + HOUR);
    assert!(!is_unlocked(&databases, "work"));
    assert!(is_unlocked(&databases, "home"));

    databases.expire_idle(Moment::now() + HOUR + HOUR);
    assert!(!databases.any_unlocked());
}

#[test]
fn the_idle_time_left_counts_down_from_the_last_activity_and_reading_it_resets_nothing() {
    let databases = databases(&["work"]);
    databases.install_for_test("work", vec![]);
    let after_install = Moment::now();

    let open = databases.open("work").ok().unwrap();
    assert!(open.idle_left(after_install) <= HOUR);
    assert!(open.idle_left(after_install) > HOUR - Duration::from_secs(5));
    assert_eq!(
        open.idle_left(after_install + HOUR / 2) + HOUR / 2,
        open.idle_left(after_install)
    );
    assert_eq!(open.idle_left(after_install + HOUR * 2), Duration::ZERO);
    drop(open);

    // Reading it above counted as no activity: the timer still ends at the
    // timeout since the install.
    databases.expire_idle(after_install + HOUR);
    assert!(!databases.any_unlocked());
}

/// A machine that sleeps through the whole timeout wakes with no awake
/// time spent: the clock the timer reads has jumped by `idle_timeout` and
/// nothing else has happened. That is idle time, and it locks.
#[test]
fn time_the_machine_spends_asleep_counts_toward_the_idle_timeout() {
    let databases = databases(&["work"]);
    databases.install_for_test("work", vec![]);
    let at_sleep = Moment::now();
    let on_waking = at_sleep + HOUR;

    assert_eq!(
        databases.open("work").ok().unwrap().idle_left(on_waking),
        Duration::ZERO
    );
    databases.expire_idle(on_waking);

    assert!(!databases.any_unlocked());
}

#[test]
fn an_unlock_still_in_progress_is_not_idle_locked() {
    let databases = databases(&["work"]);
    let unlocking = started(&databases, "work");
    databases.expire_idle(Moment::now() + HOUR + HOUR);
    assert!(!unlocking.unlock_token().is_cancelled());
}

#[test]
fn observers_run_in_registration_order_each_told_of_every_database() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut databases = databases(&["work", "home"]);
    databases.observe(Recorder::new("a", &log));
    databases.observe(Recorder::new("b", &log));
    databases.install_for_test("work", vec![]);
    log.lock().unwrap().clear();

    // Covers a locked database too.
    databases.lock_all(LockCause::UserRequest);

    // Each saw `open` fail as locked, so the core's lock was not held.
    assert_eq!(
        *log.lock().unwrap(),
        [
            "a:locked:work:locked",
            "a:locked:home:locked",
            "b:locked:work:locked",
            "b:locked:home:locked",
        ]
    );
}

#[test]
fn observers_are_told_before_the_call_returns_in_every_kind_of_lock() {
    let (databases, _, log) = observed(&["work", "home"]);
    let told = || {
        log.lock()
            .unwrap()
            .iter()
            .filter(|e| e.contains(":locked:"))
            .count()
    };

    databases.install_for_test("work", vec![]);
    databases.lock("work", LockCause::UserRequest).unwrap();
    assert_eq!(told(), 1);

    databases.install_for_test("work", vec![]);
    databases.expire_idle(Moment::now() + HOUR + HOUR);
    assert_eq!(told(), 2);

    databases.install_for_test("work", vec![]);
    databases.change_file_for_test("work");
    databases.drop_stale(["work"]);
    assert_eq!(told(), 3);
}

#[test]
#[allow(clippy::disallowed_methods)] // The test reads the bytes it just stored.
fn open_reads_entries_fields_and_attachments() {
    let databases = databases(&["work"]);
    databases.install_for_test(
        "work",
        vec![
            TestEntry::new("site")
                .field("Password", "hunter2")
                .attachment("id_ed25519", b"KEY".to_vec()),
            TestEntry::new("old")
                .attachment("gone.key", b"OLD".to_vec())
                .in_recycle_bin(),
        ],
    );
    let open = databases.open("work").ok().unwrap();

    assert_eq!(open.name(), "work");
    assert_eq!(open.entry_count(), 2);
    assert_eq!(open.entries().count(), 2);
    let text = |entry: &Entry<'_>, key: &str| {
        entry
            .fields()
            .find(|field| field.key == key)
            .and_then(|field| field.value.shareable().map(str::to_string))
    };
    let uuid = |title: &str| {
        open.entries()
            .find(|entry| text(entry, "Title").as_deref() == Some(title))
            .unwrap()
            .uuid()
    };

    let site = open.entry(uuid("site")).unwrap();
    assert_eq!(text(&site, "Password").as_deref(), Some("hunter2"));
    assert_eq!(text(&site, "Missing"), None);
    assert!(open.entry(uuid::Uuid::new_v4()).is_none());

    let names: Vec<String> = open
        .entries()
        .flat_map(|entry| {
            entry
                .attachments()
                .map(|a| a.name.to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(names, ["id_ed25519"], "the recycle bin has no attachments");
    let one: Vec<Vec<u8>> = site
        .attachments()
        .map(|a| match a.value {
            Value::DeriveOnly(secret) => secret.reveal().to_vec(),
            Value::Shareable(_) => panic!("an attachment only derives"),
        })
        .collect();
    assert_eq!(one, [b"KEY".to_vec()]);
    assert_eq!(open.entry(uuid("old")).unwrap().attachments().count(), 0);
}

/// A database written for a test is read by `finish` as any file is: the
/// right password installs it and tells the observers, a wrong one is
/// refused, and a lock beats it as it beats any unlock.
#[test]
fn a_written_database_is_read_by_finish_like_any_file() {
    let (databases, _recorder, log) = observed(&["work"]);
    databases.write_for_test("work", vec![TestEntry::new("site")]);
    let typed = |password: &str| Some(Zeroizing::new(password.to_string()));

    let wrong = typed("not it");
    assert!(matches!(
        started(&databases, "work").finish(wrong.as_ref()),
        Err(UnlockFailure::File(FileError::WrongCredentials))
    ));
    assert!(!is_unlocked(&databases, "work"));

    let right = typed(PASSWORD);
    started(&databases, "work").finish(right.as_ref()).unwrap();
    assert_eq!(databases.open("work").ok().unwrap().entry_count(), 1);
    assert_eq!(*log.lock().unwrap(), ["a:unlocked:work"]);

    databases.lock("work", LockCause::UserRequest).unwrap();
    let unlocking = started(&databases, "work");
    databases.lock("work", LockCause::UserRequest).unwrap();
    assert!(matches!(
        unlocking.finish(right.as_ref()),
        Err(UnlockFailure::LockedMeanwhile)
    ));
    assert!(!is_unlocked(&databases, "work"));
}

/// The recycle bin and the `BrowserHideEntry` mark are read from a real file,
/// where `keepass` hands the mark's `true` back as binary, whether the entry
/// or a group above it carries it.
#[test]
fn a_written_database_tells_recycled_and_browser_hidden_entries() {
    let databases = databases(&["work"]);
    databases.write_for_test(
        "work",
        vec![
            TestEntry::new("plain"),
            TestEntry::new("recycled").in_recycle_bin(),
            TestEntry::new("hidden").hidden_from_browsers(),
            TestEntry::new("in a hidden group").in_group_hidden_from_browsers(),
        ],
    );
    let password = Zeroizing::new(PASSWORD.to_string());
    started(&databases, "work").finish(Some(&password)).unwrap();

    let open = databases.open("work").ok().unwrap();
    let mut seen: Vec<(String, bool, bool)> = open
        .entries()
        .map(|entry| {
            let title = entry
                .fields()
                .find(|field| field.key == "Title")
                .and_then(|field| field.value.shareable().map(str::to_string))
                .unwrap();
            (title, entry.in_recycle_bin(), entry.hidden_from_browsers())
        })
        .collect();
    seen.sort();

    assert_eq!(
        seen,
        [
            ("hidden".to_string(), false, true),
            ("in a hidden group".to_string(), false, true),
            ("plain".to_string(), false, false),
            ("recycled".to_string(), true, false),
        ]
    );
}

/// A source that blocks its metadata call until it is released, and the
/// handles to watch and release it. While it is disarmed, or once released, it
/// answers as the source it wraps does.
struct Stalling {
    inner: Arc<dyn Source>,
    armed: Arc<AtomicBool>,
    /// A message for each call that has begun while armed.
    entered: Mutex<mpsc::Sender<()>>,
    /// How many have begun while armed.
    calls: Arc<AtomicUsize>,
    released: Mutex<mpsc::Receiver<()>>,
}

impl Source for Stalling {
    fn read(&self, limit: u64) -> Result<Zeroizing<Vec<u8>>, SourceError> {
        self.inner.read(limit)
    }

    fn metadata(&self) -> Result<Metadata, SourceError> {
        if self.armed.load(Ordering::SeqCst) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let _ = self.entered.lock().unwrap().send(());
            // An error is the sender dropping: the release.
            let _ = self.released.lock().unwrap().recv();
        }
        self.inner.metadata()
    }
}

struct Stall {
    entered: mpsc::Receiver<()>,
    calls: Arc<AtomicUsize>,
    armed: Arc<AtomicBool>,
    /// Dropping it releases every blocked call, now and later.
    release: mpsc::Sender<()>,
}

impl Stall {
    fn wait_until_entered(&self) {
        self.entered
            .recv_timeout(Duration::from_secs(5))
            .expect("the check never began its metadata call");
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

/// Makes `name`'s source of `databases` block, once the handle says so, and
/// returns the handles. Wrap after installing: an install reads the source.
fn stalling(databases: &mut Databases, name: &str) -> Stall {
    let index = databases.index(name).expect("a configured database");
    let (entered_tx, entered) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let calls = Arc::new(AtomicUsize::new(0));
    let armed = Arc::new(AtomicBool::new(true));
    databases.sources[index].database = Arc::new(Stalling {
        inner: Arc::clone(&databases.sources[index].database),
        armed: Arc::clone(&armed),
        entered: Mutex::new(entered_tx),
        calls: Arc::clone(&calls),
        released: Mutex::new(released),
    });
    Stall {
        entered,
        calls,
        armed,
        release,
    }
}

/// `f`'s result, failing rather than hanging if it doesn't come.
fn promptly<R: Send + 'static>(what: &str, f: impl FnOnce() -> R + Send + 'static) -> R {
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(f());
    });
    finished
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| panic!("{what} is blocked behind the check"))
}

/// What the freshness check made of `work`, as `open` would see it: it found
/// it stale, or locked, or fresh.
fn checked(databases: &Databases, deadline: Duration) -> &'static str {
    let (slots, stale) = databases.checked_slots_with(0, deadline);
    match (stale, slots[0].loaded.is_some()) {
        (Some(_), _) => "stale",
        (None, false) => "locked",
        (None, true) => "fresh",
    }
}

/// The two checks, each as a call that says what it came to.
type Check = fn(&Databases, Duration) -> &'static str;

fn checks() -> [(&'static str, Check); 2] {
    [
        ("checked_slots", checked),
        ("drop_stale", |databases, deadline| {
            databases.drop_stale_with(["work"], deadline);
            "done"
        }),
    ]
}

/// A stalled source holds nothing the locks and reads need: while a check
/// waits for it, `lock_all`, `lock`, `snapshot`, `any_unlocked` and
/// `expire_idle` return, and the check that was waiting finds the database
/// locked.
#[test]
fn a_stalled_source_does_not_hold_up_the_locks() {
    for (name, check) in checks() {
        let mut databases = databases(&["work"]);
        databases.install_for_test("work", vec![]);
        let stall = stalling(&mut databases, "work");
        let databases = Arc::new(databases);
        let checking = {
            let databases = Arc::clone(&databases);
            std::thread::spawn(move || check(&databases, Duration::from_secs(60)))
        };
        stall.wait_until_entered();

        let d = Arc::clone(&databases);
        assert_eq!(
            promptly("snapshot", move || d.snapshot()[0].entries),
            Some(0),
            "{name}"
        );
        let d = Arc::clone(&databases);
        assert!(promptly("any_unlocked", move || d.any_unlocked()), "{name}");
        let d = Arc::clone(&databases);
        promptly("expire_idle", move || d.expire_idle(Moment::now()));
        let d = Arc::clone(&databases);
        promptly("lock_all", move || d.lock_all(LockCause::UserRequest));
        let d = Arc::clone(&databases);
        promptly("lock", move || {
            d.lock("work", LockCause::UserRequest).unwrap()
        });
        assert!(!is_unlocked(&databases, "work"), "{name}");

        drop(stall.release);
        let came_to = checking.join().expect("the check");
        let expected = if name == "drop_stale" {
            "done"
        } else {
            "locked"
        };
        assert_eq!(came_to, expected, "{name}");
        assert!(!is_unlocked(&databases, "work"), "{name}");
    }
}

/// A source that doesn't answer within the deadline reads as changed: the
/// database is locked, and its source is not asked again while it stays
/// locked.
#[test]
fn a_source_that_does_not_answer_in_time_locks_the_database() {
    let mut databases = databases(&["work"]);
    databases.install_for_test("work", vec![]);
    let stall = stalling(&mut databases, "work");

    let came_to = checked(&databases, Duration::from_millis(100));

    assert_eq!(came_to, "stale");
    assert!(!is_unlocked(&databases, "work"));
    assert_eq!(checked(&databases, Duration::from_millis(100)), "locked");
    assert_eq!(stall.calls(), 1, "a locked database is not looked at");
}

/// `drop_stale` locks a source that doesn't answer in time and tells the
/// observers, once.
#[test]
fn drop_stale_locks_a_source_that_does_not_answer_in_time() {
    let (mut databases, _, log) = observed(&["work"]);
    databases.install_for_test("work", vec![]);
    let _stall = stalling(&mut databases, "work");

    databases.drop_stale_with(["work", "work"], Duration::from_millis(100));

    assert!(!is_unlocked(&databases, "work"));
    let told: Vec<_> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.contains(":locked:"))
        .cloned()
        .collect();
    assert_eq!(told, ["a:locked:work:locked"]);
}

/// A verdict about an unlock that a lock has since ended is moot, even a
/// "changed" one: the fresh unlock that follows is not locked by it, and is
/// checked in its turn.
#[test]
fn a_lock_and_a_fresh_unlock_during_the_check_make_it_look_again() {
    let mut databases = databases(&["work"]);
    databases.install_for_test("work", vec![]);
    let stall = stalling(&mut databases, "work");
    let databases = Arc::new(databases);
    let checking = {
        let databases = Arc::clone(&databases);
        std::thread::spawn(move || checked(&databases, Duration::from_secs(60)))
    };
    stall.wait_until_entered();

    // The file changes, and the user locks and unlocks it again.
    databases.change_file_for_test("work");
    databases.lock("work", LockCause::UserRequest).unwrap();
    stall.armed.store(false, Ordering::SeqCst);
    databases.install_for_test("work", vec![]);
    drop(stall.release);

    assert_eq!(checking.join().expect("the check"), "fresh");
    assert!(
        is_unlocked(&databases, "work"),
        "the fresh unlock was left alone"
    );
}

/// A hung source reads as changed for its own database only.
#[test]
fn a_stalled_source_of_one_database_leaves_the_others_alone() {
    let mut databases = databases(&["work", "home"]);
    databases.install_for_test("work", vec![]);
    databases.install_for_test("home", vec![]);
    let _stall = stalling(&mut databases, "work");

    databases.drop_stale_with(["work", "home"], Duration::from_millis(200));

    assert!(!is_unlocked(&databases, "work"));
    assert!(is_unlocked(&databases, "home"));
}

/// What each database was locked for, as `during_lock` is told.
struct Causes(Mutex<Vec<(String, LockCause)>>);

impl Causes {
    fn take(&self) -> Vec<(String, LockCause)> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

impl Observer for Causes {
    fn during_lock(&self, db: &str, cause: LockCause) {
        self.0.lock().unwrap().push((db.to_string(), cause));
    }
}

fn told(db: &str, cause: LockCause) -> (String, LockCause) {
    (db.to_string(), cause)
}

#[test]
fn every_lock_names_its_cause_to_the_observers() {
    let causes = Arc::new(Causes(Mutex::new(Vec::new())));
    let mut databases = databases(&["work", "home"]);
    databases.observe(causes.clone());
    databases.install_for_test("work", vec![]);

    databases.lock("work", LockCause::UserRequest).unwrap();
    assert_eq!(causes.take(), [told("work", LockCause::UserRequest)]);

    // Every database, a locked one too.
    databases.lock_all(LockCause::ScreenLock);
    assert_eq!(
        causes.take(),
        [
            told("work", LockCause::ScreenLock),
            told("home", LockCause::ScreenLock)
        ]
    );

    databases.install_for_test("work", vec![]);
    databases.expire_idle(Moment::now() + HOUR + HOUR);
    assert_eq!(causes.take(), [told("work", LockCause::Idle)]);

    databases.install_for_test("work", vec![]);
    databases.change_file_for_test("work");
    databases.drop_stale(["work"]);
    assert_eq!(causes.take(), [told("work", LockCause::FileChanged)]);

    databases.install_for_test("work", vec![]);
    databases.change_file_for_test("work");
    assert_eq!(databases.open("work").err(), Some(OpenError::Stale));
    assert_eq!(causes.take(), [told("work", LockCause::FileChanged)]);

    assert_eq!(
        databases.lock("nope", LockCause::UserRequest),
        Err(UnknownDb)
    );
    assert_eq!(causes.take(), []);
}

/// Holds `during_lock` until it is let go.
struct Holds {
    inside: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl Observer for Holds {
    fn during_lock(&self, _db: &str, _cause: LockCause) {
        self.inside.send(()).unwrap();
        self.release.lock().unwrap().recv().unwrap();
    }
}

/// What `during_lock` discards is gone before any later unlock can start: the
/// core's lock is held while it runs, so an unlock's start waits for it.
#[test]
fn an_unlock_cannot_begin_while_during_lock_runs() {
    let (inside, entered) = mpsc::channel();
    let (let_go, release) = mpsc::channel();
    let mut databases = databases(&["work"]);
    databases.observe(Arc::new(Holds {
        inside,
        release: Mutex::new(release),
    }));
    let databases = Arc::new(databases);

    let locking = {
        let databases = Arc::clone(&databases);
        std::thread::spawn(move || databases.lock("work", LockCause::UserRequest).unwrap())
    };
    entered.recv_timeout(Duration::from_secs(5)).unwrap();
    let (begun, began) = mpsc::channel();
    let beginning = {
        let databases = Arc::clone(&databases);
        std::thread::spawn(move || {
            let result = databases.begin_unlock("work").map(|_| ());
            let _ = begun.send(result);
        })
    };

    assert!(
        began.recv_timeout(Duration::from_millis(300)).is_err(),
        "an unlock began while the lock's observers were still running"
    );
    let_go.send(()).unwrap();
    assert!(
        began
            .recv_timeout(Duration::from_secs(5))
            .expect("the unlock begins once the lock is done")
            .is_ok()
    );
    locking.join().unwrap();
    beginning.join().unwrap();
}

/// A source that is not a file: its content, its metadata and how long it
/// takes to answer are the test's.
struct Fake {
    state: Mutex<FakeState>,
}

struct FakeState {
    content: Vec<u8>,
    modified: Option<i128>,
    delay: Duration,
}

impl Fake {
    fn new(content: &[u8], modified: Option<i128>) -> Arc<Fake> {
        Arc::new(Fake {
            state: Mutex::new(FakeState {
                content: content.to_vec(),
                modified,
                delay: Duration::ZERO,
            }),
        })
    }

    fn set_content(&self, content: &[u8]) {
        self.state.lock().unwrap().content = content.to_vec();
    }

    fn set_modified(&self, modified: Option<i128>) {
        self.state.lock().unwrap().modified = modified;
    }

    fn set_delay(&self, delay: Duration) {
        self.state.lock().unwrap().delay = delay;
    }

    /// Waits as long as the source is told to, without holding its state.
    fn wait(&self) {
        let delay = self.state.lock().unwrap().delay;
        std::thread::sleep(delay);
    }
}

impl Source for Fake {
    fn read(&self, limit: u64) -> Result<Zeroizing<Vec<u8>>, SourceError> {
        self.wait();
        let content = self.state.lock().unwrap().content.clone();
        if content.len() as u64 > limit {
            return Err(SourceError::TooLarge);
        }
        Ok(Zeroizing::new(content))
    }

    fn metadata(&self) -> Result<Metadata, SourceError> {
        self.wait();
        let state = self.state.lock().unwrap();
        Ok(Metadata {
            size: state.content.len() as u64,
            modified: state.modified,
            identity: Vec::new(),
        })
    }
}

/// `work`, unlocked, read through a [`Fake`] holding `content`.
fn unlocked_over(content: &[u8], modified: Option<i128>) -> (Databases, Arc<Fake>) {
    let mut databases = databases(&["work"]);
    let fake = Fake::new(content, modified);
    databases.sources[0].database = fake.clone();
    databases.install_for_test("work", vec![]);
    (databases, fake)
}

const SECOND: Duration = Duration::from_secs(2);

/// A source that says what it said at unlock, and reads as it read, is fresh.
#[test]
fn an_unchanged_source_is_fresh() {
    let (databases, _) = unlocked_over(b"0123456789", Some(1_000));

    assert_eq!(checked(&databases, SECOND), "fresh");
}

/// A different size is a change, though the time and the first bytes are
/// what they were.
#[test]
fn a_changed_size_locks_the_database() {
    let (databases, fake) = unlocked_over(b"0123456789", Some(1_000));
    fake.set_content(b"0123456789abc");

    assert_eq!(checked(&databases, SECOND), "stale");
    assert!(!is_unlocked(&databases, "work"));
}

/// A different modification time is a change, though the bytes are what they
/// were.
#[test]
fn a_changed_time_locks_the_database() {
    let (databases, fake) = unlocked_over(b"0123456789", Some(1_000));
    fake.set_modified(Some(2_000));

    assert_eq!(checked(&databases, SECOND), "stale");
    assert!(!is_unlocked(&databases, "work"));
}

/// Different bytes are a change though the size and the time are what they
/// were: the digest of a fresh read makes it.
#[test]
fn a_changed_digest_locks_the_database() {
    let (databases, fake) = unlocked_over(b"0123456789", Some(1_000));
    fake.set_content(b"012345678X");

    assert_eq!(checked(&databases, SECOND), "stale");
    assert!(!is_unlocked(&databases, "work"));
}

/// A source that reports no modification time is compared on its size and
/// its digest.
#[test]
fn a_source_with_no_time_is_compared_on_size_and_digest() {
    let (databases, fake) = unlocked_over(b"0123456789", None);
    assert_eq!(checked(&databases, SECOND), "fresh");

    fake.set_content(b"0123456789abc");
    assert_eq!(checked(&databases, SECOND), "stale", "a changed size");

    let (databases, fake) = unlocked_over(b"0123456789", None);
    fake.set_content(b"012345678X");
    assert_eq!(checked(&databases, SECOND), "stale", "a changed digest");
    assert!(!is_unlocked(&databases, "work"));
}

/// A source that starts reporting a time it didn't, or stops, has changed.
#[test]
fn a_time_that_appears_or_goes_is_a_change() {
    let (databases, fake) = unlocked_over(b"0123456789", None);
    fake.set_modified(Some(1_000));
    assert_eq!(checked(&databases, SECOND), "stale");

    let (databases, fake) = unlocked_over(b"0123456789", Some(1_000));
    fake.set_modified(None);
    assert_eq!(checked(&databases, SECOND), "stale");
}

/// A source that answers, but not within the deadline, counts as changed.
#[test]
fn a_source_answering_past_the_deadline_counts_as_changed() {
    let (databases, fake) = unlocked_over(b"0123456789", Some(1_000));
    fake.set_delay(Duration::from_millis(600));

    assert_eq!(checked(&databases, Duration::from_millis(100)), "stale");
    assert!(!is_unlocked(&databases, "work"));
}

/// A source that is gone counts as changed.
#[test]
fn a_source_that_cannot_be_read_counts_as_changed() {
    let (databases, _) = unlocked_over(b"0123456789", Some(1_000));
    struct Gone;
    impl Source for Gone {
        fn read(&self, _: u64) -> Result<Zeroizing<Vec<u8>>, SourceError> {
            Err(SourceError::NotFound)
        }
        fn metadata(&self) -> Result<Metadata, SourceError> {
            Err(SourceError::NotFound)
        }
    }
    let mut databases = databases;
    databases.sources[0].database = Arc::new(Gone);

    assert_eq!(checked(&databases, SECOND), "stale");
}
