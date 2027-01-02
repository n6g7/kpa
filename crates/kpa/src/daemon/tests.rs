use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::*;
use crate::clipboard::{OfferHandles, RecordingBackend};
use crate::display_session::DisplaySession;
use crate::frontends::control::proto::{CopyRequest, Op, Request, encode_request};
use kpa_core::cancel::CancelToken;
use kpa_core::databases::testing::TestEntry;
use kpa_core::lock_cause::LockCause;
use zeroize::Zeroizing;

use crate::prompt::Scripted;

/// Notes whether the clipboard offer was still live when it was told of
/// a lock.
struct SleepHoldProbe {
    offers: OfferHandles,
    live_when_told: Mutex<Vec<bool>>,
}

impl Observer for SleepHoldProbe {
    fn locked(&self, _: &Databases, _: &str, _: &CancelToken) {
        let live = self.offers.lock().unwrap()[0].is_live();
        self.live_when_told.lock().unwrap().push(live);
    }
}

/// `names` configured, their files placeholders.
fn config_of(dir: &Path, names: &[&str]) -> Config {
    let databases: String = names
        .iter()
        .map(|name| {
            let path = dir.join(format!("{name}.kdbx"));
            std::fs::write(&path, b"placeholder").expect("placeholder");
            format!(
                "[[database]]\nname = \"{name}\"\npath = {:?}\n",
                path.display().to_string()
            )
        })
        .collect();
    Config::parse(&databases).expect("valid config")
}

fn backends(password_prompt: Scripted<Zeroizing<String>>) -> (Backends, OfferHandles) {
    let (backend, _offered, offers) = RecordingBackend::new_tracking();
    let backends = Backends {
        clipboard: Some(Box::new(backend)),
        notifier: Arc::new(Notifier::off()),
        unlock: Arc::new(password_prompt),
    };
    (backends, offers)
}

/// An active, unlocked display session, session 1.
fn desktop_display() -> DisplayHandle {
    let (writer, handle) = display_session::channel();
    writer.set(DisplaySession::Unlocked {
        id: "1".into(),
        active: true,
    });
    handle
}

/// Serves `api` on a socket in `dir`, to connections that come from the
/// desktop of session 1.
fn serve_on_the_desktop(api: Arc<Api>, dir: &Path) -> PathBuf {
    let socket = dir.join("sock");
    crate::authn::assume_origin(&socket, crate::authn::Origin::desktop());
    let listener = UnixListener::bind(&socket).expect("bind");
    std::thread::spawn(move || transport::serve(api, listener));
    socket
}

/// The reply to `op`, as the line the daemon wrote.
fn ask(socket: &Path, op: Op) -> String {
    let request = Request {
        v: crate::frontends::control::proto::VERSION,
        preferred_prompt: None,
        op,
    };
    let mut stream = UnixStream::connect(socket).expect("connect");
    stream
        .write_all(&encode_request(&request).expect("encodes"))
        .expect("send");
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).expect("reply");
    reply
}

/// The sleep hold is registered after what holds a secret, so when it
/// is told of a lock the clipboard offer has ended.
#[test]
fn the_sleep_hold_is_told_after_the_secret_holders() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = config_of(dir.path(), &["personal"]);
    let (backends, offers) = backends(Scripted::new());
    let probe = Arc::new(SleepHoldProbe {
        offers,
        live_when_told: Mutex::new(Vec::new()),
    });
    let daemon = build(
        config,
        Paths::default(),
        backends,
        desktop_display(),
        probe.clone(),
    );
    daemon.databases.install_for_test(
        "personal",
        vec![TestEntry::new("site").field("Password", "secret")],
    );
    let uuid = daemon
        .databases
        .open("personal")
        .ok()
        .unwrap()
        .entries()
        .next()
        .unwrap()
        .uuid();
    let databases = Arc::clone(&daemon.databases);
    let socket = serve_on_the_desktop(Arc::clone(&daemon.api), dir.path());

    let reply = ask(
        &socket,
        Op::Copy(CopyRequest {
            db: "personal".to_string(),
            uuid,
            field: "Password".to_string(),
        }),
    );
    assert!(reply.contains("\"ok\":true"), "the copy failed: {reply}");

    databases.lock_all(LockCause::UserRequest);

    assert_eq!(*probe.live_when_told.lock().unwrap(), [false]);
}

/// What the tray adds to the daemon.
mod tray {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;
    use crate::frontends::control::proto::UnlockRequest;
    use crate::prompt::{PromptOutcome, Step};

    /// Hears everything and does nothing.
    struct NoSleepHold;

    impl Observer for NoSleepHold {}

    /// The tray and kpa's own socket ask through one prompt queue: while the
    /// tray's password prompt is on screen, an unlock over the socket waits
    /// for its turn.
    #[test]
    fn an_unlock_from_the_tray_and_one_from_control_take_turns_on_screen() {
        let dir = tempfile::tempdir().expect("temp dir");
        let config = config_of(dir.path(), &["personal", "work"]);
        let prompts = Scripted::<Zeroizing<String>>::new();
        let (up, tray_prompt_is_up) = mpsc::channel();
        let (release, held_up) = mpsc::channel::<()>();
        prompts.push(Step::new(PromptOutcome::Cancelled).while_up(move || {
            up.send(()).expect("the test is waiting");
            held_up.recv().expect("the test releases the prompt");
        }));
        prompts.push(Step::new(PromptOutcome::Cancelled));
        let (backends, _offers) = backends(prompts.clone());
        let daemon = build(
            config,
            Paths::default(),
            backends,
            desktop_display(),
            Arc::new(NoSleepHold),
        );
        let socket = serve_on_the_desktop(Arc::clone(&daemon.api), dir.path());

        let tray = daemon.os.take_tray().expect("the tray");
        let clicked = std::thread::spawn(move || tray.unlock("personal"));
        tray_prompt_is_up
            .recv_timeout(Duration::from_secs(10))
            .expect("the tray's prompt comes up");
        let unlocking = std::thread::spawn(move || {
            ask(
                &socket,
                Op::Unlock(UnlockRequest {
                    db: "work".to_string(),
                }),
            )
        });
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            prompts.shown(),
            ["Unlock personal"],
            "the socket's prompt was shown over the tray's"
        );

        release.send(()).expect("the prompt is up");

        assert_eq!(clicked.join().expect("tray thread"), Ok(()));
        let reply = unlocking.join().expect("control thread");
        assert!(reply.contains("prompt_cancelled"), "{reply}");
        assert_eq!(prompts.shown(), ["Unlock personal", "Unlock work"]);
    }
}

struct NoHold;

impl Observer for NoHold {}

/// Touch ID that opens the quick unlock's sheet shows the user back, as
/// a password typed on screen does; a sheet that fails doesn't.
#[test]
fn a_touch_id_that_opens_the_sheet_has_notifications_show_their_detail_again() {
    use crate::frontends::control::proto::UnlockRequest;
    use crate::notify::{Asking, Kind, Notice, Recorder, Settings};
    use crate::prompt::{PromptOutcome, Step};
    use kpa_core::password_cache::testing::Touch;
    let dir = tempfile::tempdir().expect("temp dir");
    let (recorder, shown) = Recorder::new();
    let notifier = Arc::new(Notifier::new(
        Settings::default(),
        Box::new(recorder),
        desktop_display(),
    ));
    let prompts = Scripted::<Zeroizing<String>>::new();
    let (mut backends, _offers) = backends(prompts.clone());
    backends.notifier = Arc::clone(&notifier);
    let fake = kpa_core::password_cache::testing::Fake::new();
    let hour = std::time::Duration::from_secs(3600);
    let cache = Arc::new(fake.password_cache(&[("personal", hour)]));
    let daemon = build_with(
        config_of(dir.path(), &["personal"]),
        Paths::default(),
        backends,
        desktop_display(),
        Arc::new(NoHold),
        Arc::new(PromptQueue::new()),
        Arc::clone(&cache),
    );
    let socket = serve_on_the_desktop(Arc::clone(&daemon.api), dir.path());
    let source = kpa_core::cancel::CancelSource::new();
    let unlock = |touch: Touch| {
        seal(&cache, "personal", &source);
        fake.push(touch);
        // A sheet that doesn't match leaves the password prompt, which is
        // cancelled.
        prompts.push(Step::new(PromptOutcome::Cancelled));
        ask(
            &socket,
            Op::Unlock(UnlockRequest {
                db: "personal".to_string(),
            }),
        );
    };
    let use_it = || {
        notifier.notice(Notice {
            kind: Kind::Copy,
            headline: "Secret copied".to_string(),
            detail: "password of \"Bank\"".to_string(),
            asking: Asking::NotAsked,
        });
        notifier.settle();
    };

    // No locked session was seen: a sleep that locked nothing.
    notifier.user_away();
    for touch in [Touch::Miss, Touch::Cancel] {
        unlock(touch);
        use_it();
    }
    unlock(Touch::Match);
    use_it();
    let details: Vec<String> = shown
        .lock()
        .unwrap()
        .iter()
        .map(|one| one.detail.clone())
        .collect();
    assert_eq!(details, ["", "", "password of \"Bank\""]);
}

/// A password typed into the password prompt on screen shows the user back at
/// it, for the notifier; a prompt that is cancelled does not.
#[test]
fn a_password_prompt_answered_on_screen_has_notifications_show_their_detail_again() {
    use crate::frontends::control::proto::UnlockRequest;
    use crate::notify::{Asking, Kind, Notice, Recorder, Settings};
    use crate::prompt::{PromptOutcome, Step};
    let dir = tempfile::tempdir().expect("temp dir");
    let config = config_of(dir.path(), &["personal"]);
    let prompts = Scripted::<Zeroizing<String>>::new();
    let (recorder, shown) = Recorder::new();
    let notifier = Arc::new(Notifier::new(
        Settings::default(),
        Box::new(recorder),
        desktop_display(),
    ));
    let (mut backends, _offers) = backends(prompts.clone());
    backends.notifier = Arc::clone(&notifier);
    let daemon = build(
        config,
        Paths::default(),
        backends,
        desktop_display(),
        Arc::new(NoHold),
    );
    let socket = serve_on_the_desktop(Arc::clone(&daemon.api), dir.path());
    let unlock = |answer: PromptOutcome<Zeroizing<String>>| {
        prompts.push(Step::new(answer));
        ask(
            &socket,
            Op::Unlock(UnlockRequest {
                db: "personal".to_string(),
            }),
        );
    };
    let use_it = || {
        notifier.notice(Notice {
            kind: Kind::Copy,
            headline: "Secret copied".to_string(),
            detail: "password of \"Bank\"".to_string(),
            asking: Asking::NotAsked,
        });
        notifier.settle();
    };

    // The display session is unlocked and a lock was only signalled.
    notifier.user_away();
    unlock(PromptOutcome::Cancelled);
    use_it();
    unlock(PromptOutcome::Answer(Zeroizing::new("pw".to_string())));
    use_it();
    let details: Vec<String> = shown
        .lock()
        .unwrap()
        .iter()
        .map(|one| one.detail.clone())
        .collect();
    assert_eq!(details, ["", "password of \"Bank\""]);
}

/// The daemon over a fake enclave, `personal` and `work` each with a sealed
/// password, and the cache.
fn with_sealed_passwords(
    dir: &Path,
) -> (
    Daemon,
    Arc<kpa_core::password_cache::PasswordCache>,
    kpa_core::cancel::CancelSource,
    kpa_core::password_cache::testing::Fake,
) {
    let fake = kpa_core::password_cache::testing::Fake::new();
    let hour = std::time::Duration::from_secs(3600);
    let cache = Arc::new(fake.password_cache(&[("personal", hour), ("work", hour)]));
    let (backends, _offers) = backends(Scripted::new());
    let daemon = build_with(
        config_of(dir, &["personal", "work"]),
        Paths::default(),
        backends,
        desktop_display(),
        Arc::new(NoHold),
        Arc::new(PromptQueue::new()),
        Arc::clone(&cache),
    );
    let source = kpa_core::cancel::CancelSource::new();
    (daemon, cache, source, fake)
}

fn seal(
    cache: &kpa_core::password_cache::PasswordCache,
    db: &str,
    source: &kpa_core::cancel::CancelSource,
) {
    cache.remember(db, &Zeroizing::new("pw".to_string()), &source.token());
}

fn sealed(cache: &kpa_core::password_cache::PasswordCache, db: &str) -> bool {
    cache.expires_in(db).is_some()
}

/// The one table of which lock discards, as the daemon wires it: a lock
/// that discards leaves no sealed password to recall, for the database it
/// covers alone when it covers one and for every database when it covers
/// all, whether or not the database was unlocked.
#[test]
fn a_lock_discards_the_sealed_password_exactly_when_its_cause_says_so() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (daemon, cache, source, _fake) = with_sealed_passwords(dir.path());
    let databases = &daemon.databases;
    seal(&cache, "personal", &source);
    seal(&cache, "work", &source);

    // Causes that keep it, for one database and for all.
    databases
        .lock("personal", LockCause::ScreenLock)
        .expect("configured");
    databases.lock_all(LockCause::Sleep);
    databases.lock_all(LockCause::WatchLost);
    databases.install_for_test("personal", Vec::new());
    databases.expire_idle(kpa_core::clock::Moment::now() + std::time::Duration::from_secs(7200));
    assert!(sealed(&cache, "personal") && sealed(&cache, "work"));

    // An explicit lock of one leaves the other.
    databases
        .lock("personal", LockCause::UserRequest)
        .expect("configured");
    assert!(!sealed(&cache, "personal") && sealed(&cache, "work"));

    // A user switch discards what is left, at once.
    databases.lock_all(LockCause::UserSwitch);
    assert!(!sealed(&cache, "work"));

    // An explicit lock of all.
    seal(&cache, "personal", &source);
    seal(&cache, "work", &source);
    databases.lock_all(LockCause::UserRequest);
    assert!(!sealed(&cache, "personal") && !sealed(&cache, "work"));
}

/// A database that is locked already, by a screen lock that kept its
/// password, still discards it when the user asks for a lock.
#[test]
fn an_explicit_lock_of_a_locked_database_still_discards() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (daemon, cache, source, _fake) = with_sealed_passwords(dir.path());
    daemon.databases.install_for_test("personal", Vec::new());
    seal(&cache, "personal", &source);
    daemon
        .databases
        .lock("personal", LockCause::ScreenLock)
        .expect("configured");
    assert!(sealed(&cache, "personal"));
    assert!(!daemon.databases.any_unlocked());

    daemon
        .databases
        .lock("personal", LockCause::UserRequest)
        .expect("configured");

    let recalled = cache.recall("personal", "unlock", &source.token());
    assert!(matches!(
        recalled,
        kpa_core::password_cache::Recalled::AskPassword
    ));
}

/// A changed file locks a database and keeps the password: the guard's lock
/// is a `FileChanged` one.
#[test]
fn a_changed_file_keeps_the_sealed_password() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (daemon, cache, source, _fake) = with_sealed_passwords(dir.path());
    daemon.databases.install_for_test("personal", Vec::new());
    seal(&cache, "personal", &source);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.path().join("personal.kdbx"))
        .expect("placeholder file");
    std::io::Write::write_all(&mut file, b"changed").expect("write");

    daemon.databases.drop_stale(["personal"]);

    assert!(!daemon.databases.any_unlocked());
    assert!(sealed(&cache, "personal"));
}

/// An explicit lock that comes while the Touch ID sheet is up leaves
/// nothing sealed: the recall that is out puts nothing back, and the next
/// unlock asks for the password.
#[test]
fn an_explicit_lock_while_the_sheet_is_up_leaves_nothing_to_recall() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (daemon, cache, source, fake) = with_sealed_passwords(dir.path());
    seal(&cache, "personal", &source);
    let databases = Arc::clone(&daemon.databases);
    fake.while_up(move || {
        databases
            .lock("personal", LockCause::UserRequest)
            .expect("configured")
    });

    let _ = cache.recall("personal", "unlock", &source.token());

    assert!(!sealed(&cache, "personal"));
    assert!(matches!(
        cache.recall("personal", "unlock", &source.token()),
        kpa_core::password_cache::Recalled::AskPassword
    ));
}

/// The passkey cache is `kpa/passkeys` under the cache directory, beside the
/// SSH key cache's `kpa/ssh-keys`, and there is none without one.
#[test]
fn the_passkey_cache_lives_under_the_cache_directory() {
    let paths = Paths {
        cache_dir: Some(PathBuf::from("/home/me/.cache")),
        ..Paths::default()
    };

    assert_eq!(
        passkey_cache_dir(&paths),
        Some(PathBuf::from("/home/me/.cache/kpa/passkeys"))
    );
    assert_eq!(passkey_cache_dir(&Paths::default()), None);
}
