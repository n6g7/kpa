use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::*;
use crate::cancel::CancelToken;
use crate::clipboard::{OfferHandles, RecordingBackend};
use crate::databases::testing::TestEntry;
use crate::display_session::DisplaySession;
use crate::frontends::control::proto::{CopyRequest, Op, Request, encode_request};
use zeroize::Zeroizing;

use crate::prompt::{Decision, Screens, Scripted};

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

fn backends(unlock_prompt: Scripted<Zeroizing<String>>) -> (Backends, OfferHandles) {
    let (backend, _offered, offers) = RecordingBackend::new_tracking();
    let backends = Backends {
        clipboard: Some(Box::new(backend)),
        screens: Screens {
            secret: Arc::new(unlock_prompt),
            ssh_approvals: Arc::new(Scripted::<Decision>::new()),
            passkeys: Arc::new(Scripted::<usize>::new()),
        },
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

    databases.lock_all();

    assert_eq!(*probe.live_when_told.lock().unwrap(), [false]);
}

/// What only a build with a tray tests.
#[cfg(target_os = "linux")]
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
    /// tray's unlock prompt is on screen, an unlock over the socket waits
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
