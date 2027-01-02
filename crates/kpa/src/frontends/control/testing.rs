//! A real `Databases` with the control socket's handlers on it, and the
//! stand-ins at the lowest seams: a recording clipboard, scripted prompts,
//! and a display session the test sets.

use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use super::{Api, CopyState};
use crate::authn::{Origin, Requester};
use crate::clipboard::{OfferHandles, RecordingBackend};
use crate::config::{Config, DatabaseConfig};
use crate::display_session::{self, DisplaySession, DisplayWriter};
use crate::notify::{Notifier, Recorder, Shown, ShownHandle};
use crate::prompt::{PasswordAsker, PromptQueue, Scripted};
use crate::ssh::grants::Grants;
use kpa_core::databases::Databases;
use kpa_core::databases::testing::LockCauses;
use kpa_core::passkeys::HashCache;
use kpa_core::password_cache::PasswordCache;

/// The display session the tests' display sessions name, and so the one a
/// requester on the desktop runs in.
pub(super) const SESSION: &str = "1";

pub(super) struct Fixture {
    pub api: Arc<Api>,
    pub databases: Arc<Databases>,
    pub display: Arc<DisplayWriter>,
    pub prompts: Scripted<Zeroizing<String>>,
    pub password_cache: Arc<PasswordCache>,
    /// The cause of each lock the databases were told of.
    pub causes: Arc<LockCauses>,
    /// What the clipboard backend was handed, and each offer it started.
    pub offered: Arc<Mutex<Vec<String>>>,
    pub offers: OfferHandles,
    /// The notifications the front end asked for.
    pub notifier: Arc<Notifier>,
    pub shown: ShownHandle,
    /// The directory the cache of hashes is under, which the databases that
    /// serve passkeys write at each unlock.
    _cache_dir: tempfile::TempDir,
}

impl Fixture {
    /// What the notifier has posted so far, once it has posted everything
    /// the front end handed it.
    pub(super) fn notified(&self) -> Vec<Shown> {
        self.notifier.settle();
        self.shown.lock().unwrap().clone()
    }
}

/// `names` configured, all locked, behind an active, unlocked display
/// session; `extra` is more top-level config.
pub(super) fn fixture_with(names: &[&str], extra: &str) -> Fixture {
    let databases: String = names
        .iter()
        .map(|name| format!("[[database]]\nname = \"{name}\"\npath = \"{name}.kdbx\"\n"))
        .collect();
    fixture_of(&format!("{extra}\n{databases}"))
}

/// The databases `config` configures, all locked, as [`fixture_with`] has
/// them, for a test that sets what a database serves.
pub(super) fn fixture_of(config: &str) -> Fixture {
    fixture_with_quick(config, PasswordCache::off())
}

/// As [`fixture_of`], with `password_cache` as the sealed passwords.
pub(super) fn fixture_with_quick(config: &str, password_cache: PasswordCache) -> Fixture {
    let config = Config::parse(config).expect("valid config");
    let (backend, offered, offers) = RecordingBackend::new_tracking();
    let prompts = Scripted::new();
    let (display, handle) = display_session::channel();
    display.set(DisplaySession::Unlocked {
        id: SESSION.into(),
        active: true,
    });
    let (notifications, shown) = Recorder::new();
    let notifier = Arc::new(Notifier::new(
        config.notifications.clone(),
        Box::new(notifications),
        handle.clone(),
    ));
    let copies = Arc::new(CopyState::new(Some(Box::new(backend))));
    let grants = Arc::new(Grants::new());
    let cache_dir = tempfile::tempdir().expect("temp dir");
    let passkey_cache = Arc::new(HashCache::new(Some(cache_dir.path().join("kpa/passkeys"))));
    let password_cache = Arc::new(password_cache);
    let mut core = Databases::for_test(
        config
            .databases
            .iter()
            .map(DatabaseConfig::settings)
            .collect(),
        config.idle_timeout,
    );
    let causes = Arc::new(LockCauses::default());
    core.observe(causes.clone());
    core.observe(copies.clone());
    core.observe(grants.clone());
    core.observe(passkey_cache.clone());
    let databases = Arc::new(core);
    let api = Arc::new(Api::new(
        Arc::clone(&databases),
        handle,
        grants,
        copies,
        Arc::new(PasswordAsker::new(
            Arc::new(PromptQueue::new()),
            Arc::new(prompts.clone()),
            config.password_prompt_timeout,
        )),
        Arc::clone(&password_cache),
        passkey_cache,
        Arc::clone(&notifier),
        &config,
    ));
    Fixture {
        api,
        databases,
        display: Arc::new(display),
        prompts,
        password_cache,
        causes,
        offered,
        offers,
        notifier,
        shown,
        _cache_dir: cache_dir,
    }
}

/// Where a process on the desktop of `SESSION` runs, or a system service.
fn origin_in(on_desktop: bool) -> Origin {
    if on_desktop {
        Origin::desktop()
    } else {
        Origin::outside()
    }
}

/// Serves `fx`'s `Api` on a socket in a directory of its own, to connections
/// that come from the desktop of `SESSION` or, if not `on_desktop`, from a
/// system service. The directory goes when the returned handle does.
pub(super) fn serve(fx: &Fixture, on_desktop: bool) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("temp dir");
    let socket = dir.path().join("sock");
    crate::authn::assume_origin(&socket, origin_in(on_desktop));
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
    let api = Arc::clone(&fx.api);
    std::thread::spawn(move || crate::transport::serve(api, listener));
    (dir, socket)
}

/// `personal` and `work`.
pub(super) fn fixture() -> Fixture {
    fixture_with(&["personal", "work"], "")
}

/// A requester on the desktop of the display session `SESSION`, or, if not
/// `on_desktop`, in a system service.
pub(super) fn requester_in(on_desktop: bool) -> Requester {
    Requester {
        uid: crate::authn::process_uid(),
        origin: origin_in(on_desktop),
        command: None,
        terminal: None,
        preferred: None,
    }
}

pub(super) fn desktop() -> Requester {
    requester_in(true)
}

pub(super) fn outside() -> Requester {
    requester_in(false)
}
