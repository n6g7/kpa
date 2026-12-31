//! Desktop notifications for a use of a secret (`docs/design.md`
//! § Notifications, `docs/threat-model.md` G-19, T-16).
//!
//! A front end that has used a secret on someone's behalf hands
//! [`Notifier::notice`] a finished [`Notice`], in its own words. This
//! subsystem decides whether it is shown and how, and knows nothing of SSH
//! keys, passkeys or entries:
//!
//! - [`Settings`] say which [`Kind`]s are shown, and whether a use the user
//!   was just asked about is ([`When`]).
//! - The flood cap (`limit.rs`) lets about six posts through a minute and
//!   logs one warning a minute for the rest. It is applied as a post is
//!   handed to the OS, and a notice that waited a minute for that is dropped.
//! - A detail is posted only where `gate.rs` allows it at that moment: with
//!   the display session known to be unlocked and the user not known to have
//!   gone away ([`Notifier::user_away`]); otherwise only the headline is.
//! - `text.rs` escapes the text once more, whatever the front end did.
//! - A worker thread (`worker.rs`) owns the [`Backend`], so a notification
//!   server that hangs, or a Mac that is asking for permission, delays no
//!   request. [`Notifier::user_away`] has it take down what is shown.
//!
//! Where there is nowhere to post, kpa keeps serving: the first failure is
//! logged once, and none after it.

mod backend;
mod gate;
mod limit;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "linux", test))]
mod remembered;
mod text;
mod worker;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::Deserialize;

pub use backend::{Backend, Decide, PostError, Verdict};
#[cfg(test)]
pub(crate) use backend::{Latch, Recorder, Shown, ShownHandle};

use self::gate::DetailGate;
use self::limit::Limiter;
use self::worker::Command;
use crate::display_session::DisplayHandle;
use crate::log;

#[cfg(target_os = "linux")]
use linux as system;
#[cfg(target_os = "macos")]
use macos as system;

/// The most posts waiting for the worker. A use past it is dropped like one
/// past the flood cap.
const MAX_QUEUED: usize = 16;

/// The four places kpa uses a secret on someone's behalf.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// An SSH signature.
    Ssh,
    /// A passkey sign-in.
    Passkey,
    /// A login's values handed to the browser extension for a page.
    Fill,
    /// One field put on the clipboard.
    Copy,
}

/// Whether a use the user was just asked about is notified too.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum When {
    /// Only a use nobody was asked about: one the user approved on screen or
    /// with Touch ID is not.
    #[default]
    Unasked,
    /// Every use.
    Always,
}

/// The `[notifications]` table. Unset it notifies every kind, for uses
/// nobody was asked about.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    /// The kinds that notify. Empty turns notifications off.
    pub kinds: Vec<Kind>,
    pub when: When,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            kinds: vec![Kind::Ssh, Kind::Passkey, Kind::Fill, Kind::Copy],
            when: When::Unasked,
        }
    }
}

impl Settings {
    fn wants(&self, notice: &Notice) -> bool {
        self.kinds.contains(&notice.kind)
            && (notice.approval == Approval::NotAsked || self.when == When::Always)
    }
}

/// Whether the user was asked about a use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    /// The user answered a prompt about this very use, on screen or with
    /// Touch ID. [`Settings::when`] decides whether it is notified.
    Asked,
    /// Nobody was asked: an earlier approval covers it, the key or site says
    /// none is needed, or the kind is never asked about (a fill, a copy).
    NotAsked,
}

/// One use of a secret, in the front end's own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub kind: Kind,
    /// What happened, with no database fact in it (no key, host, entry or site):
    /// all that is posted while the screen is locked.
    pub headline: String,
    /// The facts, shown under the headline. Plain text: it is escaped again
    /// here, but not quoted.
    pub detail: String,
    pub approval: Approval,
}

/// Posts [`Notice`]s, and takes them down. One is shared by every front end.
pub struct Notifier {
    on: Option<On>,
}

struct On {
    settings: Settings,
    /// Whether a detail may be shown, read as each post is handed to the OS.
    gate: Arc<DetailGate>,
    /// The flood cap, applied by the worker as it posts; this side uses it
    /// for the warning of a full queue.
    limiter: Arc<Mutex<Limiter>>,
    /// Posts sent to the worker and not yet taken.
    queued: Arc<AtomicUsize>,
    commands: Sender<Command>,
}

impl Notifier {
    /// A notifier that posts through `backend`, on a thread of its own.
    /// With no kind in `settings` there is no thread, and `backend` is
    /// dropped. `display` says whether the screen is locked.
    pub fn new(settings: Settings, backend: Box<dyn Backend>, display: DisplayHandle) -> Notifier {
        Notifier::with_limiter(settings, backend, display, Limiter::default())
    }

    fn with_limiter(
        settings: Settings,
        backend: Box<dyn Backend>,
        display: DisplayHandle,
        limiter: Limiter,
    ) -> Notifier {
        if settings.kinds.is_empty() {
            return Notifier::off();
        }
        let (commands, incoming) = mpsc::channel();
        let queued = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(DetailGate::new(display));
        let limiter = Arc::new(Mutex::new(limiter));
        let worker = worker::Worker::new(
            backend,
            Arc::clone(&gate),
            Arc::clone(&limiter),
            Arc::clone(&queued),
        );
        let spawned = std::thread::Builder::new()
            .name("notify".to_string())
            .spawn(move || worker.run(incoming));
        if let Err(err) = spawned {
            log::warn(format_args!("notifications: no thread to post on: {err}"));
            return Notifier::off();
        }
        Notifier {
            on: Some(On {
                settings,
                gate,
                limiter,
                queued,
                commands,
            }),
        }
    }

    /// A notifier that posts nothing.
    pub fn off() -> Notifier {
        Notifier { on: None }
    }

    /// Notifies `notice` if its kind is on and the settings want it. Never
    /// blocks on the OS and never fails: call it beside the front end's log
    /// line, after it has let go of the database.
    pub fn notice(&self, notice: Notice) {
        let Some(on) = &self.on else {
            return;
        };
        if !on.settings.wants(&notice) {
            return;
        }
        // The flood cap and the detail are decided by the worker, as the post
        // is handed to the OS: this side only bounds what waits.
        if on.queued.load(Ordering::SeqCst) >= MAX_QUEUED {
            let admit = on
                .limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .dropped(Instant::now());
            worker::report(admit);
            return;
        }
        let (headline, detail) = text::render(&notice);
        on.queued.fetch_add(1, Ordering::SeqCst);
        let post = Command::Post {
            headline,
            detail,
            noticed: Instant::now(),
        };
        if on.commands.send(post).is_err() {
            on.queued.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// The user may have left: a suspend, a lock, a user switch or a lost
    /// watch on the display session. No notification shows a detail from now
    /// until [`Notifier::user_back`], whatever the display session says, and
    /// every notification shown so far, and every one sent before this call,
    /// is taken down. Takes effect for a post already waiting on the OS.
    pub fn user_away(&self) {
        if let Some(on) = &self.on {
            on.gate.away();
            let _ = on.commands.send(Command::Withdraw);
        }
    }

    /// The user is known to be back at the screen: they unlocked it, or typed
    /// a password into a prompt on it. Details may be shown again where the
    /// display session is unlocked.
    pub fn user_back(&self) {
        if let Some(on) = &self.on {
            on.gate.back();
        }
    }

    /// A notifier whose flood cap is over `window` and not a minute.
    #[cfg(test)]
    pub(crate) fn with_window(
        settings: Settings,
        backend: Box<dyn Backend>,
        display: DisplayHandle,
        window: std::time::Duration,
    ) -> Notifier {
        Notifier::with_limiter(settings, backend, display, Limiter::with_window(window))
    }

    /// Waits until the worker has done everything sent so far.
    #[cfg(test)]
    pub(crate) fn settle(&self) {
        if let Some(on) = &self.on {
            let (done, wait) = mpsc::channel();
            on.commands.send(Command::Settle(done)).unwrap();
            wait.recv().unwrap();
        }
    }
}

/// The OS's notifications: on Linux, the session bus's notification server;
/// on macOS, the user notification center, for a process in an app bundle.
/// Both are reached when the first notification is posted, not here.
pub fn system_backend() -> Box<dyn Backend> {
    Box::new(system::Native::new())
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests;
#[cfg(test)]
mod tests;
