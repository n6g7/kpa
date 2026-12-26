//! Desktop notifications for a use of a secret (`docs/design.md` § Secrets,
//! `docs/threat-model.md` T-16).
//!
//! A front end that has used a secret on someone's behalf hands
//! [`Notifier::notice`] a finished [`Notice`], in its own words. This
//! subsystem decides whether it is shown and how, and knows nothing of SSH
//! keys, passkeys or entries:
//!
//! - [`Settings`] say which [`Kind`]s are shown, and whether a use the user
//!   was just asked about is ([`When`]).
//! - The flood cap (`limit.rs`) lets about six posts through a minute and
//!   logs one warning a minute for the rest.
//! - With the display session locked, only the headline is posted.
//! - `text.rs` escapes the text once more, whatever the front end did.
//! - A worker thread (`worker.rs`) owns the [`Backend`], so a notification
//!   server that hangs, or a Mac that is asking for permission, delays no
//!   request. [`Notifier::withdraw_shown`] has it take down what is shown.
//!
//! Where there is nowhere to post, kpa keeps serving: the first failure is
//! logged once, and none after it.

mod backend;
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

pub use backend::{Backend, PostError};
#[cfg(test)]
pub(crate) use backend::{Recorder, Shown, ShownHandle};

use self::limit::{Admit, Limiter};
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
    /// What happened, with no vault fact in it (no key, host, entry or site):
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
    /// Whether the screen is locked, read when the use is noticed.
    display: DisplayHandle,
    limiter: Mutex<Limiter>,
    /// Posts sent to the worker and not yet taken.
    queued: Arc<AtomicUsize>,
    commands: Sender<Command>,
}

impl Notifier {
    /// A notifier that posts through `backend`, on a thread of its own.
    /// With no kind in `settings` there is no thread, and `backend` is
    /// dropped. `display` says whether the screen is locked.
    pub fn new(settings: Settings, backend: Box<dyn Backend>, display: DisplayHandle) -> Notifier {
        if settings.kinds.is_empty() {
            return Notifier::off();
        }
        let (commands, incoming) = mpsc::channel();
        let queued = Arc::new(AtomicUsize::new(0));
        let worker = worker::Worker::new(backend, display.clone(), Arc::clone(&queued));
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
                display,
                limiter: Mutex::new(Limiter::default()),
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
        let now = Instant::now();
        let mut limiter = on.limiter.lock().unwrap_or_else(|e| e.into_inner());
        let mut admit = limiter.admit(now);
        if admit == Admit::Post && on.queued.load(Ordering::SeqCst) >= MAX_QUEUED {
            admit = limiter.dropped(now);
        }
        drop(limiter);
        if let Admit::Drop { warn } = admit {
            if warn {
                log::warn(format_args!(
                    "notifications: not posted: more than {} uses in a minute, or the notification \
                     service is not keeping up",
                    limit::MAX_PER_MINUTE
                ));
            }
            return;
        }
        // The screen is read at the moment of use. The worker reads it again
        // when it posts.
        let locked = !on.display.get().is_unlocked();
        let (headline, detail) = text::render(&notice, locked);
        on.queued.fetch_add(1, Ordering::SeqCst);
        let post = Command::Post { headline, detail };
        if on.commands.send(post).is_err() {
            on.queued.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Takes down every notification posted so far that is still shown, and
    /// those sent before this call. Called when the screen locks.
    pub fn withdraw_shown(&self) {
        if let Some(on) = &self.on {
            let _ = on.commands.send(Command::Withdraw);
        }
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

#[cfg(test)]
mod tests;
