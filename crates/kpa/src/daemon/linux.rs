//! Linux: what the daemon wires in that only Linux has, and what the main
//! thread does.
//!
//! The tray is a StatusNotifierItem over D-Bus: [`observe`] registers the observer
//! that tells it of every lock and unlock, [`wire`] builds it, and
//! [`Wiring::start`] runs it on a thread of its own. Auto-lock's events come
//! from logind ([`watch`]). The main thread has no event loop of its own to
//! run, so it does the daemon's own work: `serve_control` accepts on kpa's
//! socket for the daemon's life.

use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};

use crate::display_session::DisplayHandle;
use crate::frontends::auto_lock::{AutoLock, Source};
use crate::frontends::tray::{self, Tray};
use crate::prompt::PasswordAsker;
use kpa_core::databases::Databases;
use kpa_core::password_cache::PasswordCache;

/// What [`observe`] leaves for [`wire`]: the end of the channel that the
/// tray's observer sends on.
pub(super) struct Observed {
    wake: Receiver<()>,
}

/// Registers the tray's observer with `databases`, which tells the tray of
/// every lock and unlock.
pub(super) fn observe(databases: &mut Databases) -> Observed {
    let (changed, wake) = mpsc::channel();
    databases.observe(Arc::new(tray::Changed::new(changed)));
    Observed { wake }
}

/// What the OS side keeps of the daemon: the tray, until it is run. A
/// `Mutex` so that a daemon shared between threads can hold the tray, which
/// has a channel's receiving end.
pub(super) struct Wiring {
    tray: Mutex<Option<Tray>>,
}

/// Builds the tray, which asks for an unlock on screen through `unlock`, after
/// `password_cache` has offered Touch ID.
pub(super) fn wire(
    observed: Observed,
    databases: &Arc<Databases>,
    display: &DisplayHandle,
    unlock: &Arc<PasswordAsker>,
    password_cache: &Arc<PasswordCache>,
) -> Wiring {
    let tray = Tray::new(
        Arc::clone(databases),
        display.clone(),
        Arc::clone(unlock),
        Arc::clone(password_cache),
        observed.wake,
    );
    Wiring {
        tray: Mutex::new(Some(tray)),
    }
}

impl Wiring {
    /// The tray, once: it runs on a thread of its own.
    pub(super) fn take_tray(&self) -> Option<Tray> {
        self.tray.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Runs the tray on a thread of its own.
    pub(super) fn start(&self) {
        if let Some(tray) = self.take_tray() {
            std::thread::Builder::new()
                .name("tray".to_string())
                .spawn(move || tray.run())
                .expect("spawn the tray thread");
        }
    }
}

/// `auto_lock`, watching logind on the system bus.
pub(super) fn watch(auto_lock: AutoLock) -> AutoLock {
    auto_lock.watching(Source::system())
}

/// What the main thread does for the daemon's life. `serve_control` serves
/// kpa's own socket and doesn't return.
pub(super) fn run_main_thread(serve_control: impl FnOnce() + Send + 'static) {
    serve_control();
}
