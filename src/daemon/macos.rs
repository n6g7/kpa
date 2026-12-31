//! macOS: what the daemon wires in that only macOS has, and what the main
//! thread does.
//!
//! The tray is a status item in the menu bar: [`observe`] registers the
//! observer that tells it of every lock and unlock, [`wire`] builds it, and
//! [`Wiring::start`] runs it on a thread of its own, which has the main thread
//! draw it. The lock triggers are the display session's (`auto_lock`). The
//! main thread is AppKit's: it runs the event loop that delivers the lock
//! notifications, the power messages, the main thread's queue and the menu
//! bar's events, as an accessory (no Dock icon, no menu), for the daemon's
//! life. kpa's own socket
//! is served on a thread of its own, as every other socket is.
//!
//! A daemon whose audit session has no graphic access has no window server to
//! talk to, so it starts no AppKit: its first thread waits, as on Linux.

use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;

use objc2::MainThreadMarker;
use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};

use crate::databases::Databases;
use crate::display_session::DisplayHandle;
use crate::frontends::auto_lock::{self, AutoLock, Source};
use crate::frontends::tray::{self, Tray};
use crate::log;
use crate::password_cache::PasswordCache;
use crate::prompt::PasswordAsker;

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
/// `password_cache` has offered a fingerprint.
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

    /// Runs the tray on a thread of its own, if there is a display session
    /// for its item to be in: without one the main thread runs no event loop.
    pub(super) fn start(&self) {
        if !auto_lock::has_graphic_access() {
            return;
        }
        if let Some(tray) = self.take_tray() {
            thread::Builder::new()
                .name("tray".to_string())
                .spawn(move || tray.run())
                .expect("spawn the tray thread");
        }
    }
}

/// `auto_lock`, watching the display session.
pub(super) fn watch(auto_lock: AutoLock) -> AutoLock {
    auto_lock.watching(Source::system())
}

/// What the main thread does for the daemon's life: runs the event loop if
/// there is a display session, and waits for the thread that runs
/// `serve_control`, which serves kpa's own socket and doesn't return.
pub(super) fn run_main_thread(serve_control: impl FnOnce() + Send + 'static) {
    let control = thread::Builder::new()
        .name("control".to_string())
        .spawn(serve_control)
        .expect("spawn the control thread");
    if auto_lock::has_graphic_access() {
        match MainThreadMarker::new() {
            Some(mtm) => {
                let app = NSApplication::sharedApplication(mtm);
                app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
                app.run();
            }
            None => log::warn(format_args!("no event loop: not on the main thread")),
        }
    }
    let _ = control.join();
}
