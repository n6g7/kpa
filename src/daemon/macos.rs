//! macOS: the daemon has no tray yet. Its lock triggers are the display
//! session's (`auto_lock`), and its main thread is AppKit's: it runs the event
//! loop that delivers the lock notifications and the power messages, as an
//! accessory (no Dock icon, no menu), for the daemon's life. kpa's own socket
//! is served on a thread of its own, as every other socket is.
//!
//! A daemon whose audit session has no graphic access has no window server to
//! talk to, so it starts no AppKit: its first thread waits, as on Linux.

use std::sync::Arc;
use std::thread;

use objc2::MainThreadMarker;
use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};
use zeroize::Zeroizing;

use crate::databases::Databases;
use crate::display_session::DisplayHandle;
use crate::frontends::auto_lock::{self, AutoLock, Source};
use crate::log;
use crate::prompt::Prompt;

/// What [`observe`] leaves for [`wire`]: nothing, as there is no tray.
pub(super) struct Observed;

/// Registers nothing: there is no tray to tell of a lock.
pub(super) fn observe(_databases: &mut Databases) -> Observed {
    Observed
}

/// What the OS side keeps of the daemon: nothing, as it wires nothing.
pub(super) struct Wiring;

/// Builds nothing: there is no tray.
pub(super) fn wire(
    _observed: Observed,
    _databases: &Arc<Databases>,
    _display: &DisplayHandle,
    _unlock: &Arc<Prompt<Zeroizing<String>>>,
) -> Wiring {
    Wiring
}

impl Wiring {
    /// Runs nothing: there is no tray.
    pub(super) fn start(&self) {}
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
