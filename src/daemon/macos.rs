//! macOS: the daemon has no tray, no lock watch and no event loop, since
//! macOS has no OS side of those for it to wire, so the main thread only
//! waits. kpa's own socket is served on a thread of its own, as every other
//! socket is.

use std::sync::Arc;
use std::thread;

use zeroize::Zeroizing;

use crate::databases::Databases;
use crate::display_session::DisplayHandle;
use crate::frontends::auto_lock::AutoLock;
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

/// `auto_lock` as it is: there is no OS lock source, so nothing of the OS is
/// watched, and only the idle timer, an explicit lock and a changed file lock.
pub(super) fn watch(auto_lock: AutoLock) -> AutoLock {
    auto_lock
}

/// What the main thread does for the daemon's life: waits for the thread that
/// runs `serve_control`, which serves kpa's own socket and doesn't return.
pub(super) fn run_main_thread(serve_control: impl FnOnce() + Send + 'static) {
    let control = thread::Builder::new()
        .name("control".to_string())
        .spawn(serve_control)
        .expect("spawn the control thread");
    let _ = control.join();
}
