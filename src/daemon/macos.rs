//! macOS: there is no event loop yet, so the main thread only waits. kpa's
//! own socket is served on a thread of its own, as every other socket is.

use std::thread;

/// What the main thread does for the daemon's life: waits for the thread that
/// runs `serve_control`, which serves kpa's own socket and doesn't return.
pub(super) fn run_main_thread(serve_control: impl FnOnce() + Send + 'static) {
    let control = thread::Builder::new()
        .name("control".to_string())
        .spawn(serve_control)
        .expect("spawn the control thread");
    let _ = control.join();
}
