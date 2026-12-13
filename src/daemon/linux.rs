//! Linux: the main thread has no event loop of its own to run, so it does
//! the daemon's own work: `serve_control` accepts on kpa's socket for the
//! daemon's life.

/// What the main thread does for the daemon's life. `serve_control` serves
/// kpa's own socket and doesn't return.
pub(super) fn run_main_thread(serve_control: impl FnOnce() + Send + 'static) {
    serve_control();
}
