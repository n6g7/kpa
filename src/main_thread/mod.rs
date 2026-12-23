//! Work AppKit expects on the process's first thread. That thread is
//! `NSApplication`'s run loop (`daemon/macos.rs`), which drains the main
//! dispatch queue; every other thread hands it a closure and waits. The
//! pasteboard (`clipboard`) and the menu bar item (`frontends::tray`) use it.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dispatch2::{DispatchQueue, DispatchTime};
use objc2::MainThreadMarker;

/// How long a caller waits for the main thread to take its work. A main
/// thread that runs no event loop never does.
const WAIT: Duration = Duration::from_secs(10);

/// The main thread did not run the work in time. The work does not run later.
#[derive(Debug, PartialEq, Eq)]
pub struct Unavailable;

/// Runs `work` on the main thread and returns what it returned. On the main
/// thread itself it runs at once: waiting on the queue from there would never
/// end. When the main thread doesn't answer within [`WAIT`], the work is
/// abandoned: a closure the queue gets to later finds that and does nothing,
/// and one already running is waited for, so `Err` always means nothing ran.
pub fn run<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, Unavailable> {
    if MainThreadMarker::new().is_some() {
        return Ok(work());
    }
    let abandoned = Arc::new(Mutex::new(false));
    let (send, receive) = mpsc::channel();
    let gate = Arc::clone(&abandoned);
    DispatchQueue::main().exec_async(move || {
        let abandoned = gate.lock().unwrap_or_else(|e| e.into_inner());
        if !*abandoned {
            let _ = send.send(work());
        }
    });
    match receive.recv_timeout(WAIT) {
        Ok(value) => Ok(value),
        Err(_) => {
            *abandoned.lock().unwrap_or_else(|e| e.into_inner()) = true;
            receive.try_recv().map_err(|_| Unavailable)
        }
    }
}

/// Queues `work` for the main thread and returns at once. It runs when the
/// event loop starts, or never where there is none.
pub fn run_later(work: impl FnOnce() + Send + 'static) {
    DispatchQueue::main().exec_async(work);
}

/// Queues `work` for the main thread to run after `delay`, and returns at once.
/// It runs when the event loop gets to it, or never where there is none.
pub fn run_after(delay: Duration, work: impl FnOnce() + Send + 'static) {
    let when = DispatchTime::try_from(delay).unwrap_or(DispatchTime::NOW);
    let _ = DispatchQueue::main().after(when, work);
}
