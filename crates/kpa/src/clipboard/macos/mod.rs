//! kpa's macOS clipboard: the general pasteboard (`NSPasteboard`).
//!
//! - [`pasteboard`] is one pasteboard: the write with its markers, the change
//!   count guard on a clear, and the recognition of a copy left by an earlier
//!   run.
//! - [`crate::main_thread`] hands a closure to AppKit's thread, the one the daemon's
//!   event loop runs on.
//!
//! The pasteboard holds the bytes, so a paste is answered without asking kpa,
//! and ending an offer means clearing the pasteboard. That clear applies only
//! while the pasteboard's change count is still the one kpa's write produced:
//! a copy made since is someone else's and stays. An offer is live until it is
//! ended; the pasteboard sends no notice when another program copies, so
//! `is_live` doesn't turn false for that, and `end` then finds the count
//! changed and leaves the pasteboard alone.
//!
//! An offer ends only once its clear has run. When the main thread can't take
//! the clear in time (it is busy, or its loop isn't running yet), the offer
//! stays live and the backend tries again every [`RETRY`] until it has run, so
//! a copy is not forgotten. The attempts are the backend's own: whoever ended
//! the offer, an expiry or a lock, is not kept waiting for them.

mod pasteboard;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use zeroize::Zeroizing;

use super::{Backend, ClipboardError, Offer};
use crate::display_session::DisplaySession;
use kpa_core::cancel::CancelToken;
use kpa_core::log;
use pasteboard::{Board, ChangeCount, Cleared};

/// How long to wait before trying again to clear a copy the main thread
/// couldn't take the clear of.
const RETRY: Duration = Duration::from_secs(2);

/// Which pasteboard a backend writes. A name rather than the pasteboard, which
/// belongs to the thread that opens it.
#[derive(Debug, Clone)]
enum Target {
    /// The one every program copies through.
    General,
    /// A pasteboard a test made.
    #[cfg(test)]
    Named(String),
}

impl Target {
    fn open(&self) -> Board {
        match self {
            Target::General => Board::general(),
            #[cfg(test)]
            Target::Named(name) => Board::named(name),
        }
    }
}

/// Which thread runs the pasteboard's calls.
#[derive(Debug, Clone)]
enum Thread {
    /// AppKit's own, the daemon's.
    Main,
    /// The caller's, in tests, which have no event loop.
    #[cfg(test)]
    Caller,
    /// The caller's, as long as the flag is set; while it is, the work does
    /// not run, as when the main thread is busy.
    #[cfg(test)]
    Stalled(Arc<AtomicBool>),
}

impl Thread {
    fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, ClipboardError> {
        match self {
            Thread::Main => crate::main_thread::run(work)
                .map_err(|_| ClipboardError("the main thread is not running".to_string())),
            #[cfg(test)]
            Thread::Caller => Ok(work()),
            #[cfg(test)]
            Thread::Stalled(stalled) => {
                if stalled.load(Ordering::SeqCst) {
                    Err(ClipboardError("the main thread is not running".to_string()))
                } else {
                    Ok(work())
                }
            }
        }
    }
}

/// The general pasteboard, as the OS's own. A copy of kpa's left on it by an
/// earlier run is cleared as soon as the event loop is up.
pub fn backend() -> Box<dyn Backend> {
    crate::main_thread::run_later(|| {
        if Board::general().clear_stale() {
            log::info(format_args!("cleared a copy a previous run left"));
        }
    });
    Box::new(PasteboardBackend {
        target: Target::General,
        thread: Thread::Main,
        retry: RETRY,
    })
}

/// A pasteboard behind [`Backend`].
struct PasteboardBackend {
    target: Target,
    thread: Thread,
    /// The wait between attempts at a clear that didn't run.
    retry: Duration,
}

/// One copy kpa wrote, and what it takes to clear it.
struct Written {
    target: Target,
    thread: Thread,
    kept: ChangeCount,
    /// Set until a clear has run, or another program's copy was found.
    live: Arc<AtomicBool>,
    retry: Duration,
    /// Whether a thread is already trying again.
    retrying: AtomicBool,
}

impl Written {
    /// Clears the pasteboard unless another program has written to it since,
    /// and marks the offer ended. Whether the clear ran: when it couldn't,
    /// the offer stays live.
    fn clear(&self) -> bool {
        let kept = self.kept;
        let target = self.target.clone();
        match self
            .thread
            .run(move || target.open().clear_if_unchanged(kept))
        {
            Ok(Cleared::Yes | Cleared::NewerCopy) => {
                self.live.store(false, Ordering::SeqCst);
                true
            }
            Err(err) => {
                if !self.retrying.load(Ordering::SeqCst) {
                    log::warn(format_args!("could not clear the copy yet: {err}"));
                }
                false
            }
        }
    }

    /// Ends the offer: clears now, or, when the clear couldn't run, keeps
    /// trying on a thread of its own until it has.
    fn end(self: &Arc<Self>) {
        if self.clear() || self.retrying.swap(true, Ordering::SeqCst) {
            return;
        }
        let written = Arc::clone(self);
        let spawned = thread::Builder::new().spawn(move || {
            while written.live.load(Ordering::SeqCst) {
                thread::sleep(written.retry);
                if written.live.load(Ordering::SeqCst) && written.clear() {
                    break;
                }
            }
            written.retrying.store(false, Ordering::SeqCst);
        });
        if spawned.is_err() {
            log::warn(format_args!("could not start a retry of the clear"));
            self.retrying.store(false, Ordering::SeqCst);
        }
    }
}

impl Backend for PasteboardBackend {
    fn start(
        &self,
        secret: Zeroizing<String>,
        _display_session: &DisplaySession,
        unlock: &CancelToken,
    ) -> Result<Arc<Offer>, ClipboardError> {
        let target = self.target.clone();
        let unlock = unlock.clone();
        let kept = self.thread.run(move || {
            if unlock.is_cancelled() {
                return Err("the database was locked".to_string());
            }
            target.open().write(&secret)
        })?;
        let kept = kept.map_err(ClipboardError)?;

        let live = Arc::new(AtomicBool::new(true));
        let written = Arc::new(Written {
            target: self.target.clone(),
            thread: self.thread.clone(),
            kept,
            live: Arc::clone(&live),
            retry: self.retry,
            retrying: AtomicBool::new(false),
        });
        Ok(Arc::new(Offer::new(live, move || written.end())))
    }
}

#[cfg(test)]
mod tests {
    use super::pasteboard::Scratch;
    use super::*;
    use kpa_core::cancel::CancelSource;

    fn backend_on(scratch: &Scratch) -> PasteboardBackend {
        PasteboardBackend {
            target: Target::Named(scratch.name.clone()),
            thread: Thread::Caller,
            retry: Duration::from_millis(10),
        }
    }

    fn backend_stalled(scratch: &Scratch, stalled: &Arc<AtomicBool>) -> PasteboardBackend {
        PasteboardBackend {
            thread: Thread::Stalled(Arc::clone(stalled)),
            ..backend_on(scratch)
        }
    }

    /// Waits until `done` holds, for up to five seconds.
    fn eventually(done: impl Fn() -> bool) -> bool {
        for _ in 0..500 {
            if done() {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        done()
    }

    fn start(backend: &PasteboardBackend, secret: &str, unlock: &CancelToken) -> Arc<Offer> {
        backend
            .start(
                Zeroizing::new(secret.to_string()),
                &DisplaySession::None,
                unlock,
            )
            .unwrap()
    }

    #[test]
    fn ending_an_offer_clears_the_pasteboard_it_wrote() {
        let scratch = Scratch::new();
        let backend = backend_on(&scratch);

        let offer = start(&backend, "hunter2", &CancelSource::new().token());
        assert!(offer.is_live());
        assert_eq!(scratch.board().text().as_deref(), Some("hunter2"));

        offer.end();

        assert!(!offer.is_live());
        assert_eq!(scratch.board().text(), None);
    }

    #[test]
    fn ending_an_offer_leaves_a_newer_copy_alone() {
        let scratch = Scratch::new();
        let backend = backend_on(&scratch);
        let offer = start(&backend, "hunter2", &CancelSource::new().token());
        // The user copies something else.
        scratch.board().write("the user's").unwrap();

        offer.end();

        assert_eq!(scratch.board().text().as_deref(), Some("the user's"));
    }

    #[test]
    fn an_older_offer_does_not_clear_a_newer_one() {
        let scratch = Scratch::new();
        let backend = backend_on(&scratch);
        let old = start(&backend, "one", &CancelSource::new().token());
        let new = start(&backend, "two", &CancelSource::new().token());

        old.end();
        assert_eq!(scratch.board().text().as_deref(), Some("two"));

        new.end();
        assert_eq!(scratch.board().text(), None);
    }

    #[test]
    fn nothing_is_written_for_an_unlock_that_is_already_locked() {
        let scratch = Scratch::new();
        let backend = backend_on(&scratch);
        let source = CancelSource::new();
        let unlock = source.token();
        drop(source);

        let result = backend.start(
            Zeroizing::new("hunter2".to_string()),
            &DisplaySession::None,
            &unlock,
        );

        assert!(result.is_err());
        assert_eq!(scratch.board().text(), None);
    }

    #[test]
    fn a_clear_that_could_not_run_leaves_the_offer_live_and_is_made_later() {
        let scratch = Scratch::new();
        let stalled = Arc::new(AtomicBool::new(false));
        let backend = backend_stalled(&scratch, &stalled);
        let offer = start(&backend, "hunter2", &CancelSource::new().token());

        stalled.store(true, Ordering::SeqCst);
        offer.end();

        assert!(offer.is_live(), "no clear has run");
        assert_eq!(scratch.board().text().as_deref(), Some("hunter2"));

        stalled.store(false, Ordering::SeqCst);
        assert!(eventually(|| !offer.is_live()), "the clear was retried");
        assert_eq!(scratch.board().text(), None);
    }

    #[test]
    fn a_clear_made_later_leaves_a_copy_made_since_alone() {
        let scratch = Scratch::new();
        let stalled = Arc::new(AtomicBool::new(false));
        let backend = backend_stalled(&scratch, &stalled);
        let offer = start(&backend, "hunter2", &CancelSource::new().token());
        stalled.store(true, Ordering::SeqCst);
        offer.end();
        // The user copies something else while the clear can't run.
        scratch.board().write("the user's").unwrap();

        stalled.store(false, Ordering::SeqCst);

        assert!(eventually(|| !offer.is_live()), "the retry ran");
        assert_eq!(scratch.board().text().as_deref(), Some("the user's"));
    }

    #[test]
    fn ending_an_offer_again_after_a_clear_that_could_not_run_clears_it() {
        let scratch = Scratch::new();
        let stalled = Arc::new(AtomicBool::new(false));
        let mut backend = backend_stalled(&scratch, &stalled);
        // No retry before the test ends the offer a second time.
        backend.retry = Duration::from_secs(3600);
        let offer = start(&backend, "hunter2", &CancelSource::new().token());
        stalled.store(true, Ordering::SeqCst);
        offer.end();
        assert!(offer.is_live());

        stalled.store(false, Ordering::SeqCst);
        offer.end();

        assert!(!offer.is_live());
        assert_eq!(scratch.board().text(), None);
    }
}
