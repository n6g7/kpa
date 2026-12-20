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

mod pasteboard;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use super::{Backend, ClipboardError, Offer};
use crate::cancel::CancelToken;
use crate::display_session::DisplaySession;
use crate::log;
use pasteboard::{Board, Cleared};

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
#[derive(Debug, Clone, Copy)]
enum Thread {
    /// AppKit's own, the daemon's.
    Main,
    /// The caller's, in tests, which have no event loop.
    #[cfg(test)]
    Caller,
}

impl Thread {
    fn run<T: Send + 'static>(
        self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, ClipboardError> {
        match self {
            Thread::Main => crate::main_thread::run(work)
                .map_err(|_| ClipboardError("the main thread is not running".to_string())),
            #[cfg(test)]
            Thread::Caller => Ok(work()),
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
    })
}

/// A pasteboard behind [`Backend`].
struct PasteboardBackend {
    target: Target,
    thread: Thread,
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
        let ended = Arc::clone(&live);
        let (target, thread) = (self.target.clone(), self.thread);
        Ok(Arc::new(Offer::new(live, move || {
            ended.store(false, Ordering::SeqCst);
            match thread.run({
                let target = target.clone();
                move || target.open().clear_if_unchanged(kept)
            }) {
                Ok(Cleared::Yes | Cleared::NewerCopy) => {}
                Err(err) => log::warn(format_args!("could not clear the copy: {err}")),
            }
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::pasteboard::Scratch;
    use super::*;
    use crate::cancel::CancelSource;

    fn backend_on(scratch: &Scratch) -> PasteboardBackend {
        PasteboardBackend {
            target: Target::Named(scratch.name.clone()),
            thread: Thread::Caller,
        }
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
}
