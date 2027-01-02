//! How a lock ends the prompts it no longer wants answered. A
//! [`CancelSource`] belongs to what can lock, one per database, and hands
//! out [`CancelToken`]s; every prompt raised for that database holds one.
//! Dropping the source cancels all of its tokens at once, for good: a
//! prompt on screen is killed, one still queued is never shown, and
//! [`CancelToken::is_cancelled`] tells a caller whose prompt has already
//! answered that a lock came in since. A prompt that is for several
//! databases holds [`CancelToken::any`] of their tokens, which a lock of any
//! of them cancels.
//!
//! Underneath, a flag and a socket pair, made the first time a prompt
//! waits on the token, so a source no prompt ever waits on costs no file
//! descriptor. A cancel sets the flag, then shuts the pair's write end
//! down: the read end, which a waiting prompt polls next to its own fd,
//! reaches end of file. A shutdown rather than a close, because a close
//! doesn't reach the read end while a prompt program forked at that moment
//! still holds a copy of the write end.

use std::fmt;
use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// The lock side. Dropping it cancels every [`CancelToken`] it handed out.
pub struct CancelSource {
    shared: Arc<Shared>,
}

/// The prompt side: cloned freely, cancelled only by its
/// [`CancelSource`], or by one of the tokens it is [`any`](CancelToken::any)
/// of.
#[derive(Clone)]
pub struct CancelToken {
    shared: Arc<Shared>,
}

struct Shared {
    cancelled: AtomicBool,
    wake: Mutex<Wake>,
    /// The tokens made by [`CancelToken::any`] with this one among theirs,
    /// which a cancel of this one cancels. Held weakly, so a token nobody
    /// holds any more is not kept alive, and dropped from here the next time
    /// one is added.
    any: Mutex<Vec<Weak<Shared>>>,
}

enum Wake {
    /// No prompt has waited on the token yet.
    Idle,
    /// What a cancel shuts down, and what a waiting prompt polls.
    Armed {
        write: UnixStream,
        read: Arc<UnixStream>,
    },
    Cancelled,
}

impl Default for CancelSource {
    fn default() -> CancelSource {
        CancelSource::new()
    }
}

impl CancelSource {
    pub fn new() -> CancelSource {
        CancelSource {
            shared: Shared::new(),
        }
    }

    /// A token this source cancels when it drops.
    pub fn token(&self) -> CancelToken {
        CancelToken {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

/// Two tokens are equal when the same source handed them out.
impl PartialEq for CancelToken {
    fn eq(&self, other: &CancelToken) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }
}

impl Eq for CancelToken {}

impl Drop for CancelSource {
    fn drop(&mut self) {
        self.shared.cancel();
    }
}

impl Shared {
    fn new() -> Arc<Shared> {
        Arc::new(Shared {
            cancelled: AtomicBool::new(false),
            wake: Mutex::new(Wake::Idle),
            any: Mutex::new(Vec::new()),
        })
    }

    /// Cancels this token, then every token made by [`CancelToken::any`] with
    /// it among theirs. Sets the flag before the wake-up, so a prompt the
    /// wake-up reaches sees it set, and before it takes the tokens made by
    /// `any`, so [`CancelToken::any`], which adds to them under their lock,
    /// either is among them or finds the flag set.
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        {
            let mut wake = self.wake.lock().unwrap_or_else(|e| e.into_inner());
            if let Wake::Armed { write, .. } = std::mem::replace(&mut *wake, Wake::Cancelled) {
                let _ = write.shutdown(Shutdown::Write);
            }
        }
        let any = std::mem::take(&mut *self.any.lock().unwrap_or_else(|e| e.into_inner()));
        for token in any.iter().filter_map(Weak::upgrade) {
            token.cancel();
        }
    }
}

impl CancelToken {
    /// A token that is cancelled once any of `tokens` is, and at once if one
    /// already is. It never is, for no tokens. No thread waits for it: each of
    /// `tokens` cancels it itself. What a prompt that is for several
    /// databases ends with.
    pub fn any(tokens: &[CancelToken]) -> CancelToken {
        let any = Shared::new();
        for token in tokens {
            let mut linked = token.shared.any.lock().unwrap_or_else(|e| e.into_inner());
            if token.is_cancelled() {
                drop(linked);
                any.cancel();
                break;
            }
            linked.retain(|other| other.strong_count() > 0);
            linked.push(Arc::downgrade(&any));
        }
        CancelToken { shared: any }
    }

    /// Whether the source has dropped. Read under the same lock the source
    /// is dropped under, it is exact: nothing has locked since the token
    /// was taken if this says `false`.
    pub fn is_cancelled(&self) -> bool {
        self.shared.cancelled.load(Ordering::SeqCst)
    }

    /// What a prompt polls next to its own fd: it reaches end of file once
    /// the source drops. `None` if it already has. Made on the first call,
    /// and shared by every later one.
    pub(super) fn watch(&self) -> io::Result<Option<Arc<UnixStream>>> {
        let mut wake = self.shared.wake.lock().unwrap_or_else(|e| e.into_inner());
        match &*wake {
            Wake::Cancelled => Ok(None),
            Wake::Armed { read, .. } => Ok(Some(Arc::clone(read))),
            Wake::Idle => {
                let (write, read) = UnixStream::pair()?;
                let read = Arc::new(read);
                *wake = Wake::Armed {
                    write,
                    read: Arc::clone(&read),
                };
                Ok(Some(read))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    use super::*;

    /// Whether `watch` has reached end of file, without blocking.
    fn woken(watch: &UnixStream) -> bool {
        let mut fds = [PollFd::new(watch, PollFlags::IN)];
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        poll(&mut fds, Some(&now)).expect("poll");
        !fds[0].revents().is_empty()
    }

    #[test]
    fn tokens_from_one_source_are_equal_and_from_two_sources_are_not() {
        let first = CancelSource::new();
        let second = CancelSource::new();
        assert_eq!(first.token(), first.token().clone());
        assert_ne!(first.token(), second.token());
    }

    #[test]
    fn dropping_the_source_cancels_every_token() {
        let source = CancelSource::new();
        let (first, second) = (source.token(), source.token());
        assert!(!first.is_cancelled());
        drop(source);
        assert!(first.is_cancelled());
        assert!(second.clone().is_cancelled());
    }

    /// Every watch on a token wakes, the ones taken before the cancel by
    /// end of file, and a later one finds it cancelled already.
    #[test]
    fn a_cancel_wakes_every_prompt_waiting_on_the_token() {
        let source = CancelSource::new();
        let token = source.token();
        let first = token.watch().expect("watch").expect("not cancelled");
        let second = token.watch().expect("watch").expect("not cancelled");
        assert!(!woken(&first));

        drop(source);

        assert!(woken(&first));
        assert!(woken(&second));
        assert!(token.watch().expect("watch").is_none());
    }

    /// A token made by `any` is cancelled by whichever of its tokens is
    /// cancelled first, and by that one alone.
    #[test]
    fn any_is_cancelled_by_the_first_of_its_tokens_to_be() {
        for lock_first in [true, false] {
            let (first, second) = (CancelSource::new(), CancelSource::new());
            let any = CancelToken::any(&[first.token(), second.token()]);
            assert!(!any.is_cancelled());

            if lock_first {
                drop(first);
                assert!(any.is_cancelled());
                assert!(!second.token().is_cancelled());
            } else {
                drop(second);
                assert!(any.is_cancelled());
                assert!(!first.token().is_cancelled());
            }
        }
    }

    /// Cancelling a token made by `any` doesn't cancel the tokens it is of.
    #[test]
    fn any_cancels_nothing_it_is_made_of() {
        let source = CancelSource::new();
        let token = source.token();
        let any = CancelToken::any(std::slice::from_ref(&token));
        any.shared.cancel();
        assert!(any.is_cancelled());
        assert!(!token.is_cancelled());
    }

    /// A token made of one that is cancelled already is cancelled at once,
    /// and a prompt that waits on it finds so.
    #[test]
    fn any_of_a_cancelled_token_is_cancelled_at_once() {
        let (live, gone) = (CancelSource::new(), CancelSource::new());
        let tokens = [live.token(), gone.token()];
        drop(gone);

        let any = CancelToken::any(&tokens);

        assert!(any.is_cancelled());
        assert!(any.watch().expect("watch").is_none());
    }

    #[test]
    fn any_of_no_token_is_never_cancelled() {
        let any = CancelToken::any(&[]);
        assert!(!any.is_cancelled());
        assert!(any.watch().expect("watch").is_some());
    }

    /// A prompt waiting on the token made by `any` is woken by a cancel of
    /// any of its tokens, and a cancel wakes every watch on it.
    #[test]
    fn a_cancel_of_one_token_wakes_a_prompt_waiting_on_any() {
        let (first, second) = (CancelSource::new(), CancelSource::new());
        let any = CancelToken::any(&[first.token(), second.token()]);
        let watching = any.watch().expect("watch").expect("not cancelled");
        let again = any.watch().expect("watch").expect("not cancelled");
        assert!(!woken(&watching));

        drop(second);

        assert!(woken(&watching));
        assert!(woken(&again));
        assert!(!first.token().is_cancelled());
    }

    /// The tokens made by `any` nest.
    #[test]
    fn any_of_any_is_cancelled_by_the_innermost() {
        let (first, second, third) = (
            CancelSource::new(),
            CancelSource::new(),
            CancelSource::new(),
        );
        let inner = CancelToken::any(&[first.token(), second.token()]);
        let outer = CancelToken::any(&[inner.clone(), third.token()]);

        drop(second);

        assert!(inner.is_cancelled());
        assert!(outer.is_cancelled());
    }

    /// A token that lives long, as an unlocked database's does, is not left
    /// holding something for each of the requests that were made of it.
    #[test]
    fn many_tokens_made_by_any_do_not_pile_up_on_the_token_they_are_of() {
        let source = CancelSource::new();
        let token = source.token();
        let kept = CancelToken::any(std::slice::from_ref(&token));
        for _ in 0..1000 {
            drop(CancelToken::any(std::slice::from_ref(&token)));
        }

        let linked = source.shared.any.lock().expect("any").len();
        assert!(linked <= 2, "{linked} tokens linked");

        drop(source);
        assert!(kept.is_cancelled(), "the one still held is cancelled");
    }

    /// A cancel and a token made by `any` at the same moment never leave the
    /// new one uncancelled: it is among those the cancel takes, or it finds
    /// the flag set.
    #[test]
    fn a_token_made_while_its_source_drops_is_cancelled() {
        for _ in 0..500 {
            let source = CancelSource::new();
            let token = source.token();
            let any = std::thread::scope(|scope| {
                let making = scope.spawn(|| CancelToken::any(std::slice::from_ref(&token)));
                drop(source);
                making.join().expect("thread")
            });
            assert!(any.is_cancelled());
        }
    }

    /// A token nobody waits on never makes its socket pair.
    #[test]
    fn a_token_nobody_waits_on_opens_nothing() {
        let source = CancelSource::new();
        let _token = source.token();
        let wake = source.shared.wake.lock().expect("wake");
        assert!(matches!(*wake, Wake::Idle));
    }
}
