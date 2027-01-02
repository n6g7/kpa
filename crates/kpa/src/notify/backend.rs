//! What the OS gives `notify`: [`Backend`], one per OS (`linux.rs`,
//! `macos.rs`), and [`Recorder`], the test one.

use std::fmt;

/// Why a notification wasn't posted: `Display` text for the log, never
/// database content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostError(pub String);

impl fmt::Display for PostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PostError {}

/// What the worker decides about one post at the last moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Post nothing: the flood cap is reached, or the notice is stale.
    Skip,
    /// Post the headline, and `detail` under it unless it is empty. The detail
    /// is empty where none may be shown now.
    Post { detail: String },
}

/// The worker's last word on one post: a backend calls it once, as it hands
/// the notification to the OS, after every wait on the OS (a server that is
/// slow to answer, a permission question).
pub type Decide<'a> = &'a mut dyn FnMut() -> Verdict;

/// The OS's notifications. Called from the worker thread only, one call at a
/// time, so a call that blocks delays other notifications and nothing else.
///
/// `headline` and the detail `decide` gives are plain text of one line each,
/// already escaped for display. A backend whose server reads markup escapes
/// that itself.
pub trait Backend: Send + 'static {
    /// Shows one notification: `headline`, and the detail under it unless it
    /// is empty. The detail, and whether to post at all, are not known until
    /// `decide` is called, so the backend calls it once, as late as it can:
    /// nothing a lock can change in the meantime reaches the screen. A
    /// backend that fails before it calls `decide` never calls it, and has
    /// posted nothing.
    fn post(&mut self, headline: &str, decide: Decide<'_>) -> Result<(), PostError>;

    /// Takes down every notification of kpa's that is still shown, however
    /// long ago it was posted. One that is gone already is not an error. A
    /// backend whose notifications stay until dismissed has the center take
    /// them all, an earlier run's too; one whose server expires them itself
    /// closes the ones it has kept the names of, a bounded number.
    fn withdraw_all(&mut self);
}

/// What a [`Recorder`] was asked to show.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shown {
    pub(crate) headline: String,
    pub(crate) detail: String,
    pub(crate) withdrawn: bool,
}

/// What a [`Recorder`] recorded, shared with the test.
#[cfg(test)]
pub(crate) type ShownHandle = std::sync::Arc<std::sync::Mutex<Vec<Shown>>>;

/// Holds a [`Recorder`]'s posts until it is opened, the way a notification
/// server that doesn't answer holds `Notify` or a Mac's permission question
/// holds a post.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct Latch {
    state: std::sync::Arc<(std::sync::Mutex<LatchState>, std::sync::Condvar)>,
}

#[cfg(test)]
#[derive(Default)]
struct LatchState {
    open: bool,
    waiting: usize,
}

#[cfg(test)]
impl Latch {
    /// Lets every post through, the ones waiting and later ones.
    pub(crate) fn open(&self) {
        self.state.0.lock().unwrap().open = true;
        self.state.1.notify_all();
    }

    /// Blocks until a post is waiting at the latch.
    pub(crate) fn until_a_post_waits(&self) {
        let mut state = self.state.0.lock().unwrap();
        while state.waiting == 0 {
            state = self.state.1.wait(state).unwrap();
        }
    }

    fn wait(&self) {
        let mut state = self.state.0.lock().unwrap();
        state.waiting += 1;
        self.state.1.notify_all();
        while !state.open {
            state = self.state.1.wait(state).unwrap();
        }
        state.waiting -= 1;
    }
}

/// A backend with no OS behind it: records each post, for tests elsewhere in
/// the crate. `slow` makes every call take a while, `held` makes every post
/// wait for a [`Latch`] before it asks for its detail, `failing` makes every
/// post fail.
#[cfg(test)]
pub(crate) struct Recorder {
    shown: ShownHandle,
    delay: std::time::Duration,
    held: Option<Latch>,
    failing: bool,
}

#[cfg(test)]
impl Recorder {
    /// The backend, and a second handle to what it was asked to show.
    pub(crate) fn new() -> (Recorder, ShownHandle) {
        let shown = ShownHandle::default();
        (
            Recorder {
                shown: shown.clone(),
                delay: std::time::Duration::ZERO,
                held: None,
                failing: false,
            },
            shown,
        )
    }

    /// Every call takes `delay`.
    pub(crate) fn slow(mut self, delay: std::time::Duration) -> Recorder {
        self.delay = delay;
        self
    }

    /// Every post waits for `latch` before it asks for its detail.
    pub(crate) fn held(mut self, latch: &Latch) -> Recorder {
        self.held = Some(latch.clone());
        self
    }

    /// Every post fails.
    pub(crate) fn failing(mut self) -> Recorder {
        self.failing = true;
        self
    }
}

#[cfg(test)]
impl Backend for Recorder {
    fn post(&mut self, headline: &str, decide: Decide<'_>) -> Result<(), PostError> {
        std::thread::sleep(self.delay);
        if self.failing {
            return Err(PostError("no server".to_string()));
        }
        if let Some(latch) = &self.held {
            latch.wait();
        }
        let Verdict::Post { detail } = decide() else {
            return Ok(());
        };
        self.shown.lock().unwrap().push(Shown {
            headline: headline.to_string(),
            detail,
            withdrawn: false,
        });
        Ok(())
    }

    fn withdraw_all(&mut self) {
        std::thread::sleep(self.delay);
        for one in self.shown.lock().unwrap().iter_mut() {
            one.withdrawn = true;
        }
    }
}
