//! What the OS gives `notify`: [`Backend`], one per OS (`linux.rs`,
//! `macos.rs`), and [`Recorder`], the test one.

use std::fmt;

/// A notification that was posted, as its backend names it: what
/// [`Backend::close`] takes to withdraw it. Opaque outside the backend that
/// made it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Posted(u64);

impl Posted {
    pub(super) fn new(id: u64) -> Posted {
        Posted(id)
    }

    pub(super) fn id(self) -> u64 {
        self.0
    }
}

/// Why a notification wasn't posted: `Display` text for the log, never
/// vault content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostError(pub String);

impl fmt::Display for PostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PostError {}

/// The OS's notifications. Called from the worker thread only, one call at a
/// time, so a call that blocks delays other notifications and nothing else.
///
/// `headline` and `detail` are plain text of one line each, already escaped
/// for display. A backend whose server reads markup escapes that itself.
pub trait Backend: Send + 'static {
    /// Shows one notification: `headline`, and `detail` under it unless it
    /// is empty.
    fn post(&mut self, headline: &str, detail: &str) -> Result<Posted, PostError>;

    /// Takes down the notifications that are still shown: `posted` are the
    /// latest this backend returned and may be fewer than there are. A backend
    /// whose notifications stay until dismissed takes down every one of its
    /// own. One that is gone already is not an error.
    fn close(&mut self, posted: &[Posted]);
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

/// A backend with no OS behind it: records each post, for tests elsewhere in
/// the crate. `slow` makes every call take a while, `failing` makes every
/// post fail.
#[cfg(test)]
pub(crate) struct Recorder {
    shown: ShownHandle,
    delay: std::time::Duration,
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

    /// Every post fails.
    pub(crate) fn failing(mut self) -> Recorder {
        self.failing = true;
        self
    }
}

#[cfg(test)]
impl Backend for Recorder {
    fn post(&mut self, headline: &str, detail: &str) -> Result<Posted, PostError> {
        std::thread::sleep(self.delay);
        if self.failing {
            return Err(PostError("no server".to_string()));
        }
        let mut shown = self.shown.lock().unwrap();
        shown.push(Shown {
            headline: headline.to_string(),
            detail: detail.to_string(),
            withdrawn: false,
        });
        Ok(Posted::new(shown.len() as u64 - 1))
    }

    fn close(&mut self, posted: &[Posted]) {
        std::thread::sleep(self.delay);
        let mut shown = self.shown.lock().unwrap();
        for id in posted {
            if let Some(one) = shown.get_mut(id.id() as usize) {
                one.withdrawn = true;
            }
        }
    }
}
