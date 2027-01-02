//! The clipboard (`docs/design.md` § Clipboard).
//!
//! - [`Backend`] is the primitive a real clipboard gives us: the ability to
//!   start serving a secret as an [`Offer`]. [`system_backend`] is the
//!   OS's own: kpa's own Wayland client on Linux (`wayland`), the general
//!   pasteboard on macOS (`macos`).
//!   `RecordingBackend` is the test one, whose offers have no clipboard
//!   behind them at all. Nothing here decides *when* to stop serving.
//! - [`Offer`] (`offer.rs`) is one secret being served: live until
//!   [`Offer::end`] or until something else takes the clipboard. Each backend
//!   makes its own.
//!
//! **A lock stops the serving itself.** Every offer is started with the
//! [`CancelToken`] of the unlock its secret came from, and checks it before
//! answering each paste. A lock cancels the token before it returns, so a
//! paste asked after a lock gets nothing, even while the offer is still
//! being handed to the compositor and nobody has had the chance to
//! [`Offer::end`] it yet. A paste whose answer had already begun when the
//! lock landed may finish: the lock doesn't wait for the offer's thread.
//!
//! **Why `clipboard_timeout` isn't enforced inside this module.** Driving a
//! timeout needs a sleep somewhere, and a backend that slept would make
//! every test either wait out a real timeout or inject a fake clock.
//! `control::CopyState` spawns a thread that sleeps and then ends the offer
//! (the same shape as `auto_lock`'s idle tick), and tests end an offer at
//! once; not needing a clock at all is simpler than either.
//!
//! **Ending an offer never touches anyone else's clipboard.** Once
//! something else takes the clipboard, the compositor cancels kpa's data
//! source and [`Offer::is_live`] turns false on its own, so ending it does
//! nothing. And when kpa does end a live offer, it destroys only its own
//! data source: the compositor clears the selection only if that source
//! still holds it. So a copy landing between `is_live` and `end` survives.

#[cfg(target_os = "macos")]
mod macos;
mod offer;
#[cfg(target_os = "linux")]
mod wayland;

use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::display_session::DisplaySession;
use kpa_core::cancel::CancelToken;

#[cfg(target_os = "macos")]
use macos as system;
#[cfg(target_os = "linux")]
use wayland as system;

pub use offer::Offer;

/// What went wrong handing a secret to the clipboard backend. `Display`
/// text only, and never the secret itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardError(pub String);

impl std::fmt::Display for ClipboardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ClipboardError {}

/// A clipboard able to start serving one offer at a time. A new offer
/// supersedes the one before it, which turns that one's
/// [`Offer::is_live`] false.
pub trait Backend: Send + Sync {
    /// Starts serving `secret` as the clipboard content of the display
    /// session `display_session`, with the password-manager hint
    /// alongside it. Blocks only long enough to know whether the backend
    /// accepted the offer — the actual serving runs on a thread of the
    /// backend's own.
    ///
    /// `unlock` is the unlock `secret` was read from. Once it is cancelled
    /// the offer answers no paste asked after that with the secret, whether
    /// or not the offer has been handed back yet. A paste whose answer had
    /// already begun may finish.
    fn start(
        &self,
        secret: Zeroizing<String>,
        display_session: &DisplaySession,
        unlock: &CancelToken,
    ) -> Result<Arc<Offer>, ClipboardError>;
}

/// The OS's own clipboard: on Linux, kpa's own Wayland client, in-process,
/// per `docs/design.md` § Clipboard — never `wl-copy` the binary. It speaks
/// `ext-data-control`/`wlr-data-control`, so it can own a clipboard offer
/// without ever holding keyboard focus, which a daemon never has.
#[cfg(target_os = "linux")]
pub fn system_backend() -> Option<Box<dyn Backend>> {
    Some(system::backend())
}

/// The OS's own clipboard: on macOS, the general pasteboard, written from the
/// main thread (`macos/`). A copy only reaches it for a requester on the
/// desktop, where the daemon runs that thread's event loop.
#[cfg(target_os = "macos")]
pub fn system_backend() -> Option<Box<dyn Backend>> {
    Some(system::backend())
}

/// The OS's own clipboard: none is built for this OS yet, so no copy lands.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn system_backend() -> Option<Box<dyn Backend>> {
    None
}

/// Every offer a test backend has started, oldest first.
#[cfg(test)]
pub(crate) type OfferHandles = Arc<Mutex<Vec<Arc<Offer>>>>;

/// A backend with no clipboard behind it, for tests elsewhere in the crate.
/// Every offer is a detached [`Offer`], live until `end` — enough for
/// `control`'s tests to check both that `copy` reaches the clipboard with the
/// right secret, and that a `lock` actually ends an outstanding offer rather
/// than leaving it served.
///
/// `new_tracking` hands back second, shared handles to what was offered: the
/// backend itself ends up owned by whoever it is given to, so a test needs
/// them to see what it recorded.
#[cfg(test)]
pub(crate) struct RecordingBackend {
    offered: Arc<Mutex<Vec<String>>>,
    offers: OfferHandles,
}

#[cfg(test)]
impl RecordingBackend {
    /// A backend, with a handle to what it was offered and to every offer this
    /// backend has started (oldest first), so a test can check `is_live`
    /// on a specific one after some later action (e.g. a `lock`) that
    /// should have ended it.
    pub(crate) fn new_tracking() -> (RecordingBackend, Arc<Mutex<Vec<String>>>, OfferHandles) {
        let offered = Arc::new(Mutex::new(Vec::new()));
        let offers = Arc::new(Mutex::new(Vec::new()));
        (
            RecordingBackend {
                offered: Arc::clone(&offered),
                offers: Arc::clone(&offers),
            },
            offered,
            offers,
        )
    }
}

#[cfg(test)]
impl Backend for RecordingBackend {
    fn start(
        &self,
        secret: Zeroizing<String>,
        _display_session: &DisplaySession,
        _unlock: &CancelToken,
    ) -> Result<Arc<Offer>, ClipboardError> {
        self.offered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(secret.to_string());
        let offer = Arc::new(Offer::detached());
        self.offers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::clone(&offer));
        Ok(offer)
    }
}
