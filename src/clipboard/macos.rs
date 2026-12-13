//! macOS: no clipboard is served. No display session exists, so no requester
//! is on the desktop and `copy` is refused before a backend is asked; this
//! backend refuses too, in case it is.

use std::sync::Arc;

use zeroize::Zeroizing;

use super::{Backend, ClipboardError, Offer};
use crate::cancel::CancelToken;
use crate::display_session::DisplaySession;

/// The OS's clipboard: none.
pub fn backend() -> Box<dyn Backend> {
    Box::new(NoClipboard)
}

/// A backend that serves nothing.
struct NoClipboard;

impl Backend for NoClipboard {
    fn start(
        &self,
        _secret: Zeroizing<String>,
        _display_session: &DisplaySession,
        _unlock: &CancelToken,
    ) -> Result<Arc<Offer>, ClipboardError> {
        Err(ClipboardError(
            "this system has no clipboard kpa serves".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_offered() {
        let unlock = crate::cancel::CancelSource::new();
        let offer = backend().start(
            Zeroizing::new("hunter2".to_string()),
            &DisplaySession::None,
            &unlock.token(),
        );
        assert!(offer.is_err());
    }
}
