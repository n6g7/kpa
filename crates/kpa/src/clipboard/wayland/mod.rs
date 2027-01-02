//! kpa's own Wayland clipboard client (`docs/design.md` § Clipboard).
//!
//! - [`compositor`] finds the compositor to copy to and checks it before
//!   any secret reaches it.
//! - [`data_control`] covers the two clipboard protocols a compositor may
//!   offer a client without a window.
//! - [`copy`] offers one secret on every seat and serves pastes of it.

mod compositor;
mod copy;
mod data_control;
#[cfg(test)]
mod fake;

use std::sync::Arc;

use zeroize::Zeroizing;

use super::{Backend, ClipboardError, Offer};
use crate::display_session::DisplaySession;
use kpa_core::cancel::CancelToken;

use compositor::connect;
use copy::offer;

/// The Wayland clipboard, as the OS's own.
pub fn backend() -> Box<dyn Backend> {
    Box::new(WaylandBackend)
}

/// kpa's own Wayland client behind [`Backend`].
struct WaylandBackend;

impl Backend for WaylandBackend {
    fn start(
        &self,
        secret: Zeroizing<String>,
        display_session: &DisplaySession,
        unlock: &CancelToken,
    ) -> Result<Arc<Offer>, ClipboardError> {
        let failed = |err: Error| ClipboardError(err.0);
        let stream = connect(display_session).map_err(failed)?;
        let offer = offer(stream, secret, unlock.clone()).map_err(failed)?;
        Ok(Arc::new(offer))
    }
}

/// What went wrong reaching or using the compositor. Never carries a
/// secret: none is in scope where one of these is built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Error(pub String);
