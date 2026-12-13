//! macOS: no status item is drawn, so there is nothing to refresh. The tray
//! only keeps its end of the channel, so the observer that tells it of a
//! change has someone to tell.

use std::sync::mpsc::Receiver;

use super::{Controls, refresh_when_told};

/// Waits for the databases to change, for the daemon's life, on the calling
/// thread, with no item to refresh.
pub(super) fn run(_controls: Controls, wake: Receiver<()>) {
    refresh_when_told(&wake, || true);
}
