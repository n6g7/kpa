//! macOS: no display session is read, so nothing on the screen or the power
//! state locks anything. The idle timer, an explicit lock and a changed file
//! still do. The daemon runs as a Linux one does with no display session
//! (`docs/headless.md` § 7): no database is ever on the desktop, no prompt
//! goes on screen and no copy lands.

use std::sync::mpsc::Sender;

use super::Event;

/// Where the lock triggers are: the system's, which has none to watch.
#[derive(Debug, Clone)]
pub enum Bus {
    System,
}

/// Holds nothing: no sleep is delayed.
#[derive(Debug, Clone)]
pub struct Inhibitor;

impl Inhibitor {
    /// Asks to hold sleep or to let it go. Nothing delays a sleep here.
    pub fn hold(&self, _held: bool) {}
}

/// Starts nothing: no watcher sends an event, so `events` is not kept.
pub fn start(Bus::System: Bus, _events: Sender<Event>) -> Inhibitor {
    Inhibitor
}
