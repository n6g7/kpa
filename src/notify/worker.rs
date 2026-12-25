//! The thread that owns the [`Backend`](super::Backend): it posts what the
//! front ends' threads send, and takes down what is shown when told to.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;

use super::backend::{Backend, Posted};
use crate::display_session::DisplayHandle;
use crate::log;

/// How many posted notifications are remembered for a withdrawal. Servers
/// drop old ones themselves; a backend whose notifications stay until
/// dismissed takes down all of its own, not only these.
const MAX_REMEMBERED: usize = 64;

/// What the worker is told, in order.
pub(super) enum Command {
    Post {
        headline: String,
        detail: String,
    },
    Withdraw,
    #[cfg(test)]
    Settle(std::sync::mpsc::Sender<()>),
}

pub(super) struct Worker {
    backend: Box<dyn Backend>,
    display: DisplayHandle,
    queued: Arc<AtomicUsize>,
    shown: VecDeque<Posted>,
    warned: bool,
}

impl Worker {
    pub(super) fn new(
        backend: Box<dyn Backend>,
        display: DisplayHandle,
        queued: Arc<AtomicUsize>,
    ) -> Worker {
        Worker {
            backend,
            display,
            queued,
            shown: VecDeque::new(),
            warned: false,
        }
    }

    /// Serves `incoming` until every sender is gone.
    pub(super) fn run(mut self, incoming: Receiver<Command>) {
        for command in incoming {
            match command {
                Command::Post { headline, detail } => {
                    self.queued.fetch_sub(1, Ordering::SeqCst);
                    self.post(&headline, &detail);
                }
                Command::Withdraw => {
                    let shown: Vec<Posted> = self.shown.drain(..).collect();
                    self.backend.close(&shown);
                }
                #[cfg(test)]
                Command::Settle(done) => {
                    let _ = done.send(());
                }
            }
        }
    }

    /// Posts one notification. The screen is read again here, though the
    /// notice read it at the moment of use: a lock that came while the post
    /// waited its turn leaves the detail out too.
    /// A failure is logged the first time only.
    fn post(&mut self, headline: &str, detail: &str) {
        let detail = if !self.display.get().is_unlocked() {
            ""
        } else {
            detail
        };
        match self.backend.post(headline, detail) {
            Ok(posted) => {
                self.shown.push_back(posted);
                if self.shown.len() > MAX_REMEMBERED {
                    self.shown.pop_front();
                }
            }
            Err(err) if !self.warned => {
                self.warned = true;
                log::warn(format_args!(
                    "notifications: not posted ({err}); kpa keeps serving and says no more of it"
                ));
            }
            Err(err) => log::debug(format_args!("notifications: not posted ({err})")),
        }
    }
}
