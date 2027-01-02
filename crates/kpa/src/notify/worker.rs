//! The thread that owns the [`Backend`](super::Backend): it posts what the
//! front ends' threads send, and takes down what is shown when told to.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::backend::{Backend, Verdict};
use super::gate::DetailGate;
use super::limit::{self, Admit, Limiter};
use kpa_core::log;

/// What the worker is told, in order.
pub(super) enum Command {
    Post {
        headline: String,
        detail: String,
        /// When the use was noticed.
        noticed: Instant,
    },
    Withdraw,
    #[cfg(test)]
    Settle(std::sync::mpsc::Sender<()>),
}

pub(super) struct Worker {
    backend: Box<dyn Backend>,
    gate: Arc<DetailGate>,
    limiter: Arc<Mutex<Limiter>>,
    queued: Arc<AtomicUsize>,
    warned: bool,
}

/// Logs the one warning a minute for a use that isn't posted, if `admit` is
/// the one.
pub(super) fn report(admit: Admit) {
    if let Admit::Drop { warn: true } = admit {
        log::warn(format_args!(
            "notifications: not posted: more than {} uses in a minute, or the notification \
             service is not keeping up",
            limit::MAX_PER_MINUTE
        ));
    }
}

impl Worker {
    pub(super) fn new(
        backend: Box<dyn Backend>,
        gate: Arc<DetailGate>,
        limiter: Arc<Mutex<Limiter>>,
        queued: Arc<AtomicUsize>,
    ) -> Worker {
        Worker {
            backend,
            gate,
            limiter,
            queued,
            warned: false,
        }
    }

    /// Serves `incoming` until every sender is gone.
    pub(super) fn run(mut self, incoming: Receiver<Command>) {
        for command in incoming {
            match command {
                Command::Post {
                    headline,
                    detail,
                    noticed,
                } => {
                    self.queued.fetch_sub(1, Ordering::SeqCst);
                    self.post(&headline, &detail, noticed);
                }
                Command::Withdraw => {
                    self.backend.withdraw_all();
                }
                #[cfg(test)]
                Command::Settle(done) => {
                    let _ = done.send(());
                }
            }
        }
    }

    /// Posts one notification. What is decided is decided in `decide`, which
    /// the backend calls as it hands the notification to the OS, after any
    /// wait on it:
    ///
    /// - A notice that has waited a window is dropped, so an old use is not
    ///   shown as news, and the flood cap is applied here, so that what
    ///   reaches the screen is capped however long the OS took.
    /// - The detail is left out unless the gate allows it at that moment, so
    ///   a lock that came during the wait leaves it out too.
    ///
    /// A failure is logged the first time only.
    fn post(&mut self, headline: &str, detail: &str, noticed: Instant) {
        // A use the cap or the clock already refuses costs the server no call.
        // The count is made in `decide`, after the waits.
        {
            let now = Instant::now();
            let mut limiter = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
            if limiter.is_stale(noticed, now) || !limiter.would_admit(now) {
                let admit = limiter.dropped(now);
                drop(limiter);
                report(admit);
                return;
            }
        }
        let mut decide = || {
            let now = Instant::now();
            let mut limiter = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
            let admit = if limiter.is_stale(noticed, now) {
                limiter.dropped(now)
            } else {
                limiter.admit(now)
            };
            drop(limiter);
            report(admit);
            match admit {
                Admit::Post if self.gate.allows_detail() => Verdict::Post {
                    detail: detail.to_string(),
                },
                Admit::Post => Verdict::Post {
                    detail: String::new(),
                },
                Admit::Drop { .. } => Verdict::Skip,
            }
        };
        match self.backend.post(headline, &mut decide) {
            Ok(()) => {}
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
