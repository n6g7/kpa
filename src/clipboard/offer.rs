//! [`Offer`]: the handle a clipboard backend gives for the one secret it is
//! serving.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// One secret being served: live until [`Offer::end`] or until something
/// else takes the clipboard. Each backend makes its own, from a flag it
/// clears when the secret is no longer on the clipboard and the way it stops
/// serving.
pub struct Offer {
    live: Arc<AtomicBool>,
    stop: Box<dyn Fn() + Send + Sync>,
}

impl Offer {
    /// An offer that is live while `live` is set, and that `stop` ends: it
    /// stops serving and returns once the clipboard no longer holds the
    /// secret, or when the backend gives up waiting for that. A backend that
    /// can't finish at once leaves the offer live and finishes by itself
    /// later; ending it again is allowed and does the same. `stop` only
    /// runs for an offer that is live, and it touches only the secret kpa
    /// offered, never what someone else has copied since.
    pub fn new(live: Arc<AtomicBool>, stop: impl Fn() + Send + Sync + 'static) -> Offer {
        Offer {
            live,
            stop: Box::new(stop),
        }
    }

    /// Whether this offer still holds the clipboard.
    pub fn is_live(&self) -> bool {
        self.live.load(Ordering::SeqCst)
    }

    /// Stops serving. Does nothing to an offer that isn't live: it ended
    /// already, or something else took the clipboard and the backend
    /// dropped it. Ending an offer never clears a clipboard someone else
    /// now holds.
    pub fn end(&self) {
        if !self.is_live() {
            return;
        }
        (self.stop)();
    }
}

#[cfg(test)]
impl Offer {
    /// An offer with no clipboard behind it, for tests: live until `end`.
    pub fn detached() -> Offer {
        let live = Arc::new(AtomicBool::new(true));
        let cleared = Arc::clone(&live);
        Offer::new(live, move || cleared.store(false, Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn an_offer_is_live_until_it_is_ended_and_ending_it_again_does_nothing() {
        let offer = Offer::detached();
        assert!(offer.is_live());

        offer.end();
        assert!(!offer.is_live());
        offer.end();
        assert!(!offer.is_live());
    }

    #[test]
    fn ending_an_offer_that_is_not_live_does_not_stop_anything() {
        let live = Arc::new(AtomicBool::new(false));
        let stops = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&stops);
        let offer = Offer::new(live, move || {
            counted.fetch_add(1, Ordering::SeqCst);
        });

        offer.end();

        assert_eq!(stops.load(Ordering::SeqCst), 0);
    }
}
