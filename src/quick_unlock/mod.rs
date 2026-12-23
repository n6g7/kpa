//! Quick unlock: after the master password has unlocked a database, a later
//! unlock of it within a TTL can be answered with a fingerprint instead
//! (`docs/design.md` § Unlocking, `docs/threat-model.md` G-18).
//!
//! The daemon keeps the password beyond that unlock only as a ciphertext
//! sealed to a key that opens for the user's fingerprint alone, one key for
//! each database that sets `quick_unlock_ttl`. The key is the OS's, made
//! for the purpose and never stored (`macos.rs`: a Secure Enclave key,
//! opened through LocalAuthentication); nothing is written to disk, so
//! nothing survives the process. Material comes from one place: a successful
//! unlock with a typed master password, in this process ([`remember`]).
//!
//! - [`QuickUnlock`]: what the front ends that unlock call: [`recall`] before
//!   they ask the password prompt, [`remember`] after a typed password
//!   unlocked, [`forget`] on an explicit lock or a user switch.
//! - `policy`: what is decided, as pure functions: the TTL, the cooldown
//!   after a cancel, the strikes.
//! - The OS's side is [`Enclave`] and [`Sealed`]: `macos.rs` has one, and
//!   `linux.rs` has none, so the setting is refused there.
//!
//! [`recall`]: QuickUnlock::recall
//! [`remember`]: QuickUnlock::remember
//! [`forget`]: QuickUnlock::forget

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;
mod policy;
#[cfg(test)]
pub(crate) mod testing;

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use self::policy::{Record, Skip, Then, Verdict};
use crate::cancel::CancelToken;
use crate::clock::Moment;
use crate::log;
use crate::prompt::{Declined, PromptOutcome, PromptQueue, sanitize_message};

/// Whether this OS has a quick unlock. `quick_unlock_ttl` is a setting only
/// where it does.
pub const SUPPORTED: bool = imp::SUPPORTED;

/// The OS's way to seal a password to the user's fingerprint.
trait Enclave: Send + Sync {
    /// Seals `password` to a new key. Needs no fingerprint.
    fn seal(&self, password: &Zeroizing<String>) -> io::Result<Box<dyn Sealed>>;
}

/// A sealed password: opaque, with no way to read it but [`Sealed::open`].
trait Sealed: Send {
    /// Shows the sheet for `reason` and waits for it. It ends as
    /// [`Verdict::TimedOut`] at `until` (`None`: never) and as
    /// [`Verdict::Interrupted`] once `cancel` is cancelled, with the sheet
    /// gone. On a match, it seals the password again, to a new key, before
    /// it returns, so that one fingerprint opens one recall.
    fn open(
        &mut self,
        reason: &str,
        until: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<Opened>;
}

/// How a recall ended. Only an OS's own sealed password makes one, so where
/// there is none, as on Linux, tests alone build them.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct Opened {
    verdict: Verdict,
    /// The password, for [`Verdict::Opened`] alone.
    password: Option<Zeroizing<String>>,
    /// Whether the sealed password can be opened again: not after the sheet
    /// was ended from outside, which ends its key too.
    usable: bool,
}

/// What a database's quick unlock is now, for `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// No fingerprint is offered: the database has no TTL, nothing sealed,
    /// the TTL has run out, or the user just cancelled the sheet.
    Off,
    /// A fingerprint is offered for another `expires_in`.
    Ready { expires_in: Duration },
}

/// One database that sets a TTL.
struct Slot {
    ttl: Duration,
    /// Moves on every change of what is held, so that a recall that was out
    /// when a [`QuickUnlock::forget`] or a [`QuickUnlock::remember`] came
    /// doesn't put its material back.
    generation: u64,
    held: Option<Held>,
}

struct Held {
    record: Record,
    /// `None` while a recall has it out.
    sealed: Option<Box<dyn Sealed>>,
}

/// How [`QuickUnlock::unlock`] ended.
#[derive(Debug)]
pub enum Unlock<F> {
    /// A password was had and the front end's `finish` ran: its result.
    Finished(Result<(), F>),
    /// The prompt, or the sheet, ended without a password.
    Declined(Declined),
    /// The prompt could not be shown.
    PromptFailed(io::Error),
    /// The vault rejected a recalled password, which is discarded: the front
    /// end runs the unlock again with no fingerprint offered, so the password
    /// prompt asks.
    TypeAgain,
}

/// The sealed passwords of the databases that set a TTL, and how a fingerprint
/// opens them.
pub struct QuickUnlock {
    /// `None` where there is no way to seal.
    enclave: Option<Box<dyn Enclave>>,
    queue: Arc<PromptQueue>,
    /// How long the sheet may stay up from the moment its turn comes.
    timeout: Duration,
    slots: Mutex<HashMap<String, Slot>>,
}

impl QuickUnlock {
    /// The quick unlock of the databases that have a TTL (`ttls`: a database's
    /// name and its TTL), whose sheet takes its turn in `queue` and stays up
    /// for `timeout` at most. With no TTL, or on an OS with no quick unlock,
    /// it offers nothing.
    pub fn new(
        ttls: impl IntoIterator<Item = (String, Duration)>,
        queue: Arc<PromptQueue>,
        timeout: Duration,
    ) -> QuickUnlock {
        QuickUnlock::with_enclave(imp::system(), ttls, queue, timeout)
    }

    fn with_enclave(
        enclave: Option<Box<dyn Enclave>>,
        ttls: impl IntoIterator<Item = (String, Duration)>,
        queue: Arc<PromptQueue>,
        timeout: Duration,
    ) -> QuickUnlock {
        let slots = if enclave.is_some() {
            ttls.into_iter()
                .map(|(name, ttl)| {
                    let slot = Slot {
                        ttl,
                        generation: 0,
                        held: None,
                    };
                    (name, slot)
                })
                .collect()
        } else {
            HashMap::new()
        };
        QuickUnlock {
            enclave,
            queue,
            timeout,
            slots: Mutex::new(slots),
        }
    }

    fn slots(&self) -> MutexGuard<'_, HashMap<String, Slot>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Seals `password`, which has just unlocked `db`, for `db`'s TTL, in
    /// place of what was sealed before. It does nothing for a database with
    /// no TTL, for an empty password (a keyfile-only database), and when
    /// `unlock` is cancelled: a lock that came after the unlock has forgotten
    /// already, and mustn't be undone.
    ///
    /// `unlock` is the token of the unlock `password` finished.
    pub fn remember(&self, db: &str, password: &Zeroizing<String>, unlock: &CancelToken) {
        let Some(enclave) = &self.enclave else { return };
        if password.is_empty() || !self.slots().contains_key(db) {
            return;
        }
        let sealed = match enclave.seal(password) {
            Ok(sealed) => sealed,
            Err(err) => {
                log::warn(format_args!("quick unlock of {db:?} not set up: {err}"));
                return;
            }
        };
        let mut slots = self.slots();
        let Some(slot) = slots.get_mut(db) else {
            return;
        };
        // Read under the lock `forget` takes: a lock cancels the token before
        // it forgets, so either this sees the cancel, or the forget comes
        // after the install.
        if unlock.is_cancelled() {
            return;
        }
        slot.generation = slot.generation.wrapping_add(1);
        slot.held = Some(Held {
            record: Record::new(Moment::now()),
            sealed: Some(sealed),
        });
    }

    /// Asks for a fingerprint to unlock `db`, in the prompt queue's turn, if
    /// one is offered: `db` has material within its TTL and no cooldown from
    /// a cancel. The caller decides the sheet may be shown (the request is
    /// on the desktop, the display session is unlocked and it doesn't prefer
    /// a terminal). `reason` is what the sheet says after `"kpa" wants to`.
    ///
    /// - `Some(Answer(password))`: the fingerprint matched, and the caller
    ///   unlocks with `password`. It tells [`QuickUnlock::forget`] if the
    ///   database rejects it.
    /// - `Some(Interrupted)` and `Some(TimedOut)`: `cancel` was cancelled or
    ///   the sheet was left unanswered, as for any prompt.
    /// - `None`: nothing was offered, or the user cancelled or failed it:
    ///   the caller asks the password prompt.
    ///
    /// `cancel` is the unlock's token, so that a lock of `db` ends the sheet.
    pub fn recall(
        &self,
        db: &str,
        reason: &str,
        cancel: &CancelToken,
    ) -> Option<PromptOutcome<Zeroizing<String>>> {
        let (mut sealed, mut record, generation) = self.check_out(db)?;
        let reason = sanitize_message(reason);
        let shown = self.queue.in_turn(cancel, || {
            let until = Instant::now().checked_add(self.timeout);
            sealed.open(&reason, until, cancel)
        });
        let opened = match shown {
            Ok(Some(opened)) => opened,
            // A lock came before the sheet's turn: it was never shown.
            Ok(None) => {
                self.check_in(db, generation, record, Some(sealed));
                return Some(PromptOutcome::Interrupted);
            }
            Err(err) => {
                log::warn(format_args!("quick unlock of {db:?} failed: {err}"));
                self.check_in(db, generation, record, None);
                return None;
            }
        };
        let ruling = policy::rule(&mut record, opened.verdict, Moment::now());
        let keep = ruling.keep && opened.usable;
        self.check_in(db, generation, record, keep.then_some(sealed));
        match (ruling.then, opened.password) {
            (Then::Unlock, Some(password)) => Some(PromptOutcome::Answer(password)),
            (Then::Interrupted, _) => Some(PromptOutcome::Interrupted),
            (Then::TimedOut, _) => Some(PromptOutcome::TimedOut),
            (Then::Prompt | Then::Unlock, _) => None,
        }
    }

    /// The steps the four front ends that unlock share, once each has its
    /// claim on the database and has passed its gate: the password, from a
    /// fingerprint where `offer` is set and one is offered
    /// ([`QuickUnlock::recall`]), else from `prompt`, which asks the password
    /// prompt; then `finish`, with that password, or none for an empty answer
    /// (the way to a keyfile-only database); then what the result means for
    /// the sealed password. A typed password that unlocked is sealed. A
    /// recalled one that `is_wrong_password` says the vault rejected is
    /// discarded, and [`Unlock::TypeAgain`] is the answer.
    ///
    /// Driving `databases` stays the front end's: `finish` is its closure,
    /// which calls `Unlocking::finish`, and `F` its own failure. `offer` is its
    /// gate: the request is asked on screen, and this is not the second try
    /// after a rejected recalled password. `unlock` is the unlock's token. The
    /// password lives inside this call alone.
    // What a front end hands in, one argument each: a struct of them would only
    // name the list.
    #[allow(clippy::too_many_arguments)]
    pub fn unlock<F>(
        &self,
        db: &str,
        reason: &str,
        unlock: &CancelToken,
        offer: bool,
        prompt: impl FnOnce() -> io::Result<PromptOutcome<Zeroizing<String>>>,
        finish: impl FnOnce(Option<&Zeroizing<String>>) -> Result<(), F>,
        is_wrong_password: impl FnOnce(&F) -> bool,
    ) -> Unlock<F> {
        let recalled = offer.then(|| self.recall(db, reason, unlock)).flatten();
        let was_recalled = recalled.is_some();
        let outcome = match recalled {
            Some(outcome) => Ok(outcome),
            None => prompt(),
        };
        let password = match outcome.map(PromptOutcome::answered) {
            Ok(Ok(password)) => password,
            Ok(Err(declined)) => return Unlock::Declined(declined),
            Err(err) => return Unlock::PromptFailed(err),
        };
        let finished = finish(Some(&password).filter(|password| !password.is_empty()));
        match &finished {
            Ok(()) if !was_recalled => self.remember(db, &password, unlock),
            Err(failure) if was_recalled && is_wrong_password(failure) => {
                self.forget(db);
                return Unlock::TypeAgain;
            }
            _ => {}
        }
        Unlock::Finished(finished)
    }

    /// Takes `db`'s sealed password out for a recall, if a fingerprint is
    /// offered for it.
    fn check_out(&self, db: &str) -> Option<(Box<dyn Sealed>, Record, u64)> {
        let mut slots = self.slots();
        let slot = slots.get_mut(db)?;
        let held = slot.held.as_ref().map(|held| &held.record);
        match policy::offer(held, Moment::now(), slot.ttl) {
            Ok(()) => {}
            Err(Skip::Expired) => {
                slot.held = None;
                slot.generation = slot.generation.wrapping_add(1);
                return None;
            }
            Err(Skip::NoMaterial | Skip::Cooling) => return None,
        }
        let held = slot.held.as_mut()?;
        // Another recall has it out already.
        let sealed = held.sealed.take()?;
        Some((sealed, held.record, slot.generation))
    }

    /// Puts a recall's material back as it left (`kept`), or drops it
    /// (`None`), unless the slot changed meanwhile.
    fn check_in(&self, db: &str, generation: u64, record: Record, kept: Option<Box<dyn Sealed>>) {
        let mut slots = self.slots();
        let Some(slot) = slots.get_mut(db) else {
            return;
        };
        if slot.generation != generation {
            return;
        }
        match kept {
            Some(sealed) => {
                slot.held = Some(Held {
                    record,
                    sealed: Some(sealed),
                });
            }
            None => {
                slot.held = None;
                slot.generation = slot.generation.wrapping_add(1);
            }
        }
    }

    /// Discards `db`'s sealed password: an explicit lock, a user switch, or a
    /// recalled password the database rejected. It beats a recall that is
    /// out.
    pub fn forget(&self, db: &str) {
        if let Some(slot) = self.slots().get_mut(db) {
            slot.held = None;
            slot.generation = slot.generation.wrapping_add(1);
        }
    }

    /// Discards every sealed password.
    pub fn forget_all(&self) {
        for slot in self.slots().values_mut() {
            slot.held = None;
            slot.generation = slot.generation.wrapping_add(1);
        }
    }

    /// Whether a fingerprint would be offered for `db` now, and until when.
    pub fn state(&self, db: &str) -> State {
        let mut slots = self.slots();
        let Some(slot) = slots.get_mut(db) else {
            return State::Off;
        };
        let now = Moment::now();
        let held = slot.held.as_ref().map(|held| &held.record);
        match (policy::offer(held, now, slot.ttl), held) {
            (Ok(()), Some(record)) => State::Ready {
                expires_in: record.remaining(now, slot.ttl),
            },
            (Err(Skip::Expired), _) => {
                slot.held = None;
                slot.generation = slot.generation.wrapping_add(1);
                State::Off
            }
            _ => State::Off,
        }
    }
}

#[cfg(test)]
impl QuickUnlock {
    /// A quick unlock that offers nothing.
    pub(crate) fn off() -> QuickUnlock {
        QuickUnlock::with_enclave(
            None,
            [],
            Arc::new(PromptQueue::new()),
            Duration::from_secs(60),
        )
    }
}

#[cfg(test)]
mod tests;
