//! The password cache: what lets a later unlock of a database be answered with
//! a fingerprint, the OS's way of holding a password for a while
//! (`docs/design.md` § Unlocking, `docs/threat-model.md` G-18). The feature is
//! called quick unlock, after its `quick_unlock_ttl` setting.
//!
//! The daemon keeps the master password beyond one unlock only as a
//! ciphertext sealed to a key that opens for the user's fingerprint alone, one
//! key for each database that sets the TTL. The key is the OS's, made for the
//! purpose and never stored (`macos.rs`: a Secure Enclave key, opened through
//! LocalAuthentication); nothing is written to disk, so nothing survives the
//! process. Material comes from one place: a successful unlock with a typed
//! master password, in this process ([`remember`]).
//!
//! This subsystem seals, recalls and forgets a password per database, and
//! knows nothing of prompts' answers or of unlocking a database: that is
//! `password_unlock`'s and the front ends'.
//!
//! - [`PasswordCache`]: [`recall`] a password with a fingerprint,
//!   [`remember`] one a typed password unlocked with, [`forget`] a
//!   password the database rejected, and [`on_lock`] for a lock, which
//!   forgets when its cause says to.
//! - `policy`: what is decided, as pure functions: the TTL, the cooldown
//!   after a cancel, the strikes.
//! - The OS's side is [`Enclave`] and [`Sealed`]: `macos.rs` has one, and
//!   `linux.rs` has none, so the setting is refused there.
//!
//! [`recall`]: PasswordCache::recall
//! [`remember`]: PasswordCache::remember
//! [`forget`]: PasswordCache::forget
//! [`on_lock`]: PasswordCache::on_lock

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
use crate::lock_cause::LockCause;
use crate::log;
use crate::prompt::{PromptQueue, sanitize_message};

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

/// One database that sets a TTL.
struct Slot {
    ttl: Duration,
    /// Moves on every change of what is held, so that a recall that was out
    /// when a [`PasswordCache::forget`] or a [`PasswordCache::remember`] came
    /// doesn't put its material back.
    generation: u64,
    held: Option<Held>,
}

impl Slot {
    /// Drops what is held, and moves [`Slot::generation`] so that a recall that
    /// is out can't put it back.
    fn discard(&mut self) {
        self.held = None;
        self.generation = self.generation.wrapping_add(1);
    }
}

struct Held {
    record: Record,
    /// `None` while a recall has it out.
    sealed: Option<Box<dyn Sealed>>,
}

/// What a fingerprint brought, when a recall was offered. It has no `Debug`:
/// it can hold the password.
pub enum Recalled {
    /// The fingerprint matched: the password. The caller unlocks with it, and
    /// tells [`PasswordCache::forget`] if the database rejects it.
    Password(Zeroizing<String>),
    /// No password came, and the caller asks the user to type it: nothing is
    /// sealed for the database, or its TTL has run out, or a cancel has it
    /// cooling for a while, or the fingerprint didn't match or can't be read.
    AskPassword,
    /// The unlock's token was cancelled: a lock ended the sheet, or ended
    /// the wait for its turn.
    Interrupted,
    /// The sheet was left unanswered until its deadline: the unlock ends, as a
    /// prompt nobody answered does, and the password prompt is not asked.
    TimedOut,
}

/// The master passwords of the databases that set a TTL, kept in memory only,
/// sealed to a key the OS opens for a fingerprint alone.
pub struct PasswordCache {
    /// `None` where there is no way to seal.
    enclave: Option<Box<dyn Enclave>>,
    queue: Arc<PromptQueue>,
    /// How long the sheet may stay up from the moment its turn comes.
    timeout: Duration,
    slots: Mutex<HashMap<String, Slot>>,
    /// Called each time a fingerprint on the sheet opens a recall.
    on_fingerprint: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl PasswordCache {
    /// Calls `matched` each time a fingerprint on the sheet opens a recall,
    /// unless a lock has ended the unlock meanwhile: someone is at the
    /// screen. A failed, cancelled or expired sheet doesn't call it.
    /// Set once: a second call changes nothing.
    pub fn on_fingerprint(&self, matched: impl Fn() + Send + Sync + 'static) {
        let _ = self.on_fingerprint.set(Box::new(matched));
    }

    /// The quick unlock of the databases that have a TTL (`ttls`: a database's
    /// name and its TTL), whose sheet takes its turn in `queue` and stays up
    /// for `timeout` at most. With no TTL, or on an OS with no quick unlock,
    /// it offers nothing.
    pub fn new(
        ttls: impl IntoIterator<Item = (String, Duration)>,
        queue: Arc<PromptQueue>,
        timeout: Duration,
    ) -> PasswordCache {
        PasswordCache::with_enclave(imp::system(), ttls, queue, timeout)
    }

    fn with_enclave(
        enclave: Option<Box<dyn Enclave>>,
        ttls: impl IntoIterator<Item = (String, Duration)>,
        queue: Arc<PromptQueue>,
        timeout: Duration,
    ) -> PasswordCache {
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
        PasswordCache {
            enclave,
            queue,
            timeout,
            slots: Mutex::new(slots),
            on_fingerprint: std::sync::OnceLock::new(),
        }
    }

    fn slots(&self) -> MutexGuard<'_, HashMap<String, Slot>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Seals `password`, which has just unlocked `db`, for `db`'s TTL, in
    /// place of what was sealed before. It does nothing for a database with
    /// no TTL, for an empty password (a keyfile-only database), and when
    /// `unlock_token` is cancelled: a lock that came after the unlock has
    /// forgotten already, and mustn't be undone.
    ///
    /// `unlock_token` is the token of the unlock `password` finished.
    pub fn remember(&self, db: &str, password: &Zeroizing<String>, unlock_token: &CancelToken) {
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
        if unlock_token.is_cancelled() {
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
    /// a terminal). `reason` is what the sheet says after `"kpa" wants to`; it
    /// is sanitized here, and needs no escaping by the caller.
    ///
    /// `unlock_token` is the unlock's, so that a lock of `db` ends the sheet.
    /// What comes of it is [`Recalled`]: the password, `AskPassword` for
    /// everything that leaves the user to type it (nothing offered, the user
    /// cancelled or failed the sheet), and the two ends of a request that a
    /// lock or a timeout caused.
    pub fn recall(&self, db: &str, reason: &str, unlock_token: &CancelToken) -> Recalled {
        let Some((mut sealed, mut record, generation, ttl)) = self.check_out(db) else {
            return Recalled::AskPassword;
        };
        let reason = sanitize_message(reason);
        let shown = self.queue.in_turn(unlock_token, || {
            let until = Instant::now().checked_add(self.timeout);
            sealed.open(&reason, until, unlock_token)
        });
        let opened = match shown {
            Ok(Some(opened)) => opened,
            // A lock came before the sheet's turn: it was never shown.
            Ok(None) => {
                self.check_in(db, generation, record, Some(sealed));
                return Recalled::Interrupted;
            }
            Err(err) => {
                log::warn(format_args!("quick unlock of {db:?} failed: {err}"));
                self.check_in(db, generation, record, None);
                return Recalled::AskPassword;
            }
        };
        // The sheet may have waited in the queue, or been up, past the TTL: a
        // match then is not used. An end from outside stays the unlock's end.
        if opened.password.is_some()
            && policy::offer(Some(&record), Moment::now(), ttl) == Err(Skip::Expired)
        {
            self.check_in(db, generation, record, None);
            return Recalled::AskPassword;
        }
        let ruling = policy::rule(&mut record, opened.verdict, Moment::now());
        let keep = ruling.keep && opened.usable;
        self.check_in(db, generation, record, keep.then_some(sealed));
        match (ruling.then, opened.password) {
            (Then::Unlock, Some(password)) => {
                // A match that a lock overtook says nothing of who is there.
                if let (Some(matched), false) =
                    (self.on_fingerprint.get(), unlock_token.is_cancelled())
                {
                    matched();
                }
                Recalled::Password(password)
            }
            (Then::Interrupted, _) => Recalled::Interrupted,
            (Then::TimedOut, _) => Recalled::TimedOut,
            (Then::Prompt | Then::Unlock, _) => Recalled::AskPassword,
        }
    }

    /// Takes `db`'s sealed password out for a recall, if a fingerprint is
    /// offered for it.
    fn check_out(&self, db: &str) -> Option<(Box<dyn Sealed>, Record, u64, Duration)> {
        let mut slots = self.slots();
        let slot = slots.get_mut(db)?;
        let held = slot.held.as_ref().map(|held| &held.record);
        match policy::offer(held, Moment::now(), slot.ttl) {
            Ok(()) => {}
            Err(Skip::Expired) => {
                slot.discard();
                return None;
            }
            Err(Skip::NoMaterial | Skip::Cooling) => return None,
        }
        let held = slot.held.as_mut()?;
        // Another recall has it out already.
        let sealed = held.sealed.take()?;
        Some((sealed, held.record, slot.generation, slot.ttl))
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
            None => slot.discard(),
        }
    }

    /// Discards `db`'s sealed password, as when the database rejected a
    /// recalled one. A lock goes through [`PasswordCache::on_lock`]. It beats
    /// a recall that is out.
    pub fn forget(&self, db: &str) {
        if let Some(slot) = self.slots().get_mut(db) {
            slot.discard();
        }
    }

    /// A lock of `db` for `cause` has happened: discards its sealed password
    /// if `cause` says so (`policy::discards`). It is meant to run with the
    /// core's lock held (`Observer::during_lock`), so it takes this cache's
    /// mutex for a moment only and never holds it across a sheet; it calls
    /// nothing outside this subsystem.
    pub fn on_lock(&self, db: &str, cause: LockCause) {
        if policy::discards(cause) {
            self.forget(db);
        }
    }

    /// How long a fingerprint would still be offered for `db`, if one would be
    /// now: `None` for a database with no TTL, nothing sealed, a TTL that has
    /// run out, or a sheet the user just cancelled.
    pub fn expires_in(&self, db: &str) -> Option<Duration> {
        let slots = self.slots();
        let slot = slots.get(db)?;
        let now = Moment::now();
        let held = slot.held.as_ref().map(|held| &held.record)?;
        policy::offer(Some(held), now, slot.ttl)
            .ok()
            .map(|()| held.remaining(now, slot.ttl))
    }
}

#[cfg(test)]
impl PasswordCache {
    /// A quick unlock that offers nothing.
    pub(crate) fn off() -> PasswordCache {
        PasswordCache::with_enclave(
            None,
            [],
            Arc::new(PromptQueue::new()),
            Duration::from_secs(60),
        )
    }
}

#[cfg(test)]
mod tests;
