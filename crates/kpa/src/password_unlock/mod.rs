//! Unlocking a database with a password: the steps the four front ends that
//! unlock share (`docs/design.md` § Unlocking). A front end takes its claim on
//! the database and passes its own gate, and [`retrying`] runs what is left:
//! the password, from Touch ID or the prompt, then what its use means for
//! the [`PasswordCache`].
//!
//! It is below the front ends and drives no database: the front end hands in
//! its step that does, as a closure around `Unlocking::finish`, with its own
//! failure type, so this subsystem names nothing of `databases`.

#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::prompt::{Declined, PromptEnds, PromptOutcome, PromptQueue, sanitize_message};
use kpa_core::cancel::CancelToken;
use kpa_core::password_cache::{Opened, PasswordCache, Recalled, TouchIdSheetTurn};

/// The quick unlock of the databases that have a TTL (`ttls`: a database's
/// name and its TTL), whose Touch ID sheet takes its turn in `queue`, with the
/// prompts, and stays up for `timeout` at most.
pub fn password_cache(
    ttls: impl IntoIterator<Item = (String, Duration)>,
    queue: Arc<PromptQueue>,
    timeout: Duration,
) -> PasswordCache {
    PasswordCache::new(ttls, Box::new(QueueTurn(queue)), timeout)
}

/// The sheet's turn is the prompt queue's, and what it says is a prompt's
/// message.
struct QueueTurn(Arc<PromptQueue>);

impl TouchIdSheetTurn for QueueTurn {
    fn in_turn(
        &self,
        cancel: &CancelToken,
        show: &mut dyn FnMut() -> io::Result<Opened>,
    ) -> io::Result<Option<Opened>> {
        self.0.in_turn(cancel, show)
    }

    fn sanitize(&self, reason: &str) -> String {
        sanitize_message(reason)
    }
}

/// What an unlock came to, where `E` is the front end's own failure.
#[derive(Debug)]
pub enum Unlock<E> {
    /// A password was had and the front end's `finish` ran: its result.
    Finished(Result<(), E>),
    /// The prompt, or the Touch ID sheet, ended without a password.
    Declined(Declined),
    /// The prompt could not be shown.
    PromptFailed(io::Error),
}

/// How one attempt of [`retrying`] ended.
#[derive(Debug)]
pub enum Attempt<E> {
    /// The unlock is over.
    Done(Unlock<E>),
    /// The database rejected a password Touch ID brought, which is
    /// forgotten: [`retrying`] runs the attempt again, with no Touch ID to offer.
    TypeAgain,
}

impl<E> Attempt<E> {
    /// The unlock failed before there was a password to try: the database is
    /// unknown, its unlock is under way, or the request may not be asked.
    pub fn failed(failure: E) -> Attempt<E> {
        Attempt::Done(Unlock::Finished(Err(failure)))
    }

    /// There was nothing to do: the database is unlocked already.
    pub fn already_unlocked() -> Attempt<E> {
        Attempt::Done(Unlock::Finished(Ok(())))
    }
}

/// Runs `attempt`, with `true` for whether it may offer Touch ID, and,
/// if that ends in [`Attempt::TypeAgain`], once more with `false`. That is at
/// most two attempts: a password the user typed is never recalled, so the
/// second can't ask again. Each attempt takes its own claim on the database,
/// since `finish` takes the old one.
pub fn retrying<E>(mut attempt: impl FnMut(bool) -> Attempt<E>) -> Unlock<E> {
    match attempt(true) {
        Attempt::Done(unlock) => unlock,
        Attempt::TypeAgain => match attempt(false) {
            Attempt::Done(unlock) => unlock,
            // Cannot happen: a password the user typed was never recalled.
            Attempt::TypeAgain => {
                debug_assert!(false, "a typed password was recalled");
                Unlock::Declined(Declined::Cancelled)
            }
        },
    }
}

/// The database an attempt unlocks, and what the cache needs to know of it.
pub struct Target<'a> {
    pub cache: &'a PasswordCache,
    pub db: &'a str,
    /// What the Touch ID sheet says after `"kpa" wants to`.
    pub reason: &'a str,
    /// The token of the unlock the front end holds (`Unlocking::unlock_token`):
    /// a lock of `db` cancels it, which ends the sheet and the password
    /// prompt and keeps the password from being remembered.
    pub unlock_token: &'a CancelToken,
    /// Cancelled when the requester that the unlock is for leaves, if the
    /// front end watches one. It ends the sheet, which takes no typing, and
    /// keeps the password prompt from being raised. It doesn't end a password
    /// prompt that is up: what the user types into it is the master password,
    /// and a requester that could take the prompt away would choose where the
    /// rest of the typing goes (`docs/threat-model.md` G-5.10). A password
    /// typed after the requester left unlocks the database, and it is for the
    /// front end to do nothing more.
    pub requester_left: Option<&'a CancelToken>,
}

/// One attempt, once the front end holds its claim and has passed its gate:
/// the password, from Touch ID where `offer_touch_id` is set (what
/// [`retrying`] says of this attempt, and the front end's own gate, that the
/// request is asked on screen) and the cache has one, else from `prompt`,
/// which asks the password prompt and is given what ends it; then `finish`
/// with it, or with none for an empty answer (the way to a keyfile-only
/// database); then what the result means for the cache. A typed password that
/// unlocked is remembered, unless the requester left. A recalled one that
/// `is_wrong_password` says the database rejected is forgotten, and the answer is
/// [`Attempt::TypeAgain`].
///
/// The password lives inside this call alone.
pub fn run<E>(
    target: Target<'_>,
    offer_touch_id: bool,
    prompt: impl FnOnce(&PromptEnds) -> io::Result<PromptOutcome<Zeroizing<String>>>,
    finish: impl FnOnce(Option<&Zeroizing<String>>) -> Result<(), E>,
    is_wrong_password: impl FnOnce(&E) -> bool,
) -> Attempt<E> {
    let Target {
        cache,
        db,
        reason,
        unlock_token,
        requester_left,
    } = target;
    let ends = PromptEnds::new(unlock_token, requester_left);
    let recalled = if offer_touch_id {
        cache.recall(db, reason, ends.sheet())
    } else {
        Recalled::AskPassword
    };
    let (password, was_recalled) = match recalled {
        Recalled::Password(password) => (password, true),
        Recalled::Interrupted => return Attempt::Done(Unlock::Declined(Declined::Interrupted)),
        Recalled::TimedOut => return Attempt::Done(Unlock::Declined(Declined::TimedOut)),
        Recalled::AskPassword => match prompt(&ends).map(PromptOutcome::answered) {
            Ok(Ok(password)) => (password, false),
            Ok(Err(declined)) => return Attempt::Done(Unlock::Declined(declined)),
            Err(err) => return Attempt::Done(Unlock::PromptFailed(err)),
        },
    };
    let finished = finish(Some(&password).filter(|password| !password.is_empty()));
    match &finished {
        Ok(()) if !was_recalled => cache.remember(db, &password, ends.sheet()),
        Err(failure) if was_recalled && is_wrong_password(failure) => {
            cache.forget(db);
            return Attempt::TypeAgain;
        }
        _ => {}
    }
    Attempt::Done(Unlock::Finished(finished))
}
