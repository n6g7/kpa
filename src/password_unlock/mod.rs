//! Unlocking a database with a password: the steps the four front ends that
//! unlock share (`docs/design.md` § Unlocking). Each front end has taken its
//! claim on the database and passed its own gate; what is left, from the
//! password to what its use means for the [`PasswordCache`], is [`run`].
//!
//! It is below the front ends and drives no database: the front end hands in
//! its step that does, as a closure around `Unlocking::finish`, with its own
//! failure type, so this subsystem names nothing of `databases`.

#[cfg(test)]
mod tests;

use std::io;

use zeroize::Zeroizing;

use crate::cancel::CancelToken;
use crate::password_cache::{PasswordCache, Recalled};
use crate::prompt::{Declined, PromptOutcome};

/// How [`run`] ended.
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

/// Gets the password, unlocks with it and settles what that means for
/// `cache`, for the database `db`.
///
/// The password comes from a fingerprint where `offer` is set and the cache
/// has one ([`PasswordCache::recall`], with `reason` as the sheet's text),
/// else from `prompt`, which asks the password prompt. `finish` then gets it,
/// or none for an empty answer (the way to a keyfile-only database). A typed
/// password that unlocked is remembered. A recalled one that
/// `is_wrong_password` says the vault rejected is forgotten, and
/// [`Unlock::TypeAgain`] is the answer.
///
/// `offer` is the front end's gate: the request is asked on screen, and this
/// is not the second try after a rejected recalled password. `unlock` is the
/// unlock's token, which ends the sheet and keeps a lock's forget from being
/// undone. The password lives inside this call alone.
// What a front end hands in, one argument each: a struct of them would only
// name the list.
#[allow(clippy::too_many_arguments)]
pub fn run<F>(
    cache: &PasswordCache,
    db: &str,
    reason: &str,
    unlock: &CancelToken,
    offer: bool,
    prompt: impl FnOnce() -> io::Result<PromptOutcome<Zeroizing<String>>>,
    finish: impl FnOnce(Option<&Zeroizing<String>>) -> Result<(), F>,
    is_wrong_password: impl FnOnce(&F) -> bool,
) -> Unlock<F> {
    let recalled = offer.then(|| cache.recall(db, reason, unlock)).flatten();
    let (password, was_recalled) = match recalled {
        Some(Recalled::Password(password)) => (password, true),
        Some(Recalled::Interrupted) => return Unlock::Declined(Declined::Interrupted),
        Some(Recalled::TimedOut) => return Unlock::Declined(Declined::TimedOut),
        None => match prompt().map(PromptOutcome::answered) {
            Ok(Ok(password)) => (password, false),
            Ok(Err(declined)) => return Unlock::Declined(declined),
            Err(err) => return Unlock::PromptFailed(err),
        },
    };
    let finished = finish(Some(&password).filter(|password| !password.is_empty()));
    match &finished {
        Ok(()) if !was_recalled => cache.remember(db, &password, unlock),
        Err(failure) if was_recalled && is_wrong_password(failure) => {
            cache.forget(db);
            return Unlock::TypeAgain;
        }
        _ => {}
    }
    Unlock::Finished(finished)
}
