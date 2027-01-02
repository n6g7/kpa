//! The `passkey_sign_in` op (`docs/browser.md` § 7.5): signs a page in to a
//! site with a passkey a database holds, after the user approves it on screen
//! unless the site's `confirm` says otherwise (`docs/browser.md` § 8). One file
//! for each thing it decides or does:
//!
//! - `client_data`: the client data kpa writes and signs;
//! - `candidates`: the passkeys `passkeys` finds as candidates, where they
//!   are, and what decides whether signing in with each asks;
//! - `grants`: the passkeys the user approved under `confirm = "once"`, and
//!   the observer that drops them when their database locks;
//! - `locked`: which locked databases to offer, as `passkeys` decides it;
//! - `prompts`: the questions the user answers and what each of their lines
//!   means;
//! - `sign_in`: the flow: the checks, the candidates, the approval (and the
//!   unlock, if the user chose one), the signature, and the log line.
//!
//! The gate (`docs/browser.md` § 5.5) is read before any of it, as for every
//! op, so nothing of a database is read for a requester it turns away.

mod candidates;
mod client_data;
mod grants;
mod locked;
mod overrides;
mod prompts;
mod sign_in;
#[cfg(test)]
mod testing;

pub use grants::PasskeyGrants;
pub use overrides::warn_unmatched;
