//! The `passkey_sign_in` op (`docs/browser.md` § 7.5): signs a page in to a
//! site with a passkey a database holds, after the user approves it on screen
//! unless the site's `confirm` says otherwise (`docs/browser.md` § 8). One file
//! for each thing it decides or does:
//!
//! - `site`: whether kpa serves the request at all, from the page's origin and
//!   the site it names;
//! - `client_data`: the client data kpa writes and signs;
//! - `candidates`: the passkeys that can answer, where they are, and what
//!   decides whether signing in with each asks;
//! - `approvals`: the passkeys the user approved under `confirm = "once"`, and
//!   the observer that drops them when their database locks;
//! - `locked`: which locked databases to offer, from the cache of hashes;
//! - `prompts`: the questions the user answers and what each of their lines
//!   means;
//! - `sign_in`: the flow: the checks, the candidates, the approval (and the
//!   unlock, if the user chose one), the signature, and the log line.
//!
//! The gate (`docs/browser.md` § 5.5) is read before any of it, as for every
//! op, so nothing of a database is read for a requester it turns away.

mod approvals;
mod candidates;
mod client_data;
mod locked;
mod prompts;
mod sign_in;
mod site;
#[cfg(test)]
mod testing;

pub use approvals::PasskeyApprovals;
