//! Passkeys: the credentials a KeePass client stores in a database, what
//! `control` lists of them, what the browser signs in with, and what is known
//! of them while their database is locked.
//!
//! [`scan`] finds them in an open database: the current entries, the recycle
//! bin's left out, each read as clients write it, and each entry that holds one
//! kpa can't serve reported with why. [`answering`] finds the ones that answer
//! a request for one site, reading a private key only for those. The rules of
//! what a passkey is, what is skipped and what is shown are in the module doc
//! of `find.rs`.
//!
//! The decisions of a sign-in that no front end owns are here too: [`serves`]
//! (a page origin against a site's id), [`asks_about`] and [`candidates()`]
//! (which databases are asked, and which of an open database's passkeys can
//! answer, a credential id once) and [`locked_on_offer`] (which locked
//! databases to offer, from the cache of hashes and what its caller says of
//! each). What a front end asks the user, and when, is the front end's.
//!
//! [`Assertion::sign`] signs in with one: the authenticator data and the
//! signature a site checks (`assertion.rs`). It signs what it is asked to,
//! and leaves whether it may to its caller.
//!
//! [`HashCache`] keeps what a locked database's passkeys are, as hashes
//! (`cache.rs`): the unlock of a database writes it, and `browser` and
//! `control` read it, each with one question to ask of it.
//!
//! The private key is the entry's `KPEX_PASSKEY_PRIVATE_KEY_PEM` attribute,
//! which `databases` hands out only as a derive-only value
//! (`docs/threat-model.md` G-3). The one place that reads it is a helper in
//! `find.rs`, under the `#[allow]` that says what it derives: it hands the text
//! to `key.rs`, which parses a key from it. A key that is parsed to see whether
//! it signs is dropped at once, and one that signs is dropped when it has.
//!
//! Pure but for the cache of hashes, the one file it touches: nothing here
//! touches a mutex or an epoch. Callers scan under their own guard of the
//! database.

mod assertion;
mod cache;
mod candidates;
mod decode;
mod find;
mod key;
mod locked;
mod reason;
mod site;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

use std::fmt;

use uuid::Uuid;
use zeroize::Zeroizing;

pub use assertion::Assertion;
pub use cache::HashCache;
pub use candidates::{MAX_ACCOUNTS, add_candidates, asks_about, candidates};
pub use find::{Found, Scan, Skipped, answering, scan};
pub use key::Algorithm;
pub use locked::{LockedDatabase, locked_on_offer};
pub use reason::SkipReason;
pub use site::serves;

/// One passkey found in a database: what the entry's attributes say of it.
/// Not the private key, nor what it signs with, which only the key says.
#[derive(Clone)]
pub struct Passkey {
    /// The entry that holds it.
    pub entry: Uuid,
    /// The entry's title, database content that is never logged. `None` when it
    /// has none, or the user marked it protected.
    pub title: Option<String>,
    /// The name kpa shows for the account: the passkey's username, else the
    /// entry's username, else its title, the first the user didn't mark
    /// protected, else the entry's uuid.
    pub account: String,
    /// The credential id, decoded: what a site's allow list names the passkey
    /// by, and what tells two copies of it apart from two passkeys.
    pub credential_id: Zeroizing<Vec<u8>>,
    /// The site's id, as the entry stores it, protected or not: matching reads
    /// it all the same.
    relying_party: Zeroizing<String>,
    /// Whether the user marked the site's id protected in their KeePass client.
    relying_party_protected: bool,
    /// The user handle the site gave the account, decoded.
    user_handle: Zeroizing<Vec<u8>>,
    /// The flags a site sees of the passkey: whether it can be backed up, and
    /// whether it is. Only ever backed up if it can be.
    backup_eligible: bool,
    backed_up: bool,
}

impl Passkey {
    /// The site's id as the entry stores it, protected or not: for matching,
    /// as a site's `[[database.passkey]]` override is. What is shown is
    /// [`Passkey::shown_relying_party`].
    pub fn relying_party(&self) -> &str {
        &self.relying_party
    }

    /// The site's id as kpa shows it: left out when the user marked it
    /// protected, as a protected title is.
    pub fn shown_relying_party(&self) -> Option<&str> {
        (!self.relying_party_protected).then_some(self.relying_party.as_str())
    }
}

/// Shows which entry it is, and nothing the entry holds: a title, a site id, an
/// account name, a credential id and a user handle are database content a test
/// failure or a log line must not carry.
impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passkey")
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}
