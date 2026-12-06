//! Passkeys: the credentials a KeePass client stores in a database, and what
//! `control` lists of them.
//!
//! [`scan`] finds them in an open database: the current entries, the recycle
//! bin's left out, each read as clients write it, and each entry that holds one
//! kpa can't serve reported with why. The rules of what a passkey is, what is
//! skipped and what is shown are in the module doc of `find.rs`.
//!
//! The private key is the entry's `KPEX_PASSKEY_PRIVATE_KEY_PEM` attribute,
//! which `databases` hands out only as a derive-only value
//! (`docs/threat-model.md` G-3). The one place that reads it is a helper in
//! `find.rs`, under the `#[allow]` that says what it derives: it hands the text
//! to `key.rs`, which parses a key from it and drops the key.
//!
//! Pure: nothing here touches a mutex or an epoch. Callers scan under their own
//! guard of the database.

mod decode;
mod find;
mod key;
mod reason;
#[cfg(test)]
pub(crate) mod testing;

use std::fmt;

use uuid::Uuid;
use zeroize::Zeroizing;

pub use find::{Found, Scan, Skipped, scan};
pub use key::Algorithm;
pub use reason::SkipReason;

/// One passkey found in a database: what the entry's attributes say of it.
/// Not the private key, nor what it signs with, which only the key says.
#[derive(Clone)]
pub struct Passkey {
    /// The entry that holds it.
    pub entry: Uuid,
    /// The entry's title, vault content that is never logged. `None` when it
    /// has none, or the user marked it protected.
    pub title: Option<String>,
    /// The name kpa shows for the account: the passkey's username, else the
    /// entry's username, else its title, the first the user didn't mark
    /// protected, else the entry's uuid.
    pub account: String,
    /// The site's id, as the entry stores it, protected or not: matching reads
    /// it all the same.
    relying_party: Zeroizing<String>,
    /// Whether the user marked the site's id protected in their KeePass client.
    relying_party_protected: bool,
}

impl Passkey {
    /// The site's id as kpa shows it: left out when the user marked it
    /// protected, as a protected title is.
    pub fn shown_relying_party(&self) -> Option<&str> {
        (!self.relying_party_protected).then_some(self.relying_party.as_str())
    }
}

/// Shows which entry it is, and nothing the entry holds: a title, a site id and
/// an account name are vault content a test failure or a log line must not
/// carry.
impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passkey")
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}
