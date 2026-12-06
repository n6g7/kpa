//! Passkeys: what `control` and the browser front end share about the
//! credentials a KeePass client stores in a database (`docs/passkeys.md`).
//!
//! - [`scan`] finds them in an open database: the current entries, the recycle
//!   bin's left out, each read as clients write it, and each entry that holds
//!   one kpa can't serve reported with why. It reads an entry in two steps,
//!   its attributes ([`read`]) and then its key ([`algorithm`]), so that a
//!   reader that needs only some of the passkeys can leave the others' keys
//!   untouched.
//!
//! The private key is the entry's `KPEX_PASSKEY_PRIVATE_KEY_PEM` attribute,
//! which `databases` hands out only as a derive-only value
//! (`docs/threat-model.md` G-3). The one place that reads it is [`find`]'s
//! helper, under the `#[allow]` that says what it derives, and the key it parses
//! is dropped and wiped there.
//!
//! Pure: nothing here touches a mutex or an epoch. Callers scan under their own
//! guard of the database.

mod decode;
mod find;
mod key;
#[cfg(test)]
pub(crate) mod testing;

use uuid::Uuid;
use zeroize::Zeroizing;

pub use find::{Attribute, Found, Scan, SkipReason, Skipped, read, scan};
pub use key::{Algorithm, KeyError, algorithm};

/// One passkey found in a database: what the entry's attributes say of it,
/// decoded. Not the private key, nor what it signs with, which only the key
/// says.
#[derive(Debug, Clone)]
pub struct Passkey {
    /// The entry that holds it.
    pub entry: Uuid,
    /// The entry's title, vault content that is never logged. `None` when it
    /// has none, or the user marked it protected.
    pub title: Option<String>,
    /// The name kpa shows for the account: the passkey's username, else the
    /// entry's username, else its title, the first the user didn't mark
    /// protected, else the entry's uuid (`docs/passkeys.md` § 4.1).
    pub account: String,
    /// The site's id, as the entry stores it, protected or not: matching reads
    /// it all the same.
    pub relying_party: Zeroizing<String>,
    /// Whether the user marked the site's id protected in their KeePass client.
    pub relying_party_protected: bool,
    pub credential_id: Zeroizing<Vec<u8>>,
    pub user_handle: Zeroizing<Vec<u8>>,
    pub backup_eligible: bool,
    /// Never set when the passkey isn't backup eligible.
    pub backed_up: bool,
}

impl Passkey {
    /// The site's id as kpa shows it: left out when the user marked it
    /// protected, as a protected title is.
    pub fn shown_relying_party(&self) -> Option<&str> {
        (!self.relying_party_protected).then_some(self.relying_party.as_str())
    }
}
