//! Which passkeys can answer a sign-in: of one open database, those that
//! answer the request ([`answering`](super::answering)) with a credential id
//! counted once and at most [`MAX_ACCOUNTS`] of them, and which databases are
//! asked at all. What a front end decides about asking the user for each is
//! its own.

use super::{Passkey, answering};
use crate::config::DatabaseConfig;
use crate::databases::Open;

/// The most accounts a sign-in lists. A longer list is no use to choose from,
/// and every line goes to the prompt program before it answers. Twenty is a
/// number chosen, as many as a search answers with, not one derived from a
/// measurement.
pub const MAX_ACCOUNTS: usize = 20;

/// Whether the database of `config` is asked about a sign-in to `site`: it
/// serves passkeys and, for a page that waits for a passkey (`waiting`), has
/// `autofill` on for `site` (its `autofill_passkeys`, or its override's
/// `autofill`). Decided from the config alone, so a database that isn't asked
/// is neither read nor offered for unlock.
pub fn asks_about(config: &DatabaseConfig, site: &str, waiting: bool) -> bool {
    config.serve_passkeys && (!waiting || config.passkey_settings(site).autofill)
}

/// The passkeys of `open` that can answer a sign-in to `site` with `allow` as
/// the credential ids the site accepts, in entry order: a credential id found
/// twice is one, and at most [`MAX_ACCOUNTS`].
pub fn candidates(open: &Open<'_>, site: &str, allow: &[Vec<u8>]) -> Vec<Passkey> {
    let mut found = Vec::new();
    add_candidates(&mut found, answering(open, site, allow), |passkey| passkey);
    found
}

/// Adds `more` to `held`, in order, leaving out what holds a credential id
/// that `held` already holds (a passkey copied into two databases is one
/// account) and what would make more than [`MAX_ACCOUNTS`]. `passkey` says
/// which passkey a caller's own type holds.
pub fn add_candidates<T>(
    held: &mut Vec<T>,
    more: impl IntoIterator<Item = T>,
    passkey: impl Fn(&T) -> &Passkey,
) {
    for item in more {
        if held.len() >= MAX_ACCOUNTS {
            break;
        }
        let new = passkey(&item);
        if !held
            .iter()
            .any(|have| passkey(have).credential_id == new.credential_id)
        {
            held.push(item);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::databases::Databases;
    use crate::databases::testing::TestEntry;
    use crate::passkeys::testing::{self, Armour};

    fn entry(title: &str, site: &str) -> TestEntry {
        let key = testing::pem(&testing::es256_der(), Armour::Lines);
        testing::passkey_entry(title, site, &key)
    }

    fn found(entries: Vec<TestEntry>, site: &str) -> Vec<Passkey> {
        let databases = Databases::with_entries_for_test(entries);
        let open = databases.open("personal").expect("unlocked");
        candidates(&open, site, &[])
    }

    /// The test entries share one credential id.
    #[test]
    fn a_credential_id_found_twice_is_one_candidate() {
        let entries = vec![entry("a", "example.org"), entry("b", "example.org")];
        assert_eq!(found(entries, "example.org").len(), 1);
    }

    #[test]
    fn only_the_passkeys_of_the_site_are_candidates() {
        assert!(found(vec![entry("a", "other.example")], "example.org").is_empty());
    }

    #[test]
    fn a_candidate_added_that_a_list_holds_is_left_out() {
        let held = found(vec![entry("a", "example.org")], "example.org");
        let mut list = held.clone();
        add_candidates(&mut list, held, |passkey| passkey);
        assert_eq!(list.len(), 1);
    }
}
