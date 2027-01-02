//! The warning for a `[[database.passkey]]` override that does nothing: one
//! for a site none of the database's passkeys is for. The overrides are the
//! config's, so `passkeys` doesn't know them; the cache that scans a database
//! at each unlock tells [`warn_unmatched`] what it found.

use crate::config::DatabaseConfigs;
use kpa_core::log;
use kpa_core::passkeys::Found;

/// What tells, at each unlock of a database that has `[[database.passkey]]`
/// overrides, which of them match no passkey kpa can sign with: for
/// [`HashCache::reporting`](kpa_core::passkeys::HashCache::reporting). Said
/// wherever the passkey cache is, or isn't.
pub fn warn_unmatched(
    configs: &DatabaseConfigs,
) -> impl Fn(&str, &[Found]) + Send + Sync + 'static {
    let configs = configs.clone();
    move |db, found| {
        let Some(config) = configs.get(db) else {
            return;
        };
        let sites = config
            .passkeys
            .iter()
            .map(|passkey| passkey.relying_party.as_str());
        for site in unmatched(sites, found) {
            log::warn(format_args!(
                "passkey scan: [[database.passkey]] for {site:?} in {db:?} matches no passkey \
                 kpa can sign with"
            ));
        }
    }
}

/// The sites of `overrides`, a database's `[[database.passkey]]` overrides,
/// that none of `found` is a passkey for, in their order: an override that does
/// nothing, since it is matched byte for byte against the site a passkey stores.
/// A passkey kpa can't sign with isn't in `found`, so it doesn't count. Pure.
fn unmatched<'a>(overrides: impl Iterator<Item = &'a str>, found: &[Found]) -> Vec<&'a str> {
    overrides
        .filter(|site| {
            !found
                .iter()
                .any(|found| found.passkey.relying_party() == *site)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use kpa_core::databases::Databases;
    use kpa_core::passkeys::scan;
    use kpa_core::passkeys::testing::{self, Armour, passkey_entry};

    /// An override is unmatched unless a passkey kpa can sign with is for exactly
    /// its site: not a subdomain's, not another case, not a parent's, and not one
    /// that is skipped.
    #[test]
    fn an_override_is_unmatched_unless_a_passkey_kpa_can_sign_with_is_for_its_site() {
        let key = testing::pem(&testing::es256_der(), Armour::Lines);
        let databases = Databases::with_entries_for_test(vec![
            passkey_entry("Entry", "github.com", &key),
            passkey_entry("Garbage", "garbage.example", "not a key"),
            passkey_entry("Not a host", "Upper.Example", &key),
            passkey_entry("Subdomain", "app.example.org", &key),
        ]);
        let found = scan(&databases.open("personal").expect("unlocked")).found;

        assert_eq!(
            unmatched(
                [
                    "github.com",
                    "garbage.example",
                    "upper.example",
                    "example.org",
                    "app.example.org",
                    "git.example.org",
                    "hub.com",
                ]
                .into_iter(),
                &found
            ),
            [
                "garbage.example",
                "upper.example",
                "example.org",
                "git.example.org",
                "hub.com"
            ]
        );
        assert!(unmatched(std::iter::empty(), &found).is_empty());
        assert_eq!(unmatched(["github.com"].into_iter(), &[]), ["github.com"]);
    }
}
