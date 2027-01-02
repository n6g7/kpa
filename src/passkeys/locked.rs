//! Which locked databases to offer for a sign-in: from the cache of hashes,
//! never from the database, which a locked database doesn't give. Pure but for
//! the cache's file: what a front end knows of the locked databases is handed
//! in.

use super::{HashCache, Passkey};

/// A locked database a sign-in could offer to unlock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedDatabase {
    pub name: String,
    /// Whether an unlock of it is under way, which no second one is offered
    /// for.
    pub unlocking: bool,
}

/// The names of the databases of `locked` to offer for a sign-in to `site`
/// with `allow` as the credential ids the site accepts, in `locked`'s order:
/// those not being unlocked, and whose cache holds a passkey that answers and
/// that none of `served` is already. A database with no cache, or none that
/// can be read, is not offered: nothing is known of it until its next unlock.
pub fn locked_on_offer(
    cache: &HashCache,
    locked: impl IntoIterator<Item = LockedDatabase>,
    site: &str,
    allow: &[Vec<u8>],
    served: &[&Passkey],
) -> Vec<String> {
    locked
        .into_iter()
        .filter(|database| {
            !database.unlocking
                && cache.answers(&database.name, site, allow, served.iter().copied())
        })
        .map(|database| database.name)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;

    fn locked(name: &str, unlocking: bool) -> LockedDatabase {
        LockedDatabase {
            name: name.to_string(),
            unlocking,
        }
    }

    /// Nothing is known of a database without a cache.
    #[test]
    fn a_database_with_no_cache_is_not_offered() {
        let cache = HashCache::new(&Paths::default());
        let offered = locked_on_offer(
            &cache,
            [locked("work", false), locked("archive", true)],
            "example.org",
            &[],
            &[],
        );
        assert!(offered.is_empty());
    }
}
