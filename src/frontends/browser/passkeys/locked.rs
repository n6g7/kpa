//! Which locked databases to offer for a sign-in: from the cache of hashes,
//! never from the database, which a locked database doesn't give.

use super::candidates::Candidate;
use crate::frontends::browser::Api;

impl Api {
    /// The databases of `locked` to offer for a sign-in to `site` with `allow`
    /// as the credential ids the site accepts, in `locked`'s order: those
    /// whose unlock nobody is doing, and whose cache holds a passkey that
    /// answers and that none of `candidates` is already. A database with no
    /// cache, or none that can be read, is not offered: nothing is known of it
    /// until its next unlock.
    pub(super) fn locked_on_offer(
        &self,
        locked: Vec<String>,
        site: &str,
        allow: &[Vec<u8>],
        candidates: &[Candidate],
    ) -> Vec<String> {
        locked
            .into_iter()
            .filter(|name| {
                !self.databases.unlock_in_progress(name)
                    && self.passkey_cache.answers(
                        name,
                        site,
                        allow,
                        candidates.iter().map(|candidate| &candidate.passkey),
                    )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use crate::config::PasskeySettings;
    use crate::databases::testing::TestEntry;
    use crate::databases::{Begin, Databases, Unlocking};
    use crate::frontends::browser::testing::{
        Fixture, passkey_entry, passkey_fixture, passkey_fixture_overriding,
        passkey_fixture_without_a_cache_directory,
    };
    use crate::passkeys::Algorithm;

    fn github(account: &str, id: &str) -> TestEntry {
        passkey_entry(account, "github.com", id, Algorithm::Es256)
    }

    /// `personal` and `work`, which serve passkeys, and `private`, which
    /// doesn't, all unlocked and holding nothing.
    fn fixture() -> Fixture {
        let fx = passkey_fixture(&[("personal", true), ("work", true), ("private", false)]);
        for name in ["personal", "work", "private"] {
            fx.databases.install_for_test(name, vec![]);
        }
        fx
    }

    /// The databases offered for a sign-in to `site` with `allow` as the ids
    /// the site accepts.
    fn offered(fx: &Fixture, site: &str, allow: &[&[u8]]) -> Vec<String> {
        let allow: Vec<Vec<u8>> = allow.iter().map(|id| id.to_vec()).collect();
        let (candidates, locked) = fx.api.candidates(site, &allow, false);
        fx.api.locked_on_offer(locked, site, &allow, &candidates)
    }

    fn claim<'a>(databases: &'a Databases, name: &str) -> Unlocking<'a> {
        match databases.begin_unlock(name) {
            Ok(Begin::Started(unlocking)) => unlocking,
            _ => panic!("expected to start an unlock of {name}"),
        }
    }

    fn cache_file(fx: &Fixture, name: &str) -> std::path::PathBuf {
        fx.cache_dir.path().join("kpa/passkeys").join(name)
    }

    /// A locked database whose cache holds a passkey for the site is offered,
    /// and one with a passkey for another site, an unlocked one and one that
    /// doesn't serve passkeys are not.
    #[test]
    fn a_locked_database_is_offered_for_the_site_its_cache_holds_a_passkey_for() {
        let fx = fixture();
        fx.lock_holding("work", vec![github("alice", "id")]);
        fx.lock_holding("private", vec![github("carol", "private-id")]);

        assert_eq!(offered(&fx, "github.com", &[]), ["work"]);
        assert!(offered(&fx, "example.org", &[]).is_empty());
        assert!(offered(&fx, "gist.github.com", &[]).is_empty());
        fx.databases
            .install_for_test("work", vec![github("alice", "id")]);
        assert!(offered(&fx, "github.com", &[]).is_empty());
    }

    /// For a page that waits only a locked database whose override for the site
    /// sets `autofill` is offered, even when the cache of another holds a
    /// passkey for the site: whether a database is asked is decided from the
    /// config, before its cache is read.
    #[test]
    fn a_page_that_waits_is_offered_the_locked_databases_that_autofill_its_site() {
        let autofill = PasskeySettings {
            autofill: true,
            ..PasskeySettings::default()
        };
        let fx = passkey_fixture_overriding(
            &[("personal", true), ("work", true), ("archive", true)],
            &[
                ("work", "github.com", autofill),
                ("archive", "github.com", PasskeySettings::default()),
                ("personal", "example.org", autofill),
            ],
        );
        for name in ["work", "archive", "personal"] {
            fx.lock_holding(name, vec![github("alice", name)]);
        }

        let offered_to = |waiting: bool| {
            let (candidates, locked) = fx.api.candidates("github.com", &[], waiting);
            fx.api
                .locked_on_offer(locked, "github.com", &[], &candidates)
        };

        assert_eq!(offered_to(true), ["work"]);
        assert_eq!(offered_to(false), ["personal", "work", "archive"]);
    }

    /// Every locked database that qualifies is offered, in config order.
    #[test]
    fn every_locked_database_that_qualifies_is_offered_in_config_order() {
        let fx = fixture();
        fx.lock_holding("work", vec![github("bob", "work-id")]);
        fx.lock_holding("personal", vec![github("alice", "id")]);

        assert_eq!(offered(&fx, "github.com", &[]), ["personal", "work"]);
    }

    /// The allow list narrows the cache as it narrows the database: a database is
    /// offered if it holds a passkey on the list.
    #[test]
    fn the_allow_list_applies_to_the_cache() {
        let fx = fixture();
        fx.lock_holding("work", vec![github("a", "id-a"), github("b", "id-b")]);

        assert_eq!(offered(&fx, "github.com", &[b"nobody", b"id-b"]), ["work"]);
        assert!(offered(&fx, "github.com", &[b"nobody"]).is_empty());
    }

    /// A passkey a candidate is already adds nothing: a database whose cache
    /// holds only it isn't offered, and one that holds another too is.
    #[test]
    fn a_database_that_adds_no_passkey_to_the_candidates_is_not_offered() {
        let fx = fixture();
        fx.databases
            .install_for_test("personal", vec![github("alice", "same")]);
        fx.lock_holding("work", vec![github("alice", "same")]);
        assert!(offered(&fx, "github.com", &[]).is_empty());

        fx.lock_holding(
            "work",
            vec![github("alice", "same"), github("bob", "other")],
        );
        assert_eq!(offered(&fx, "github.com", &[]), ["work"]);
    }

    /// A database whose unlock someone is doing isn't offered, and is again
    /// once the unlock ends.
    #[test]
    fn a_database_whose_unlock_is_in_progress_is_not_offered() {
        let fx = fixture();
        fx.lock_holding("work", vec![github("alice", "id")]);

        let unlocking = claim(&fx.databases, "work");
        assert!(offered(&fx, "github.com", &[]).is_empty());

        drop(unlocking);
        assert_eq!(offered(&fx, "github.com", &[]), ["work"]);
    }

    /// Nothing is known of a database that was never unlocked, or whose cache
    /// can't be read, or says it holds none: it isn't offered.
    #[test]
    fn a_database_with_no_usable_cache_is_not_offered() {
        let fx = fixture();
        fx.lock_holding("work", vec![github("alice", "id")]);

        std::fs::remove_file(cache_file(&fx, "work")).expect("remove");
        assert!(offered(&fx, "github.com", &[]).is_empty());

        std::fs::write(cache_file(&fx, "work"), b"not a cache\n").expect("write");
        assert!(offered(&fx, "github.com", &[]).is_empty());

        std::fs::write(cache_file(&fx, "work"), b"").expect("write");
        assert!(offered(&fx, "github.com", &[]).is_empty());
    }

    /// Without a cache directory no cache is read, whatever the databases hold.
    #[test]
    fn without_a_cache_directory_nothing_is_offered() {
        let fx = passkey_fixture_without_a_cache_directory(&[("work", true)]);
        fx.lock_holding("work", vec![github("alice", "id")]);

        assert!(offered(&fx, "github.com", &[]).is_empty());
    }

    /// A database whose file changed since its unlock is locked by the read,
    /// and is offered like any locked one: its cache is what is known of it.
    #[test]
    fn a_database_whose_file_changed_is_offered_as_a_locked_one() {
        let fx = fixture();
        fx.databases
            .install_for_test("work", vec![github("alice", "id")]);
        fx.databases.change_file_for_test("work");

        assert_eq!(offered(&fx, "github.com", &[]), ["work"]);
        assert!(fx.databases.open("work").is_err());
    }
}
