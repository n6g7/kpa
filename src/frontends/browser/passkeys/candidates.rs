//! Which passkeys can answer a sign-in, and where they are: the databases that
//! serve passkeys and are unlocked, each asked through
//! [`passkeys::answering`](crate::passkeys::answering).

use crate::cancel::CancelToken;
use crate::frontends::browser::Api;
use crate::passkeys::{self, Passkey};

/// The most accounts the approval prompt lists. A longer list is no use to
/// choose from, and every line goes to the prompt program before it answers.
/// Twenty is a number chosen, as many as a search answers with, not one derived
/// from a measurement.
pub(super) const MAX_ACCOUNTS: usize = 20;

/// A passkey that can answer a sign-in, and where it is.
#[derive(Debug)]
pub(super) struct Candidate {
    /// The database that holds it.
    pub(super) db: String,
    /// Cancelled when that database locks, which ends an approval that was for
    /// this passkey, and tells a signature whose approval was for another
    /// unlock that it is.
    pub(super) unlock: CancelToken,
    pub(super) passkey: Passkey,
}

impl Api {
    /// The passkeys that can answer a sign-in to `site` with `allow` as the
    /// credential ids the site accepts: those of the unlocked databases that
    /// serve passkeys, in config order, then entry order, as
    /// [`passkeys::answering`] finds them there, and at most [`MAX_ACCOUNTS`] of
    /// them. A credential id found in two databases, or twice in one, is one
    /// candidate, from the first. A database that is locked, or whose file
    /// changed, has none.
    ///
    /// Each database is read under its own guard, which is dropped before this
    /// returns: nothing holds the core's lock across an approval.
    pub(super) fn candidates(&self, site: &str, allow: &[Vec<u8>]) -> Vec<Candidate> {
        let mut candidates: Vec<Candidate> = Vec::new();
        for config in self
            .databases
            .configs()
            .iter()
            .filter(|config| config.serve_passkeys)
        {
            let Ok(open) = self.databases.open(&config.name) else {
                continue;
            };
            let unlock = open.unlock_token();
            for passkey in passkeys::answering(&open, site, allow) {
                let held = candidates
                    .iter()
                    .any(|held| held.passkey.credential_id == passkey.credential_id);
                if !held {
                    candidates.push(Candidate {
                        db: config.name.clone(),
                        unlock: unlock.clone(),
                        passkey,
                    });
                }
            }
        }
        candidates.truncate(MAX_ACCOUNTS);
        candidates
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::databases::testing::TestEntry;
    use crate::frontends::browser::testing::{Fixture, passkey_fixture};
    use crate::passkeys::testing::{self, Armour, id_text, passkey_entry};

    fn key() -> String {
        testing::pem(&testing::es256_der(), Armour::Lines)
    }

    /// A passkey for `site` with the credential id `id`, titled `title`.
    fn passkey(title: &str, site: &str, id: &str) -> TestEntry {
        TestEntry::new(title)
            .field("KPEX_PASSKEY_RELYING_PARTY", site)
            .field("KPEX_PASSKEY_CREDENTIAL_ID", &id_text(id.as_bytes()))
            .field("KPEX_PASSKEY_USER_HANDLE", &id_text(b"handle"))
            .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", &key())
    }

    fn titles(candidates: &[Candidate]) -> Vec<(String, Option<String>)> {
        candidates
            .iter()
            .map(|candidate| (candidate.db.clone(), candidate.passkey.title.clone()))
            .collect()
    }

    fn named(db: &str, title: &str) -> (String, Option<String>) {
        (db.to_string(), Some(title.to_string()))
    }

    /// `personal`, `work` and `private` in this order, `private` not serving
    /// passkeys, each unlocked and holding `entries`.
    fn fixture_with(
        personal: Vec<TestEntry>,
        work: Vec<TestEntry>,
        private: Vec<TestEntry>,
    ) -> Fixture {
        let fx = passkey_fixture(&[("personal", true), ("work", true), ("private", false)]);
        fx.databases.install_for_test("personal", personal);
        fx.databases.install_for_test("work", work);
        fx.databases.install_for_test("private", private);
        fx
    }

    /// The passkeys of the databases that serve them come in config order,
    /// then entry order, and a database that doesn't opt in has none.
    #[test]
    fn candidates_are_the_passkeys_of_the_databases_that_serve_them() {
        let fx = fixture_with(
            vec![
                passkey("p1", "example.org", "a"),
                passkey("elsewhere", "other.example", "b"),
                passkey("p2", "example.org", "c"),
            ],
            vec![passkey("w1", "example.org", "d")],
            vec![passkey("private", "example.org", "e")],
        );

        let candidates = fx.api.candidates("example.org", &[]);

        assert_eq!(
            titles(&candidates),
            [
                named("personal", "p1"),
                named("personal", "p2"),
                named("work", "w1")
            ]
        );
    }

    /// A passkey answers for its own site and no other, and for an allow list
    /// only those on it.
    #[test]
    fn only_the_passkeys_that_answer_the_request_are_candidates() {
        let fx = fixture_with(
            vec![
                passkey("a", "example.org", "a"),
                passkey("b", "example.org", "b"),
                passkey("sub", "app.example.org", "c"),
            ],
            vec![],
            vec![],
        );

        assert_eq!(
            titles(&fx.api.candidates("app.example.org", &[])),
            [named("personal", "sub")]
        );
        assert_eq!(
            titles(&fx.api.candidates("example.org", &[b"b".to_vec()])),
            [named("personal", "b")]
        );
        assert!(fx.api.candidates("example.com", &[]).is_empty());
        assert!(
            fx.api
                .candidates("example.org", &[b"other".to_vec()])
                .is_empty()
        );
    }

    /// One credential id in two databases, or twice in one, is one candidate:
    /// the first.
    #[test]
    fn a_credential_id_is_one_candidate_from_the_first_database_that_has_it() {
        let fx = fixture_with(
            vec![
                passkey("first", "example.org", "same"),
                passkey("copy", "example.org", "same"),
            ],
            vec![
                passkey("work copy", "example.org", "same"),
                passkey("work own", "example.org", "different"),
            ],
            vec![],
        );

        assert_eq!(
            titles(&fx.api.candidates("example.org", &[])),
            [named("personal", "first"), named("work", "work own")]
        );
    }

    /// A locked database, one whose file changed and one that is
    /// unconfigured have none, and the others are still read.
    #[test]
    fn a_locked_database_has_no_candidates() {
        let fx = fixture_with(
            vec![passkey("p", "example.org", "a")],
            vec![passkey("w", "example.org", "b")],
            vec![],
        );
        fx.databases.lock("personal").expect("configured");
        assert_eq!(
            titles(&fx.api.candidates("example.org", &[])),
            [named("work", "w")]
        );

        fx.databases.change_file_for_test("work");
        assert!(fx.api.candidates("example.org", &[]).is_empty());
    }

    /// Each carries the token of its own database's unlock, which that
    /// database's lock cancels and no other's does.
    #[test]
    fn a_candidate_carries_the_unlock_of_its_database() {
        let fx = fixture_with(
            vec![passkey("p", "example.org", "a")],
            vec![passkey("w", "example.org", "b")],
            vec![],
        );
        let candidates = fx.api.candidates("example.org", &[]);
        assert!(candidates.iter().all(|c| !c.unlock.is_cancelled()));

        fx.databases.lock("work").expect("configured");

        assert!(!candidates[0].unlock.is_cancelled());
        assert!(candidates[1].unlock.is_cancelled());
    }

    /// The first twenty, in config order and then entry order, and no more.
    #[test]
    fn at_most_twenty_accounts_are_listed() {
        let entries = |db: &str, count: usize| {
            (0..count)
                .map(|n| passkey(&format!("{db}{n:02}"), "example.org", &format!("{db}{n}")))
                .collect::<Vec<_>>()
        };
        let fx = fixture_with(entries("p", 15), entries("w", 15), vec![]);

        let candidates = fx.api.candidates("example.org", &[]);

        assert_eq!(candidates.len(), MAX_ACCOUNTS);
        let mut expected: Vec<_> = (0..15)
            .map(|n| named("personal", &format!("p{n:02}")))
            .collect();
        expected.extend((0..5).map(|n| named("work", &format!("w{n:02}"))));
        assert_eq!(titles(&candidates), expected);

        // Twenty exactly are all listed.
        let fx = fixture_with(entries("p", 20), vec![], vec![]);
        assert_eq!(fx.api.candidates("example.org", &[]).len(), 20);
        let fx = fixture_with(entries("p", 21), vec![], vec![]);
        assert_eq!(fx.api.candidates("example.org", &[]).len(), 20);
    }

    /// A passkey whose entry is a login too, and one that isn't served, is
    /// handled as `passkeys` handles it.
    #[test]
    fn a_passkey_that_cannot_sign_is_no_candidate() {
        let fx = fixture_with(
            vec![
                passkey_entry("garbage", "example.org", "not a key"),
                passkey_entry("ok", "example.org", &key()).field("Password", "hunter2"),
            ],
            vec![],
            vec![],
        );

        assert_eq!(
            titles(&fx.api.candidates("example.org", &[])),
            [named("personal", "ok")]
        );
    }
}
