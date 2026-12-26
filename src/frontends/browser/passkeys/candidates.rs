//! Which passkeys can answer a sign-in, and where they are: the databases that
//! serve passkeys and are unlocked, each asked through
//! [`passkeys::answering`](crate::passkeys::answering). For a page that waits
//! for a passkey only the databases that have `autofill` on for the site are
//! asked. Each candidate also carries the two facts that decide whether signing
//! in with it asks the user, read when its database is: what its site's
//! `confirm` says, and whether the user approved it earlier in this unlock.

use crate::cancel::CancelToken;
use crate::config::{Confirm, DatabaseConfig};
use crate::databases::OpenError;
use crate::frontends::browser::Api;
use crate::passkeys::{self, Passkey};

/// The most accounts the approval prompt lists. A longer list is no use to
/// choose from, and every line goes to the prompt program before it answers.
/// Twenty is a number chosen, as many as a search answers with, not one derived
/// from a measurement.
pub(super) const MAX_ACCOUNTS: usize = 20;

/// A passkey that can answer a sign-in, and where it is.
#[derive(Debug, Clone)]
pub(super) struct Candidate {
    /// The database that holds it.
    pub(super) db: String,
    /// Cancelled when that database locks, which ends an approval that was for
    /// this passkey, and tells a signature whose approval was for another
    /// unlock that it is.
    pub(super) unlock: CancelToken,
    pub(super) passkey: Passkey,
    /// What its site's `[[database.passkey]]` in `db` says, `"always"` if none
    /// does.
    pub(super) confirm: Confirm,
    /// Whether the user approved it earlier in the unlock it was found in.
    /// Only a passkey whose `confirm` is `"once"` is ever approved that way.
    pub(super) approved_earlier: bool,
}

impl Candidate {
    /// Whether signing in with it, when it is the only thing to choose, asks
    /// the user: always for `"always"`, until it is approved for `"once"`,
    /// never for `"never"`.
    pub(super) fn asks(&self) -> bool {
        match self.confirm {
            Confirm::Always => true,
            Confirm::Once => !self.approved_earlier,
            Confirm::Never => false,
        }
    }
}

/// Whether the database of `config` is asked about a sign-in to `site`: it
/// serves passkeys and, for a page that waits for a passkey, has `autofill` on
/// for `site` (its `autofill_passkeys`, or its override's `autofill`). Decided
/// from the config alone, so a database that isn't asked is neither read nor
/// offered for unlock.
fn counts(config: &DatabaseConfig, site: &str, waiting: bool) -> bool {
    config.serve_passkeys && (!waiting || config.passkey_settings(site).autofill)
}

impl Api {
    /// The passkeys that can answer a sign-in to `site` with `allow` as the
    /// credential ids the site accepts: those of the unlocked databases that
    /// are asked (see `counts`: with `waiting`, a page that waits for a passkey,
    /// only those with `autofill` for `site`), in config order, then entry
    /// order, as [`passkeys::answering`] finds them there, and at most
    /// [`MAX_ACCOUNTS`] of them. A credential id found in two databases, or
    /// twice in one, is one candidate, from the first. And the names of the
    /// databases that are asked and could not be read, in config order: locked,
    /// or changed since their unlock, which the read locks.
    ///
    /// Each database is read under its own guard, which is dropped before this
    /// returns: nothing holds the core's lock across an approval.
    pub(super) fn candidates(
        &self,
        site: &str,
        allow: &[Vec<u8>],
        waiting: bool,
    ) -> (Vec<Candidate>, Vec<String>) {
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut locked = Vec::new();
        for config in self
            .databases
            .configs()
            .iter()
            .filter(|config| counts(config, site, waiting))
        {
            match self.candidates_in(&config.name, site, allow) {
                Ok(found) => {
                    for candidate in found {
                        if !holds(&candidates, &candidate.passkey) {
                            candidates.push(candidate);
                        }
                    }
                }
                Err(OpenError::Locked | OpenError::Stale) => locked.push(config.name.clone()),
                Err(OpenError::UnknownDb) => {}
            }
        }
        candidates.truncate(MAX_ACCOUNTS);
        (candidates, locked)
    }

    /// The passkeys of the database `db` that can answer, as [`Api::candidates`]
    /// finds them there, each with the token of the unlock they were found in,
    /// what `db`'s config says of `site`'s `confirm`, and whether the user
    /// approved it in that unlock: a credential id found twice is one
    /// candidate, and at most [`MAX_ACCOUNTS`]. `Err` if the database can't be
    /// read.
    pub(super) fn candidates_in(
        &self,
        db: &str,
        site: &str,
        allow: &[Vec<u8>],
    ) -> Result<Vec<Candidate>, OpenError> {
        let confirm = self
            .databases
            .configs()
            .iter()
            .find(|config| config.name == db)
            .ok_or(OpenError::UnknownDb)?
            .passkey_settings(site)
            .confirm;
        let open = self.databases.open(db)?;
        let unlock = open.unlock_token();
        let mut found: Vec<Candidate> = Vec::new();
        for passkey in passkeys::answering(&open, site, allow) {
            if !holds(&found, &passkey) {
                found.push(Candidate {
                    db: db.to_string(),
                    unlock: unlock.clone(),
                    approved_earlier: self.passkey_approvals.holds(&open, &passkey),
                    passkey,
                    confirm,
                });
            }
        }
        found.truncate(MAX_ACCOUNTS);
        Ok(found)
    }
}

/// Whether one of `candidates` is the passkey `passkey`: they have one
/// credential id.
fn holds(candidates: &[Candidate], passkey: &Passkey) -> bool {
    candidates
        .iter()
        .any(|held| held.passkey.credential_id == passkey.credential_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PasskeySettings;
    use crate::databases::testing::TestEntry;
    use crate::frontends::browser::testing::{
        Fixture, passkey_entry, passkey_fixture, passkey_fixture_confirming,
        passkey_fixture_overriding,
    };
    use crate::lock_cause::LockCause;
    use crate::passkeys::Algorithm;

    /// What a site's override says when it sets `autofill` and nothing else.
    fn autofilling() -> PasskeySettings {
        PasskeySettings {
            autofill: true,
            ..PasskeySettings::default()
        }
    }

    /// The candidates of `fx`'s databases, without the names of those that
    /// couldn't be read.
    fn candidates_of(fx: &Fixture, site: &str, allow: &[Vec<u8>]) -> Vec<Candidate> {
        fx.api.candidates(site, allow, false).0
    }

    fn accounts(candidates: &[Candidate]) -> Vec<(String, String)> {
        candidates
            .iter()
            .map(|candidate| (candidate.db.clone(), candidate.passkey.account.clone()))
            .collect()
    }

    fn named(db: &str, account: &str) -> (String, String) {
        (db.to_string(), account.to_string())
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
                passkey_entry("p1", "example.org", "a", Algorithm::Es256),
                passkey_entry("elsewhere", "other.example", "b", Algorithm::Es256),
                passkey_entry("p2", "example.org", "c", Algorithm::Es256),
            ],
            vec![passkey_entry("w1", "example.org", "d", Algorithm::Es256)],
            vec![passkey_entry(
                "private",
                "example.org",
                "e",
                Algorithm::Es256,
            )],
        );

        let candidates = candidates_of(&fx, "example.org", &[]);

        assert_eq!(
            accounts(&candidates),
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
                passkey_entry("a", "example.org", "a", Algorithm::Es256),
                passkey_entry("b", "example.org", "b", Algorithm::Es256),
                passkey_entry("sub", "app.example.org", "c", Algorithm::Es256),
            ],
            vec![],
            vec![],
        );

        assert_eq!(
            accounts(&candidates_of(&fx, "app.example.org", &[])),
            [named("personal", "sub")]
        );
        assert_eq!(
            accounts(&candidates_of(&fx, "example.org", &[b"b".to_vec()])),
            [named("personal", "b")]
        );
        assert!(candidates_of(&fx, "example.com", &[]).is_empty());
        assert!(candidates_of(&fx, "example.org", &[b"other".to_vec()]).is_empty());
    }

    /// One credential id in two databases, or twice in one, is one candidate:
    /// the first.
    #[test]
    fn a_credential_id_is_one_candidate_from_the_first_database_that_has_it() {
        let fx = fixture_with(
            vec![
                passkey_entry("first", "example.org", "same", Algorithm::Es256),
                passkey_entry("copy", "example.org", "same", Algorithm::Es256),
            ],
            vec![
                passkey_entry("work copy", "example.org", "same", Algorithm::Es256),
                passkey_entry("work own", "example.org", "different", Algorithm::Es256),
            ],
            vec![],
        );

        assert_eq!(
            accounts(&candidates_of(&fx, "example.org", &[])),
            [named("personal", "first"), named("work", "work own")]
        );
    }

    /// A locked database, one whose file changed and one that is
    /// unconfigured have none, and the others are still read.
    #[test]
    fn a_locked_database_has_no_candidates() {
        let fx = fixture_with(
            vec![passkey_entry("p", "example.org", "a", Algorithm::Es256)],
            vec![passkey_entry("w", "example.org", "b", Algorithm::Es256)],
            vec![],
        );
        fx.databases
            .lock("personal", LockCause::UserRequest)
            .expect("configured");
        assert_eq!(
            accounts(&candidates_of(&fx, "example.org", &[])),
            [named("work", "w")]
        );

        fx.databases.change_file_for_test("work");
        assert!(candidates_of(&fx, "example.org", &[]).is_empty());
    }

    /// Each carries the token of its own database's unlock, which that
    /// database's lock cancels and no other's does.
    #[test]
    fn a_candidate_carries_the_unlock_of_its_database() {
        let fx = fixture_with(
            vec![passkey_entry("p", "example.org", "a", Algorithm::Es256)],
            vec![passkey_entry("w", "example.org", "b", Algorithm::Es256)],
            vec![],
        );
        let candidates = candidates_of(&fx, "example.org", &[]);
        assert!(candidates.iter().all(|c| !c.unlock.is_cancelled()));

        fx.databases
            .lock("work", LockCause::UserRequest)
            .expect("configured");

        assert!(!candidates[0].unlock.is_cancelled());
        assert!(candidates[1].unlock.is_cancelled());
    }

    /// The first twenty, in config order and then entry order, and no more.
    #[test]
    fn at_most_twenty_accounts_are_listed() {
        let entries = |db: &str, count: usize| {
            (0..count)
                .map(|n| {
                    passkey_entry(
                        &format!("{db}{n:02}"),
                        "example.org",
                        &format!("{db}{n}"),
                        Algorithm::Es256,
                    )
                })
                .collect::<Vec<_>>()
        };
        let fx = fixture_with(entries("p", 15), entries("w", 15), vec![]);

        let candidates = candidates_of(&fx, "example.org", &[]);

        assert_eq!(candidates.len(), MAX_ACCOUNTS);
        let mut expected: Vec<_> = (0..15)
            .map(|n| named("personal", &format!("p{n:02}")))
            .collect();
        expected.extend((0..5).map(|n| named("work", &format!("w{n:02}"))));
        assert_eq!(accounts(&candidates), expected);

        // Twenty exactly are all listed.
        let fx = fixture_with(entries("p", 20), vec![], vec![]);
        assert_eq!(candidates_of(&fx, "example.org", &[]).len(), 20);
        let fx = fixture_with(entries("p", 21), vec![], vec![]);
        assert_eq!(candidates_of(&fx, "example.org", &[]).len(), 20);
    }

    /// A passkey whose entry is a login too, and one that isn't served, is
    /// handled as `passkeys` handles it.
    #[test]
    fn a_passkey_that_cannot_sign_is_no_candidate() {
        let fx = fixture_with(
            vec![
                passkey_entry("garbage", "example.org", "garbage", Algorithm::Es256)
                    .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", "not a key"),
                passkey_entry("ok", "example.org", "ok", Algorithm::Es256)
                    .field("Password", "hunter2"),
            ],
            vec![],
            vec![],
        );

        assert_eq!(
            accounts(&candidates_of(&fx, "example.org", &[])),
            [named("personal", "ok")]
        );
    }

    /// The databases that serve passkeys and couldn't be read are named, in
    /// config order, whether or not they hold anything for the site: a
    /// locked one, and one whose file changed, which the read locks. One that
    /// doesn't serve passkeys is in neither list.
    #[test]
    fn the_databases_that_could_not_be_read_are_named() {
        let fx = fixture_with(
            vec![passkey_entry("p", "example.org", "a", Algorithm::Es256)],
            vec![passkey_entry("w", "other.example", "b", Algorithm::Es256)],
            vec![passkey_entry("x", "example.org", "c", Algorithm::Es256)],
        );
        assert_eq!(
            fx.api.candidates("example.org", &[], false).1,
            Vec::<String>::new()
        );

        fx.databases
            .lock("work", LockCause::UserRequest)
            .expect("configured");
        fx.databases
            .lock("private", LockCause::UserRequest)
            .expect("configured");
        let (candidates, unread) = fx.api.candidates("example.org", &[], false);
        assert_eq!(accounts(&candidates), [named("personal", "p")]);
        assert_eq!(unread, ["work"]);

        fx.databases.change_file_for_test("personal");
        let (candidates, unread) = fx.api.candidates("example.org", &[], false);
        assert!(candidates.is_empty());
        assert_eq!(unread, ["personal", "work"]);
    }

    /// One database's candidates, each with the token of the unlock they were
    /// found in, a credential id found twice once and at most twenty, and an
    /// error for a database that can't be read.
    #[test]
    fn the_candidates_of_one_database_are_read_from_it_alone() {
        let fx = fixture_with(
            vec![
                passkey_entry("first", "example.org", "same", Algorithm::Es256),
                passkey_entry("copy", "example.org", "same", Algorithm::Es256),
                passkey_entry("other", "example.org", "other", Algorithm::Es256),
            ],
            vec![passkey_entry("w", "example.org", "w", Algorithm::Es256)],
            vec![],
        );

        let found = fx
            .api
            .candidates_in("personal", "example.org", &[])
            .expect("read");

        assert_eq!(
            accounts(&found),
            [named("personal", "first"), named("personal", "other")]
        );
        assert!(found.iter().all(|c| !c.unlock.is_cancelled()));
        fx.databases
            .lock("personal", LockCause::UserRequest)
            .expect("configured");
        assert!(found.iter().all(|c| c.unlock.is_cancelled()));
        assert_eq!(
            fx.api.candidates_in("personal", "example.org", &[]).err(),
            Some(OpenError::Locked)
        );
        assert_eq!(
            fx.api.candidates_in("nope", "example.org", &[]).err(),
            Some(OpenError::UnknownDb)
        );

        let many: Vec<_> = (0..25)
            .map(|n| {
                passkey_entry(
                    &format!("a{n:02}"),
                    "example.org",
                    &format!("id{n:02}"),
                    Algorithm::Es256,
                )
            })
            .collect();
        let fx = fixture_with(many, vec![], vec![]);
        let found = fx
            .api
            .candidates_in("personal", "example.org", &[])
            .expect("read");
        assert_eq!(found.len(), MAX_ACCOUNTS);
    }

    /// A database is asked about a sign-in if it serves passkeys and, for a
    /// page that waits, its override for the site sets `autofill`: a database
    /// that doesn't serve passkeys is never asked, and `autofill` for another
    /// site, or none, doesn't count.
    #[test]
    fn a_database_counts_if_it_serves_passkeys_and_for_a_page_that_waits_has_autofill() {
        let fx = passkey_fixture_overriding(
            &[
                ("on", true),
                ("off", true),
                ("other", true),
                ("bare", true),
                ("private", false),
            ],
            &[
                ("on", "example.org", autofilling()),
                ("off", "example.org", PasskeySettings::default()),
                ("other", "other.example", autofilling()),
                ("private", "example.org", autofilling()),
            ],
        );

        let counted = |site: &str, waiting: bool| -> Vec<String> {
            fx.databases
                .configs()
                .iter()
                .filter(|config| counts(config, site, waiting))
                .map(|config| config.name.clone())
                .collect()
        };

        assert_eq!(
            counted("example.org", false),
            ["on", "off", "other", "bare"]
        );
        assert_eq!(counted("example.org", true), ["on"]);
        assert_eq!(counted("other.example", true), ["other"]);
        assert!(counted("example.com", true).is_empty());
        assert!(counted("app.example.org", true).is_empty());
    }

    /// A page that waits is answered by the databases that set `autofill` for
    /// its site alone, whatever the others hold, and a locked one that doesn't
    /// is not among those that could not be read.
    #[test]
    fn a_page_that_waits_asks_only_the_databases_that_autofill_its_site() {
        let fx = passkey_fixture_overriding(
            &[("personal", true), ("work", true), ("archive", true)],
            &[
                ("personal", "example.org", autofilling()),
                ("archive", "example.org", autofilling()),
            ],
        );
        for (name, account) in [("personal", "p"), ("work", "w"), ("archive", "a")] {
            fx.databases.install_for_test(
                name,
                vec![passkey_entry(
                    account,
                    "example.org",
                    account,
                    Algorithm::Es256,
                )],
            );
        }

        let (waiting, unread) = fx.api.candidates("example.org", &[], true);
        assert_eq!(
            accounts(&waiting),
            [named("personal", "p"), named("archive", "a")]
        );
        assert!(unread.is_empty());
        assert_eq!(
            accounts(&candidates_of(&fx, "example.org", &[])),
            [
                named("personal", "p"),
                named("work", "w"),
                named("archive", "a")
            ]
        );

        fx.databases
            .lock("work", LockCause::UserRequest)
            .expect("configured");
        fx.databases
            .lock("archive", LockCause::UserRequest)
            .expect("configured");
        let (waiting, unread) = fx.api.candidates("example.org", &[], true);
        assert_eq!(accounts(&waiting), [named("personal", "p")]);
        assert_eq!(unread, ["archive"]);
        let (asking, unread) = fx.api.candidates("example.org", &[], false);
        assert_eq!(accounts(&asking), [named("personal", "p")]);
        assert_eq!(unread, ["work", "archive"]);
    }

    /// A passkey asks unless its `confirm` says otherwise: `"always"` every
    /// time, `"once"` until it is approved, `"never"` not at all.
    #[test]
    fn a_candidate_asks_as_its_confirm_says() {
        let source = crate::cancel::CancelSource::new();
        for (confirm, approved_earlier, asks) in [
            (Confirm::Always, false, true),
            (Confirm::Always, true, true),
            (Confirm::Once, false, true),
            (Confirm::Once, true, false),
            (Confirm::Never, false, false),
            (Confirm::Never, true, false),
        ] {
            let candidate = Candidate {
                confirm,
                approved_earlier,
                ..crate::frontends::browser::passkeys::testing::candidate(
                    "personal",
                    "alice",
                    &source.token(),
                )
            };
            assert_eq!(
                candidate.asks(),
                asks,
                "{confirm}, approved earlier: {approved_earlier}"
            );
        }
    }

    /// Each candidate carries what its own database's config says of its site,
    /// and nothing of another database's; a site that has no override is
    /// `"always"`.
    #[test]
    fn a_candidate_carries_the_confirm_of_its_own_database() {
        let fx = passkey_fixture_confirming(
            &[("personal", true), ("work", true), ("private", false)],
            &[
                ("personal", "example.org", Confirm::Never),
                ("work", "example.org", Confirm::Once),
                ("work", "other.example", Confirm::Never),
            ],
        );
        fx.databases.install_for_test(
            "personal",
            vec![
                passkey_entry("p", "example.org", "a", Algorithm::Es256),
                passkey_entry("q", "other.example", "b", Algorithm::Es256),
            ],
        );
        fx.databases.install_for_test(
            "work",
            vec![
                passkey_entry("w", "example.org", "c", Algorithm::Es256),
                passkey_entry("x", "other.example", "d", Algorithm::Es256),
            ],
        );
        fx.databases.install_for_test("private", vec![]);

        let confirms = |site: &str| {
            candidates_of(&fx, site, &[])
                .iter()
                .map(|candidate| {
                    (
                        candidate.db.clone(),
                        candidate.passkey.account.clone(),
                        candidate.confirm,
                    )
                })
                .collect::<Vec<_>>()
        };

        assert_eq!(
            confirms("example.org"),
            [
                ("personal".to_string(), "p".to_string(), Confirm::Never),
                ("work".to_string(), "w".to_string(), Confirm::Once),
            ]
        );
        assert_eq!(
            confirms("other.example"),
            [
                ("personal".to_string(), "q".to_string(), Confirm::Always),
                ("work".to_string(), "x".to_string(), Confirm::Never),
            ]
        );
        let found = fx
            .api
            .candidates_in("work", "example.org", &[])
            .expect("read");
        assert_eq!(found[0].confirm, Confirm::Once);
    }

    /// A candidate is `approved_earlier` when the approvals hold its passkey
    /// for the unlock it was found in, and not otherwise.
    #[test]
    fn a_candidate_says_whether_the_user_approved_it_earlier_in_its_unlock() {
        let fx = passkey_fixture(&[("personal", true), ("work", true)]);
        fx.unlock_file_holding(
            "personal",
            vec![
                passkey_entry("a", "example.org", "id-a", Algorithm::Es256),
                passkey_entry("b", "example.org", "id-b", Algorithm::Es256),
            ],
        );
        fx.databases.install_for_test("work", vec![]);
        let approved = |fx: &Fixture| -> Vec<(String, bool)> {
            candidates_of(fx, "example.org", &[])
                .iter()
                .map(|candidate| {
                    (
                        candidate.passkey.account.clone(),
                        candidate.approved_earlier,
                    )
                })
                .collect()
        };
        assert_eq!(
            approved(&fx),
            [("a".to_string(), false), ("b".to_string(), false)]
        );

        let first = candidates_of(&fx, "example.org", &[]).remove(0);
        {
            let open = fx.databases.open("personal").expect("unlocked");
            fx.api.passkey_approvals.grant(&open, &first.passkey);
        }
        assert_eq!(
            approved(&fx),
            [("a".to_string(), true), ("b".to_string(), false)]
        );

        fx.databases
            .lock("personal", LockCause::UserRequest)
            .expect("configured");
        fx.unlock("personal");
        assert_eq!(
            approved(&fx),
            [("a".to_string(), false), ("b".to_string(), false)]
        );
    }
}
