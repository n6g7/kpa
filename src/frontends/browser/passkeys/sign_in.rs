//! The sign-in flow, after the gate (`docs/browser.md` § 7.5): the request is
//! checked, the passkeys that can answer are found, the locked databases that
//! could are offered, the user approves one on screen (unlocking a database
//! first, if that is what they chose), it signs, and a line is logged.
//!
//! Each step decides or does one thing, and none repeats another's. Asking only
//! asks: it brings back which passkey the user approved, or why none was. The
//! flow is two stages in a straight line: a first question, and if its answer
//! was an unlock, the unlock and a second question about that database's
//! passkeys alone. Signing has no authorization in it: the check that the
//! approval is still good, which is that the unlock the passkey was found in
//! is still the database's, is this flow's, made in the same hold of the
//! database as the signature. No guard of a database is held across a prompt.

use std::io;

use super::candidates::Candidate;
use super::client_data::ClientData;
use super::prompts::{Menu, Pick, lone_unlock, menu, unlock_question};
use super::site;
use crate::authn::Requester;
use crate::cancel::CancelToken;
use crate::frontends::browser::Api;
use crate::frontends::browser::proto::{Error, SignInRequest, SignedIn};
use crate::frontends::browser::unlock::NotUnlocked;
use crate::log;
use crate::passkeys::Assertion;
use crate::prompt::Declined;

/// Why a request that had passkeys to answer it was not signed, as the log
/// line says it. All but the user's choice of another authenticator are a
/// refusal to the browser.
#[derive(Debug, thiserror::Error)]
enum NotSigned {
    #[error("the user chose another authenticator")]
    AnotherAuthenticator,
    #[error("approval {0}")]
    NotApproved(Declined),
    #[error("the approval prompt failed: {0}")]
    PromptFailed(io::Error),
    #[error("{0}")]
    NotUnlocked(NotUnlocked),
    #[error("the requester left")]
    RequesterLeft,
    #[error("the database was locked or changed, or unlocked again, meanwhile")]
    Locked,
    #[error("the database holds no passkey for the site once unlocked")]
    NothingOnceUnlocked,
    #[error("the passkey's entry could not sign")]
    SigningFailed,
}

impl From<NotSigned> for Error {
    fn from(not_signed: NotSigned) -> Error {
        match not_signed {
            NotSigned::AnotherAuthenticator => Error::AnotherAuthenticator,
            NotSigned::NotApproved(_)
            | NotSigned::PromptFailed(_)
            | NotSigned::NotUnlocked(_)
            | NotSigned::RequesterLeft
            | NotSigned::Locked
            | NotSigned::NothingOnceUnlocked
            | NotSigned::SigningFailed => Error::Refused,
        }
    }
}

impl Api {
    /// One `passkey_sign_in` request, which has passed the gate, to its answer.
    ///
    /// - `site_mismatch` for a request kpa doesn't serve (`site::serves`),
    ///   decided from the request alone;
    /// - `not_found` if no unlocked database that serves passkeys has a
    ///   passkey that answers it, and no locked one is offered, with no prompt;
    /// - otherwise the user is asked which passkey signs, or whether to unlock
    ///   the one locked database that could, and the answer is the assertion
    ///   if they approved a passkey that is still good, `another_authenticator`
    ///   if they asked for another, and `refused` for any other end.
    ///
    /// A locked database is offered when its cache of hashes holds a passkey
    /// for the site that no candidate is already (`locked_on_offer`). Picking
    /// one unlocks it on screen, and the request goes on with that database's
    /// passkeys alone.
    ///
    /// `requester_left` makes the token that is cancelled when the requester
    /// leaves, which ends the prompt, and nothing is signed for a requester
    /// that has: nobody is left to take the answer. It is called once, just
    /// before the first prompt is raised, and not at all for a request answered
    /// without one: watching a requester costs a thread, and most requests a
    /// client sends are for sites that have no passkey here. The unlock's
    /// prompt ends with it too, but a password already typed unlocks the
    /// database all the same.
    ///
    /// A sign-in the user approved counts as activity for its database. A
    /// refusal doesn't. One sign-in that was signed, and one refused after a
    /// prompt was up, are logged with the site's id and the databases; a
    /// request handed back to the browser, and one whose requester left, are
    /// logged at `debug` and without the site: a client is expected to send
    /// kpa the passkey requests of every site, and the log is no record of
    /// them.
    pub(in crate::frontends::browser) fn passkey_sign_in(
        &self,
        request: &SignInRequest,
        requester: &Requester,
        requester_left: impl FnOnce() -> CancelToken,
    ) -> Result<SignedIn, Error> {
        let SignInRequest {
            origin,
            top_origin,
            site,
            allow,
            challenge,
        } = request;
        if !site::serves(origin, top_origin, site) {
            log::debug(format_args!(
                "passkey sign-in handed back: not a request kpa serves"
            ));
            return Err(Error::SiteMismatch);
        }
        let (candidates, locked) = self.candidates(site, allow);
        let unlockable = self.locked_on_offer(locked, site, allow, &candidates);
        if candidates.is_empty() && unlockable.is_empty() {
            log::debug(format_args!(
                "passkey sign-in handed back: no passkey for the site"
            ));
            return Err(Error::NoPasskey);
        }

        let left = requester_left();
        let (outcome, databases) =
            match self.chosen(site, allow, &candidates, &unlockable, requester, &left) {
                Ok(chosen) => (
                    self.signed(&chosen, ClientData::new(challenge, origin)),
                    vec![chosen.db],
                ),
                Err(not_signed) => (Err(not_signed), databases_of(&candidates, &unlockable)),
            };
        log_outcome(site, &databases, &outcome);
        outcome.map_err(Error::from)
    }

    /// The passkey the user approved to sign in to `site`, or why none was:
    /// the one they picked among `candidates`; or, if they chose to unlock a
    /// database of `unlockable` (or it was the only thing to ask), the one they
    /// approved among that database's, once it is unlocked.
    fn chosen(
        &self,
        site: &str,
        allow: &[Vec<u8>],
        candidates: &[Candidate],
        unlockable: &[String],
        requester: &Requester,
        left: &CancelToken,
    ) -> Result<Candidate, NotSigned> {
        let lone = lone_unlock(candidates, unlockable);
        let first = match lone {
            Some(db) => Pick::Unlock(db),
            None => self.asked(&menu(site, candidates, unlockable), candidates, left)?,
        };
        let Pick::Unlock(db) = first else {
            return account_of(first);
        };

        self.unlock_to_sign_in(db, site, lone.is_some(), requester, left)?;
        let alone = self
            .candidates_in(db, site, allow)
            .map_err(|_| NotSigned::Locked)?;
        if alone.is_empty() {
            return Err(NotSigned::NothingOnceUnlocked);
        }
        let second = self.asked(&menu(site, &alone, &[]), &alone, left)?;
        account_of(second)
    }

    /// Asks the user `menu` and brings back what they picked, or why they
    /// picked nothing. The prompt ends with a lock of any database `candidates`
    /// are in, and when the requester leaves. A requester that has left is
    /// never given an approval, whatever the prompt came to: an answer that
    /// came as it left is not taken.
    fn asked<'a>(
        &self,
        menu: &Menu<'a>,
        candidates: &[Candidate],
        left: &CancelToken,
    ) -> Result<Pick<'a>, NotSigned> {
        let mut cancels_prompt = unlocks_of(candidates);
        cancels_prompt.push(left.clone());
        let asked = self
            .passkey_prompt
            .ask(&menu.question, &CancelToken::any(&cancels_prompt));
        if left.is_cancelled() {
            return Err(NotSigned::RequesterLeft);
        }
        let line = asked
            .map_err(NotSigned::PromptFailed)?
            .answered()
            .map_err(NotSigned::NotApproved)?;
        Ok(menu.pick(line))
    }

    /// Unlocks the database `db` on screen to sign in to `site`, as the popup's
    /// unlock does, and with the prompt ended by the requester leaving too. A
    /// requester that has left is told so, whatever came of the unlock: a
    /// password typed as it left does unlock the database, and nothing more is
    /// done. `lone` says that the unlock prompt was the first thing the user
    /// was asked.
    fn unlock_to_sign_in(
        &self,
        db: &str,
        site: &str,
        lone: bool,
        requester: &Requester,
        left: &CancelToken,
    ) -> Result<(), NotSigned> {
        let unlocked = self.unlock_on_screen(
            db,
            requester,
            &unlock_question(db, site),
            std::slice::from_ref(left),
        );
        if left.is_cancelled() {
            return Err(NotSigned::RequesterLeft);
        }
        unlocked.map_err(|not_unlocked| unlock_ended(not_unlocked, lone))
    }

    /// Signs in with the passkey the user approved, if the unlock it was found
    /// in is still its database's. The token of that unlock is read under the
    /// same hold of the database as the signature, so a lock after the approval
    /// is seen, and so is one followed by an unlock, whose token is another.
    /// An answered sign-in is activity for the database.
    fn signed(&self, chosen: &Candidate, client_data: ClientData) -> Result<SignedIn, NotSigned> {
        let mut open = self
            .databases
            .open(&chosen.db)
            .map_err(|_| NotSigned::Locked)?;
        if chosen.unlock.is_cancelled() {
            return Err(NotSigned::Locked);
        }
        let Assertion {
            credential_id,
            authenticator_data,
            signature,
            user_handle,
        } = Assertion::sign(&open, &chosen.passkey, &client_data.hash)
            .ok_or(NotSigned::SigningFailed)?;
        open.touch();
        Ok(SignedIn {
            credential_id,
            client_data: client_data.json,
            authenticator_data,
            signature,
            user_handle,
        })
    }
}

/// The passkey a pick is, or why it is none. A pick that is an unlock is
/// none: the one menu this reads has no line for one, and a line it doesn't
/// have is a denial, as an out-of-range one is.
fn account_of(pick: Pick<'_>) -> Result<Candidate, NotSigned> {
    match pick {
        Pick::Account(chosen) => Ok(chosen.clone()),
        Pick::AnotherAuthenticator => Err(NotSigned::AnotherAuthenticator),
        Pick::Deny | Pick::Unlock(_) => Err(NotSigned::NotApproved(Declined::Denied)),
    }
}

/// What an unlock that ended without a database means for the sign-in. A
/// dismissed prompt that was the first question, a password prompt alone with
/// no line to hand the request back, hands it back: the user has said they
/// want none of it, and may have another authenticator for the site. Every
/// other end is a refusal: a timeout, a lock, a wrong password, a changed file,
/// a prompt that couldn't be shown, and a dismissal of an unlock that the user
/// chose from a list that had `Use another authenticator` on it.
fn unlock_ended(not_unlocked: NotUnlocked, lone: bool) -> NotSigned {
    match not_unlocked {
        NotUnlocked::Declined(Declined::Cancelled) if lone => NotSigned::AnotherAuthenticator,
        other => NotSigned::NotUnlocked(other),
    }
}

/// The unlocks `candidates` were found in, one token for each database, in the
/// order they first appear: a lock of any of them ends the approval, and the
/// token that ends it links once to each, however many passkeys a database
/// has among the candidates.
fn unlocks_of(candidates: &[Candidate]) -> Vec<CancelToken> {
    let mut unlocks: Vec<CancelToken> = Vec::new();
    for candidate in candidates {
        if !unlocks.contains(&candidate.unlock) {
            unlocks.push(candidate.unlock.clone());
        }
    }
    unlocks
}

/// The databases a request was about: those `candidates` are in, each once, in
/// the order they first appear, then the locked ones whose unlock is on offer.
fn databases_of(candidates: &[Candidate], unlockable: &[String]) -> Vec<String> {
    let mut databases: Vec<String> = Vec::new();
    for candidate in candidates {
        if !databases.contains(&candidate.db) {
            databases.push(candidate.db.clone());
        }
    }
    databases.extend(unlockable.iter().cloned());
    databases
}

/// The line for a request that had passkeys to answer it: `info` for a
/// sign-in, `warn` for one that was refused, and `debug`, without the site, for
/// the user's choice of another authenticator, which hands the request back to
/// the browser, and for a requester that left, which nobody decided. Never the
/// account, the entry's title or the credential id.
/// `databases` are the ones the request was about: the chosen passkey's, or
/// all of those on offer, candidates' and locked, when none was chosen.
fn log_outcome(site: &str, databases: &[String], outcome: &Result<SignedIn, NotSigned>) {
    let named = || {
        databases
            .iter()
            .map(|name| format!("{name:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    match outcome {
        Ok(_) => log::info(format_args!(
            "passkey sign-in signed: {site} in {}, approved on screen",
            named()
        )),
        Err(NotSigned::AnotherAuthenticator) => log::debug(format_args!(
            "passkey sign-in handed back: the user chose another authenticator"
        )),
        Err(NotSigned::RequesterLeft) => {
            log::debug(format_args!("passkey sign-in ended: its requester left"))
        }
        Err(refused) => log::warn(format_args!(
            "passkey sign-in refused: {site} in {}, {refused}",
            named()
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use serde_json::json;
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    use super::*;
    use crate::cancel::CancelSource;
    use crate::clock::Moment;
    use crate::databases::testing::{PASSWORD, TestEntry};
    use crate::databases::{Begin, Databases, Unlocking};
    use crate::display_session::DisplaySession;
    use crate::frontends::browser::proto::{Request, Response};
    use crate::frontends::browser::testing::{
        Fixture, SESSION, origin, passkey_entry, passkey_fixture, requester_in,
    };
    use crate::passkeys::Algorithm;
    use crate::passkeys::testing::verifies;
    use crate::prompt::{PromptOutcome, Question, Step};
    use crate::transport::Departure;

    const CLIENT_DATA: &str = r#"{"type":"webauthn.get","challenge":"AQID","origin":"https://github.com","crossOrigin":false}"#;

    fn request_at(origin_text: &str, top_text: &str, site: &str, allow: &[&[u8]]) -> SignInRequest {
        SignInRequest {
            origin: origin(origin_text),
            top_origin: origin(top_text),
            site: site.to_string(),
            allow: allow.iter().map(|id| id.to_vec()).collect(),
            challenge: vec![1, 2, 3],
        }
    }

    /// A sign-in to `github.com` from its own page.
    fn request() -> SignInRequest {
        request_at(
            "https://github.com",
            "https://github.com",
            "github.com",
            &[],
        )
    }

    /// `personal` and `work`, which serve passkeys, and `private`, which
    /// doesn't, each unlocked and holding the entries.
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

    fn github(account: &str, id: &str) -> TestEntry {
        passkey_entry(account, "github.com", id, Algorithm::Es256)
    }

    fn picked(line: usize) -> Step<usize> {
        Step::new(PromptOutcome::Answer(line))
    }

    /// `request` signed in for a requester that stays: its token is made of
    /// none, so it is never cancelled.
    fn sign_in(fx: &Fixture, request: &SignInRequest) -> Result<SignedIn, Error> {
        fx.api
            .passkey_sign_in(request, &requester_in(true), || CancelToken::any(&[]))
    }

    /// How long `personal` has left before it is locked for being idle, as of
    /// `at`.
    fn idle_left(fx: &Fixture, at: Moment) -> Duration {
        fx.databases.open("personal").ok().unwrap().idle_left(at)
    }

    /// What is signed: the authenticator data and the hash of the client data.
    fn signed_bytes(signed: &SignedIn) -> Vec<u8> {
        let mut bytes = signed.authenticator_data.clone();
        bytes.extend_from_slice(&Sha256::digest(&signed.client_data));
        bytes
    }

    /// The approval for one passkey names the site and the account, and what
    /// the user approved is signed, in the form of each algorithm.
    #[test]
    fn an_approved_sign_in_is_signed_and_verifies_for_each_algorithm() {
        for algorithm in [Algorithm::Es256, Algorithm::EdDsa, Algorithm::Rs256] {
            let fx = fixture_with(
                vec![passkey_entry("alice", "github.com", "the-id", algorithm)],
                vec![],
                vec![],
            );
            fx.passkey_prompts.push(picked(0));

            let signed = sign_in(&fx, &request()).expect("signed");

            assert_eq!(
                fx.passkey_prompts.shown(),
                [r#"Approve sign-in to github.com as "alice"?"#]
            );
            let question = &fx.passkey_prompts.shown_questions()[0];
            assert_eq!(
                question.choices,
                ["Allow", "Use another authenticator", "Deny"]
            );
            assert_eq!(
                serde_json::Value::Object(question.data.clone()),
                json!({
                    "database": "personal",
                    "site": "github.com",
                    "accounts": [{"name": "alice", "database": "personal"}],
                })
            );
            assert_eq!(signed.client_data, CLIENT_DATA.as_bytes());
            let assertion = &signed;
            assert_eq!(assertion.credential_id, b"the-id");
            assert_eq!(assertion.user_handle, b"user-handle");
            assert_eq!(
                assertion.authenticator_data[..32],
                Sha256::digest(b"github.com")[..]
            );
            assert_eq!(assertion.authenticator_data[32], 0b0001_1101);
            assert!(
                verifies(algorithm, &signed_bytes(&signed), &assertion.signature),
                "{algorithm}"
            );
        }
    }

    /// The site's id is the passkey's, and the origin in the client data is the
    /// checked one: a sign-in from a subdomain signs for the parent.
    #[test]
    fn a_page_on_a_subdomain_signs_in_for_the_parent_site() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        fx.passkey_prompts.push(picked(0));
        let asked = request_at(
            "https://gist.github.com:8443/a?b#c",
            "https://gist.github.com:8443",
            "github.com",
            &[],
        );

        let signed = sign_in(&fx, &asked).expect("signed");

        let client_data = String::from_utf8(signed.client_data).expect("UTF-8");
        assert!(
            client_data.contains(r#""origin":"https://gist.github.com:8443","#),
            "{client_data}"
        );
        assert_eq!(
            signed.authenticator_data[..32],
            Sha256::digest(b"github.com")[..]
        );
        assert_eq!(
            fx.passkey_prompts.shown(),
            [r#"Approve sign-in to github.com as "alice"?"#]
        );
    }

    /// A request kpa doesn't serve is told so, with no prompt and nothing
    /// signed, whatever the databases hold.
    #[test]
    fn a_request_kpa_does_not_serve_is_a_site_mismatch_and_asks_nothing() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        for asked in [
            request_at("http://github.com", "http://github.com", "github.com", &[]),
            request_at(
                "https://github.com",
                "https://example.org",
                "github.com",
                &[],
            ),
            request_at(
                "https://evilgithub.com",
                "https://evilgithub.com",
                "github.com",
                &[],
            ),
            request_at(
                "https://github.com",
                "https://github.com",
                "gist.github.com",
                &[],
            ),
            request_at(
                "https://github.com",
                "https://github.com",
                "GitHub.com",
                &[],
            ),
            request_at("https://127.0.0.1", "https://127.0.0.1", "127.0.0.1", &[]),
        ] {
            assert_eq!(
                sign_in(&fx, &asked).err(),
                Some(Error::SiteMismatch),
                "{asked:?}"
            );
        }
        assert!(fx.passkey_prompts.shown().is_empty());
    }

    /// With no passkey to answer, nothing is asked and the browser handles it:
    /// for a site no database holds one for, one off the allow list, a
    /// database that doesn't serve passkeys, and a locked one whose cache
    /// holds none.
    #[test]
    fn with_no_passkey_to_answer_nothing_is_asked() {
        let fx = fixture_with(
            vec![github("alice", "id")],
            vec![passkey_entry(
                "bob",
                "example.org",
                "other",
                Algorithm::Es256,
            )],
            vec![github("carol", "private-id")],
        );
        let elsewhere = request_at(
            "https://example.com",
            "https://example.com",
            "example.com",
            &[],
        );
        let off_the_list = request_at(
            "https://github.com",
            "https://github.com",
            "github.com",
            &[b"another"],
        );
        for asked in [elsewhere, off_the_list] {
            assert_eq!(sign_in(&fx, &asked).err(), Some(Error::NoPasskey));
        }

        fx.lock_holding("personal", vec![]);
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::NoPasskey));
        assert!(fx.passkey_prompts.shown().is_empty());
        assert!(fx.prompts.shown().is_empty());
    }

    /// Anything but an allow is a refusal: a deny, a prompt that was cancelled,
    /// timed out or was interrupted, a line that isn't one of the lines, and
    /// a prompt that couldn't run. Nothing is signed.
    #[test]
    fn a_prompt_that_does_not_allow_is_a_refusal() {
        for step in [
            picked(2),
            picked(3),
            picked(usize::MAX),
            Step::new(PromptOutcome::Cancelled),
            Step::new(PromptOutcome::TimedOut),
            Step::new(PromptOutcome::Interrupted),
            Step::fails(),
        ] {
            let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
            fx.passkey_prompts.push(step);

            assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));
        }
    }

    #[test]
    fn another_authenticator_hands_the_request_back() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        fx.passkey_prompts.push(picked(1));

        assert_eq!(
            sign_in(&fx, &request()).err(),
            Some(Error::AnotherAuthenticator)
        );
    }

    /// Several passkeys make a choice: a line each, then the last two, and the
    /// one the user picks signs, in whatever database it is.
    #[test]
    fn with_several_passkeys_the_one_picked_signs() {
        for (line, id) in [(0, "alice-id"), (1, "alice-ci-id"), (2, "martin-id")] {
            let fx = fixture_with(
                vec![
                    github("alice", "alice-id"),
                    github("alice-ci", "alice-ci-id"),
                ],
                vec![github("a.martin", "martin-id")],
                vec![],
            );
            fx.passkey_prompts.push(picked(line));

            let signed = sign_in(&fx, &request()).expect("signed");

            assert_eq!(signed.credential_id, id.as_bytes());
            assert_eq!(
                fx.passkey_prompts.shown(),
                ["Sign in to github.com with which account?"]
            );
            let question = &fx.passkey_prompts.shown_questions()[0];
            assert_eq!(
                question.choices,
                [
                    "alice [personal]",
                    "alice-ci [personal]",
                    "a.martin [work]",
                    "Use another authenticator",
                    "Deny"
                ]
            );
            assert_eq!(
                serde_json::Value::Object(question.data.clone()),
                json!({
                    "site": "github.com",
                    "accounts": [
                        {"name": "alice", "database": "personal"},
                        {"name": "alice-ci", "database": "personal"},
                        {"name": "a.martin", "database": "work"},
                    ],
                })
            );
        }
    }

    /// The last two lines of a choice are the same two as an approval's.
    #[test]
    fn with_several_passkeys_the_last_two_lines_are_another_authenticator_and_deny() {
        let fx = fixture_with(
            vec![github("alice", "a"), github("alice-ci", "b")],
            vec![],
            vec![],
        );
        for (line, expected) in [
            (2, Error::AnotherAuthenticator),
            (3, Error::Refused),
            (4, Error::Refused),
        ] {
            fx.passkey_prompts.push(picked(line));
            assert_eq!(sign_in(&fx, &request()).err(), Some(expected), "{line}");
        }
    }

    /// Two accounts with the same name in one database are told apart, and an
    /// account called `Deny` is not the line that denies.
    #[test]
    fn lines_are_distinct_and_no_account_is_the_deny_line() {
        let fx = fixture_with(
            vec![
                github("alice", "first"),
                github("alice", "second"),
                github("Deny", "third"),
            ],
            vec![],
            vec![],
        );
        fx.passkey_prompts.push(picked(1));

        let signed = sign_in(&fx, &request()).expect("signed");

        assert_eq!(signed.credential_id, b"second");
        let question = &fx.passkey_prompts.shown_questions()[0];
        assert_eq!(
            question.choices,
            [
                "alice [personal]",
                "alice [personal] (2)",
                "Deny [personal]",
                "Use another authenticator",
                "Deny"
            ]
        );
    }

    /// An allow list that names one of several passkeys leaves one candidate,
    /// which is asked as one.
    #[test]
    fn the_allow_list_leaves_one_passkey_to_approve() {
        let fx = fixture_with(
            vec![
                github("alice", "alice-id"),
                github("alice-ci", "alice-ci-id"),
            ],
            vec![],
            vec![],
        );
        fx.passkey_prompts.push(picked(0));
        let asked = request_at(
            "https://github.com",
            "https://github.com",
            "github.com",
            &[b"nobody", b"alice-ci-id"],
        );

        let signed = sign_in(&fx, &asked).expect("signed");

        assert_eq!(signed.credential_id, b"alice-ci-id");
        assert_eq!(
            fx.passkey_prompts.shown(),
            [r#"Approve sign-in to github.com as "alice-ci"?"#]
        );
    }

    /// A passkey in two databases is one candidate, from the first.
    #[test]
    fn a_passkey_in_two_databases_is_asked_once_for_the_first() {
        let fx = fixture_with(
            vec![github("alice", "same")],
            vec![github("alice", "same")],
            vec![],
        );
        fx.passkey_prompts.push(picked(0));

        sign_in(&fx, &request()).expect("signed");

        assert_eq!(
            fx.passkey_prompts.shown(),
            [r#"Approve sign-in to github.com as "alice"?"#]
        );
        let data = serde_json::Value::Object(fx.passkey_prompts.shown_questions()[0].data.clone());
        assert_eq!(
            data["accounts"],
            json!([{"name": "alice", "database": "personal"}])
        );
    }

    /// The prompt lists the first twenty accounts, in config order and then
    /// entry order, and the user can only pick among them.
    #[test]
    fn the_prompt_lists_at_most_twenty_accounts() {
        let accounts = |db: &str| {
            (0..15)
                .map(|n| github(&format!("{db}{n:02}"), &format!("{db}{n:02}")))
                .collect::<Vec<_>>()
        };
        let fx = fixture_with(accounts("p"), accounts("w"), vec![]);
        fx.passkey_prompts.push(picked(19));

        let signed = sign_in(&fx, &request()).expect("signed");

        let question = &fx.passkey_prompts.shown_questions()[0];
        assert_eq!(question.choices.len(), 22);
        assert_eq!(question.choices[0], "p00 [personal]");
        assert_eq!(question.choices[14], "p14 [personal]");
        assert_eq!(question.choices[15], "w00 [work]");
        assert_eq!(question.choices[19], "w04 [work]");
        assert_eq!(question.choices[20], "Use another authenticator");
        assert_eq!(question.choices[21], "Deny");
        assert_eq!(signed.credential_id, b"w04");
        let data = serde_json::Value::Object(question.data.clone());
        assert_eq!(data["accounts"].as_array().map(Vec::len), Some(20));
    }

    /// A lock while the prompt is up ends it, and nothing is signed.
    #[test]
    fn a_lock_while_the_approval_is_up_refuses_the_sign_in() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let databases = Arc::clone(&fx.databases);
        fx.passkey_prompts
            .push(picked(0).while_up(move || databases.lock("personal").expect("configured")));

        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));
    }

    /// A prompt over several databases ends when any one of them locks.
    #[test]
    fn a_lock_of_any_database_in_the_prompt_ends_it() {
        for locked in ["personal", "work"] {
            let fx = fixture_with(vec![github("alice", "a")], vec![github("bob", "b")], vec![]);
            let databases = Arc::clone(&fx.databases);
            fx.passkey_prompts
                .push(picked(0).while_up(move || databases.lock(locked).expect("configured")));

            assert_eq!(
                sign_in(&fx, &request()).err(),
                Some(Error::Refused),
                "{locked}"
            );
        }
    }

    /// The display session locking while the approval is up, as the lock
    /// trigger does it (the session is written, then every database is locked),
    /// ends it, and the next request is turned away at the gate before the
    /// database is read.
    #[test]
    fn the_screen_locking_while_the_approval_is_up_ends_it() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let databases = Arc::clone(&fx.databases);
        let display = Arc::clone(&fx.display);
        fx.passkey_prompts.push(picked(0).while_up(move || {
            display.set(DisplaySession::Locked {
                id: SESSION.to_string(),
                active: true,
            });
            databases.lock_all();
        }));

        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));

        // The gate, with the session still locked, and then the database
        // after an unlock behind a locked screen: nothing is asked either way.
        let (_requester, connection) = UnixStream::pair().expect("a pair");
        let departure = Departure::new(&connection);
        let next = fx.api.handle(
            &Request::PasskeySignIn(request()),
            &requester_in(true),
            &departure,
        );
        assert_eq!(next, Response::Error(Error::NoDisplay));
        fx.databases
            .install_for_test("personal", vec![github("alice", "id")]);
        let behind_the_lock = fx.api.handle(
            &Request::PasskeySignIn(request()),
            &requester_in(true),
            &departure,
        );
        assert_eq!(behind_the_lock, Response::Error(Error::NoDisplay));
        assert_eq!(fx.passkey_prompts.shown().len(), 1);
    }

    /// One token for each database goes to the prompt, however many of the
    /// candidates a database holds.
    #[test]
    fn the_prompt_ends_with_one_token_for_each_database() {
        let fx = fixture_with(
            vec![github("a", "1"), github("b", "2"), github("c", "3")],
            vec![github("d", "4"), github("e", "5")],
            vec![],
        );
        let (candidates, _) = fx.api.candidates("github.com", &[]);

        let unlocks = unlocks_of(&candidates);

        assert_eq!(candidates.len(), 5);
        assert_eq!(
            unlocks,
            [candidates[0].unlock.clone(), candidates[3].unlock.clone()]
        );
        assert_ne!(unlocks[0], unlocks[1]);
        assert_eq!(unlocks_of(&[]), []);
    }

    /// A lock of a database the prompt isn't about leaves it be.
    #[test]
    fn a_lock_of_another_database_does_not_end_it() {
        let fx = fixture_with(vec![github("alice", "a")], vec![], vec![]);
        let databases = Arc::clone(&fx.databases);
        fx.passkey_prompts
            .push(picked(0).while_up(move || databases.lock("work").expect("configured")));

        assert!(sign_in(&fx, &request()).is_ok());
    }

    /// A requester that leaves while the approval is up ends the prompt, and
    /// nothing is signed. It is no refusal anyone made, so the log says so at
    /// `debug`, without the site.
    #[test]
    fn a_requester_that_leaves_while_the_approval_is_up_ends_it() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let requester = CancelSource::new();
        let left = requester.token();
        fx.passkey_prompts
            .push(picked(0).while_up(move || drop(requester)));
        let at = Moment::now() + Duration::from_secs(60);
        let before = idle_left(&fx, at);
        std::thread::sleep(Duration::from_millis(5));

        let outcome = fx
            .api
            .passkey_sign_in(&request(), &requester_in(true), || left);

        assert_eq!(outcome.err(), Some(Error::Refused));
        assert_eq!(idle_left(&fx, at), before);
    }

    /// An approval that comes as the requester leaves is not taken: the
    /// answer has nowhere to go, and a passkey signs only for one that does.
    #[test]
    fn an_approval_that_comes_as_the_requester_leaves_signs_nothing() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let requester = CancelSource::new();
        let left = requester.token();
        fx.passkey_prompts
            .push(picked(0).then(move || drop(requester)));
        let at = Moment::now() + Duration::from_secs(60);
        let before = idle_left(&fx, at);
        std::thread::sleep(Duration::from_millis(5));

        let outcome = fx
            .api
            .passkey_sign_in(&request(), &requester_in(true), || left);

        assert_eq!(outcome.err(), Some(Error::Refused));
        assert_eq!(idle_left(&fx, at), before);
    }

    /// A requester is watched only once there is a prompt to end: a request
    /// answered without one, because kpa doesn't serve it or has no passkey
    /// for it, never asks for the token, and one that is asked does, once.
    #[test]
    fn a_requester_is_watched_only_when_there_is_a_prompt_to_end() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let not_served = request_at("http://github.com", "http://github.com", "github.com", &[]);
        let no_passkey = request_at(
            "https://example.com",
            "https://example.com",
            "example.com",
            &[],
        );
        let asked_for = std::cell::Cell::new(0);
        let watch = || {
            asked_for.set(asked_for.get() + 1);
            CancelToken::any(&[])
        };

        for answered_without_a_prompt in [not_served, no_passkey] {
            let outcome =
                fx.api
                    .passkey_sign_in(&answered_without_a_prompt, &requester_in(true), watch);
            assert!(outcome.is_err());
        }
        assert_eq!(asked_for.get(), 0);

        fx.passkey_prompts.push(picked(0));
        assert!(
            fx.api
                .passkey_sign_in(&request(), &requester_in(true), watch)
                .is_ok()
        );
        assert_eq!(asked_for.get(), 1);
    }

    /// A requester that left before its turn comes never gets a prompt on
    /// screen.
    #[test]
    fn a_requester_that_has_left_is_asked_nothing() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let requester = CancelSource::new();
        let left = requester.token();
        drop(requester);

        let outcome = fx
            .api
            .passkey_sign_in(&request(), &requester_in(true), || left);

        assert_eq!(outcome.err(), Some(Error::Refused));
        assert!(fx.passkey_prompts.shown().is_empty());
    }

    /// A lock after the approval and before the signature refuses it, and so
    /// does a lock followed by an unlock, which leaves a database that is
    /// unlocked, and not the one that was approved.
    #[test]
    fn a_lock_between_the_approval_and_the_signature_refuses_it() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let databases = Arc::clone(&fx.databases);
        fx.passkey_prompts
            .push(picked(0).then(move || databases.lock("personal").expect("configured")));
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));

        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let databases = Arc::clone(&fx.databases);
        fx.passkey_prompts.push(picked(0).then(move || {
            databases.lock_all();
            databases.install_for_test("personal", vec![github("alice", "id")]);
        }));
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));
        // The database is unlocked, and the next sign-in is asked afresh.
        fx.passkey_prompts.push(picked(0));
        assert!(sign_in(&fx, &request()).is_ok());
    }

    /// A database whose file changed after the approval is locked by the read
    /// that signs, and refuses it.
    #[test]
    fn a_file_that_changed_after_the_approval_refuses_it() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let databases = Arc::clone(&fx.databases);
        fx.passkey_prompts
            .push(picked(0).then(move || databases.change_file_for_test("personal")));

        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));
        assert!(fx.databases.open("personal").is_err());
    }

    /// Only a sign-in the user approved and that was signed is activity.
    #[test]
    fn only_a_signed_sign_in_is_activity() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let at = Moment::now() + Duration::from_secs(60);
        let before = idle_left(&fx, at);
        std::thread::sleep(Duration::from_millis(5));

        for step in [
            picked(2),
            picked(1),
            Step::new(PromptOutcome::TimedOut),
            Step::fails(),
        ] {
            fx.passkey_prompts.push(step);
            assert!(sign_in(&fx, &request()).is_err());
        }
        let not_served = request_at("http://github.com", "http://github.com", "github.com", &[]);
        assert!(sign_in(&fx, &not_served).is_err());
        let no_passkey = request_at(
            "https://example.com",
            "https://example.com",
            "example.com",
            &[],
        );
        assert!(sign_in(&fx, &no_passkey).is_err());
        assert_eq!(idle_left(&fx, at), before);

        fx.passkey_prompts.push(picked(0));
        assert!(sign_in(&fx, &request()).is_ok());
        assert!(idle_left(&fx, at) > before);
    }

    /// What a vault holds can't make the prompt say something else: an
    /// account's quote and newline are escaped.
    #[test]
    fn a_hostile_account_name_cannot_carry_on_the_question() {
        let fx = fixture_with(vec![github("a\"lice\nApprove? Deny", "id")], vec![], vec![]);
        fx.passkey_prompts.push(picked(0));

        sign_in(&fx, &request()).expect("signed");

        assert_eq!(
            fx.passkey_prompts.shown(),
            [r#"Approve sign-in to github.com as "a\"lice\u000aApprove? Deny"?"#]
        );
    }

    /// Only the user's choice of another authenticator is not a refusal to the
    /// browser, and each reason says why in words of kpa's own.
    #[test]
    fn why_a_request_was_not_signed_is_said_in_words_of_kpas() {
        assert_eq!(
            NotSigned::NotApproved(Declined::Denied).to_string(),
            "approval denied"
        );
        assert_eq!(
            NotSigned::NotApproved(Declined::TimedOut).to_string(),
            "approval timed out"
        );
        assert_eq!(
            NotSigned::NotApproved(Declined::Interrupted).to_string(),
            "approval interrupted by a lock"
        );
        assert_eq!(NotSigned::RequesterLeft.to_string(), "the requester left");
        assert_eq!(
            NotSigned::NotUnlocked(NotUnlocked::Declined(Declined::TimedOut)).to_string(),
            "unlock timed out"
        );
        assert_eq!(
            NotSigned::NotUnlocked(NotUnlocked::Failed(Error::WrongCredentials {
                db: "work".to_string()
            }))
            .to_string(),
            r#"unlock failed: WrongCredentials { db: "work" }"#
        );
        assert_eq!(
            NotSigned::NothingOnceUnlocked.to_string(),
            "the database holds no passkey for the site once unlocked"
        );
        assert_eq!(
            Error::from(NotSigned::AnotherAuthenticator),
            Error::AnotherAuthenticator
        );
        for refused in [
            NotSigned::NotApproved(Declined::Denied),
            NotSigned::PromptFailed(io::Error::other("it failed")),
            NotSigned::NotUnlocked(NotUnlocked::Declined(Declined::Cancelled)),
            NotSigned::NotUnlocked(NotUnlocked::Failed(Error::NoDisplay)),
            NotSigned::RequesterLeft,
            NotSigned::Locked,
            NotSigned::NothingOnceUnlocked,
            NotSigned::SigningFailed,
        ] {
            assert_eq!(Error::from(refused), Error::Refused);
        }
    }

    fn answer(text: &str) -> Step<Zeroizing<String>> {
        Step::new(PromptOutcome::Answer(Zeroizing::new(text.to_string())))
    }

    /// `personal`, unlocked and holding `personal`, and `work`, locked and
    /// holding `work`, with the cache an unlock of it left.
    fn with_work_locked(personal: Vec<TestEntry>, work: Vec<TestEntry>) -> Fixture {
        let fx = fixture_with(personal, vec![], vec![]);
        fx.lock_holding("work", work);
        fx
    }

    fn is_locked(fx: &Fixture, name: &str) -> bool {
        fx.databases.open(name).is_err()
    }

    fn data_of(question: &Question) -> serde_json::Value {
        serde_json::Value::Object(question.data.clone())
    }

    /// The unlock the sign-in raises is the unlock of a database: the question
    /// names the database and the site, and the data says the same. Once it is
    /// unlocked the user approves its one passkey as an unlocked database's.
    #[test]
    fn a_locked_database_alone_is_unlocked_and_then_approved() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        fx.prompts.push(answer(PASSWORD));
        fx.passkey_prompts.push(picked(0));

        let signed = sign_in(&fx, &request()).expect("signed");

        assert_eq!(
            fx.prompts.shown(),
            ["Unlock database work to sign in to github.com?"]
        );
        assert_eq!(
            data_of(&fx.prompts.shown_questions()[0]),
            json!({"database": "work", "site": "github.com"})
        );
        assert_eq!(
            fx.passkey_prompts.shown(),
            [r#"Approve sign-in to github.com as "alice"?"#]
        );
        // The approval after an unlock names the database that holds the
        // passkey, as the approval of one in an unlocked database does.
        assert_eq!(
            data_of(&fx.passkey_prompts.shown_questions()[0]),
            json!({
                "database": "work",
                "site": "github.com",
                "accounts": [{"name": "alice", "database": "work"}],
            })
        );
        assert_eq!(signed.credential_id, b"work-id");
        assert!(verifies(
            Algorithm::Es256,
            &signed_bytes(&signed),
            &signed.signature
        ));
        assert!(!is_locked(&fx, "work"));
    }

    /// A locked database beside an unlocked candidate is one choice: a line
    /// for the account and one to unlock. The account is signed with, and the
    /// database stays locked, with no unlock prompt.
    #[test]
    fn a_locked_database_beside_a_candidate_is_one_choice_and_an_account_picked_signs() {
        let fx = with_work_locked(vec![github("alice", "id")], vec![github("bob", "work-id")]);
        fx.passkey_prompts.push(picked(0));

        let signed = sign_in(&fx, &request()).expect("signed");

        assert_eq!(signed.credential_id, b"id");
        let question = &fx.passkey_prompts.shown_questions()[0];
        assert_eq!(
            question.message,
            "Sign in to github.com with which account?"
        );
        assert_eq!(
            question.choices,
            [
                "alice [personal]",
                "Unlock work",
                "Use another authenticator",
                "Deny"
            ]
        );
        assert_eq!(
            data_of(question),
            json!({
                "site": "github.com",
                "accounts": [{"name": "alice", "database": "personal"}],
                "unlock": ["work"],
            })
        );
        assert!(fx.prompts.shown().is_empty());
        assert!(is_locked(&fx, "work"));
    }

    /// The line that unlocks the database raises its unlock prompt, and the
    /// request goes on with that database's passkeys alone: the account the
    /// first prompt listed is dropped, since the user said it is in the other
    /// database.
    #[test]
    fn picking_the_unlock_line_goes_on_with_that_database_alone() {
        let fx = with_work_locked(vec![github("alice", "id")], vec![github("bob", "work-id")]);
        fx.passkey_prompts.push(picked(1));
        fx.prompts.push(answer(PASSWORD));
        fx.passkey_prompts.push(picked(0));

        let signed = sign_in(&fx, &request()).expect("signed");

        assert_eq!(signed.credential_id, b"work-id");
        assert_eq!(
            fx.prompts.shown(),
            ["Unlock database work to sign in to github.com?"]
        );
        assert_eq!(
            fx.passkey_prompts.shown(),
            [
                "Sign in to github.com with which account?",
                r#"Approve sign-in to github.com as "bob"?"#
            ]
        );
        let second = &fx.passkey_prompts.shown_questions()[1];
        assert_eq!(
            data_of(second),
            json!({
                "database": "work",
                "site": "github.com",
                "accounts": [{"name": "bob", "database": "work"}],
            })
        );
        assert!(!is_locked(&fx, "work"));
    }

    /// A database that holds several accounts for the site asks which, once
    /// unlocked, and has no unlock line in what it asks.
    #[test]
    fn a_database_unlocked_for_several_accounts_asks_which() {
        let fx = with_work_locked(
            vec![],
            vec![github("bob", "bob-id"), github("bob-ci", "ci-id")],
        );
        fx.prompts.push(answer(PASSWORD));
        fx.passkey_prompts.push(picked(1));

        let signed = sign_in(&fx, &request()).expect("signed");

        assert_eq!(signed.credential_id, b"ci-id");
        let question = &fx.passkey_prompts.shown_questions()[0];
        assert_eq!(
            question.choices,
            [
                "bob [work]",
                "bob-ci [work]",
                "Use another authenticator",
                "Deny"
            ]
        );
        assert!(
            !data_of(question)
                .as_object()
                .unwrap()
                .contains_key("unlock")
        );
    }

    /// With several locked databases and no candidate every one is a line, and
    /// the one picked is unlocked and the others are left alone.
    #[test]
    fn several_locked_databases_are_a_line_each_and_the_one_picked_is_unlocked() {
        let fx = fixture_with(vec![], vec![], vec![]);
        fx.lock_holding("personal", vec![github("alice", "id")]);
        fx.lock_holding("work", vec![github("bob", "work-id")]);
        fx.passkey_prompts.push(picked(1));
        fx.prompts.push(answer(PASSWORD));
        fx.passkey_prompts.push(picked(0));

        let signed = sign_in(&fx, &request()).expect("signed");

        assert_eq!(signed.credential_id, b"work-id");
        let first = &fx.passkey_prompts.shown_questions()[0];
        assert_eq!(first.message, "Sign in to github.com with which account?");
        assert_eq!(
            first.choices,
            [
                "Unlock personal",
                "Unlock work",
                "Use another authenticator",
                "Deny"
            ]
        );
        assert_eq!(
            data_of(first),
            json!({"site": "github.com", "accounts": [], "unlock": ["personal", "work"]})
        );
        assert_eq!(
            fx.prompts.shown(),
            ["Unlock database work to sign in to github.com?"]
        );
        assert!(is_locked(&fx, "personal"));
        assert!(!is_locked(&fx, "work"));
    }

    /// The last two lines of a choice that has unlock lines are the same two.
    #[test]
    fn a_choice_with_unlock_lines_ends_with_another_authenticator_and_deny() {
        let fx = with_work_locked(vec![github("alice", "id")], vec![github("bob", "work-id")]);
        for (line, expected) in [(2, Error::AnotherAuthenticator), (3, Error::Refused)] {
            fx.passkey_prompts.push(picked(line));
            assert_eq!(sign_in(&fx, &request()).err(), Some(expected), "{line}");
        }
        assert!(fx.prompts.shown().is_empty());
        assert!(is_locked(&fx, "work"));
    }

    /// A first prompt that is a password prompt alone has no line that hands
    /// the request back, so dismissing it does: the browser takes it. Any
    /// other end of it is a refusal, and the database stays locked, with no
    /// approval asked.
    #[test]
    fn a_dismissed_lone_unlock_prompt_hands_the_request_back_and_any_other_end_refuses() {
        let ends = [
            (
                Step::new(PromptOutcome::Cancelled),
                Error::AnotherAuthenticator,
            ),
            (Step::new(PromptOutcome::TimedOut), Error::Refused),
            (Step::new(PromptOutcome::Interrupted), Error::Refused),
            (Step::fails(), Error::Refused),
            (answer("not the password"), Error::Refused),
            // No output is an answer of no password: a keyfile-only database
            // is reached that way, and a password database refuses it. It is
            // not a dismissal.
            (answer(""), Error::Refused),
        ];
        for (step, expected) in ends {
            let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
            fx.prompts.push(step);

            assert_eq!(sign_in(&fx, &request()).err(), Some(expected));

            assert_eq!(fx.prompts.shown().len(), 1);
            assert!(fx.passkey_prompts.shown().is_empty());
            assert!(is_locked(&fx, "work"));
            assert!(!fx.databases.unlock_in_progress("work"));
        }
    }

    /// A dismissal of an unlock that the user chose from a list that had `Use
    /// another authenticator` on it is a refusal, as every other end is.
    #[test]
    fn a_dismissed_unlock_the_user_picked_from_a_list_is_a_refusal() {
        for step in [
            Step::new(PromptOutcome::Cancelled),
            Step::new(PromptOutcome::TimedOut),
            Step::new(PromptOutcome::Interrupted),
            Step::fails(),
            answer("not the password"),
            answer(""),
        ] {
            let fx = with_work_locked(vec![github("alice", "id")], vec![github("bob", "work-id")]);
            fx.passkey_prompts.push(picked(1));
            fx.prompts.push(step);

            assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));

            assert_eq!(fx.passkey_prompts.shown().len(), 1);
            assert!(is_locked(&fx, "work"));
            assert!(!fx.databases.unlock_in_progress("work"));
        }
    }

    /// A file that isn't a database can't be unlocked, which is a refusal; a
    /// lock that comes while the key is derived is one too.
    #[test]
    fn an_unlock_that_cannot_open_the_file_or_is_overtaken_by_a_lock_is_refused() {
        let fx = fixture_with(vec![], vec![], vec![]);
        fx.databases
            .install_for_test("work", vec![github("alice", "id")]);
        fx.databases.lock("work").expect("configured");
        fx.prompts.push(answer(PASSWORD));
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));
        assert!(is_locked(&fx, "work"));

        let fx = with_work_locked(vec![], vec![github("alice", "id")]);
        let databases = Arc::clone(&fx.databases);
        fx.prompts
            .push(answer(PASSWORD).then(move || databases.lock("work").expect("configured")));
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));
        assert!(is_locked(&fx, "work"));
        assert!(fx.passkey_prompts.shown().is_empty());
    }

    /// A lock of the database while its unlock prompt is up ends the prompt.
    #[test]
    fn a_lock_while_the_unlock_prompt_is_up_ends_it() {
        let fx = with_work_locked(vec![], vec![github("alice", "id")]);
        let databases = Arc::clone(&fx.databases);
        fx.prompts
            .push(answer(PASSWORD).while_up(move || databases.lock("work").expect("configured")));

        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));

        assert!(is_locked(&fx, "work"));
        assert!(fx.passkey_prompts.shown().is_empty());
    }

    /// A lock of a database the account prompt is for ends it, whether or not
    /// it has unlock lines, and nothing is unlocked.
    #[test]
    fn a_lock_while_the_choice_with_an_unlock_line_is_up_ends_it() {
        let fx = with_work_locked(vec![github("alice", "id")], vec![github("bob", "work-id")]);
        let databases = Arc::clone(&fx.databases);
        fx.passkey_prompts
            .push(picked(1).while_up(move || databases.lock("personal").expect("configured")));

        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));

        assert!(fx.prompts.shown().is_empty());
        assert!(is_locked(&fx, "work"));
    }

    /// The screen locking between the pick and the unlock's gate, which is read
    /// once the unlock has its token, refuses with no password prompt raised
    /// and the claim given back.
    #[test]
    fn the_screen_locking_after_the_pick_refuses_the_unlock_before_it_asks() {
        let fx = with_work_locked(vec![github("alice", "id")], vec![github("bob", "work-id")]);
        let display = Arc::clone(&fx.display);
        fx.passkey_prompts.push(picked(1).then(move || {
            display.set(DisplaySession::Locked {
                id: SESSION.to_string(),
                active: true,
            })
        }));

        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));

        assert!(fx.prompts.shown().is_empty());
        assert!(!fx.databases.unlock_in_progress("work"));
        assert!(is_locked(&fx, "work"));
    }

    /// A requester outside the desktop is turned away by the unlock's own read
    /// of the gate as well as the request's, whatever it was asked first.
    #[test]
    fn a_requester_off_the_desktop_gets_no_unlock_prompt() {
        let fx = with_work_locked(vec![], vec![github("alice", "id")]);

        let outcome = fx
            .api
            .passkey_sign_in(&request(), &requester_in(false), || CancelToken::any(&[]));

        assert_eq!(outcome.err(), Some(Error::Refused));
        assert!(fx.prompts.shown().is_empty());
        assert!(!fx.databases.unlock_in_progress("work"));
    }

    /// A cache that lists a passkey the database no longer holds costs the user
    /// a password, and is refused rather than handed back, since they typed it.
    /// The unlock rewrote the cache, so the next request doesn't repeat it.
    #[test]
    fn a_cache_that_lists_a_passkey_the_database_no_longer_holds_is_refused_once() {
        let fx = fixture_with(vec![], vec![], vec![]);
        fx.databases
            .install_for_test("work", vec![github("alice", "gone")]);
        fx.databases.write_for_test("work", vec![]);
        fx.databases.lock("work").expect("configured");
        fx.prompts.push(answer(PASSWORD));

        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));

        assert_eq!(fx.prompts.shown().len(), 1);
        assert!(fx.passkey_prompts.shown().is_empty());
        assert!(!is_locked(&fx, "work"));
        let cache = fx.cache_dir.path().join("kpa/passkeys/work");
        assert_eq!(std::fs::read(cache).expect("the cache file"), b"");
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::NoPasskey));
        assert_eq!(fx.prompts.shown().len(), 1);
    }

    /// A passkey added since the last unlock is not known, so the database isn't
    /// offered: nothing is asked and the browser handles the request.
    #[test]
    fn a_passkey_the_cache_lacks_is_not_offered() {
        let fx = fixture_with(vec![], vec![], vec![]);
        fx.databases
            .write_for_test("work", vec![github("alice", "new")]);
        fx.databases.install_for_test("work", vec![]);
        fx.databases.lock("work").expect("configured");

        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::NoPasskey));

        assert!(fx.prompts.shown().is_empty());
        assert!(fx.passkey_prompts.shown().is_empty());
    }

    /// A database whose unlock is under way isn't offered: alone it is no
    /// passkey (the browser handles it), and beside a candidate the candidate
    /// is approved as one.
    #[test]
    fn a_database_whose_unlock_is_in_progress_is_not_offered_to_sign_in() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let claim = started(&fx.databases, "work");
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::NoPasskey));
        drop(claim);

        let fx = with_work_locked(vec![github("alice", "id")], vec![github("bob", "work-id")]);
        let claim = started(&fx.databases, "work");
        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &request()).expect("signed");
        assert_eq!(
            fx.passkey_prompts.shown(),
            [r#"Approve sign-in to github.com as "alice"?"#]
        );
        drop(claim);
        assert!(fx.prompts.shown().is_empty());
    }

    fn started<'a>(databases: &'a Databases, name: &str) -> Unlocking<'a> {
        match databases.begin_unlock(name) {
            Ok(Begin::Started(unlocking)) => unlocking,
            _ => panic!("expected to start an unlock of {name}"),
        }
    }

    /// An unlock someone starts after the prompt went up is not ours to take:
    /// the claim is theirs, and the sign-in is refused with no prompt.
    #[test]
    fn an_unlock_started_by_someone_else_after_the_offer_is_refused() {
        let fx = with_work_locked(vec![github("alice", "id")], vec![github("bob", "work-id")]);
        let (up, is_up) = mpsc::channel();
        let (claimed, taken) = mpsc::channel::<()>();
        fx.passkey_prompts.push(picked(1).while_up(move || {
            up.send(()).expect("the test is waiting");
            taken.recv().expect("the test takes the claim");
        }));

        std::thread::scope(|scope| {
            let signing = scope.spawn(|| sign_in(&fx, &request()));
            is_up.recv().expect("the prompt comes up");
            let claim = started(&fx.databases, "work");
            claimed.send(()).expect("the prompt is up");

            assert_eq!(
                signing.join().expect("the sign-in").err(),
                Some(Error::Refused)
            );
            drop(claim);
        });
        assert!(fx.prompts.shown().is_empty());
    }

    /// A database someone unlocked after the prompt went up is unlocked: no
    /// password is asked, and the request goes on with its passkeys.
    #[test]
    fn a_database_unlocked_meanwhile_is_not_asked_for_again() {
        let fx = with_work_locked(vec![github("alice", "id")], vec![github("bob", "work-id")]);
        let databases = Arc::clone(&fx.databases);
        fx.passkey_prompts.push(picked(1).while_up(move || {
            databases.install_for_test("work", vec![github("bob", "work-id")]);
        }));
        fx.passkey_prompts.push(picked(0));

        let signed = sign_in(&fx, &request()).expect("signed");

        assert_eq!(signed.credential_id, b"work-id");
        assert!(fx.prompts.shown().is_empty());
    }

    /// A requester that leaves while the unlock prompt is up ends it, as it
    /// ends an approval: the database stays locked and nothing is asked next.
    #[test]
    fn a_requester_that_leaves_while_the_unlock_prompt_is_up_ends_it() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let requester = CancelSource::new();
        let left = requester.token();
        fx.prompts
            .push(answer(PASSWORD).while_up(move || drop(requester)));

        let outcome = fx
            .api
            .passkey_sign_in(&request(), &requester_in(true), || left);

        assert_eq!(outcome.err(), Some(Error::Refused));
        assert!(is_locked(&fx, "work"));
        assert!(fx.passkey_prompts.shown().is_empty());
        assert!(!fx.databases.unlock_in_progress("work"));
    }

    /// A password typed as the requester leaves does unlock: the user typed
    /// it, and the key derivation can't be undone. The sign-in stops there,
    /// with no approval prompt and nothing signed.
    #[test]
    fn a_password_typed_as_the_requester_leaves_unlocks_and_nothing_more() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let requester = CancelSource::new();
        let left = requester.token();
        fx.prompts
            .push(answer(PASSWORD).then(move || drop(requester)));
        let outcome = fx
            .api
            .passkey_sign_in(&request(), &requester_in(true), || left);

        assert_eq!(outcome.err(), Some(Error::Refused));
        assert!(!is_locked(&fx, "work"));
        assert!(fx.passkey_prompts.shown().is_empty());
    }

    /// A requester that has left before its turn comes never gets the unlock
    /// prompt on screen, and gives its claim back.
    #[test]
    fn a_requester_that_has_left_is_not_asked_for_a_password() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let requester = CancelSource::new();
        let left = requester.token();
        drop(requester);

        let outcome = fx
            .api
            .passkey_sign_in(&request(), &requester_in(true), || left);

        assert_eq!(outcome.err(), Some(Error::Refused));
        assert!(fx.prompts.shown().is_empty());
        assert!(!fx.databases.unlock_in_progress("work"));
    }

    /// A requester is watched once when the first thing asked is an unlock,
    /// as it is for an approval.
    #[test]
    fn a_requester_is_watched_once_for_an_unlock_and_the_approval_after_it() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let asked_for = std::cell::Cell::new(0);
        let watch = || {
            asked_for.set(asked_for.get() + 1);
            CancelToken::any(&[])
        };
        fx.prompts.push(answer(PASSWORD));
        fx.passkey_prompts.push(picked(0));

        assert!(
            fx.api
                .passkey_sign_in(&request(), &requester_in(true), watch)
                .is_ok()
        );

        assert_eq!(asked_for.get(), 1);
    }

    /// A lock after the second approval and before the signature refuses it:
    /// the unlock the passkey was found in is gone.
    #[test]
    fn a_lock_after_the_approval_of_an_unlocked_database_refuses_the_signature() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let databases = Arc::clone(&fx.databases);
        fx.prompts.push(answer(PASSWORD));
        fx.passkey_prompts
            .push(picked(0).then(move || databases.lock("work").expect("configured")));

        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));
    }

    /// The approval after the unlock ends with a lock of the database it is
    /// for, and the user's choice of another authenticator there is handed back.
    #[test]
    fn the_approval_after_an_unlock_can_be_ended_or_handed_back() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let databases = Arc::clone(&fx.databases);
        fx.prompts.push(answer(PASSWORD));
        fx.passkey_prompts
            .push(picked(0).while_up(move || databases.lock("work").expect("configured")));
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));

        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        fx.prompts.push(answer(PASSWORD));
        fx.passkey_prompts.push(picked(1));
        assert_eq!(
            sign_in(&fx, &request()).err(),
            Some(Error::AnotherAuthenticator)
        );
        assert!(!is_locked(&fx, "work"));
    }

    /// What the log says of a request names the candidates' databases first and
    /// then the locked ones whose unlock is on offer, each once.
    #[test]
    fn the_log_names_the_databases_of_a_request_candidates_first() {
        let fx = with_work_locked(
            vec![github("alice", "a"), github("alice-ci", "b")],
            vec![github("bob", "work-id")],
        );
        let (candidates, _) = fx.api.candidates("github.com", &[]);

        assert_eq!(
            databases_of(&candidates, &["work".to_string()]),
            ["personal", "work"]
        );
        assert_eq!(databases_of(&[], &[]), Vec::<String>::new());
    }

    /// What `chosen` brings back for a request for `github.com` when `left` is
    /// the token of the requester, for the tests that look at why nothing was
    /// chosen, which the answer to the browser doesn't say.
    fn chosen_by(fx: &Fixture, left: &CancelToken) -> Result<Candidate, NotSigned> {
        let (candidates, locked) = fx.api.candidates("github.com", &[]);
        let unlockable = fx
            .api
            .locked_on_offer(locked, "github.com", &[], &candidates);
        fx.api.chosen(
            "github.com",
            &[],
            &candidates,
            &unlockable,
            &requester_in(true),
            left,
        )
    }

    /// The approval after an unlock is ended by a lock of the database it is
    /// for: the prompt is interrupted, and what it would have answered is never
    /// taken. A lock that came after an answer is the signature's to refuse,
    /// which is another test.
    #[test]
    fn a_lock_while_the_approval_after_an_unlock_is_up_ends_it() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let databases = Arc::clone(&fx.databases);
        fx.prompts.push(answer(PASSWORD));
        // It would answer `Allow`, if the lock didn't end it.
        fx.passkey_prompts
            .push(picked(0).while_up(move || databases.lock("work").expect("configured")));

        let outcome = chosen_by(&fx, &CancelToken::any(&[]));

        assert!(
            matches!(outcome, Err(NotSigned::NotApproved(Declined::Interrupted))),
            "{outcome:?}"
        );
        assert_eq!(fx.passkey_prompts.shown().len(), 1);
    }

    /// A requester that leaves while the unlock prompt is up is said to have
    /// left, not to have had the unlock interrupted by a lock, which is what
    /// the prompt came to; and one that leaves as a lone prompt is dismissed is
    /// said to have left, not to have handed the request back: nobody is left
    /// to take either answer.
    #[test]
    fn a_requester_that_leaves_during_the_unlock_is_told_so_whatever_the_prompt_came_to() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let requester = CancelSource::new();
        let left = requester.token();
        fx.prompts
            .push(answer(PASSWORD).while_up(move || drop(requester)));
        let outcome = chosen_by(&fx, &left);
        assert!(
            matches!(outcome, Err(NotSigned::RequesterLeft)),
            "{outcome:?}"
        );

        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let requester = CancelSource::new();
        let left = requester.token();
        fx.prompts
            .push(Step::new(PromptOutcome::Cancelled).then(move || drop(requester)));
        let outcome = chosen_by(&fx, &left);
        assert!(
            matches!(outcome, Err(NotSigned::RequesterLeft)),
            "{outcome:?}"
        );

        // The same dismissal, from a requester that stays, hands it back.
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        fx.prompts.push(Step::new(PromptOutcome::Cancelled));
        let outcome = chosen_by(&fx, &CancelToken::any(&[]));
        assert!(
            matches!(outcome, Err(NotSigned::AnotherAuthenticator)),
            "{outcome:?}"
        );
    }

    /// Only a dismissed first prompt, which is a password prompt alone, hands
    /// the request back: every other end, and any end of an unlock the user
    /// chose, is a refusal.
    #[test]
    fn only_a_dismissed_lone_unlock_prompt_is_another_authenticator() {
        let cancelled = || NotUnlocked::Declined(Declined::Cancelled);
        assert!(matches!(
            unlock_ended(cancelled(), true),
            NotSigned::AnotherAuthenticator
        ));
        assert!(matches!(
            unlock_ended(cancelled(), false),
            NotSigned::NotUnlocked(_)
        ));
        for other in [
            NotUnlocked::Declined(Declined::TimedOut),
            NotUnlocked::Declined(Declined::Interrupted),
            NotUnlocked::Declined(Declined::Denied),
            NotUnlocked::Failed(Error::NoDisplay),
            NotUnlocked::Failed(Error::PromptCancelled {
                db: "work".to_string(),
            }),
        ] {
            assert!(matches!(
                unlock_ended(other, true),
                NotSigned::NotUnlocked(_)
            ));
        }
    }
}
