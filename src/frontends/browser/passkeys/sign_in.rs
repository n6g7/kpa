//! The sign-in flow, after the gate (`docs/browser.md` § 7.5): the request is
//! checked, the passkeys that can answer are found, the user approves one on
//! screen, it signs, and a line is logged.
//!
//! Each step decides or does one thing, and none repeats another's. Asking only
//! asks: it brings back which passkey the user approved, or why none was.
//! Signing has no authorization in it: the check that the approval is still
//! good, which is that the unlock the passkey was found in is still the
//! database's, is this flow's, made in the same hold of the database as the
//! signature. No guard of a database is held across the approval.

use std::io;

use super::candidates::Candidate;
use super::client_data::ClientData;
use super::prompts::{Pick, menu};
use super::site;
use crate::cancel::CancelToken;
use crate::frontends::browser::Api;
use crate::frontends::browser::proto::{Error, SignInRequest, SignedIn};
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
    Declined(Declined),
    #[error("the approval prompt failed: {0}")]
    PromptFailed(io::Error),
    #[error("the requester left")]
    RequesterLeft,
    #[error("the database was locked or changed, or unlocked again, after the approval")]
    Locked,
    #[error("the passkey's entry could not sign")]
    SigningFailed,
}

impl From<NotSigned> for Error {
    fn from(not_signed: NotSigned) -> Error {
        match not_signed {
            NotSigned::AnotherAuthenticator => Error::AnotherAuthenticator,
            NotSigned::Declined(_)
            | NotSigned::PromptFailed(_)
            | NotSigned::RequesterLeft
            | NotSigned::Locked
            | NotSigned::SigningFailed => Error::Refused,
        }
    }
}

impl Api {
    /// One `passkey_sign_in` request, which has passed the gate, to its answer.
    ///
    /// - `site_mismatch` for a request kpa doesn't serve (`site::serves`),
    ///   decided from the request alone;
    /// - `not_found` if no unlocked database that serves passkeys has one that
    ///   answers it, with no prompt;
    /// - otherwise the user is asked, once, which of them signs, and the
    ///   answer is the assertion if they approved one that is still good,
    ///   `another_authenticator` if they asked for another, and `refused` for
    ///   any other end.
    ///
    /// `requester_left` makes the token that is cancelled when the requester
    /// leaves, which ends the prompt, and nothing is signed for a requester
    /// that has: nobody is left to take the answer. It is called once, just
    /// before the prompt is raised, and not at all for a request answered
    /// without one: watching a requester costs a thread, and most requests a
    /// client sends are for sites that have no passkey here.
    ///
    /// A sign-in the user approved counts as activity for its database. A
    /// refusal doesn't. One sign-in that was signed, and one refused after the
    /// prompt was up, are logged with the site's id and the database; a
    /// request handed back to the browser, and one whose requester left, are
    /// logged at `debug` and without the site: a client is expected to send
    /// kpa the passkey requests of every site, and the log is no record of
    /// them.
    pub(in crate::frontends::browser) fn passkey_sign_in(
        &self,
        request: &SignInRequest,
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
        let candidates = self.candidates(site, allow);
        if candidates.is_empty() {
            log::debug(format_args!(
                "passkey sign-in handed back: no passkey for the site"
            ));
            return Err(Error::NoPasskey);
        }

        let (outcome, databases) = match self.approved(site, &candidates, requester_left) {
            Ok(chosen) => (
                self.signed(chosen, ClientData::new(challenge, origin)),
                vec![chosen.db.as_str()],
            ),
            Err(not_signed) => (Err(not_signed), databases_of(&candidates)),
        };
        log_outcome(site, &databases, &outcome);
        outcome.map_err(Error::from)
    }

    /// Asks the user which of `candidates` signs in to `site`, and brings back
    /// the one they approved, or why none was. The prompt ends with a lock of
    /// any database a candidate is in, and when the requester leaves. A
    /// requester that has left is never given an approval, whatever the prompt
    /// came to: an answer that came as it left is not taken.
    fn approved<'a>(
        &self,
        site: &str,
        candidates: &'a [Candidate],
        requester_left: impl FnOnce() -> CancelToken,
    ) -> Result<&'a Candidate, NotSigned> {
        let menu = menu(site, candidates);
        let requester_left = requester_left();
        let mut cancels_prompt = unlocks_of(candidates);
        cancels_prompt.push(requester_left.clone());
        let asked = self
            .passkey_prompt
            .ask(&menu.question, &CancelToken::any(&cancels_prompt));
        if requester_left.is_cancelled() {
            return Err(NotSigned::RequesterLeft);
        }
        let line = asked
            .map_err(NotSigned::PromptFailed)?
            .answered()
            .map_err(NotSigned::Declined)?;
        match menu.pick(line) {
            Pick::Account(chosen) => Ok(chosen),
            Pick::AnotherAuthenticator => Err(NotSigned::AnotherAuthenticator),
            Pick::Deny => Err(NotSigned::Declined(Declined::Denied)),
        }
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

/// The databases `candidates` are in, each once, in the order they first
/// appear.
fn databases_of(candidates: &[Candidate]) -> Vec<&str> {
    let mut databases: Vec<&str> = Vec::new();
    for candidate in candidates {
        if !databases.contains(&candidate.db.as_str()) {
            databases.push(&candidate.db);
        }
    }
    databases
}

/// The line for a request that had passkeys to answer it: `info` for a
/// sign-in, `warn` for one that was refused, and `debug`, without the site, for
/// the user's choice of another authenticator, which hands the request back to
/// the browser, and for a requester that left, which nobody decided. Never the
/// account, the entry's title or the credential id.
/// `databases` are the ones the request was about: the chosen passkey's, or all
/// of the candidates' when none was chosen.
fn log_outcome(site: &str, databases: &[&str], outcome: &Result<SignedIn, NotSigned>) {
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
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::cancel::CancelSource;
    use crate::clock::Moment;
    use crate::databases::testing::TestEntry;
    use crate::display_session::DisplaySession;
    use crate::frontends::browser::proto::{Request, Response};
    use crate::frontends::browser::testing::{
        Fixture, SESSION, origin, passkey_entry, passkey_fixture, requester_in,
    };
    use crate::passkeys::Algorithm;
    use crate::passkeys::testing::verifies;
    use crate::prompt::{PromptOutcome, Step};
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
        fx.api.passkey_sign_in(request, || CancelToken::any(&[]))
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
    /// database that doesn't serve passkeys, and a locked one.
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

        fx.databases.lock("personal").expect("configured");
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::NoPasskey));
        assert!(fx.passkey_prompts.shown().is_empty());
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
        let candidates = fx.api.candidates("github.com", &[]);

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

        let outcome = fx.api.passkey_sign_in(&request(), || left);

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

        let outcome = fx.api.passkey_sign_in(&request(), || left);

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
            let outcome = fx.api.passkey_sign_in(&answered_without_a_prompt, watch);
            assert!(outcome.is_err());
        }
        assert_eq!(asked_for.get(), 0);

        fx.passkey_prompts.push(picked(0));
        assert!(fx.api.passkey_sign_in(&request(), watch).is_ok());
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

        let outcome = fx.api.passkey_sign_in(&request(), || left);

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
            NotSigned::Declined(Declined::Denied).to_string(),
            "approval denied"
        );
        assert_eq!(
            NotSigned::Declined(Declined::TimedOut).to_string(),
            "approval timed out"
        );
        assert_eq!(
            NotSigned::Declined(Declined::Interrupted).to_string(),
            "approval interrupted by a lock"
        );
        assert_eq!(NotSigned::RequesterLeft.to_string(), "the requester left");
        assert_eq!(
            Error::from(NotSigned::AnotherAuthenticator),
            Error::AnotherAuthenticator
        );
        for refused in [
            NotSigned::Declined(Declined::Denied),
            NotSigned::PromptFailed(io::Error::other("it failed")),
            NotSigned::RequesterLeft,
            NotSigned::Locked,
            NotSigned::SigningFailed,
        ] {
            assert_eq!(Error::from(refused), Error::Refused);
        }
    }
}
